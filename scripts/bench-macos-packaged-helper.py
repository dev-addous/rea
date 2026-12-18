import collections
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time

mode = os.environ["HELPER_MODE"]
assert mode in ("fallback", "packaged")
root = Path.cwd()
out = Path(os.environ["RUNNER_TEMP"]) / "rea-macos-helper-comparison"
out.mkdir()
explicit = ["tests/acceptance/inesContainer.test.ts", "tests/boundary/filesystem/inesArtifact.test.ts", "tests/boundary/filesystem/inesCancellation.test.ts", "tests/boundary/providers/hopper/bridgeBootstrapCleanup.test.ts", "tests/boundary/providers/hopper/bridgeTargetLease.integration.test.ts", "tests/boundary/filesystem/installScript.test.ts", "tests/boundary/mcp/nativeSignatureTargetBindingMcp.test.ts", "src/process/capture/FilesystemSnapshot.test.ts", "tests/process-global/filesystemSnapshotFallbackCancellation.test.ts", "tests/boundary/process/directAnalysisSignals.test.ts", "tests/boundary/process/processCaptureLifecycle.test.ts", "tests/boundary/mcp/sessionMcp.test.ts"]
dynamic = subprocess.check_output(["node", "scripts/ci/darwin-gated-tests.mjs"],text=True).split()
assert len(set(dynamic)) == len(dynamic)
assert len(explicit) == 12 and len(dynamic) == 77 and not set(explicit).intersection(dynamic)
compiler_paths = (
    "src/process/",
    "tests/boundary/process/",
    "tests/process-global/",
    "tests/acceptance/setup/",
)
cold = explicit + [path for path in dynamic if path.startswith(compiler_paths) or path.endswith("/hostRestrictedAvailabilityMcp.test.ts")]
artifacts = [path for path in dynamic if path not in set(cold)]
assert len(set(cold) & set(artifacts)) == 0 and set(cold + artifacts) == set(explicit + dynamic)

def family_rss(pid):
    raw = subprocess.check_output(["ps", "-ax", "-o", "pid=,ppid=,rss="],text=True)
    children = collections.defaultdict(list)
    sizes = {}
    for line in raw.splitlines():
        child, parent, kib = map(int, line.split())
        children[parent].append(child)
        sizes[child] = kib
    pending = [pid]
    total = 0
    while pending:
        child = pending.pop()
        total += sizes.get(child, 0)
        pending.extend(children[child])
    return total

def measure(name,command,files):
    log = out / (name + ".log")
    start = time.monotonic()
    peak = 0
    with log.open("wb") as capture:
        with subprocess.Popen(["/usr/bin/time", "-l", *command], cwd=root, stdout=capture, stderr=subprocess.STDOUT) as child:
            while child.poll() is None:
                peak = max(peak, family_rss(child.pid))
                time.sleep(.25)
    elapsed = time.monotonic() - start
    text = re.sub(re.escape(chr(27) + "[") + "[0-9;]*m", "", log.read_text())
    if child.returncode:
        print(text[-9000:])
        child.check_returncode()
    counts = [line.strip() for line in text.splitlines() if line.lstrip().startswith(("Test Files ", "Tests "))]
    if files:
        assert len(counts)==2 and f"({len(files)})" in counts[0], (name,counts)
    uses = re.search(r"([0-9.]+) +user +([0-9.]+) +sys",text)
    assert uses, text[-2000:]
    print("HELPER-BENCH " + json.dumps({
        "mode": mode, "phase": name, "wallSeconds": elapsed,
        "cpuSeconds": sum(float(s) for s in uses.groups()), "peakRssMiB": peak / 1024,
        "count":len(files), "inventory": hashlib.sha256(chr(10).join(files).encode()).hexdigest(),
        "vitest": counts,
    }),flush=True)
    return elapsed

helper = root / "bridge/process/rea-process-token-reader"
assert not helper.exists()
total = measure("cold", ["npm", "run", "test:focused", "--", *cold], cold)
if mode == "packaged":
    total += measure("compile-helper", [
        "/usr/bin/xcrun", "swiftc", "bridge/process/ProcessRunTokenReader.swift",
        "bridge/process/ProcessRunTokenReaderMain.swift", "-o", str(helper)
    ], [])
    assert helper.is_file() and os.access(helper,os.X_OK)
assert helper.exists() == (mode == "packaged")
total += measure("native-artifacts", ["npm", "run", "test:focused", "--", *artifacts], artifacts)
print("HELPER-TOTAL " + json.dumps({"mode":mode, "wallSeconds":total, "count":len(cold + artifacts)}),flush=True)
