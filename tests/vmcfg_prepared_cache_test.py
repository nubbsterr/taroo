"""CLI snapshot round trips on a tiny loader fixture; never executes the DLL."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--vmcfg", type=Path, required=True)
parser.add_argument("--fixture", type=Path, required=True)
args = parser.parse_args()

with tempfile.TemporaryDirectory(prefix="taroo-vmcfg-cache-") as temporary:
    root = Path(temporary)
    cache = root / "handlers"

    def run(name, extra, function="sample_add", expected=0):
        result = subprocess.run([str(args.vmcfg), str(args.fixture), function, str(root / name),
                                 "--memory-semantics", *extra], capture_output=True, text=True, timeout=30)
        assert result.returncode == expected, (name, result.returncode, result.stdout, result.stderr)
        return result

    run("cold", [f"--save-handler-cache={cache}"])
    manifest = cache / "manifest.json"
    before = manifest.read_bytes()
    run("warm", [f"--load-handler-cache={cache}"])
    for suffix in (".cfg.json", ".blocks.jsonl", ".blocks.meta.json"):
        assert (root / ("cold" + suffix)).read_bytes() == (root / ("warm" + suffix)).read_bytes(), suffix
    timing = json.loads((root / "warm.timing.json").read_text())["prepared_handlers"]
    assert timing["loaded"] == len(json.loads(before)["handlers"]) > 0
    assert timing["producer_sha256"] == hashlib.sha256(args.vmcfg.read_bytes()).hexdigest()
    assert timing["input_manifest_sha256"] == hashlib.sha256(before).hexdigest()
    run("existing", [f"--save-handler-cache={cache}"], expected=1)
    assert manifest.read_bytes() == before
    assert not (root / "existing.cfg.json").exists()
    run("missing", [f"--load-handler-cache={root / 'absent'}"], expected=1)
    assert not (root / "missing.cfg.json").exists()
    run("trace", [f"--load-handler-cache={cache}", "--trace"], expected=1)
    partial = root / "partial-handlers"
    run("bounded", ["--max-evals=1", f"--save-handler-cache={partial}"], "sample_nonleaf", expected=2)
    assert (partial / "manifest.json").is_file()
    assert not json.loads((root / "bounded.cfg.json").read_text())["exploration_complete"]
    # A requested incompatible producer fails before recovery, even with valid IR.
    stale = json.loads(before)
    stale["producer"] = "stale-build"
    manifest.write_text(json.dumps(stale))
    run("stale", [f"--load-handler-cache={cache}"], expected=1)
    assert not (root / "stale.cfg.json").exists()
print("Prepared-handler CLI round trip, bounded save, provenance and rejection checks passed.")
