"""Round-trip shared expression exports through native replay on a tiny fixture."""
import argparse
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from check_block_semantics import Program
from lower_block_semantics import lower


def expand(row):
    result = copy.deepcopy(row)
    semantics = result["semantics"]
    if semantics["schema"] == "taroo.block_semantics.v1":
        return result
    assert semantics["schema"] == "taroo.block_semantics.v2"
    table = semantics.pop("expression_table")
    def value(ref):
        assert ref["schema"] == "taroo.bitvector.ref.v1"
        assert type(ref["index"]) is int and 0 <= ref["index"] < len(table)
        return table[ref["index"]]
    for outcome in semantics["outcomes"]:
        outcome["guards"] = [value(g) for g in outcome["guards"]]
        for item in outcome["effects"] + outcome["memory_accesses"]:
            item["value"] = value(item["value"])
    semantics["schema"] = "taroo.block_semantics.v1"
    return result


def rows(prefix):
    return [json.loads(line) for line in Path(str(prefix) + ".blocks.jsonl").read_text().splitlines()]


def invoke(argv, expected=0):
    result = subprocess.run(list(map(str, argv)), capture_output=True, text=True, timeout=30)
    assert result.returncode == expected, (argv, result.returncode, result.stdout, result.stderr)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vmcfg", required=True, type=Path)
    parser.add_argument("--vm-memory", required=True, type=Path)
    parser.add_argument("--fixture", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="taroo-shared-expressions-") as temporary:
        root = Path(temporary)
        legacy, shared = root / "legacy", root / "shared"
        for prefix, flags in [(legacy, []), (shared, ["--shared-expressions"])]:
            invoke([args.vmcfg, args.fixture, "sample_add", prefix, "--memory-semantics", *flags])
        assert rows(legacy) == [expand(row) for row in rows(shared)]
        assert Path(str(legacy) + ".cfg.json").read_bytes() == Path(str(shared) + ".cfg.json").read_bytes()
        a, b = Program(str(legacy)), Program(str(shared))
        for mode in ["scalars", "symbolic"]:
            ir_a, contract_a = lower(a, mode, max_steps=8)
            ir_b, contract_b = lower(b, mode, max_steps=8)
            assert ir_a == ir_b
            assert contract_a == contract_b
        for prefix in [legacy, shared]:
            invoke([args.vm_memory, args.fixture, prefix, str(prefix) + "-memory"])
        assert rows(str(legacy) + "-memory") == [expand(row) for row in rows(str(shared) + "-memory")]
        invalid = invoke([args.vmcfg, args.fixture, "sample_add", root / "invalid", "--shared-expressions"], expected=1)
        assert "requires semantic export" in invalid.stderr
        # The C++ replay reader must reject a bad root reference before use.
        valid_rows = rows(shared)
        for location in ["effects", "memory_accesses"]:
            for number, index in enumerate([1 << 50, -1, 0.0, True]):
                malformed = copy.deepcopy(valid_rows)
                item = next(e for row in malformed for outcome in row["semantics"]["outcomes"] for e in outcome[location])
                item["value"]["index"] = index
                Path(str(shared) + ".blocks.jsonl").write_text("".join(json.dumps(row) + "\n" for row in malformed))
                rejected = invoke([args.vm_memory, args.fixture, shared, root / f"rejected-{location}-{number}"], expected=1)
                assert "invalid saved expression reference" in rejected.stderr
    print("Shared expression CLI, checked lowering and native replay round trips passed.")


if __name__ == "__main__":
    main()
