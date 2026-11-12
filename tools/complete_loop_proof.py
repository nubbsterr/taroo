"""Complete an existing checked recovery proof using loop induction.

Reuses only successful, hash-verified recovery/termination and source-return
obligations. The exact cleaned candidate is bound to the prior report's inputs.
The source is the prior extracted reference with the same recorded exclusion.
"""
import argparse
import json
from pathlib import Path
import subprocess

from prove_block_program import digest, exclude_instrumentation
from prove_loop_steps import prove


def checked_prerequisites(report_path, recovered):
    old = json.loads(report_path.read_text())
    required = {(name, direction) for name in ("recovery-contracts-and-bound", "source-return-equivalence")
                for direction in ("forward", "reverse")}
    selected = [o for o in old["obligations"] if (o["name"], o["direction"]) in required]
    if len(selected) != 4 or {(o["name"], o["direction"]) for o in selected} != required or any(o["status"] != "proved" for o in selected):
        raise ValueError("recovery and source equivalence must already be proved in both directions")
    for item in old["inputs"] + [o[key] for o in selected for key in ("source", "target")]:
        if digest(item["path"])["sha256"] != item["sha256"]: raise ValueError("prior proof input/output changed: " + item["path"])
    candidate = digest(recovered)
    if candidate not in old["inputs"]: raise ValueError("cleaned candidate is not an input of the prior proof")
    return old, selected


def complete(report_path, recovered, output, llvm_bin, bitwright, count, excluded_global):
    old, selected = checked_prerequisites(report_path, recovered)
    output.mkdir(parents=True, exist_ok=True)
    report = dict(schema="taroo.composed_whole_function_proof.v1", status="incomplete", function=old["function"],
                  scope=old["scope"], prerequisite=digest(report_path), inputs=old["inputs"],
                  excluded_observable_effects=old["excluded_observable_effects"], obligations=selected.copy(),
                  composition_tools=[digest(__file__), digest(llvm_bin / "opt.exe" if (llvm_bin / "opt.exe").exists() else llvm_bin / "opt"), digest(bitwright)],
                  method="Checked full recovery equivalent to original source; cleaned loop equivalent to the same source by induction; transitivity.")
    def save(): (output / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    save()
    try:
        # Re-extract from the hashed reference module rather than trusting a
        # mutable intermediate in the old proof directory.
        source = output / "source-extracted.ll"
        command = [llvm_bin / "llvm-extract", "-S", "--keep-const-init", "--func=" + old["function"], old["inputs"][0]["path"], "-o", source]
        subprocess.run([str(v) for v in command], check=True, capture_output=True, text=True)
        named = output / "source-named.ll"
        subprocess.run([str(v) for v in [llvm_bin / "opt", "-passes=instnamer", "-S", source, "-o", named]], check=True, capture_output=True, text=True)
        text, removed = exclude_instrumentation(named.read_text(), excluded_global)
        if removed != old["excluded_observable_effects"]: raise ValueError("instrumentation exclusion differs from the prior proof")
        source = output / "source-loop.ll"
        source.write_text(text, encoding="utf-8")
        target = output / "clean-loop.ll"
        subprocess.run([str(v) for v in [llvm_bin / "opt", "-passes=instnamer", "-S", recovered, "-o", target]], check=True, capture_output=True, text=True)
        induction = output / "loop-induction"
        result = prove(source, target, induction, llvm_bin, bitwright, count)
        if result["status"] != "proved": raise ValueError("loop induction incomplete")
        report["loop_induction"] = digest(induction / "report.json")
        report["counter_values"] = count
        report["induction_directional_obligations"] = len(result["obligations"])
        report["previous_inconclusive_comparisons"] = [o for o in old["obligations"] if o["status"] != "proved"]
        for direction in ("forward", "reverse"):
            report["obligations"].append(dict(name="clean-ir-equivalence", direction=direction, status="proved",
                                               method="loop induction and transitivity through source", certificate=report["loop_induction"]))
        report["status"] = "proved"
    except Exception as error:
        report["error"] = str(error)
        save()
        raise
    save()
    print(f"{old['function']}: whole-function proof complete; {output / 'report.json'}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checked_report", type=Path)
    parser.add_argument("recovered", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--llvm-bin", type=Path, required=True)
    parser.add_argument("--bitwright", type=Path, required=True)
    parser.add_argument("--count", type=int, required=True)
    parser.add_argument("--exclude-unused-volatile-read")
    args = parser.parse_args()
    complete(args.checked_report, args.recovered, args.output, args.llvm_bin, args.bitwright, args.count, args.exclude_unused_volatile_read)
