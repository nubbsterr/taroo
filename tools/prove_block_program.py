"""Prove bounded recovery contracts and whole-function return equivalence.

The reference is LLVM compiled from the original source. Contract failures and
exhausted bounds are ordinary false returns, never assumptions or unreachable.
Every obligation is checked in BOTH refinement directions. A failed/undecided
check leaves a non-success report and exit status; sampling cannot satisfy it.

An optional named, unused volatile instrumentation load can be excluded from
the reference's observable behavior. This exclusion is recorded explicitly.
The proof then concerns return values/termination, not that instrumentation.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

from check_block_semantics import Program
from lower_block_semantics import lower
from proof_normalize import normalize_reciprocals, quotient_domain, trap_contract, discharge_proved_traps


def digest(path):
    path = Path(path).resolve()
    return {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def header_parts(text, name):
    headers = [line for line in text.splitlines() if line.startswith("define ")]
    if len(headers) != 1 or "@" + name + "(" not in headers[0]:
        raise ValueError("proof input must contain exactly the expected function")
    header = headers[0]
    start = header.index("(", header.index("@" + name))
    depth = 1
    for end in range(start + 1, len(header)):
        if header[end] == "(": depth += 1
        if header[end] == ")": depth -= 1
        if depth == 0: return header, start, end
    raise ValueError("unbalanced function signature")


def extend_signature(text, name, count):
    header, start, end = header_parts(text, name)
    if not re.fullmatch(r"i64(?:\s+[A-Za-z_][A-Za-z_0-9]*(?:\([^)]*\))?)*\s+%[A-Za-z_0-9.$-]+", header[start + 1:end]):
        raise ValueError("reference must take exactly one i64 argument")
    if any(re.search(r"%initial" + str(i) + r"(?![A-Za-z_0-9.$-])", text) for i in range(count)):
        raise ValueError("reference conflicts with generated initial-state parameter names")
    argument = header[start + 1:end]
    if "noundef" not in argument.split(): argument = argument.replace("i64", "i64 noundef", 1)
    added = "".join(f", i64 noundef %initial{i}" for i in range(count))
    return text.replace(header, header[:start + 1] + argument + added + header[end:], 1)


def exclude_instrumentation(text, global_name):
    if not global_name: return text, []
    if not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", global_name): raise ValueError("invalid global name")
    # LLVM's instnamer must run first, including on the implicit entry block.
    # Textual renumbering would miss that block and break its incoming edges.
    if re.search(r"%\d+\b", text): raise ValueError("normalize numeric LLVM slots with instnamer before excluding instrumentation")
    removed = []
    lines = text.splitlines()
    for line in lines:
        if re.search(r"\bload (?:atomic )?volatile i64, ptr @" + re.escape(global_name) + r"\b", line):
            match = re.match(r"\s*(%[A-Za-z_0-9.$-]+) = ", line)
            if not match: raise ValueError("unsupported instrumentation load")
            uses = re.findall(re.escape(match[1]) + r"(?![A-Za-z_0-9.$-])", text)
            if len(uses) != 1: raise ValueError("instrumentation value influences the function")
            removed.append(line.strip())
    if len(removed) != 1: raise ValueError("expected exactly one unused instrumentation read")
    return "\n".join(line for line in lines if line.strip() not in removed) + "\n", removed


def totalize_proved_failure(text):
    """Only use after proving the matching unsliced contract is always true."""
    failure = "invalid:\n  call void @llvm.trap()\n  unreachable\n"
    if text.count(failure) != 1: raise ValueError("unexpected recovery failure block")
    return text.replace(failure, "invalid:\n  ret i64 0\n")


def discharge_proved_failure_edges(text):
    """Contract=true for every input proves each edge to invalid unreachable.

    Apply only to the paired, unsliced return lowering after contract proof.
    Unlike general branch simplification this does not remove any edge between
    two successful outcomes. The unreachable failure block remains defined.
    """
    text = totalize_proved_failure(text)
    pattern = r"(?m)^  br i1 [^,\n]+, label %([A-Za-z_0-9.]+), label %invalid$"
    return re.sub(pattern, r"  br label %\1", text)


def validation_succeeded(result):
    summary = re.search(r"(\d+) valid, (\d+) invalid, (\d+) not decided", result.stdout)
    return result.returncode == 0 and summary is not None and tuple(map(int, summary.groups())) == (1, 0, 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prefix")
    parser.add_argument("reference", type=Path, help="LLVM compiled from original source")
    parser.add_argument("output", type=Path)
    parser.add_argument("--llvm-bin", type=Path, required=True)
    parser.add_argument("--bitwright", type=Path, required=True)
    parser.add_argument("--max-steps", type=int, required=True)
    parser.add_argument("--unroll-count", type=int, default=64,
                        help="LLVM unroll factor; remaining cycles fail validation")
    parser.add_argument("--exclude-unused-volatile-read", metavar="GLOBAL")
    parser.add_argument("--recovered-ir", type=Path, help="also prove the cleaned IR against the checked block program")
    parser.add_argument("--conflicts", type=int, default=100000)
    parser.add_argument("--timeout-seconds", type=float, default=120,
                        help="wall-clock limit per external tool; timeout leaves the proof incomplete")
    parser.add_argument("--source-file", type=Path, action="append", default=[],
                        help="record original source/header hashes as provenance (repeatable; not a compilation proof)")
    parser.add_argument("--quotient-divisor", type=int,
                        help="checked reciprocal normalization and exhaustive quotient/remainder input domain")
    args = parser.parse_args()
    if args.timeout_seconds <= 0: parser.error("timeout must be positive")
    args.output.mkdir(parents=True, exist_ok=True)
    report_path = args.output / "report.json"
    report = {"schema": "taroo.whole_function_proof.v1", "status": "incomplete", "obligations": [], "commands": [],
              "scope": "Return value and bounded termination; fixed recovered entry constants; all inputs are defined bitvectors (noundef), all other initial words arbitrary.",
              "max_block_steps": args.max_steps, "excluded_observable_effects": [],
              "source_provenance": [digest(path) for path in args.source_file],
              "trusted_components": ["source-to-LLVM compilation", "native-to-block recovery", "LLVM lowering/optimization", "Bitwright validator"],
              "proof_tools": [digest(Path(__file__)), digest(Path(__file__).with_name("proof_normalize.py")), digest(Path(__file__).with_name("lower_block_semantics.py")),
                              digest(Path(__file__).with_name("check_block_semantics.py")), digest(args.llvm_bin / "opt.exe" if (args.llvm_bin / "opt.exe").exists() else args.llvm_bin / "opt")],
              "inputs": [digest(args.reference), digest(args.bitwright)] +
                        [digest(args.prefix + suffix) for suffix in (".cfg.json", ".blocks.meta.json", ".blocks.jsonl")]}
    if args.recovered_ir: report["inputs"].append(digest(args.recovered_ir))
    def save(): report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    def run(command, label):
        command = [str(x) for x in command]
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=args.timeout_seconds)
        except subprocess.TimeoutExpired as error:
            def decoded(value): return value.decode(errors="replace") if isinstance(value, bytes) else value or ""
            result = subprocess.CompletedProcess(command, 124, decoded(error.stdout),
                decoded(error.stderr) + f"\nTimed out after {args.timeout_seconds} seconds.\n")
        log = args.output / (label + ".log")
        log.write_text(result.stdout + result.stderr, encoding="utf-8")
        report["commands"].append({"argv": command, "exit_code": result.returncode, "log": str(log.resolve())})
        save()
        return result
    def require(command, label):
        result = run(command, label)
        if result.returncode: raise RuntimeError(f"{label} failed; inspect its log")
    def equivalent(a, b, label, required=True):
        for direction, source, target in (("forward", a, b), ("reverse", b, a)):
            result = run([args.bitwright, "tv", source, target, "--conflicts", args.conflicts], label + "-" + direction)
            valid = validation_succeeded(result)
            report["obligations"].append({"name": label, "direction": direction,
                "status": "proved" if valid else "unproved", "source": digest(source), "target": digest(target)})
            save()
            if not valid and required: raise RuntimeError(f"{label} {direction} was not proved")
            print(f"{'proved' if valid else 'unproved'}: {label} {direction}", flush=True)
    def optimize(source, target, passes, label, *extra):
        require([args.llvm_bin / "opt", "-passes=" + passes, "-vectorize-loops=false", "-vectorize-slp=false",
                 *extra, "-S", source, "-o", target], label)
    def normalize(path):
        if args.quotient_divisor is None: return path
        normalized, certificates = normalize_reciprocals(path.read_text())
        intermediate = path.with_name(path.stem + "-reciprocal.ll")
        intermediate.write_text(normalized, encoding="utf-8")
        folded = path.with_name(path.stem + "-reciprocal-o2.ll")
        optimize(intermediate, folded, "default<O2>", path.stem + "-reciprocal")
        abstract, domain = quotient_domain(folded.read_text(), args.quotient_divisor)
        domain_path = path.with_name(path.stem + "-domain.ll")
        domain_path.write_text(abstract, encoding="utf-8")
        result = path.with_name(path.stem + "-domain-o2.ll")
        optimize(domain_path, result, "default<O2>", path.stem + "-domain")
        report.setdefault("arithmetic_certificates", []).append({"input": digest(path), "output": digest(result),
            "reciprocals": certificates, "input_bijection": domain})
        save()
        return result
    try:
        program = Program(args.prefix)
        name = program.metadata["function"]
        report["function"] = name
        for observation in ("return", "contracts"):
            ir, contract = lower(program, "scalars", observation=observation, max_steps=args.max_steps)
            (args.output / (observation + ".ll")).write_text(ir, encoding="utf-8")
            (args.output / (observation + ".json")).write_text(json.dumps(contract, indent=2), encoding="utf-8")
        report["initial_constants"] = contract["initial_constants"]
        report["arbitrary_initial_words"] = contract["scalar_word_addresses"]
        count = len(contract["scalar_word_addresses"])
        contracts = args.output / "contracts-ssa.ll"
        optimize(args.output / "contracts.ll", contracts, "function(mem2reg,instcombine<no-verify-fixpoint>,dce)", "contract-ssa")
        contract_text = contracts.read_text()
        if re.search(r"\bcall\b.*@llvm\.(assume|trap)", contract_text): raise ValueError("contract proof must not assume or trap on failure")
        header, _, end = header_parts(contract_text, name)
        truth = args.output / "contracts-true.ll"
        truth.write_text(header[:end + 1] + " {\nentry:\n ret i1 true\n}\n", encoding="utf-8")
        equivalent(contracts, truth, "recovery-contracts-and-bound")
        # Bitwright does not model llvm.trap. Its only call here is unreachable
        # by the completed bidirectional contract proof, so define its result.
        # No conditions/assumptions are inserted and the checked input survives.
        total = args.output / "return-total.ll"
        total.write_text(discharge_proved_failure_edges((args.output / "return.ll").read_text()), encoding="utf-8")
        report["failure_totalization"] = {"justification": "recovery-contracts-and-bound proved in both directions",
            "change": "remove proved unreachable conditional failure edges; unreachable failure returns zero instead of trapping", "output": digest(total)}
        save()
        full = args.output / "return-optimized.ll"
        optimize(total, full, "function(mem2reg),default<O2>", "return-optimize")
        reference = args.output / "source-extracted.ll"
        require([args.llvm_bin / "llvm-extract", "-S", "--keep-const-init", "--func=" + name, args.reference, "-o", reference], "extract-source")
        named = args.output / "source-named.ll"
        optimize(reference, named, "function(instnamer)", "name-source")
        text, removed = exclude_instrumentation(named.read_text(), args.exclude_unused_volatile_read)
        report["excluded_observable_effects"] = removed
        source_return = args.output / "source-return.ll"
        source_return.write_text(extend_signature(text, name, count), encoding="utf-8")
        source = args.output / "source-unrolled.ll"
        optimize(source_return, source, "loop-unroll,instcombine,simplifycfg", "source-unroll",
                 "-unroll-threshold=1000000", "-unroll-count=" + str(args.unroll_count))
        full = normalize(full)
        source = normalize(source)
        equivalent(source, full, "source-return-equivalence", required=False)
        if args.recovered_ir:
            projected = args.output / "projected.ll"
            projected.write_text(extend_signature(args.recovered_ir.read_text(), name, count), encoding="utf-8")
            expanded = args.output / "projected-unrolled.ll"
            optimize(projected, expanded, "loop-unroll,instcombine,simplifycfg", "projection-unroll",
                     "-unroll-threshold=1000000", "-unroll-count=" + str(args.unroll_count))
            if re.search(r"\bcall\b.*@llvm\.trap", expanded.read_text()):
                safe_input = args.output / "projected-contracts.ll"
                safe_input.write_text(trap_contract(expanded.read_text()), encoding="utf-8")
                safe = args.output / "projected-contracts-optimized.ll"
                optimize(safe_input, safe, "instcombine,simplifycfg", "projection-contracts")
                equivalent(safe, truth, "clean-ir-defined-control-and-bound")
                discharged = args.output / "projected-discharged.ll"
                discharged.write_text(discharge_proved_traps(expanded.read_text()), encoding="utf-8")
                expanded = args.output / "projected-discharged-o2.ll"
                optimize(discharged, expanded, "default<O2>", "projection-discharge")
            equivalent(full, normalize(expanded), "clean-ir-equivalence", required=False)
        if all(o["status"] == "proved" for o in report["obligations"]): report["status"] = "proved"
    except Exception as error:
        report["error"] = str(error)
        save()
        raise SystemExit(str(error)) from error
    save()
    if report["status"] != "proved": raise SystemExit(f"{name}: proof incomplete; {report_path}")
    print(f"{report['function']}: all {len(report['obligations'])} directional obligations proved; {report_path}")


if __name__ == "__main__":
    main()
