"""Complete an existing return proof with checked ABI memory observations.

Certificates remain conditional on the recorded recovery entry/memory domain.
They do not claim arbitrary stack/image relocation, fault/unwind equivalence,
or equality of private native VM accesses.
"""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import uuid

from abi_memory import observe, read_records
from check_block_semantics import Program
from lower_block_semantics import lower
from prove_block_program import digest, header_parts, discharge_proved_failure_edges, validation_succeeded


def checked_file(item):
    if digest(item["path"])["sha256"] != item["sha256"]:
        raise ValueError("changed proof artifact: " + item["path"])
    return Path(item["path"])


def prerequisite(path, clean):
    report = json.loads(path.read_text())
    if report.get("status") != "proved":
        raise ValueError("return/termination proof is incomplete")
    required = {(name, direction) for name in ("recovery-contracts-and-bound", "source-return-equivalence", "clean-ir-equivalence")
                for direction in ("forward", "reverse")}
    obligations = report.get("obligations", [])
    for pair in required:
        matches = [o for o in obligations if (o["name"], o["direction"]) == pair]
        if len(matches) != 1 or matches[0]["status"] != "proved":
            raise ValueError("missing/duplicate return proof obligation")
    for item in report["inputs"]: checked_file(item)
    if digest(clean) not in report["inputs"]:
        raise ValueError("clean IR was not the proved candidate")
    for obligation in obligations:
        for key in ("source", "target", "certificate"):
            if key in obligation: checked_file(obligation[key])
    base = report
    if "prerequisite" in report:
        base = json.loads(checked_file(report["prerequisite"]).read_text())
    return report, base


def symbol_evidence(image_path, pdb_path, summary, publics, symbol):
    data = image_path.read_bytes()
    nt = struct.unpack_from("<I", data, 0x3c)[0]
    if data[nt:nt + 4] != b"PE\0\0": raise ValueError("not PE")
    count, optional_size = struct.unpack_from("<H", data, nt + 6)[0], struct.unpack_from("<H", data, nt + 20)[0]
    optional = nt + 24
    if struct.unpack_from("<H", data, optional)[0] != 0x20b: raise ValueError("not PE32+")
    base = struct.unpack_from("<Q", data, optional + 24)[0]
    sections = []
    for i in range(count):
        off = optional + optional_size + 40 * i
        size, rva, raw_size, raw = struct.unpack_from("<IIII", data, off + 8)
        sections.append((rva, size, raw, raw_size))
    def offset(rva, size):
        for start, _, raw, raw_size in sections:
            if start <= rva and rva + size <= start + raw_size: return raw + rva - start
        raise ValueError("RVA is not backed by image bytes")
    debug_rva, debug_size = struct.unpack_from("<II", data, optional + 112 + 6 * 8)
    records = []
    for at in range(offset(debug_rva, debug_size), offset(debug_rva, debug_size) + debug_size, 28):
        kind, size, _, raw = struct.unpack_from("<IIII", data, at + 12)
        if kind == 2 and data[raw:raw + 4] == b"RSDS":
            records.append((str(uuid.UUID(bytes_le=data[raw + 4:raw + 20])).upper(), struct.unpack_from("<I", data, raw + 20)[0]))
    guid = re.search(r"GUID: \{([^}]+)\}", summary)
    age = re.search(r"Age: (\d+)", summary)
    if not guid or not age or records != [(guid[1].upper(), int(age[1]))]:
        raise ValueError("PDB does not uniquely match protected image")
    found = re.findall(r"S_PUB32[^\n]*`" + re.escape(symbol) + r"`\s*\n\s*flags = [^\n]*, addr = (\d+):(\d+)", publics)
    if len(found) != 1: raise ValueError("public global symbol is missing/ambiguous")
    section, delta = map(int, found[0])
    if not 1 <= section <= len(sections) or delta + 8 > sections[section - 1][1]:
        raise ValueError("symbol outside its protected section")
    address = base + sections[section - 1][0] + delta
    return dict(image=digest(image_path), pdb=digest(pdb_path), guid=guid[1], age=int(age[1]),
                symbol=symbol, section=section, section_offset=hex(delta), address=hex(address))


def rebind_initial_words(text, name, old_words, new_words):
    header, start, end = header_parts(text, name)
    if len(header[start + 1:end].split(",")) != len(old_words) + 1:
        raise ValueError("old proof input layout mismatch")
    mapping = {i: new_words.index(word) for i, word in enumerate(old_words)}
    # Remove old signature before renaming to avoid duplicated unused params.
    body = text.replace(header, "ABI_PROOF_HEADER", 1)
    body = re.sub(r"%initial(\d+)\b", lambda m: "%initial" + str(mapping[int(m[1])]), body)
    argument = header[start + 1:end].split(",")[0]
    signature = header[:start + 1] + argument + "".join(f", i64 noundef %initial{i}" for i in range(len(new_words))) + header[end:]
    return body.replace("ABI_PROOF_HEADER", signature, 1)


def check_source_read_paths(text, name, excluded):
    """Require the original unused source load once on every CFG return path.

    Unlike counting textual occurrences, this rejects a load inside a loop or
    on only one returning branch. Explicitly named blocks are required.
    """
    header, _, _ = header_parts(text, name)
    body = text[text.index(header) + len(header):].split("\n}", 1)[0]
    blocks, current = {}, None
    for line in body.splitlines():
        label = re.match(r"^([A-Za-z_.$][A-Za-z_0-9.$-]*):", line)
        if label:
            current = label[1]
            blocks[current] = []
        elif line.strip() and not line.lstrip().startswith(";"):
            if current is None: raise ValueError("source blocks must be named")
            blocks[current].append(line.strip())
    if not blocks: raise ValueError("missing source CFG")
    work, seen, returns = [(next(iter(blocks)), 0)], set(), set()
    while work:
        block, before = work.pop()
        if (block, before) in seen: continue
        seen.add((block, before))
        lines = blocks[block]
        after = min(2, before + sum(line == excluded for line in lines))
        if after == 2: raise ValueError("source CFG can repeat observable read")
        if any(re.match(r"ret i64\b", line) for line in lines): returns.add(after)
        targets = [target for line in lines for target in re.findall(r"label %([A-Za-z_.$][A-Za-z_0-9.$-]*)", line)]
        for target in targets:
            if target not in blocks: raise ValueError("missing source CFG target")
            work.append((target, after))
    if returns != {1}: raise ValueError("source CFG does not read exactly once on every return")


def with_observable_read(text, name, symbol):
    header, start, end = header_parts(text, name)
    argument = header[start + 1:end]
    if not re.fullmatch(r"i64(?: noundef)? %[A-Za-z_0-9.$-]+", argument):
        raise ValueError("clean output must have one defined i64 ABI argument")
    if "noundef" not in argument:
        text = text.replace(header, header[:start + 1] + argument.replace("i64", "i64 noundef", 1) + header[end:], 1)
    if re.search(r'^target triple =', text, re.M):
        if 'target triple = "x86_64-pc-windows-msvc"' not in text:
            raise ValueError("clean output has a different ABI target")
    else:
        text = 'target triple = "x86_64-pc-windows-msvc"\n' + text
    if re.search(r"\b(?:load|store|atomicrmw|cmpxchg|fence)\b", "\n".join(l for l in text.splitlines() if not l.lstrip().startswith(";"))):
        raise ValueError("clean return IR already has memory effects")
    if "@" + symbol in text or "%abi.observable" in text:
        raise ValueError("observable read conflicts with existing names")
    # An acquire volatile access invalidates these old pure-function claims.
    text = re.sub(r"\b(?:nosync|readnone|readonly|speculatable)\b[ \t]*", "", text)
    text = re.sub(r"\bmemory\([^)]*\)[ \t]*", "", text)
    empty = re.findall(r"(?m)^attributes #(\d+) = \{\s*\}\s*$", text)
    text = re.sub(r"(?m)^attributes #(?:" + "|".join(empty) + r") = \{\s*\}\s*$", "", text) if empty else text
    for group in empty:
        text = re.sub(r"#" + group + r"(?!\d)", "", text)
    returns = re.findall(r"(?m)^\s*ret i64 [^\n]+$", text)
    if not returns: raise ValueError("clean IR has no normal return")
    serial = 0
    def add(match):
        nonlocal serial
        serial += 1
        return f"  %abi.observable{serial} = load atomic volatile i64, ptr @{symbol} acquire, align 8\n" + match[0]
    text = re.sub(r"(?m)^\s*ret i64 [^\n]+$", add, text)
    return text + f"\n@{symbol} = external global i64, align 8\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prefix")
    parser.add_argument("prior_proof", type=Path)
    parser.add_argument("clean_ir", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--pdb", type=Path, required=True)
    parser.add_argument("--private-stack-low", type=lambda x: int(x, 0), required=True)
    parser.add_argument("--llvm-bin", type=Path, required=True)
    parser.add_argument("--bitwright", type=Path, required=True)
    parser.add_argument("--timeout-seconds", type=float, default=180)
    parser.add_argument("--conflicts", type=int, default=100000)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    report = dict(schema="taroo.abi_memory_proof.v1", status="incomplete", obligations=[], commands=[],
                  prerequisite=digest(args.prior_proof), inputs=[digest(args.clean_ir), digest(args.image), digest(args.pdb)] +
                  [digest(args.prefix + suffix) for suffix in (".cfg.json", ".blocks.meta.json", ".blocks.jsonl")],
                  proof_tools=[digest(__file__), digest(Path(__file__).with_name("abi_memory.py")),
                               digest(Path(__file__).with_name("lower_block_semantics.py")), digest(args.bitwright)],
                  scope="ABI observations and return equivalence under recorded fixed recovery entry and mapped/private-memory preconditions",
                  pending_generalizations=["arbitrary stack relocation", "arbitrary image relocation", "fault and asynchronous unwind behavior"],
                  trusted_components=["native lifter/evaluator and complete recovery", "LLVM optimization", "Bitwright validator",
                                      "aligned x86-64 MOV read implements LLVM acquire on ordinary cacheable memory", "PDB global identity"])
    def save(): (args.output / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    def run(command, label):
        command = list(map(str, command))
        try: result = subprocess.run(command, capture_output=True, text=True, timeout=args.timeout_seconds)
        except subprocess.TimeoutExpired:
            result = subprocess.CompletedProcess(command, 124, "", "tool timed out")
        log = args.output / (label + ".log")
        log.write_text(result.stdout + result.stderr, encoding="utf-8")
        report["commands"].append(dict(argv=command, exit_code=result.returncode, log=digest(log)))
        save()
        if result.returncode: raise RuntimeError(label + " failed")
        return result
    def equivalent(a, b, label):
        for direction, source, target in (("forward", a, b), ("reverse", b, a)):
            result = run([args.bitwright, "tv", source, target, "--conflicts", args.conflicts], label + "-" + direction)
            valid = validation_succeeded(result)
            report["obligations"].append(dict(name=label, direction=direction, status="proved" if valid else "unproved",
                                              source=digest(source), target=digest(target)))
            save()
            if not valid: raise RuntimeError(label + " was not proved")
            print("proved: " + label + " " + direction, flush=True)
    def optimize(source, target, passes, label):
        run([args.llvm_bin / "opt", "-passes=" + passes, "-vectorize-loops=false", "-vectorize-slp=false", "-S", source, "-o", target], label)
    try:
        prior, base = prerequisite(args.prior_proof, args.clean_ir)
        program = Program(args.prefix)
        name = program.metadata["function"]
        if prior["function"] != name: raise ValueError("wrong prior function")
        recovery = program.metadata
        if checked_file(recovery["image_fingerprint"]).resolve() != args.image.resolve():
            raise ValueError("native recovery used another image")
        checked_file(recovery["recovery_tool"])
        report["native_recovery_tool"] = recovery["recovery_tool"]
        for saved in recovery["saved_exports"]:
            checked_file(saved)
            if not any(Path(item["path"]).resolve() == Path(saved["path"]).resolve() and item["sha256"] == saved["sha256"]
                       for item in prior["inputs"]):
                raise ValueError("saved native replay constraints are not bound by prior proof")
        report["function"] = name
        summary = run([args.llvm_bin / "llvm-pdbutil", "dump", "-summary", args.pdb], "pdb-summary").stdout
        publics = run([args.llvm_bin / "llvm-pdbutil", "dump", "-publics", args.pdb], "pdb-publics").stdout
        symbol = "g_VmcMergeBarrier"
        binding = symbol_evidence(args.image, args.pdb, summary, publics, symbol)
        report["symbol_binding"] = binding
        records = read_records(args.prefix)
        observed, certificate = observe(program, records, args.private_stack_low, int(binding["address"], 16))
        report["memory_contract"] = certificate
        report["excluded_observable_effects"] = []
        pcs = sorted({int(event["instruction"], 16) for row in records for outcome in row["semantics"]["outcomes"]
                      for event in outcome["memory_accesses"] if int(event["address"], 16) == int(binding["address"], 16)})
        report["observable_native_instructions"] = []
        for pc in pcs:
            disassembly = run([args.llvm_bin / "llvm-objdump", "-d", "--start-address=" + hex(pc),
                               "--stop-address=" + hex(pc + 1), args.image], "barrier-instruction-" + hex(pc)).stdout
            instruction = re.search(r"(?m)^\s*" + format(pc, "x") + r":[^\n]+", disassembly)
            if not instruction or not re.search(r"\bmovq\s+[^,]*\([^)]*\),\s*%\w+\s*$", instruction[0]):
                raise ValueError("observable native access is not a plain aligned x64 MOV load")
            report["observable_native_instructions"].append(dict(address=hex(pc), disassembly=instruction[0].strip()))
        for observation in ("contracts", "return"):
            ir, contract = lower(observed, "scalars", observation=observation, max_steps=base["max_block_steps"] + 2)
            (args.output / (observation + ".ll")).write_text(ir, encoding="utf-8")
            (args.output / (observation + ".json")).write_text(json.dumps(contract, indent=2), encoding="utf-8")
        report["entry_contract"] = contract
        ssa, truth = args.output / "contracts-ssa.ll", args.output / "contracts-true.ll"
        optimize(args.output / "contracts.ll", ssa, "function(mem2reg,instcombine<no-verify-fixpoint>,dce)", "contract-ssa")
        simplified = args.output / "contracts-optimized.ll"
        optimize(ssa, simplified, "default<O2>", "contract-optimize")
        header, _, end = header_parts(simplified.read_text(), name)
        truth.write_text(header[:end + 1] + " {\nentry:\n ret i1 true\n}\n", encoding="utf-8")
        equivalent(simplified, truth, "ABI-preservation-and-recovery-contracts")
        total, full = args.output / "return-total.ll", args.output / "return-optimized.ll"
        total.write_text(discharge_proved_failure_edges((args.output / "return.ll").read_text()), encoding="utf-8")
        optimize(total, full, "function(mem2reg),default<O2>", "return-optimize")
        # Use the old full recovery, whose source/clean equivalence is already
        # certified. Symbolic memory replay must preserve it for ALL inputs.
        old_full = Path(base["failure_totalization"]["output"]["path"]).with_name("return-optimized.ll")
        old_contract = json.loads(old_full.with_name("return.json").read_text())
        bound = [o[key] for o in base["obligations"] for key in ("source", "target") if key in o]
        bound += [c["input"] for c in base.get("arithmetic_certificates", [])]
        if digest(old_full) not in bound or old_contract["scalar_word_addresses"] != base["arbitrary_initial_words"]:
            raise ValueError("old return bridge/layout is not bound by the prior proof")
        matched = args.output / "prior-return-rebound.ll"
        matched.write_text(rebind_initial_words(old_full.read_text(), name, old_contract["scalar_word_addresses"], contract["scalar_word_addresses"]), encoding="utf-8")
        report["return_bridge"] = dict(original=digest(old_full), layout=digest(old_full.with_name("return.json")))
        equivalent(full, matched, "arbitrary-barrier-value-return-equivalence")
        # The previously excluded source access must be exactly this unused
        # acquire volatile read; restore it in the final recovered function.
        excluded = prior["excluded_observable_effects"]
        if len(excluded) != 1 or not re.fullmatch(r"%[\w.$-]+ = load atomic volatile i64, ptr @" + symbol + r" acquire, align 8", excluded[0]):
            raise ValueError("prior source effect is not the bound observable read")
        source = next(item for item in base["inputs"] if Path(item["path"]).suffix == ".ll")
        extracted, named = args.output / "source-extracted.ll", args.output / "source-named.ll"
        run([args.llvm_bin / "llvm-extract", "-S", "--keep-const-init", "--func=" + name, checked_file(source), "-o", extracted], "extract-source")
        optimize(extracted, named, "function(instnamer)", "name-source")
        check_source_read_paths(named.read_text(), name, excluded[0])
        report["source_effect"] = dict(llvm=digest(named), read=excluded[0], returning_path_count=1)
        final = args.output / "recovered.ll"
        final.write_text(with_observable_read(args.clean_ir.read_text(), name, symbol), encoding="utf-8")
        run([args.llvm_bin / "opt", "-passes=verify", "-disable-output", final], "verify-recovered")
        report["output"] = digest(final)
        report["effect_composition"] = "Native paths have exactly one mapped global read and no public writes. Its value is arbitrary and return-independent. The clean IR adds the identical unused volatile acquire load before every normal return. Source return/termination equivalence composes through the checked prior proof."
        report["status"] = "proved-under-recovery-preconditions"
    except Exception as error:
        report["error"] = str(error)
        save()
        raise SystemExit(str(error)) from error
    save()
    print(name + ": " + report["status"] + "; " + str(args.output / "report.json"))


if __name__ == "__main__": main()
