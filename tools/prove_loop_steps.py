"""Compositional proof for a unary loop with accumulator/counter i64 phis.

Both programs must enter with (argument,0). For every counter in [0,count),
compare one whole iteration for ALL accumulator values, including whether it
returns, its return value, or its next accumulator/counter. Prove separately
that continuation increments the counter and remains in [0,count). These
finite obligations establish an induction and termination, without sampling.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess

from prove_block_program import digest, validation_succeeded


def step_template(text):
    headers = [line for line in text.splitlines() if line.startswith("define ")]
    if len(headers) != 1: raise ValueError("expected one function")
    header = headers[0]
    match = re.search(r"@([\w.$-]+)\(i64(?: noundef)? (%[\w.$-]+)\)", header)
    if not match: raise ValueError("expected a unary i64 function")
    name, argument = match.groups()
    start = text.index(header)
    end = text.index("\n}", start) + 2
    body = text[start + len(header):end - 2]
    # Named SSA avoids accidental renumbering when entry phis are replaced.
    if re.search(r"%\d+\b", body): raise ValueError("run instnamer first")
    preheader = re.match(r"\s*([\w.$-]+):[^\n]*\n\s*br label %([\w.$-]+)\s*\n", body)
    if not preheader: raise ValueError("entry must only jump to loop header")
    entry, loop = preheader.groups()
    body = body[preheader.end():]
    if not re.match(re.escape(loop) + r":", body.lstrip()): raise ValueError("loop header must follow entry")
    phis = []
    for line in body.splitlines():
        phi = re.fullmatch(r"\s*(%[\w.$-]+) = phi i64 (.+)", line)
        if not phi: continue
        # Only the two header phis are state; internal joins remain untouched.
        if len(phis) == 2: break
        incoming = re.findall(r"\[ ([%\w.$-]+), %([\w.$-]+) \]", phi[2])
        if len(incoming) != 2 or not any(b == entry for _, b in incoming): raise ValueError("unsupported header phi")
        initial = next(v for v, b in incoming if b == entry)
        carried, predecessor = next((v, b) for v, b in incoming if b != entry)
        phis.append((line, phi[1], initial, carried, predecessor))
    if len(phis) != 2 or {p[2] for p in phis} != {"0", argument}: raise ValueError("initial state must be (argument,0)")
    if len({p[4] for p in phis}) != 1: raise ValueError("expected one latch")
    acc = next(p for p in phis if p[2] == argument)
    counter = next(p for p in phis if p[2] == "0")
    for line, value, initial, _, _ in phis:
        body = body.replace(line, f"  {value} = add i64 " + ("%proof.acc, 0" if initial == argument else "PROOF_COUNTER, 0"), 1)
    # Verify exactly one backedge, originating in the phi's recorded latch.
    current = None
    edges = []
    for line in body.splitlines():
        label = re.match(r"([\w.$-]+):", line)
        if label: current = label[1]
        if re.search(r"label %" + re.escape(loop) + r"(?![\w.$-])", line): edges.append(current)
    if edges != [acc[4]]: raise ValueError("unexpected backedge or loop predecessor")
    body = re.sub(r"label %" + re.escape(loop) + r"(?![\w.$-])", "label %proof.continue", body)
    # Retain trap observability: it is a distinct tag, never an assumption.
    body = re.sub(r"(?m)^\s*(?:tail )?call void @llvm.trap\(\)\n\s*unreachable$",
                  f"  ret i192 {2 << 128}", body)
    serial = 0
    def returned(m):
        nonlocal serial
        serial += 1
        return f"  %proof.ret{serial} = zext i64 {m[1]} to i192\n  %proof.tag{serial} = or i192 %proof.ret{serial}, {1 << 128}\n  ret i192 %proof.tag{serial}"
    body = re.sub(r"(?m)^\s*ret i64 ([%\w.$-]+)$", returned, body)
    body += f"""
proof.continue:
  %proof.nextacc = zext i64 {acc[3]} to i192
  %proof.nextcounter = zext i64 {counter[3]} to i192
  %proof.shiftcounter = shl i192 %proof.nextcounter, 64
  %proof.state = or i192 %proof.nextacc, %proof.shiftcounter
  ret i192 %proof.state
"""
    module = text[:start] + f"define i192 @step(i64 noundef %proof.acc) {{\n" + body + "}\n" + text[end:]
    return module, dict(function=name, accumulator_phi=acc[1], counter_phi=counter[1],
                        initial_accumulator=argument, initial_counter=0, header=loop, latch=acc[4])


def progress_contract(text, counter, count):
    header = next(line for line in text.splitlines() if line.startswith("define "))
    text = text.replace(header, "define i1 @step(i64 noundef %proof.acc) {", 1)
    serial = 0
    def result(m):
        nonlocal serial
        serial += 1
        p = f"%progress{serial}"
        return f"""  {p}.tag = lshr i192 {m[1]}, 128
  {p}.returned = icmp eq i192 {p}.tag, 1
  {p}.counter = lshr i192 {m[1]}, 64
  {p}.increment = icmp eq i192 {p}.counter, {counter + 1}
  {p}.bounded = icmp ult i192 {p}.counter, {count}
  {p}.continues = and i1 {p}.increment, {p}.bounded
  {p}.valid = or i1 {p}.returned, {p}.continues
  ret i1 {p}.valid"""
    return re.sub(r"(?m)^\s*ret i192 ([%\w.$-]+)$", result, text)


def prove(source, target, output, llvm_bin, bitwright, count, timeout=120):
    output.mkdir(parents=True, exist_ok=True)
    report = dict(schema="taroo.loop_induction.v1", status="incomplete", counter_values=count,
                  theorem="Equal initial (argument,0); equal iteration transitions for every accumulator and counter; continuation increases counter and stays below bound; induction gives equal returns and termination.",
                  inputs=[digest(source), digest(target)], tools=[digest(__file__), digest(Path(__file__).with_name("prove_block_program.py")),
                      digest(bitwright), digest(llvm_bin / "opt.exe" if (llvm_bin / "opt.exe").exists() else llvm_bin / "opt")], obligations=[], commands=[])
    def save(): (output / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    def run(command, log):
        result = subprocess.run([str(x) for x in command], capture_output=True, text=True, timeout=timeout)
        (output / log).write_text(result.stdout + result.stderr, encoding="utf-8")
        report["commands"].append(dict(argv=[str(x) for x in command], exit_code=result.returncode, log=str((output / log).resolve())))
        return result
    def optimize(source_path, result_path):
        result = run([llvm_bin / "opt", "-passes=default<O2>", "-vectorize-loops=false", "-vectorize-slp=false",
                      "-S", source_path, "-o", result_path], result_path.stem + ".log")
        if result.returncode: raise ValueError("step optimization failed: " + result.stderr)
    def equivalent(a, b, label):
        for direction, x, y in (("forward", a, b), ("reverse", b, a)):
            result = run([bitwright, "tv", x, y, "--conflicts", 100000], label + "-" + direction + ".log")
            okay = validation_succeeded(result)
            report["obligations"].append(dict(name=label, direction=direction, status="proved" if okay else "unproved",
                                               source=digest(x), target=digest(y)))
            save()
            if not okay: raise ValueError(f"{label} {direction} not proved")
    try:
        if not 1 <= count <= 1024: raise ValueError("invalid induction count")
        src, report["source_state"] = step_template(source.read_text())
        tgt, report["target_state"] = step_template(target.read_text())
        truth = output / "true.ll"
        truth.write_text("define i1 @step(i64 noundef %proof.acc) {\nentry:\n  ret i1 true\n}\n", encoding="utf-8")
        for counter in range(count):
            paths = []
            for label, template in (("source", src), ("target", tgt)):
                raw = output / f"{counter}-{label}.ll"
                raw.write_text(template.replace("PROOF_COUNTER", str(counter)), encoding="utf-8")
                final = output / f"{counter}-{label}-o2.ll"
                optimize(raw, final)
                paths.append(final)
            equivalent(*paths, f"step-{counter}")
            raw = output / f"{counter}-progress.ll"
            raw.write_text(progress_contract(paths[0].read_text(), counter, count), encoding="utf-8")
            final = output / f"{counter}-progress-o2.ll"
            optimize(raw, final)
            equivalent(final, truth, f"progress-{counter}")
            if counter % 16 == 15: print(f"loop induction: {counter + 1}/{count} counters proved for all accumulators", flush=True)
        report["status"] = "proved"
    except Exception as error:
        report["error"] = str(error)
        save()
        raise
    save()
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("target", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--llvm-bin", type=Path, required=True)
    parser.add_argument("--bitwright", type=Path, required=True)
    parser.add_argument("--count", type=int, required=True)
    args = parser.parse_args()
    prove(args.source, args.target, args.output, args.llvm_bin, args.bitwright, args.count)
