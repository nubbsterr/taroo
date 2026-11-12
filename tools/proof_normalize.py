"""Small checked arithmetic normalizations for whole-function certificates."""
import re


def trap_contract(text):
    """Observe termination without a trap in an already bounded i64 function."""
    header = next(line for line in text.splitlines() if line.startswith("define "))
    if not re.search(r"\bi64 @", header): raise ValueError("expected i64 return")
    text = text.replace(header, re.sub(r"\bi64 @", "i1 @", header, count=1), 1)
    text = re.sub(r"(?m)^\s*ret i64 [^\n]+$", "  ret i1 true", text)
    text = re.sub(r"(?m)^\s*(?:tail )?call void @llvm.trap\(\)\n\s*unreachable$", "  ret i1 false", text)
    if re.search(r"\bcall\b.*@llvm\.(trap|assume)", text): raise ValueError("unsupported trap/assume form")
    return text


def discharge_proved_traps(text):
    """Use only after trap_contract(text) has been proved identically true."""
    traps = []
    block = None
    for line in text.splitlines():
        label = re.match(r"([\w.$-]+):", line)
        if label: block = label[1]
        if re.search(r"(?:tail )?call void @llvm.trap\(\)", line):
            if block is None: raise ValueError("unnamed trap block")
            traps.append(block)
    for block in traps:
        pattern = r"(?m)^  br i1 [^,\n]+, label %([\w.$-]+), label %" + re.escape(block) + r"(?:, ![^\n]+)?$"
        text = re.sub(pattern, r"  br label %\1", text)
        pattern = r"(?m)^  br i1 [^,\n]+, label %" + re.escape(block) + r", label %([\w.$-]+)(?:, ![^\n]+)?$"
        text = re.sub(pattern, r"  br label %\1", text)
    text = re.sub(r"(?m)^\s*(?:tail )?call void @llvm.trap\(\)\n\s*unreachable$", "  ret i64 0", text)
    return text


def reciprocal_certificate(width, wide, multiplier, shift):
    """Prove floor(x*m/2**s) == floor(x/d), for every width-bit x.

    Write x=q*d+r. Then x*m=q*2**s + q*error+r*m. It suffices
    that error>=0 and qmax*error+(d-1)*m < 2**s. Also check that
    LLVM's widened multiply and any supported no-wrap flags cannot overflow.
    """
    scale = 1 << shift
    if multiplier <= 0 or not width < wide or not 0 <= shift < wide: return None
    divisor = (scale + multiplier - 1) // multiplier
    error = divisor * multiplier - scale
    maximum = (1 << width) - 1
    if not 1 < divisor <= maximum: return None
    bound = (maximum // divisor) * error + (divisor - 1) * multiplier
    if error < 0 or bound >= scale or maximum * multiplier >= 1 << (wide - 1): return None
    return dict(width=width, wide=wide, multiplier=multiplier, shift=shift,
                divisor=divisor, error=error, residual_upper_bound=bound, scale=scale)


def normalize_reciprocals(text):
    definitions = dict(re.findall(r"(?m)^\s*(%[\w.$-]+) = (.+)$", text))
    certificates = []
    for target, operation in definitions.items():
        trunc = re.fullmatch(r"trunc(?: nuw| nsw)* i(\d+) (%[\w.$-]+) to i(\d+)", operation)
        if not trunc: continue
        wide, shifted, width = int(trunc[1]), trunc[2], int(trunc[3])
        shift = re.fullmatch(r"lshr i" + str(wide) + r" (%[\w.$-]+), (\d+)", definitions.get(shifted, ""))
        if not shift: continue
        multiply = re.fullmatch(r"mul(?: nuw| nsw)* i" + str(wide) + r" (%[\w.$-]+), (\d+)", definitions.get(shift[1], ""))
        if not multiply: continue
        extend = re.fullmatch(r"zext i" + str(width) + r" (%[\w.$-]+) to i" + str(wide), definitions.get(multiply[1], ""))
        if not extend: continue
        cert = reciprocal_certificate(width, wide, int(multiply[2]), int(shift[2]))
        if not cert: continue
        # A flagged narrowing must also fit its signed result domain.
        if " nsw " in operation and ((1 << width) - 1) // cert["divisor"] >= 1 << (width - 1): continue
        replacement = f"udiv i{width} {extend[1]}, {cert['divisor']}"
        text = text.replace(f"{target} = {operation}", f"{target} = {replacement}", 1)
        certificates.append(dict(result=target, input=extend[1], original=operation, replacement=replacement, **cert))
    return text, certificates


def quotient_domain(text, divisor):
    """Surjective reparameterization x=q*d+r over the exact Euclidean domain.

    Outside that domain both compared functions return zero. No input x is
    excluded: q=x//d,r=x%d is always in the domain. Inside, udiv/urem are q/r.
    Only i64 unary-plus-state proof functions and an explicit entry label are
    accepted. The original entry label and its outgoing phi references survive.
    """
    if not 1 < divisor < 1 << 64: raise ValueError("invalid quotient divisor")
    header = next(line for line in text.splitlines() if line.startswith("define "))
    argument = re.search(r"\(i64 noundef (%[\w.$-]+)", header)
    if not argument or "%proof." in text: raise ValueError("unsupported quotient-domain input")
    original = argument[1]
    # Proof signatures are scalar i64; reject nested attribute parentheses.
    end = header.index(")", argument.end())
    changed = header[:end] + ", i64 noundef %proof.r" + header[end:]
    changed = changed.replace(original, "%proof.q", 1)
    text = text.replace(header, changed, 1)
    qmax, rmax = divmod((1 << 64) - 1, divisor)
    preamble = f"""proof.entry:
  %proof.qok = icmp ule i64 %proof.q, {qmax}
  %proof.rok = icmp ult i64 %proof.r, {divisor}
  %proof.last = icmp ne i64 %proof.q, {qmax}
  %proof.tail = icmp ule i64 %proof.r, {rmax}
  %proof.tailok = or i1 %proof.last, %proof.tail
  %proof.bounds = and i1 %proof.qok, %proof.rok
  %proof.domain = and i1 %proof.bounds, %proof.tailok
  %proof.product = mul i64 %proof.q, {divisor}
  {original} = add i64 %proof.product, %proof.r
"""
    start = text.index(changed) + len(changed)
    entry = re.match(r"\n([\w.$-]+):", text[start:])
    if not entry: raise ValueError("quotient proof requires a named entry block")
    preamble += f"  br i1 %proof.domain, label %{entry[1]}, label %proof.outside\nproof.outside:\n  ret i64 0\n"
    text = text[:start] + "\n" + preamble + text[start:]
    for op, parameter in (("udiv", "%proof.q"), ("urem", "%proof.r")):
        pattern = r"(?m)^(\s*%[\w.$-]+ = )" + op + r" i64 " + re.escape(original) + ", " + str(divisor) + r"$"
        text = re.sub(pattern, lambda m: m[1] + f"add i64 {parameter}, 0", text)
    return text, dict(divisor=divisor, quotient_max=qmax, last_remainder_max=rmax,
                      theorem="x=q*d+r; 0<=r<d; q*d+r<=2^64-1; bijection with all uint64 inputs")
