"""Source-oracle checks for small corpus recovery fixes.

Compiles and executes recovered checked and cleaned LLVM only. Never loads the
protected input DLL. These are differential checks, not ABI equivalence proofs.
"""
import argparse
import ctypes
import hashlib
import json
import math
from pathlib import Path
import random
import subprocess

from check_block_semantics import MASK, ROUNDS, Program, oracle as block_oracle

INITIAL_MEMORY_SEED = 0x6d656d6f7279


def oracle(name, a, b=0):
    if name != "VmcCfSwitchDense": return block_oracle(name, a, b)
    # Literal VmcControl.cpp180-257, including the default arm (residue63).
    # VmcCommon.cpp kVmcWords[7,13,31,47] are 32-bit unsigned constants.
    def rotl(value, count):
        value &= MASK
        return ((value << count) | (value >> (64 - count))) & MASK
    def mix(value):
        value &= MASK
        value = ((value ^ (value >> 30)) * 0xBF58476D1CE4E5B9) & MASK
        value = ((value ^ (value >> 27)) * 0x94D049BB133111EB) & MASK
        return value ^ (value >> 31)
    a &= MASK
    k, t = a & 63, a
    if k == 0: t += 3
    elif k == 1: t ^= 5
    elif k == 2: t *= 7
    elif k == 3: t -= 11
    elif k == 4: t = rotl(t, 3)
    elif k == 5: t ^= MASK
    elif k == 6: t += ROUNDS[0]
    elif k == 7: t ^= ROUNDS[1]
    elif k == 8: t >>= 3
    elif k == 9: t <<= 5
    elif k == 10: t = t * t + 1
    elif k == 11: t //= 3
    elif k == 12: t %= 97
    elif k == 13: t = rotl(t, 47)
    elif k == 14: t += t >> 32
    elif k == 15: t ^= t << 13
    elif k == 16: t |= 0xF0F0F0F0
    elif k == 17: t &= 0x0F0F0F0F
    elif k == 18: t += a * 3
    elif k == 19: t -= a // 5
    elif k == 20: t = mix(t)
    elif k == 21: t ^= a >> 7
    elif k == 22: t += ROUNDS[2]
    elif k == 23: t *= 0x100000001B3
    elif k == 24: t -= 0xDEADBEEF
    elif k == 25: t ^= 0xCAFEBABE
    elif k == 26: t = rotl(t, 41)
    elif k == 27: t += t >> 16
    elif k == 28: t ^= 0xAB1C5ED5
    elif k == 29: t += 0x80DEB1FE
    elif k == 30: t *= 31
    elif k == 31: t = t // 7 + 1
    elif k == 32: t %= 251
    elif k == 33: t ^= a * 5
    elif k == 34: t += ROUNDS[4]
    elif k == 35: t = rotl(t, 35)
    elif k == 36: t = (t ^ MASK) + 1
    elif k == 37: t ^= t >> 11
    elif k == 38: t += 0x1000003
    elif k == 39: t *= 0x45D9F3B
    elif k == 40: t -= ROUNDS[5]
    elif k == 41: t ^= ROUNDS[6]
    elif k == 42: t += a & 0xFFFF
    elif k == 43: t |= a << 8
    elif k == 44: t &= MASK ^ (a >> 4)
    elif k == 45: t = rotl(t ^ a, 19)
    elif k == 46: t += 12345
    elif k == 47: t *= 6789
    elif k == 48: t ^= 0x5555555555555555
    elif k == 49: t += 0xAAAAAAAAAAAAAAAA
    elif k == 50: t >>= 7
    elif k == 51: t <<= 11
    elif k == 52: t //= 13
    elif k == 53: t %= 17
    elif k == 54: t = mix(t + a)
    elif k == 55: t ^= (a + ROUNDS[7]) & MASK
    elif k == 56: t -= a >> 3
    elif k == 57: t += a << 2
    elif k == 58: t = t * 3 + a
    elif k == 59: t ^= a ^ MASK
    elif k == 60: t = rotl((t + a) & MASK, 59)
    elif k == 61: t += 0x14292967
    elif k == 62: t ^= 0x106AA070
    else: t += 0x9E3779B97F4A7C15
    return ((t & MASK) ^ (k << 56)) & MASK


def seed_buffers(functions, caller, registers, initial_memory=None):
    """Use guest addresses across differing packed buffer layouts."""
    for _, addresses, initial in functions:
        if initial_memory is not None:
            for at, slot in addresses.items(): initial[slot] = initial_memory[at]
        for reg, value in caller.items():
            at = int(registers[reg], 16)
            for byte in range(8):
                slot = addresses.get(at + byte)
                if slot is not None: initial[slot] = (value >> (byte * 8)) & 255


def fingerprint(path):
    return dict(path=str(path.resolve()), sha256=hashlib.sha256(path.read_bytes()).hexdigest())


def arguments(name, rng, count):
    edges = [0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 65, 255,
             4095, 4096, 4097, (1 << 32) - 1, 1 << 32, (1 << 63) - 1, 1 << 63, MASK]
    if name in ("VmcArithSimdRef", "VmcArithSimdSse2"):
        values = edges + [0xaaaaaaaaaaaaaaaa, 0x5555555555555555]
        for bit in range(64):
            values += [(1 << bit) - 1, 1 << bit, MASK ^ (1 << bit)]
        for constant in ROUNDS:
            values += [(boundary + delta) & MASK for boundary in (constant, -constant)
                       for delta in (-1, 0, 1)]
        # Invert the first rotation to put the next lane0 addition exactly
        # around zero, signed-bit and unsigned-wrap boundaries.
        for target in (0, 1, 1 << 63, MASK, (-ROUNDS[1]) & MASK,
                       ((1 << 63) - ROUNDS[1]) & MASK):
            for delta in (-1, 0, 1):
                rotated = (target + delta) & MASK
                before = ((rotated >> 13) | (rotated << 51)) & MASK
                values.append(before ^ 0x9E3779B97F4A7C15 ^ ROUNDS[4])
        # The source is unary; RDX must remain unrelated to its result.
        pairs = [(a, b) for a in dict.fromkeys(values) for b in (0, 1 << 63, MASK)]
    elif name == "VmcArithMbaChain":
        values = edges + [0xaaaaaaaaaaaaaaaa, 0x5555555555555555]
        pairs = [(a, b) for a in values for b in values]
        for bit in range(64):
            for a in ((1 << bit) - 1, 1 << bit, MASK ^ (1 << bit)):
                # Both arithmetic directions at carry/borrow boundaries and
                # disjoint, equal and complementary bit patterns.
                for b in (0, 1, MASK, a, a ^ MASK, (-a) & MASK):
                    pairs.extend(((a, b), (b, a)))
    elif name == "VmcArithCarryChain":
        values = edges + [0xaaaaaaaaaaaaaaaa, 0x5555555555555555, MASK // 3]
        values += [(boundary + delta) & MASK for boundary in (1 << 31, 1 << 32, 1 << 63, MASK // 3)
                   for delta in (-1, 0, 1)]
        pairs = [(a, b) for a in dict.fromkeys(values) for b in dict.fromkeys(values)]
        # Carry/borrow transitions at each low-limb bit position, and the
        # transformed upper limbs' bit32, bit63 and tripled-b wrap boundaries.
        for bit in range(64):
            for a in ((1 << bit) - 1, 1 << bit, ((1 << bit) + 1) & MASK, MASK ^ (1 << bit)):
                for b in (0, 1, 2, MASK, 1 << 32, 1 << 63, MASK // 3):
                    pairs.extend(((a, b), (b, a)))
                for b in (a, a ^ MASK, (-a) & MASK):
                    pairs += [(a, (b + delta) & MASK) for delta in (-1, 0, 1)]
    elif name == "VmcArithSaturating":
        values = edges + [0xaaaaaaaaaaaaaaaa, 0x5555555555555555]
        values += [(boundary + delta) & MASK for boundary in
                   (1 << 31, (1 << 32) - (1 << 31), 1 << 32, 1 << 63, MASK)
                   for delta in (-1, 0, 1)]
        pairs = [(a, b) for a in dict.fromkeys(values) for b in dict.fromkeys(values)]
        # Explicitly cross signed64 addition and subtraction boundaries.
        for a in dict.fromkeys(values):
            sa = a if a < (1 << 63) else a - (1 << 64)
            for boundary in (-(1 << 63), (1 << 63) - 1):
                for delta in (-1, 0, 1):
                    pairs.extend(((a, (boundary - sa + delta) & MASK),
                                  (a, (sa - boundary + delta) & MASK)))
        # Identical signed32 low halves under unrelated upper-bit patterns.
        lows = (0, 1, 0x7ffffffe, 0x7fffffff, 0x80000000, 0x80000001, 0xfffffffe, 0xffffffff)
        for high_a in (0, 1 << 32, 1 << 63, MASK & ~0xffffffff):
            for high_b in (0, 1 << 32, 1 << 63, MASK & ~0xffffffff):
                pairs += [(high_a | a, high_b | b) for a in lows for b in lows]
    elif name == "VmcArithMul128":
        boundaries = (1 << 31, 1 << 32, 1 << 63, MASK - 10, 0x5DEECE66D)
        values = edges + [(boundary + delta) & MASK for boundary in boundaries for delta in (-1, 0, 1)]
        values = list(dict.fromkeys(values))
        pairs = [(a, b) for a in values for b in values]
        # High/low product carries and every sign/bit position, in both operand orders.
        for bit in range(64):
            for a in ((1 << bit) - 1, 1 << bit, ((1 << bit) + 1) & MASK, MASK ^ (1 << bit)):
                for b in (0, 1, 2, 3, 1 << 32, (1 << 63) - 1, 1 << 63, MASK):
                    pairs.extend(((a, b), (b, a)))
    elif name == "VmcCfOpaquePredicate":
        values = edges + list(range(1024)) + [0xaaaaaaaaaaaaaaaa, 0x5555555555555555]
        for bit in range(64):
            values += [((1 << bit) + delta) & MASK for delta in range(-3, 4)]
            values += [(MASK ^ (1 << bit)) & MASK]
        # Square-wrap boundaries and their neighbours exercise both sides of
        # the source's allegedly constant remainder-three predicate.
        for quotient in range(1, 65):
            boundary = math.isqrt(quotient << 64)
            values += [(boundary + delta) & MASK for delta in range(-4, 5)]
        values += [(0x100000002 + delta) & MASK for delta in range(-8, 9)]
        pairs = [(a, b) for a in dict.fromkeys(values) for b in (0, 1 << 63, MASK)]
    elif name == "VmcCfSwitchSparse":
        keys = [1, 0x10, 0x100, 0x400, 0x999, 0x1234, 0x2000, 0x3141,
                0x4000, 0x5a5a, 0x7fff, 0x8000, 0xabcd, 0xc0de, 0xdead, 0xffff]
        residues = sorted({(key + delta) & 0xffff for key in keys for delta in (-1, 0, 1)})
        # Exact arm entries and their default neighbours across high-bit and
        # arithmetic wrap boundaries. RDX is unrelated to this unary source.
        boundaries = edges + ROUNDS + [MASK // 3, (1 << 32) - 1, (-ROUNDS[0]) & MASK]
        values = [(((boundary + delta) & MASK) & ~0xffff) | key
                  for boundary in boundaries for delta in (-65536, 0, 65536) for key in residues]
        values += [(1 << bit) | key for bit in range(16, 64) for key in residues]
        pairs = [(a, b) for a in dict.fromkeys(values) for b in (0, 1 << 63, MASK)]
    elif name == "VmcCfSwitchDense":
        values = list(range(256))
        # Every arm, including default63, around word/sign/unsigned-wrap and
        # source arithmetic constants; quotient/remainder boundaries too.
        boundaries = edges + ROUNDS + [0xDEADBEEF, 0xCAFEBABE, 0x1000003,
                                       MASK // 3, MASK // 7, MASK // 31]
        for boundary in boundaries:
            values += [(((boundary + delta) & MASK) & ~63) | residue
                       for delta in (-64, 0, 64) for residue in range(64)]
        for bit in range(6, 64):
            values += [(1 << bit) | residue for residue in range(64)]
            values += [(MASK ^ (1 << bit)) & ~63 | residue for residue in range(64)]
        # The original signature is unary. Vary the unrelated RDX value to
        # detect accidental dependencies in recovered register bookkeeping.
        pairs = [(a, b) for a in dict.fromkeys(values) for b in (0, 1 << 63, MASK)]
    elif name == "VmcCfSwitchFallthrough":
        values = list(range(256))
        # Every dispatch residue around unsigned add/multiply wrap and signed-bit crossings.
        for boundary in edges + [ROUNDS[0], (-ROUNDS[0]) & MASK, MASK // 3, (1 << 63) // 3]:
            values += [((boundary + delta) & MASK) & ~7 | residue
                       for delta in (-8, 0, 8) for residue in range(8)]
        values += [((1 << bit) | residue) for bit in range(3, 64) for residue in range(8)]
        values += [(MASK ^ (1 << bit)) & ~7 | residue for bit in range(3, 64) for residue in range(8)]
        pairs = [(a, 0) for a in values]
    elif name == "VmcArithBitScan":
        values = edges + list(range(256)) + [1 << bit for bit in range(64)]
        values += [MASK ^ (1 << bit) for bit in range(64)]
        # Isolate each 32-bit half and hit scan positions near every set bit.
        for bit in range(64):
            values += [((1 << bit) + delta) & MASK for delta in (-1, 0, 1)]
        values += [(word << shift) & MASK for word in (0, 1, 2, 0x80000000, 0xffffffff)
                   for shift in (0, 32)]
        pairs = [(a, 0) for a in values]
    elif name == "VmcCfTernaryCmov":
        half = 1 << 63
        values = list(edges)
        for boundary in (1 << 31, 1 << 32, half, ROUNDS[1], (half - ROUNDS[1]) & MASK):
            values += [(boundary + delta) & MASK for delta in (-1, 0, 1)]
        pairs = [(a, b) for a in values for b in values]
        differences = set(edges)
        # Odd differences pass through wrapped3*d+1; target each bit63/wrap crossing.
        for crossing in (half, 2 * half, 3 * half, 4 * half, 5 * half, 6 * half):
            differences.update(d for d in ((crossing - 1) // 3 + delta for delta in range(-3, 4))
                               if 0 <= d <= MASK)
        for anchor in (0, 1, half - 1, half, half + 1, MASK - 1, MASK):
            for difference in sorted(differences):
                for other in ((anchor + difference) & MASK, (anchor - difference) & MASK):
                    pairs.extend(((anchor, other), (other, anchor)))
    elif name == "VmcAsmFlags":
        # Addition carry, signed CMP overflow, parity/AF and each SAHF byte.
        values = set(edges + [0xaaaaaaaaaaaaaaaa, 0x5555555555555555])
        for bit in range(64):
            values.update(((1 << bit) + delta) & MASK for delta in (-1, 0, 1))
        flags_values = values | set(range(256))
        flag_rhs = (0, 1, 15, 16, 255, (1 << 63) - 1, 1 << 63, MASK)
        pairs = [(a, b) for a in sorted(values) for b in edges]
        # Invert the literal round's a+i / b^constant to exercise these helper
        # inputs in every round, including the final SBB borrow at MASK,SIGN.
        pairs += [((a - i) & MASK, b ^ ROUNDS[i]) for i in range(4)
                  for a in sorted(flags_values) for b in flag_rhs]
    elif name == "VmcAsmBits":
        # BT carry bits, the scans' lowest/highest positions, and every XLAT byte.
        values = edges + [1 << bit for bit in range(64)] + [MASK ^ (1 << bit) for bit in range(64)]
        values += [sum(((pattern >> i) & 1) << bit for i, bit in enumerate((5, 17, 33, 63)))
                   for pattern in range(16)]
        values += [upper | byte for upper in (0, 1 << 33, 1 << 63, MASK & ~255) for byte in range(256)]
        # Reverse BTC63 to target the value reaching BSF/BSR. BTR5 forbids bit5.
        values += [((1 << 33) | (1 << bit)) ^ (1 << 63) for bit in range(64) if bit != 5]
        # Apply the same boundaries to the fourth call's round-XOR input.
        values += [a ^ ROUNDS[2] for a in values]
        pairs = [(a, 0) for a in values]
    elif name == "VmcAsmDiv":
        # Align each round's dividend to signed, DIV32, and byte boundaries.
        numerators = [0, 1, 2, 6, 7, 8, 127, 128, 254, 255, 256,
                      (1 << 32) - 1, 1 << 32, (1 << 32) + 1,
                      (1 << 63) - 1, 1 << 63, (1 << 63) + 1, MASK]
        values = edges + [((x - round_value) & MASK) for round_value in ROUNDS[:4] for x in numerators]
        # Before SHR, cover sign clearing, DIV32 divisor truncation, and wrap.
        divisor_arguments = [0, 1, 2, 3, (1 << 33) - 2, (1 << 33) - 1, 1 << 33,
                             (1 << 63) - 1, 1 << 63, MASK]
        divisors = edges + [((b - i) & MASK) for i in range(4) for b in divisor_arguments]
        pairs = [(a, b) for a in dict.fromkeys(values) for b in dict.fromkeys(divisors)]
        # Every CL numerator for DIV8 in every round; check representative signs.
        pairs += [((byte - round_value) & MASK, b) for round_value in ROUNDS[:4]
                  for byte in range(256) for b in (0, 1, 1 << 63, MASK)]
    elif name == "VmcAsmMmxPacked":
        # Lane sign, saturation, carry, and wrap boundaries in every position.
        values = edges + [word * 0x0001000100010001 for word in
                          (0, 1, 127, 128, 255, 256, 32767, 32768, 65407, 65408, 65535)]
        values += [word << shift for shift in (0, 16, 32, 48)
                   for word in (1, 127, 128, 32767, 32768, 65408, 65535)]
        pairs = [(a, b) for a in values for b in values]
    elif name == "VmcArithRotate":
        pairs = [(a, b) for a in edges for b in [*range(256), 0xffffffff, 1 << 32, MASK]]
    elif name == "VmcCallDeepStack":
        values = edges + list(range(1024)) + [1 << bit for bit in range(64)]
        values += [MASK ^ (1 << bit) for bit in range(64)]
        pairs = [(a, 0) for a in values]
    elif name == "VmcLoopArgTrip":
        # Every bounded trip count, including ignored high argument bits.
        pairs = [(a, n | upper) for a in edges for n in range(256)
                 for upper in (0, 0xffffff00, 0xffffffff00000000)]
    elif name == "VmcLoopWhileData":
        pairs = [(upper | low, 0) for upper in (0, 0x123456789abcde00, MASK & ~255)
                 for low in range(256)]
    elif name == "VmcLoopClearLowestBit":
        values = edges + list(range(1024))
        values += [(1 << n) - 1 for n in range(65)]
        values += [(MASK << n) & MASK for n in range(65)]
        values += [1 << n for n in range(64)] + [MASK ^ (1 << n) for n in range(64)]
        pairs = [(a, 0) for a in values]
    elif name == "VmcCfShortCircuit":
        # Every relevant low-bit pattern, plus carry and wraparound boundaries.
        pairs = [(a, b) for a in range(512) for b in range(1024)]
        pairs += [(a, b) for a in edges for b in edges]
    elif name == "VmcMemPointerArith":
        values = edges + list(range(1024))
        values += [(1 << bit) | index for bit in range(5, 64) for index in range(32)]
        values += [(MASK ^ (1 << bit)) & ~31 | index for bit in range(5, 64) for index in range(32)]
        pairs = [(a, 0) for a in values]
    elif name in ("VmcCfSwitchStringHash", "VmcMemArrayOfStructs"):
        divisor = 6 if name == "VmcCfSwitchStringHash" else 5
        values = edges + list(range(1024))
        for boundary in [1 << bit for bit in range(64)] + [MASK]:
            values += [(boundary + delta) & MASK for delta in range(-6, 7)]
            values += [(boundary // divisor * divisor + delta) & MASK for delta in range(-6, 7)]
        pairs = [(a, 0) for a in values]
    elif name in ("VmcAlgoSpeck", "VmcAlgoXtea"):
        values = edges + list(range(256)) + [1 << bit for bit in range(64)]
        values += [MASK ^ (1 << bit) for bit in range(64)]
        pairs = [(a, 0) for a in values]
    elif name == "VmcMemAliasing":
        pairs = [(a, 0) for a in edges + list(range(256))]
    elif name == "VmcCfNestedIf":
        pairs = [(a, b) for a in range(128) for b in range(128)]
        pairs += [(a, b) for a in edges for b in edges]
    elif name == "VmcArithDivConstS":
        values = edges + [value & MASK for value in range(-1024, 1025)]
        for divisor in (3, 8, 7, -5, -9, 1000000):
            for multiple in (1, 2, 100, ((1 << 63) - 1) // abs(divisor)):
                for sign in (-1, 1):
                    values += [(sign * abs(divisor) * multiple + delta) & MASK for delta in (-1, 0, 1)]
        pairs = [(a, 0) for a in values]
    elif name == "VmcArithDivConstU":
        values = edges + list(range(1024))
        for divisor in (3, 7, 10, 255, 1000, 0x100000001):
            for multiple in (1, 2, 100, MASK // divisor):
                values += [(divisor * multiple + delta) & MASK for delta in (-1, 0, 1)]
        pairs = [(a, 0) for a in values]
    else:
        raise ValueError("no checked source oracle: " + name)
    return list(dict.fromkeys(pairs)) + [(rng.getrandbits(64), rng.getrandbits(64)) for _ in range(count)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--clang", required=True, type=Path)
    parser.add_argument("--llc", type=Path, help="use standalone LLVM code generation for large recovered modules")
    parser.add_argument("--opt", type=Path, help="run LLVM O2 before standalone code generation (requires --llc)")
    parser.add_argument("--builtins", type=Path, help="compiler runtime library providing stack probes, if required")
    parser.add_argument("--random", type=int, default=10000)
    parser.add_argument("--only", action="append", default=[])
    parser.add_argument("--dag-samples", type=int, default=512)
    parser.add_argument("--randomize-initial-memory", action="store_true",
                        help="give both LLVM forms and the DAG identical random unknown initial bytes")
    args = parser.parse_args()
    if args.opt and not args.llc: parser.error("--opt requires --llc")
    args.output.mkdir(parents=True, exist_ok=True)
    # A sweep can update its report while selected cases are being validated.
    # Keep the exact input we parsed, rather than fingerprinting a later version.
    report_bytes = args.report.read_bytes()
    report = json.loads(report_bytes)
    report_snapshot = args.output / "input-report.json"
    report_snapshot.write_bytes(report_bytes)
    input_report = dict(path=str(args.report.resolve()), sha256=hashlib.sha256(report_bytes).hexdigest())
    if args.randomize_initial_memory:
        # Preserve the sampling mode even if a contract or source check fails.
        (args.output / "initial-memory-mode.json").write_text(json.dumps(dict(
            mode="random_per_address_bytes", seed=hex(INITIAL_MEMORY_SEED),
            distribution="uniform8 per guest address per input pair; seed reset per case",
            input_report=input_report), indent=2))
    if args.random < 0 or args.dag_samples < 1: parser.error("invalid sample counts")
    if set(args.only) - {row["name"] for row in report["cases"]}: parser.error("unknown --only case")
    results = []
    for row in report["cases"]:
        if args.only and row["name"] not in args.only: continue
        assert row["return_candidate"], row["name"]
        name = row["name"]
        directory = Path(row["stages"]["recovery"]["log"]).parent
        program = Program(str(directory / "recovery"))
        functions, artifacts, libraries = [], [], []
        for label, ir, contract in (("checked", "checked-ssa.ll", "checked.ll.json"),
                                     ("clean", "return-clean.ll", "return-projected.ll.json")):
            output = args.output / (name + "-" + label + ".dll")
            command = [str(args.clang), "-O2", "-shared", "-nostdlib", "-fuse-ld=lld",
                       "-Wno-override-module", "-Wl,/noentry,/export:" + name,
                       str(directory / ir), "-o", str(output)]
            compilation = []
            if args.llc:
                obj = output.with_suffix(".obj")
                backend_input = directory / ir
                if args.opt:
                    optimized = output.with_suffix(".opt.ll")
                    optimize = [str(args.opt), "-passes=default<O2>", "-vectorize-loops=false",
                                "-vectorize-slp=false", "-S", str(backend_input), "-o", str(optimized)]
                    completed = subprocess.run(optimize, capture_output=True, text=True)
                    (args.output / (name + "-" + label + "-opt.log")).write_text(completed.stdout + completed.stderr)
                    completed.check_returncode()
                    compilation.append(optimize)
                    backend_input = optimized
                backend = [str(args.llc), "-O2", "-filetype=obj", str(backend_input), "-o", str(obj)]
                completed = subprocess.run(backend, capture_output=True, text=True)
                (args.output / (name + "-" + label + "-codegen.log")).write_text(completed.stdout + completed.stderr)
                completed.check_returncode()
                compilation.append(backend)
                command[command.index(str(directory / ir))] = str(obj)
            if args.builtins:
                command.append(str(args.builtins))
            completed = subprocess.run(command, capture_output=True, text=True)
            (args.output / (name + "-" + label + ".log")).write_text(completed.stdout + completed.stderr)
            completed.check_returncode()
            library = ctypes.CDLL(str(output.resolve()))
            libraries.append(library)
            function = getattr(library, name)
            function.argtypes, function.restype = [ctypes.c_uint64, ctypes.POINTER(ctypes.c_uint8)], ctypes.c_uint64
            metadata = json.loads((directory / contract).read_text())
            addresses = {int(at, 16): i for i, at in enumerate(metadata["initial_byte_addresses"])}
            initial = (ctypes.c_uint8 * len(addresses))()
            functions.append((function, addresses, initial))
            artifacts.append(dict(ir=fingerprint(directory / ir), contract=fingerprint(directory / contract),
                                  library=fingerprint(output), compilation=compilation + [command]))
        rng = random.Random(0x6c69676874)
        memory_rng = random.Random(INITIAL_MEMORY_SEED)
        unknown_addresses = sorted(set().union(*(addresses for _, addresses, _ in functions)))
        pairs = arguments(name, rng, args.random)
        dag_checks = 0
        # Spread DAG checks over boundary grids and random inputs. Both compiled
        # exports are checked on every pair, with randomized other caller GPRs.
        stride = max(1, len(pairs) // args.dag_samples)
        for index, (a, b) in enumerate(pairs):
            caller = {reg: rng.getrandbits(64) for reg in program.metadata["registers"] if reg not in ("rcx", "rsp")}
            caller["rdx"] = b
            initial_memory = ({at: memory_rng.getrandbits(8) for at in unknown_addresses}
                              if args.randomize_initial_memory else None)
            expected = oracle(name, a, b)
            if index % stride == 0:
                assert program.run(a, caller, initial_memory) == expected, (name, a, b, "DAG mismatch")
                dag_checks += 1
            seed_buffers(functions, caller, program.metadata["registers"], initial_memory)
            for function, addresses, initial in functions:
                actual = function(a, initial)
                assert actual == expected, (name, hex(a), hex(b), hex(actual), hex(expected))
        results.append(dict(name=name, input_pairs=len(pairs), checked_llvm_cases=len(pairs),
                            cleaned_llvm_cases=len(pairs), dag_cases=dag_checks, artifacts=artifacts,
                            unknown_initial_bytes=len(unknown_addresses)))
        print(f"{name}: {len(pairs)} input pairs matched both LLVM exports; {dag_checks} DAG checks", flush=True)
    output = dict(status="passed", scope="Sampled return-value agreement with source; no new ABI proof",
                  input_report=input_report, archived_input_report=fingerprint(report_snapshot),
                  oracle=fingerprint(Path(__file__).with_name("check_block_semantics.py")),
                  checker=fingerprint(Path(__file__)), compiler=fingerprint(args.clang), functions=results,
                  initial_memory_mode="random_per_address_bytes" if args.randomize_initial_memory else "zero",
                  initial_memory_seed=hex(INITIAL_MEMORY_SEED) if args.randomize_initial_memory else None)
    if any(row["name"] == "VmcCfSwitchDense" for row in report["cases"] if not args.only or row["name"] in args.only):
        output["dense_switch_oracle"] = fingerprint(Path(__file__))
    if args.llc: output["code_generator"] = fingerprint(args.llc)
    if args.opt: output["optimizer"] = fingerprint(args.opt)
    if args.builtins: output["compiler_runtime"] = fingerprint(args.builtins)
    (args.output / "validation.json").write_text(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
