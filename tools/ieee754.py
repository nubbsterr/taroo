"""Exact IEEE 754 binary arithmetic on interchange encodings, for the checker.

Independent of the host's floating point: values are exact rationals, and
every operation rounds once to the destination format under one of the five
rounding modes. The conventions follow bitwright's floating-point nodes: a NaN
result is the format's canonical quiet NaN (sign clear, top fraction bit set),
min/max are IEEE 754-2019 minimumNumber/maximumNumber, and conversions to
integers saturate with a NaN giving 0. A format is (eb, sb): eb exponent bits
and sb significand bits, the hidden bit included, so an encoding is eb + sb
bits wide.
"""
from fractions import Fraction
import math

RNE, RNA, RTP, RTN, RTZ = "rne", "rna", "rtp", "rtn", "rtz"


class Format:
    def __init__(self, eb, sb):
        self.eb, self.sb = eb, sb
        self.width = eb + sb
        self.bias = (1 << (eb - 1)) - 1
        self.fraction_bits = sb - 1
        self.max_exponent_field = (1 << eb) - 1

    def nan(self):
        return (self.max_exponent_field << self.fraction_bits) | (1 << (self.fraction_bits - 1))

    def infinity(self, negative):
        return (int(negative) << (self.width - 1)) | (self.max_exponent_field << self.fraction_bits)

    def zero(self, negative):
        return int(negative) << (self.width - 1)

    def decode(self, bits):
        """("nan",), ("inf", negative) or ("finite", negative, exact value)."""
        negative = bool(bits >> (self.width - 1) & 1)
        exponent = bits >> self.fraction_bits & self.max_exponent_field
        fraction = bits & ((1 << self.fraction_bits) - 1)
        if exponent == self.max_exponent_field:
            return ("nan",) if fraction else ("inf", negative)
        if exponent == 0: magnitude = Fraction(fraction, 1 << self.fraction_bits) * Fraction(2) ** (1 - self.bias)
        else: magnitude = Fraction((1 << self.fraction_bits) | fraction, 1 << self.fraction_bits) * Fraction(2) ** (exponent - self.bias)
        return ("finite", negative, -magnitude if negative else magnitude)

    def round(self, value, rm, negative_zero=False):
        """The encoding of the exact rational `value` rounded under `rm`. A zero
        result takes the sign `negative_zero` unless the value is nonzero."""
        if value == 0: return self.zero(negative_zero)
        negative = value < 0
        magnitude = -value if negative else value
        # Scale so the significand is an integer of sb bits: m * 2^e.
        exponent = magnitude.numerator.bit_length() - magnitude.denominator.bit_length()
        if Fraction(2) ** exponent > magnitude: exponent -= 1
        # The exponent of the least significant significand bit; subnormals
        # share the minimum one.
        lsb = max(exponent, 1 - self.bias) - self.fraction_bits
        scaled = magnitude / Fraction(2) ** lsb
        integer = scaled.numerator // scaled.denominator
        remainder = scaled - integer
        if remainder:
            up = {RNE: remainder > Fraction(1, 2) or (remainder == Fraction(1, 2) and integer & 1),
                  RNA: remainder >= Fraction(1, 2),
                  RTP: not negative, RTN: negative, RTZ: False}[rm]
            integer += int(up)
        if integer >> self.sb:  # carried into a new binade
            integer >>= 1
            lsb += 1
        biased = lsb + self.fraction_bits + self.bias
        if integer >> self.fraction_bits == 0:  # subnormal (or rounded to zero)
            if integer == 0: return self.zero(negative)
            return (int(negative) << (self.width - 1)) | integer
        if biased >= self.max_exponent_field:
            to_infinity = {RNE: True, RNA: True, RTP: not negative, RTN: negative, RTZ: False}[rm]
            if to_infinity: return self.infinity(negative)
            return (int(negative) << (self.width - 1)) | ((self.max_exponent_field - 1) << self.fraction_bits) | ((1 << self.fraction_bits) - 1)
        return (int(negative) << (self.width - 1)) | (biased << self.fraction_bits) | (integer & ((1 << self.fraction_bits) - 1))


def _sign_of_exact_zero_sum(a_negative, b_negative, rm):
    if a_negative == b_negative: return a_negative
    return rm == RTN


def add(f, a, b, rm):
    x, y = f.decode(a), f.decode(b)
    if x[0] == "nan" or y[0] == "nan": return f.nan()
    if x[0] == "inf" and y[0] == "inf":
        return f.infinity(x[1]) if x[1] == y[1] else f.nan()
    if x[0] == "inf": return f.infinity(x[1])
    if y[0] == "inf": return f.infinity(y[1])
    total = x[2] + y[2]
    if total == 0:
        if x[2] == 0 and y[2] == 0: return f.zero(_sign_of_exact_zero_sum(x[1], y[1], rm))
        return f.zero(rm == RTN)
    return f.round(total, rm)


def mul(f, a, b, rm):
    x, y = f.decode(a), f.decode(b)
    if x[0] == "nan" or y[0] == "nan": return f.nan()
    negative = x[1] != y[1]
    if x[0] == "inf" or y[0] == "inf":
        other = y if x[0] == "inf" else x
        if other[0] == "finite" and other[2] == 0: return f.nan()
        return f.infinity(negative)
    return f.round(x[2] * y[2], rm, negative)


def div(f, a, b, rm):
    x, y = f.decode(a), f.decode(b)
    if x[0] == "nan" or y[0] == "nan": return f.nan()
    negative = x[1] != y[1]
    if x[0] == "inf": return f.nan() if y[0] == "inf" else f.infinity(negative)
    if y[0] == "inf": return f.zero(negative)
    if y[2] == 0: return f.nan() if x[2] == 0 else f.infinity(negative)
    return f.round(x[2] / y[2], rm, negative)


def fma(f, a, b, c, rm):
    x, y, z = f.decode(a), f.decode(b), f.decode(c)
    if "nan" in (x[0], y[0], z[0]): return f.nan()
    negative = x[1] != y[1]
    if x[0] == "inf" or y[0] == "inf":
        other = y if x[0] == "inf" else x
        if other[0] == "finite" and other[2] == 0: return f.nan()
        if z[0] == "inf" and z[1] != negative: return f.nan()
        return f.infinity(negative)
    if z[0] == "inf": return f.infinity(z[1])
    product = x[2] * y[2]
    total = product + z[2]
    if total == 0:
        if product == 0 and z[2] == 0: return f.zero(_sign_of_exact_zero_sum(negative, z[1], rm))
        return f.zero(rm == RTN)
    return f.round(total, rm)


def _rounded_sqrt(f, value, rm):
    # Enough bits of the exact root that one more decides every rounding:
    # an exact remainder test distinguishes "exact" from "just above".
    scale = 2 * (f.sb + 4 + f.bias + f.fraction_bits)
    numerator = value.numerator * (1 << (2 * scale)) * value.denominator
    root = math.isqrt(numerator)
    exact = root * root == numerator
    candidate = Fraction(root, value.denominator * (1 << scale))
    if exact: return f.round(candidate, rm)
    # The true root lies strictly between candidate and the next step; an
    # epsilon far below the format's precision only breaks ties correctly.
    return f.round(candidate + Fraction(1, value.denominator * (1 << (scale + 1))), rm)


def sqrt(f, a, rm):
    x = f.decode(a)
    if x[0] == "nan": return f.nan()
    if x[0] == "inf": return f.nan() if x[1] else f.infinity(False)
    if x[2] == 0: return f.zero(x[1])
    if x[2] < 0: return f.nan()
    return _rounded_sqrt(f, x[2], rm)


def _round_integral(value, rm):
    floor = value.numerator // value.denominator
    rest = value - floor
    if rest == 0: return floor
    return {RNE: floor + (rest > Fraction(1, 2) or (rest == Fraction(1, 2) and floor & 1)),
            RNA: floor + (rest >= Fraction(1, 2)) if value > 0 else floor + (rest > Fraction(1, 2)),
            RTP: floor + 1, RTN: floor, RTZ: floor + 1 if value < 0 else floor}[rm]


def round_integral(f, a, rm):
    x = f.decode(a)
    if x[0] == "nan": return f.nan()
    if x[0] == "inf": return a
    return f.round(Fraction(_round_integral(x[2], rm)), RNE, x[1])


def remainder(f, a, b):
    x, y = f.decode(a), f.decode(b)
    if x[0] == "nan" or y[0] == "nan" or x[0] == "inf": return f.nan()
    if y[0] == "inf": return a
    if y[2] == 0: return f.nan()
    n = _round_integral(x[2] / y[2], RNE)
    return f.round(x[2] - n * y[2], RNE, x[1])


def _order_key(decoded):
    return decoded[2] if decoded[0] == "finite" else (math.inf if not decoded[1] else -math.inf)


def minmax(f, a, b, maximum):
    x, y = f.decode(a), f.decode(b)
    if x[0] == "nan": return f.nan() if y[0] == "nan" else b
    if y[0] == "nan": return a
    kx, ky = _order_key(x), _order_key(y)
    if kx == ky:  # -0 < +0
        if x[1] != y[1]: return (b if x[1] else a) if maximum else (a if x[1] else b)
        return a
    return (a if kx > ky else b) if maximum else (a if kx < ky else b)


def compare(f, a, b, relation):
    x, y = f.decode(a), f.decode(b)
    if x[0] == "nan" or y[0] == "nan": return 0
    kx, ky = _order_key(x), _order_key(y)
    return int({"eq": kx == ky, "lt": kx < ky, "le": kx <= ky}[relation])


def convert(f, to, a, rm):
    x = f.decode(a)
    if x[0] == "nan": return to.nan()
    if x[0] == "inf": return to.infinity(x[1])
    return to.round(x[2], rm, x[1])


def from_integer(f, value, width, signed, rm):
    if signed and value >> (width - 1) & 1: value -= 1 << width
    return f.round(Fraction(value), rm)


def to_integer(f, a, width, signed, rm):
    x = f.decode(a)
    low, high = (-(1 << (width - 1)), (1 << (width - 1)) - 1) if signed else (0, (1 << width) - 1)
    if x[0] == "nan": return 0
    if x[0] == "inf": value = low if x[1] else high
    else: value = min(max(_round_integral(x[2], rm), low), high)
    return value & ((1 << width) - 1)


def evaluate(node, args, widths):
    """One exported `fp.*` node on integer encodings."""
    op = node["op"]
    f = Format(*node["format"])
    rm = node.get("rounding", RNE)
    if op == "fp.add": return add(f, args[0], args[1], rm)
    if op == "fp.mul": return mul(f, args[0], args[1], rm)
    if op == "fp.div": return div(f, args[0], args[1], rm)
    if op == "fp.fma": return fma(f, args[0], args[1], args[2], rm)
    if op == "fp.sqrt": return sqrt(f, args[0], rm)
    if op == "fp.rem": return remainder(f, args[0], args[1])
    if op == "fp.round": return round_integral(f, args[0], rm)
    if op in ("fp.min", "fp.max"): return minmax(f, args[0], args[1], op == "fp.max")
    if op in ("fp.eq", "fp.lt", "fp.le"): return compare(f, args[0], args[1], op[3:])
    if op == "fp.convert": return convert(f, Format(*node["to"]), args[0], rm)
    if op in ("fp.from_sbv", "fp.from_ubv"): return from_integer(f, args[0], widths[0], op == "fp.from_sbv", rm)
    if op in ("fp.to_sbv", "fp.to_ubv"): return to_integer(f, args[0], node["width"], op == "fp.to_sbv", rm)
    raise AssertionError(f"unknown floating-point operation {op}")
