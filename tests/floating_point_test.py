"""Floating point end to end: SSE scalar arithmetic, comparisons and
conversions recovered as exact IEEE 754 expressions, checked by the
independent interpreter and executed as clean IR.

The fixture is never loaded or run; a separate reference build of the same
source (unoptimized, so its arithmetic is its own) supplies expected values.
"""
import argparse
import ctypes
from pathlib import Path
import random
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from check_block_semantics import Program
from lower_block_semantics import lower

MASK = (1 << 64) - 1
SOURCE = r"""
#define EXPORT __declspec(dllexport)
#define NOINLINE __attribute__((noinline))
typedef unsigned long long u64; typedef long long i64; typedef unsigned u32; typedef int i32;
int _fltused;
static u64 bits(double d) { u64 r; __builtin_memcpy(&r, &d, 8); return r; }

// Arithmetic, sqrt and both conversion directions, as integers in and out.
EXPORT NOINLINE u64 fp_arith(u64 a) {
    const double d = (double)(a >> 11) * 1e-3;
    const float f = (float)(i64)a * 0.25f;
    const double s = __builtin_sqrt(d) + d / 7.0 - (double)f;
    return bits(s) ^ (u64)(i64)(d * 0.5) ^ ((u64)(u32)(i32)f << 32);
}

// Ordered and unordered comparisons, including a NaN.
EXPORT NOINLINE u64 fp_compare(u64 a) {
    double v[3];
    __builtin_memcpy(&v[0], &a, 8);
    v[1] = (double)(i64)a;
    const u64 nan = 0x7ff8000000000001ull;
    __builtin_memcpy(&v[2], &nan, 8);
    u64 acc = 0;
    for (int i = 0; i < 3; ++i) {
        acc = acc * 7 + (v[i] > 0.0) + 2 * (v[i] < 0.0) + 4 * (v[i] == v[i]) + 8 * !(v[i] <= 0.0);
        if (v[i] == v[i] && v[i] < 1e18 && v[i] > -1e18) acc ^= (u64)(i64)v[i] & 0xffff;
    }
    return acc;
}

// float <-> double and float rounding.
EXPORT NOINLINE u64 fp_convert(u64 a) {
    const float f = (float)(double)(a & 0xffffffffffffull) * 3.0f;
    const double back = (double)f / 3.0;
    return bits(back) + (u64)(u32)(i32)(f * 1e-9f);
}
"""
EXPORTS = ("fp_arith", "fp_compare", "fp_convert")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vmcfg", required=True)
    parser.add_argument("--clang", required=True)
    parser.add_argument("--irclean", required=True)
    parser.add_argument("--work", required=True, type=Path)
    args = parser.parse_args()
    opt = Path(args.clang).parent / ("opt.exe" if sys.platform == "win32" else "opt")
    args.work.mkdir(parents=True, exist_ok=True)
    source = args.work / "fp.c"
    source.write_text(SOURCE)
    image, reference = args.work / "fp-x64.dll", args.work / "fp-reference.dll"
    common_flags = ["--target=x86_64-pc-windows-msvc", "-fno-builtin", "-fno-math-errno", "-nostdlib", "-fuse-ld=lld",
                    "-shared", "-Wl,-noentry"]
    subprocess.run([args.clang, "-O2", *common_flags, "-o", str(image), str(source)], check=True)
    subprocess.run([args.clang, "-O0", *common_flags, "-o", str(reference), str(source)], check=True)
    expected_library = ctypes.CDLL(str(reference.resolve()))
    rng = random.Random(17)
    seeds = [0, 1, MASK, 1 << 63, 0x7ff0000000000000, 0x3ff0000000000000, 0xfff8000000000000] + \
        [rng.getrandbits(64) for _ in range(300)]
    for name in EXPORTS:
        expected_function = getattr(expected_library, name)
        expected_function.argtypes, expected_function.restype = [ctypes.c_uint64], ctypes.c_uint64
        expected = [expected_function(seed) for seed in seeds]
        prefix = args.work / name
        result = subprocess.run([args.vmcfg, str(image), name, str(prefix), "--memory-semantics", "--shared-expressions"],
                                capture_output=True, text=True)
        assert result.returncode == 0, result.stdout + result.stderr
        program = Program(str(prefix))
        assert [program.run(seed) for seed in seeds] == expected, name
        projected, contract = lower(program, "symbolic", True, "return", None)
        path = args.work / f"{name}.projected.ll"
        path.write_text(projected)
        folded, cleaned = args.work / f"{name}.o2.ll", args.work / f"{name}.clean.ll"
        subprocess.run([str(opt), "-passes=function(mem2reg),default<O2>", "-S", str(path), "-o", str(folded)], check=True)
        subprocess.run([args.irclean, str(folded), str(cleaned)], check=True, capture_output=True)
        flt = args.work / "fltused.c"
        flt.write_text("int _fltused;\n")
        library = args.work / f"{name}.dll"
        subprocess.run([args.clang, "-O1", "-msse4.1", "-shared", "-nostdlib", "-fuse-ld=lld", "-Wno-override-module",
                        f"-Wl,/noentry,/export:{name}", str(cleaned), str(flt), "-o", str(library)],
                       check=True, capture_output=True, text=True)
        function = getattr(ctypes.CDLL(str(library.resolve())), name)
        function.argtypes, function.restype = [ctypes.c_uint64, ctypes.c_void_p], ctypes.c_uint64
        initial = ctypes.create_string_buffer(max(1, len(contract["initial_byte_addresses"])))
        executed = [function(seed, initial) for seed in seeds]
        assert executed == expected, (name, [(hex(s), hex(e), hex(x)) for s, e, x in zip(seeds, executed, expected) if e != x][:3])
    print("floating point: ok")


if __name__ == "__main__":
    main()
