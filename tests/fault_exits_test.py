"""Architectural faults as terminal outcomes (--fault-exits).

A division whose divisor may be zero faults on exactly those inputs. Recovery
keeps the fault as the program's behavior there; the interpreter reports it,
and the clean IR raises the same divide error (STATUS_INTEGER_DIVIDE_BY_ZERO)
while computing the quotient everywhere else. The fixture is never loaded or
run; a separate reference build supplies expected values.
"""
import argparse
import ctypes
from pathlib import Path
import random
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from check_block_semantics import GuestFault, Program
from lower_block_semantics import lower

MASK = (1 << 64) - 1
SOURCE = r"""
typedef unsigned long long u64;
typedef long long i64;
__declspec(dllexport) __attribute__((noinline)) u64 fault_divide(u64 a) {
    return (a >> 8) / (a & 0xff) + (a & 0xff);
}
// Divides by zero for a >= 0xC000...; overflows for INT64_MIN / -1.
__declspec(dllexport) __attribute__((noinline)) u64 fault_signed(u64 a) {
    return (u64)((i64)a / ((i64)(a >> 62) - 3));
}
"""
CHILD = r"""
import ctypes, sys
function = getattr(ctypes.CDLL(sys.argv[1]), sys.argv[2])
function.argtypes, function.restype = [ctypes.c_uint64, ctypes.c_void_p], ctypes.c_uint64
buffer = ctypes.create_string_buffer(4096)
function(int(sys.argv[3], 0), buffer)
"""
# Seeds that return, and seeds with the exception ctypes reports for them
# (each Windows code has its own message: the cause must be the original's).
CASES = {
    "fault_divide": (lambda rng: [1, MASK, 0x1234, 0xff] + [rng.getrandbits(64) | 1 for _ in range(200)],
                     {0x100: "integer divide by zero", MASK & ~0xff: "integer divide by zero"}),
    "fault_signed": (lambda rng: [1, 0x7fffffffffffffff, 0x8000000000000001] +
                     [rng.getrandbits(64) & 0xbfffffffffffffff for _ in range(200)],
                     {1 << 63: "integer overflow", 0xc000000000000000: "integer divide by zero"}),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vmcfg", required=True)
    parser.add_argument("--clang", required=True)
    parser.add_argument("--irclean", required=True)
    parser.add_argument("--work", required=True, type=Path)
    args = parser.parse_args()
    opt = Path(args.clang).parent / ("opt.exe" if sys.platform == "win32" else "opt")
    args.work.mkdir(parents=True, exist_ok=True)
    source = args.work / "fault.c"
    source.write_text(SOURCE)
    image, reference = args.work / "fault-x64.dll", args.work / "fault-reference.dll"
    flags = ["--target=x86_64-pc-windows-msvc", "-nostdlib", "-fuse-ld=lld", "-shared", "-Wl,-noentry"]
    subprocess.run([args.clang, "-O2", *flags, "-o", str(image), str(source)], check=True)
    subprocess.run([args.clang, "-O0", *flags, "-o", str(reference), str(source)], check=True)
    child = args.work / "child.py"
    child.write_text(CHILD)
    builtins = Path(args.clang).parent.parent / "lib" / "clang"
    runtime = sorted(builtins.glob("*/lib/windows/clang_rt.builtins-x86_64.lib"))
    cookie = args.work / "cookie.c"
    cookie.write_text("unsigned long long __security_cookie = 0x2b992ddfa232;\n"
                      "void __security_check_cookie(unsigned long long c) { if (c != __security_cookie) __builtin_trap(); }\n")
    rng = random.Random(23)
    for name, (make_seeds, faults) in CASES.items():
        expected_function = getattr(ctypes.CDLL(str(reference.resolve())), name)
        expected_function.argtypes, expected_function.restype = [ctypes.c_uint64], ctypes.c_uint64
        seeds = make_seeds(rng)
        expected = [expected_function(seed) for seed in seeds]
        prefix = args.work / name
        common = [args.vmcfg, str(image), name, str(prefix), "--memory-semantics", "--shared-expressions"]
        stopped = subprocess.run(common, capture_output=True, text=True)
        assert stopped.returncode != 0 and "fault" in stopped.stdout, stopped.stdout
        result = subprocess.run(common + ["--fault-exits"], capture_output=True, text=True)
        assert result.returncode == 0, result.stdout + result.stderr
        program = Program(str(prefix))
        assert [program.run(seed) for seed in seeds] == expected, name
        for seed in faults:
            try:
                program.run(seed)
                raise AssertionError(f"{name}({seed:#x}) must fault")
            except GuestFault as fault:
                assert str(fault) == "#DE", fault
        projected, contract = lower(program, "symbolic", True, "return", None)
        path = args.work / f"{name}.projected.ll"
        path.write_text(projected)
        folded, cleaned = args.work / f"{name}.o2.ll", args.work / f"{name}.clean.ll"
        subprocess.run([str(opt), "-passes=function(mem2reg),default<O2>", "-S", str(path), "-o", str(folded)], check=True)
        subprocess.run([args.irclean, str(folded), str(cleaned)], check=True, capture_output=True)
        library = args.work / f"{name}.dll"
        subprocess.run([args.clang, "-O1", "-shared", "-nostdlib", "-fuse-ld=lld", "-Wno-override-module",
                        f"-Wl,/noentry,/export:{name}", str(cleaned), str(cookie), *map(str, runtime[-1:]),
                        "-o", str(library)], check=True, capture_output=True, text=True)
        function = getattr(ctypes.CDLL(str(library.resolve())), name)
        function.argtypes, function.restype = [ctypes.c_uint64, ctypes.c_void_p], ctypes.c_uint64
        initial = ctypes.create_string_buffer(max(1, len(contract["initial_byte_addresses"])))
        assert [function(seed, initial) for seed in seeds] == expected, name
        # Each fault in a process of its own; ctypes names the exception code.
        for seed, message in faults.items():
            crashed = subprocess.run([sys.executable, "-I", str(child), str(library.resolve()), name, hex(seed)],
                                     capture_output=True, text=True)
            assert crashed.returncode != 0 and f"exception: {message}" in crashed.stderr, (name, hex(seed), crashed.stderr)
    print("fault exits: ok")


if __name__ == "__main__":
    main()
