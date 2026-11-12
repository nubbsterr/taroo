"""Thread environment end to end: gs-relative TEB reads and TLS variables.

Recovery resolves the TEB -> TLS array -> TLS block chain at synthetic
addresses; the lowering must read those bytes where the guest does, from gs:
and through this module's _tls_index, never as caller-supplied inputs. The
fixture is never loaded or run; the clean IR runs on this test's own thread.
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
typedef unsigned long long u64;
unsigned int _tls_index;  // loader-assigned; the fixture never runs
static __declspec(thread) u64 t_counter = 5;
unsigned __int64 __readgsqword(unsigned long);
#pragma intrinsic(__readgsqword)

// TEB self and stack bounds: the reads must stay reads of the real thread.
EXPORT NOINLINE u64 thread_stack(u64 a) {
    const u64 self = __readgsqword(0x30), base = __readgsqword(0x08);
    return (a ^ base) + (self & 0xfff);
}

// A TLS variable: the result is the thread's current value plus a.
EXPORT NOINLINE u64 thread_counter(u64 a) {
    const u64 before = t_counter;
    t_counter = before * 3 + a;
    return t_counter - before * 2;
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vmcfg", required=True)
    parser.add_argument("--clang", required=True)
    parser.add_argument("--irclean", required=True)
    parser.add_argument("--work", required=True, type=Path)
    args = parser.parse_args()
    opt = Path(args.clang).parent / ("opt.exe" if sys.platform == "win32" else "opt")
    args.work.mkdir(parents=True, exist_ok=True)
    (args.work / "thread.c").write_text(SOURCE)
    image = args.work / "thread-x64.dll"
    subprocess.run([args.clang, "--target=x86_64-pc-windows-msvc", "-O2", "-fno-builtin", "-nostdlib", "-fuse-ld=lld",
                    "-shared", "-Wl,-noentry", "-o", str(image), str(args.work / "thread.c")], check=True)
    rng = random.Random(5)
    seeds = [0, 1, MASK, 0x0123456789abcdef] + [rng.getrandbits(64) for _ in range(40)]
    kernel32 = ctypes.WinDLL("kernel32")
    low, high = ctypes.c_uint64(), ctypes.c_uint64()
    kernel32.GetCurrentThreadStackLimits(ctypes.byref(low), ctypes.byref(high))
    for name in ("thread_stack", "thread_counter"):
        prefix = args.work / name
        common = [args.vmcfg, str(image), name, str(prefix), "--memory-semantics", "--shared-expressions"]
        stopped = subprocess.run(common, capture_output=True, text=True)
        assert "a guest address the path does not determine" in stopped.stdout, stopped.stdout
        result = subprocess.run(common + ["--thread-environment"], capture_output=True, text=True)
        assert result.returncode == 0, result.stdout + result.stderr
        program = Program(str(prefix))
        environment = program.metadata["thread_environment"]
        teb, block = int(environment["teb"], 16), int(environment["tls_block"], 16)
        projected, contract = lower(program, "symbolic", True, "return", None)
        # No thread-environment byte may become a caller-supplied input.
        regions = [int(environment[k], 16) for k in ("teb", "tls_array", "tls_block")]
        size = int(environment["region_bytes"])
        assert not [at for at in contract["initial_byte_addresses"]
                    if any(base <= int(at, 16) < base + size for base in regions)], name
        path = args.work / f"{name}.projected.ll"
        path.write_text(projected)
        folded, cleaned = args.work / f"{name}.o2.ll", args.work / f"{name}.clean.ll"
        subprocess.run([str(opt), "-passes=function(mem2reg),default<O2>", "-S", str(path), "-o", str(folded)], check=True)
        subprocess.run([args.irclean, str(folded), str(cleaned)], check=True, capture_output=True)
        clean = cleaned.read_text()
        assert "addrspace(256)" in clean, name
        if name == "thread_stack":
            # The interpreter sees the TEB as memory: StackBase is an input.
            for seed in seeds[:8]:
                values = {teb + 8 + i: (high.value >> (8 * i)) & 255 for i in range(8)}
                assert program.run(seed, None, values) == (seed ^ high.value) & MASK, name
            library = args.work / f"{name}.dll"
            subprocess.run([args.clang, "-O1", "-shared", "-nostdlib", "-fuse-ld=lld", "-Wno-override-module",
                            f"-Wl,/noentry,/export:{name}", str(cleaned), "-o", str(library)],
                           check=True, capture_output=True, text=True)
            function = getattr(ctypes.CDLL(str(library.resolve())), name)
            function.argtypes, function.restype = [ctypes.c_uint64, ctypes.c_void_p], ctypes.c_uint64
            initial = ctypes.create_string_buffer(max(1, len(contract["initial_byte_addresses"])))
            executed = [function(seed, initial) for seed in seeds]
            assert executed == [(seed ^ high.value) & MASK for seed in seeds], (name, [hex(v) for v in executed[:4]])
        else:
            # The TLS variable is read through gs:[0x58][_tls_index].
            assert "@_tls_index" in clean and "inttoptr (i64 88 to ptr addrspace(256))" in clean, name
            read = sorted({int(info["address"], 16) for variants in program.blocks.values()
                           for _, outcomes in variants for _, _, guards, effects in outcomes
                           for expr in guards + [e for _, _, e in effects] for info in expr.inputs.values()
                           if "address" in info and block <= int(info["address"], 16) < block + size})
            assert read, name
            for seed in seeds[:8]:
                for current in (0, 5, 0xfedcba9876543210):
                    values = {read[0] + i: (current >> (8 * i)) & 255 for i in range(8)}
                    assert program.run(seed, None, values) == (current + seed) & MASK, name
    print("thread environment: ok")


if __name__ == "__main__":
    main()
