"""External calls end to end: recovery under library contracts, the reference
interpreter, and lowering to clean IR that keeps every call as a call.

The fixture imports CRT functions from a stub import library; it is never
loaded or run. Without --external-calls each function stops at its import.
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
__declspec(dllimport) void *memset(void *, int, u64);
__declspec(dllimport) void *memcpy(void *, const void *, u64);
__declspec(dllimport) void *memmove(void *, const void *, u64);
__declspec(dllimport) int memcmp(const void *, const void *, u64);
__declspec(dllimport) u64 strlen(const char *);

EXPORT NOINLINE u64 extcalls_fill(u64 a) {
    volatile unsigned char buf[32];
    memset((void *)buf, (int)a, sizeof buf);
    return buf[3] + buf[31] * 7u + a;
}

EXPORT NOINLINE u64 extcalls_copy(u64 a) {
    u64 src[4] = {a, a * 3, a ^ 7, ~a}, dst[4];
    memcpy(dst, src, sizeof dst);
    const int same = memcmp(dst, src, sizeof dst) == 0;
    return dst[1] + dst[3] + same;
}

EXPORT NOINLINE u64 extcalls_overlap(u64 a) {
    unsigned char buf[16];
    for (int i = 0; i < 16; ++i) buf[i] = (unsigned char)(a >> (i & 7) * 8) + (unsigned char)i;
    memmove(buf + 2, buf, 12);  // overlapping: the source is read before any write
    u64 r = 0;
    for (int i = 0; i < 16; ++i) r = r * 31 + buf[i];
    return r;
}

__declspec(dllimport) void GetSystemInfo(void *);
__declspec(dllimport) int TlsSetValue(unsigned, void *);
__declspec(dllimport) void *TlsGetValue(unsigned);

// Opaque state calls: the outputs and results are the callee's.
EXPORT NOINLINE u64 extcalls_opaque(u64 a) {
    unsigned char info[48];
    GetSystemInfo(info);
    const unsigned page = *(volatile unsigned *)(info + 4);
    TlsSetValue(3, (void *)a);
    return (u64)TlsGetValue(3) + page;
}

static const char kText[] = "external";
EXPORT NOINLINE u64 extcalls_length(u64 a) { return strlen(kText) * a; }
"""
# Reference library for executing the lowered IR (the fixture's own imports
# are never resolved): plain byte loops, compiled without builtins.
LIBRARY = r"""
typedef unsigned long long u64;
void *memset(void *d, int c, u64 n) { unsigned char *p = d; while (n--) *p++ = (unsigned char)c; return d; }
void *memmove(void *d, const void *s, u64 n) {
    unsigned char *p = d; const unsigned char *q = s;
    if (p < q) while (n--) *p++ = *q++;
    else { p += n; q += n; while (n--) *--p = *--q; }
    return d;
}
void *memcpy(void *d, const void *s, u64 n) { return memmove(d, s, n); }
int memcmp(const void *a, const void *b, u64 n) {
    const unsigned char *p = a, *q = b;
    for (; n; --n, ++p, ++q) if (*p != *q) return *p < *q ? -1 : 1;
    return 0;
}
u64 strlen(const char *s) { u64 n = 0; while (s[n]) ++n; return n; }
static void *slots[8];
void GetSystemInfo(void *info) { unsigned char *p = info; for (int i = 0; i < 48; ++i) p[i] = 0; *(unsigned *)(p + 4) = 4096; }
int TlsSetValue(unsigned i, void *v) { slots[i & 7] = v; return 1; }
void *TlsGetValue(unsigned i) { return slots[i & 7]; }
"""
DEF = "LIBRARY VCRUNTIME140.dll\nEXPORTS\n    memset\n    memcpy\n    memmove\n    memcmp\n    strlen\n"
KERNEL32_DEF = "LIBRARY KERNEL32.dll\nEXPORTS\n    GetSystemInfo\n    TlsSetValue\n    TlsGetValue\n"


def overlap(a):
    buf = [((a >> ((i & 7) * 8)) + i) & 255 for i in range(16)]
    buf[2:14] = buf[0:12]
    r = 0
    for byte in buf: r = (r * 31 + byte) & MASK
    return r


EXPECTED = {
    "extcalls_fill": (lambda a: (8 * (a & 0xff) + a) & MASK, ["memset"]),
    "extcalls_copy": (lambda a: (2 * a) & MASK, ["memcpy", "memcmp"]),
    "extcalls_overlap": (overlap, ["memmove"]),
    "extcalls_length": (lambda a: (8 * a) & MASK, ["strlen"]),
    "extcalls_opaque": (lambda a: (a + 4096) & MASK, ["GetSystemInfo", "TlsSetValue", "TlsGetValue"]),
}
# The interpreter's validation answers for opaque calls: zeroed outputs, and
# TlsGetValue returns 0. Only the executed IR sees the reference library.
INTERPRETED = {"extcalls_opaque": lambda a: 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vmcfg", required=True)
    parser.add_argument("--clang", required=True)
    parser.add_argument("--irclean", required=True)
    parser.add_argument("--work", required=True, type=Path)
    args = parser.parse_args()
    tools = Path(args.clang).parent
    opt, lib = tools / ("opt.exe" if sys.platform == "win32" else "opt"), tools / "llvm-lib.exe"
    args.work.mkdir(parents=True, exist_ok=True)
    (args.work / "crtstub.def").write_text(DEF)
    (args.work / "extcalls.c").write_text(SOURCE)
    (args.work / "library.c").write_text(LIBRARY)
    subprocess.run([str(lib), f"/def:{args.work / 'crtstub.def'}", "/machine:x64",
                    f"/out:{args.work / 'crtstub.lib'}"], check=True, capture_output=True)
    (args.work / "kernel32stub.def").write_text(KERNEL32_DEF)
    subprocess.run([str(lib), f"/def:{args.work / 'kernel32stub.def'}", "/machine:x64",
                    f"/out:{args.work / 'kernel32stub.lib'}"], check=True, capture_output=True)
    image = args.work / "extcalls-x64.dll"
    subprocess.run([args.clang, "--target=x86_64-pc-windows-msvc", "-O2", "-fno-builtin", "-nostdlib", "-fuse-ld=lld",
                    "-shared", "-Wl,-noentry", "-o", str(image), str(args.work / "extcalls.c"),
                    str(args.work / "crtstub.lib"), str(args.work / "kernel32stub.lib")], check=True)
    rng = random.Random(11)
    seeds = [0, 1, 0xff, 0x100, MASK, 0x0123456789abcdef] + [rng.getrandbits(64) for _ in range(100)]
    for name, (expected, functions) in EXPECTED.items():
        prefix = args.work / name
        common = [args.vmcfg, str(image), name, str(prefix), "--memory-semantics", "--shared-expressions"]
        stopped = subprocess.run(common, capture_output=True, text=True)
        assert stopped.returncode != 0 and "import " in stopped.stdout, stopped.stdout
        result = subprocess.run(common + ["--external-calls"], capture_output=True, text=True)
        assert result.returncode == 0, result.stdout + result.stderr
        program = Program(str(prefix))
        assert program.call_events, name
        interpreted = INTERPRETED.get(name, expected)
        assert [program.run(seed) for seed in seeds] == [interpreted(seed) for seed in seeds], name
        checked, contract = lower(program, "scalars")
        projected, projected_contract = lower(program, "symbolic", True, "return", None)
        for label, text in (("checked", checked), ("projected", projected)):
            path = args.work / f"{name}.{label}.ll"
            path.write_text(text)
            subprocess.run([str(opt), "-passes=function(mem2reg),verify", "-disable-output", str(path)], check=True)
        folded, cleaned = args.work / f"{name}.o2.ll", args.work / f"{name}.clean.ll"
        subprocess.run([str(opt), "-passes=function(mem2reg),default<O2>", "-vectorize-loops=false",
                        "-vectorize-slp=false", "-S", str(args.work / f"{name}.projected.ll"), "-o", str(folded)], check=True)
        subprocess.run([args.irclean, str(folded), str(cleaned)], check=True, capture_output=True)
        clean = cleaned.read_text()
        # Execute the clean IR (our lowered code, never the fixture) against
        # the reference library: an unexecuted lowering can still be wrong.
        library = args.work / f"{name}.dll"
        subprocess.run([args.clang, "-O1", "-fno-builtin", "-shared", "-nostdlib", "-fuse-ld=lld", "-Wno-override-module",
                        f"-Wl,/noentry,/export:{name}", str(cleaned), str(args.work / "library.c"), "-o", str(library)],
                       check=True, capture_output=True, text=True)
        function = getattr(ctypes.CDLL(str(library.resolve())), name)
        function.argtypes, function.restype = [ctypes.c_uint64, ctypes.c_void_p], ctypes.c_uint64
        # Unknown entry bytes (uninitialized stack) read as zero here.
        initial = ctypes.create_string_buffer(max(1, len(projected_contract["initial_byte_addresses"])))
        executed = [function(seed, initial) for seed in seeds]
        assert executed == [expected(seed) for seed in seeds], (name, [hex(v) for v in executed[:4]])
        for function in functions:
            # Each call survives optimization as a call, not as inline stores.
            assert f"call " in clean and f"@{function}(" in clean, (name, function)
        assert "llvm.memset" not in clean and "llvm.memcpy" not in clean and "llvm.memmove" not in clean, name
    print("external calls: ok")


if __name__ == "__main__":
    main()
