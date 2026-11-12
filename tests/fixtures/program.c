// A small multi-function program for program-discovery tests: a dense switch
// (jump table), function pointers, a noreturn helper, recursion, tail calls
// and a callback table. Compiled per target by tests/CMakeLists.txt.
#if defined(_WIN32)
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif
#define NOINLINE __attribute__((noinline))
#define NORETURN __attribute__((noreturn))

volatile int program_sink;

NOINLINE NORETURN static void program_fail(int code) {
    program_sink = code;
    for (;;) program_sink++;
}

NOINLINE static int op_add(int a, int b) { return a + b; }
NOINLINE static int op_sub(int a, int b) { return a - b; }
NOINLINE static int op_mul(int a, int b) { return a * b; }
NOINLINE static int op_xor(int a, int b) { return a ^ b; }

// Reached only through the table.
int (*const program_ops[])(int, int) = {op_add, op_sub, op_mul, op_xor};

EXPORT NOINLINE int program_dispatch(int op, int a, int b) {
    switch (op) {
    case 0: return a + 1;
    case 1: return b * 3;
    case 2: return a ^ b;
    case 3: return a - b * 2;
    case 4: return (a << 2) | 1;
    case 5: return b / 7;
    case 6: return a % 11;
    case 7: return a & ~b;
    case 8: return program_ops[a & 3](a, b);
    default: return -1;
    }
}

NOINLINE static int program_fib(int n) { return n < 2 ? n : program_fib(n - 1) + program_fib(n - 2); }

EXPORT NOINLINE int program_checked(int x) {
    if (x < 0) program_fail(x);
    return program_fib(x & 15);
}

NOINLINE static int program_tail(int x) { return program_dispatch(x & 7, x, x + 1); }

// A string only reachable through an address reference.
EXPORT NOINLINE const char *program_banner(void) { return "taroo program fixture banner"; }

EXPORT NOINLINE int program_entry(int argc) {
    int total = 0;
    for (int i = 0; i < argc; ++i) total += program_tail(i) + program_checked(i);
    return total;
}
