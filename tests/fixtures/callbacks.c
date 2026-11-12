// Function pointers passed in registers: indirect calls and tail jumps whose
// targets are only known at run time (the dispatcher's job).
#if defined(_WIN32)
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif
#define NOINLINE __attribute__((noinline))

NOINLINE static int callbacks_twice(int x) { return 2 * x; }
NOINLINE static int callbacks_square(int x) { return x * x; }
NOINLINE static int callbacks_negate(int x) { return -x; }

// Tail jump through a register: jmp rdi / jmp rcx / br x0.
EXPORT NOINLINE int callbacks_apply(int (*f)(int), int x) { return f(x); }

// Indirect call through a register, then more work.
EXPORT NOINLINE int callbacks_apply_plus(int (*f)(int), int x) { return f(x) + 1; }

EXPORT NOINLINE int callbacks_run(int which, int x) {
    int (*volatile table[3])(int) = {callbacks_twice, callbacks_square, callbacks_negate};
    return callbacks_apply(table[which % 3], x) + callbacks_apply_plus(table[(which + 1) % 3], x);
}
