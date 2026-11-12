// Strings and global variables in the clean IR: string literals (returned,
// measured, indexed), a constant lookup table, and mutable globals (a
// counter, a struct, an array) read and written across functions.
#if defined(_WIN32)
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif
#define NOINLINE __attribute__((noinline))

// A strlen the compiler cannot replace with a library call.
NOINLINE static int gl_len(const char *s) {
    int n = 0;
    while (s[n] != 0) {
        __asm__ volatile("" ::: "memory");
        ++n;
    }
    return n;
}

// ---- string literals ----
EXPORT NOINLINE const char *gl_greeting(void) { return "hello, globals"; }
EXPORT NOINLINE int gl_greeting_len(void) { return gl_len("hello, globals"); }
EXPORT NOINLINE int gl_greeting_char(int i) { return "hello, globals"[i & 7]; }

// ---- a constant table ----
static const int gl_primes[8] = {2, 3, 5, 7, 11, 13, 17, 19};
EXPORT NOINLINE int gl_prime(int i) { return gl_primes[i & 7]; }
EXPORT NOINLINE int gl_prime3(void) { return gl_primes[3]; }

// ---- mutable globals ----
int gl_counter;
struct gl_point {
    int x, y;
} gl_origin = {3, 4};
int gl_history[4];

EXPORT NOINLINE int gl_bump(int by) {
    gl_counter += by;
    gl_history[gl_counter & 3] = by;
    return gl_counter;
}
EXPORT NOINLINE int gl_dot(int a, int b) { return gl_origin.x * a + gl_origin.y * b; }
EXPORT NOINLINE void gl_move(int dx, int dy) {
    gl_origin.x += dx;
    gl_origin.y += dy;
}
EXPORT NOINLINE int gl_sequence(void) {
    gl_bump(2);
    gl_bump(5);
    gl_move(1, 1);
    return gl_counter * 100 + gl_dot(1, 1);
}
