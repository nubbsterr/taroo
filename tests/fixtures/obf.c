// OLLVM-style obfuscation patterns, written by hand so the fixture builds
// with a stock clang: mixed boolean-arithmetic (MBA) rewrites of simple
// operators (the -sub pass), and opaque predicates over a global whose
// value the optimizer cannot see (the -bcf pass). taroo should recover the
// same results as the plain functions below, and its clean lift should fold
// the MBA and drop the dead bogus paths.

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif

// A global the compiler must treat as arbitrary (an opaque-predicate seed).
volatile unsigned ob_seed = 0;

// ---- plain reference functions ------------------------------------------
EXPORT __attribute__((noinline)) unsigned ob_add_plain(unsigned a, unsigned b) { return a + b; }
EXPORT __attribute__((noinline)) unsigned ob_sub_plain(unsigned a, unsigned b) { return a - b; }
EXPORT __attribute__((noinline)) unsigned ob_xor_plain(unsigned a, unsigned b) { return a ^ b; }
EXPORT __attribute__((noinline)) unsigned ob_and_plain(unsigned a, unsigned b) { return a & b; }

// ---- MBA-obfuscated equivalents (the identities OLLVM's -sub emits) ------
// a + b  =  (a ^ b) + 2*(a & b)
EXPORT __attribute__((noinline)) unsigned ob_add_mba(unsigned a, unsigned b) {
    return (a ^ b) + 2u * (a & b);
}
// a - b  =  (a ^ -b) + 2*(a & -b)
EXPORT __attribute__((noinline)) unsigned ob_sub_mba(unsigned a, unsigned b) {
    unsigned nb = -b;
    return (a ^ nb) + 2u * (a & nb);
}
// a ^ b  =  (a | b) - (a & b)
EXPORT __attribute__((noinline)) unsigned ob_xor_mba(unsigned a, unsigned b) {
    return (a | b) - (a & b);
}
// a & b  =  (a + b - (a | b))
EXPORT __attribute__((noinline)) unsigned ob_and_mba(unsigned a, unsigned b) {
    return (a + b) - (a | b);
}

// ---- opaque predicates (bogus control flow) -----------------------------
// x*(x+1) is always even, so (x*(x+1) & 1) == 0: the bogus branch is dead.
EXPORT __attribute__((noinline)) unsigned ob_opaque(unsigned a, unsigned b) {
    unsigned x = ob_seed;
    if (((x * (x + 1u)) & 1u) == 0u)
        return a + b;      // real
    return a * b + 0x1234; // bogus, unreachable
}

// 7*y*y - 1 is never divisible by 7, so it is never zero: predicate always true.
EXPORT __attribute__((noinline)) unsigned ob_opaque2(unsigned a, unsigned b) {
    unsigned y = ob_seed;
    if (7u * y * y + 1u != 0u || y == 0xdeadu)
        return a ^ b;      // real (the || guards against 7y^2+1 overflow to 0)
    return a - b;          // bogus
}

// A tiny flattened loop: an MBA-obfuscated accumulate.
EXPORT __attribute__((noinline)) unsigned ob_loop(unsigned a, unsigned n) {
    unsigned acc = 0;
    for (unsigned i = 0; i < (n & 0xff); ++i)
        acc = (acc ^ a) + 2u * (acc & a); // acc + a, MBA form
    return acc;
}
