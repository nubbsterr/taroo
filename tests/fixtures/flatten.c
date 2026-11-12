// Control-flow flattening and other common obfuscator tricks, written by
// hand so a stock clang builds them. Each flattened / obfuscated function
// has a plain twin computing the same thing; taroo's clean lift (LLVM's
// jump-threading + SCCP, plus bitwright MBA folding) should recover the
// same results, and ideally the same shape.

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif

volatile unsigned fl_seed = 0;

// ---- 1. control-flow flattening: a dispatcher loop over a state var ------
// Plain: sum of 0..n-1 = n*(n-1)/2.
EXPORT __attribute__((noinline)) unsigned cf_sum_plain(unsigned n) {
    unsigned acc = 0;
    for (unsigned i = 0; i < n; ++i) acc += i;
    return acc;
}
// Flattened: the same blocks behind a switch, next-state in a variable.
EXPORT __attribute__((noinline)) unsigned cf_sum_flat(unsigned n) {
    unsigned state = 0, i = 0, acc = 0;
    for (;;) {
        switch (state) {
        case 0: i = 0; acc = 0; state = 1; break;
        case 1: state = (i < n) ? 2 : 3; break;
        case 2: acc += i; ++i; state = 1; break;
        case 3: return acc;
        default: return 0;
        }
    }
}

// ---- 2. flattening with an opaque (data-dependent) state constant --------
// The dispatch constants are perturbed by fl_seed*(fl_seed+1) & 1 == 0, an
// opaque zero the optimizer must see through to recover the switch.
EXPORT __attribute__((noinline)) unsigned cf_branch_plain(unsigned a, unsigned b) {
    if (a > b) return a - b;
    return b - a;
}
EXPORT __attribute__((noinline)) unsigned cf_branch_flat(unsigned a, unsigned b) {
    unsigned z = (fl_seed * (fl_seed + 1u)) & 1u; // opaque 0
    unsigned state = 0 + z, r = 0;
    for (;;) {
        switch (state) {
        case 0: state = (a > b) ? 1 : 2; break;
        case 1: r = a - b; state = 3; break;
        case 2: r = b - a; state = 3; break;
        case 3: return r;
        default: return 0;
        }
    }
}

// ---- 3. bogus control flow: real code plus an unreachable clone ----------
EXPORT __attribute__((noinline)) unsigned cf_bogus(unsigned a, unsigned b) {
    unsigned x = fl_seed;
    if ((x * x - x) % 2u == 0u) // always true (x^2 - x is even)
        return a * b + 1u;      // real
    return a * b + 2u;          // bogus clone, never taken
}

// ---- 4. constant unfolding: a constant hidden behind MBA + a loop --------
// Returns 0x9e3779b9 (the golden-ratio constant), built so it is not an
// obvious literal.
EXPORT __attribute__((noinline)) unsigned cf_const(void) {
    unsigned k = fl_seed;
    // ((k ^ K) + 2*(k & K)) - k  ==  (k + K) - k  ==  K, for any k.
    return ((k ^ 0x9e3779b9u) + 2u * (k & 0x9e3779b9u)) - k;
}

// ---- 5. flattened multiply-accumulate over an array ----------------------
EXPORT __attribute__((noinline)) unsigned cf_poly_plain(unsigned x, unsigned n) {
    unsigned acc = 0;
    for (unsigned i = 0; i < (n & 7u); ++i) acc = acc * x + i;
    return acc;
}
EXPORT __attribute__((noinline)) unsigned cf_poly_flat(unsigned x, unsigned n) {
    unsigned state = 0, i = 0, acc = 0, m = n & 7u;
    for (;;) {
        switch (state) {
        case 0: i = 0; acc = 0; state = 1; break;
        case 1: state = (i < m) ? 2 : 3; break;
        // acc*x + i, with the multiply-add in MBA form for the add.
        case 2: acc = ((acc * x) ^ i) + 2u * ((acc * x) & i); ++i; state = 1; break;
        case 3: return acc;
        default: return 0;
        }
    }
}
