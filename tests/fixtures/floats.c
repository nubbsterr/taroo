// Floating-point arguments and results: signature recovery must see the
// vector argument registers (Win64: positional xmm0-3; SysV: xmm0-7).
#ifdef _WIN32
#define EXPORT __declspec(dllexport)
int _fltused; // normally from the CRT
#else
#define EXPORT __attribute__((visibility("default")))
#endif

EXPORT __attribute__((noinline)) double fl_scale(double x, int n) { return x * n; }
EXPORT __attribute__((noinline)) float fl_sum(float a, float b) { return a + b; }
EXPORT __attribute__((noinline)) double fl_mix(int a, double b, int c, double d) { return a * b + c * d; }
EXPORT __attribute__((noinline)) long long fl_trunc(double x) { return (long long)x * 3; }
EXPORT __attribute__((noinline)) double fl_forward(double x) { return fl_scale(x, 3) + 1.0; }

// Doubles live across a call: on Win64 the compiler keeps them in the
// callee-saved xmm6.. registers, saving and restoring their low 128 bits.
EXPORT __attribute__((noinline)) double fl_pressure(double a, double b, double c, double d) {
    double x1 = a * 1.5, x2 = b * 2.5, x3 = c * 3.5, x4 = d * 4.5;
    double x5 = a + b, x6 = c + d, x7 = a - d, x8 = b - c;
    double s = fl_scale(a + d, 2);
    return s + x1 * x5 + x2 * x6 + x3 * x7 + x4 * x8;
}
