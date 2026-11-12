// Stack parameters, variadic functions, and argument evidence at call
// sites (import prototypes).
#include <stdarg.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
int _fltused; // normally from the CRT
#else
#define EXPORT __attribute__((visibility("default")))
#endif

// Win64: e..h on the stack; SysV: g, h.
EXPORT __attribute__((noinline)) long long ar_many(long long a, long long b, long long c, long long d,
                                                   long long e, long long f, long long g, long long h) {
    return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * h;
}
EXPORT __attribute__((noinline)) long long ar_many_use(void) { return ar_many(1, 2, 3, 4, 5, 6, 7, 8) + 1; }

EXPORT __attribute__((noinline)) int ar_sum(int n, ...) {
    va_list ap;
    va_start(ap, n);
    int s = 0;
    for (int i = 0; i < n; ++i) s += va_arg(ap, int);
    va_end(ap);
    return s;
}
EXPORT __attribute__((noinline)) int ar_sum_use(void) { return ar_sum(3, 10, 20, 30) + 1; }
// Variadic arguments past the registers (Win64: on the stack from +0x28).
EXPORT __attribute__((noinline)) int ar_sum_use6(int x) { return ar_sum(6, x, 2, 3, 4, 5, 6); }

// Variadic doubles (Win64: in the integer register and, by convention, the
// vector one; va_arg reads the integer copy from the home area).
EXPORT __attribute__((noinline)) double ar_fsum(int n, ...) {
    va_list ap;
    va_start(ap, n);
    double s = 0;
    for (int i = 0; i < n; ++i) s += va_arg(ap, double);
    va_end(ap);
    return s;
}
EXPORT __attribute__((noinline)) double ar_fsum_use(double x) { return ar_fsum(5, x, 1.5, 2.5, 3.0, 4.0); }

#ifdef _WIN32
__declspec(dllimport) void __stdcall SetLastError(unsigned code);
__declspec(dllimport) void *__stdcall CreateFileW(const unsigned short *name, unsigned access, unsigned share,
                                                  void *security, unsigned disposition, unsigned flags,
                                                  void *tmpl);
__declspec(dllimport) int __stdcall CloseHandle(void *handle);

EXPORT int ar_open(const unsigned short *path) {
    void *h = CreateFileW(path, 0x80000000u, 1, 0, 3, 0x80, 0);
    if (h == (void *)-1) {
        SetLastError(5);
        return 0;
    }
    return CloseHandle(h) + 1;
}
#else
// An undefined variadic function: callers set al to the vector-argument count.
extern long ar_external(const char *format, ...);
EXPORT long ar_call_external(void) { return ar_external("x", 1, 2.5) + 1; }
#endif
