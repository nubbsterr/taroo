// C++ exceptions: catch handlers and cleanups reachable only through the
// unwind tables (FH3/FH4 funclets on Windows, LSDA landing pads on ELF).
#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif

struct Error { int value; };

extern "C" {
EXPORT volatile int cxx_cleanups;
}

struct Guard {
    ~Guard() { cxx_cleanups = cxx_cleanups + 1; }
};

extern "C" {
EXPORT __attribute__((noinline)) int cxx_thrower(int x) {
    if (x < 0) throw Error{x};
    return x * 2;
}

EXPORT __attribute__((noinline)) int cxx_catcher(int x) {
    try {
        return cxx_thrower(x);
    } catch (const Error &e) {
        return e.value + 100;
    } catch (...) {
        return -1;
    }
}

EXPORT __attribute__((noinline)) int cxx_cleanup(int x) {
    Guard g;
    return cxx_thrower(x) + 1;
}
}
