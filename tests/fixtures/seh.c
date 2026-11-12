// Structured exception handling (x64 PE): __except blocks reachable only
// through the scope table, a filter function and a __finally handler. The
// guarded loads are calls: clang only guards calls without -EHa.
__declspec(dllexport) volatile int seh_counter;

__declspec(noinline) int seh_load(int *p) { return *p; }

__declspec(noinline) static int seh_filter(unsigned code) {
    return code == 0xC0000005u ? 1 : 0; // EXCEPTION_EXECUTE_HANDLER / CONTINUE_SEARCH
}

__declspec(dllexport) int seh_guarded(int *p) {
    int r;
    __try {
        r = seh_load(p) + 1;
    } __except (seh_filter(_exception_code())) {
        r = -1;
    }
    return r;
}

__declspec(dllexport) int seh_always(int *p) {
    int r;
    __try {
        r = seh_load(p) * 3;
    } __except (1) {
        r = -7;
    }
    return r;
}

__declspec(dllexport) int seh_finally(int *p) {
    int r = 0;
    __try {
        r = seh_load(p);
    } __finally {
        seh_counter += 1;
    }
    return r;
}
