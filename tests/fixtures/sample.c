// Source for the loader test fixtures. Compiled per target by tests/CMakeLists.txt.
#if defined(_WIN32)
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif

#if !defined(_WIN32)
extern int ext_func(int);
extern int ext_data;
#endif

__attribute__((noinline)) static int helper(int x) { return x * 3; }
int sample_counter;
int (*sample_table[])(int) = {helper};

EXPORT int sample_add(int a, int b) { return a + b; }

EXPORT int sample_use_table(int i) { return sample_table[0](i); }

// Non-leaf: needs unwind info (.pdata on Windows ARM64).
EXPORT int sample_nonleaf(int x) { return helper(x) * helper(x + 1) + 1; }

#if !defined(_WIN32)
EXPORT int sample_calls_ext(int x) { return ext_func(x) + ext_data; }

// Calls out so the optimizer cannot evaluate it at compile time.
__attribute__((constructor)) static void sample_init(void) { sample_counter = ext_func(7); }
#endif
