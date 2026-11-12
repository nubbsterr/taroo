// x86-64 string instructions (REP prefixes) for lifting tests.
#if defined(_WIN32)
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif
#define NOINLINE __attribute__((noinline))

static const char strings_banner[] = "hello, taroo";
static char strings_buffer[32];

NOINLINE static void strings_copy(char *dst, const char *src, unsigned long n) {
    __asm__ volatile("rep movsb" : "+D"(dst), "+S"(src), "+c"(n) : : "memory");
}

NOINLINE static unsigned long strings_length(const char *s) {
    unsigned long n = ~0ul;
    __asm__ volatile("repne scasb" : "+D"(s), "+c"(n) : "a"(0) : "memory", "cc");
    return ~n - 1;
}

NOINLINE static void strings_fill(char *dst, char value, unsigned long n) {
    __asm__ volatile("rep stosb" : "+D"(dst), "+c"(n) : "a"(value) : "memory");
}

EXPORT NOINLINE unsigned long strings_banner_length(void) { return strings_length(strings_banner); }

// 't' (116) + 12, then 'z' * 3 filled at the front: 116 + 12 + 'z' = 250.
EXPORT NOINLINE int strings_check(void) {
    strings_copy(strings_buffer, strings_banner, sizeof strings_banner);
    int result = strings_buffer[7] + (int)strings_length(strings_buffer);
    strings_fill(strings_buffer, 'z', 3);
    return result + strings_buffer[2];
}
