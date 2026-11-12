// Pointer parameters and their field accesses (struct layout recovery),
// pointers forwarded to callees, and a pointer result the caller
// dereferences.
#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif

struct point {
    int x;
    int y;
    long long tag;
};

EXPORT __attribute__((noinline)) int ty_sum(const struct point *p) { return p->x + p->y; }
EXPORT __attribute__((noinline)) void ty_set(struct point *p, long long tag) {
    p->tag = tag;
    p->x = 0;
}
EXPORT __attribute__((noinline)) int ty_forward(struct point *p) { return ty_sum(p) * 2; }
EXPORT __attribute__((noinline)) struct point *ty_pick(struct point *a, struct point *b, int which) {
    return which ? a : b;
}
EXPORT __attribute__((noinline)) long long ty_use_pick(struct point *a, struct point *b) {
    return ty_pick(a, b, 1)->tag;
}
