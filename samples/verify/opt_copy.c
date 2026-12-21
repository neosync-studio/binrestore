#if defined(_WIN32)
#define BR_EXPORT __declspec(dllexport)
#else
#define BR_EXPORT __attribute__((visibility("default")))
#endif

#include <stdint.h>

BR_EXPORT int copy_arg(int a) {
    int t = a;
    return t + 1;
}

BR_EXPORT int copy_chain(int a) {
    int t = a;
    int u = t;
    return u * 3;
}

BR_EXPORT int const_chain(int a) {
    int t = 5;
    int u = t;
    return u + a;
}

BR_EXPORT int twice_use(int a) {
    int t = 7;
    return t * a + t;
}

BR_EXPORT int keep_escape(int a) {
    int t = a;
    int *p = &t;
    return *p + 1;
}

BR_EXPORT int keep_two_writes(int a) {
    int t = a;
    t = t + 1;
    return t * 2;
}

BR_EXPORT int keep_branch(int a, int c) {
    int t = 9;
    if (c) {
        return t;
    }
    return a;
}

BR_EXPORT int keep_loop(int a) {
    int t = 0;
    int i;
    int n = a & 7;
    for (i = 0; i < n; i++) {
        t = t + i;
    }
    return t;
}

BR_EXPORT int keep_param(int a) {
    a = a + 1;
    return a * 2;
}
