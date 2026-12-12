#include <stdint.h>

__declspec(dllexport) int copy_arg(int a) {
    int t = a;
    return t + 1;
}

__declspec(dllexport) int copy_chain(int a) {
    int t = a;
    int u = t;
    return u * 3;
}

__declspec(dllexport) int const_chain(int a) {
    int t = 5;
    int u = t;
    return u + a;
}

__declspec(dllexport) int twice_use(int a) {
    int t = 7;
    return t * a + t;
}

__declspec(dllexport) int keep_escape(int a) {
    int t = a;
    int *p = &t;
    return *p + 1;
}

__declspec(dllexport) int keep_two_writes(int a) {
    int t = a;
    t = t + 1;
    return t * 2;
}

__declspec(dllexport) int keep_branch(int a, int c) {
    int t = 9;
    if (c) {
        return t;
    }
    return a;
}

__declspec(dllexport) int keep_loop(int a) {
    int t = 0;
    int i;
    int n = a & 7;
    for (i = 0; i < n; i++) {
        t = t + i;
    }
    return t;
}

__declspec(dllexport) int keep_param(int a) {
    a = a + 1;
    return a * 2;
}
