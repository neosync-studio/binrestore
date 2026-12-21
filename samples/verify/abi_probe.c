#if defined(_WIN32)
#define BR_EXPORT __declspec(dllexport)
#else
#define BR_EXPORT __attribute__((visibility("default")))
#endif
BR_EXPORT int sum_to(int n) {
    int s = 0;
    for (int i = 0; i < n; i++) s += i;
    return s;
}

BR_EXPORT double half(double x) {
    return x * 0.5;
}

BR_EXPORT int mix(int a, double x) {
    return a + (int)x;
}

BR_EXPORT double flip(double x, int a) {
    return x + a;
}

BR_EXPORT long widen(int a, long b) {
    return (long)a * b;
}
