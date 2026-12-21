#if defined(_WIN32)
#define BR_EXPORT __declspec(dllexport)
#else
#define BR_EXPORT __attribute__((visibility("default")))
#endif

BR_EXPORT int sparse_pick(int x) {
    switch (x) {
    case 0: return 3;
    case 100: return 17;
    case 200: return 29;
    default: return -1;
    }
}

BR_EXPORT int data_pick(int x) {
    static const int values[8] = {3, 1, 4, 1, 5, 9, 2, 6};
    return values[x & 7];
}
