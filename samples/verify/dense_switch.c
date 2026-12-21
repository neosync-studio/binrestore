#if defined(_WIN32)
#define BR_EXPORT __declspec(dllexport)
#else
#define BR_EXPORT __attribute__((visibility("default")))
#endif

BR_EXPORT int dense_pick(int x) {
    switch (x) {
    case 0: return 11 + x;
    case 1: return 22 * x;
    case 2: return 33 ^ x;
    case 3: return 44 - x;
    case 4: return 55 | x;
    case 5: return 66 & x;
    case 6: return 77 + x * 3;
    case 7: return 88 * 2 + x;
    case 8: return 99 - x * 5;
    case 9: return 110 + x / 2;
    default: return -1;
    }
}
