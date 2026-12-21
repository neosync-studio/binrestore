#if defined(_WIN32)
#define BR_EXPORT __declspec(dllexport)
#else
#define BR_EXPORT __attribute__((visibility("default")))
#endif

BR_EXPORT int offset_pick(int x) {
    switch (x) {
    case 10: return 11 + x;
    case 11: return 22 * x;
    case 12: return 33 ^ x;
    case 13: return 44 - x;
    case 14: return 55 | x;
    case 15: return 66 & x;
    case 16: return 77 + x * 3;
    case 17: return 88 * 2 + x;
    case 18: return 99 - x * 5;
    case 19: return 110 + x / 2;
    default: return -1;
    }
}
