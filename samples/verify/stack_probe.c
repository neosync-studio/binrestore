#if defined(_WIN32)
#define BR_EXPORT __declspec(dllexport)
#else
#define BR_EXPORT __attribute__((visibility("default")))
#endif
BR_EXPORT int five(int a, int b, int c, int d, int e) {
    return a + b + c + d + e;
}

BR_EXPORT int seven(int a, int b, int c, int d, int e, int f, int g) {
    return a + b + c + d + e + f + g;
}

BR_EXPORT int local_only(int a) {
    int x = a + 1;
    int y = x * 2;
    return y;
}

BR_EXPORT int five_local(int a, int b, int c, int d, int e) {
    int x = a + b;
    return x + c + d + e;
}

BR_EXPORT int five_byte(int a, int b, int c, int d, unsigned char e) {
    return a + b + c + d + e;
}

BR_EXPORT int five_short(int a, int b, int c, int d, unsigned short e) {
    return a + b + c + d + e;
}

BR_EXPORT int leaf_local(int a) {
    volatile int slots[4];
    slots[0] = a;
    slots[1] = a + 1;
    slots[2] = a + 2;
    slots[3] = a + 3;
    return slots[0] + slots[1] + slots[2] + slots[3];
}

BR_EXPORT int leaf_branch(int a) {
    if (a & 1) {
        return a * 3 + 1;
    }
    return a * 5 - 2;
}

BR_EXPORT double nine_double(double a, double b, double c, double d, double e,
                   double f, double g, double h, double i) {
    return a + b + c + d + e + f + g + h + i;
}

BR_EXPORT float nine_float(float a, float b, float c, float d, float e,
                 float f, float g, float h, float i) {
    return a + b + c + d + e + f + g + h + i;
}

BR_EXPORT double mixed7(int a, int b, int c, int d, int e, int f, double g) {
    return a + b + c + d + e + f + g;
}

BR_EXPORT double local_double(int a) {
    volatile double slots[3];
    slots[0] = a;
    slots[1] = a + 1;
    slots[2] = a + 2;
    return slots[0] + slots[1] + slots[2];
}
