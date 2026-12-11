int five(int a, int b, int c, int d, int e) {
    return a + b + c + d + e;
}

int seven(int a, int b, int c, int d, int e, int f, int g) {
    return a + b + c + d + e + f + g;
}

int local_only(int a) {
    int x = a + 1;
    int y = x * 2;
    return y;
}

int five_local(int a, int b, int c, int d, int e) {
    int x = a + b;
    return x + c + d + e;
}

int five_byte(int a, int b, int c, int d, unsigned char e) {
    return a + b + c + d + e;
}

int five_short(int a, int b, int c, int d, unsigned short e) {
    return a + b + c + d + e;
}

int leaf_local(int a) {
    volatile int slots[4];
    slots[0] = a;
    slots[1] = a + 1;
    slots[2] = a + 2;
    slots[3] = a + 3;
    return slots[0] + slots[1] + slots[2] + slots[3];
}

int leaf_branch(int a) {
    if (a & 1) {
        return a * 3 + 1;
    }
    return a * 5 - 2;
}
