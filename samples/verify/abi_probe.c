int sum_to(int n) {
    int s = 0;
    for (int i = 0; i < n; i++) s += i;
    return s;
}

double half(double x) {
    return x * 0.5;
}

int mix(int a, double x) {
    return a + (int)x;
}

double flip(double x, int a) {
    return x + a;
}

long widen(int a, long b) {
    return (long)a * b;
}
