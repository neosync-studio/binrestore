__declspec(dllexport) int classify(int x) {
    if (x < 0) {
        return -1;
    }
    if (x == 0) {
        return 0;
    }
    return x > 10 ? 2 : 1;
}
