__declspec(dllexport) int sparse_pick(int x) {
    switch (x) {
    case 0: return 3;
    case 100: return 17;
    case 200: return 29;
    default: return -1;
    }
}

__declspec(dllexport) int data_pick(int x) {
    static const int values[8] = {3, 1, 4, 1, 5, 9, 2, 6};
    return values[x & 7];
}
