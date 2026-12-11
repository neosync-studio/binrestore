int g_read = 5;
int g_written = 3;

__declspec(dllexport) int read_global(void) {
    return g_read;
}

__declspec(dllexport) int write_global(int x) {
    g_written = x;
    return g_written;
}

__declspec(dllexport) int read_write_global(void) {
    g_written = g_written + 1;
    return g_written;
}
