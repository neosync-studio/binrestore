#if defined(_WIN32)
#define BR_EXPORT __declspec(dllexport)
#else
#define BR_EXPORT __attribute__((visibility("default")))
#endif

int g_read = 5;
int g_written = 3;

BR_EXPORT int read_global(void) {
    return g_read;
}

BR_EXPORT int write_global(int x) {
    g_written = x;
    return g_written;
}

BR_EXPORT int read_write_global(void) {
    g_written = g_written + 1;
    return g_written;
}
