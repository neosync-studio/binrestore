#if defined(_WIN32)
#define BR_EXPORT __declspec(dllexport)
#else
#define BR_EXPORT __attribute__((visibility("default")))
#endif

#include <wchar.h>

BR_EXPORT int strings_demo(void) {
    const char *a = "hello from rdata";
    const wchar_t *b = L"wide hello";
    return (int)(a[0] + b[0]);
}

BR_EXPORT int mutable_demo(void) {
    static char buf[32] = "mutable global";
    return buf[0];
}
