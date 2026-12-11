#include <wchar.h>

__declspec(dllexport) int strings_demo(void) {
    const char *a = "hello from rdata";
    const wchar_t *b = L"wide hello";
    return (int)(a[0] + b[0]);
}

__declspec(dllexport) int mutable_demo(void) {
    static char buf[32] = "mutable global";
    return buf[0];
}
