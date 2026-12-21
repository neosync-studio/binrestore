#if defined(_WIN32)
#define BR_EXPORT __declspec(dllexport)
#else
#define BR_EXPORT __attribute__((visibility("default")))
#endif

#include <stdio.h>

BR_EXPORT int say_hi(int x) {
    puts("hi from binrestore");
    return x * 3 + 1;
}
