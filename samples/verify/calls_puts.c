#include <stdio.h>

__declspec(dllexport) int say_hi(int x) {
    puts("hi from binrestore");
    return x * 3 + 1;
}
