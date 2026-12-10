#include <stdint.h>

#ifdef _WIN32
#  define EXPORT __declspec(dllexport)
#else
#  define EXPORT
#endif

#pragma GCC diagnostic ignored "-Wunused-function"

EXPORT uint64_t c_add3(uint64_t a, uint64_t b, uint64_t c)
{
    return a + b * 3 - c;
}

EXPORT uint64_t c_muladd(uint64_t a, uint64_t b, uint64_t c)
{
    return (a * b) + (a << 3) - (c >> 2);
}

EXPORT uint64_t c_gcd(uint64_t a, uint64_t b)
{
    while (b != 0) {
        uint64_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}

EXPORT uint64_t c_popcount(uint64_t x)
{
    uint64_t n = 0;
    while (x != 0) {
        n += x & 1;
        x >>= 1;
    }
    return n;
}

EXPORT uint64_t c_switch(uint64_t x)
{
    switch (x & 7) {
    case 0: return 11;
    case 1: return 22;
    case 2: return 33;
    case 3: return 44;
    case 4: return 55;
    case 5: return 66;
    case 6: return 77;
    default: return 88;
    }
}

EXPORT uint64_t c_nested(uint64_t n, uint64_t m)
{
    uint64_t total = 0;
    for (uint64_t i = 0; i < (n & 15); i++) {
        if (i == 3) continue;
        for (uint64_t j = 0; j < (m & 7); j++) {
            if (j == 5) break;
            total += i * j + 1;
        }
        if (total > 200) break;
    }
    return total;
}

EXPORT int64_t c_signext(int64_t x)
{
    int8_t b = (int8_t)x;
    int16_t w = (int16_t)(x >> 8);
    int32_t d = (int32_t)(x >> 16);
    return (int64_t)b + (int64_t)w * 2 + (int64_t)d * 3;
}

EXPORT uint64_t c_rot(uint64_t x, uint64_t n)
{
    unsigned s = (unsigned)(n & 63);
    if (s == 0) return x;
    return (x << s) | (x >> (64 - s));
}

EXPORT uint64_t c_clamp(uint64_t x, uint64_t lo, uint64_t hi)
{
    if (x < lo) return lo;
    if (x > hi) return hi;
    return x;
}

EXPORT uint64_t c_bitrev8(uint64_t x)
{
    uint64_t r = 0;
    for (int i = 0; i < 8; i++) {
        r = (r << 1) | (x & 1);
        x >>= 1;
    }
    return r;
}

EXPORT uint64_t c_divmod(uint64_t a, uint64_t b)
{
    if (b == 0) return 0;
    return (a / b) ^ (a % b);
}

EXPORT uint64_t c_absdiff(int64_t a, int64_t b)
{
    int64_t d = a - b;
    return (uint64_t)(d < 0 ? -d : d);
}

EXPORT uint64_t c_imulhi(uint64_t a, uint64_t b)
{
    unsigned __int128 p = (unsigned __int128)a * (unsigned __int128)b;
    return (uint64_t)(p >> 64);
}

EXPORT uint8_t c_charret(uint64_t x)
{
    return (uint8_t)(x ^ (x >> 8));
}

EXPORT uint16_t c_shortret(uint64_t x)
{
    return (uint16_t)(x * 7);
}

EXPORT uint64_t c_do_while(uint64_t x)
{
    uint64_t n = 0;
    do {
        x = x / 3 + 1;
        n++;
    } while (x > 10);
    return n;
}

EXPORT uint64_t c_mixed_width(uint64_t x)
{
    uint32_t lo = (uint32_t)x;
    uint16_t mid = (uint16_t)(x >> 32);
    uint8_t hi = (uint8_t)(x >> 48);
    return (uint64_t)(lo * 3u + mid * 5u + hi * 7u);
}
