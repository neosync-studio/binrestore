#include <emmintrin.h>
#include <xmmintrin.h>

__declspec(dllexport) int scope_shadow_1(int x) {
    int out = 0;
    switch (x) {
    case 0: { int v = x + 3; v ^= 0x55; out = v; break; }
    case 1: { int v = x * 5; v -= 0x11; out = v; break; }
    case 2: { int v = x ^ 0x33; v += 7; out = v; break; }
    case 3: { int v = x - 9; v *= 3; out = v; break; }
    case 4: { int v = x + 0x44; v ^= v >> 3; out = v; break; }
    case 5: { int v = x * 0x11; v += 0x22; out = v; break; }
    default: out = -1; break;
    }
    return out;
}

__declspec(dllexport) int scope_shadow_2(int x) {
    int v = x + 1;
    int out = 0;
    switch (x) {
    case 0: { int v = x + 10; { int v = x * 2; out = v + 1; } break; }
    case 1: { int v = x - 10; { int v = x ^ 7; out = v - 1; } break; }
    case 2: { int v = x * 3; { int v = x + 0x30; out = v ^ 3; } break; }
    case 3: { int v = x ^ 0x12; { int v = x - 4; out = v * 5; } break; }
    case 4: { int v = x + 0x21; { int v = x * 7; out = v + 9; } break; }
    case 5: { int v = x - 0x19; { int v = x ^ 0x41; out = v - 11; } break; }
    default: out = v + 100; break;
    }
    return out;
}

__declspec(dllexport) int scope_shadow_3(int x) {
    int out = 0;
    switch (x) {
    case 0: { int t = x + 1; int v = t * 3; out = v ^ t; break; }
    case 1: { int t = x - 1; int v = t * 5; out = v + t; break; }
    case 2: { int t = x ^ 9; int v = t + 7; out = v - t; break; }
    case 3: { int t = x * 2; int v = t - 3; out = v * t; break; }
    case 4: { int t = x + 0x20; int v = t ^ 0x55; out = v + t; break; }
    case 5: { int t = x - 0x30; int v = t * 9; out = v ^ t; break; }
    default: out = 0; break;
    }
    return out;
}

__declspec(dllexport) int scope_shadow_4(int x) {
    int out = 0;
    switch (x) {
    case 0: { int v = 1; { int v = 2; { int v = x + 3; out = v * 5; } } break; }
    case 1: { int v = 4; { int v = 5; { int v = x - 6; out = v * 7; } } break; }
    case 2: { int v = 8; { int v = 9; { int v = x ^ 10; out = v + 11; } } break; }
    case 3: { int v = 12; { int v = 13; { int v = x * 14; out = v - 15; } } break; }
    case 4: { int v = 16; { int v = 17; { int v = x ^ 18; out = v + 19; } } break; }
    case 5: { int v = 20; { int v = 21; { int v = x - 22; out = v * 23; } } break; }
    default: out = -7; break;
    }
    return out;
}

__declspec(dllexport) int fallthrough_chain_1(int x) {
    int out = 0;
    switch (x) {
    case 0: out = x + 10;
    case 1: out += 20;
    case 2: out ^= 0x33; break;
    case 3: out = x * 3;
    case 4: out -= 7; break;
    case 5: out = 99; break;
    default: out = -1; break;
    }
    return out;
}

__declspec(dllexport) int fallthrough_chain_2(int x) {
    int out = 1;
    switch (x) {
    case 0: out += x;
    case 1: out *= 3;
    case 2: out ^= 0x0f;
    case 3: out -= 2;
    case 4: out += 0x40; break;
    case 5: out = x + 0x55; break;
    default: out = -3; break;
    }
    return out;
}

__declspec(dllexport) int fallthrough_default_1(int x) {
    int out = 0;
    switch (x) {
    case 0: out = x + 1;
    default: out += 0x10;
    case 2: out ^= 0x21; break;
    case 3: out = x - 3;
    case 4: out *= 5; break;
    case 5: out = 0x55; break;
    }
    return out;
}

__declspec(dllexport) int fallthrough_nested_1(int x) {
    int out = 0;
    switch (x) {
    case 0: { int t = x + 1; out = t; }
    case 1: { int t = x * 2; out += t; }
    case 2: { int t = x ^ 3; out -= t; break; }
    case 3: { int t = x + 4; out = t * 5; }
    case 4: { int t = x - 6; out ^= t; break; }
    case 5: out = 0x66; break;
    default: out = -1; break;
    }
    return out;
}

__declspec(dllexport) int fallthrough_chain_3(int x) {
    int out = 3;
    switch (x) {
    case 0: out += x * 2;
    case 1: out ^= x + 1;
    case 2: out -= x * 3;
    case 3: out += x ^ 4;
    case 4: out *= x + 5;
    case 5: out ^= 0x77; break;
    default: out = -9; break;
    }
    return out;
}

__declspec(dllexport) int mixed_return_1(int x) {
    int out = 0;
    switch (x) {
    case 0: return x + 11;
    case 1: out = x * 2; break;
    case 2: return x - 3;
    case 3: { int t = x ^ 0x55; out = t; break; }
    case 4: if (x & 1) return 44; else { out = 45; break; }
    case 5: out = 55; break;
    default: return -1;
    }
    return out + 100;
}

__declspec(dllexport) int mixed_return_2(int x) {
    int out = 1;
    switch (x) {
    case 0: out = x + 2;
    case 1: return out * 3;
    case 2: return x ^ 0x42;
    case 3: out = x - 4;
    case 4: return out + 5;
    case 5: out = 0x50; break;
    default: return -2;
    }
    return out;
}

__declspec(dllexport) int mixed_return_3(int x) {
    switch (x) {
    case 0: return 60;
    case 1: return 61;
    case 2: return 62;
    case 3: return 63;
    case 4: return 64;
    case 5: return 65;
    default: return -1;
    }
}

__declspec(dllexport) int mixed_return_4(int x) {
    int out = 0;
    switch (x) {
    case 0: goto done;
    case 1: return x + 10;
    case 2: out = x * 2; break;
    case 3: return x - 3;
    case 4: out = x ^ 4; break;
    case 5: return 55;
    default: out = -1; break;
    }
done:
    return out + 200;
}

__declspec(dllexport) int mixed_return_5(int x, int y) {
    int out = 0;
    switch (x) {
    case 0: switch (y) {
        case 0: return 1;
        case 1: return 2;
        case 2: return 3;
        case 3: return 4;
        case 4: return 5;
        case 5: return 6;
        default: return 7;
        }
    case 1: out = y + 10; break;
    case 2: return y - 2;
    case 3: out = y * 3; break;
    case 4: return y ^ 4;
    case 5: out = 55; break;
    default: out = -1; break;
    }
    return out;
}

__declspec(dllexport) int mixed_return_6(int x) {
    int out = 0;
    switch (x) {
    case 0: out = 1; goto done;
    case 1: out = 2; break;
    case 2: goto done;
    case 3: return 33;
    case 4: out = 4; break;
    case 5: return 55;
    default: out = -1; break;
    }
    out += 100;
done:
    return out + 300;
}

__declspec(dllexport) float float_case_1(int x, float y) {
    switch (x) {
    case 0: return y + 1.25f;
    case 1: return y * 2.5f;
    case 2: return y - 3.75f;
    case 3: return y / 4.0f;
    case 4: return y + 5.5f;
    case 5: return y * 6.25f;
    default: return -1.0f;
    }
}

__declspec(dllexport) double double_case_1(int x, double y) {
    switch (x) {
    case 0: return y + 1.5;
    case 1: return y * 2.25;
    case 2: return y - 3.125;
    case 3: return y / 4.5;
    case 4: return y + 5.75;
    case 5: return y * 6.5;
    default: return -1.0;
    }
}

__declspec(dllexport) int sse_case_1(int x, int y) {
    switch (x) {
    case 0: return _mm_cvtsi128_si32(_mm_add_epi32(_mm_set1_epi32(y), _mm_set1_epi32(1)));
    case 1: return _mm_cvtsi128_si32(_mm_sub_epi32(_mm_set1_epi32(y), _mm_set1_epi32(2)));
    case 2: return _mm_cvtsi128_si32(_mm_xor_si128(_mm_set1_epi32(y), _mm_set1_epi32(0x33)));
    case 3: return _mm_cvtsi128_si32(_mm_and_si128(_mm_set1_epi32(y), _mm_set1_epi32(0x0f)));
    case 4: return _mm_cvtsi128_si32(_mm_or_si128(_mm_set1_epi32(y), _mm_set1_epi32(0x40)));
    case 5: return _mm_cvtsi128_si32(_mm_mullo_epi16(_mm_set1_epi32(y), _mm_set1_epi32(3)));
    default: return -1;
    }
}

__declspec(dllexport) float float_case_2(int x, float y) {
    float out = 0.0f;
    switch (x) {
    case 0: { float t = y + 1.0f; out = t * 2.0f; break; }
    case 1: { float t = y - 1.0f; out = t / 2.0f; break; }
    case 2: { float t = y * 3.0f; out = t + 4.0f; break; }
    case 3: { float t = y / 4.0f; out = t - 5.0f; break; }
    case 4: { float t = y + 6.0f; out = t * 7.0f; break; }
    case 5: { float t = y - 8.0f; out = t / 9.0f; break; }
    default: out = -1.0f; break;
    }
    return out;
}

__declspec(dllexport) float sse_case_2(int x, float y) {
    switch (x) {
    case 0: return _mm_cvtss_f32(_mm_add_ps(_mm_set1_ps(y), _mm_set1_ps(1.5f)));
    case 1: return _mm_cvtss_f32(_mm_sub_ps(_mm_set1_ps(y), _mm_set1_ps(2.5f)));
    case 2: return _mm_cvtss_f32(_mm_mul_ps(_mm_set1_ps(y), _mm_set1_ps(3.5f)));
    case 3: return _mm_cvtss_f32(_mm_div_ps(_mm_set1_ps(y), _mm_set1_ps(4.5f)));
    case 4: return _mm_cvtss_f32(_mm_add_ps(_mm_set1_ps(y), _mm_set1_ps(5.5f)));
    case 5: return _mm_cvtss_f32(_mm_mul_ps(_mm_set1_ps(y), _mm_set1_ps(6.5f)));
    default: return -1.0f;
    }
}
