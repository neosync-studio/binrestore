"""
binrestore.prelude
==================
The C prelude that makes emitted code compile.

Every lane-wise SSE instruction is printed as a call named after the instruction
(xmm0 = __v_cvtdq2pd(xmm1)) and every one-operand multiply exposes its high
half as __mulhi_u32(a, b). Those names do not exist in C, so a .c file on
its own is not compilable -- binrestore dec --out writes this header next to
the sources and each file includes it.

The helpers are plain C, no intrinsics, so the result compiles with GCC or
Clang. unsigned __int128 (vector registers) and __builtin_parity /
__builtin_bswap* are compiler extensions: MSVC cannot build this output and
binrestore says so in the README instead of pretending otherwise.
"""

PRELUDE_NAME = "binrestore_prelude.h"

PRELUDE = r"""/* binrestore_prelude.h -- helper definitions for code emitted by binrestore.
 *
 * Why this file exists
 * --------------------
 * binrestore models a 128-bit XMM register as one unsigned __int128 value. A
 * scalar SSE instruction reaches it through a pointer view
 * (*(double*)(&xmm0)), but a lane-wise instruction has no C expression, so it
 * is printed as a call named after the instruction itself:
 *
 *     xmm0 = __v_cvtdq2pd(xmm1);      // 2 x int32 -> 2 x double
 *     xmm0 = __v_psrlq(xmm0, 8);      // per-64-bit-lane shift
 *
 * mul/imul need the high half of the product as well, printed as
 *
 *     rdx = __mulhi_u32(rax, rcx);
 *
 * None of these exist in C. This header defines them, so the emitted sources
 * compile as they are:
 *
 *     binrestore dec module.dll --all --out out      # writes this header too
 *     gcc -c -I out -std=gnu11 out/fn_0001.c         # one file per function
 *
 * Conventions
 * -----------
 * - operand order is the instruction's own: __v_paddd(dst, src) is
 *   paddd dst, src, the return value is the new dst;
 * - lane layout is the instruction's: f[4]/d[4] for packed single,
 *   df[2]/qw[2] for packed double, b[16]/w[8]/d[4]/qw[2] for
 *   integer lanes;
 * - floating point is plain C arithmetic. x86 SSE and C both follow IEEE-754
 *   single/double, so results match; MXCSR rounding modes and exception masks
 *   are not modelled by binrestore and are not modelled here either;
 * - integer lanes wrap (unsigned arithmetic), which is what the instructions
 *   do.
 *
 * Requires GCC or Clang, C11 or later.
 */
#ifndef BINRESTORE_PRELUDE_H
#define BINRESTORE_PRELUDE_H

#include <stdint.h>

/* No <math.h> and no <string.h> on purpose. Both of them declare names that a
 * binary also exports (msvcrt's _atof_l, mingw's _HUGE, wcsnlen, ...), and
 * a real prototype turns the generated uint64_t call into a conflicting
 * declaration. Everything the emitted code calls is declared by the .c files
 * themselves as extern uint64_t name();; only the helpers below and the
 * compiler builtins keep a real signature.
 *
 * clang also knows the real prototype of strcspn, memcpy and friends and
 * checks the integer arguments the decompiler hands them, so that check is
 * silenced for this translation unit rather than for the whole program. */
#if defined(__clang__)
#  pragma clang diagnostic ignored "-Wint-conversion"
#endif

/* The rest of this block stays in force until the end of the translation unit
 * on purpose: every diagnostic it silences is triggered by the generated code
 * below the include, not by this header, so there is no pop here and a
 * caller who wants them back can push/pop around their own code.
 *
 * - unused-function: a .c that calls three helpers leaves sixty-nine unused;
 * - unused-label / unused-parameter / unused-but-set-variable: the register
 *   model keeps every slot it ever saw, so locals are written without being
 *   read and labels survive because a cross jump pointed at them -- mechanical
 *   output, not a defect worth reporting a thousand times per module;
 * - unused-but-set-parameter (clang only): the same slot can be bound to a
 *   parameter and then only ever assigned, because the analysis knows the
 *   caller passes a value there and never sees it read back. That is the same
 *   mechanical output as the line above, named differently by clang;
 * - deprecated-non-prototype / implicit-function-declaration (clang only):
 *   extern uint64_t name(); is the only honest prototype for a callee whose
 *   real parameter list is unknown, and C23 turned that spelling into an error.
 *   Compile the output as C11/C17 (-std=gnu11), not as C23;
 * - infinite-recursion (clang only): a stub that jumps back to its own entry
 *   becomes Beep(Beep(...)) in the output, which the compiler is right to
 *   flag and which the analysis cannot undo. */
#if defined(__GNUC__) || defined(__clang__)
#  pragma GCC diagnostic push
#  pragma GCC diagnostic ignored "-Wunused-function"
#  pragma GCC diagnostic ignored "-Wunused-label"
#  pragma GCC diagnostic ignored "-Wunused-parameter"
#  pragma GCC diagnostic ignored "-Wunused-but-set-variable"
#endif
#if defined(__clang__)
#  pragma clang diagnostic ignored "-Wunused-but-set-parameter"
#  pragma clang diagnostic ignored "-Wdeprecated-non-prototype"
#  pragma clang diagnostic ignored "-Wimplicit-function-declaration"
#  pragma clang diagnostic ignored "-Wnull-dereference"
#  pragma clang diagnostic ignored "-Winfinite-recursion"
#endif

typedef unsigned __int128 br_u128;
typedef unsigned char br_v16 __attribute__((vector_size(16)));
typedef struct { double x; double y; } br_sse2;
typedef struct { double x; uint64_t y; } br_sse_int;
static inline br_u128 br_v16_to_bits(br_v16 v)
{
    union { br_v16 v; br_u128 u; } x;
    x.v = v;
    return x.u;
}
static inline br_v16 br_v16_from_bits(br_u128 u)
{
    union { br_v16 v; br_u128 u; } x;
    x.u = u;
    return x.v;
}

/* 128-bit division without relying on the compiler runtime helpers
 * (__udivti3/__umodti3).  Emitted code can define those very helpers, and a
 * C-level u128 / u64 would lower back into a call to itself. */
static inline br_u128 br_udiv128(br_u128 n, br_u128 d)
{
    if (d == 0) return 0;
    br_u128 q = 0, r = 0;
    for (int i = 127; i >= 0; --i) {
        int carry = (int)(r >> 127);
        r = (r << 1) | ((n >> i) & 1);
        if (carry || r >= d) {
            r -= d;
            q |= (br_u128)1 << i;
        }
    }
    return q;
}

static inline br_u128 br_urem128(br_u128 n, br_u128 d)
{
    if (d == 0) return 0;
    br_u128 r = 0;
    for (int i = 127; i >= 0; --i) {
        int carry = (int)(r >> 127);
        r = (r << 1) | ((n >> i) & 1);
        if (carry || r >= d) r -= d;
    }
    return r;
}

static inline br_u128 br_sdiv128(br_u128 a, br_u128 b)
{
    int an = (int)(a >> 127), bn = (int)(b >> 127);
    br_u128 ua = an ? (br_u128)(0 - a) : a;
    br_u128 ub = bn ? (br_u128)(0 - b) : b;
    br_u128 q = br_udiv128(ua, ub);
    return (an ^ bn) ? (br_u128)(0 - q) : q;
}

static inline br_u128 br_srem128(br_u128 a, br_u128 b)
{
    int an = (int)(a >> 127), bn = (int)(b >> 127);
    br_u128 ua = an ? (br_u128)(0 - a) : a;
    br_u128 ub = bn ? (br_u128)(0 - b) : b;
    br_u128 r = br_urem128(ua, ub);
    return an ? (br_u128)(0 - r) : r;
}

/* An indirect call is printed as ((br_fn)(uintptr_t)rax)(a1, a2): the target
 * is an address the decompiler could only describe, never a typed pointer.
 * () leaves the parameter list unspecified, so any argument count compiles. */
typedef uint64_t (*br_fn)();
typedef double (*br_fn_f64)();
typedef float (*br_fn_f32)();
typedef long double (*br_fn_ld)();

/* A recovered function can return a pointer into its own frame
 * (lea rax, [rsp+0x10]). The value is faithful, but printing &v1 in a
 * return statement trips -Wreturn-stack-address, so the address is passed
 * through this helper: same pointer, no diagnostic. */
static __inline uintptr_t br_addr(const void *p)
{
    return (uintptr_t)p;
}

/* Byte-wise frame access. The synthetic br_frame array is a uint64_t slot
 * store, while recovered code reads and writes 1..16 bytes at arbitrary
 * offsets. Reinterpreting that array through pointer casts of other types is
 * a strict-aliasing and alignment violation; compilers at -O1 can drop or
 * reorder the stores. Copying through unsigned char keeps every access
 * defined and lets the compiler fold the fixed-width loops. */
static inline br_u128 br_frame_load(const void *p, unsigned n)
{
    const unsigned char *s = (const unsigned char *)p;
    br_u128 v = 0;
    for (unsigned i = 0; i < n && i < 16; ++i)
        v |= (br_u128)s[i] << (8 * i);
    return v;
}

static inline void br_frame_store(void *p, br_u128 v, unsigned n)
{
    unsigned char *d = (unsigned char *)p;
    for (unsigned i = 0; i < n && i < 16; ++i)
        d[i] = (unsigned char)(v >> (8 * i));
}

/* The original code divides by a constant zero (it traps at run time). A
 * literal x / 0 is a compile error under -Werror, so the zero is loaded
 * through a volatile local: still zero, still traps, still builds. */
static __inline int64_t br_zero(void)
{
    volatile int64_t z = 0;
    return z;
}

/* ------------------------------------------------------------------ *
 * 0.  instruction-set probes
 *
 * binrestore prints br_cpuid(eax, ecx), br_xgetbv(ecx) and
 * br_fastfail(code) where the binary tests CPU features. The MSVC spellings
 * of those intrinsics would clash with the ones clang declares for its own
 * __fastfail, hence the br_ prefix: the emitter owns these names.
 * side effect has to be faithful: the decompiler models the registers the
 * instructions write as fresh opaque values either way.
 * ------------------------------------------------------------------ */
static inline void br_fastfail(uint64_t code)
{
    (void)code;
    __builtin_trap();
}

#if defined(__x86_64__) || defined(__i386__)
static inline void br_cpuid(uint64_t leaf, uint64_t sub)
{
    uint32_t a, b, c, d;
    __asm__ volatile ("cpuid"
                      : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                      : "a"((uint32_t)leaf), "c"((uint32_t)sub));
    (void)a; (void)b; (void)c; (void)d;
}
#else
static inline void br_cpuid(uint64_t leaf, uint64_t sub)
{
    (void)leaf; (void)sub;
}
#endif

#if defined(__x86_64__) || defined(__i386__)
static inline void br_xgetbv(uint64_t index)
{
    uint32_t lo, hi;
    __asm__ volatile ("xgetbv" : "=a"(lo), "=d"(hi) : "c"((uint32_t)index));
    (void)lo; (void)hi;
}
#else
static inline void br_xgetbv(uint64_t index)
{
    (void)index;
}
#endif

typedef union {
    br_u128  q;
    uint8_t  b[16];
    int8_t   sb[16];
    uint16_t w[8];
    int16_t  sw[8];
    uint32_t d[4];
    int32_t  sd[4];
    uint64_t qw[2];
    int64_t  sqw[2];
    float    f[4];
    double   df[2];
} br_vec;

static inline double br_f64_bits(uint64_t bits)
{
    br_vec v;
    v.qw[0] = bits;
    v.qw[1] = 0;
    return v.df[0];
}

static inline float br_f32_bits(uint32_t bits)
{
    br_vec v;
    v.qw[0] = bits;
    v.qw[1] = 0;
    return v.f[0];
}

static inline uint32_t br_f32_to_bits(float v)
{
    br_vec x;
    x.qw[0] = 0;
    x.qw[1] = 0;
    x.f[0] = v;
    return x.d[0];
}

static inline uint64_t br_f64_to_bits(double v)
{
    br_vec x;
    x.qw[0] = 0;
    x.qw[1] = 0;
    x.df[0] = v;
    return x.qw[0];
}

/* sqrtsd and sqrtss.  A call to plain sqrt() would need <math.h> and a
 * live libm import; these wrappers keep the emitted C self-contained and give
 * the call the double/float return type its destination view expects. */
static inline double br_sqrt(double v)
{
    return __builtin_sqrt(v);
}

static inline float br_sqrtf(float v)
{
    return __builtin_sqrtf(v);
}

static inline long double br_f80_bits(uint64_t lo, uint16_t hi)
{
    union {
        long double ld;
        uint8_t b[16];
    } v;
    int i;
    for (i = 0; i < 8; ++i) v.b[i] = (uint8_t)(lo >> (i * 8));
    v.b[8] = (uint8_t)hi;
    v.b[9] = (uint8_t)(hi >> 8);
    for (i = 10; i < 16; ++i) v.b[i] = 0;
    return v.ld;
}

static inline br_u128 br_f80_to_bits(long double v)
{
    union {
        long double ld;
        uint8_t b[16];
    } x;
    br_u128 r = 0;
    int i;
    x.ld = v;
    for (i = 0; i < 10; ++i) r |= (br_u128)x.b[i] << (i * 8);
    return r;
}

static inline uint64_t br_f80_hi(long double v)
{
    return (uint64_t)(br_f80_to_bits(v) >> 64);
}
static inline uint64_t br_fxam_status(long double v)
{
    br_u128 bits = br_f80_to_bits(v);
    uint64_t lo = (uint64_t)bits;
    uint64_t hi = (uint64_t)(bits >> 64);
    int exp = (int)(hi & 0x7fffu);
    int intbit = (int)((lo >> 63) & 1u);
    uint64_t frac = lo & 0x7fffffffffffffffULL;
    uint64_t cls;
    if (exp == 0) {
        if (!intbit && frac == 0) cls = 0x4000u;       /* zero */
        else if (!intbit) cls = 0x4400u;              /* denormal */
        else cls = 0;                                 /* pseudo-denormal */
    } else if (exp == 0x7fff) {
        if (intbit && frac == 0) cls = 0x500u;        /* infinity */
        else if (!intbit && frac == 0) cls = 0;       /* pseudo-infinity */
        else if (intbit) cls = 0x100u;                /* NaN */
        else cls = 0;                                 /* pseudo-NaN */
    } else {
        cls = intbit ? 0x400u : 0;                    /* normal / unnormal */
    }
    if ((hi >> 15) & 1u) cls |= 0x200u;               /* C1 = sign */
    return cls;
}


static inline long double br_f80_set_lo_ptr(void *p, uint64_t lo)
{
    union {
        long double ld;
        uint8_t b[16];
    } v;
    const uint8_t *s = (const uint8_t *)p;
    int i;
    for (i = 0; i < 8; ++i) v.b[i] = (uint8_t)(lo >> (i * 8));
    v.b[8] = s[8];
    v.b[9] = s[9];
    for (i = 10; i < 16; ++i) v.b[i] = 0;
    return v.ld;
}

static inline long double br_f80_set_hi_ptr(void *p, uint64_t hi)
{
    union {
        long double ld;
        uint8_t b[16];
    } v;
    const uint8_t *s = (const uint8_t *)p;
    int i;
    for (i = 0; i < 8; ++i) v.b[i] = s[i];
    v.b[8] = (uint8_t)hi;
    v.b[9] = (uint8_t)(hi >> 8);
    for (i = 10; i < 16; ++i) v.b[i] = 0;
    return v.ld;
}

/* ------------------------------------------------------------------ *
 * 2.4  conversions
 *
 * Out-of-range values (and NaN) give the "integer indefinite" 0x80000000,
 * which is what CVTPS2DQ / CVTPD2DQ / CVTT* return. A plain C cast is
 * undefined behaviour there, and lrint silently saturates to LONG_MIN
 * instead, so the two range checks below are part of the semantics, not
 * decoration.
 * ------------------------------------------------------------------ */
static inline int32_t br_rnd_i32(double v)             /* nearest, ties to even */
{
    double r = __builtin_rint(v);
    if (!(r >= -2147483648.0 && r <= 2147483647.0)) return INT32_MIN;   /* NaN lands here */
    return (int32_t)r;
}

static inline int32_t br_trunc_i32(double v)
{
    if (!(v > -2147483649.0 && v < 2147483648.0)) return INT32_MIN;
    return (int32_t)v;
}

static inline br_u128 __v_cvtdq2pd(br_u128 a)          /* 2 x int32 -> 2 x double */
{
    br_vec x = {.q = a}, r = {.q = 0};
    r.df[0] = (double)x.sd[0];
    r.df[1] = (double)x.sd[1];
    return r.q;
}

static inline br_u128 __v_cvtdq2ps(br_u128 a)          /* 4 x int32 -> 4 x float */
{
    br_vec x = {.q = a}, r;
    for (int i = 0; i < 4; ++i) r.f[i] = (float)x.sd[i];
    return r.q;
}

static inline br_u128 __v_cvtpd2dq(br_u128 a)          /* 2 x double -> 2 x int32, round */
{
    br_vec x = {.q = a}, r = {.q = 0};
    r.sd[0] = br_rnd_i32(x.df[0]);
    r.sd[1] = br_rnd_i32(x.df[1]);
    return r.q;
}

static inline br_u128 __v_cvttpd2dq(br_u128 a)         /* 2 x double -> 2 x int32, truncate */
{
    br_vec x = {.q = a}, r = {.q = 0};
    r.sd[0] = br_trunc_i32(x.df[0]);
    r.sd[1] = br_trunc_i32(x.df[1]);
    return r.q;
}

static inline br_u128 __v_cvtps2dq(br_u128 a)          /* 4 x float -> 4 x int32, round */
{
    br_vec x = {.q = a}, r;
    for (int i = 0; i < 4; ++i) r.sd[i] = br_rnd_i32((double)x.f[i]);
    return r.q;
}

static inline br_u128 __v_cvttps2dq(br_u128 a)         /* 4 x float -> 4 x int32, truncate */
{
    br_vec x = {.q = a}, r;
    for (int i = 0; i < 4; ++i) r.sd[i] = br_trunc_i32((double)x.f[i]);
    return r.q;
}

static inline br_u128 __v_cvtpd2ps(br_u128 a)          /* 2 x double -> 2 x float */
{
    br_vec x = {.q = a}, r = {.q = 0};
    r.f[0] = (float)x.df[0];
    r.f[1] = (float)x.df[1];
    return r.q;
}

static inline br_u128 __v_cvtps2pd(br_u128 a)          /* 2 x float -> 2 x double */
{
    br_vec x = {.q = a}, r = {.q = 0};
    r.df[0] = (double)x.f[0];
    r.df[1] = (double)x.f[1];
    return r.q;
}

static inline br_u128 __v_cvtqq2pd(br_u128 a)          /* 2 x int64 -> 2 x double */
{
    br_vec x = {.q = a}, r = {.q = 0};
    r.df[0] = (double)x.sqw[0];
    r.df[1] = (double)x.sqw[1];
    return r.q;
}

static inline br_u128 __v_cvtqq2ps(br_u128 a)          /* 2 x int64 -> 2 x float */
{
    br_vec x = {.q = a}, r = {.q = 0};
    r.f[0] = (float)x.sqw[0];
    r.f[1] = (float)x.sqw[1];
    return r.q;
}

/* ------------------------------------------------------------------ *
 * 2.5  shifts, per lane
 * ------------------------------------------------------------------ */
static inline br_u128 __v_psrlq(br_u128 a, uint64_t n)
{
    br_vec x = {.q = a};
    for (int i = 0; i < 2; ++i) x.qw[i] = (n >= 64) ? 0 : (x.qw[i] >> n);
    return x.q;
}

static inline br_u128 __v_psllq(br_u128 a, uint64_t n)
{
    br_vec x = {.q = a};
    for (int i = 0; i < 2; ++i) x.qw[i] = (n >= 64) ? 0 : (x.qw[i] << n);
    return x.q;
}

static inline br_u128 __v_psrld(br_u128 a, uint64_t n)
{
    br_vec x = {.q = a};
    for (int i = 0; i < 4; ++i) x.d[i] = (n >= 32) ? 0 : (x.d[i] >> n);
    return x.q;
}

static inline br_u128 __v_pslld(br_u128 a, uint64_t n)
{
    br_vec x = {.q = a};
    for (int i = 0; i < 4; ++i) x.d[i] = (n >= 32) ? 0 : (x.d[i] << n);
    return x.q;
}

static inline br_u128 __v_psrlw(br_u128 a, uint64_t n)
{
    br_vec x = {.q = a};
    for (int i = 0; i < 8; ++i) x.w[i] = (n >= 16) ? 0 : (x.w[i] >> n);
    return x.q;
}

static inline br_u128 __v_psllw(br_u128 a, uint64_t n)
{
    br_vec x = {.q = a};
    for (int i = 0; i < 8; ++i) x.w[i] = (n >= 16) ? 0 : (x.w[i] << n);
    return x.q;
}

static inline br_u128 __v_psraw(br_u128 a, uint64_t n)      /* arithmetic: keeps the sign */
{
    br_vec x = {.q = a};
    for (int i = 0; i < 8; ++i) {
        int16_t v = x.sw[i];
        x.sw[i] = (n >= 16) ? (int16_t)(v < 0 ? -1 : 0) : (int16_t)(v >> n);
    }
    return x.q;
}

static inline br_u128 __v_psrad(br_u128 a, uint64_t n)
{
    br_vec x = {.q = a};
    for (int i = 0; i < 4; ++i) {
        int32_t v = x.sd[i];
        x.sd[i] = (n >= 32) ? (v < 0 ? -1 : 0) : (v >> n);
    }
    return x.q;
}

static inline br_u128 __v_psrldq(br_u128 a, int n)     /* whole register, bytes */
{
    br_vec x = {.q = a}, r = {.q = 0};
    if (n < 16) for (int i = 0; i + n < 16; ++i) r.b[i] = x.b[i + n];
    return r.q;
}

static inline br_u128 __v_pslldq(br_u128 a, int n)
{
    br_vec x = {.q = a}, r = {.q = 0};
    if (n < 16) for (int i = 0; i + n < 16; ++i) r.b[i + n] = x.b[i];
    return r.q;
}

/* ------------------------------------------------------------------ *
 * 2.6  packed single / double arithmetic
 * ------------------------------------------------------------------ */
static inline br_u128 __v_addps(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 4; ++i) x.f[i] = x.f[i] + y.f[i];
    return x.q;
}

static inline br_u128 __v_addpd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 2; ++i) x.df[i] = x.df[i] + y.df[i];
    return x.q;
}

static inline br_u128 __v_subps(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 4; ++i) x.f[i] = x.f[i] - y.f[i];
    return x.q;
}

static inline br_u128 __v_subpd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 2; ++i) x.df[i] = x.df[i] - y.df[i];
    return x.q;
}

static inline br_u128 __v_mulps(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 4; ++i) x.f[i] = x.f[i] * y.f[i];
    return x.q;
}

static inline br_u128 __v_mulpd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 2; ++i) x.df[i] = x.df[i] * y.df[i];
    return x.q;
}

static inline br_u128 __v_divps(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 4; ++i) x.f[i] = x.f[i] / y.f[i];
    return x.q;
}

static inline br_u128 __v_divpd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 2; ++i) x.df[i] = x.df[i] / y.df[i];
    return x.q;
}

/* MIN(SRC1, SRC2) is defined as (SRC1 < SRC2) ? SRC1 : SRC2, so an unordered
   pair and an equal pair both yield SRC2, which is what MINSD/MINSS do. The
   upper lanes keep SRC1, and -0.0 against +0.0 therefore returns +0.0. */
static inline br_u128 __v_minsd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    x.df[0] = (x.df[0] < y.df[0]) ? x.df[0] : y.df[0];
    return x.q;
}

static inline br_u128 __v_maxsd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    x.df[0] = (x.df[0] > y.df[0]) ? x.df[0] : y.df[0];
    return x.q;
}

static inline br_u128 __v_minss(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    x.f[0] = (x.f[0] < y.f[0]) ? x.f[0] : y.f[0];
    return x.q;
}

static inline br_u128 __v_maxss(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    x.f[0] = (x.f[0] > y.f[0]) ? x.f[0] : y.f[0];
    return x.q;
}

/* ------------------------------------------------------------------ *
 * 2.7  packed integer arithmetic
 * ------------------------------------------------------------------ */
static inline br_u128 __v_paddb(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 16; ++i) x.b[i] = (uint8_t)(x.b[i] + y.b[i]);
    return x.q;
}

static inline br_u128 __v_paddw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 8; ++i) x.w[i] = (uint16_t)(x.w[i] + y.w[i]);
    return x.q;
}

static inline br_u128 __v_paddd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 4; ++i) x.d[i] = x.d[i] + y.d[i];
    return x.q;
}

static inline br_u128 __v_paddq(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 2; ++i) x.qw[i] = x.qw[i] + y.qw[i];
    return x.q;
}

static inline br_u128 __v_psubb(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 16; ++i) x.b[i] = (uint8_t)(x.b[i] - y.b[i]);
    return x.q;
}

static inline br_u128 __v_psubw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 8; ++i) x.w[i] = (uint16_t)(x.w[i] - y.w[i]);
    return x.q;
}

static inline br_u128 __v_psubd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 4; ++i) x.d[i] = x.d[i] - y.d[i];
    return x.q;
}

static inline br_u128 __v_psubq(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 2; ++i) x.qw[i] = x.qw[i] - y.qw[i];
    return x.q;
}

static inline br_u128 __v_pmullw(br_u128 a, br_u128 b) /* low 16 bits of the signed product */
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 8; ++i) x.w[i] = (uint16_t)((uint32_t)x.sw[i] * (uint32_t)y.sw[i]);
    return x.q;
}

static inline br_u128 __v_pmuludq(br_u128 a, br_u128 b) /* low dword of each qword, 64-bit result */
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 2; ++i)
        x.qw[i] = (uint64_t)x.d[2 * i] * (uint64_t)y.d[2 * i];
    return x.q;
}

static inline br_u128 __v_pandn(br_u128 a, br_u128 b)  /* dst = ~dst & src */
{
    br_vec x = {.q = a}, y = {.q = b};
    x.q = ~x.q & y.q;
    return x.q;
}

static inline br_u128 __v_pavgb(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 16; ++i)
        x.b[i] = (uint8_t)(((uint16_t)x.b[i] + (uint16_t)y.b[i] + 1) >> 1);
    return x.q;
}

static inline br_u128 __v_pavgw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 8; ++i)
        x.w[i] = (uint16_t)(((uint32_t)x.w[i] + (uint32_t)y.w[i] + 1) >> 1);
    return x.q;
}

/* ------------------------------------------------------------------ *
 * 2.8  packed compares: all-ones / all-zero per lane
 * ------------------------------------------------------------------ */
static inline br_u128 __v_pcmpeqb(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 16; ++i) x.b[i] = (x.b[i] == y.b[i]) ? 0xFF : 0x00;
    return x.q;
}

static inline br_u128 __v_pcmpeqd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 4; ++i) x.d[i] = (x.d[i] == y.d[i]) ? 0xFFFFFFFFu : 0u;
    return x.q;
}

static inline br_u128 __v_pcmpgtb(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 16; ++i) x.b[i] = (x.sb[i] > y.sb[i]) ? 0xFF : 0x00;
    return x.q;
}

static inline br_u128 __v_pcmpgtd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 4; ++i) x.d[i] = (x.sd[i] > y.sd[i]) ? 0xFFFFFFFFu : 0u;
    return x.q;
}

static inline br_u128 __v_pcmpeqw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 8; ++i) x.w[i] = (x.w[i] == y.w[i]) ? 0xFFFFu : 0u;
    return x.q;
}

static inline br_u128 __v_pcmpgtw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 8; ++i) x.w[i] = (x.sw[i] > y.sw[i]) ? 0xFFFFu : 0u;
    return x.q;
}

static inline br_u128 __v_andnps(br_u128 a, br_u128 b) /* dst = ~dst & src */
{
    br_vec x = {.q = a}, y = {.q = b};
    x.q = ~x.q & y.q;
    return x.q;
}

static inline br_u128 __v_andnpd(br_u128 a, br_u128 b) /* dst = ~dst & src */
{
    br_vec x = {.q = a}, y = {.q = b};
    x.q = ~x.q & y.q;
    return x.q;
}

static inline br_u128 __v_cmpunordss(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    x.d[0] = (x.f[0] != x.f[0] || y.f[0] != y.f[0]) ? 0xFFFFFFFFu : 0u;
    return x.q;
}

static inline br_u128 __v_cmpnless(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    x.d[0] = !(x.f[0] <= y.f[0]) ? 0xFFFFFFFFu : 0u;
    return x.q;
}

static inline br_u128 __v_cmpnlesd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    x.qw[0] = !(x.df[0] <= y.df[0]) ? ~(uint64_t)0 : 0u;
    return x.q;
}

/* ------------------------------------------------------------------ *
 * 2.8b saturating and packing lane arithmetic
 * ------------------------------------------------------------------ */
static inline br_u128 __v_pminub(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 16; ++i) x.b[i] = (x.b[i] < y.b[i]) ? x.b[i] : y.b[i];
    return x.q;
}

static inline br_u128 __v_pminsw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 8; ++i) x.w[i] = (x.sw[i] < y.sw[i]) ? x.w[i] : y.w[i];
    return x.q;
}

static inline br_u128 __v_psubusw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 8; ++i)
        x.w[i] = (x.w[i] > y.w[i]) ? (uint16_t)(x.w[i] - y.w[i]) : 0u;
    return x.q;
}

static inline br_u128 __v_packuswb(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 8; ++i) {
        int v = x.sw[i];
        r.b[i] = (uint8_t)(v < 0 ? 0 : (v > 255 ? 255 : v));
        v = y.sw[i];
        r.b[8 + i] = (uint8_t)(v < 0 ? 0 : (v > 255 ? 255 : v));
    }
    return r.q;
}

static inline br_u128 __v_packsswb(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 8; ++i) {
        int v = x.sw[i];
        r.sb[i] = (int8_t)(v < -128 ? -128 : (v > 127 ? 127 : v));
        v = y.sw[i];
        r.sb[8 + i] = (int8_t)(v < -128 ? -128 : (v > 127 ? 127 : v));
    }
    return r.q;
}

/* ------------------------------------------------------------------ *
 * 2.9  unpack / interleave
 * ------------------------------------------------------------------ */
static inline br_u128 __v_unpcklps(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    r.f[0] = x.f[0]; r.f[1] = y.f[0];
    r.f[2] = x.f[1]; r.f[3] = y.f[1];
    return r.q;
}

static inline br_u128 __v_unpckhps(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    r.f[0] = x.f[2]; r.f[1] = y.f[2];
    r.f[2] = x.f[3]; r.f[3] = y.f[3];
    return r.q;
}

static inline br_u128 __v_unpcklpd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    r.df[0] = x.df[0]; r.df[1] = y.df[0];
    return r.q;
}

static inline br_u128 __v_unpckhpd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    r.df[0] = x.df[1]; r.df[1] = y.df[1];
    return r.q;
}

static inline br_u128 __v_punpcklbw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 8; ++i) {
        r.b[2 * i] = x.b[i];
        r.b[2 * i + 1] = y.b[i];
    }
    return r.q;
}

static inline br_u128 __v_punpckhbw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 8; ++i) {
        r.b[2 * i] = x.b[i + 8];
        r.b[2 * i + 1] = y.b[i + 8];
    }
    return r.q;
}

static inline br_u128 __v_punpcklwd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 4; ++i) {
        r.w[2 * i] = x.w[i];
        r.w[2 * i + 1] = y.w[i];
    }
    return r.q;
}

static inline br_u128 __v_punpckhwd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 4; ++i) {
        r.w[2 * i] = x.w[i + 4];
        r.w[2 * i + 1] = y.w[i + 4];
    }
    return r.q;
}

static inline br_u128 __v_punpckldq(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    r.d[0] = x.d[0]; r.d[1] = y.d[0];
    r.d[2] = x.d[1]; r.d[3] = y.d[1];
    return r.q;
}

static inline br_u128 __v_punpckhdq(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    r.d[0] = x.d[2]; r.d[1] = y.d[2];
    r.d[2] = x.d[3]; r.d[3] = y.d[3];
    return r.q;
}

static inline br_u128 __v_punpcklqdq(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    r.qw[0] = x.qw[0]; r.qw[1] = y.qw[0];
    return r.q;
}

static inline br_u128 __v_punpckhqdq(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    r.qw[0] = x.qw[1]; r.qw[1] = y.qw[1];
    return r.q;
}

/* ------------------------------------------------------------------ *
 * 2.9b lane insert and mask extraction
 * ------------------------------------------------------------------ */
static inline br_u128 __v_pinsrw(br_u128 a, uint32_t v, uint32_t i)
{
    br_vec x = {.q = a};
    x.w[i & 7u] = (uint16_t)v;
    return x.q;
}

static inline uint32_t __v_pmovmskb(br_u128 a)
{
    br_vec x = {.q = a};
    uint32_t r = 0;
    for (int i = 0; i < 16; ++i) r |= (uint32_t)((x.b[i] >> 7) & 1u) << i;
    return r;
}

static inline uint32_t __v_movmskps(br_u128 a)
{
    br_vec x = {.q = a};
    uint32_t r = 0;
    for (int i = 0; i < 4; ++i) r |= (uint32_t)((x.d[i] >> 31) & 1u) << i;
    return r;
}

static inline uint32_t __v_movmskpd(br_u128 a)
{
    br_vec x = {.q = a};
    uint32_t r = 0;
    for (int i = 0; i < 2; ++i) r |= (uint32_t)((x.qw[i] >> 63) & 1u) << i;
    return r;
}

static inline br_u128 __v_movlhps(br_u128 a, br_u128 b) /* dst high <- src low */
{
    br_vec x = {.q = a}, y = {.q = b};
    x.qw[1] = y.qw[0];
    return x.q;
}

static inline br_u128 __v_movhlps(br_u128 a, br_u128 b) /* dst low <- src high */
{
    br_vec x = {.q = a}, y = {.q = b};
    x.qw[0] = y.qw[1];
    return x.q;
}

static inline br_u128 __v_movlps(br_u128 a, br_u128 b)  /* dst low <- src low */
{
    br_vec x = {.q = a}, y = {.q = b};
    x.qw[0] = y.qw[0];
    return x.q;
}

static inline br_u128 __v_movlpd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    x.df[0] = y.df[0];
    return x.q;
}

static inline br_u128 __v_movhps(br_u128 a, br_u128 b)  /* dst high <- src high */
{
    br_vec x = {.q = a}, y = {.q = b};
    x.qw[1] = y.qw[1];
    return x.q;
}

static inline br_u128 __v_movhpd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    x.df[1] = y.df[1];
    return x.q;
}

static inline br_u128 __v_haddps(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    r.f[0] = x.f[0] + x.f[1];
    r.f[1] = x.f[2] + x.f[3];
    r.f[2] = y.f[0] + y.f[1];
    r.f[3] = y.f[2] + y.f[3];
    return r.q;
}

static inline br_u128 __v_haddpd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    r.df[0] = x.df[0] + x.df[1];
    r.df[1] = y.df[0] + y.df[1];
    return r.q;
}

/* ------------------------------------------------------------------ *
 * 2.10  shuffles
 * ------------------------------------------------------------------ */
static inline br_u128 __v_shufps(br_u128 a, br_u128 b, int imm)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    r.f[0] = x.f[imm & 3];
    r.f[1] = x.f[(imm >> 2) & 3];
    r.f[2] = y.f[(imm >> 4) & 3];
    r.f[3] = y.f[(imm >> 6) & 3];
    return r.q;
}

static inline br_u128 __v_shufpd(br_u128 a, br_u128 b, int imm)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    r.df[0] = (imm & 1) ? x.df[1] : x.df[0];
    r.df[1] = (imm & 2) ? y.df[1] : y.df[0];
    return r.q;
}

static inline uint64_t __v_pextrb(br_u128 a, int imm)   /* lane extract, zero extended */
{
    br_vec x = {.q = a};
    return x.b[imm & 15];
}

static inline uint64_t __v_pextrw(br_u128 a, int imm)
{
    br_vec x = {.q = a};
    return x.w[imm & 7];
}

static inline uint64_t __v_pextrd(br_u128 a, int imm)
{
    br_vec x = {.q = a};
    return x.d[imm & 3];
}

static inline uint64_t __v_pextrq(br_u128 a, int imm)
{
    br_vec x = {.q = a};
    return x.qw[imm & 1];
}

static inline br_u128 __v_pshufd(br_u128 a, int imm)
{
    br_vec x = {.q = a}, r;
    for (int i = 0; i < 4; ++i) r.d[i] = x.d[(imm >> (2 * i)) & 3];
    return r.q;
}

static inline br_u128 __v_pshuflw(br_u128 a, int imm)   /* low 4 words move, high stay */
{
    br_vec x = {.q = a}, r = {.q = a};
    for (int i = 0; i < 4; ++i) r.w[i] = x.w[(imm >> (2 * i)) & 3];
    return r.q;
}

static inline br_u128 __v_pshufhw(br_u128 a, int imm)   /* high 4 words move, low stay */
{
    br_vec x = {.q = a}, r = {.q = a};
    for (int i = 0; i < 4; ++i) r.w[4 + i] = x.w[4 + ((imm >> (2 * i)) & 3)];
    return r.q;
}

static inline br_u128 __v_palignr(br_u128 a, br_u128 b, int imm)
{
    br_vec x = {.q = a}, y = {.q = b}, r = {.q = 0};
    /* the concatenation is dst:src with dst in the high half, so byte k of the
     * intermediate is y.b[k] for k < 16 and x.b[k - 16] above that. An
     * immediate from 16 to 31 therefore still returns dst bytes -- only 32 and
     * above (imm8 >= 32) are all zero, which is why the bound is 32, not 16. */
    if (imm < 32)
        for (int i = 0; i < 16; ++i) {
            int k = i + imm;
            r.b[i] = (k < 16) ? y.b[k] : (k < 32) ? x.b[k - 16] : 0;
        }
    return r.q;
}

static inline br_u128 __v_pblendw(br_u128 a, br_u128 b, int imm)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 8; ++i) r.w[i] = ((imm >> i) & 1) ? y.w[i] : x.w[i];
    return r.q;
}

/* ------------------------------------------------------------------ *
 * 3.x  multiply, high half
 * ------------------------------------------------------------------ */
static inline uint8_t __mulhi_u8(uint8_t a, uint8_t b)
{
    return (uint8_t)(((uint16_t)a * (uint16_t)b) >> 8);
}

static inline uint8_t __mulhi_s8(int8_t a, int8_t b)
{
    return (uint8_t)(((int16_t)a * (int16_t)b) >> 8);
}

static inline uint16_t __mulhi_u16(uint16_t a, uint16_t b)
{
    return (uint16_t)(((uint32_t)a * (uint32_t)b) >> 16);
}

static inline uint16_t __mulhi_s16(int16_t a, int16_t b)
{
    return (uint16_t)(((int32_t)a * (int32_t)b) >> 16);
}

static inline uint32_t __mulhi_u32(uint32_t a, uint32_t b)
{
    return (uint32_t)(((uint64_t)a * (uint64_t)b) >> 32);
}

static inline uint32_t __mulhi_s32(int32_t a, int32_t b)
{
    return (uint32_t)(((int64_t)a * (int64_t)b) >> 32);
}

static inline uint64_t __mulhi_u64(uint64_t a, uint64_t b)
{
    return (uint64_t)(((br_u128)a * (br_u128)b) >> 64);
}

static inline uint64_t __mulhi_s64(int64_t a, int64_t b)
{
    __int128 p = (__int128)a * (__int128)b;
    return (uint64_t)(p >> 64);
}

/* ------------------------------------------------------------------ *
 * 3.y  arithmetic shift right
 *
 * sar is not >> on a value the lifter types uint64_t: the instruction
 * shifts in the sign bit and the C operator shifts in zero. One helper per
 * width keeps the result unsigned, so nothing downstream sees a signed type;
 * the count is the raw register value because the caller has already applied
 * the hardware mask.
 * ------------------------------------------------------------------ */
static inline uint64_t __sar8(uint64_t v, uint64_t n)
{
    return (uint64_t)(int64_t)((int8_t)v >> (n & 0x1fu));
}

static inline uint64_t __sar16(uint64_t v, uint64_t n)
{
    return (uint64_t)(int64_t)((int16_t)v >> (n & 0x1fu));
}

static inline uint64_t __sar32(uint64_t v, uint64_t n)
{
    return (uint64_t)(int64_t)((int32_t)v >> (n & 0x1fu));
}

static inline uint64_t __sar64(uint64_t v, uint64_t n)
{
    return (uint64_t)((int64_t)v >> (n & 0x3fu));
}

/* bsr is the index of the highest set bit; a zero source leaves the
 * destination untouched on hardware, so zero is what the model returns for it.
 * tzcnt is the low-bit counterpart and is defined at zero: it yields the
 * operand width. Both are expressed through the builtins, which are the same
 * instructions when the target has them. */
static inline uint64_t __bsr16(uint64_t v)
{
    uint32_t x = (uint32_t)(uint16_t)v;
    return x ? (uint64_t)(31u - (uint32_t)__builtin_clz(x)) : 0;
}

static inline uint64_t __bsr32(uint64_t v)
{
    uint32_t x = (uint32_t)v;
    return x ? (uint64_t)(31u - (uint32_t)__builtin_clz(x)) : 0;
}

static inline uint64_t __bsr64(uint64_t v)
{
    return v ? (uint64_t)(63u - (uint32_t)__builtin_clzll(v)) : 0;
}

static inline uint64_t __ctz16(uint64_t v)
{
    uint32_t x = (uint32_t)(uint16_t)v;
    return x ? (uint64_t)(uint32_t)__builtin_ctz(x) : 16;
}

static inline uint64_t __ctz32(uint64_t v)
{
    uint32_t x = (uint32_t)v;
    return x ? (uint64_t)(uint32_t)__builtin_ctz(x) : 32;
}

static inline uint64_t __ctz64(uint64_t v)
{
    return v ? (uint64_t)(uint32_t)__builtin_ctzll(v) : 64;
}

/* no #pragma GCC diagnostic pop on purpose: the diagnostics silenced at the
 * top of the file are the ones the generated code triggers, see the long
 * comment there */

/* ------------------------------------------------------------------ *
 * 4.  x87 support
 *
 * ST(i) lives in a long double, which on x86-64 GCC and Clang is the same
 * 80-bit extended format the hardware uses, so fld/fstp move values without
 * touching them and fadd/fmul round exactly once, like the instruction.
 *
 * fistp truncates. The instruction rounds by the current x87 control word,
 * and compilers set that word to "toward zero" right before a fistp that
 * implements a C cast, which is the case this model is aimed at. A program that
 * deliberately selects another rounding mode keeps it in a fldcw this
 * decompiler does not replay.
 * ------------------------------------------------------------------ */
static inline int64_t br_x87_fistp_64(long double x)
{
    if (!(x >= -9223372036854775807.0L - 1.0L && x < 9223372036854775808.0L))
        return (int64_t)(-9223372036854775807LL - 1);
    return (int64_t)x;
}

static inline int32_t br_x87_fistp_32(long double x)
{
    if (!(x >= -2147483648.0L && x < 2147483648.0L))
        return (int32_t)(-2147483647 - 1);
    return (int32_t)x;
}

static inline int16_t br_x87_fistp_16(long double x)
{
    if (!(x >= -32768.0L && x < 32768.0L))
        return (int16_t)(-32767 - 1);
    return (int16_t)x;
}

static inline long double br_x87_pi(void)
{
    return 3.14159265358979323846264338327950288L;
}

static inline int br_x87_unordered(long double a, long double b)
{
    return !(a == a) || !(b == b);
}

#endif /* BINRESTORE_PRELUDE_H */
"""

HELPER_NAMES = frozenset(
    name for name in __import__("re").findall(
        r"__v_[a-z0-9]+|__mulhi_[su][0-9]+|__sar[0-9]+|__bsr[0-9]+|__ctz[0-9]+"
        r"|br_[a-z0-9_]+", PRELUDE)
)


def write_into(directory: str) -> str:
    """Write the header into directory and return its path."""
    import os

    path = os.path.join(directory, PRELUDE_NAME)
    with open(path, "w", encoding="utf-8") as f:
        f.write(PRELUDE)
    return path

