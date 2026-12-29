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
#  pragma clang diagnostic ignored "-Wbitwise-instead-of-logical"
#endif

typedef unsigned __int128 br_u128;
typedef struct { uint64_t lo, hi; } br_stk128; /* align-8 16-byte stack argument */
typedef unsigned char br_v16 __attribute__((vector_size(16)));
typedef struct { double x; double y; } br_sse2;
typedef struct { double x; uint64_t y; } br_sse_int;
typedef long double _Complex br_ldc;
typedef br_ldc (*br_fn_ldc)();
static inline br_ldc br_ldc_make(long double re, long double im)
{
    br_ldc z;
    __real__ z = re;
    __imag__ z = im;
    return z;
}
static inline long double br_ldc_re(br_ldc z)
{
    return __real__ z;
}
static inline long double br_ldc_im(br_ldc z)
{
    return __imag__ z;
}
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
typedef unsigned __int128 (*br_fn_u128)();
typedef double (*br_fn_f64)();
typedef float (*br_fn_f32)();
typedef long double (*br_fn_ld)();
typedef br_v16 (*br_fn_v16)();
typedef br_sse2 (*br_fn_sse2)();
typedef br_sse_int (*br_fn_sse_int)();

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

/* GCC at -O2 can prove an unmodeled syscall path leaves a pointer at 0
 * and then reports an inlined null store as -Wstringop-overflow. The path is
 * already unreachable in recovered code; keep the byte-copy warning local
 * so strict -Werror builds of generated libc helpers stay clean. Clang does
 * not know -Wstringop-overflow, so the pragma must stay GCC-only or a strict
 * clang -Werror build fails on -Wunknown-warning-option. */
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wstringop-overflow"
#endif
static inline void br_frame_store(void *p, br_u128 v, unsigned n)
{
    unsigned char *d = (unsigned char *)p;
    for (unsigned i = 0; i < n && i < 16; ++i)
        d[i] = (unsigned char)(v >> (8 * i));
}
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif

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

/* RSQRTPS/RSQRTSS and RCPPS/RCPSS are approximate hardware operations: the
 * result is the CPU's lookup-table estimate, not 1/sqrt(x) rounded to nearest.
 * GCC uses them under -ffast-math and follows them with Newton steps, so the
 * initial estimate has to come from the same instruction to stay bit-exact.
 * The non-x86 fallback keeps the helper usable on other targets. */
typedef float br_f4 __attribute__((vector_size(16)));
typedef double br_f2d __attribute__((vector_size(16)));

static inline float br_rsqrtf(float v)
{
#if defined(__x86_64__) || defined(__i386__)
    float r;
    __asm__("rsqrtss %1, %0" : "=x"(r) : "x"(v));
    return r;
#else
    return 1.0f / br_sqrtf(v);
#endif
}

static inline float br_rcpf(float v)
{
#if defined(__x86_64__) || defined(__i386__)
    float r;
    __asm__("rcpss %1, %0" : "=x"(r) : "x"(v));
    return r;
#else
    return 1.0f / v;
#endif
}

static inline br_u128 __v_rsqrtps(br_u128 a)
{
#if defined(__x86_64__) || defined(__i386__)
    union { br_u128 q; br_f4 v; } x, r;
    x.q = a;
    __asm__("rsqrtps %1, %0" : "=x"(r.v) : "x"(x.v));
    return r.q;
#else
    br_vec x = {.q = a};
    for (int i = 0; i < 4; ++i) x.f[i] = 1.0f / br_sqrtf(x.f[i]);
    return x.q;
#endif
}

static inline br_u128 __v_rcpps(br_u128 a)
{
#if defined(__x86_64__) || defined(__i386__)
    union { br_u128 q; br_f4 v; } x, r;
    x.q = a;
    __asm__("rcpps %1, %0" : "=x"(r.v) : "x"(x.v));
    return r.q;
#else
    br_vec x = {.q = a};
    for (int i = 0; i < 4; ++i) x.f[i] = 1.0f / x.f[i];
    return x.q;
#endif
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

static inline uint64_t br_f80_lo(long double v)
{
    return (uint64_t)br_f80_to_bits(v);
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

static inline int64_t br_rnd_i64(double v)             /* nearest, ties to even */
{
    double r = __builtin_rint(v);
    if (!(r >= -9223372036854775808.0 && r < 9223372036854775808.0))
        return INT64_MIN;
    return (int64_t)r;
}

static inline int64_t br_trunc_i64(double v)
{
    if (!(v >= -9223372036854775808.0 && v < 9223372036854775808.0))
        return INT64_MIN;
    return (int64_t)v;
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

static inline br_u128 __v_minps(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 4; ++i)
        x.f[i] = (x.f[i] < y.f[i]) ? x.f[i] : y.f[i];
    return x.q;
}

static inline br_u128 __v_maxps(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 4; ++i)
        x.f[i] = (x.f[i] > y.f[i]) ? x.f[i] : y.f[i];
    return x.q;
}

static inline br_u128 __v_minpd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 2; ++i)
        x.df[i] = (x.df[i] < y.df[i]) ? x.df[i] : y.df[i];
    return x.q;
}

static inline br_u128 __v_maxpd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 2; ++i)
        x.df[i] = (x.df[i] > y.df[i]) ? x.df[i] : y.df[i];
    return x.q;
}

static inline br_u128 __v_sqrtps(br_u128 a)
{
    br_vec x = {.q = a};
    for (int i = 0; i < 4; ++i) x.f[i] = br_sqrtf(x.f[i]);
    return x.q;
}

static inline br_u128 __v_sqrtpd(br_u128 a)
{
    br_vec x = {.q = a};
    for (int i = 0; i < 2; ++i) x.df[i] = br_sqrt(x.df[i]);
    return x.q;
}

static inline br_u128 __v_addsubps(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    r.f[0] = x.f[0] - y.f[0];
    r.f[1] = x.f[1] + y.f[1];
    r.f[2] = x.f[2] - y.f[2];
    r.f[3] = x.f[3] + y.f[3];
    return r.q;
}

static inline br_u128 __v_addsubpd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    r.df[0] = x.df[0] - y.df[0];
    r.df[1] = x.df[1] + y.df[1];
    return r.q;
}

static inline br_u128 __v_hsubps(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    r.f[0] = x.f[0] - x.f[1];
    r.f[1] = x.f[2] - x.f[3];
    r.f[2] = y.f[0] - y.f[1];
    r.f[3] = y.f[2] - y.f[3];
    return r.q;
}

static inline br_u128 __v_hsubpd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    r.df[0] = x.df[0] - x.df[1];
    r.df[1] = y.df[0] - y.df[1];
    return r.q;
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

static inline int br_sse_pred_f(float u, float v, int pred)
{
    switch (pred) {
    case 0: return u == v;
    case 1: return u < v;
    case 2: return u <= v;
    case 3: return !(u == u && v == v);
    case 4: return !(u == v);
    case 5: return !(u < v);
    case 6: return !(u <= v);
    default: return u == u && v == v;
    }
}

static inline int br_sse_pred_d(double u, double v, int pred)
{
    switch (pred) {
    case 0: return u == v;
    case 1: return u < v;
    case 2: return u <= v;
    case 3: return !(u == u && v == v);
    case 4: return !(u == v);
    case 5: return !(u < v);
    case 6: return !(u <= v);
    default: return u == u && v == v;
    }
}

static inline br_u128 br_sse_cmp_ps(br_u128 a, br_u128 b, int pred)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 4; ++i)
        x.d[i] = br_sse_pred_f(x.f[i], y.f[i], pred) ? 0xFFFFFFFFu : 0u;
    return x.q;
}

static inline br_u128 br_sse_cmp_pd(br_u128 a, br_u128 b, int pred)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 2; ++i)
        x.qw[i] = br_sse_pred_d(x.df[i], y.df[i], pred) ? ~(uint64_t)0 : 0u;
    return x.q;
}

static inline br_u128 br_sse_cmp_ss(br_u128 a, br_u128 b, int pred)
{
    br_vec x = {.q = a}, y = {.q = b};
    x.d[0] = br_sse_pred_f(x.f[0], y.f[0], pred) ? 0xFFFFFFFFu : 0u;
    return x.q;
}

static inline br_u128 br_sse_cmp_sd(br_u128 a, br_u128 b, int pred)
{
    br_vec x = {.q = a}, y = {.q = b};
    x.qw[0] = br_sse_pred_d(x.df[0], y.df[0], pred) ? ~(uint64_t)0 : 0u;
    return x.q;
}
static inline br_u128 __v_cmpeqps(br_u128 a, br_u128 b)
{
    return br_sse_cmp_ps(a, b, 0);
}
static inline br_u128 __v_cmpltps(br_u128 a, br_u128 b)
{
    return br_sse_cmp_ps(a, b, 1);
}
static inline br_u128 __v_cmpleps(br_u128 a, br_u128 b)
{
    return br_sse_cmp_ps(a, b, 2);
}
static inline br_u128 __v_cmpunordps(br_u128 a, br_u128 b)
{
    return br_sse_cmp_ps(a, b, 3);
}
static inline br_u128 __v_cmpneqps(br_u128 a, br_u128 b)
{
    return br_sse_cmp_ps(a, b, 4);
}
static inline br_u128 __v_cmpnltps(br_u128 a, br_u128 b)
{
    return br_sse_cmp_ps(a, b, 5);
}
static inline br_u128 __v_cmpnleps(br_u128 a, br_u128 b)
{
    return br_sse_cmp_ps(a, b, 6);
}
static inline br_u128 __v_cmpordps(br_u128 a, br_u128 b)
{
    return br_sse_cmp_ps(a, b, 7);
}
static inline br_u128 __v_cmpeqpd(br_u128 a, br_u128 b)
{
    return br_sse_cmp_pd(a, b, 0);
}
static inline br_u128 __v_cmpltpd(br_u128 a, br_u128 b)
{
    return br_sse_cmp_pd(a, b, 1);
}
static inline br_u128 __v_cmplepd(br_u128 a, br_u128 b)
{
    return br_sse_cmp_pd(a, b, 2);
}
static inline br_u128 __v_cmpunordpd(br_u128 a, br_u128 b)
{
    return br_sse_cmp_pd(a, b, 3);
}
static inline br_u128 __v_cmpneqpd(br_u128 a, br_u128 b)
{
    return br_sse_cmp_pd(a, b, 4);
}
static inline br_u128 __v_cmpnltpd(br_u128 a, br_u128 b)
{
    return br_sse_cmp_pd(a, b, 5);
}
static inline br_u128 __v_cmpnlepd(br_u128 a, br_u128 b)
{
    return br_sse_cmp_pd(a, b, 6);
}
static inline br_u128 __v_cmpordpd(br_u128 a, br_u128 b)
{
    return br_sse_cmp_pd(a, b, 7);
}
static inline br_u128 __v_cmpeqss(br_u128 a, br_u128 b)
{
    return br_sse_cmp_ss(a, b, 0);
}
static inline br_u128 __v_cmpltss(br_u128 a, br_u128 b)
{
    return br_sse_cmp_ss(a, b, 1);
}
static inline br_u128 __v_cmpless(br_u128 a, br_u128 b)
{
    return br_sse_cmp_ss(a, b, 2);
}
static inline br_u128 __v_cmpneqss(br_u128 a, br_u128 b)
{
    return br_sse_cmp_ss(a, b, 4);
}
static inline br_u128 __v_cmpnltss(br_u128 a, br_u128 b)
{
    return br_sse_cmp_ss(a, b, 5);
}
static inline br_u128 __v_cmpordss(br_u128 a, br_u128 b)
{
    return br_sse_cmp_ss(a, b, 7);
}
static inline br_u128 __v_cmpeqsd(br_u128 a, br_u128 b)
{
    return br_sse_cmp_sd(a, b, 0);
}
static inline br_u128 __v_cmpltsd(br_u128 a, br_u128 b)
{
    return br_sse_cmp_sd(a, b, 1);
}
static inline br_u128 __v_cmplesd(br_u128 a, br_u128 b)
{
    return br_sse_cmp_sd(a, b, 2);
}
static inline br_u128 __v_cmpunordsd(br_u128 a, br_u128 b)
{
    return br_sse_cmp_sd(a, b, 3);
}
static inline br_u128 __v_cmpneqsd(br_u128 a, br_u128 b)
{
    return br_sse_cmp_sd(a, b, 4);
}
static inline br_u128 __v_cmpnltsd(br_u128 a, br_u128 b)
{
    return br_sse_cmp_sd(a, b, 5);
}
static inline br_u128 __v_cmpordsd(br_u128 a, br_u128 b)
{
    return br_sse_cmp_sd(a, b, 7);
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

static inline br_u128 __v_packssdw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 4; ++i) {
        int64_t v = x.sd[i];
        r.sw[i] = (int16_t)(v < -32768 ? -32768 : (v > 32767 ? 32767 : v));
        v = y.sd[i];
        r.sw[4 + i] = (int16_t)(v < -32768 ? -32768 : (v > 32767 ? 32767 : v));
    }
    return r.q;
}

static inline br_u128 __v_paddsb(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 16; ++i) {
        int v = (int)x.sb[i] + (int)y.sb[i];
        r.sb[i] = (int8_t)(v < -128 ? -128 : (v > 127 ? 127 : v));
    }
    return r.q;
}

static inline br_u128 __v_paddsw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 8; ++i) {
        int v = (int)x.sw[i] + (int)y.sw[i];
        r.sw[i] = (int16_t)(v < -32768 ? -32768 : (v > 32767 ? 32767 : v));
    }
    return r.q;
}

static inline br_u128 __v_paddusb(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 16; ++i) {
        uint32_t v = (uint32_t)x.b[i] + (uint32_t)y.b[i];
        r.b[i] = (uint8_t)(v > 255u ? 255u : v);
    }
    return r.q;
}

static inline br_u128 __v_paddusw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 8; ++i) {
        uint32_t v = (uint32_t)x.w[i] + (uint32_t)y.w[i];
        r.w[i] = (uint16_t)(v > 65535u ? 65535u : v);
    }
    return r.q;
}

static inline br_u128 __v_psubsb(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 16; ++i) {
        int v = (int)x.sb[i] - (int)y.sb[i];
        r.sb[i] = (int8_t)(v < -128 ? -128 : (v > 127 ? 127 : v));
    }
    return r.q;
}

static inline br_u128 __v_psubsw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 8; ++i) {
        int v = (int)x.sw[i] - (int)y.sw[i];
        r.sw[i] = (int16_t)(v < -32768 ? -32768 : (v > 32767 ? 32767 : v));
    }
    return r.q;
}

static inline br_u128 __v_psubusb(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 16; ++i)
        r.b[i] = (x.b[i] > y.b[i]) ? (uint8_t)(x.b[i] - y.b[i]) : 0u;
    return r.q;
}

static inline br_u128 __v_pmulhw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 8; ++i) {
        int32_t p = (int32_t)x.sw[i] * (int32_t)y.sw[i];
        r.w[i] = (uint16_t)((uint32_t)p >> 16);
    }
    return r.q;
}

static inline br_u128 __v_pmulhuw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 8; ++i) {
        uint32_t p = (uint32_t)x.w[i] * (uint32_t)y.w[i];
        r.w[i] = (uint16_t)(p >> 16);
    }
    return r.q;
}

static inline br_u128 __v_pmaddwd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 4; ++i) {
        int64_t s = (int64_t)x.sw[2 * i] * (int64_t)y.sw[2 * i]
                  + (int64_t)x.sw[2 * i + 1] * (int64_t)y.sw[2 * i + 1];
        r.d[i] = (uint32_t)s;
    }
    return r.q;
}

static inline br_u128 __v_psadbw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int half = 0; half < 2; ++half) {
        uint64_t s = 0;
        for (int i = 0; i < 8; ++i) {
            int d = (int)x.b[half * 8 + i] - (int)y.b[half * 8 + i];
            if (d < 0) d = -d;
            s += (uint64_t)d;
        }
        r.qw[half] = s;
    }
    return r.q;
}

static inline br_u128 __v_pmaxsw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 8; ++i)
        r.sw[i] = (x.sw[i] > y.sw[i]) ? x.sw[i] : y.sw[i];
    return r.q;
}

static inline br_u128 __v_pmaxub(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 16; ++i)
        r.b[i] = (x.b[i] > y.b[i]) ? x.b[i] : y.b[i];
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

static inline br_u128 __v_movddup(br_u128 a)
{
    br_vec x = {.q = a}, r;
    r.qw[0] = x.qw[0];
    r.qw[1] = x.qw[0];
    return r.q;
}

static inline br_u128 __v_movsldup(br_u128 a)
{
    br_vec x = {.q = a}, r;
    r.f[0] = x.f[0];
    r.f[1] = x.f[0];
    r.f[2] = x.f[2];
    r.f[3] = x.f[2];
    return r.q;
}

static inline br_u128 __v_movshdup(br_u128 a)
{
    br_vec x = {.q = a}, r;
    r.f[0] = x.f[1];
    r.f[1] = x.f[1];
    r.f[2] = x.f[3];
    r.f[3] = x.f[3];
    return r.q;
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

static inline int16_t br_sat_i16(int32_t v)
{
    if (v > 32767) return 32767;
    if (v < -32768) return -32768;
    return (int16_t)v;
}

static inline br_u128 __v_pabsb(br_u128 a)
{
    br_vec x = {.q = a};
    for (int i = 0; i < 16; ++i)
        if (x.sb[i] < 0) x.b[i] = (uint8_t)(0u - x.b[i]);
    return x.q;
}

static inline br_u128 __v_pabsw(br_u128 a)
{
    br_vec x = {.q = a};
    for (int i = 0; i < 8; ++i)
        if (x.sw[i] < 0) x.w[i] = (uint16_t)(0u - x.w[i]);
    return x.q;
}

static inline br_u128 __v_pabsd(br_u128 a)
{
    br_vec x = {.q = a};
    for (int i = 0; i < 4; ++i)
        if (x.sd[i] < 0) x.d[i] = 0u - x.d[i];
    return x.q;
}

static inline br_u128 __v_psignb(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a};
    br_vec y = {.q = b};
    for (int i = 0; i < 16; ++i) {
        if (y.sb[i] == 0) x.b[i] = 0;
        else if (y.sb[i] < 0) x.b[i] = (uint8_t)(0u - x.b[i]);
    }
    return x.q;
}

static inline br_u128 __v_psignw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a};
    br_vec y = {.q = b};
    for (int i = 0; i < 8; ++i) {
        if (y.sw[i] == 0) x.w[i] = 0;
        else if (y.sw[i] < 0) x.w[i] = (uint16_t)(0u - x.w[i]);
    }
    return x.q;
}

static inline br_u128 __v_psignd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a};
    br_vec y = {.q = b};
    for (int i = 0; i < 4; ++i) {
        if (y.sd[i] == 0) x.d[i] = 0;
        else if (y.sd[i] < 0) x.d[i] = 0u - x.d[i];
    }
    return x.q;
}

static inline br_u128 __v_phaddw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 4; ++i) {
        r.w[i] = (uint16_t)(x.w[2 * i] + x.w[2 * i + 1]);
        r.w[i + 4] = (uint16_t)(y.w[2 * i] + y.w[2 * i + 1]);
    }
    return r.q;
}

static inline br_u128 __v_phaddd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    r.d[0] = x.d[0] + x.d[1];
    r.d[1] = x.d[2] + x.d[3];
    r.d[2] = y.d[0] + y.d[1];
    r.d[3] = y.d[2] + y.d[3];
    return r.q;
}

static inline br_u128 __v_phaddsw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 4; ++i) {
        r.sw[i] = br_sat_i16((int32_t)x.sw[2 * i] + x.sw[2 * i + 1]);
        r.sw[i + 4] = br_sat_i16((int32_t)y.sw[2 * i] + y.sw[2 * i + 1]);
    }
    return r.q;
}

static inline br_u128 __v_phsubw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 4; ++i) {
        r.w[i] = (uint16_t)(x.w[2 * i] - x.w[2 * i + 1]);
        r.w[i + 4] = (uint16_t)(y.w[2 * i] - y.w[2 * i + 1]);
    }
    return r.q;
}

static inline br_u128 __v_phsubd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    r.d[0] = x.d[0] - x.d[1];
    r.d[1] = x.d[2] - x.d[3];
    r.d[2] = y.d[0] - y.d[1];
    r.d[3] = y.d[2] - y.d[3];
    return r.q;
}

static inline br_u128 __v_phsubsw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 4; ++i) {
        r.sw[i] = br_sat_i16((int32_t)x.sw[2 * i] - x.sw[2 * i + 1]);
        r.sw[i + 4] = br_sat_i16((int32_t)y.sw[2 * i] - y.sw[2 * i + 1]);
    }
    return r.q;
}

static inline br_u128 __v_pmaddubsw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 8; ++i) {
        int32_t p0 = (int32_t)x.b[2 * i] * (int32_t)y.sb[2 * i];
        int32_t p1 = (int32_t)x.b[2 * i + 1] * (int32_t)y.sb[2 * i + 1];
        r.sw[i] = br_sat_i16(p0 + p1);
    }
    return r.q;
}

static inline br_u128 __v_pmulhrsw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 8; ++i) {
        int32_t p = (int32_t)x.sw[i] * (int32_t)y.sw[i];
        r.sw[i] = (int16_t)((p + 0x4000) >> 15);
    }
    return r.q;
}

static inline br_u128 __v_pshufb(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 16; ++i)
        r.b[i] = (y.b[i] & 0x80) ? 0 : x.b[y.b[i] & 15];
    return r.q;
}

static inline uint16_t br_sat_u16(int32_t v)
{
    if (v < 0) return 0;
    if (v > 65535) return 65535;
    return (uint16_t)v;
}

static inline br_u128 __v_pminuw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 8; ++i) x.w[i] = (x.w[i] < y.w[i]) ? x.w[i] : y.w[i];
    return x.q;
}

static inline br_u128 __v_pmaxuw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 8; ++i) x.w[i] = (x.w[i] > y.w[i]) ? x.w[i] : y.w[i];
    return x.q;
}

static inline br_u128 __v_pminud(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 4; ++i) x.d[i] = (x.d[i] < y.d[i]) ? x.d[i] : y.d[i];
    return x.q;
}

static inline br_u128 __v_pmaxud(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 4; ++i) x.d[i] = (x.d[i] > y.d[i]) ? x.d[i] : y.d[i];
    return x.q;
}

static inline br_u128 __v_pminsb(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 16; ++i) x.sb[i] = (x.sb[i] < y.sb[i]) ? x.sb[i] : y.sb[i];
    return x.q;
}

static inline br_u128 __v_pmaxsb(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 16; ++i) x.sb[i] = (x.sb[i] > y.sb[i]) ? x.sb[i] : y.sb[i];
    return x.q;
}

static inline br_u128 __v_pminsd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 4; ++i) x.sd[i] = (x.sd[i] < y.sd[i]) ? x.sd[i] : y.sd[i];
    return x.q;
}

static inline br_u128 __v_pmaxsd(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 4; ++i) x.sd[i] = (x.sd[i] > y.sd[i]) ? x.sd[i] : y.sd[i];
    return x.q;
}

static inline br_u128 __v_pmulld(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b};
    for (int i = 0; i < 4; ++i) x.d[i] = x.d[i] * y.d[i];
    return x.q;
}

static inline br_u128 __v_pmuldq(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    r.sqw[0] = (int64_t)x.sd[0] * (int64_t)y.sd[0];
    r.sqw[1] = (int64_t)x.sd[2] * (int64_t)y.sd[2];
    return r.q;
}

static inline br_u128 __v_packusdw(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 4; ++i) {
        r.w[i] = br_sat_u16(x.sd[i]);
        r.w[i + 4] = br_sat_u16(y.sd[i]);
    }
    return r.q;
}

static inline br_u128 __v_pcmpeqq(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 2; ++i) r.qw[i] = (x.qw[i] == y.qw[i]) ? ~(uint64_t)0 : 0;
    return r.q;
}

static inline br_u128 __v_pcmpgtq(br_u128 a, br_u128 b)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 2; ++i) r.qw[i] = (x.sqw[i] > y.sqw[i]) ? ~(uint64_t)0 : 0;
    return r.q;
}

static inline br_u128 __v_pmovsxbw(br_u128 a)
{
    br_vec x = {.q = a}, r = {.q = 0};
    for (int i = 0; i < 8; ++i) r.sw[i] = x.sb[i];
    return r.q;
}

static inline br_u128 __v_pmovsxbd(br_u128 a)
{
    br_vec x = {.q = a}, r = {.q = 0};
    for (int i = 0; i < 4; ++i) r.sd[i] = x.sb[i];
    return r.q;
}

static inline br_u128 __v_pmovsxbq(br_u128 a)
{
    br_vec x = {.q = a}, r = {.q = 0};
    for (int i = 0; i < 2; ++i) r.sqw[i] = x.sb[i];
    return r.q;
}

static inline br_u128 __v_pmovsxwd(br_u128 a)
{
    br_vec x = {.q = a}, r = {.q = 0};
    for (int i = 0; i < 4; ++i) r.sd[i] = x.sw[i];
    return r.q;
}

static inline br_u128 __v_pmovsxwq(br_u128 a)
{
    br_vec x = {.q = a}, r = {.q = 0};
    for (int i = 0; i < 2; ++i) r.sqw[i] = x.sw[i];
    return r.q;
}

static inline br_u128 __v_pmovsxdq(br_u128 a)
{
    br_vec x = {.q = a}, r = {.q = 0};
    for (int i = 0; i < 2; ++i) r.sqw[i] = x.sd[i];
    return r.q;
}

static inline br_u128 __v_pmovzxbw(br_u128 a)
{
    br_vec x = {.q = a}, r = {.q = 0};
    for (int i = 0; i < 8; ++i) r.w[i] = x.b[i];
    return r.q;
}

static inline br_u128 __v_pmovzxbd(br_u128 a)
{
    br_vec x = {.q = a}, r = {.q = 0};
    for (int i = 0; i < 4; ++i) r.d[i] = x.b[i];
    return r.q;
}

static inline br_u128 __v_pmovzxbq(br_u128 a)
{
    br_vec x = {.q = a}, r = {.q = 0};
    for (int i = 0; i < 2; ++i) r.qw[i] = x.b[i];
    return r.q;
}

static inline br_u128 __v_pmovzxwd(br_u128 a)
{
    br_vec x = {.q = a}, r = {.q = 0};
    for (int i = 0; i < 4; ++i) r.d[i] = x.w[i];
    return r.q;
}

static inline br_u128 __v_pmovzxwq(br_u128 a)
{
    br_vec x = {.q = a}, r = {.q = 0};
    for (int i = 0; i < 2; ++i) r.qw[i] = x.w[i];
    return r.q;
}

static inline br_u128 __v_pmovzxdq(br_u128 a)
{
    br_vec x = {.q = a}, r = {.q = 0};
    for (int i = 0; i < 2; ++i) r.qw[i] = x.d[i];
    return r.q;
}

static inline br_u128 __v_phminposuw(br_u128 a)
{
    br_vec x = {.q = a}, r = {.q = 0};
    uint16_t best = x.w[0];
    uint16_t idx = 0;
    for (int i = 1; i < 8; ++i) {
        if (x.w[i] < best) {
            best = x.w[i];
            idx = (uint16_t)i;
        }
    }
    r.w[0] = best;
    r.w[1] = idx;
    return r.q;
}

static inline br_u128 __v_blendps(br_u128 a, br_u128 b, int imm)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 4; ++i)
        r.f[i] = (imm & (1 << i)) ? y.f[i] : x.f[i];
    return r.q;
}

static inline br_u128 __v_blendpd(br_u128 a, br_u128 b, int imm)
{
    br_vec x = {.q = a}, y = {.q = b}, r;
    for (int i = 0; i < 2; ++i)
        r.df[i] = (imm & (1 << i)) ? y.df[i] : x.df[i];
    return r.q;
}

static inline br_u128 __v_pblendvb(br_u128 a, br_u128 b, br_u128 m)
{
    br_vec x = {.q = a}, y = {.q = b}, mm = {.q = m}, r;
    for (int i = 0; i < 16; ++i)
        r.b[i] = (mm.b[i] & 0x80) ? y.b[i] : x.b[i];
    return r.q;
}

static inline br_u128 __v_blendvps(br_u128 a, br_u128 b, br_u128 m)
{
    br_vec x = {.q = a}, y = {.q = b}, mm = {.q = m}, r;
    for (int i = 0; i < 4; ++i)
        r.f[i] = (mm.d[i] & 0x80000000u) ? y.f[i] : x.f[i];
    return r.q;
}

static inline br_u128 __v_blendvpd(br_u128 a, br_u128 b, br_u128 m)
{
    br_vec x = {.q = a}, y = {.q = b}, mm = {.q = m}, r;
    for (int i = 0; i < 2; ++i)
        r.df[i] = (mm.qw[i] >> 63) ? y.df[i] : x.df[i];
    return r.q;
}

static inline br_u128 __v_insertps(br_u128 d, br_u128 s, int imm)
{
    br_vec y = {.q = s}, r = {.q = d};
    r.f[(imm >> 4) & 3] = y.f[(imm >> 6) & 3];
    for (int i = 0; i < 4; ++i)
        if (imm & (1 << i)) r.f[i] = 0.0f;
    return r.q;
}

static inline br_u128 __v_pinsrb(br_u128 a, uint64_t v, int imm)
{
    br_vec x = {.q = a};
    x.b[imm & 15] = (uint8_t)v;
    return x.q;
}

static inline br_u128 __v_pinsrd(br_u128 a, uint64_t v, int imm)
{
    br_vec x = {.q = a};
    x.d[imm & 3] = (uint32_t)v;
    return x.q;
}

static inline br_u128 __v_pinsrq(br_u128 a, uint64_t v, int imm)
{
    br_vec x = {.q = a};
    x.qw[imm & 1] = v;
    return x.q;
}

static inline float br_roundssf(float v, int imm)
{
#if defined(__x86_64__) || defined(__i386__)
    float r;
    switch (imm & 7) {
    case 0: __asm__("roundss $0, %1, %0" : "=x"(r) : "x"(v)); break;
    case 1: __asm__("roundss $1, %1, %0" : "=x"(r) : "x"(v)); break;
    case 2: __asm__("roundss $2, %1, %0" : "=x"(r) : "x"(v)); break;
    case 3: __asm__("roundss $3, %1, %0" : "=x"(r) : "x"(v)); break;
    case 4: __asm__("roundss $4, %1, %0" : "=x"(r) : "x"(v)); break;
    case 5: __asm__("roundss $5, %1, %0" : "=x"(r) : "x"(v)); break;
    case 6: __asm__("roundss $6, %1, %0" : "=x"(r) : "x"(v)); break;
    default: __asm__("roundss $7, %1, %0" : "=x"(r) : "x"(v)); break;
    }
    return r;
#else
    switch (imm & 3) {
    case 1: return __builtin_floorf(v);
    case 2: return __builtin_ceilf(v);
    case 3: return __builtin_truncf(v);
    default: return __builtin_nearbyintf(v);
    }
#endif
}

static inline double br_roundsdd(double v, int imm)
{
#if defined(__x86_64__) || defined(__i386__)
    double r;
    switch (imm & 7) {
    case 0: __asm__("roundsd $0, %1, %0" : "=x"(r) : "x"(v)); break;
    case 1: __asm__("roundsd $1, %1, %0" : "=x"(r) : "x"(v)); break;
    case 2: __asm__("roundsd $2, %1, %0" : "=x"(r) : "x"(v)); break;
    case 3: __asm__("roundsd $3, %1, %0" : "=x"(r) : "x"(v)); break;
    case 4: __asm__("roundsd $4, %1, %0" : "=x"(r) : "x"(v)); break;
    case 5: __asm__("roundsd $5, %1, %0" : "=x"(r) : "x"(v)); break;
    case 6: __asm__("roundsd $6, %1, %0" : "=x"(r) : "x"(v)); break;
    default: __asm__("roundsd $7, %1, %0" : "=x"(r) : "x"(v)); break;
    }
    return r;
#else
    switch (imm & 3) {
    case 1: return __builtin_floor(v);
    case 2: return __builtin_ceil(v);
    case 3: return __builtin_trunc(v);
    default: return __builtin_nearbyint(v);
    }
#endif
}

static inline br_u128 __v_roundps(br_u128 a, int imm)
{
    br_vec x = {.q = a}, r = {.q = 0};
    for (int i = 0; i < 4; ++i) r.f[i] = br_roundssf(x.f[i], imm);
    return r.q;
}

static inline br_u128 __v_roundpd(br_u128 a, int imm)
{
    br_vec x = {.q = a}, r = {.q = 0};
    for (int i = 0; i < 2; ++i) r.df[i] = br_roundsdd(x.df[i], imm);
    return r.q;
}

static inline uint32_t br_crc32c_byte(uint32_t crc, uint8_t v)
{
    crc ^= v;
    for (int i = 0; i < 8; ++i)
        crc = (crc >> 1) ^ (0x82F63B78u & (0u - (crc & 1u)));
    return crc;
}

static inline uint32_t br_crc32c_u8(uint32_t crc, uint8_t v)
{
    return br_crc32c_byte(crc, v);
}

static inline uint32_t br_crc32c_u16(uint32_t crc, uint16_t v)
{
    crc = br_crc32c_byte(crc, (uint8_t)v);
    return br_crc32c_byte(crc, (uint8_t)(v >> 8));
}

static inline uint32_t br_crc32c_u32(uint32_t crc, uint32_t v)
{
    crc = br_crc32c_byte(crc, (uint8_t)v);
    crc = br_crc32c_byte(crc, (uint8_t)(v >> 8));
    crc = br_crc32c_byte(crc, (uint8_t)(v >> 16));
    return br_crc32c_byte(crc, (uint8_t)(v >> 24));
}

static inline uint32_t br_crc32c_u64(uint32_t crc, uint64_t v)
{
    crc = br_crc32c_u32(crc, (uint32_t)v);
    return br_crc32c_u32(crc, (uint32_t)(v >> 32));
}

static inline br_u128 __v_dpps(br_u128 d, br_u128 s, int imm)
{
    union { br_u128 q; br_f4 v; } a, b;
    a.q = d;
    b.q = s;
#if defined(__x86_64__) || defined(__i386__)
#define BR_DPPS_CASE(N) case N: __asm__("dpps $" #N ", %1, %0" : "+x"(a.v) : "x"(b.v)); break;
    switch (imm & 255) {
            BR_DPPS_CASE(0) BR_DPPS_CASE(1) BR_DPPS_CASE(2) BR_DPPS_CASE(3)
            BR_DPPS_CASE(4) BR_DPPS_CASE(5) BR_DPPS_CASE(6) BR_DPPS_CASE(7)
            BR_DPPS_CASE(8) BR_DPPS_CASE(9) BR_DPPS_CASE(10) BR_DPPS_CASE(11)
            BR_DPPS_CASE(12) BR_DPPS_CASE(13) BR_DPPS_CASE(14) BR_DPPS_CASE(15)
            BR_DPPS_CASE(16) BR_DPPS_CASE(17) BR_DPPS_CASE(18) BR_DPPS_CASE(19)
            BR_DPPS_CASE(20) BR_DPPS_CASE(21) BR_DPPS_CASE(22) BR_DPPS_CASE(23)
            BR_DPPS_CASE(24) BR_DPPS_CASE(25) BR_DPPS_CASE(26) BR_DPPS_CASE(27)
            BR_DPPS_CASE(28) BR_DPPS_CASE(29) BR_DPPS_CASE(30) BR_DPPS_CASE(31)
            BR_DPPS_CASE(32) BR_DPPS_CASE(33) BR_DPPS_CASE(34) BR_DPPS_CASE(35)
            BR_DPPS_CASE(36) BR_DPPS_CASE(37) BR_DPPS_CASE(38) BR_DPPS_CASE(39)
            BR_DPPS_CASE(40) BR_DPPS_CASE(41) BR_DPPS_CASE(42) BR_DPPS_CASE(43)
            BR_DPPS_CASE(44) BR_DPPS_CASE(45) BR_DPPS_CASE(46) BR_DPPS_CASE(47)
            BR_DPPS_CASE(48) BR_DPPS_CASE(49) BR_DPPS_CASE(50) BR_DPPS_CASE(51)
            BR_DPPS_CASE(52) BR_DPPS_CASE(53) BR_DPPS_CASE(54) BR_DPPS_CASE(55)
            BR_DPPS_CASE(56) BR_DPPS_CASE(57) BR_DPPS_CASE(58) BR_DPPS_CASE(59)
            BR_DPPS_CASE(60) BR_DPPS_CASE(61) BR_DPPS_CASE(62) BR_DPPS_CASE(63)
            BR_DPPS_CASE(64) BR_DPPS_CASE(65) BR_DPPS_CASE(66) BR_DPPS_CASE(67)
            BR_DPPS_CASE(68) BR_DPPS_CASE(69) BR_DPPS_CASE(70) BR_DPPS_CASE(71)
            BR_DPPS_CASE(72) BR_DPPS_CASE(73) BR_DPPS_CASE(74) BR_DPPS_CASE(75)
            BR_DPPS_CASE(76) BR_DPPS_CASE(77) BR_DPPS_CASE(78) BR_DPPS_CASE(79)
            BR_DPPS_CASE(80) BR_DPPS_CASE(81) BR_DPPS_CASE(82) BR_DPPS_CASE(83)
            BR_DPPS_CASE(84) BR_DPPS_CASE(85) BR_DPPS_CASE(86) BR_DPPS_CASE(87)
            BR_DPPS_CASE(88) BR_DPPS_CASE(89) BR_DPPS_CASE(90) BR_DPPS_CASE(91)
            BR_DPPS_CASE(92) BR_DPPS_CASE(93) BR_DPPS_CASE(94) BR_DPPS_CASE(95)
            BR_DPPS_CASE(96) BR_DPPS_CASE(97) BR_DPPS_CASE(98) BR_DPPS_CASE(99)
            BR_DPPS_CASE(100) BR_DPPS_CASE(101) BR_DPPS_CASE(102) BR_DPPS_CASE(103)
            BR_DPPS_CASE(104) BR_DPPS_CASE(105) BR_DPPS_CASE(106) BR_DPPS_CASE(107)
            BR_DPPS_CASE(108) BR_DPPS_CASE(109) BR_DPPS_CASE(110) BR_DPPS_CASE(111)
            BR_DPPS_CASE(112) BR_DPPS_CASE(113) BR_DPPS_CASE(114) BR_DPPS_CASE(115)
            BR_DPPS_CASE(116) BR_DPPS_CASE(117) BR_DPPS_CASE(118) BR_DPPS_CASE(119)
            BR_DPPS_CASE(120) BR_DPPS_CASE(121) BR_DPPS_CASE(122) BR_DPPS_CASE(123)
            BR_DPPS_CASE(124) BR_DPPS_CASE(125) BR_DPPS_CASE(126) BR_DPPS_CASE(127)
            BR_DPPS_CASE(128) BR_DPPS_CASE(129) BR_DPPS_CASE(130) BR_DPPS_CASE(131)
            BR_DPPS_CASE(132) BR_DPPS_CASE(133) BR_DPPS_CASE(134) BR_DPPS_CASE(135)
            BR_DPPS_CASE(136) BR_DPPS_CASE(137) BR_DPPS_CASE(138) BR_DPPS_CASE(139)
            BR_DPPS_CASE(140) BR_DPPS_CASE(141) BR_DPPS_CASE(142) BR_DPPS_CASE(143)
            BR_DPPS_CASE(144) BR_DPPS_CASE(145) BR_DPPS_CASE(146) BR_DPPS_CASE(147)
            BR_DPPS_CASE(148) BR_DPPS_CASE(149) BR_DPPS_CASE(150) BR_DPPS_CASE(151)
            BR_DPPS_CASE(152) BR_DPPS_CASE(153) BR_DPPS_CASE(154) BR_DPPS_CASE(155)
            BR_DPPS_CASE(156) BR_DPPS_CASE(157) BR_DPPS_CASE(158) BR_DPPS_CASE(159)
            BR_DPPS_CASE(160) BR_DPPS_CASE(161) BR_DPPS_CASE(162) BR_DPPS_CASE(163)
            BR_DPPS_CASE(164) BR_DPPS_CASE(165) BR_DPPS_CASE(166) BR_DPPS_CASE(167)
            BR_DPPS_CASE(168) BR_DPPS_CASE(169) BR_DPPS_CASE(170) BR_DPPS_CASE(171)
            BR_DPPS_CASE(172) BR_DPPS_CASE(173) BR_DPPS_CASE(174) BR_DPPS_CASE(175)
            BR_DPPS_CASE(176) BR_DPPS_CASE(177) BR_DPPS_CASE(178) BR_DPPS_CASE(179)
            BR_DPPS_CASE(180) BR_DPPS_CASE(181) BR_DPPS_CASE(182) BR_DPPS_CASE(183)
            BR_DPPS_CASE(184) BR_DPPS_CASE(185) BR_DPPS_CASE(186) BR_DPPS_CASE(187)
            BR_DPPS_CASE(188) BR_DPPS_CASE(189) BR_DPPS_CASE(190) BR_DPPS_CASE(191)
            BR_DPPS_CASE(192) BR_DPPS_CASE(193) BR_DPPS_CASE(194) BR_DPPS_CASE(195)
            BR_DPPS_CASE(196) BR_DPPS_CASE(197) BR_DPPS_CASE(198) BR_DPPS_CASE(199)
            BR_DPPS_CASE(200) BR_DPPS_CASE(201) BR_DPPS_CASE(202) BR_DPPS_CASE(203)
            BR_DPPS_CASE(204) BR_DPPS_CASE(205) BR_DPPS_CASE(206) BR_DPPS_CASE(207)
            BR_DPPS_CASE(208) BR_DPPS_CASE(209) BR_DPPS_CASE(210) BR_DPPS_CASE(211)
            BR_DPPS_CASE(212) BR_DPPS_CASE(213) BR_DPPS_CASE(214) BR_DPPS_CASE(215)
            BR_DPPS_CASE(216) BR_DPPS_CASE(217) BR_DPPS_CASE(218) BR_DPPS_CASE(219)
            BR_DPPS_CASE(220) BR_DPPS_CASE(221) BR_DPPS_CASE(222) BR_DPPS_CASE(223)
            BR_DPPS_CASE(224) BR_DPPS_CASE(225) BR_DPPS_CASE(226) BR_DPPS_CASE(227)
            BR_DPPS_CASE(228) BR_DPPS_CASE(229) BR_DPPS_CASE(230) BR_DPPS_CASE(231)
            BR_DPPS_CASE(232) BR_DPPS_CASE(233) BR_DPPS_CASE(234) BR_DPPS_CASE(235)
            BR_DPPS_CASE(236) BR_DPPS_CASE(237) BR_DPPS_CASE(238) BR_DPPS_CASE(239)
            BR_DPPS_CASE(240) BR_DPPS_CASE(241) BR_DPPS_CASE(242) BR_DPPS_CASE(243)
            BR_DPPS_CASE(244) BR_DPPS_CASE(245) BR_DPPS_CASE(246) BR_DPPS_CASE(247)
            BR_DPPS_CASE(248) BR_DPPS_CASE(249) BR_DPPS_CASE(250) BR_DPPS_CASE(251)
            BR_DPPS_CASE(252) BR_DPPS_CASE(253) BR_DPPS_CASE(254) BR_DPPS_CASE(255)
        default: break;
    }
#undef BR_DPPS_CASE
    return a.q;
#else
    br_vec x = {.q = d}, y = {.q = s}, r = {.q = 0};
    float p0 = (imm & 0x10) ? x.f[0] * y.f[0] : 0.0f;
    float p1 = (imm & 0x20) ? x.f[1] * y.f[1] : 0.0f;
    float p2 = (imm & 0x40) ? x.f[2] * y.f[2] : 0.0f;
    float p3 = (imm & 0x80) ? x.f[3] * y.f[3] : 0.0f;
    float sum = (p0 + p1) + (p2 + p3);
    for (int i = 0; i < 4; ++i)
        if (imm & (1 << i)) r.f[i] = sum;
    return r.q;
#endif
}

static inline br_u128 __v_dppd(br_u128 d, br_u128 s, int imm)
{
    union { br_u128 q; br_f2d v; } a, b;
    a.q = d;
    b.q = s;
#if defined(__x86_64__) || defined(__i386__)
#define BR_DPPD_CASE(N) case N: __asm__("dppd $" #N ", %1, %0" : "+x"(a.v) : "x"(b.v)); break;
    switch (imm & 255) {
            BR_DPPD_CASE(0) BR_DPPD_CASE(1) BR_DPPD_CASE(2) BR_DPPD_CASE(3)
            BR_DPPD_CASE(4) BR_DPPD_CASE(5) BR_DPPD_CASE(6) BR_DPPD_CASE(7)
            BR_DPPD_CASE(8) BR_DPPD_CASE(9) BR_DPPD_CASE(10) BR_DPPD_CASE(11)
            BR_DPPD_CASE(12) BR_DPPD_CASE(13) BR_DPPD_CASE(14) BR_DPPD_CASE(15)
            BR_DPPD_CASE(16) BR_DPPD_CASE(17) BR_DPPD_CASE(18) BR_DPPD_CASE(19)
            BR_DPPD_CASE(20) BR_DPPD_CASE(21) BR_DPPD_CASE(22) BR_DPPD_CASE(23)
            BR_DPPD_CASE(24) BR_DPPD_CASE(25) BR_DPPD_CASE(26) BR_DPPD_CASE(27)
            BR_DPPD_CASE(28) BR_DPPD_CASE(29) BR_DPPD_CASE(30) BR_DPPD_CASE(31)
            BR_DPPD_CASE(32) BR_DPPD_CASE(33) BR_DPPD_CASE(34) BR_DPPD_CASE(35)
            BR_DPPD_CASE(36) BR_DPPD_CASE(37) BR_DPPD_CASE(38) BR_DPPD_CASE(39)
            BR_DPPD_CASE(40) BR_DPPD_CASE(41) BR_DPPD_CASE(42) BR_DPPD_CASE(43)
            BR_DPPD_CASE(44) BR_DPPD_CASE(45) BR_DPPD_CASE(46) BR_DPPD_CASE(47)
            BR_DPPD_CASE(48) BR_DPPD_CASE(49) BR_DPPD_CASE(50) BR_DPPD_CASE(51)
            BR_DPPD_CASE(52) BR_DPPD_CASE(53) BR_DPPD_CASE(54) BR_DPPD_CASE(55)
            BR_DPPD_CASE(56) BR_DPPD_CASE(57) BR_DPPD_CASE(58) BR_DPPD_CASE(59)
            BR_DPPD_CASE(60) BR_DPPD_CASE(61) BR_DPPD_CASE(62) BR_DPPD_CASE(63)
            BR_DPPD_CASE(64) BR_DPPD_CASE(65) BR_DPPD_CASE(66) BR_DPPD_CASE(67)
            BR_DPPD_CASE(68) BR_DPPD_CASE(69) BR_DPPD_CASE(70) BR_DPPD_CASE(71)
            BR_DPPD_CASE(72) BR_DPPD_CASE(73) BR_DPPD_CASE(74) BR_DPPD_CASE(75)
            BR_DPPD_CASE(76) BR_DPPD_CASE(77) BR_DPPD_CASE(78) BR_DPPD_CASE(79)
            BR_DPPD_CASE(80) BR_DPPD_CASE(81) BR_DPPD_CASE(82) BR_DPPD_CASE(83)
            BR_DPPD_CASE(84) BR_DPPD_CASE(85) BR_DPPD_CASE(86) BR_DPPD_CASE(87)
            BR_DPPD_CASE(88) BR_DPPD_CASE(89) BR_DPPD_CASE(90) BR_DPPD_CASE(91)
            BR_DPPD_CASE(92) BR_DPPD_CASE(93) BR_DPPD_CASE(94) BR_DPPD_CASE(95)
            BR_DPPD_CASE(96) BR_DPPD_CASE(97) BR_DPPD_CASE(98) BR_DPPD_CASE(99)
            BR_DPPD_CASE(100) BR_DPPD_CASE(101) BR_DPPD_CASE(102) BR_DPPD_CASE(103)
            BR_DPPD_CASE(104) BR_DPPD_CASE(105) BR_DPPD_CASE(106) BR_DPPD_CASE(107)
            BR_DPPD_CASE(108) BR_DPPD_CASE(109) BR_DPPD_CASE(110) BR_DPPD_CASE(111)
            BR_DPPD_CASE(112) BR_DPPD_CASE(113) BR_DPPD_CASE(114) BR_DPPD_CASE(115)
            BR_DPPD_CASE(116) BR_DPPD_CASE(117) BR_DPPD_CASE(118) BR_DPPD_CASE(119)
            BR_DPPD_CASE(120) BR_DPPD_CASE(121) BR_DPPD_CASE(122) BR_DPPD_CASE(123)
            BR_DPPD_CASE(124) BR_DPPD_CASE(125) BR_DPPD_CASE(126) BR_DPPD_CASE(127)
            BR_DPPD_CASE(128) BR_DPPD_CASE(129) BR_DPPD_CASE(130) BR_DPPD_CASE(131)
            BR_DPPD_CASE(132) BR_DPPD_CASE(133) BR_DPPD_CASE(134) BR_DPPD_CASE(135)
            BR_DPPD_CASE(136) BR_DPPD_CASE(137) BR_DPPD_CASE(138) BR_DPPD_CASE(139)
            BR_DPPD_CASE(140) BR_DPPD_CASE(141) BR_DPPD_CASE(142) BR_DPPD_CASE(143)
            BR_DPPD_CASE(144) BR_DPPD_CASE(145) BR_DPPD_CASE(146) BR_DPPD_CASE(147)
            BR_DPPD_CASE(148) BR_DPPD_CASE(149) BR_DPPD_CASE(150) BR_DPPD_CASE(151)
            BR_DPPD_CASE(152) BR_DPPD_CASE(153) BR_DPPD_CASE(154) BR_DPPD_CASE(155)
            BR_DPPD_CASE(156) BR_DPPD_CASE(157) BR_DPPD_CASE(158) BR_DPPD_CASE(159)
            BR_DPPD_CASE(160) BR_DPPD_CASE(161) BR_DPPD_CASE(162) BR_DPPD_CASE(163)
            BR_DPPD_CASE(164) BR_DPPD_CASE(165) BR_DPPD_CASE(166) BR_DPPD_CASE(167)
            BR_DPPD_CASE(168) BR_DPPD_CASE(169) BR_DPPD_CASE(170) BR_DPPD_CASE(171)
            BR_DPPD_CASE(172) BR_DPPD_CASE(173) BR_DPPD_CASE(174) BR_DPPD_CASE(175)
            BR_DPPD_CASE(176) BR_DPPD_CASE(177) BR_DPPD_CASE(178) BR_DPPD_CASE(179)
            BR_DPPD_CASE(180) BR_DPPD_CASE(181) BR_DPPD_CASE(182) BR_DPPD_CASE(183)
            BR_DPPD_CASE(184) BR_DPPD_CASE(185) BR_DPPD_CASE(186) BR_DPPD_CASE(187)
            BR_DPPD_CASE(188) BR_DPPD_CASE(189) BR_DPPD_CASE(190) BR_DPPD_CASE(191)
            BR_DPPD_CASE(192) BR_DPPD_CASE(193) BR_DPPD_CASE(194) BR_DPPD_CASE(195)
            BR_DPPD_CASE(196) BR_DPPD_CASE(197) BR_DPPD_CASE(198) BR_DPPD_CASE(199)
            BR_DPPD_CASE(200) BR_DPPD_CASE(201) BR_DPPD_CASE(202) BR_DPPD_CASE(203)
            BR_DPPD_CASE(204) BR_DPPD_CASE(205) BR_DPPD_CASE(206) BR_DPPD_CASE(207)
            BR_DPPD_CASE(208) BR_DPPD_CASE(209) BR_DPPD_CASE(210) BR_DPPD_CASE(211)
            BR_DPPD_CASE(212) BR_DPPD_CASE(213) BR_DPPD_CASE(214) BR_DPPD_CASE(215)
            BR_DPPD_CASE(216) BR_DPPD_CASE(217) BR_DPPD_CASE(218) BR_DPPD_CASE(219)
            BR_DPPD_CASE(220) BR_DPPD_CASE(221) BR_DPPD_CASE(222) BR_DPPD_CASE(223)
            BR_DPPD_CASE(224) BR_DPPD_CASE(225) BR_DPPD_CASE(226) BR_DPPD_CASE(227)
            BR_DPPD_CASE(228) BR_DPPD_CASE(229) BR_DPPD_CASE(230) BR_DPPD_CASE(231)
            BR_DPPD_CASE(232) BR_DPPD_CASE(233) BR_DPPD_CASE(234) BR_DPPD_CASE(235)
            BR_DPPD_CASE(236) BR_DPPD_CASE(237) BR_DPPD_CASE(238) BR_DPPD_CASE(239)
            BR_DPPD_CASE(240) BR_DPPD_CASE(241) BR_DPPD_CASE(242) BR_DPPD_CASE(243)
            BR_DPPD_CASE(244) BR_DPPD_CASE(245) BR_DPPD_CASE(246) BR_DPPD_CASE(247)
            BR_DPPD_CASE(248) BR_DPPD_CASE(249) BR_DPPD_CASE(250) BR_DPPD_CASE(251)
            BR_DPPD_CASE(252) BR_DPPD_CASE(253) BR_DPPD_CASE(254) BR_DPPD_CASE(255)
        default: break;
    }
#undef BR_DPPD_CASE
    return a.q;
#else
    br_vec x = {.q = d}, y = {.q = s}, r = {.q = 0};
    double p0 = (imm & 0x10) ? x.df[0] * y.df[0] : 0.0;
    double p1 = (imm & 0x20) ? x.df[1] * y.df[1] : 0.0;
    double sum = p0 + p1;
    if (imm & 1) r.df[0] = sum;
    if (imm & 2) r.df[1] = sum;
    return r.q;
#endif
}

static inline br_u128 __v_mpsadbw(br_u128 d, br_u128 s, int imm)
{
    br_vec a = {.q = d}, b = {.q = s}, r;
    int off_a = (imm & 4) ? 4 : 0;
    int off_b = (imm & 3) * 4;
    for (int i = 0; i < 8; ++i) {
        uint32_t sum = 0;
        for (int j = 0; j < 4; ++j) {
            int av = a.b[off_a + i + j];
            int bv = b.b[off_b + j];
            sum += (uint32_t)(av >= bv ? av - bv : bv - av);
        }
        r.w[i] = (uint16_t)sum;
    }
    return r.q;
}

/* ------------------------------------------------------------------ *
 * 2.9b  SSE4.2 string compare and masked/stream moves
 * ------------------------------------------------------------------ */
typedef struct {
    br_u128 mask;
    uint32_t idx;
    uint32_t flags;
} br_pcmp_result;

static inline int br_pcmp_get_el(br_vec v, int i, int word, int sg)
{
    if (word)
        return sg ? (int)v.sw[i] : (int)v.w[i];
    return sg ? (int)v.sb[i] : (int)v.b[i];
}

static inline br_pcmp_result br_pcmp_core(br_u128 a, br_u128 b,
                                          int explicit_len,
                                          uint32_t la, uint32_t lb, int imm)
{
    int word = imm & 1;
    int sg = (imm >> 1) & 1;
    int n = word ? 8 : 16;
    br_vec va = {.q = a}, vb = {.q = b};
    uint32_t full = n == 16 ? 0xffffu : 0xffu;
    int len1 = n, len2 = n;
    int64_t abs_la = 0, abs_lb = 0;
    int i, j;

    if (explicit_len) {
        int32_t vla = (int32_t)la;
        int32_t vlb = (int32_t)lb;
        abs_la = vla < 0 ? -(int64_t)vla : (int64_t)vla;
        abs_lb = vlb < 0 ? -(int64_t)vlb : (int64_t)vlb;
        len1 = abs_la > n ? n : (int)abs_la;
        len2 = abs_lb > n ? n : (int)abs_lb;
    } else {
        for (i = 0; i < n; ++i) {
            if (br_pcmp_get_el(va, i, word, sg) == 0) {
                len1 = i;
                break;
            }
        }
        for (i = 0; i < n; ++i) {
            if (br_pcmp_get_el(vb, i, word, sg) == 0) {
                len2 = i;
                break;
            }
        }
    }

    uint32_t res1 = 0;
    int mode = (imm >> 2) & 3;
    if (mode == 0) {
        for (j = 0; j < n; ++j) {
            if (j >= len2)
                continue;
            int bv = br_pcmp_get_el(vb, j, word, sg);
            for (i = 0; i < n; ++i) {
                if (i < len1 && br_pcmp_get_el(va, i, word, sg) == bv) {
                    res1 |= (uint32_t)1 << j;
                    break;
                }
            }
        }
    } else if (mode == 1) {
        for (j = 0; j < n; ++j) {
            if (j >= len2)
                continue;
            int bv = br_pcmp_get_el(vb, j, word, sg);
            for (i = 0; i + 1 < n; i += 2) {
                if (i + 1 >= len1)
                    continue;
                int lo = br_pcmp_get_el(va, i, word, sg);
                int hi = br_pcmp_get_el(va, i + 1, word, sg);
                if (bv >= lo && bv <= hi) {
                    res1 |= (uint32_t)1 << j;
                    break;
                }
            }
        }
    } else if (mode == 2) {
        for (i = 0; i < n; ++i) {
            if (i >= len1 && i >= len2) {
                res1 |= (uint32_t)1 << i;
            } else if (i < len1 && i < len2 &&
                       br_pcmp_get_el(va, i, word, sg) ==
                       br_pcmp_get_el(vb, i, word, sg)) {
                res1 |= (uint32_t)1 << i;
            }
        }
    } else {
        res1 = full;
        for (j = 0; j < n; ++j) {
            int ok = 1;
            for (i = 0; i < n - j; ++i) {
                int k = j + i;
                if (i >= len1)
                    continue;
                if (k >= len2 ||
                    br_pcmp_get_el(va, i, word, sg) !=
                    br_pcmp_get_el(vb, k, word, sg)) {
                    ok = 0;
                    break;
                }
            }
            if (!ok)
                res1 &= ~((uint32_t)1 << j);
        }
    }
    res1 &= full;

    uint32_t res2 = res1;
    if (imm & 0x10) {
        if (imm & 0x20) {
            uint32_t vmask = len2 == 0 ? 0u
                : (len2 >= n ? full : (((uint32_t)1 << len2) - 1u));
            res2 ^= vmask & full;
        } else {
            res2 ^= full;
        }
    }
    res2 &= full;

    br_pcmp_result out;
    out.mask = 0;
    out.idx = (uint32_t)n;
    if (imm & 0x40) {
        if (res2) {
            for (i = n; i-- > 0;) {
                if (res2 & ((uint32_t)1 << i)) {
                    out.idx = (uint32_t)i;
                    break;
                }
            }
        }
        for (i = 0; i < n; ++i) {
            if (res2 & ((uint32_t)1 << i)) {
                if (word)
                    out.mask |= (br_u128)0xffff << (16 * i);
                else
                    out.mask |= (br_u128)0xff << (8 * i);
            }
        }
    } else {
        if (res2) {
            for (i = 0; i < n; ++i) {
                if (res2 & ((uint32_t)1 << i)) {
                    out.idx = (uint32_t)i;
                    break;
                }
            }
        }
        out.mask = (br_u128)res2;
    }

    uint32_t cf = res2 != 0;
    uint32_t of = res2 & 1u;
    uint32_t zf, sf;
    if (explicit_len) {
        zf = abs_lb < n;
        sf = abs_la < n;
    } else {
        zf = len2 < n;
        sf = len1 < n;
    }
    out.flags = cf | (zf << 1) | (sf << 2) | (of << 3);
    return out;
}

static inline uint64_t br_pcmpistri_meta(br_u128 a, br_u128 b, int imm)
{
    br_pcmp_result r = br_pcmp_core(a, b, 0, 0, 0, imm);
    return (uint64_t)r.idx | ((uint64_t)(r.flags & 15u) << 32);
}

static inline br_u128 br_pcmpistrm_mask(br_u128 a, br_u128 b, int imm)
{
    return br_pcmp_core(a, b, 0, 0, 0, imm).mask;
}

static inline uint64_t br_pcmpistrm_flags(br_u128 a, br_u128 b, int imm)
{
    return (uint64_t)br_pcmp_core(a, b, 0, 0, 0, imm).flags;
}

static inline uint64_t br_pcmpestri_meta(br_u128 a, br_u128 b,
                                         uint32_t la, uint32_t lb, int imm)
{
    br_pcmp_result r = br_pcmp_core(a, b, 1, la, lb, imm);
    return (uint64_t)r.idx | ((uint64_t)(r.flags & 15u) << 32);
}

static inline br_u128 br_pcmpestrm_mask(br_u128 a, br_u128 b,
                                        uint32_t la, uint32_t lb, int imm)
{
    return br_pcmp_core(a, b, 1, la, lb, imm).mask;
}

static inline uint64_t br_pcmpestrm_flags(br_u128 a, br_u128 b,
                                          uint32_t la, uint32_t lb, int imm)
{
    return (uint64_t)br_pcmp_core(a, b, 1, la, lb, imm).flags;
}

static inline void br_maskmovdqu_store(uint64_t addr, br_u128 data,
                                       br_u128 mask)
{
    br_vec d = {.q = data}, m = {.q = mask};
    unsigned char *p = (unsigned char *)(uintptr_t)addr;
    for (int i = 0; i < 16; ++i) {
        if (m.b[i] & 0x80)
            p[i] = d.b[i];
    }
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

static inline uint64_t __v_extractps(br_u128 a, int imm)
{
    return __v_pextrd(a, imm);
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

static inline uint64_t __clz16(uint64_t v)
{
    uint32_t x = (uint32_t)(uint16_t)v;
    return x ? (uint64_t)((uint32_t)__builtin_clz(x) - 16u) : 16;
}

static inline uint64_t __clz32(uint64_t v)
{
    uint32_t x = (uint32_t)v;
    return x ? (uint64_t)(uint32_t)__builtin_clz(x) : 32;
}

static inline uint64_t __clz64(uint64_t v)
{
    return v ? (uint64_t)(uint32_t)__builtin_clzll(v) : 64;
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

/* ------------------------------------------------------------------ *
 * 5.  AES-NI and carry-less multiply
 *
 * The helpers implement the exact lane transforms of the AES-NI and
 * PCLMULQDQ instructions over GF(2^8) / GF(2).  Keeping the tables as
 * arithmetic keeps the header self-contained and makes every byte layout
 * explicit.
 * ------------------------------------------------------------------ */
static inline uint8_t br_aes_xtime(uint8_t x)
{
    return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1b));
}

static inline uint8_t br_aes_mul(uint8_t a, uint8_t b)
{
    uint8_t r = 0;
    for (int i = 0; i < 8; ++i) {
        if (b & 1) r ^= a;
        a = br_aes_xtime(a);
        b >>= 1;
    }
    return r;
}

static inline uint8_t br_aes_rotl8(uint8_t x, int n)
{
    return (uint8_t)((x << n) | (x >> (8 - n)));
}

static inline uint8_t br_aes_inv(uint8_t x)
{
    if (!x) return 0;
    uint8_t r = 1, b = x;
    for (int e = 254; e; e >>= 1) {
        if (e & 1) r = br_aes_mul(r, b);
        b = br_aes_mul(b, b);
    }
    return r;
}

static inline uint8_t br_aes_sbox(uint8_t x)
{
    uint8_t y = br_aes_inv(x);
    return (uint8_t)(y ^ br_aes_rotl8(y, 1) ^ br_aes_rotl8(y, 2) ^
                     br_aes_rotl8(y, 3) ^ br_aes_rotl8(y, 4) ^ 0x63);
}

static inline uint8_t br_aes_isbox(uint8_t x)
{
    uint8_t y = (uint8_t)(br_aes_rotl8(x, 1) ^ br_aes_rotl8(x, 3) ^
                          br_aes_rotl8(x, 6) ^ 0x05);
    return br_aes_inv(y);
}

static inline br_u128 br_aes_shiftrows(br_u128 a, int inv)
{
    br_vec x = {.q = a}, r;
    for (int c = 0; c < 4; ++c)
        for (int row = 0; row < 4; ++row) {
            int sc = inv ? ((c - row) & 3) : ((c + row) & 3);
            r.b[4 * c + row] = x.b[4 * sc + row];
        }
    return r.q;
}

static inline br_u128 br_aes_subbytes(br_u128 a, int inv)
{
    br_vec x = {.q = a}, r;
    for (int i = 0; i < 16; ++i)
        r.b[i] = inv ? br_aes_isbox(x.b[i]) : br_aes_sbox(x.b[i]);
    return r.q;
}

static inline br_u128 br_aes_mixcolumns(br_u128 a, int inv)
{
    br_vec x = {.q = a}, r;
    for (int c = 0; c < 4; ++c) {
        uint8_t a0 = x.b[4 * c], a1 = x.b[4 * c + 1];
        uint8_t a2 = x.b[4 * c + 2], a3 = x.b[4 * c + 3];
        if (!inv) {
            r.b[4 * c + 0] = (uint8_t)(br_aes_mul(2, a0) ^ br_aes_mul(3, a1) ^ a2 ^ a3);
            r.b[4 * c + 1] = (uint8_t)(a0 ^ br_aes_mul(2, a1) ^ br_aes_mul(3, a2) ^ a3);
            r.b[4 * c + 2] = (uint8_t)(a0 ^ a1 ^ br_aes_mul(2, a2) ^ br_aes_mul(3, a3));
            r.b[4 * c + 3] = (uint8_t)(br_aes_mul(3, a0) ^ a1 ^ a2 ^ br_aes_mul(2, a3));
        } else {
            r.b[4 * c + 0] = (uint8_t)(br_aes_mul(14, a0) ^ br_aes_mul(11, a1) ^
                                       br_aes_mul(13, a2) ^ br_aes_mul(9, a3));
            r.b[4 * c + 1] = (uint8_t)(br_aes_mul(9, a0) ^ br_aes_mul(14, a1) ^
                                       br_aes_mul(11, a2) ^ br_aes_mul(13, a3));
            r.b[4 * c + 2] = (uint8_t)(br_aes_mul(13, a0) ^ br_aes_mul(9, a1) ^
                                       br_aes_mul(14, a2) ^ br_aes_mul(11, a3));
            r.b[4 * c + 3] = (uint8_t)(br_aes_mul(11, a0) ^ br_aes_mul(13, a1) ^
                                       br_aes_mul(9, a2) ^ br_aes_mul(14, a3));
        }
    }
    return r.q;
}

static inline br_u128 __v_aesenc(br_u128 d, br_u128 s)
{
    br_u128 t = br_aes_mixcolumns(br_aes_subbytes(br_aes_shiftrows(d, 0), 0), 0);
    return t ^ s;
}

static inline br_u128 __v_aesenclast(br_u128 d, br_u128 s)
{
    return br_aes_subbytes(br_aes_shiftrows(d, 0), 0) ^ s;
}

static inline br_u128 __v_aesdec(br_u128 d, br_u128 s)
{
    br_u128 t = br_aes_mixcolumns(br_aes_subbytes(br_aes_shiftrows(d, 1), 1), 1);
    return t ^ s;
}

static inline br_u128 __v_aesdeclast(br_u128 d, br_u128 s)
{
    return br_aes_subbytes(br_aes_shiftrows(d, 1), 1) ^ s;
}

static inline br_u128 __v_aesimc(br_u128 s)
{
    return br_aes_mixcolumns(s, 1);
}

static inline uint32_t br_aes_subword(uint32_t w)
{
    return (uint32_t)br_aes_sbox((uint8_t)w) |
           ((uint32_t)br_aes_sbox((uint8_t)(w >> 8)) << 8) |
           ((uint32_t)br_aes_sbox((uint8_t)(w >> 16)) << 16) |
           ((uint32_t)br_aes_sbox((uint8_t)(w >> 24)) << 24);
}

static inline br_u128 __v_aeskeygenassist(br_u128 s, int imm)
{
    br_vec x = {.q = s}, r;
    uint32_t x3 = (uint32_t)(x.qw[1] >> 32);
    uint32_t x1 = (uint32_t)(x.qw[0] >> 32);
    uint32_t sw3 = br_aes_subword(x3);
    uint32_t sw1 = br_aes_subword(x1);
    uint32_t rw1 = br_aes_subword((x1 >> 8) | (x1 << 24));
    uint32_t rw3 = br_aes_subword((x3 >> 8) | (x3 << 24));
    uint32_t rc = (uint32_t)(imm & 0xff);
    r.qw[0] = (uint64_t)sw1 | ((uint64_t)(rw1 ^ rc) << 32);
    r.qw[1] = (uint64_t)sw3 | ((uint64_t)(rw3 ^ rc) << 32);
    return r.q;
}

static inline br_u128 __v_pclmulqdq(br_u128 a, br_u128 b, int imm)
{
    br_vec x = {.q = a}, y = {.q = b};
    uint64_t p = (imm & 1) ? x.qw[1] : x.qw[0];
    uint64_t q = (imm & 0x10) ? y.qw[1] : y.qw[0];
    br_u128 res = 0;
    for (int i = 0; i < 64; ++i)
        if ((q >> i) & 1) res ^= (br_u128)p << i;
    return res;
}


/* libatomic 16-byte entry points under non-builtin C names so -Werror does
   not reject a conflicting declaration against the compiler builtin. */
extern unsigned __int128 br_atomic_load_16(uint64_t, int)
    __asm__("__atomic_load_16");
extern unsigned __int128 br_atomic_exchange_16(uint64_t, uint64_t, uint64_t, int)
    __asm__("__atomic_exchange_16");
extern uint64_t br_atomic_store_16(uint64_t, uint64_t, uint64_t, int)
    __asm__("__atomic_store_16");
extern uint64_t br_atomic_compare_exchange_16(uint64_t, uint64_t, uint64_t, uint64_t, int, int)
    __asm__("__atomic_compare_exchange_16");
#define __atomic_load_16 br_atomic_load_16
#define __atomic_exchange_16 br_atomic_exchange_16
#define __atomic_store_16 br_atomic_store_16
#define __atomic_compare_exchange_16 br_atomic_compare_exchange_16

static inline uint64_t br_bmi_andn_u64(uint64_t a, uint64_t b) { return ~a & b; }
static inline uint32_t br_bmi_andn_u32(uint32_t a, uint32_t b) { return ~a & b; }
static inline uint64_t br_bmi_blsi_u64(uint64_t a) { return a & (0ULL - a); }
static inline uint32_t br_bmi_blsi_u32(uint32_t a) { return a & (0U - a); }
static inline uint64_t br_bmi_blsmsk_u64(uint64_t a) { return a ^ (a - 1ULL); }
static inline uint32_t br_bmi_blsmsk_u32(uint32_t a) { return a ^ (a - 1U); }
static inline uint64_t br_bmi_blsr_u64(uint64_t a) { return a & (a - 1ULL); }
static inline uint32_t br_bmi_blsr_u32(uint32_t a) { return a & (a - 1U); }
static inline uint64_t br_bmi_bextr_u64(uint64_t src, uint64_t ctrl)
{
    unsigned start = (unsigned)(ctrl & 0xffU);
    unsigned len = (unsigned)((ctrl >> 8) & 0xffU);
    if (start >= 64U || len == 0U) return 0;
    if (len > 64U - start) len = 64U - start;
    return (src >> start) & (~0ULL >> (64U - len));
}
static inline uint32_t br_bmi_bextr_u32(uint32_t src, uint32_t ctrl)
{
    unsigned start = (unsigned)(ctrl & 0xffU);
    unsigned len = (unsigned)((ctrl >> 8) & 0xffU);
    if (start >= 32U || len == 0U) return 0;
    if (len > 32U - start) len = 32U - start;
    return (src >> start) & (~0U >> (32U - len));
}
static inline uint64_t br_bmi_bzhi_u64(uint64_t src, uint64_t idx)
{
    unsigned n = (unsigned)(idx & 0xffU);
    if (n >= 64U) return src;
    return src & ((n == 0U) ? 0ULL : ((1ULL << n) - 1ULL));
}
static inline uint32_t br_bmi_bzhi_u32(uint32_t src, uint32_t idx)
{
    unsigned n = (unsigned)(idx & 0xffU);
    if (n >= 32U) return src;
    return src & ((n == 0U) ? 0U : ((1U << n) - 1U));
}
static inline uint64_t br_bmi_pdep_u64(uint64_t src, uint64_t mask)
{
    uint64_t r = 0, bit = 1ULL;
    for (unsigned i = 0; i < 64U; ++i) {
        if (!(mask & (1ULL << i))) continue;
        if (src & bit) r |= (1ULL << i);
        bit <<= 1;
    }
    return r;
}
static inline uint32_t br_bmi_pdep_u32(uint32_t src, uint32_t mask)
{
    uint32_t r = 0, bit = 1U;
    for (unsigned i = 0; i < 32U; ++i) {
        if (!(mask & (1U << i))) continue;
        if (src & bit) r |= (1U << i);
        bit <<= 1;
    }
    return r;
}
static inline uint64_t br_bmi_pext_u64(uint64_t src, uint64_t mask)
{
    uint64_t r = 0, bit = 1ULL;
    for (unsigned i = 0; i < 64U; ++i) {
        if (!(mask & (1ULL << i))) continue;
        if (src & (1ULL << i)) r |= bit;
        bit <<= 1;
    }
    return r;
}
static inline uint32_t br_bmi_pext_u32(uint32_t src, uint32_t mask)
{
    uint32_t r = 0, bit = 1U;
    for (unsigned i = 0; i < 32U; ++i) {
        if (!(mask & (1U << i))) continue;
        if (src & (1U << i)) r |= bit;
        bit <<= 1;
    }
    return r;
}

typedef struct {
    uint32_t gp_offset;
    uint32_t fp_offset;
    void *overflow_arg_area;
    void *reg_save_area;
} br_va_area;
static inline uint8_t *br_va_overflow_ptr(void *ap)
{
    return (uint8_t *)((br_va_area *)ap)->overflow_arg_area;
}

#endif /* BINRESTORE_PRELUDE_H */
"""

HELPER_NAMES = frozenset(
    name for name in __import__("re").findall(
        r"__v_[a-z0-9]+|__mulhi_[su][0-9]+|__sar[0-9]+|__bsr[0-9]+|__ctz[0-9]+|__clz[0-9]+"
        r"|br_[a-z0-9_]+", PRELUDE)
)


def write_into(directory: str) -> str:
    """Write the header into directory and return its path."""
    import os

    path = os.path.join(directory, PRELUDE_NAME)
    with open(path, "w", encoding="utf-8") as f:
        f.write(PRELUDE)
    return path

