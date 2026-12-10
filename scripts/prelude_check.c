#include <immintrin.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "binrestore_prelude.h"

static int failures;
static int checks;

static void verdict(const char *what, const void *want, const void *got)
{
    ++checks;
    if (memcmp(want, got, 16) != 0) {
        printf("  mismatch: %s\n", what);
        ++failures;
    }
}

static br_u128 bits_si(__m128i v) { br_u128 r; memcpy(&r, &v, 16); return r; }
static br_u128 bits_ps(__m128 v) { br_u128 r; memcpy(&r, &v, 16); return r; }
static br_u128 bits_pd(__m128d v) { br_u128 r; memcpy(&r, &v, 16); return r; }

#define CHK_SI(what, want, got) do { br_u128 w_ = bits_si(want), g_ = (got); \
                                     verdict(what, &w_, &g_); } while (0)
#define CHK_PS(what, want, got) do { br_u128 w_ = bits_ps(want), g_ = (got); \
                                     verdict(what, &w_, &g_); } while (0)
#define CHK_PD(what, want, got) do { br_u128 w_ = bits_pd(want), g_ = (got); \
                                     verdict(what, &w_, &g_); } while (0)
#define CHK_Q(what, want, got)  do { br_u128 w_ = (br_u128)(want), g_ = (got); \
                                     verdict(what, &w_, &g_); } while (0)

static uint64_t seed = 0x243f6a8885a308d3ull;
static uint64_t rnd(void)
{
    seed ^= seed << 13;
    seed ^= seed >> 7;
    seed ^= seed << 17;
    return seed;
}

static br_u128 rnd_any(void)
{
    br_vec v;
    v.qw[0] = rnd();
    v.qw[1] = rnd();
    return v.q;
}

static br_u128 rnd_ps(void)
{
    br_vec v;
    for (int i = 0; i < 4; ++i) {
        v.f[i] = (float)((int)(rnd() % 4001) - 2000) / 16.0f;
    }
    return v.q;
}

static br_u128 rnd_pd(void)
{
    br_vec v;
    for (int i = 0; i < 2; ++i) {
        v.df[i] = (double)((int)(rnd() % 4001) - 2000) / 16.0;
    }
    return v.q;
}

static __m128i as_si(br_u128 v) { __m128i r; memcpy(&r, &v, 16); return r; }
static __m128 as_ps(br_u128 v) { __m128 r; memcpy(&r, &v, 16); return r; }
static __m128d as_pd(br_u128 v) { __m128d r; memcpy(&r, &v, 16); return r; }

int main(void)
{
    for (int it = 0; it < 64; ++it) {
        br_u128 x = rnd_any(), y = rnd_any();
        br_u128 p = rnd_ps(), q = rnd_ps();
        br_u128 d = rnd_pd(), e = rnd_pd();

        CHK_PS("haddps", _mm_hadd_ps(as_ps(p), as_ps(q)), __v_haddps(p, q));
        CHK_PD("haddpd", _mm_hadd_pd(as_pd(d), as_pd(e)), __v_haddpd(d, e));

        CHK_PS("addps", _mm_add_ps(as_ps(p), as_ps(q)), __v_addps(p, q));
        CHK_PD("subpd", _mm_sub_pd(as_pd(d), as_pd(e)), __v_subpd(d, e));
        CHK_PS("mulps", _mm_mul_ps(as_ps(p), as_ps(q)), __v_mulps(p, q));
        CHK_PD("divpd", _mm_div_pd(as_pd(d), as_pd(e)), __v_divpd(d, e));

        CHK_SI("cvtpd2dq", _mm_cvtpd_epi32(as_pd(d)), __v_cvtpd2dq(d));
        CHK_SI("cvttpd2dq", _mm_cvttpd_epi32(as_pd(d)), __v_cvttpd2dq(d));
        CHK_SI("cvtps2dq", _mm_cvtps_epi32(as_ps(p)), __v_cvtps2dq(p));
        CHK_SI("cvttps2dq", _mm_cvttps_epi32(as_ps(p)), __v_cvttps2dq(p));
        CHK_PS("cvtpd2ps", _mm_cvtpd_ps(as_pd(d)), __v_cvtpd2ps(d));
        CHK_PD("cvtps2pd", _mm_cvtps_pd(as_ps(p)), __v_cvtps2pd(p));
        CHK_PD("cvtdq2pd", _mm_cvtepi32_pd(as_si(x)), __v_cvtdq2pd(x));
        CHK_PS("cvtdq2ps", _mm_cvtepi32_ps(as_si(x)), __v_cvtdq2ps(x));

        CHK_SI("paddb", _mm_add_epi8(as_si(x), as_si(y)), __v_paddb(x, y));
        CHK_SI("paddq", _mm_add_epi64(as_si(x), as_si(y)), __v_paddq(x, y));
        CHK_SI("psubw", _mm_sub_epi16(as_si(x), as_si(y)), __v_psubw(x, y));
        CHK_SI("pavgb", _mm_avg_epu8(as_si(x), as_si(y)), __v_pavgb(x, y));
        CHK_SI("pmullw", _mm_mullo_epi16(as_si(x), as_si(y)), __v_pmullw(x, y));
        CHK_SI("pmuludq", _mm_mul_epu32(as_si(x), as_si(y)), __v_pmuludq(x, y));
        CHK_SI("pcmpeqd", _mm_cmpeq_epi32(as_si(x), as_si(y)), __v_pcmpeqd(x, y));
        CHK_SI("pcmpgtd", _mm_cmpgt_epi32(as_si(x), as_si(y)), __v_pcmpgtd(x, y));
        CHK_SI("pandn", _mm_andnot_si128(as_si(x), as_si(y)), __v_pandn(x, y));

        CHK_SI("psrlq", _mm_srli_epi64(as_si(x), 9), __v_psrlq(x, 9));
        CHK_SI("psllq", _mm_slli_epi64(as_si(x), 9), __v_psllq(x, 9));
        CHK_SI("psrad", _mm_srai_epi32(as_si(x), 9), __v_psrad(x, 9));
        CHK_SI("psrldq", _mm_srli_si128(as_si(x), 5), __v_psrldq(x, 5));
        CHK_SI("pslldq", _mm_slli_si128(as_si(x), 5), __v_pslldq(x, 5));

        CHK_PS("shufps 0x1b", _mm_shuffle_ps(as_ps(p), as_ps(q), 0x1b), __v_shufps(p, q, 0x1b));
        CHK_PS("shufps 0xe4", _mm_shuffle_ps(as_ps(p), as_ps(q), 0xe4), __v_shufps(p, q, 0xe4));
        CHK_PD("shufpd 0x2", _mm_shuffle_pd(as_pd(d), as_pd(e), 0x2), __v_shufpd(d, e, 0x2));
        CHK_PD("shufpd 0x1", _mm_shuffle_pd(as_pd(d), as_pd(e), 0x1), __v_shufpd(d, e, 0x1));
        CHK_SI("pshufd 0x4e", _mm_shuffle_epi32(as_si(x), 0x4e), __v_pshufd(x, 0x4e));
        CHK_SI("pshuflw 0x1b", _mm_shufflelo_epi16(as_si(x), 0x1b), __v_pshuflw(x, 0x1b));
        CHK_SI("pshufhw 0x1b", _mm_shufflehi_epi16(as_si(x), 0x1b), __v_pshufhw(x, 0x1b));
        CHK_PS("unpcklps", _mm_unpacklo_ps(as_ps(p), as_ps(q)), __v_unpcklps(p, q));
        CHK_PD("unpckhpd", _mm_unpackhi_pd(as_pd(d), as_pd(e)), __v_unpckhpd(d, e));
        CHK_PS("movlhps", _mm_movelh_ps(as_ps(p), as_ps(q)), __v_movlhps(p, q));
        CHK_SI("palignr 13", _mm_alignr_epi8(as_si(x), as_si(y), 13), __v_palignr(x, y, 13));
        CHK_SI("palignr 1", _mm_alignr_epi8(as_si(x), as_si(y), 1), __v_palignr(x, y, 1));
        CHK_SI("palignr 16", _mm_alignr_epi8(as_si(x), as_si(y), 16), __v_palignr(x, y, 16));
        CHK_SI("palignr 31", _mm_alignr_epi8(as_si(x), as_si(y), 31), __v_palignr(x, y, 31));
        CHK_SI("pblendw 0xaa", _mm_blend_epi16(as_si(x), as_si(y), 0xaa), __v_pblendw(x, y, 0xaa));

        uint64_t a64 = x, b64 = y;
        uint32_t a32 = (uint32_t)x, b32 = (uint32_t)y;
        uint16_t a16 = (uint16_t)x, b16 = (uint16_t)y;
        uint8_t a8 = (uint8_t)x, b8 = (uint8_t)y;
        CHK_Q("mulhi_u64", (br_u128)a64 * b64 >> 64, __mulhi_u64(a64, b64));
        CHK_Q("mulhi_u32", (br_u128)a32 * b32 >> 32, __mulhi_u32(a32, b32));
        CHK_Q("mulhi_u16", (br_u128)a16 * b16 >> 16, __mulhi_u16(a16, b16));
        CHK_Q("mulhi_u8", (br_u128)a8 * b8 >> 8, __mulhi_u8(a8, b8));
    }

    {
        br_vec big = {.q = 0};
        big.df[0] = 1e30;
        big.df[1] = -1e30;
        br_u128 want = bits_si(_mm_set_epi32(0, 0, (int32_t)0x80000000u, (int32_t)0x80000000u));
        br_u128 got1 = __v_cvtpd2dq(big.q), got2 = __v_cvttpd2dq(big.q);
        verdict("cvtpd2dq out of range", &want, &got1);
        verdict("cvttpd2dq out of range", &want, &got2);

        br_vec huge = {.q = 0};
        huge.df[0] = 0.0 / 0.0;
        huge.df[1] = 2.5;
        CHK_SI("cvtpd2dq nan", _mm_cvtpd_epi32(as_pd(huge.q)), __v_cvtpd2dq(huge.q));

        br_vec fbig = {.q = 0};
        fbig.f[0] = 1e30f;
        fbig.f[1] = -1e30f;
        fbig.f[2] = 3.5f;
        fbig.f[3] = -3.5f;
        CHK_SI("cvtps2dq out of range", _mm_cvtps_epi32(as_ps(fbig.q)), __v_cvtps2dq(fbig.q));
        CHK_SI("cvttps2dq out of range", _mm_cvttps_epi32(as_ps(fbig.q)), __v_cvttps2dq(fbig.q));
    }

    printf("%d checks, %d mismatch(es)\n", checks, failures);
    return failures != 0;
}
