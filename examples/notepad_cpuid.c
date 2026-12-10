==============================================================================
// sub_14002464f  @ 0x14002464f   90 insn  -> 98 lines  (10.2 ms)
==============================================================================
/* referenced but not defined in this file */
extern uint64_t g_140030480;
extern uint64_t g_140030484;
extern uint64_t g_140030488;
extern uint64_t g_140031264;

uint32_t sub_14002464f(uint64_t a1) {
    uint32_t v3 = 0;
    uint32_t v5 = 0;
    uint32_t v9 = 0;
    uint32_t v10 = 0;
    uint32_t v15 = 0;
    uint32_t v17 = 0;
    uint32_t v19 = 0;
    uint32_t v21 = 0;
    uint64_t v24 = 0;
    uint64_t v28 = 0;
    uint64_t r_r11 = 0;
    uint64_t r_rax = 0;
    uint64_t r_rsi = 0;
    uint32_t cpuid_rax_14002466b = 0;
    uint32_t cpuid_rbx_14002466b = 0;
    uint32_t cpuid_rcx_14002466b = 0;
    uint32_t cpuid_rdx_14002466b = 0;
    uint32_t cpuid_rax_140024690 = 0;
    uint32_t cpuid_rbx_140024690 = 0;
    uint32_t cpuid_rcx_140024690 = 0;
    uint32_t cpuid_rdx_140024690 = 0;
    uint32_t cpuid_rax_140024712 = 0;
    uint32_t cpuid_rbx_140024712 = 0;
    uint32_t cpuid_rcx_140024712 = 0;
    uint32_t cpuid_rdx_140024712 = 0;
    uint64_t xcr_140024761 = 0;
    uint32_t r8 = 0;
    uint8_t rdi = 0;

    g_140030484 = 2;
    g_140030480 = 1;
    br_cpuid(0, 0);
    r_rsi = (uint32_t)cpuid_rax_14002466b;
    br_cpuid(1, 0);
    v3 = cpuid_rax_140024690;
    v5 = cpuid_rbx_140024690;
    r_r11 = (uint32_t)cpuid_rcx_140024690;
    v9 = cpuid_rcx_140024690;
    v10 = cpuid_rdx_140024690;
    if ((int32_t)(uint32_t)((uint32_t)((uint32_t)((uint32_t)cpuid_rbx_14002466b ^ 0x756e6547) | (uint32_t)((uint32_t)cpuid_rcx_14002466b ^ 0x6c65746e)) | (uint32_t)((uint32_t)cpuid_rdx_14002466b ^ 0x49656e69)) == 0) {
        g_140030488 = g_140030488 | 0xffffffffffffffffull;
        if ((int32_t)(uint32_t)(cpuid_rax_140024690 & 0xfff3ff0) != 0x106c0) {
            if ((int32_t)(uint32_t)(cpuid_rax_140024690 & 0xfff3ff0) == 0x20660 || (int32_t)(uint32_t)(cpuid_rax_140024690 & 0xfff3ff0) == 0x20670) {
                goto loc_1400246ec;
            }
            if ((uint32_t)((uint32_t)(cpuid_rax_140024690 & 0xfff3ff0) + 0xfffcf9b0) > 0x20 || !(0x100010001 >> (uint32_t)((uint32_t)(cpuid_rax_140024690 & 0xfff3ff0) + 0xfffcf9b0) & 1)) {
                goto loc_140024700;
            }
        }
        loc_1400246ec:;
        g_140031264 = (uint32_t)((uint32_t)g_140031264 | 1);
    } else {
        loc_140024700:;
    }
    if ((int32_t)r_rsi >= 7) {
        br_cpuid(7, 0);
        v15 = cpuid_rax_140024712;
        v17 = cpuid_rbx_140024712;
        v19 = cpuid_rcx_140024712;
        v21 = cpuid_rdx_140024712;
        if (!(cpuid_rbx_140024712 >> 9 & 1)) {
            goto loc_140024736;
        }
        g_140031264 = (uint32_t)(r8 | 2);
    }
    loc_140024736:;
    if (r_r11 >> 0x14 & 1) {
        g_140030480 = 2;
        g_140030484 = 6;
        if (!(r_r11 >> 0x1b & 1) || !(r_r11 >> 0x1c & 1)) {
            goto loc_1400247ad;
        }
        br_xgetbv(0);
        v24 = 0 | xcr_140024761;
        r_rax = v24;
        r_rax = (r_rax & 0xffffffffffffff00ull) | ((uint8_t)(v24 & 6) & 0xff);
        if ((int8_t)r_rax != 6) {
            goto loc_1400247ad;
        }
        g_140030480 = 3;
        g_140030484 = (uint32_t)((uint32_t)g_140030484 | 8);
        if ((int8_t)(rdi & 0x20) == 0) {
            goto loc_1400247ad;
        }
        g_140030480 = 5;
        g_140030484 = (uint32_t)((uint32_t)((uint32_t)g_140030484 | 8) | 0x20);
    }
    loc_1400247ad:;
    r_rsi = v28;
    return 0;
}

