==============================================================================
// sub_1400031e5  @ 0x1400031e5   84 insn  -> 114 lines  (9.4 ms)
==============================================================================
/* referenced but not defined in this file */
extern uint64_t GetCurrentThreadId();
extern uint64_t sub_140002ea4();
extern uint64_t sub_140002ffc();
extern uint64_t sub_1400030c8();
extern uint64_t g_1400270f0;
extern uint64_t g_1400312e0;
extern uint64_t g_1400312f0;
extern uint64_t g_14003137c;
extern uint64_t g_140031390;

void sub_1400031e5(uint64_t a1, uint64_t a2, uint64_t a3) {
    uint64_t v14 = 0;
    uint64_t v15 = 0;
    uint64_t v16 = 0;
    uint64_t v17 = 0;
    uint64_t r_r10 = 0;
    uint64_t r_r14 = 0;
    uint64_t r_r8 = 0;
    uint64_t r_r9 = 0;
    uint64_t r_rax = 0;
    uint64_t r_rbp = 0;
    uint64_t r_rbx = 0;
    uint64_t r_rcx = 0;
    uint64_t r_rdi = 0;
    uint64_t r_rdx = 0;
    uint64_t r_rsi = 0;
    uint32_t old_1400032c7 = 0;
    uint64_t mul_a_140003220 = 0;

    r_rcx = a1;
    r_rdx = a2;
    r_r8 = a3;
    *(uint8_t*)(r_rdx) = 0;
    r_rbp = (r_rbp & 0xffffffffffffff00ull) | 0;
    r_rbx = g_1400312e0;
    r_r14 = r_r8;
    r_rsi = r_rdx;
    r_rdi = r_rcx;
    if ((int64_t)r_rbx != 0) {
        r_r9 = (uint32_t)GetCurrentThreadId(r_rcx, r_rdx, r_r8, r_r9);
        r_r10 = (uint32_t)GetCurrentThreadId(r_rcx, r_rdx, r_r8, r_r9);
        r_rax = 0xcccccccccccccccdull;
        mul_a_140003220 = r_rax;
        r_rax = mul_a_140003220 * r_r10;
        r_rdx = __mulhi_u64(mul_a_140003220, r_r10);
        r_rdx = r_rdx >> 3;
        r_rcx = r_rdx + r_rdx * 4;
        r_rcx = r_rcx + r_rcx;
        r_r9 = r_r9 - r_rcx;
        r_rbx = *(uint64_t*)(r_rbx + r_r9 * 8);
        while ((int64_t)r_rbx != 0) {
            if ((int32_t)*(uint32_t*)(r_rbx) == (int32_t)r_r10) {
                r_rbx = r_rbx + 0x10;
                loc_14000324b:;
                if ((int64_t)r_rbx != 0) {
                    if ((int64_t)*(uint64_t*)(r_rbx) == 0) {
                        goto loc_140003294;
                    }
                    *(uint8_t*)(r_rsi) = r_rbp;
                    r_r9 = r_r14;
                    r_rdx = *(uint64_t*)(r_rbx);
                    r_r8 = r_rsi;
                    r_rcx = r_rdi;
                    if ((int8_t)sub_1400030c8(r_rcx, r_rdx, r_r8, r_r9) != 0) {
                        *(uint64_t*)(r_rdi + 0x40) = r_rsi;
                    }
                    r_rbx = *(uint64_t*)(r_rbx);
                    do {
                        r_rcx = *(uint64_t*)(r_rbx + 8);
                        r_rdx = r_rdi;
                        r_rax = *(uint64_t*)(r_rcx);
                        r_rax = *(uint64_t*)(r_rax);
                        r_rbx = *(uint64_t*)(r_rbx + 0x10);
                        r_rbp = (r_rbp & 0xffffffffffffff00ull) | ((uint8_t)(r_rbp | (*(br_fn*)&g_1400270f0)(r_rcx, r_rdx)) & 0xff);
                    } while ((int64_t)r_rbx != 0);
                }
                loc_140003294:;
                r_rax = g_1400312f0;
                if ((int64_t)r_rax != 0) {
                    r_rdx = r_rdi;
                    r_rcx = (r_rcx & 0xffffffffffffff00ull) | ((uint8_t)r_rbp & 0xff);
                    (*(br_fn*)&g_1400270f0)(r_rcx, r_rdx);
                }
                r_rcx = (uint32_t)g_14003137c;
                if ((int32_t)r_rcx != (int32_t)GetCurrentThreadId()) {
                    r_rcx = 1;
                    old_1400032c7 = g_140031390;
                    g_140031390 = old_1400032c7 + r_rcx;
                    r_rcx = (uint32_t)(old_1400032c7 + 1);
                    if ((int32_t)r_rcx < 4) {
                        g_14003137c = GetCurrentThreadId();
                        if ((int64_t)sub_140002ffc(r_rcx) != 0) {
                            r_rdx = r_rdi;
                            r_rcx = sub_140002ffc(r_rcx);
                            sub_140002ea4(r_rcx, r_rdx);
                        }
                        g_14003137c = 0;
                    }
                    g_140031390 = g_140031390 - 1;
                }
                r_rbx = v14;
                r_rbp = v15;
                r_rsi = v16;
                r_rdi = v17;
                return;
            }
            r_rbx = *(uint64_t*)(r_rbx + 8);
        }
    }
    r_rbx = 0;
    goto loc_14000324b;
    return;
}

