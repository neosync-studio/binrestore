==============================================================================
// sub_140001cb4  @ 0x140001cb4   10 insn  -> 14 lines  (1.2 ms)
==============================================================================
/* referenced but not defined in this file */
extern uint64_t g_1400270f0;
extern uint64_t g_140031340;

void sub_140001cb4(uint64_t a1, uint64_t a2) {
    uint64_t r_rax = 0;

    r_rax = g_140031340;
    if ((int64_t)r_rax != 0) {
        (*(br_fn*)&g_1400270f0)();
    }
    br_fastfail(0x29);
    return;
}

