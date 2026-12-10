==============================================================================
// sub_140001e20  @ 0x140001e20   13 insn  -> 16 lines  (1.4 ms)
==============================================================================
/* referenced but not defined in this file */
extern uint64_t g_140001ca0();
extern uint64_t sub_140001ce0();
extern uint64_t g_140031374;
extern uint64_t g_1400313c0;

uint64_t sub_140001e20(uint64_t a1, uint64_t a2) {
    uint64_t r_rcx = 0;

    r_rcx = (r_rcx & 0xffffffffffffff00ull) | ((uint8_t)g_140031374 & 0xff);
    if ((int8_t)r_rcx == 0) {
        sub_140001ce0((uint64_t)(uintptr_t)&g_140001ca0, 0, g_1400313c0, 0x40);
        g_140031374 = 1;
    }
    return g_1400313c0;
}

