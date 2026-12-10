==============================================================================
// sub_180005ec4  @ 0x180005ec4   11 insn  -> 16 lines  (1.3 ms)
==============================================================================
/* referenced but not defined in this file */
extern uint64_t sub_180005e0c();

uint64_t sub_180005ec4() {
    uint64_t r_rax = 0;
    uint64_t r_rbx = 0;
    uint64_t r_rcx = 0;

    r_rbx = 0;
    do {
        r_rcx = (uint32_t)r_rbx;
        r_rax = sub_180005e0c(r_rcx);
        r_rbx = (uint32_t)(r_rbx + 1);
    } while ((uint32_t)r_rbx < 0x10);
    return r_rax;
}

