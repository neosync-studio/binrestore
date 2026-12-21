#if defined(_WIN32)
#define BR_EXPORT __declspec(dllexport)
#else
#define BR_EXPORT __attribute__((visibility("default")))
#endif

int switch_sink;

BR_EXPORT void single_block_pick(int x) {
    switch (x) {
    case 0: switch_sink = 11; break;
    case 1: switch_sink = 22; break;
    case 2: switch_sink = 33; break;
    case 3: switch_sink = 44; break;
    case 4: switch_sink = 55; break;
    case 5: switch_sink = 66; break;
    case 6: switch_sink = 77; break;
    case 7: switch_sink = 88; break;
    case 8: switch_sink = 99; break;
    case 9: switch_sink = 110; break;
    default: switch_sink = -1; break;
    }
}

int switch_offset_sink;

BR_EXPORT void offset_single_block_pick(int x) {
    switch (x) {
    case 5: switch_offset_sink = 11; break;
    case 6: switch_offset_sink = 22; break;
    case 7: switch_offset_sink = 33; break;
    case 8: switch_offset_sink = 44; break;
    case 9: switch_offset_sink = 55; break;
    case 10: switch_offset_sink = 66; break;
    case 11: switch_offset_sink = 77; break;
    case 12: switch_offset_sink = 88; break;
    case 13: switch_offset_sink = 99; break;
    case 14: switch_offset_sink = 110; break;
    default: switch_offset_sink = -1; break;
    }
}

static int switch_call_sink(int x) { return x + 1; }

BR_EXPORT void call_single_block_pick(int x) {
    switch (x) {
    case 0: switch_call_sink(11); break;
    case 1: switch_call_sink(22); break;
    case 2: switch_call_sink(33); break;
    case 3: switch_call_sink(44); break;
    case 4: switch_call_sink(55); break;
    case 5: switch_call_sink(66); break;
    case 6: switch_call_sink(77); break;
    case 7: switch_call_sink(88); break;
    case 8: switch_call_sink(99); break;
    case 9: switch_call_sink(110); break;
    default: switch_call_sink(-1); break;
    }
}

