#include <stdint.h>
__attribute__((visibility("default"), noinline))
uintptr_t ordinary_selfview_pc(void) {
    uintptr_t pc;
    __asm__ volatile ("adr %0, ." : "=r"(pc));
    return pc;
}
