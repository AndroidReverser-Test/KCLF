#include <stdint.h>
/* No host calls, markers, address disclosure, callback replacement or worker.
 * It stays resident after the constructor, solely as independent test input. */
#ifndef DATA_BYTES
#define DATA_BYTES 16384
#endif
static volatile unsigned char data[DATA_BYTES];
__attribute__((constructor)) static void begin(void) {
    data[8192]=0x37;
    data[DATA_BYTES - 1]=0x63;
}
__attribute__((destructor)) static void finish(void) { data[8192]++; }
__attribute__((visibility("default"))) unsigned ordinary_unused_export(unsigned x) {
    return x+(unsigned)data[8192];
}

