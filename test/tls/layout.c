/* Host regression for the production private-ABI decoder. Optional argument:
 * raw register_tls_module instruction bytes extracted from a real linker. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint32_t u32;
typedef uint64_t u64;
#include "../../kclf_tls_layout.h"

static u32 add(unsigned rt, unsigned rn, unsigned off)
{ return 0x91000000 | off << 10 | rn << 5 | rt; }
static u32 store(unsigned rt, unsigned rn, unsigned off)
{ return 0xf9000000 | (off / 8) << 10 | rn << 5 | rt; }
static void fixture(u32 *code, unsigned size, unsigned count)
{
    code[0] = 0xf9411669; /* ldr x9, [x19, #0x228] */
    code[1] = add(1, 21, count - 72);
    code[2] = store(8, 9, size);
    code[3] = store(25, 0, count);
    code[4] = store(26, 0, count + 16);
    code[5] = add(22, 21, count - 56);
    code[6] = 0xa9000000 | (size / 8) << 15 | 8 << 10 | 10 << 5 | 20;
    code[7] = store(19, 10, size + 16);
    code[8] = 0xd65f03c0;
}
int main(int argc, char **argv)
{
    struct kclf_tls_layout layout;
    u32 code[512];
    assert(kclf_tls_landing(code, 0) == 0);
    code[0] = 0xd503245f; assert(kclf_tls_landing(code, 1) == 0);
    code[0] = 0xd503233f; assert(kclf_tls_landing(code, 1) == 0);
    code[0] = 0xd503201f; assert(kclf_tls_landing(code, 1) == 1);
    for (unsigned size = 32; size <= 40; size += 8) {
        for (unsigned count = 0x4c0; count <= 0x500; count += 0x40) {
            fixture(code, size, count);
            assert(kclf_tls_layout_decode(code, 9, &layout));
            assert(layout.soinfo_off == 0x228 && layout.segment_size == size);
            assert(layout.count_off == count && layout.table_off == count + 16);
            assert(layout.generation_off == count - 72 && layout.lock_off == count - 56);
            for (unsigned i = 0; i < 8; i++) {
                u32 saved = code[i]; code[i] = 0xd503201f;
                assert(!kclf_tls_layout_decode(code, 9, &layout));
                code[i] = saved;
            }
            assert(!kclf_tls_layout_decode(code, 7, &layout));
            code[5] = add(22, 20, count - 56); /* mismatched globals base */
            assert(!kclf_tls_layout_decode(code, 9, &layout));
            fixture(code, size, count);
            code[1] = 0xd65f03c0; /* evidence belongs to another function */
            assert(!kclf_tls_layout_decode(code, 9, &layout));
        }
    }
    if (argc == 2) {
        FILE *f = fopen(argv[1], "rb");
        assert(f);
        size_t n = fread(code, 4, 512, f);
        assert(!ferror(f)); fclose(f);
        assert(kclf_tls_layout_decode(code, (unsigned)n, &layout));
        printf("Real linker: soinfo=%llx segment=%llu count=%llx table=%llx generation=%llx lock=%llx\n",
               (unsigned long long)layout.soinfo_off, (unsigned long long)layout.segment_size,
               (unsigned long long)layout.count_off, (unsigned long long)layout.table_off,
               (unsigned long long)layout.generation_off, (unsigned long long)layout.lock_off);
    }
    puts("PASS TLS layout: old/new ABI, relocated globals, missing/contradictory/truncated evidence rejected");
    return 0;
}
