/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copied as one position-independent block into EL0. All branches/ADR operands
 * are local to this section. External calls use validated libc/linker entry
 * points from the state block. Never execute these routines in kernel context.
 *
 * Legacy mode: one pthread key owns each module's per-thread blocks. Its
 * destructor uses munmap, so this code and the key stay live until process
 * exit (NODELETE). Anonymous mappings supply zero-filled .tbss without
 * allocator locks.
 *
 * Native mode: the module is registered in bionic's dynamic TLS table from
 * EL0. libc then owns the per-thread blocks, the TP-relative DTV entries and
 * the stock TLSDESC resolver. Plain native mode drops this page after init.
 * Old-bionic over-alignment/skew keeps a resolver adapter in the page until
 * mm exit; per-thread storage and cleanup still belong to libc.
 */
#include "kclf_tls.h"

.macro KT_SAVE_REGISTERS
    // TLSDESC preserves every GPR except x0 and all SIMD registers. Save the
    // FP control/status and condition flags too. x18 is never used as scratch.
    sub sp, sp, #800
    stp x1, x2, [sp, #0]
    stp x3, x4, [sp, #16]
    stp x5, x6, [sp, #32]
    stp x7, x8, [sp, #48]
    stp x9, x10, [sp, #64]
    stp x11, x12, [sp, #80]
    stp x13, x14, [sp, #96]
    stp x15, x16, [sp, #112]
    stp x17, x18, [sp, #128]
    stp x19, x20, [sp, #144]
    stp x21, x22, [sp, #160]
    stp x23, x24, [sp, #176]
    stp x25, x26, [sp, #192]
    stp x27, x28, [sp, #208]
    stp x29, x30, [sp, #224]
    mrs x9, fpcr
    mrs x10, fpsr
    stp x9, x10, [sp, #240]
    stp q0, q1, [sp, #256]
    stp q2, q3, [sp, #288]
    stp q4, q5, [sp, #320]
    stp q6, q7, [sp, #352]
    stp q8, q9, [sp, #384]
    stp q10, q11, [sp, #416]
    stp q12, q13, [sp, #448]
    stp q14, q15, [sp, #480]
    stp q16, q17, [sp, #512]
    stp q18, q19, [sp, #544]
    stp q20, q21, [sp, #576]
    stp q22, q23, [sp, #608]
    stp q24, q25, [sp, #640]
    stp q26, q27, [sp, #672]
    stp q28, q29, [sp, #704]
    stp q30, q31, [sp, #736]
    mrs x9, nzcv
    str x9, [sp, #768]

.endm

.section .rodata.kclf_tls, "a"
.balign 16
.global kclf_tls_start, kclf_tls_end, kclf_tls_init, kclf_tls_resolve, kclf_tls_native_resolve
kclf_tls_start:
kclf_tls_init:
    .inst 0xd503245f                 // bti c
    ldr w1, [x0, #KT_MODE]
    cbnz w1, .Lnative
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    ldr x16, [x0, #KT_KEY_CREATE]
    adr x1, .Ldestroy
    // x0 points at the pthread_key_t field, which is first in the state.
    blr x16
    neg w0, w0
    sxtw x0, w0                     // return zero or negative pthread errno
    ldp x29, x30, [sp], #16
    ret

.Ldestroy:
    .inst 0xd503245f                 // pthread key destructor
    ldr x1, [x0]                    // allocation length
    mov x8, #215                    // __NR_munmap
    svc #0
    ret

/* Native initialization. The private ABI is decoded by the kernel first.
 * Table reads require bionic's rwlock: dlopen on another thread can reallocate
 * the vector. Block signals while holding a lock, just as bionic does.
 * All failures before calloc leave no heap allocation. After calloc there is
 * no fallible step before registration; publish a sentinel before entering
 * the linker so an interrupted/failed registration cannot free its template. */
.balign 16
.Lnative:
    stp x29, x30, [sp, #-128]!
    mov x29, sp
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    stp x25, x26, [sp, #64]
    stp x27, x28, [sp, #80]
    str xzr, [sp, #96]              // held rwlock pointer
    str xzr, [sp, #120]             // signal mask saved
    mov x19, x0

    ldr x16, [x19, #KT_REGISTER]
    cbz x16, .Lnative_fail
    ldr x16, [x19, #KT_CALLOC]
    cbz x16, .Lnative_fail
    ldr x16, [x19, #KT_RDLOCK]
    cbz x16, .Lnative_fail
    ldr x16, [x19, #KT_UNLOCK]
    cbz x16, .Lnative_fail
    ldr x16, [x19, #KT_RESOLVER]
    cbz x16, .Lnative_fail
    ldr x28, [x19, #KT_SEG_SIZE]
    cmp x28, #40
    b.eq .Lnative_layout_ok
    cmp x28, #32
    b.ne .Lnative_fail
.Lnative_layout_ok:
    ldr x9, [x19, #KT_MODE]
    cmp x9, #2
    b.ne .Lnative_functions_ok
    ldr x16, [x19, #KT_ADAPT_RESOLVER]
    cbz x16, .Lnative_fail
    ldr x16, [x19, #KT_ABORT]
    cbz x16, .Lnative_fail
.Lnative_functions_ok:
    ldr x9, [x19, #KT_SOINFO_OFF]
    cmp x9, #0x40
    b.lo .Lnative_fail
    cmp x9, #0x2f0
    b.hi .Lnative_fail
    tst x9, #7
    b.ne .Lnative_fail
    ldr x20, [x19, #KT_NFIX]
    mov x9, #0x100000
    cmp x20, x9
    b.hi .Lnative_fail

    mov x0, #2                     // rt_sigprocmask(SIG_SETMASK, all, old, 8)
    mov x9, #-1
    str x9, [sp, #112]
    add x1, sp, #112
    add x2, sp, #104
    mov x3, #8
    mov x8, #135
    svc #0
    cbnz x0, .Lnative_fail
    mov x9, #1
    str x9, [sp, #120]

    ldr x16, [x19, #KT_GLOBALS]
    cbz x16, .Lnative_fail
    blr x16
    cbz x0, .Lnative_fail
    ubfx x9, x0, #48, #8            // permit a valid top-byte memory tag
    cbnz x9, .Lnative_fail
    mov x24, x0
    ldr x9, [x19, #KT_LOCK_OFF]
    add x0, x24, x9
    ldr x16, [x19, #KT_RDLOCK]
    blr x16
    cbnz w0, .Lnative_fail
    ldr x9, [x19, #KT_LOCK_OFF]
    add x9, x24, x9
    str x9, [sp, #96]

    ldr x9, [x19, #KT_GEN_OFF]
    ldr x12, [x24, x9]
    cbz x12, .Lnative_fail
    ldr x9, [x19, #KT_COUNT_OFF]
    ldr x10, [x24, x9]
    cmp x10, #4096
    b.hs .Lnative_fail
    cbz x10, .Lnative_prev_done
    ldr x9, [x19, #KT_TABLE_OFF]
    ldr x11, [x24, x9]
    cbz x11, .Lnative_fail
    ubfx x9, x11, #48, #8
    cbnz x9, .Lnative_fail
    tst x11, #7
    b.ne .Lnative_fail

    sub x13, x10, #1
    add x14, x28, #24              // sizeof(TlsModule) = sizeof(segment)+24
    madd x13, x13, x14, x11
    ldr x14, [x13]                  // segment size
    lsr x15, x14, #28
    cbnz x15, .Lnative_fail
    ldr x14, [x13, #8]              // segment alignment
    cbz x14, .Lnative_fail
    sub x15, x14, #1
    tst x15, x14
    b.ne .Lnative_fail
    lsr x15, x14, #24
    cbnz x15, .Lnative_fail
    sub x15, x28, #16
    ldr x14, [x13, x15]             // init_ptr
    ubfx x15, x14, #48, #8
    cbnz x15, .Lnative_fail
    ldr x14, [x13, x28]             // static_offset
    cmn x14, #1
    b.eq .Lnative_prev_static
    lsr x15, x14, #32
    cbnz x15, .Lnative_fail
.Lnative_prev_static:
    add x15, x28, #8
    ldr x14, [x13, x15]             // first_generation
    cmp x14, x12
    b.hi .Lnative_fail
.Lnative_prev_done:
    ldr x0, [sp, #96]
    ldr x16, [x19, #KT_UNLOCK]
    blr x16
    str xzr, [sp, #96]

    // One persistent block: fake soinfo + soinfo_tls + descriptor arguments.
    mov x0, #KT_NATIVE_BLOCK_HEADER
    ldr x1, [x19, #KT_ARG_STRIDE]
    madd x0, x20, x1, x0
    mov x1, x0
    mov x0, #1
    ldr x16, [x19, #KT_CALLOC]
    blr x16
    cbz x0, .Lnative_fail
    mov x21, x0
    str x21, [x19, #KT_BLOCK]
    mov x22, x21
    add x23, x21, #KT_NATIVE_FAKE_SI_SIZE
    add x25, x23, #(KT_NATIVE_FAKE_TLS_SIZE + KT_NATIVE_META_SIZE)
    str x22, [x19, #KT_FAKE_SI]
    str x23, [x19, #KT_FAKE_TLS]
    str x25, [x19, #KT_ARGS]
    ldr x9, [x19, #KT_SOINFO_OFF]
    str x23, [x22, x9]
    ldr x9, [x19, #KT_MEMSZ]
    str x9, [x23]
    ldr x9, [x19, #KT_ALIGN]
    str x9, [x23, #8]
    cmp x28, #40
    b.ne .Lnative_segment_tail
    ldr x9, [x19, #KT_FIRSTBYTE]
    str x9, [x23, #16]
.Lnative_segment_tail:
    sub x10, x28, #16
    ldr x9, [x19, #KT_TEMPLATE]
    str x9, [x23, x10]
    sub x10, x28, #8
    ldr x9, [x19, #KT_FILESZ]
    str x9, [x23, x10]
    ldr x9, [x19, #KT_MODE]
    cmp x9, #2
    b.ne .Lnative_register
    // Old bionic owns a zeroed padded allocation; our resolver initializes
    // the aligned sub-block on first access. Metadata stays in the heap block.
    add x11, x23, #KT_NATIVE_FAKE_TLS_SIZE
    ldp x9, x10, [x19, #KT_MEMSZ]
    stp x9, x10, [x11]
    ldp x12, x13, [x19, #KT_ALIGN]
    stp x12, x13, [x11, #16]
    add x9, x9, x12
    add x9, x9, #16
    str x9, [x23]
    mov x9, #16
    str x9, [x23, #8]
    ldr x9, [x19, #KT_TEMPLATE]
    ldr x10, [x19, #KT_RESOLVER]
    stp x9, x10, [x11, #32]
    ldr x9, [x19, #KT_ABORT]
    str x9, [x11, #48]
    sub x10, x28, #8
    str xzr, [x23, x10]             // bionic copies no unaligned template
.Lnative_register:
    mov x9, #-1
    str x9, [x19, #KT_MODULE_ID]     // ownership crosses the publication boundary
    mov x0, x22
    mov x1, #-1
    ldr x16, [x19, #KT_REGISTER]
    blr x16
    ldr x27, [x23, x28]             // soinfo_tls.module_id
    cbz x27, .Lnative_fail          // retain sentinel on unexpected linker return
    str x27, [x19, #KT_MODULE_ID]

    ldr x9, [x19, #KT_LOCK_OFF]
    add x0, x24, x9
    ldr x16, [x19, #KT_RDLOCK]
    blr x16
    cbnz w0, .Lnative_fail
    ldr x9, [x19, #KT_LOCK_OFF]
    add x9, x24, x9
    str x9, [sp, #96]
    ldr x9, [x19, #KT_COUNT_OFF]
    ldr x10, [x24, x9]
    str x10, [x19, #KT_COUNT]
    cmp x27, x10
    b.hi .Lnative_fail
    ldr x9, [x19, #KT_TABLE_OFF]
    ldr x11, [x24, x9]
    cbz x11, .Lnative_fail
    str x11, [x19, #KT_TABLE]
    sub x13, x27, #1
    add x14, x28, #24
    madd x13, x13, x14, x11
    sub x15, x28, #16
    ldr x9, [x19, #KT_TEMPLATE]
    ldr x14, [x13, x15]
    cmp x14, x9
    b.ne .Lnative_fail
    ldr x14, [x13, x28]
    cmn x14, #1
    b.ne .Lnative_fail
    add x15, x28, #16
    ldr x14, [x13, x15]
    cmp x14, x22
    b.ne .Lnative_fail
    add x15, x28, #8
    ldr x26, [x13, x15]
    cbz x26, .Lnative_fail
    str x26, [x19, #KT_GENERATION]
    ldr x0, [sp, #96]
    ldr x16, [x19, #KT_UNLOCK]
    blr x16
    str xzr, [sp, #96]

    ldr x28, [x19, #KT_FIXUPS]
    ldr x20, [x19, #KT_NFIX]
    ldr x25, [x19, #KT_ARGS]
    ldr x9, [x19, #KT_RESOLVER]
    ldr x12, [x19, #KT_ARG_STRIDE]
    ldr x13, [x19, #KT_MODE]
    cbz x20, .Lnative_ok
.Lnative_loop:
    stp x26, x27, [x25]
    ldr x10, [x28, #8]
    str x10, [x25, #16]
    cmp x13, #2
    b.ne .Lnative_descriptor
    str xzr, [x25, #16]             // stock resolver returns raw block base
    add x14, x23, #KT_NATIVE_FAKE_TLS_SIZE
    stp x14, x10, [x25, #24]        // persistent metadata, original TLS offset
    ldr x9, [x19, #KT_ADAPT_RESOLVER]
.Lnative_descriptor:
    ldr x11, [x28]
    stp x9, x25, [x11]
    add x28, x28, #16
    add x25, x25, x12
    subs x20, x20, #1
    b.ne .Lnative_loop
.Lnative_ok:
    mov x20, #0
    b .Lnative_return
.Lnative_fail:
    mov x20, #1
.Lnative_return:
    ldr x0, [sp, #96]
    cbz x0, .Lnative_unlock_done
    ldr x16, [x19, #KT_UNLOCK]
    blr x16
.Lnative_unlock_done:
    ldr x9, [sp, #120]
    cbz x9, .Lnative_mask_done
    mov x0, #2
    add x1, sp, #104
    mov x2, #0
    mov x3, #8
    mov x8, #135
    svc #0
    cmp x0, #0
    csinc x20, x20, xzr, eq         // mask restore failure is an init failure
.Lnative_mask_done:
    mov x0, x20
    ldp x19, x20, [sp, #16]
    ldp x21, x22, [sp, #32]
    ldp x23, x24, [sp, #48]
    ldp x25, x26, [sp, #64]
    ldp x27, x28, [sp, #80]
    ldp x29, x30, [sp], #128
    ret

.balign 16
kclf_tls_resolve:
    .inst 0xd503245f
    KT_SAVE_REGISTERS

    ldr x0, [x0, #8]                // descriptor argument {state, TLS offset}
    ldp x19, x20, [x0]
    ldr w0, [x19, #KT_KEY]
    ldr x16, [x19, #KT_GETSPECIFIC]
    blr x16
    cbnz x0, .Lready

    // rt_sigprocmask(SIG_SETMASK, &all, &old, sizeof(kernel_sigset_t))
    mov x0, #2
    mov x1, #-1
    str x1, [sp, #792]
    add x1, sp, #792
    add x2, sp, #784
    mov x3, #8
    mov x8, #135
    svc #0
    cbnz x0, .Lfatal
    ldr w0, [x19, #KT_KEY]
    ldr x16, [x19, #KT_GETSPECIFIC]
    blr x16
    mov x21, x0
    cbnz x21, .Lrestore_mask

    ldr x1, [x19, #KT_MEMSZ]
    ldr x2, [x19, #KT_ALIGN]
    add x22, x1, x2
    add x22, x22, #16               // mapping header and alignment slack
    mov x0, #0
    mov x1, x22
    mov x2, #3                      // PROT_READ | PROT_WRITE
    mov x3, #0x22                   // MAP_PRIVATE | MAP_ANONYMOUS
    mov x4, #-1
    mov x5, #0
    mov x8, #222                    // __NR_mmap
    svc #0
    cmn x0, #4095
    b.hs .Lrestore_mask             // x21 is still zero on allocation failure
    mov x21, x0
    str x22, [x21]
    ldr x1, [x19, #KT_ALIGN]
    sub x2, x1, #1
    ldr x3, [x19, #KT_FIRSTBYTE]
    add x0, x21, #16
    add x0, x0, x2
    sub x0, x0, x3
    neg x1, x1
    and x0, x0, x1
    add x0, x0, x3
    sub x1, x0, x21
    str x1, [x21, #8]               // aligned TLS data offset in allocation
    ldr x1, [x19, #KT_TEMPLATE]
    ldr x2, [x19, #KT_FILESZ]
    cmp x2, #16
    b.lo .Lcopy_tail
.Lcopy_words:
    ldp x3, x4, [x1], #16
    stp x3, x4, [x0], #16
    sub x2, x2, #16
    cmp x2, #16
    b.hs .Lcopy_words
.Lcopy_tail:
    cbz x2, .Lpublish
.Lcopy:
    ldrb w3, [x1], #1
    strb w3, [x0], #1
    subs x2, x2, #1
    b.ne .Lcopy
.Lpublish:
    ldr w0, [x19, #KT_KEY]
    mov x1, x21
    ldr x16, [x19, #KT_SETSPECIFIC]
    blr x16
    cbz w0, .Lrestore_mask
    mov x0, x21
    ldr x1, [x21]
    mov x8, #215
    svc #0
    mov x21, #0
.Lrestore_mask:
    mov x0, #2
    add x1, sp, #784
    mov x2, #0
    mov x3, #8
    mov x8, #135
    svc #0
    cbnz x0, .Lfatal
    cbz x21, .Lfatal
    mov x0, x21
.Lready:
    ldr x1, [x0, #8]
    add x0, x0, x1
    add x0, x0, x20
    mrs x1, tpidr_el0
    sub x0, x0, x1                  // TLSDESC returns TP-relative offset

.Lrestore_registers:
    ldp x9, x10, [sp, #240]
    msr fpcr, x9
    msr fpsr, x10
    ldr x9, [sp, #768]
    msr nzcv, x9
    ldp q0, q1, [sp, #256]
    ldp q2, q3, [sp, #288]
    ldp q4, q5, [sp, #320]
    ldp q6, q7, [sp, #352]
    ldp q8, q9, [sp, #384]
    ldp q10, q11, [sp, #416]
    ldp q12, q13, [sp, #448]
    ldp q14, q15, [sp, #480]
    ldp q16, q17, [sp, #512]
    ldp q18, q19, [sp, #544]
    ldp q20, q21, [sp, #576]
    ldp q22, q23, [sp, #608]
    ldp q24, q25, [sp, #640]
    ldp q26, q27, [sp, #672]
    ldp q28, q29, [sp, #704]
    ldp q30, q31, [sp, #736]
    ldp x1, x2, [sp, #0]
    ldp x3, x4, [sp, #16]
    ldp x5, x6, [sp, #32]
    ldp x7, x8, [sp, #48]
    ldp x9, x10, [sp, #64]
    ldp x11, x12, [sp, #80]
    ldp x13, x14, [sp, #96]
    ldp x15, x16, [sp, #112]
    ldp x17, x18, [sp, #128]
    ldp x19, x20, [sp, #144]
    ldp x21, x22, [sp, #160]
    ldp x23, x24, [sp, #176]
    ldp x25, x26, [sp, #192]
    ldp x27, x28, [sp, #208]
    ldp x29, x30, [sp, #224]
    add sp, sp, #800
    ret
.Lfatal:
    // Like bionic's dynamic TLS, address resolution cannot report ENOMEM.
    ldr x16, [x19, #KT_ABORT]
    blr x16
    brk #0
/* Native alignment adapter for old bionic only. The DTV and its allocation
 * remain libc-owned. A header in each zeroed block stores the initialized
 * aligned offset; signals are blocked for first-use copy and publication. */
.balign 16
kclf_tls_native_resolve:
    .inst 0xd503245f
    KT_SAVE_REGISTERS
    ldr x19, [x0, #8]               // standard dynamic argument + adapter fields
    ldp x23, x20, [x19, #24]        // metadata, original symbol offset
    ldr x16, [x23, #40]             // stock tlsdesc_resolver_dynamic
    blr x16                        // standard argument offset is zero
    mrs x1, tpidr_el0
    add x21, x0, x1                 // raw libc-owned allocation
    ldr x22, [x21]
    cbnz x22, .Ladapt_ready

    mov x0, #2
    mov x1, #-1
    str x1, [sp, #792]
    add x1, sp, #792
    add x2, sp, #784
    mov x3, #8
    mov x8, #135
    svc #0
    cbnz x0, .Ladapt_fatal
    ldr x22, [x21]                  // a signal may have initialized it already
    cbnz x22, .Ladapt_restore_mask
    ldp x1, x3, [x23, #16]          // alignment, first-byte skew
    sub x2, x1, #1
    add x0, x21, #16
    add x0, x0, x2
    sub x0, x0, x3
    neg x1, x1
    and x0, x0, x1
    add x0, x0, x3
    sub x22, x0, x21
    ldr x1, [x23, #32]              // relocated image TLS template
    ldr x2, [x23, #8]               // initialized bytes; raw .tbss stays zero
    cmp x2, #16
    b.lo .Ladapt_copy_tail
.Ladapt_copy_words:
    ldp x3, x4, [x1], #16
    stp x3, x4, [x0], #16
    sub x2, x2, #16
    cmp x2, #16
    b.hs .Ladapt_copy_words
.Ladapt_copy_tail:
    cbz x2, .Ladapt_publish
.Ladapt_copy_byte:
    ldrb w3, [x1], #1
    strb w3, [x0], #1
    subs x2, x2, #1
    b.ne .Ladapt_copy_byte
.Ladapt_publish:
    str x22, [x21]
.Ladapt_restore_mask:
    mov x0, #2
    add x1, sp, #784
    mov x2, #0
    mov x3, #8
    mov x8, #135
    svc #0
    cbnz x0, .Ladapt_fatal
.Ladapt_ready:
    add x0, x21, x22
    add x0, x0, x20
    mrs x1, tpidr_el0
    sub x0, x0, x1
    b .Lrestore_registers
.Ladapt_fatal:
    ldr x16, [x23, #48]
    blr x16
    brk #0
kclf_tls_end:
.section .note.GNU-stack, "", %progbits
