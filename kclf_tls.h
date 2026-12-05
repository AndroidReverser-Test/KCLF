/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Shared offsets for the per-image EL0 TLS runtime.
 *
 * Two modes share the first fields:
 *  - legacy (KT_MODE == 0): one pthread key owns each module's per-thread
 *    blocks, allocated with a private mapping and released by the key
 *    destructor.
 *  - native (KT_MODE != 0): the module is appended to bionic's dynamic TLS
 *    module table from EL0, so libc allocates the per-thread blocks and the
 *    stock TLSDESC resolver handles every access.
 *
 * The native fields live after the historical block so the standalone
 * kclf_tls.S regression can keep exercising the legacy layout unchanged. */
#ifndef KCLF_TLS_H
#define KCLF_TLS_H

#define KT_KEY 0             /* pthread_key_t (32 bits) */
#define KT_MEMSZ 8
#define KT_FILESZ 16
#define KT_ALIGN 24
#define KT_FIRSTBYTE 32      /* original PT_TLS vaddr modulo alignment */
#define KT_TEMPLATE 40
#define KT_KEY_CREATE 48
#define KT_GETSPECIFIC 56
#define KT_SETSPECIFIC 64
#define KT_ABORT 72

/* Native mode. All values are 64-bit. */
#define KT_MODE 80           /* 0 = pthread-key, 1 = native, 2 = native aligned */
#define KT_REGISTER 88       /* linker register_tls_module(soinfo*, SIZE_MAX) */
#define KT_GLOBALS 96        /* __loader_shared_globals() */
#define KT_CALLOC 104        /* libc calloc(1, bytes) */
#define KT_RESOLVER 112      /* linker tlsdesc_resolver_dynamic */
#define KT_NFIX 120
#define KT_FIXUPS 128        /* array of {descriptor address, TLS offset} */
#define KT_FAKE_SI 136       /* output: fake soinfo base (heap) */
#define KT_FAKE_TLS 144      /* output: fake soinfo_tls (heap) */
#define KT_MODULE_ID 152     /* output */
#define KT_GENERATION 160    /* output: TlsModule.first_generation */
#define KT_ARGS 168          /* output: TlsDynamicResolverArg array */
#define KT_COUNT_OFF 176     /* offsetof(TlsModules, module_count) */
#define KT_TABLE_OFF 184     /* offsetof(TlsModules, module_table) */
#define KT_GEN_OFF 192       /* offsetof(TlsModules, generation) */
#define KT_COUNT 200         /* output: module_count after registration */
#define KT_TABLE 208         /* output: module_table after registration */
#define KT_BLOCK 216         /* output: single heap block base */
#define KT_SOINFO_OFF 224    /* offsetof(soinfo, tls), validated from linker code */
#define KT_SEG_SIZE 232      /* sizeof(TlsSegment): 32 or 40, validated */
#define KT_RDLOCK 240        /* libc pthread_rwlock_rdlock */
#define KT_UNLOCK 248        /* libc pthread_rwlock_unlock */
#define KT_LOCK_OFF 256      /* offsetof(libc_shared_globals, tls_modules.rwlock) */
#define KT_ARG_STRIDE 264    /* 24 normally, 40 for the old-bionic alignment adapter */
#define KT_ADAPT_RESOLVER 272 /* persistent EL0 resolver for native mode 2 */
#define KT_SIZE 280

/* Layout consumed by the native EL0 initializer, built by the kernel. */
#define KT_NATIVE_FAKE_SI_SIZE 0x300
#define KT_NATIVE_FAKE_TLS_SIZE 0x40
#define KT_NATIVE_META_SIZE 0x40
#define KT_NATIVE_BLOCK_HEADER (KT_NATIVE_FAKE_SI_SIZE + KT_NATIVE_FAKE_TLS_SIZE + KT_NATIVE_META_SIZE)

#ifndef __ASSEMBLER__
extern const unsigned char kclf_tls_start[], kclf_tls_end[];
extern const unsigned char kclf_tls_init[], kclf_tls_resolve[];
extern const unsigned char kclf_tls_native_resolve[];
#endif
#endif
