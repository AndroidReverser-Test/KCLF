/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Runs only in the controller-owned native fixture with ghost=on required. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#ifndef MAP_SHARED_VALIDATE
#define MAP_SHARED_VALIDATE 0x03
#endif
#ifndef MREMAP_DONTUNMAP
#define MREMAP_DONTUNMAP 4
#endif
static volatile uint64_t sentinel = 0x6b636c666d656d31ULL;
static uintptr_t code_page;
static size_t page;
static unsigned rounds = 64;
static int backing_fd = -1;
static int read_fd = -1, write_fd = -1;
/* Three isolated ghost data pages per worker: an owned probe leaf, a spare page
 * for the in-place mremap() expansion (its extension covers exactly one page)
 * and the fixed-remap destination.  The probe never reads or writes these pages
 * while the caller-owned mapping exists, so suspending their PTEs cannot break
 * the payload's own text or control data.  A successful fixed or non-fixed
 * mapping over one of them is the yield backend's expected result.  Adjacent
 * workers never share a page, so an admitted expansion cannot cover another
 * worker's probe. */
#define PROBE_WORKERS 4
#define PROBE_MAX_PAGE 65536UL
/* Three probe pages per worker plus a dedicated page for requests that must be
 * rejected before mmap_region() (a concurrent VMA must not turn EACCES into
 * EEXIST on the NOREPLACE check). */
static volatile unsigned char probe_area[(PROBE_WORKERS * 3 + 2) * PROBE_MAX_PAGE]
    __attribute__((aligned(PROBE_MAX_PAGE), section(".bss.kclfprobe")));
static int yield_mode;
static uintptr_t probe_page(unsigned worker)
{
    return (uintptr_t)probe_area + (uintptr_t)(3 * worker + 1) * page;
}
static uintptr_t probe_dest(unsigned worker)
{
    return (uintptr_t)probe_area + (uintptr_t)(3 * worker) * page;
}
static uintptr_t rejected_page(void)
{
    return (uintptr_t)probe_area + (uintptr_t)(PROBE_WORKERS * 3) * page;
}
static void init_probe_pages(void)
{
    unsigned i;
    for (i = 0; i < PROBE_WORKERS; i++)
        ((volatile unsigned char *)probe_page(i))[0] = (unsigned char)(0x40 + i);
}
static int probe_pattern_ok(unsigned worker)
{
    return ((volatile unsigned char *)probe_page(worker))[0] == (unsigned char)(0x40 + worker);
}
/* A fixed mremap destination over an installed leaf follows the same rule as
 * a fixed mmap: the kernel creates the VMA, the leaf is suspended, and munmap()
 * reinstates it.  The fallback backend keeps refusing the move through
 * copy_vma().  A shared source keeps MAP_TYPE valid in the address-selection
 * flags, so this reaches the final admission instead of the internal-selector
 * refusal used for a private fixed request.  Each worker owns its destination
 * page: a fixed address shared by concurrent workers would be unmapped by the
 * next worker's do_munmap() before the first one checks its data. */
static int probe_remap_fixed(unsigned worker)
{
    void *at = (void *)probe_dest(worker), *src, *r;
    int failed = 0, admitted = 0;
    src = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (src == MAP_FAILED) return 1;
    *(volatile uint64_t *)src = sentinel;
    errno = 0;
    r = mremap(src, page, page, MREMAP_MAYMOVE | MREMAP_FIXED, at);
    if (yield_mode) {
        if (r != at) {
            if (r != MAP_FAILED) munmap(r, page);
            failed++;
        } else {
            admitted = 1;
            if (*(volatile uint64_t *)at != sentinel) failed++;
            if (munmap(at, page)) failed++;
        }
    } else if (r != MAP_FAILED || (errno != ENOMEM && errno != EINVAL)) {
        if (r != MAP_FAILED) munmap(r, page);
        failed++;
    }
    if (!admitted && munmap(src, page)) failed++;
    /* The isolated .bss leaf must be readable again and still zero. */
    if (admitted && ((volatile unsigned char *)at)[0]) failed++;
    return failed;
}

/* The address-free remap locator: an unpopulated private source moved with
 * MAYMOVE|DONTUNMAP and a non-fixed hint over an installed ghost leaf.  The
 * kernel-selected address must be returned in place, exactly like the same hint
 * on an ordinary hole; the caller's VMA owns it and munmap() reinstates the
 * leaf.  A guard that refuses copy_vma() returns ENOMEM here (the removed
 * feature). */
static int probe_remap_ghost(unsigned worker)
{
    void *arena, *r;
    int failed = 0;
    arena = mmap(NULL, page, PROT_NONE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (arena == MAP_FAILED) return 1;
    errno = 0;
    r = (void *)syscall(SYS_mremap, arena, page, page,
                        MREMAP_MAYMOVE | MREMAP_DONTUNMAP, (void *)probe_page(worker));
    if (r != (void *)probe_page(worker)) {
        if (r != MAP_FAILED) munmap(r, page);
        failed++;
    } else if (munmap(r, page)) {
        failed++;
    }
    if (munmap(arena, page)) failed++;
    /* The caller's VMA is gone: the reservation's leaf must be readable again. */
    if (!probe_pattern_ok(worker)) failed++;
    return failed;
}
/* Errno produced by a request that do_mmap() rejects before it creates a VMA.
 * The same request must produce the same errno on a ghost leaf: the reservation
 * is invisible to address selection, and the VMA-creation guard is never
 * reached. */
static int hole_wo_private, hole_shared_write, hole_shared_validate;
/* A one-page fixed probe; cleanup is only safe on a disposable hole.  A
 * mapping over the live ghost image must never be unmapped: that would zap the
 * image's PTEs while this constructor is executing from it. */
static int fd_probe(uintptr_t at, int fd, int prot, int flags, int cleanup)
{
    void *p;
    errno = 0;
    p = mmap((void *)at, page, prot, flags | MAP_FIXED_NOREPLACE, fd, 0);
    if (p == MAP_FAILED) return errno;
    if (cleanup && munmap(p, page)) return -2;
    return 0;
}
/* An ordinary hole must reject an invalid MAP_TYPE with EINVAL, accept the
 * valid fixed NOREPLACE form, and produce the kernel's own file-permission
 * error for requests that cannot create a mapping.  These results are sampled
 * before the ghost probes so a kernel that orders the checks differently
 * fails loudly. */
static int calibrate_hole(void)
{
    void *range = mmap(NULL, 3 * page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uintptr_t middle;
    int valid = 0;
    if (range == MAP_FAILED) return -1;
    middle = (uintptr_t)range + page;
    if (munmap((void *)middle, page)) goto out;
    errno = 0;
    void *bad = mmap((void *)middle, page, PROT_NONE,
                     MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    valid = bad == MAP_FAILED && errno == EINVAL;
    if (bad != MAP_FAILED) munmap(bad, page);
    errno = 0;
    void *good = mmap((void *)middle, page, PROT_NONE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (good != MAP_FAILED) {
        if (good != (void *)middle) valid = 0;
        munmap(good, page);
    } else {
        valid = 0;
    }
    /* These requests are rejected by do_mmap() after address selection and
     * before mmap_region().  The documented App probe is the write-only
     * private mapping. */
    hole_wo_private = fd_probe(middle, write_fd, PROT_NONE, MAP_PRIVATE, 1);
    hole_shared_write = fd_probe(middle, read_fd, PROT_READ | PROT_WRITE, MAP_SHARED, 1);
    hole_shared_validate = fd_probe(middle, read_fd, PROT_READ | PROT_WRITE,
                                    MAP_SHARED_VALIDATE, 1);
    valid = valid && hole_wo_private == EACCES && hole_shared_write == EACCES;
out:
    munmap(range, 3 * page);
    return valid ? 0 : -1;
}
/* A ghost leaf must answer those do_mmap()-level rejections with exactly the
 * errno an ordinary hole produced. */
static int probe_rejected_requests(void)
{
    int failed = 0;
    /* These requests are rejected by do_mmap() before mmap_region(); using the
     * isolated data page keeps an unexpected success from replacing text. */
    if (fd_probe(rejected_page(), write_fd, PROT_NONE, MAP_PRIVATE, 1) != hole_wo_private) failed++;
    if (fd_probe(rejected_page(), read_fd, PROT_READ | PROT_WRITE, MAP_SHARED, 1) != hole_shared_write) failed++;
    if (hole_shared_validate &&
        fd_probe(rejected_page(), read_fd, PROT_READ | PROT_WRITE, MAP_SHARED_VALIDATE, 1) != hole_shared_validate)
        failed++;
    return failed;
}
/* vma_expandable() and check_brk_limits() validate with MAP_FIXED but no
 * MAP_TYPE.  The address selector used to refuse an installed leaf, which was
 * the address-free in-place expansion locator (removed in this round).  With
 * the __vma_adjust() commit admission the expansion is admitted exactly like a
 * hole: the kernel covers the range, the owned leaf is suspended for the
 * caller's VMA lifetime, and munmap() reinstates it.  A kernel without that
 * admission keeps the synchronous refusal, so the control flag decides which
 * behaviour is expected.
 *
 * Only an installed, readable, non-executing data leaf may be covered.  In this
 * image every page above the reservation base is installed, so the first
 * uninstalled page below the text is the front pad and the page above it is the
 * image's first PT_LOAD page (read-only).  That page is never the text page the
 * constructor executes from: covering the executing page is the documented cost
 * of "valid mapping wins", not a probe.  Larger page sizes collapse the first
 * two segments into one page; the text-page guard then skips the probe. */
static int expand_admit;
/* A VMA-less readable page: mincore() needs a VMA, a pipe/file copy reads the
 * present PTE directly.  This is the leaf predicate the removed locator used. */
static int leaf_readable(uintptr_t at)
{
    unsigned char vec = 0;
    errno = 0;
    if (mincore((void *)at, page, &vec) != -1 || errno != ENOMEM) return 0;
    return write(write_fd, (const void *)at, 1) == 1;
}
static int probe_expand(void)
{
    int i;
    for (i = 1; i <= 64; i++) {
        uintptr_t at = code_page - (uintptr_t)i * page;
        void *p, *r;
        p = mmap((void *)at, page, PROT_NONE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (p == MAP_FAILED) continue;
        if (p != (void *)at) { munmap(p, page); continue; }
        /* The page above the anchor must be a VMA-less readable leaf and must
         * not be the text page this constructor is executing from. */
        if (at + page == code_page || !leaf_readable(at + page)) {
            if (munmap(p, page)) return -1;
            continue;
        }
        errno = 0;
        r = mremap(p, page, 2 * page, 0);
        if (expand_admit) {
            if (r != p) {
                if (r != MAP_FAILED) munmap(r, 2 * page);
                munmap(p, page);
                return -1;
            }
            if (munmap(p, 2 * page)) return -1;
            /* The caller's VMA is gone: the reservation's leaf is readable
             * again, with no VMA, exactly as before the expansion. */
            if (!leaf_readable(at + page)) return -1;
            return 0;
        }
        if (r != MAP_FAILED || (errno != ENOMEM && errno != EINVAL)) {
            if (r != MAP_FAILED) munmap(r, 2 * page);
            munmap(p, page);
            return -1;
        }
        if (munmap(p, page)) return -1;
        return 0;
    }
    return 0; /* no uninstalled page directly below a data leaf in this layout */
}
/* The page below the payload's own text is normally the random pad or a
 * segment hole: it belongs to the image reservation but has no PTE.  Both the
 * fixed-NOREPLACE and fixed forms must succeed exactly like an ordinary hole,
 * and the image must still be executable afterwards. */
static int probe_uninstalled(void)
{
    uintptr_t at = 0;
    int i, failed = 0;
    void *p;
    for (i = 1; i <= 64; i++) {
        at = code_page - (uintptr_t)i * page;
        errno = 0;
        p = mmap((void *)at, page, PROT_NONE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (p == (void *)at) {
            if (munmap(p, page)) failed++;
            break;
        }
        if (!(p == MAP_FAILED && errno == EEXIST)) return -1;
    }
    if (i > 64) return -1;
    errno = 0;
    p = mmap((void *)at, page, PROT_NONE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (p != (void *)at) failed++;
    if (p != MAP_FAILED && munmap(p, page)) failed++;
    return failed;
}
/* A readable file fixed request succeeds on an ordinary hole.  With the yield
 * backend the kernel creates the caller's VMA and the reservation's leaves are
 * suspended; munmap must reinstate them.  The fallback rollback mode still
 * answers EEXIST after removing the transient VMA. */
static int probe_file_mapping(unsigned worker)
{
    uintptr_t at = probe_page(worker);
    int failed = 0;
    void *p;
    errno = 0;
    p = mmap((void *)at, page, PROT_READ,
             MAP_SHARED | MAP_FIXED_NOREPLACE, read_fd, 0);
    if (yield_mode) {
        if (p != (void *)at) failed++;
        else if (munmap(p, page)) failed++;
    } else if (p != MAP_FAILED || errno != EEXIST) {
        if (p != MAP_FAILED) munmap(p, page);
        failed++;
    }
    errno = 0;
    p = mmap((void *)at, page, PROT_READ,
             MAP_PRIVATE | MAP_FIXED_NOREPLACE, read_fd, 0);
    if (yield_mode) {
        if (p != (void *)at) failed++;
        else if (munmap(p, page)) failed++;
    } else if (p != MAP_FAILED || errno != EEXIST) {
        if (p != MAP_FAILED) munmap(p, page);
        failed++;
    }
    /* A shared writable file mapping takes mapping_map_writable() and the
     * VMA's mapping_allow_writable(); the normal unmap path must balance both. */
    errno = 0;
    p = mmap((void *)at, page, PROT_READ | PROT_WRITE,
             MAP_SHARED | MAP_FIXED_NOREPLACE, backing_fd, 0);
    if (yield_mode) {
        if (p != (void *)at) failed++;
        else if (munmap(p, page)) failed++;
        if (!probe_pattern_ok(worker)) failed++;
    } else if (p != MAP_FAILED || errno != EEXIST) {
        if (p != MAP_FAILED) munmap(p, page);
        failed++;
    }
    return failed;
}
/* A valid fixed mapping over an installed leaf is the discriminator between
 * the yield backend (the mapping succeeds) and the fallback rollback mode
 * (EEXIST).  The constructor runs from text, so this touches only the isolated
 * .bss probe page. */
static int detect_yield(void)
{
    unsigned char vec = 0;
    void *p;
    /* A VMA backend exposes the image's .bss page through /proc/self/maps;
     * mincore succeeds there and ENOMEM means the page is VMA-less. */
    errno = 0;
    if (mincore((void *)probe_page(0), page, &vec) == 0 || errno != ENOMEM) return -1;
    errno = 0;
    p = mmap((void *)probe_page(0), page, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p == (void *)probe_page(0)) {
        yield_mode = 1;
        return munmap(p, page) ? -1 : 0;
    }
    if (p == MAP_FAILED && errno == EEXIST) return 0;
    if (p != MAP_FAILED) munmap(p, page);
    return -1;
}
static void *exercise(void *unused)
{
    unsigned failed = 0;
    unsigned worker = (unsigned)(uintptr_t)unused;
    for (unsigned i=0;i<rounds;i++) {
#define STEP(s) do { if (!i) dprintf(2, "worker=%u step=%s\n", worker, s); } while (0)
        /* A non-fixed mremap hint over an installed leaf must be admitted at
         * that address, and a fixed mremap destination over one follows the
         * fixed mmap rule.  Both leaves are reinstated after munmap(). */
        STEP("remap-hint");
        if (probe_remap_ghost(worker)) failed++;
        if (probe_remap_fixed(worker)) failed++;
        /* A non-fixed hint over an isolated owned leaf must be created at the
         * hinted address with yield, exactly like the same hint on a hole: the
         * kernel chooses the address, then the reservation's leaf is withdrawn
         * for the lifetime of the caller's VMA and reinstated on munmap.  The
         * fallback backend still moves the hint past the whole window. */
        STEP("hint");
        int flags = i%3 ? MAP_SHARED : MAP_PRIVATE;
        int fd = i%3==2 ? backing_fd : -1;
        if (fd < 0) flags |= MAP_ANONYMOUS;
        uintptr_t hinted = probe_page(worker);
        void *p=mmap((void *)hinted,page,PROT_READ|PROT_WRITE,flags,fd,0);
        if (yield_mode) {
            unsigned char vec=0;
            int mc = mincore(p,page,&vec);
            if (p!=(void *)hinted || mc) {
                if (p!=MAP_FAILED) munmap(p,page);
                failed++; continue;
            }
            /* The caller must see its own page, not the reservation's data. */
            if (probe_pattern_ok(worker)) failed++;
        } else if (p==MAP_FAILED || p==(void *)hinted || p==(void *)code_page) {
            dprintf(2,"hint failed=%p code=%p errno=%d\n",p,(void *)code_page,errno);
            failed++; continue;
        }
        *(volatile uint64_t *)p=sentinel;
        STEP("mremap");
        void *q=mremap(p,page,2*page,MREMAP_MAYMOVE);
        if(q==MAP_FAILED) { failed++; munmap(p,page); }
        else {
            if(*(volatile uint64_t *)q!=sentinel) failed++;
            STEP("munmap");
            if(munmap(q,2*page)) failed++;
        }
        /* After the caller's VMA is gone the leaf must be readable again. */
        if (yield_mode) {
            unsigned char vec=0;
            if (!probe_pattern_ok(worker)) failed++;
            errno = 0;
            if (mincore((void *)hinted,page,&vec) != -1 || errno != ENOMEM) failed++;
        }
        errno=0;
        STEP("fd-rejected");
        /* do_mmap()-level rejections must be identical on a ghost leaf and on
         * an ordinary hole; the address-selection guard must not answer first. */
        if (probe_rejected_requests()) failed++;
        STEP("file-mapping");
        if (probe_file_mapping(worker)) failed++;
        errno=0;
        STEP("noreplace");
        /* A valid fixed request owns the address: in yield mode it succeeds
         * and the reservation is reinstated after munmap; the fallback still
         * answers EEXIST. */
        p=mmap((void *)probe_page(worker),page,PROT_READ|PROT_WRITE,
               MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
        if (yield_mode) {
            if(p!=(void *)probe_page(worker)) failed++;
            else if(munmap(p,page)) failed++;
            if(!probe_pattern_ok(worker)) failed++;
        } else if (p!=MAP_FAILED || errno!=EEXIST) {
            if(p!=MAP_FAILED) munmap(p,page);
            failed++;
        }
        errno=0;
        STEP("fixed");
        p=mmap((void *)probe_page(worker),page,PROT_READ|PROT_WRITE,
               MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED,-1,0);
        if (yield_mode) {
            if(p!=(void *)probe_page(worker)) failed++;
            else if(munmap(p,page)) failed++;
            if(!probe_pattern_ok(worker)) failed++;
        } else if (p!=MAP_FAILED || errno!=EEXIST) {
            if(p!=MAP_FAILED) munmap(p,page);
            failed++;
        }
        /* An invalid MAP_TYPE over an owned ghost page must look exactly like
         * an ordinary hole: do_mmap() selects the address and then returns
         * EINVAL before any mapping exists. */
        errno=0;
        STEP("vma-less-type");
        p=mmap((void *)code_page,page,PROT_NONE,
               MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
        if(p!=MAP_FAILED || errno!=EINVAL) failed++;
        if(sentinel!=0x6b636c666d656d31ULL) failed++;
        /* There is no VMA to unmap at the payload; this must not free a shared
         * intermediate table or remove the ghost PTEs. */
        if(munmap((void *)code_page,page)) failed++;
    }
    dprintf(2,"worker=%u finished failed=%u\n",worker,failed);
    return (void *)(uintptr_t)failed;
}
__attribute__((constructor)) static void memory_checks(void)
{
    pthread_t threads[4]; unsigned created=0, failed=0;
    const char *limit=getenv("KCLF_MEMORY_THREADS"), *count=getenv("KCLF_MEMORY_ROUNDS");
    const char *admit=getenv("KCLF_EXPAND_ADMIT");
    unsigned n=limit?(unsigned)atoi(limit):4;
    if(n<1 || n>4) n=4;
    if(count && atoi(count)>0 && atoi(count)<=64) rounds=(unsigned)atoi(count);
    page=(size_t)sysconf(_SC_PAGESIZE);code_page=(uintptr_t)memory_checks & ~(page-1);
    expand_admit=admit?atoi(admit):0;
    init_probe_pages();
    backing_fd=(int)syscall(__NR_memfd_create,"kclf-memory-test",1);
    if(backing_fd<0 || ftruncate(backing_fd,2*page)) failed++;
    {
        /* Three independent opens of one disposable file: a write-only fd, a
         * read-only fd, and the read-write backing for the relocation tests.
         * Avoid /proc/self/fd, whose reopen is filtered in some sandboxes. */
        const char *dir=getenv("KCLF_TLS_DIR");
        char path[256];
        int rw;
        if(!dir) dir="/data/local/tmp";
        snprintf(path,sizeof(path),"%s/fdprobe-%d",dir,getpid());
        rw=open(path,O_CREAT|O_RDWR|O_CLOEXEC,0600);
        if(rw>=0) {
            read_fd=open(path,O_RDONLY|O_CLOEXEC);
            write_fd=open(path,O_WRONLY|O_CLOEXEC);
            unlink(path);
            close(rw);
        }
        if(read_fd<0 || write_fd<0) failed++;
    }
    if(calibrate_hole()) { dprintf(2,"hole calibration failed\n"); failed++; }
    if(detect_yield()) { dprintf(2,"mapping admission detection failed\n"); failed++; }
    if(probe_uninstalled()) { dprintf(2,"uninstalled-page probe failed\n"); failed++; }
    if(probe_expand()) { dprintf(2,"mremap expansion probe failed\n"); failed++; }
    if(sentinel!=0x6b636c666d656d31ULL) failed++;
    dprintf(2,"constructor threads=%u rounds=%u yield=%d\n",n,rounds,yield_mode);
    for(unsigned i=0;i<n;i++) {
        if(pthread_create(&threads[created],NULL,exercise,(void *)(uintptr_t)i)) failed++;
        else created++;
    }
    for(unsigned i=0;i<created;i++) {
        void *result=NULL;
        if(pthread_join(threads[i],&result)) failed++;
        else failed+=(unsigned)(uintptr_t)result;
    }
    if(read_fd>=0) close(read_fd);
    if(write_fd>=0) close(write_fd);
    if(backing_fd>=0) close(backing_fd);
    char name[256];const char *dir=getenv("KCLF_TLS_DIR");
    if(!dir) return;
    snprintf(name,sizeof(name),"%s/memory-%d.txt",dir,getpid());
    FILE *f=fopen(name,"w");if(!f) return;
    fprintf(f,"MEMORY failed=%u threads=%u rounds=%u\n",failed,created,rounds);fclose(f);
}
