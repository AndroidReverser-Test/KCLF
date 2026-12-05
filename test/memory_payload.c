/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Runs only in the controller-owned native fixture with ghost=on required. */
#define _GNU_SOURCE
#include <errno.h>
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
static volatile uint64_t sentinel = 0x6b636c666d656d31ULL;
static uintptr_t code_page;
static size_t page;
static unsigned rounds = 64;
static int backing_fd = -1;
static void *exercise(void *unused)
{
    unsigned failed = 0;
    unsigned worker = (unsigned)(uintptr_t)unused;
    for (unsigned i=0;i<rounds;i++) {
#define STEP(s) do { if (!i) dprintf(2, "worker=%u step=%s\n", worker, s); } while (0)
        /* An ordinary hint must relocate; a fixed overlap must fail. */
        STEP("hint");
        int flags = i%3 ? MAP_SHARED : MAP_PRIVATE;
        int fd = i%3==2 ? backing_fd : -1;
        if (fd < 0) flags |= MAP_ANONYMOUS;
        void *p=mmap((void *)code_page,page,PROT_READ|PROT_WRITE,flags,fd,0);
        if (p==MAP_FAILED || p==(void *)code_page) {
            dprintf(2,"hint failed=%p code=%p errno=%d\n",p,(void *)code_page,errno);
            failed++; continue;
        }
        *(volatile uint64_t *)p=sentinel;
        errno=0;
        void *fixed=mremap(p,page,page,MREMAP_MAYMOVE|MREMAP_FIXED,(void *)code_page);
        if(fixed!=MAP_FAILED || errno!=ENOMEM || *(volatile uint64_t *)p!=sentinel) failed++;
        STEP("mremap");
        void *q=mremap(p,page,2*page,MREMAP_MAYMOVE);
        if(q==MAP_FAILED) { failed++; munmap(p,page); }
        else {
            if(*(volatile uint64_t *)q!=sentinel) failed++;
            STEP("munmap");
            if(munmap(q,2*page)) failed++;
        }
        errno=0;
        STEP("noreplace");
        p=mmap((void *)code_page,page,PROT_READ|PROT_WRITE,
               MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,-1,0);
        if(p!=MAP_FAILED || errno!=EEXIST) failed++;
        errno=0;
        STEP("fixed");
        p=mmap((void *)code_page,page,PROT_READ|PROT_WRITE,
               MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED,-1,0);
        if(p!=MAP_FAILED || errno!=ENOMEM) failed++;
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
    unsigned n=limit?(unsigned)atoi(limit):4;
    if(n<1 || n>4) n=4;
    if(count && atoi(count)>0 && atoi(count)<=64) rounds=(unsigned)atoi(count);
    page=(size_t)sysconf(_SC_PAGESIZE);code_page=(uintptr_t)memory_checks & ~(page-1);
    backing_fd=(int)syscall(__NR_memfd_create,"kclf-memory-test",1);
    if(backing_fd<0 || ftruncate(backing_fd,2*page)) failed++;
    dprintf(2,"constructor threads=%u rounds=%u\n",n,rounds);
    for(unsigned i=0;i<n;i++) {
        if(pthread_create(&threads[created],NULL,exercise,(void *)(uintptr_t)i)) failed++;
        else created++;
    }
    for(unsigned i=0;i<created;i++) {
        void *result=NULL;
        if(pthread_join(threads[i],&result)) failed++;
        else failed+=(unsigned)(uintptr_t)result;
    }
    if(backing_fd>=0) close(backing_fd);
    char name[256];const char *dir=getenv("KCLF_TLS_DIR");
    if(!dir) return;
    snprintf(name,sizeof(name),"%s/memory-%d.txt",dir,getpid());
    FILE *f=fopen(name,"w");if(!f) return;
    fprintf(f,"MEMORY failed=%u threads=%u rounds=%u\n",failed,created,rounds);fclose(f);
}
