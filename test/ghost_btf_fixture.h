/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "btf_fixture.h"
static unsigned gf_func(struct btf_fixture *f, const char *name, unsigned ret,
                        unsigned n, const unsigned *args)
{
    unsigned e[12] = {0};
    for (unsigned i=0;i<n;i++) e[i*2+1]=args[i];
    unsigned p=bf_type(f,"",13,ret,n,e,n*2);
    if (name) bf_type(f,name,12,p,1,NULL,0);
    return p;
}
static unsigned gf_struct(struct btf_fixture *f,const char *name,unsigned size,
                          const char *member,unsigned type,unsigned off)
{
    unsigned e[]={bf_string(f,member),type,off*8};
    unsigned t=bf_type(f,name,4,size,1,e,3);
    return bf_type(f,"",2,t,0,NULL,0);
}
/* Source ABI profiles: 5.4, 5.10, 5.15, 6.1 (maple), 6.6 (iterator),
 * 6.12 (__get_unmapped_area + vm_flags), Android 5.15 (userfaultfd brk),
 * 5.0 (four-argument pte_fn_t). 5.4 already has the three-argument callback. */
static size_t gf_build(struct btf_fixture *f,int profile)
{
    struct kclf_btf_header h={.magic=0xeb9f,.version=1,.hdr_len=sizeof(h)};
    unsigned bits=32, integer, word, ptr, mm, vma, mn, tlb, file, a[6], release, cb, lh, bool_t;
    memset(f,0,sizeof(*f)); f->used=sizeof(h); f->string_used=1;
    integer=bf_type(f,"int",1,4,0,&bits,1); bits=8;
    bool_t=bf_type(f,"_Bool",1,1,0,&bits,1); bits=64;
    word=bf_type(f,"long unsigned int",1,8,0,&bits,1);
    ptr=bf_type(f,"",2,0,0,NULL,0);
    mm=gf_struct(f,"mm_struct",128,"mm_users",integer,16);
    vma=gf_struct(f,"vm_area_struct",32,"vm_mm",mm,0);
    mn=gf_struct(f,"mmu_notifier",64,"ops",ptr,0);
    tlb=gf_struct(f,"mmu_gather",128,"mm",mm,0);
    lh=gf_struct(f,"list_head",16,"next",ptr,0);
    file=bf_type(f,"file",4,32,0,NULL,0); file=bf_type(f,"",2,file,0,NULL,0);
    a[0]=mn; a[1]=mm; release=gf_func(f,NULL,0,2,a);
    release=bf_type(f,"",2,release,0,NULL,0);
    gf_struct(f,"mmu_notifier_ops",128,"release",release,0);
    gf_func(f,"mmu_notifier_register",integer,2,a);
    gf_func(f,"mmu_notifier_unregister",0,2,a);
    a[0]=tlb; a[1]=mm; a[2]=a[3]=word;
    gf_func(f,"tlb_gather_mmu",0,(profile<=1 || profile==7)?4:2,a);
    a[1]=a[2]=word; gf_func(f,"tlb_finish_mmu",0,(profile<=1 || profile==7)?3:1,a);
    a[0]=tlb; for(int i=1;i<5;i++) a[i]=word;
    gf_func(f,"free_pgd_range",0,5,a);
    a[0]=file; for(int i=1;i<6;i++) a[i]=word;
    gf_func(f,profile==5?"__get_unmapped_area":"get_unmapped_area",word,profile==5?6:5,a);
    gf_func(f,"arch_get_unmapped_area",word,profile==5?6:5,a);
    gf_func(f,"arch_get_unmapped_area_topdown",word,profile==5?6:5,a);
    a[0]=file; a[1]=a[2]=a[3]=a[4]=word; a[5]=lh;
    gf_func(f,"mmap_region",word,6,a);
    /* may_expand_vm(): bool(mm_struct *, vm_flags_t, unsigned long) */
    a[0]=mm; a[1]=a[2]=word; gf_func(f,"may_expand_vm",bool_t,3,a);
    /* do_munmap(): int(struct mm_struct *, unsigned long, size_t, list_head *) */
    a[0]=mm; a[1]=a[2]=word; a[3]=lh;
    gf_func(f,"do_munmap",integer,4,a);
    /* unmap_page_range(): void(mmu_gather *, vm_area_struct *, u, u, zap_details *) */
    a[0]=tlb; a[1]=vma; a[2]=a[3]=word; a[4]=ptr;
    gf_func(f,"unmap_page_range",0,5,a);
    a[0]=bf_type(f,"",2,vma,0,NULL,0); a[1]=a[2]=a[3]=word;
    a[4]=bf_type(f,"",2,bool_t,0,NULL,0);
    gf_func(f,"copy_vma",vma,5,a);
    /* __vma_adjust(): int(vm_area_struct *, u, u, pgoff_t, vm_area_struct *,
     * vm_area_struct *).  6.6+ removed it and expands through vma_merge()/
     * vma_merge_extend(), so those profiles must not claim the capability. */
    if(profile!=4 && profile!=5) {
        a[0]=vma; a[1]=a[2]=a[3]=word; a[4]=vma; a[5]=vma;
        gf_func(f,"__vma_adjust",integer,6,a);
    }
    a[0]=vma; a[1]=word; gf_func(f,"expand_downwards",integer,2,a);
    if(profile>=3 && profile<6) {
        a[0]=bf_type(f,profile==3?"ma_state":"vma_iterator",4,32,0,NULL,0);
        a[0]=bf_type(f,"",2,a[0],0,NULL,0); a[1]=vma; a[2]=a[3]=a[4]=word;
        gf_func(f,"do_brk_flags",integer,5,a);
    } else {
        a[0]=a[1]=a[2]=word; a[3]=lh;
        gf_func(f,"do_brk_flags",integer,profile==6?4:3,a);
    }
    a[0]=bf_type(f,"",4,8,0,NULL,0); a[0]=bf_type(f,"",2,a[0],0,NULL,0);
    a[1]=profile==7?ptr:word; a[2]=profile==7?word:ptr; a[3]=ptr;
    cb=gf_func(f,NULL,integer,profile==7?4:3,a); cb=bf_type(f,"",2,cb,0,NULL,0);
    a[0]=mm;a[1]=a[2]=word;a[3]=cb;a[4]=ptr;
    gf_func(f,"apply_to_page_range",integer,5,a);
    h.type_len=f->used-sizeof(h);h.str_off=h.type_len;h.str_len=f->string_used;
    memcpy(f->bytes,&h,sizeof(h));memcpy(f->bytes+f->used,f->strings,f->string_used);
    return f->used+f->string_used;
}
