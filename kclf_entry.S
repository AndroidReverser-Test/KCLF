/* SPDX-License-Identifier: GPL-2.0-or-later */
/* AAPCS64 tail call to the verified, hooked free_pgd_range entry. x0..x4
 * carry the kernel arguments, x5 the entry, x30 the original return address.
 * RET does not require the landing instruction overwritten by older KP.
 * No frame, PAC, x18 or callee-saved register is changed here. */
.text
.balign 4
.global kclf_ghost_call_free_pgd
.type kclf_ghost_call_free_pgd, %function
kclf_ghost_call_free_pgd:
    .inst 0xd503245f /* bti c (hint on older ARM64) */
    ret x5
.size kclf_ghost_call_free_pgd, .-kclf_ghost_call_free_pgd
.section .note.GNU-stack,"",%progbits
