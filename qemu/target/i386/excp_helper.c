/*
 *  x86 exception helpers
 *
 *  Copyright (c) 2003 Fabrice Bellard
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, see <http://www.gnu.org/licenses/>.
 */

#include "qemu/osdep.h"
#include "cpu.h"
#include "exec/exec-all.h"
#include "qemu/log.h"
#include "exec/helper-proto.h"
#include "sysemu/sysemu.h"

#include "uc_priv.h"

void helper_raise_interrupt(CPUX86State *env, int intno, int next_eip_addend)
{
    raise_interrupt(env, intno, X86_SOFTWARE_INTERRUPT, 0, next_eip_addend);
}

void helper_int3(CPUX86State *env, int next_eip_addend)
{
    raise_interrupt(env, EXCP03_INT3, X86_SOFTWARE_EXCEPTION, 0,
                    next_eip_addend);
}

void helper_raise_exception(CPUX86State *env, int exception_index)
{
    raise_exception(env, exception_index);
}

// Sogen: a virtualization exception of a VMX guest weighs as much as a page
// fault (Intel SDM 3C 25.5.6.3).
static bool is_page_fault_class(int intno)
{
    return intno == EXCP0E_PAGE || intno == EXCP14_VE;
}

/* The exceptions that push an error code. */
bool x86_exception_has_error_code(int vector)
{
    switch (vector) {
    case EXCP08_DBLE:
    case EXCP0A_TSS:
    case EXCP0B_NOSEG:
    case EXCP0C_STACK:
    case EXCP0D_GPF:
    case EXCP0E_PAGE:
    case EXCP11_ALGN:
    case EXCP15_CP:
    case EXCP1D_VC:
    case EXCP1E_SX:
        return true;
    default:
        return false;
    }
}

/* What an exception leaves of itself for the next one while it is being
   delivered: its vector where it makes a double fault of another. */
int x86_exception_in_flight(int vector)
{
    return vector == 0 || (vector >= 10 && vector <= 13) || vector == EXCP0E_PAGE || vector == EXCP08_DBLE ||
                   vector == EXCP1E_SX
               ? vector
               : -1;
}

static bool exception_is_fault(int vector)
{
    switch (vector) {
    case EXCP01_DB:
    case EXCP03_INT3:
    case EXCP04_INTO:
    case EXCP08_DBLE:
    case EXCP12_MCHK:
        return false;
    default:
        return true;
    }
}

/* The resume flag in the image of the flags that is pushed for an event (Intel
   SDM 3B 17.3.1.1): a fault has it set, what an instruction asks for has it
   clear, and whatever comes between two instructions, or between two rounds of
   a repeated one, has it as it is there. */
uint32_t x86_pushed_resume_flag(CPUX86State *env, int vector, int is_int,
                                int is_hw)
{
    if (is_int) {
        return 0;
    }
    if (!is_hw && exception_is_fault(vector)) {
        return RF_MASK;
    }
    return env->eflags & RF_MASK;
}

// Sogen: a machine resets on a triple fault. Here the run ends, and with an
// error, so that the embedder does not take it for a run that came to the end
// of its instructions.
void x86_shut_down(CPUX86State *env)
{
    if (env->uc->invalid_error == UC_ERR_OK) {
        env->uc->invalid_error = UC_ERR_EXCEPTION;
    }
    qemu_system_reset_request(env->uc);
}

/*
 * Check nested exceptions and change to double or triple fault if
 * needed. It should only be called, if this is not an interrupt.
 * Returns the new exception number.
 */
static int check_exception(CPUX86State *env, int intno, int *error_code,
                           uintptr_t retaddr)
{
    int first_contributory = env->old_exception == 0 ||
                              (env->old_exception >= 10 &&
                               env->old_exception <= 13) ||
                              env->old_exception == EXCP1E_SX;
    int second_contributory = intno == 0 ||
                               (intno >= 10 && intno <= 13) ||
                               intno == EXCP1E_SX;

    qemu_log_mask(CPU_LOG_INT, "check_exception old: 0x%x new 0x%x\n",
                env->old_exception, intno);

    if (env->old_exception == EXCP08_DBLE) {
        if (env->vmx.guest) {
            vmx_triple_fault(env, retaddr); /* does not return */
        }
        cpu_svm_check_intercept_param(env, SVM_EXIT_SHUTDOWN, 0, retaddr);

        qemu_log_mask(CPU_LOG_RESET, "Triple fault\n");
        x86_shut_down(env);
        return EXCP_HLT;
    }

    if ((first_contributory && second_contributory)
        || (is_page_fault_class(env->old_exception) &&
            (second_contributory || is_page_fault_class(intno)))) {
        intno = EXCP08_DBLE;
        *error_code = 0;
    }

    if (second_contributory || is_page_fault_class(intno) ||
        (intno == EXCP08_DBLE)) {
        env->old_exception = intno;
    }

    return intno;
}

/*
 * Signal an interruption. It is executed in the main CPU loop.
 * is_int is TRUE if coming from the int instruction, and says which
 * (X86_SOFTWARE_INTERRUPT, X86_SOFTWARE_EXCEPTION). next_eip is the
 * env->eip value AFTER the interrupt instruction. It is only relevant if
 * is_int is TRUE.
 */
static void QEMU_NORETURN raise_interrupt2(CPUX86State *env, int intno,
                                           int is_int, int error_code,
                                           int next_eip_addend,
                                           uintptr_t retaddr)
{
    CPUState *cs = env_cpu(env);

    if (!is_int) {
        int raised = intno;

        if (env->vmx.guest) {
            error_code = vmx_nested_error_code(env, intno, error_code);
        } else if (env->external_event && intno >= EXCP0A_TSS &&
                   intno <= EXCP0D_GPF) {
            // Sogen: the first bit of an error code that names a selector or
            // a vector says that the exception was met while something else
            // than INT n, INT3 or INTO was delivered (Intel SDM 3A 6.13).
            error_code |= 1;
        }
        env->external_event = false;
        // Sogen: the debug exception of an ICEBP is not one an SVM host can
        // ask for by its vector (helper_svm_software_event).
        if (env->svm.event_unchecked) {
            env->svm.event_unchecked = false;
        } else {
            cpu_svm_check_intercept_param(env, SVM_EXIT_EXCP_BASE + intno,
                                          error_code, retaddr);
        }
        intno = check_exception(env, intno, &error_code, retaddr);
        // Sogen: a host is asked again for the double fault that has become
        // of two exceptions it did not want (Intel SDM 3C 25.2, AMD64 APM 2
        // 15.7.3).
        if (intno == EXCP08_DBLE && raised != intno) {
            if (env->vmx.guest) {
                vmx_check_double_fault(env, retaddr);
            } else {
                cpu_svm_check_intercept_param(env, SVM_EXIT_EXCP_BASE + intno,
                                              error_code, retaddr);
            }
        }
    } else if (env->vmx.guest && is_int == X86_SOFTWARE_EXCEPTION) {
        vmx_check_software_exception(env, intno, next_eip_addend);
    }

    // Sogen: a trap that MOV to SS has held back does not outlive an exception,
    // and comes behind the delivery of an INT n (Intel SDM 3C 26.7.3).
    if (!is_int) {
        env->trapping_breakpoints = 0;
    }

    cs->exception_index = intno;
    env->error_code = error_code;
    env->exception_is_int = is_int;
    env->exception_next_eip = env->eip + next_eip_addend;
    cpu_loop_exit_restore(cs, retaddr);
}

/* shortcuts to generate exceptions */

void QEMU_NORETURN raise_interrupt(CPUX86State *env, int intno, int is_int,
                                   int error_code, int next_eip_addend)
{
    raise_interrupt2(env, intno, is_int, error_code, next_eip_addend, 0);
}

void raise_exception_err(CPUX86State *env, int exception_index,
                         int error_code)
{
    raise_interrupt2(env, exception_index, 0, error_code, 0, 0);
}

void raise_exception_err_ra(CPUX86State *env, int exception_index,
                            int error_code, uintptr_t retaddr)
{
    raise_interrupt2(env, exception_index, 0, error_code, 0, retaddr);
}

void raise_exception(CPUX86State *env, int exception_index)
{
    raise_interrupt2(env, exception_index, 0, 0, 0, 0);
}

void raise_exception_ra(CPUX86State *env, int exception_index, uintptr_t retaddr)
{
    raise_interrupt2(env, exception_index, 0, 0, 0, retaddr);
}

static hwaddr get_hphys(CPUState *cs, hwaddr gphys, MMUAccessType access_type,
                        int *prot)
{
    CPUX86State *env = &X86_CPU(cs)->env;

    if (likely(!(env->hflags2 & HF2_NPT_MASK))) {
        return gphys;
    }

    // Sogen: the extended page tables of a VMX host.
    if (env->vmx.ept) {
        return vmx_ept_address(cs, gphys, access_type, prot);
    }
    return svm_nested_address(cs, gphys, access_type, prot);
}

// Sogen: an accessed or dirty flag that is set in an entry of the page tables.
// In a guest with extended page tables that is a write of its own to the place
// the entry was read from, which its host may not allow.
static void update_guest_entry(CPUState *cs, hwaddr addr, uint32_t entry)
{
    if (X86_CPU(cs)->env.vmx.ept) {
        vmx_write_walked_entry(cs);
    }
    x86_stl_phys_notdirty(cs, addr, entry);
}

/* return value:
 * -1 = cannot handle fault
 * 0  = nothing more to do
 * 1  = generate PF fault
 */
static int handle_mmu_fault(CPUState *cs, vaddr addr, int size,
                            int is_write1, int mmu_idx)
{
    X86CPU *cpu = X86_CPU(cs);
    CPUX86State *env = &cpu->env;
    uint64_t ptep, pte;
    int32_t a20_mask;
    target_ulong pde_addr, pte_addr;
    int error_code = 0;
    int is_dirty, prot, page_size, is_write, is_user;
    hwaddr paddr;
    uint64_t rsvd_mask = PG_HI_RSVD_MASK;
    uint32_t page_offset;
    target_ulong vaddr;

    is_user = mmu_idx == MMU_USER_IDX;
#if defined(DEBUG_MMU)
    printf("MMU fault: addr=%" VADDR_PRIx " w=%d u=%d eip=" TARGET_FMT_lx "\n",
           addr, is_write1, is_user, env->eip);
#endif
    is_write = is_write1 & 1;
    env->vmx.fault_address = addr;
    // Sogen: without paging every address counts as the user's.
    vmx_note_linear_rights(env, true, true, false);
    env->svm.fetches = is_write1 == MMU_INST_FETCH;
    env->svm.from_user = is_user;

    a20_mask = x86_get_a20_mask(env);
    if (!(env->cr[0] & CR0_PG_MASK)) {
        pte = addr;
#ifdef TARGET_X86_64
        if (!(env->hflags & HF_LMA_MASK)) {
            /* Without long mode we can only address 32bits in real mode */
            pte = (uint32_t)pte;
        } else {
            // Sogen: the physical address below keeps 52 bits, so an address
            // with other high bits would alias a mapped one. A non-canonical
            // address is a general protection fault.
            int64_t sext = (int64_t)addr >> 47;
            if (sext != 0 && sext != -1) {
                env->error_code = 0;
                cs->exception_index = EXCP0D_GPF;
                return 1;
            }
            if (sext == -1) {
                // The kernel half belongs to ring 0: an access from ring 3 is
                // a page fault. The emulation end marker is fetched from the
                // last page, and takes the path it always did.
                if (is_user && !(is_write1 == 2 && addr >= 0xfffffffffffff000ULL)) {
                    env->cr[2] = addr;
                    env->error_code = (is_write << PG_ERROR_W_BIT) |
                                      PG_ERROR_P_MASK | PG_ERROR_U_MASK |
                                      (is_write1 == 2 ? PG_ERROR_I_D_MASK : 0);
                    cs->exception_index = EXCP0E_PAGE;
                    return 1;
                }
                // There is no paging to map the kernel half with, so it is
                // backed by the upper half of the 48-bit physical address
                // space, which the user half leaves free. The embedder maps
                // kernel memory there (UC_X86_KERNEL_PHYSICAL_MASK).
                pte = addr & 0x0000ffffffffffffULL;
            }
        }
#endif
        prot = PAGE_READ | PAGE_WRITE | PAGE_EXEC;
        page_size = 4096;
        goto do_mapping;
    }

    if (!(env->efer & MSR_EFER_NXE)) {
        rsvd_mask |= PG_NX_MASK;
    }

    if (env->cr[4] & CR4_PAE_MASK) {
        uint64_t pde, pdpe;
        target_ulong pdpe_addr;

#ifdef TARGET_X86_64
        if (env->hflags & HF_LMA_MASK) {
            bool la57 = env->cr[4] & CR4_LA57_MASK;
            uint64_t pml5e_addr, pml5e;
            uint64_t pml4e_addr, pml4e;
            int32_t sext;

            /* test virtual address sign extension */
            sext = la57 ? (int64_t)addr >> 56 : (int64_t)addr >> 47;
            if (sext != 0 && sext != -1) {
                env->error_code = 0;
                cs->exception_index = EXCP0D_GPF;
                return 1;
            }

            if (la57) {
                pml5e_addr = ((env->cr[3] & ~0xfff) +
                        (((addr >> 48) & 0x1ff) << 3)) & a20_mask;
                pml5e_addr = get_hphys(cs, pml5e_addr, MMU_DATA_STORE, NULL);
                pml5e = x86_ldq_phys(cs, pml5e_addr);
                if (!(pml5e & PG_PRESENT_MASK)) {
                    goto do_fault;
                }
                if (pml5e & (rsvd_mask | PG_PSE_MASK)) {
                    goto do_fault_rsvd;
                }
                if (!(pml5e & PG_ACCESSED_MASK)) {
                    pml5e |= PG_ACCESSED_MASK;
                    update_guest_entry(cs, pml5e_addr, pml5e);
                }
                ptep = pml5e ^ PG_NX_MASK;
            } else {
                pml5e = env->cr[3];
                ptep = PG_NX_MASK | PG_USER_MASK | PG_RW_MASK;
            }

            pml4e_addr = ((pml5e & PG_ADDRESS_MASK) +
                    (((addr >> 39) & 0x1ff) << 3)) & a20_mask;
            pml4e_addr = get_hphys(cs, pml4e_addr, MMU_DATA_STORE, false);
            pml4e = x86_ldq_phys(cs, pml4e_addr);
            if (!(pml4e & PG_PRESENT_MASK)) {
                goto do_fault;
            }
            if (pml4e & (rsvd_mask | PG_PSE_MASK)) {
                goto do_fault_rsvd;
            }
            if (!(pml4e & PG_ACCESSED_MASK)) {
                pml4e |= PG_ACCESSED_MASK;
                update_guest_entry(cs, pml4e_addr, pml4e);
            }
            ptep &= pml4e ^ PG_NX_MASK;
            pdpe_addr = ((pml4e & PG_ADDRESS_MASK) + (((addr >> 30) & 0x1ff) << 3)) &
                a20_mask;
            pdpe_addr = get_hphys(cs, pdpe_addr, MMU_DATA_STORE, NULL);
            pdpe = x86_ldq_phys(cs, pdpe_addr);
            if (!(pdpe & PG_PRESENT_MASK)) {
                goto do_fault;
            }
            if (pdpe & rsvd_mask) {
                goto do_fault_rsvd;
            }
            ptep &= pdpe ^ PG_NX_MASK;
            if (!(pdpe & PG_ACCESSED_MASK)) {
                pdpe |= PG_ACCESSED_MASK;
                update_guest_entry(cs, pdpe_addr, pdpe);
            }
            if (pdpe & PG_PSE_MASK) {
                /* 1 GB page */
                page_size = 1024 * 1024 * 1024;
                pte_addr = pdpe_addr;
                pte = pdpe;
                goto do_check_protect;
            }
        } else
#endif
        {
            /* XXX: load them when cr3 is loaded ? */
            // Sogen: a guest with extended page tables has them loaded, and
            // its host sees which.
            if (env->vmx.ept) {
                pdpe = env->vmx.pdptes[(addr >> 30) & 3];
            } else {
                pdpe_addr = ((env->cr[3] & ~0x1f) + ((addr >> 27) & 0x18)) &
                    a20_mask;
                pdpe_addr = get_hphys(cs, pdpe_addr, MMU_DATA_STORE, false);
                pdpe = x86_ldq_phys(cs, pdpe_addr);
            }
            if (!(pdpe & PG_PRESENT_MASK)) {
                goto do_fault;
            }
            rsvd_mask |= PG_HI_USER_MASK;
            if (pdpe & (rsvd_mask | PG_NX_MASK)) {
                goto do_fault_rsvd;
            }
            ptep = PG_NX_MASK | PG_USER_MASK | PG_RW_MASK;
        }

        pde_addr = ((pdpe & PG_ADDRESS_MASK) + (((addr >> 21) & 0x1ff) << 3)) &
            a20_mask;
        pde_addr = get_hphys(cs, pde_addr, MMU_DATA_STORE, NULL);
        pde = x86_ldq_phys(cs, pde_addr);
        if (!(pde & PG_PRESENT_MASK)) {
            goto do_fault;
        }
        if (pde & rsvd_mask) {
            goto do_fault_rsvd;
        }
        ptep &= pde ^ PG_NX_MASK;
        if (pde & PG_PSE_MASK) {
            /* 2 MB page */
            page_size = 2048 * 1024;
            pte_addr = pde_addr;
            pte = pde;
            goto do_check_protect;
        }
        /* 4 KB page */
        if (!(pde & PG_ACCESSED_MASK)) {
            pde |= PG_ACCESSED_MASK;
            update_guest_entry(cs, pde_addr, pde);
        }
        pte_addr = ((pde & PG_ADDRESS_MASK) + (((addr >> 12) & 0x1ff) << 3)) &
            a20_mask;
        pte_addr = get_hphys(cs, pte_addr, MMU_DATA_STORE, NULL);
        pte = x86_ldq_phys(cs, pte_addr);
        if (!(pte & PG_PRESENT_MASK)) {
            goto do_fault;
        }
        if (pte & rsvd_mask) {
            goto do_fault_rsvd;
        }
        /* combine pde and pte nx, user and rw protections */
        ptep &= pte ^ PG_NX_MASK;
        page_size = 4096;
    } else {
        uint32_t pde;

        /* page directory entry */
        pde_addr = ((env->cr[3] & ~0xfff) + ((addr >> 20) & 0xffc)) &
            a20_mask;
        pde_addr = get_hphys(cs, pde_addr, MMU_DATA_STORE, NULL);
        pde = x86_ldl_phys(cs, pde_addr);
        if (!(pde & PG_PRESENT_MASK)) {
            goto do_fault;
        }
        ptep = pde | PG_NX_MASK;

        /* if PSE bit is set, then we use a 4MB page */
        if ((pde & PG_PSE_MASK) && (env->cr[4] & CR4_PSE_MASK)) {
            page_size = 4096 * 1024;
            pte_addr = pde_addr;

            /* Bits 20-13 provide bits 39-32 of the address, bit 21 is reserved.
             * Leave bits 20-13 in place for setting accessed/dirty bits below.
             */
            pte = pde | ((pde & 0x1fe000LL) << (32 - 13));
            rsvd_mask = 0x200000;
            goto do_check_protect_pse36;
        }

        if (!(pde & PG_ACCESSED_MASK)) {
            pde |= PG_ACCESSED_MASK;
            update_guest_entry(cs, pde_addr, pde);
        }

        /* page directory entry */
        pte_addr = ((pde & ~0xfff) + ((addr >> 10) & 0xffc)) &
            a20_mask;
        pte_addr = get_hphys(cs, pte_addr, MMU_DATA_STORE, NULL);
        pte = x86_ldl_phys(cs, pte_addr);
        if (!(pte & PG_PRESENT_MASK)) {
            goto do_fault;
        }
        /* combine pde and pte user and rw protections */
        ptep &= pte | PG_NX_MASK;
        page_size = 4096;
        rsvd_mask = 0;
    }

do_check_protect:
    rsvd_mask |= (page_size - 1) & PG_ADDRESS_MASK & ~PG_PSE_PAT_MASK;
do_check_protect_pse36:
    if (pte & rsvd_mask) {
        goto do_fault_rsvd;
    }
    ptep ^= PG_NX_MASK;
    vmx_note_linear_rights(env, ptep & PG_USER_MASK, ptep & PG_RW_MASK,
                           ptep & PG_NX_MASK);

    /* can the page can be put in the TLB?  prot will tell us */
    if (is_user && !(ptep & PG_USER_MASK)) {
        goto do_fault_protect;
    }

    prot = 0;
    if (mmu_idx != MMU_KSMAP_IDX || !(ptep & PG_USER_MASK)) {
        prot |= PAGE_READ;
        if ((ptep & PG_RW_MASK) || (!is_user && !(env->cr[0] & CR0_WP_MASK))) {
            prot |= PAGE_WRITE;
        }
    }
    if (!(ptep & PG_NX_MASK) &&
        (mmu_idx == MMU_USER_IDX ||
         !((env->cr[4] & CR4_SMEP_MASK) && (ptep & PG_USER_MASK)))) {
        prot |= PAGE_EXEC;
    }
    if ((env->cr[4] & CR4_PKE_MASK) && (env->hflags & HF_LMA_MASK) &&
        (ptep & PG_USER_MASK) && env->pkru) {
        uint32_t pk = (pte & PG_PKRU_MASK) >> PG_PKRU_BIT;
        uint32_t pkru_ad = (env->pkru >> pk * 2) & 1;
        uint32_t pkru_wd = (env->pkru >> pk * 2) & 2;
        uint32_t pkru_prot = PAGE_READ | PAGE_WRITE | PAGE_EXEC;

        if (pkru_ad) {
            pkru_prot &= ~(PAGE_READ | PAGE_WRITE);
        } else if (pkru_wd && (is_user || env->cr[0] & CR0_WP_MASK)) {
            pkru_prot &= ~PAGE_WRITE;
        }

        prot &= pkru_prot;
        if ((pkru_prot & (1 << is_write1)) == 0) {
            assert(is_write1 != 2);
            error_code |= PG_ERROR_PK_MASK;
            goto do_fault_protect;
        }
    }

    if ((prot & (1 << is_write1)) == 0) {
        goto do_fault_protect;
    }

    /* yes, it can! */
    is_dirty = is_write && !(pte & PG_DIRTY_MASK);
    if (!(pte & PG_ACCESSED_MASK) || is_dirty) {
        pte |= PG_ACCESSED_MASK;
        if (is_dirty) {
            pte |= PG_DIRTY_MASK;
        }
        update_guest_entry(cs, pte_addr, pte);
    }

    if (!(pte & PG_DIRTY_MASK)) {
        /* only set write access if already dirty... otherwise wait
           for dirty access */
        assert(!is_write);
        prot &= ~PAGE_WRITE;
    }

 do_mapping:

    pte = pte & a20_mask;

    /* align to page_size */
    pte &= PG_ADDRESS_MASK & ~(page_size - 1);
    page_offset = addr & (page_size - 1);
    paddr = get_hphys(cs, pte + page_offset, is_write1, &prot);
    // Sogen: the page a VMX host has named for its guest's APIC.
    if (env->vmx.guest) {
        paddr = vmx_apic_access(cs, paddr, size, is_write1, &prot, &page_size);
    } else if (env->svm.avic) {
        paddr = svm_avic_access(cs, pte + page_offset, paddr, is_write1, &prot,
                                &page_size);
    }

    /* Even if 4MB pages, we map only one 4KB page in the cache to
       avoid filling it too fast */
    vaddr = addr & TARGET_PAGE_MASK;
    paddr &= TARGET_PAGE_MASK;
    assert(prot & (1 << is_write1));

    tlb_set_page_with_attrs(cs, vaddr, paddr, cpu_get_mem_attrs(env),
                            prot, mmu_idx, page_size);
    return 0;
 do_fault_rsvd:
    error_code |= PG_ERROR_RSVD_MASK;
 do_fault_protect:
    error_code |= PG_ERROR_P_MASK;
 do_fault:
    error_code |= (is_write << PG_ERROR_W_BIT);
    if (is_user)
        error_code |= PG_ERROR_U_MASK;
    if (is_write1 == 2 &&
        (((env->efer & MSR_EFER_NXE) &&
          (env->cr[4] & CR4_PAE_MASK)) ||
         (env->cr[4] & CR4_SMEP_MASK)))
        error_code |= PG_ERROR_I_D_MASK;
    if (env->vmx.guest) {
        // Sogen: a page fault the VMX host takes leaves CR2 as it is, and
        // the address goes with the exit.
        if (!vmx_intercepts_page_fault(env, error_code)) {
            env->cr[2] = addr;
        }
    } else if (!svm_in_guest(env) ||
               !svm_intercepts(env, SVM_EXIT_EXCP_BASE + EXCP0E_PAGE)) {
        // Sogen: nor does one an SVM host takes write CR2.
        env->cr[2] = addr;
    }
    env->error_code = error_code;
    cs->exception_index = EXCP0E_PAGE;
    return 1;
}

/*
 * Sogen: an operand that is not where it has to be: any operand of a program
 * that has its alignment checked, or one of 16 bytes that its instruction
 * wants aligned (gen_ldo_env_A0). An address that is not canonical is found
 * before that, and a page that is not there after it. The fault is the same
 * one in every segment, the stack's too.
 */
static void QEMU_NORETURN raise_misaligned(CPUX86State *env, target_ulong addr,
                                           uintptr_t retaddr)
{
    bool is_checked = cpu_checks_alignment(env) && x86_canonical(addr);

    raise_exception_err_ra(env, is_checked ? EXCP11_ALGN : EXCP0D_GPF, 0,
                           retaddr);
}

void QEMU_NORETURN x86_cpu_do_unaligned_access(CPUState *cs, vaddr addr,
                                               MMUAccessType access_type,
                                               int mmu_idx, uintptr_t retaddr)
{
    X86CPU *cpu = X86_CPU(cs);

    raise_misaligned(&cpu->env, addr, retaddr);
}

/* What a helper is about to access for a program. */
void x86_check_alignment(CPUX86State *env, target_ulong addr, int size,
                         uintptr_t retaddr)
{
    if ((addr & (size - 1)) && cpu_checks_alignment(env)) {
        raise_misaligned(env, addr, retaddr);
    }
}

/*
 * An operand of 16 bytes of a program that has its alignment checked. If the
 * instruction wants it aligned, it is the fault it always is. If not, an AMD
 * processor wants it all the same, and one of Intel's is content with 8 bytes
 * where it looks at all (Intel SDM 3A 6.15, interrupt 17).
 */
void helper_check_wide_operand(CPUX86State *env, target_ulong addr,
                               uint32_t align)
{
    if (align && (addr & 15)) {
        raise_exception_err_ra(env, EXCP0D_GPF, 0, GETPC());
    }
    x86_check_alignment(env, addr, IS_AMD_CPU(env) ? 16 : 8, GETPC());
}

bool x86_cpu_tlb_fill(CPUState *cs, vaddr addr, int size,
                      MMUAccessType access_type, int mmu_idx,
                      bool probe, uintptr_t retaddr)
{
    X86CPU *cpu = X86_CPU(cs);
    CPUX86State *env = &cpu->env;
    target_ulong fault_address = env->cr[2];

    env->retaddr = retaddr;
    if (handle_mmu_fault(cs, addr, size, access_type, mmu_idx)) {
        if (probe)
	    return false;
        if (access_type == MMU_INST_FETCH && cpu_count_unfetched(cs)) {
            env->cr[2] = fault_address;
            cpu_loop_exit_noexc(cs);
        }
        /* FIXME: On error in get_hphys we have already jumped out.  */
        raise_exception_err_ra(env, cs->exception_index,
                               env->error_code, retaddr);
    }
    return true;
}
