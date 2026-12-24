#pragma once

// What IOCTL_SOGEN_HYPERVISOR takes and gives: the driver is a small hypervisor too (hypervisor.c).

#define SOGEN_HYPERVISOR_QUERY     0
#define SOGEN_HYPERVISOR_START     1
#define SOGEN_HYPERVISOR_PROTECT   2
#define SOGEN_HYPERVISOR_STOP      3

// The CPUID leaf the hypervisor answers itself, and what it answers in EAX.
#define SOGEN_HYPERVISOR_LEAF      0x41524354u
#define SOGEN_HYPERVISOR_SIGNATURE 0x6E4F7648u

typedef struct _SOGEN_HYPERVISOR
{
    // What the processor says of its virtual machine extensions, and how far the driver got with them: on how many
    // of the machine's processors VMXON took and the guest was launched.
    unsigned long Present;
    unsigned long Allowed;
    unsigned long Processors;
    unsigned long Entered;
    unsigned long Launched;
    unsigned long InstructionError;

    // EAX of the leaf above, asked by the driver once it runs as the guest, and again after it has stopped.
    unsigned long Signature;
    unsigned long SignatureAfter;
    unsigned long Stopped;
    unsigned long Reserved;

    // The exits the hypervisor has served: all of them, those for CPUID, those for its extended page tables, and
    // the first reason it had no answer for, plus one.
    unsigned long long Exits;
    unsigned long long CpuidExits;
    unsigned long long PageExits;
    unsigned long long Unexpected;

    // The page the hypervisor has protected from writes in its extended page tables: where it is, what the exit for
    // the driver's write said, and what the page holds afterwards.
    unsigned long long PagePhysical;
    unsigned long long ViolationPhysical;
    unsigned long long ViolationLinear;
    unsigned long long ViolationQualification;
    unsigned long long PageValue;

    // What the driver reads at that page while the hypervisor has another frame under it, and once the page's own
    // frame is back.
    unsigned long long OtherValue;
    unsigned long long OwnValue;

    // The page watched: each write is let through for the one instruction that makes it, with the monitor trap flag,
    // and the right is taken back behind it. How many writes came out, how many times the right was taken back, and
    // what the page holds in the end.
    unsigned long long WatchedWrites;
    unsigned long long WatchSteps;
    unsigned long long WatchedValue;
} SOGEN_HYPERVISOR;

long sogen_hypervisor(unsigned long command, SOGEN_HYPERVISOR* result);

// Gives the processor back if the hypervisor still has it, and frees what it took.
void sogen_hypervisor_unload(void);
