#pragma once

#include "memory_manager.hpp"

namespace sogen
{
    struct syscall_context;

    // Where NtAllocateVirtualMemoryEx and NtMapViewOfSectionEx may put a range whose address they choose: the range and
    // the alignment their MEM_ADDRESS_REQUIREMENTS ask for, or all of the user half without them.
    struct allocation_address_requirements
    {
        uint64_t lowest_address = MIN_ALLOCATION_ADDRESS;
        uint64_t highest_address = MAX_ALLOCATION_END_EXCL - 1;
        uint64_t alignment = ALLOCATION_GRANULARITY;
        bool present = false;
        bool has_non_default_values = false;

        // A lowest starting or a highest ending address is named.
        bool bounded = false;
    };

    // Takes MEM_ADDRESS_REQUIREMENTS, checked as the kernel checks them for both calls.
    NTSTATUS read_allocation_address_requirements(
        const MEM_ADDRESS_REQUIREMENTS64& source,
        allocation_address_requirements& requirements
    );

    // Windows keeps the memory of a WoW64 process below the highest address of its 32-bit code (2 GiB for an executable
    // without /LARGEADDRESSAWARE) unless a request asks for an end above 4 GiB itself. The thunks of 32-bit code bound
    // a plain request with ZeroBits, but pass the Ex variant on without any bound.
    uint64_t get_highest_allocation_address(const syscall_context& c, uint64_t highest_address);

    // The base of a free range of size bytes within the requirements, from their top with top_down and from the bottom
    // otherwise, or 0 when none is free. MiInitializeProcessTopDownEntropy starts the top-down search of a process
    // below 0x7FF600000000, less up to 4 GiB of randomness that the emulator leaves out to keep its placements
    // reproducible. Windows searches above that start only when nothing fits below it or the requirements leave no room
    // there.
    uint64_t find_allocation_base(
        const syscall_context& c,
        uint64_t size,
        const allocation_address_requirements& requirements,
        bool top_down
    );
}
