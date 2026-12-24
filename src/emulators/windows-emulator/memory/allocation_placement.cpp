#include "../std_include.hpp"
#include "allocation_placement.hpp"
#include "../syscalls/syscall_utils.hpp"

namespace sogen
{
    namespace
    {
        // Backstop only: every non-settling iteration of the pick/confirm loop below rescans, which
        // is guaranteed to make the next pick skip the offending range.
        constexpr size_t max_host_reserved_retries = 8;

        bool is_power_of_two(const uint64_t value)
        {
            return value != 0 && (value & (value - 1)) == 0;
        }

        // Steers the pick away from addresses a foreign host mapping already occupies: on backends running guest VA ==
        // host VA (FEX on Apple), the bookkeeping-only search can hand back an address the host process itself claimed
        // since the last scan. Heuristic only - nothing holds the window until allocate_memory re-checks it and takes
        // the binding host-level claim, so a mapping landing in between makes that call fail cleanly instead of
        // clobbering. Both rescan forms are needed; see memory_manager::find_free_host_allocation_base.
        uint64_t pick_allocation_base(
            const syscall_context& c,
            const uint64_t size,
            const allocation_address_requirements& requirements,
            const bool top_down,
            const uint64_t highest_address
        )
        {
            auto& memory = c.win_emu.memory;
            const auto bytes = static_cast<size_t>(size);

            for (size_t attempt = 0;; ++attempt)
            {
                const auto base = top_down
                    ? memory.find_highest_free_allocation_base(
                          bytes, requirements.alignment, requirements.lowest_address, highest_address
                      )
                    : memory.find_free_allocation_base(
                          bytes, 0, requirements.alignment, requirements.lowest_address, highest_address
                      );

                if (!base || memory.host_window_is_free(base, bytes))
                {
                    return base;
                }

                if (attempt >= max_host_reserved_retries)
                {
                    return 0;
                }

                memory.reserve_host_memory_ranges();
                memory.reserve_host_memory_ranges_in(base, bytes);
            }
        }
    }

    NTSTATUS read_allocation_address_requirements(
        const MEM_ADDRESS_REQUIREMENTS64& source,
        allocation_address_requirements& requirements
    )
    {
        if (source.LowestStartingAddress != 0
            && (source.LowestStartingAddress < MIN_ALLOCATION_ADDRESS
                || source.LowestStartingAddress % ALLOCATION_GRANULARITY != 0))
        {
            return STATUS_INVALID_PARAMETER;
        }

        if (source.HighestEndingAddress != 0
            && (source.HighestEndingAddress > MAX_ALLOCATION_ADDRESS
                || (source.HighestEndingAddress + 1) % ALLOCATION_GRANULARITY != 0))
        {
            return STATUS_INVALID_PARAMETER;
        }

        if (source.Alignment != 0 && (!is_power_of_two(source.Alignment) || source.Alignment < ALLOCATION_GRANULARITY))
        {
            return STATUS_INVALID_PARAMETER;
        }

        requirements.present = true;
        requirements.bounded = source.LowestStartingAddress != 0 || source.HighestEndingAddress != 0;
        requirements.has_non_default_values = requirements.bounded || source.Alignment != 0;

        requirements.lowest_address = source.LowestStartingAddress ? source.LowestStartingAddress
                                                                   : MIN_ALLOCATION_ADDRESS;

        requirements.highest_address = source.HighestEndingAddress ? source.HighestEndingAddress
                                                                   : MAX_ALLOCATION_END_EXCL - 1;

        requirements.alignment = source.Alignment ? source.Alignment : ALLOCATION_GRANULARITY;

        return requirements.lowest_address > requirements.highest_address ? STATUS_INVALID_PARAMETER : STATUS_SUCCESS;
    }

    uint64_t get_highest_allocation_address(const syscall_context& c, const uint64_t highest_address)
    {
        constexpr uint64_t highest_32_bit_address = 0xFFFFFFFF;

        const auto asks_for_64_bit_addresses = highest_address > highest_32_bit_address
            && highest_address != MAX_ALLOCATION_END_EXCL - 1;

        if (!c.proc.is_wow64_process || asks_for_64_bit_addresses)
        {
            return highest_address;
        }

        return std::min(highest_address, c.win_emu.highest_user_address());
    }

    uint64_t find_allocation_base(
        const syscall_context& c,
        const uint64_t size,
        const allocation_address_requirements& requirements,
        const bool top_down
    )
    {
        constexpr uint64_t top_down_start = 0x7FF6'0000'0000;

        if (top_down && requirements.lowest_address < top_down_start && requirements.highest_address >= top_down_start)
        {
            if (const auto base = pick_allocation_base(c, size, requirements, true, top_down_start - 1))
            {
                return base;
            }
        }

        return pick_allocation_base(c, size, requirements, top_down, requirements.highest_address);
    }
}
