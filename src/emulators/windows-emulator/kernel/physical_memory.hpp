#pragma once

#include <array>
#include <cstdint>

#include "../devices/kusd_mmio.hpp"

// The machine's physical memory as its firmware reports it, in pages: the RAM below 640 KB, the RAM below the hole that
// the devices take under 4 GB, and the RAM above 4 GB. The system calls, the shared page and the kernel's view of
// physical memory all describe these runs.
namespace sogen::physical_memory
{
    struct run
    {
        uint64_t base_page;
        uint64_t page_count;
    };

    constexpr std::array<run, 3> runs{
        {
            {.base_page = 0x1, .page_count = 0x9E},
            {.base_page = 0x100, .page_count = 0x540BA},
            {.base_page = 0x100000, .page_count = 0xB9C800},
        },
    };

    constexpr uint64_t page_count = runs[0].page_count + runs[1].page_count + runs[2].page_count;
    constexpr uint64_t lowest_page = runs[0].base_page;
    constexpr uint64_t highest_page = runs[2].base_page + runs[2].page_count - 1;

    static_assert(page_count == simulated_physical_page_count);

    // The page frame of the n-th page of RAM, counting through the runs.
    constexpr uint64_t page_at(uint64_t index)
    {
        for (const auto& range : runs)
        {
            if (index < range.page_count)
            {
                return range.base_page + index;
            }

            index -= range.page_count;
        }

        return 0;
    }

    constexpr bool is_ram(const uint64_t page)
    {
        for (const auto& range : runs)
        {
            if (page >= range.base_page && page - range.base_page < range.page_count)
            {
                return true;
            }
        }

        return false;
    }
}
