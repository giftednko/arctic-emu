#pragma once

#include "self_debugging_program.hpp"

// What the kernel lays on a program's stack for ntdll's dispatchers of exceptions and APCs.

namespace sogen::test
{
    // The extended state of a frame begins on so many bytes.
    constexpr uint64_t state_alignment = 64;

    constexpr uint64_t aligned_stack_pointer = low_stack + 0xF000;
    constexpr uint64_t context_ex_offset = sizeof(CONTEXT64);

    // XSAVE_AREA_HEADER
    struct state_header
    {
        uint64_t mask{};
        uint64_t compaction_mask{};
        std::array<uint64_t, 6> reserved{};

        bool operator==(const state_header&) const = default;
    };

    // Of what the emulated processor has beyond the x87 and SSE state, nothing is in use.
    constexpr state_header unused_extended_state{.compaction_mask = 0x8000'0000'0000'0018};

    // CONTEXT_CHUNK: where a part of a context is, counted from the CONTEXT_EX, and how long it is.
    struct context_chunk
    {
        LONG offset{};
        ULONG length{};

        bool operator==(const context_chunk&) const = default;

        friend std::ostream& operator<<(std::ostream& stream, const context_chunk& chunk)
        {
            return stream << chunk.offset << '+' << chunk.length;
        }
    };

    inline std::array<context_chunk, 4> read_chunks(self_debugging_program& program, const uint64_t address)
    {
        return program.emu.memory.read_memory<std::array<context_chunk, 4>>(address);
    }

    // Where a part of a frame begins and ends, counted from the frame's lowest address.
    struct stack_part
    {
        uint64_t begin{};
        uint64_t end{};

        bool operator==(const stack_part&) const = default;

        friend std::ostream& operator<<(std::ostream& stream, const stack_part& part)
        {
            return stream << std::hex << '+' << part.begin << " to +" << part.end << std::dec;
        }
    };

    using stack_parts = std::vector<stack_part>;

    constexpr uint64_t stack_pattern = 0xA5A5'A5A5'A5A5'A5A5;

    inline void fill_low_stack(self_debugging_program& program)
    {
        const std::vector<uint64_t> pattern(low_stack_size / sizeof(stack_pattern), stack_pattern);
        program.emu.memory.write_memory(low_stack, pattern.data(), low_stack_size);
    }

    // The parts of the low stack that no longer hold what fill_low_stack has put there.
    inline stack_parts written_parts(self_debugging_program& program, const uint64_t address, const uint64_t size)
    {
        stack_parts parts{};

        for (uint64_t offset = 0; offset < size; offset += sizeof(stack_pattern))
        {
            if (program.emu.memory.read_memory<uint64_t>(address + offset) == stack_pattern)
            {
                continue;
            }

            if (parts.empty() || parts.back().end != offset)
            {
                parts.push_back({.begin = offset});
            }

            parts.back().end = offset + sizeof(stack_pattern);
        }

        return parts;
    }

    // Goes down the thread's stack to its end, and puts the last guard page back. What is written below the place this
    // gives overflows the stack.
    inline uint64_t find_end_of_stack(self_debugging_program& program)
    {
        const code_bytes go_down_a_page{0x48, 0x81, 0xEC, 0x00, 0x10, 0x00, 0x00}; // sub rsp, 1000h
        const code_bytes load_from_stack{0x8B, 0x04, 0x24};                        // mov eax, [rsp]
        const code_bytes back_to_begin{0xEB, 0xF4};

        program.begin(joined({go_down_a_page, load_from_stack, back_to_begin}));

        const auto context = program.run_to_exception();

        EXPECT_EQ(STATUS_STACK_OVERFLOW, program.exception_status());

        const auto last_page = page_align_down(context.Rsp);

        program.emu.memory.protect_memory(
            last_page, page_size, {memory_permission::read_write, memory_permission_ext::guard}
        );

        return last_page + page_size;
    }
}
