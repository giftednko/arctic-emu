#pragma once

#include "long_mode_machine.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <ostream>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace sogen::test::x87
{
    using instruction = std::vector<uint8_t>;

    // The status word. Its first six bits are the exceptions, and the first six of the control word their masks.
    constexpr uint16_t invalid = 0x0001;
    constexpr uint16_t denormal = 0x0002;
    constexpr uint16_t divided_by_zero = 0x0004;
    constexpr uint16_t overflow = 0x0008;
    constexpr uint16_t underflow = 0x0010;
    constexpr uint16_t inexact = 0x0020;
    constexpr uint16_t of_the_stack = 0x0040;
    constexpr uint16_t c0 = 0x0100;
    constexpr uint16_t c1 = 0x0200;
    constexpr uint16_t c2 = 0x0400;
    constexpr uint16_t c3 = 0x4000;

    // An exception without a mask is there, and the next instruction that waits raises it.
    constexpr uint16_t summary = 0x8080;

    // The control word: what FNINIT leaves, and the fields of the precision and of the rounding.
    constexpr uint16_t all_masked = 0x037F;
    constexpr uint16_t single_precision = 0x0000;
    constexpr uint16_t double_precision = 0x0200;
    constexpr uint16_t extended_precision = 0x0300;
    constexpr uint16_t to_nearest = 0x0000;
    constexpr uint16_t down = 0x0400;
    constexpr uint16_t up = 0x0800;
    constexpr uint16_t towards_zero = 0x0C00;

    constexpr uint8_t x87_exception = 16;

    // A number of 80 bits: its sign and its exponent, and its significand.
    struct extended
    {
        uint16_t head{};
        uint64_t significand{};

        bool operator==(const extended&) const = default;

        friend std::ostream& operator<<(std::ostream& stream, const extended& number)
        {
            return stream << std::hex << number.head << ':' << number.significand << std::dec;
        }
    };

    constexpr uint64_t integer_bit = uint64_t{1} << 63;

    constexpr extended zero{0x0000, 0};
    constexpr extended one{0x3FFF, integer_bit};
    constexpr extended two{0x4000, integer_bit};
    constexpr extended three{0x4000, 0xC000000000000000};
    constexpr extended infinite{0x7FFF, integer_bit};
    constexpr extended largest{0x7FFE, 0xFFFFFFFFFFFFFFFF};
    constexpr extended smallest_normal{0x0001, integer_bit};
    constexpr extended smallest_denormal{0x0000, 1};
    constexpr extended indefinite{0xFFFF, 0xC000000000000000};

    constexpr extended minus(extended number)
    {
        number.head ^= 0x8000;
        return number;
    }

    // The unit as FNSAVE stores it with operands of 32 bits (volume 1, figure 8-9).
    struct unit_state
    {
        uint16_t control{};
        uint16_t status{};
        uint16_t tags{};
        uint32_t instruction{};
        uint16_t code_selector{};
        uint16_t opcode{};
        uint32_t operand{};
        uint16_t data_selector{};
        std::array<extended, 8> stack{};

        int top() const
        {
            return (this->status >> 11) & 7;
        }

        // The status word without the top of the stack.
        uint16_t flags() const
        {
            return this->status & 0xC7FF;
        }
    };

    // The processor with its x87 unit, into which a test looks as a program would: through memory.
    class x87_machine : public long_mode::machine
    {
      public:
        static constexpr uint64_t operands = long_mode::data;
        static constexpr uint64_t control_word = long_mode::data + 0x100;
        static constexpr uint64_t image = long_mode::data + 0x200;

        explicit x87_machine(const std::optional<uc_cpu_x86> processor = std::nullopt)
            : machine({}, processor)
        {
            constexpr uint64_t cr0_numeric_error = 0x20;

            this->set(UC_X86_REG_CR0, this->get(UC_X86_REG_CR0) | cr0_numeric_error);
        }

        // The last one of the numbers is the top of the stack. Nothing is in the unit but them.
        void prepare(const std::vector<extended>& numbers, const uint16_t control = all_masked)
        {
            long_mode::program setup{};
            setup({0xDB, 0xE3}); // fninit

            for (size_t i = 0; i < numbers.size(); ++i)
            {
                const auto place = operands + i * 16;

                this->put(place, numbers[i].significand);
                this->put(place + 8, numbers[i].head);
                setup({0xDB, 0x2C, 0x25})(long_mode::low(place)); // fld tbyte [place]
            }

            this->put(control_word, control);
            setup({0xD9, 0x2C, 0x25})(long_mode::low(control_word)); // fldcw [control_word]

            this->run_to_end(setup);
        }

        unit_state state()
        {
            constexpr uint64_t registers = image + 28;

            // fnsave [image]; frstor [image]
            const auto save = long_mode::program{}({0xDD, 0x34, 0x25})(long_mode::low(image));
            const auto restore = long_mode::program{}({0xDD, 0x24, 0x25})(long_mode::low(image));

            this->run_to_end(save);
            this->run_to_end(restore);

            unit_state state{};
            state.control = static_cast<uint16_t>(this->at(image));
            state.status = static_cast<uint16_t>(this->at(image + 4));
            state.tags = static_cast<uint16_t>(this->at(image + 8));
            state.instruction = static_cast<uint32_t>(this->at(image + 12));
            state.code_selector = static_cast<uint16_t>(this->at(image + 16));
            state.opcode = static_cast<uint16_t>(this->at(image + 18));
            state.operand = static_cast<uint32_t>(this->at(image + 20));
            state.data_selector = static_cast<uint16_t>(this->at(image + 24));

            for (size_t i = 0; i < state.stack.size(); ++i)
            {
                const auto place = registers + i * 10;

                state.stack[i].significand = this->at(place);
                state.stack[i].head = static_cast<uint16_t>(this->at(place + 8));
            }

            return state;
        }

        // What these instructions leave when they come to their end.
        unit_state after(
            const instruction& bytes,
            const std::vector<extended>& numbers,
            const uint16_t control = all_masked
        )
        {
            this->prepare(numbers, control);
            this->run_to_end(bytes);

            return this->state();
        }

        void run_to_end(const std::span<const uint8_t> bytes)
        {
            if (const auto met = this->attempt(bytes))
            {
                throw std::runtime_error("The instructions met exception " + std::to_string(met->vector));
            }
        }
    };
}
