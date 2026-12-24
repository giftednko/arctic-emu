#pragma once

#include "../uefi_layout.hpp"

#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <span>
#include <string_view>
#include <vector>

namespace sogen::uefi::acpi
{
    using table = std::vector<uint8_t>;

    template <typename T>
    void put(table& bytes, const size_t offset, const T value)
    {
        std::memcpy(bytes.data() + offset, &value, sizeof(value));
    }

    void put_text(table& bytes, size_t offset, std::string_view text);

    // The byte that makes the bytes add up to zero.
    uint8_t checksum_of(std::span<const uint8_t> bytes);

    // A description table of so many bytes with its header filled in, but for the checksum.
    table description_table(std::string_view signature, size_t length, uint8_t revision);
    void seal(table& bytes);
}

// ACPI's machine language (ACPI 6.5, 20.2), as far as the namespace of this machine needs it.
namespace sogen::uefi::aml
{
    using code = std::vector<uint8_t>;

    // The operations that the methods here are made of.
    namespace opcode
    {
        constexpr uint8_t first_local = 0x60;
        constexpr uint8_t first_argument = 0x68;
        constexpr uint8_t store = 0x70;
        constexpr uint8_t decrement = 0x76;
        constexpr uint8_t shift_left = 0x79;
        constexpr uint8_t bits_of_both = 0x7B;
        constexpr uint8_t find_lowest_bit = 0x82;
        constexpr uint8_t create_word_field = 0x8B;

        // In the place for a result: it is only the operation's value.
        constexpr uint8_t kept_nowhere = 0x00;
    }

    code join(std::initializer_list<code> parts);

    // A name of four characters, filled up with underscores, or a path of such names with dots between them, behind the
    // root's backslash where it has one.
    code name(std::string_view text);
    code integer(uint64_t value);
    code text(std::string_view characters);

    // An operation that says in front of what it holds how long it is, the length's own bytes counted.
    code block(std::initializer_list<uint8_t> operation, const code& body);
    code named(std::string_view text, const code& value);
    code buffer(const code& data);
    code package(std::initializer_list<code> elements);
    code package(const std::vector<code>& elements);
    code scope(std::string_view text, const code& body);
    code device(std::string_view text, const code& body);

    // A method that takes so many arguments. One that makes names of its own must not run twice at a time.
    code method(std::string_view text, uint8_t arguments, bool serialized, const code& body);

    // An operation with its operands, the place for the result among them where it has one.
    code operation(uint8_t opcode, std::initializer_list<code> operands);
    code returned(const code& value);

    // What is done where a value is not zero.
    code when(const code& condition, const code& body);

    // The compressed form of an identifier of three letters and four hexadecimal digits.
    uint32_t eisa_id(std::string_view id);

    // The resources of a bus (ACPI 6.5, 6.4.3): a range of an address space of 16 bits - of bus numbers or of ports -
    // and one of memory of 32 bits, each with its length, that the bus hands on to its devices.
    code word_range(uint8_t kind, uint8_t kind_flags, uint16_t first, uint16_t last);
    code memory_range(uint32_t first, uint32_t last);

    // The resources of a device (ACPI 6.5, 6.4.2 and 6.4.3), put together by `resources`: so many ports from one on,
    // decoded with 16 bits; a line of the PC's old interrupt controller, an edge that is high; and memory of a fixed
    // place.
    code ports_at(uint16_t first, uint8_t count);
    code interrupt_line(uint32_t line);

    // Any of the lines whose bits are set, as devices share one: a level that is low.
    code shared_lines(uint16_t lines);
    code memory_at(uint32_t first, uint32_t size, bool writable);
    code resources(std::initializer_list<code> descriptors);
}
