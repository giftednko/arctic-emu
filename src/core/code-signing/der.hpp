#pragma once

#include "bytes.hpp"

#include <optional>

// The distinguished encoding rules of ASN.1 (X.690), as far as signatures and certificates need them read.
namespace sogen::code_signing
{
    constexpr uint8_t tag_integer = 0x02;
    constexpr uint8_t tag_bit_string = 0x03;
    constexpr uint8_t tag_octet_string = 0x04;
    constexpr uint8_t tag_oid = 0x06;
    constexpr uint8_t tag_sequence = 0x30;
    constexpr uint8_t tag_set = 0x31;
    constexpr uint8_t tag_context_0 = 0xA0;
    constexpr uint8_t tag_context_1 = 0xA1;

    bool same(bytes first, bytes second);

    struct element
    {
        uint8_t tag{};

        // The element with its header, and what it holds.
        bytes whole{};
        bytes value{};
    };

    // Takes the DER element at the front of the data.
    std::optional<element> take(bytes& data);
    std::optional<element> take(bytes& data, uint8_t tag);
}
