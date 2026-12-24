#pragma once

#include "signed_data.hpp"

#include <utility>

// Authenticode: the digest of a PE file and where in the file its signatures are (Windows Authenticode Portable
// Executable Signature Format, and "The Attribute Certificate Table" of the PE format).
namespace sogen::code_signing
{
    constexpr std::array<uint8_t, 10> oid_indirect_data{0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04};

    // SpcIndirectDataContent: what is signed for a file, which ends with the algorithm and the digest of the file.
    struct indirect_data
    {
        mbedtls_md_type_t algorithm{MBEDTLS_MD_NONE};
        bytes digest{};
    };

    std::optional<indirect_data> parse_indirect_data(bytes content);

    // Where a PE file has its certificate table, and the parts of the file its Authenticode digest leaves out.
    struct image_layout
    {
        size_t checksum{};

        // The certificate table's entry among the data directories, which a file with fewer than five of them does not
        // have.
        std::optional<size_t> table_entry{};
        size_t headers_size{};
        size_t table{};
        size_t table_size{};
        std::vector<std::pair<size_t, size_t>> sections{};
    };

    std::optional<image_layout> lay_out(bytes file);

    // The Authenticode digest of a PE file: the headers without the checksum and the entry of the certificate table,
    // the sections in the order they have in the file, and what follows them up to the certificate table.
    std::vector<uint8_t> image_digest(bytes file, const image_layout& layout, mbedtls_md_type_t algorithm);

    // WIN_CERTIFICATE, an entry of the certificate table.
    struct attribute_certificate
    {
        static constexpr uint16_t revision_2 = 0x0200;
        static constexpr uint16_t pkcs_signed_data = 0x0002;

        uint16_t revision{};
        uint16_t type{};
        bytes contents{};
    };

    // The entries of a certificate table, up to the first that is none.
    struct attribute_certificates
    {
        std::vector<attribute_certificate> entries{};

        // The entries, each filled up to a multiple of 8 bytes, are all there is in the table.
        bool complete{};
    };

    attribute_certificates read_certificate_table(bytes table);
}
