#pragma once

#include "../bytes_builder.hpp"

#include <span>
#include <string>

// The files virtual machines keep their disks in, made by their specifications out of a disk, with its blocks in the
// file from the last to the first.

namespace sogen::test
{
    bytes make_fixed_vhd(const bytes& disk);

    // A disk that grows. A block has a sector of bits in front that say which of its sectors were ever written.
    bytes make_dynamic_vhd(const bytes& disk, bool has_parent = false);

    struct vhdx_options
    {
        uint32_t flags{};
        uint32_t sector_size = 512;
        bool has_log{};
        bool first_header_damaged{};
        bool second_header_damaged{};
    };

    bytes make_vhdx(const bytes& disk, const vhdx_options& options = {});

    bytes make_vdi(const bytes& disk, bool has_parent = false);

    struct qcow2_options
    {
        bool has_parent{};
        bool is_encrypted{};
        bool is_compressed{};
        uint64_t features{};
    };

    bytes make_qcow2(const bytes& disk, const qcow2_options& options = {});

    // The text of a VMDK with the lines of its parts, and a part that grows, which has the text in it where it is the
    // only one.
    std::string make_vmdk_text(std::string_view parts, bool has_parent = false);
    bytes make_sparse_vmdk(std::span<const uint8_t> part, std::string_view text = {}, bool is_compressed = false);
}
