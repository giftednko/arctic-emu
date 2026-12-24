#include "uefi_disk_source.hpp"
#include "../uefi_internal.hpp"

#include <algorithm>
#include <array>

namespace sogen::uefi
{
    namespace
    {
        struct form
        {
            bool (*is_one)(disk_source&){};
            disk_layout (*read)(disk_source&){};
        };

        constexpr std::array forms{
            form{vhdx::is_one, vhdx::read},
            form{vmdk::is_one, vmdk::read},
            form{vdi::is_one, vdi::read},
            form{qcow2::is_one, qcow2::read},
            form{vhd::is_one, vhd::read},
        };

        const form* form_of(disk_source& file)
        {
            const auto found = std::ranges::find_if(forms, [&](const form& candidate) {
                return candidate.is_one(file);
            });

            return found != forms.end() ? &*found : nullptr;
        }
    }

    bool has_text(const file_view data, const size_t offset, const std::string_view text)
    {
        return data.size() >= offset + text.size() && std::memcmp(data.data() + offset, text.data(), text.size()) == 0;
    }

    disk_source::disk_source(std::filesystem::path file)
        : path_(std::move(file)),
          stream_(openable(path_), std::ios::binary)
    {
        std::error_code error{};
        const auto size = std::filesystem::file_size(openable(this->path_), error);

        this->size_ = error ? 0 : size;
    }

    file_bytes disk_source::read(const uint64_t offset, const uint64_t size)
    {
        if (offset > this->size_ || size > this->size_ - offset)
        {
            return {};
        }

        file_bytes data(static_cast<size_t>(size));

        this->stream_.clear();
        this->stream_.seekg(static_cast<std::streamoff>(offset));
        this->stream_.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()));

        return this->stream_.good() ? std::move(data) : file_bytes{};
    }

    file_bytes disk_source::need(const uint64_t offset, const uint64_t size)
    {
        auto data = this->read(offset, size);
        this->require(data.size() == size, "is damaged: it ends before what it says is in it");

        return data;
    }

    void disk_source::require(const bool condition, const std::string_view otherwise) const
    {
        if (!condition)
        {
            throw std::runtime_error(
                "The virtual disk " + utf8_path_string(this->path_) + " " + std::string{otherwise}
            );
        }
    }

    disk_layout disk_source::make_disk(const uint64_t bytes) const
    {
        this->require(
            bytes != 0 && bytes <= largest_disk_bytes && bytes % disk_sector_bytes == 0, "has no size a disk can have"
        );

        return {.sectors = bytes / disk_sector_bytes, .files = {this->path_}};
    }

    void disk_source::add(disk_layout& layout, const uint64_t sector, const uint64_t offset, const uint64_t size) const
    {
        this->require(offset <= this->size_ && size <= this->size_ - offset, "is damaged: a block of it is cut off");

        const auto file = layout.files.size() - 1;

        if (!layout.stretches.empty())
        {
            auto& last = layout.stretches.back();

            if (last.file == file && last.sector * disk_sector_bytes + last.size == sector * disk_sector_bytes
                && last.offset + last.size == offset)
            {
                last.size += size;
                return;
            }
        }

        layout.stretches.push_back({.sector = sector, .file = file, .offset = offset, .size = size});
    }

    bool is_virtual_disk_file(const std::filesystem::path& file)
    {
        disk_source source{file};
        return form_of(source) != nullptr;
    }

    disk_layout read_virtual_disk_file(const std::filesystem::path& file)
    {
        disk_source source{file};
        const auto* form = form_of(source);

        source.require(form != nullptr, "is of a form that is not known");

        return form->read(source);
    }
}
