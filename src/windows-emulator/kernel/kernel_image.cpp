#include "kernel_internal.hpp"

namespace sogen::kernel
{
    namespace
    {
        constexpr uint32_t page_size = 0x1000;
        constexpr uint32_t nt_headers_offset = 0x40;
        constexpr uint32_t file_header_offset = nt_headers_offset + 4;
        constexpr uint32_t optional_header_offset = file_header_offset + 20;
        constexpr uint32_t optional_header_size = 0xF0;
        constexpr uint32_t section_headers_offset = optional_header_offset + optional_header_size;

        uint32_t align_page(const size_t value)
        {
            return static_cast<uint32_t>((value + page_size - 1) & ~static_cast<size_t>(page_size - 1));
        }

        class image_writer
        {
          public:
            explicit image_writer(const size_t size)
                : data_(size)
            {
            }

            template <typename T>
            void write(const size_t offset, const T value)
            {
                std::memcpy(this->data_.data() + offset, &value, sizeof(value));
            }

            void write_bytes(const size_t offset, const void* bytes, const size_t length)
            {
                std::memcpy(this->data_.data() + offset, bytes, length);
            }

            std::vector<std::byte> take()
            {
                return std::move(this->data_);
            }

          private:
            std::vector<std::byte> data_;
        };

        uint32_t aligned_data_size(const image_export& entry)
        {
            return (entry.data_size + 15) & ~uint32_t{15};
        }

        void write_section(image_writer& image, const size_t index, const std::string_view name, const uint32_t rva, const uint32_t size,
                           const uint32_t characteristics)
        {
            const auto header = section_headers_offset + index * 40;
            image.write_bytes(header, name.data(), std::min<size_t>(name.size(), 8));
            image.write<uint32_t>(header + 8, size);
            image.write<uint32_t>(header + 12, rva);
            image.write<uint32_t>(header + 16, size);
            image.write<uint32_t>(header + 20, rva);
            image.write<uint32_t>(header + 36, characteristics);
        }
    }

    std::array<std::byte, stub_size> make_stub(const uint32_t trap_id)
    {
        std::array<std::byte, stub_size> stub{};
        stub.fill(std::byte{0xCC});

        // The stub a kernel call returns into keeps the callee's RAX in R10 instead of the first argument.
        const uint8_t source = trap_id == trap_kernel_return ? 0xD0 : 0xD1;
        const std::array<uint8_t, 11> code{0x4C,
                                           0x8B,
                                           source, // mov r10, rcx (or rax)
                                           0xB8,
                                           static_cast<uint8_t>(trap_id),
                                           static_cast<uint8_t>(trap_id >> 8),
                                           static_cast<uint8_t>(trap_id >> 16),
                                           static_cast<uint8_t>(trap_id >> 24), // mov eax, id
                                           0x0F,
                                           0x05,  // syscall
                                           0xC3}; // ret
        std::memcpy(stub.data(), code.data(), code.size());
        return stub;
    }

    std::array<std::byte, stub_size> make_forward_stub(const uint64_t target)
    {
        std::array<std::byte, stub_size> stub{};
        stub.fill(std::byte{0xCC});

        const std::array<uint8_t, 6> jump{0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
        std::memcpy(stub.data(), jump.data(), jump.size());
        std::memcpy(stub.data() + jump.size(), &target, sizeof(target));
        return stub;
    }

    uint32_t size_of_image(const std::span<const std::byte> data)
    {
        if (data.size() < 0x40)
        {
            return 0;
        }
        uint32_t nt_offset{};
        std::memcpy(&nt_offset, data.data() + 0x3C, sizeof(nt_offset));
        if (static_cast<size_t>(nt_offset) + 0x18 + 60 > data.size())
        {
            return 0;
        }
        uint32_t size{};
        std::memcpy(&size, data.data() + nt_offset + 0x18 + 56, sizeof(size));
        return size;
    }

    std::vector<std::byte> rebase_image(const std::span<const std::byte> data, const uint64_t image_base,
                                        bool* const moved_without_relocations)
    {
        std::vector<std::byte> image(data.begin(), data.end());

        const auto check = [&](const size_t offset, const size_t size) {
            if (offset > image.size() || size > image.size() - offset)
            {
                throw std::runtime_error("Malformed image");
            }
        };
        const auto read16 = [&](const size_t offset) {
            check(offset, sizeof(uint16_t));
            uint16_t value{};
            std::memcpy(&value, image.data() + offset, sizeof(value));
            return value;
        };
        const auto read32 = [&](const size_t offset) {
            check(offset, sizeof(uint32_t));
            uint32_t value{};
            std::memcpy(&value, image.data() + offset, sizeof(value));
            return value;
        };
        const auto read64 = [&](const size_t offset) {
            check(offset, sizeof(uint64_t));
            uint64_t value{};
            std::memcpy(&value, image.data() + offset, sizeof(value));
            return value;
        };
        const auto write64 = [&](const size_t offset, const uint64_t value) {
            check(offset, sizeof(value));
            std::memcpy(image.data() + offset, &value, sizeof(value));
        };

        const size_t nt_headers = read32(0x3C);
        const auto optional_header = nt_headers + 0x18;
        if (read32(nt_headers) != 0x00004550 || read16(optional_header) != 0x20B)
        {
            throw std::runtime_error("Not a 64-bit PE image");
        }

        const auto section_count = read16(nt_headers + 6);
        const auto sections = optional_header + read16(nt_headers + 0x14);
        const auto headers_size = read32(optional_header + 60);
        const auto delta = image_base - read64(optional_header + 24);
        write64(optional_header + 24, image_base);
        if (delta == 0)
        {
            return image;
        }

        // Where the file stores what the image has at an address. Nothing, for the part of a section that only
        // exists in memory.
        const auto file_offset = [&](const uint32_t rva) -> std::optional<size_t> {
            for (size_t i = 0; i < section_count; ++i)
            {
                const auto header = sections + i * 40;
                const auto virtual_address = read32(header + 12);
                const auto raw_size = read32(header + 16);
                if (rva >= virtual_address && rva - virtual_address < raw_size)
                {
                    return size_t{read32(header + 20)} + (rva - virtual_address);
                }
            }
            return rva < headers_size ? std::optional<size_t>{rva} : std::nullopt;
        };

        constexpr size_t relocation_directory = 112 + 5 * 8;
        constexpr uint16_t relocs_stripped = 0x0001;
        const auto relocations_rva = read32(optional_header + relocation_directory);
        const auto relocations_size = read32(optional_header + relocation_directory + 4);
        if (!relocations_rva || !relocations_size || (read16(nt_headers + 0x16) & relocs_stripped) != 0)
        {
            // Nothing in the file says where its absolute addresses are, so the move can only be made by trusting
            // that it has none. The caller decides whether that is acceptable and says so to whoever is watching.
            if (!moved_without_relocations)
            {
                throw std::runtime_error("The image has no relocations and cannot be loaded at another base");
            }

            *moved_without_relocations = true;
            return image;
        }

        for (uint32_t done = 0; done + 8 <= relocations_size;)
        {
            const auto block = file_offset(relocations_rva + done);
            if (!block)
            {
                throw std::runtime_error("Malformed relocation directory");
            }

            const auto page_rva = read32(*block);
            const auto block_size = read32(*block + 4);
            if (block_size < 8 || block_size > relocations_size - done)
            {
                break;
            }

            for (uint32_t entry_offset = 8; entry_offset + 2 <= block_size; entry_offset += 2)
            {
                constexpr uint16_t based_absolute = 0;
                constexpr uint16_t based_dir64 = 10;

                const auto entry = read16(*block + entry_offset);
                const auto type = static_cast<uint16_t>(entry >> 12);
                if (type == based_absolute)
                {
                    continue;
                }
                if (type != based_dir64)
                {
                    throw std::runtime_error("Unsupported relocation type " + std::to_string(type));
                }

                if (const auto target = file_offset(page_rva + (entry & 0xFFFU)))
                {
                    write64(*target, read64(*target) + delta);
                }
            }

            done += block_size;
        }

        return image;
    }

    std::optional<system_population::image_identity> read_image_identity(const std::span<const std::byte> data)
    {
        const auto size = size_of_image(data);
        if (!size)
        {
            return std::nullopt;
        }

        uint32_t nt_offset{};
        system_population::image_identity identity{.size = size, .time_date_stamp = 0, .checksum = 0};
        std::memcpy(&nt_offset, data.data() + 0x3C, sizeof(nt_offset));
        std::memcpy(&identity.time_date_stamp, data.data() + nt_offset + 8, sizeof(identity.time_date_stamp));
        if (static_cast<size_t>(nt_offset) + 0x18 + 68 <= data.size())
        {
            std::memcpy(&identity.checksum, data.data() + nt_offset + 0x18 + 64, sizeof(identity.checksum));
        }
        return identity;
    }

    std::vector<std::byte> build_image(const std::string_view module_name, const uint64_t image_base,
                                       const std::vector<image_export>& exports, const uint32_t minimum_size,
                                       const uint32_t time_date_stamp, const uint32_t checksum)
    {
        std::vector<const image_export*> sorted{};
        std::vector<const image_export*> internal{};
        sorted.reserve(exports.size());
        for (const auto& entry : exports)
        {
            (entry.internal ? internal : sorted).push_back(&entry);
        }
        std::ranges::sort(sorted, [](const image_export* a, const image_export* b) { return a->name < b->name; });

        size_t function_count = 0;
        size_t data_size = 0;
        size_t name_bytes = module_name.size() + 1;
        for (const auto& entry : exports)
        {
            if (entry.is_data)
            {
                data_size += aligned_data_size(entry);
            }
            else
            {
                ++function_count;
            }
            name_bytes += entry.internal ? 0 : entry.name.size() + 1;
        }

        const auto export_count = sorted.size();
        const uint32_t text_rva = page_size;
        const uint32_t text_size = align_page(std::max<size_t>(function_count * stub_size, 1));
        const uint32_t data_rva = text_rva + text_size;
        const uint32_t data_section_size = align_page(std::max<size_t>(data_size, 1));
        const uint32_t edata_rva = data_rva + data_section_size;
        const size_t edata_content = 40 + export_count * (4 + 4 + 2) + name_bytes;
        const uint32_t edata_size = align_page(edata_content);
        // What is left up to the minimum size is one more section of code, filled with breakpoints.
        const uint32_t page_rva = edata_rva + edata_size;
        const uint32_t page_size_of_section = minimum_size > page_rva ? align_page(minimum_size - page_rva) : 0;
        const uint32_t image_size = page_rva + page_size_of_section;

        image_writer image{image_size};

        image.write<uint16_t>(0, 0x5A4D);
        image.write<uint32_t>(0x3C, nt_headers_offset);
        image.write<uint32_t>(nt_headers_offset, 0x00004550);
        image.write<uint16_t>(file_header_offset, 0x8664);
        image.write<uint16_t>(file_header_offset + 2, static_cast<uint16_t>(page_size_of_section ? 4 : 3));
        image.write<uint32_t>(file_header_offset + 4, time_date_stamp);
        image.write<uint16_t>(file_header_offset + 16, static_cast<uint16_t>(optional_header_size));
        image.write<uint16_t>(file_header_offset + 18, 0x2022); // executable, large address aware, DLL

        image.write<uint16_t>(optional_header_offset, 0x20B);
        image.write<uint32_t>(optional_header_offset + 4, text_size);
        image.write<uint32_t>(optional_header_offset + 8, data_section_size + edata_size);
        // The entry point is where the code that only fills the image begins, clear of the routines.
        image.write<uint32_t>(optional_header_offset + 16, page_size_of_section ? page_rva : text_rva);
        image.write<uint32_t>(optional_header_offset + 20, text_rva);
        image.write<uint64_t>(optional_header_offset + 24, image_base);
        image.write<uint32_t>(optional_header_offset + 32, page_size);
        image.write<uint32_t>(optional_header_offset + 36, page_size);
        image.write<uint16_t>(optional_header_offset + 40, 10);
        image.write<uint16_t>(optional_header_offset + 48, 10);
        image.write<uint32_t>(optional_header_offset + 56, image_size);
        image.write<uint32_t>(optional_header_offset + 60, page_size);
        image.write<uint32_t>(optional_header_offset + 64, checksum);
        image.write<uint16_t>(optional_header_offset + 68, 1);      // IMAGE_SUBSYSTEM_NATIVE
        image.write<uint16_t>(optional_header_offset + 70, 0x0120); // high entropy VA, NX compatible
        image.write<uint64_t>(optional_header_offset + 72, 0x40000);
        image.write<uint64_t>(optional_header_offset + 80, 0x1000);
        image.write<uint32_t>(optional_header_offset + 108, 16);
        image.write<uint32_t>(optional_header_offset + 112, edata_rva);
        image.write<uint32_t>(optional_header_offset + 116, static_cast<uint32_t>(edata_content));

        write_section(image, 0, ".text", text_rva, text_size, 0x60000020);
        write_section(image, 1, ".data", data_rva, data_section_size, 0xC0000040);
        write_section(image, 2, ".edata", edata_rva, edata_size, 0x40000040);
        if (page_size_of_section)
        {
            write_section(image, 3, "PAGE", page_rva, page_size_of_section, 0x60000020);
            const std::vector<std::byte> breakpoints(page_size_of_section, std::byte{0xCC});
            image.write_bytes(page_rva, breakpoints.data(), breakpoints.size());
        }

        // Export directory: functions, then names sorted for binary search, then their ordinals and strings.
        const uint32_t functions_rva = edata_rva + 40;
        const auto names_rva = static_cast<uint32_t>(functions_rva + export_count * 4);
        const auto ordinals_rva = static_cast<uint32_t>(names_rva + export_count * 4);
        auto string_rva = static_cast<uint32_t>(ordinals_rva + export_count * 2);

        image.write<uint32_t>(edata_rva + 12, string_rva);
        image.write_bytes(string_rva, module_name.data(), module_name.size());
        string_rva += static_cast<uint32_t>(module_name.size() + 1);
        image.write<uint32_t>(edata_rva + 16, 1);
        image.write<uint32_t>(edata_rva + 20, static_cast<uint32_t>(export_count));
        image.write<uint32_t>(edata_rva + 24, static_cast<uint32_t>(export_count));
        image.write<uint32_t>(edata_rva + 28, functions_rva);
        image.write<uint32_t>(edata_rva + 32, names_rva);
        image.write<uint32_t>(edata_rva + 36, ordinals_rva);

        uint32_t next_stub = text_rva;
        uint32_t next_data = data_rva;
        for (size_t i = 0; i < export_count; ++i)
        {
            const auto& entry = *sorted[i];
            uint32_t rva{};
            if (entry.is_data)
            {
                rva = next_data;
                next_data += aligned_data_size(entry);
            }
            else
            {
                rva = next_stub;
                const auto stub = entry.forward_target ? make_forward_stub(entry.forward_target) : make_stub(entry.trap_id);
                image.write_bytes(rva, stub.data(), stub.size());
                next_stub += stub_size;
            }

            image.write<uint32_t>(functions_rva + i * 4, rva);
            image.write<uint32_t>(names_rva + i * 4, string_rva);
            image.write<uint16_t>(ordinals_rva + i * 2, static_cast<uint16_t>(i));
            image.write_bytes(string_rva, entry.name.data(), entry.name.size());
            string_rva += static_cast<uint32_t>(entry.name.size() + 1);
        }

        // The internal stubs follow the exported ones (internal_stub_rva), and the internal variables the exported
        // ones (internal_data_rva): those are zero, as the image is.
        for (const auto* entry : internal)
        {
            if (entry->is_data)
            {
                continue;
            }
            const auto stub = make_stub(entry->trap_id);
            image.write_bytes(next_stub, stub.data(), stub.size());
            next_stub += stub_size;
        }

        return image.take();
    }

    uint32_t internal_stub_rva(const std::vector<image_export>& exports, const std::string_view name)
    {
        uint32_t exported_functions = 0;
        std::optional<uint32_t> index{};
        uint32_t internal_count = 0;
        for (const auto& entry : exports)
        {
            if (entry.is_data)
            {
                continue;
            }
            if (!entry.internal)
            {
                ++exported_functions;
                continue;
            }

            if (entry.name == name)
            {
                index = internal_count;
            }
            ++internal_count;
        }

        if (!index)
        {
            throw std::runtime_error("The kernel image has no internal stub \"" + std::string(name) + "\"");
        }
        return static_cast<uint32_t>(page_size + (exported_functions + *index) * stub_size);
    }

    uint32_t internal_data_rva(const std::vector<image_export>& exports, const std::string_view name)
    {
        size_t function_count = 0;
        uint32_t exported_data = 0;
        uint32_t internal_data = 0;
        std::optional<uint32_t> offset{};
        for (const auto& entry : exports)
        {
            if (!entry.is_data)
            {
                ++function_count;
            }
            else if (!entry.internal)
            {
                exported_data += aligned_data_size(entry);
            }
            else
            {
                if (entry.name == name)
                {
                    offset = internal_data;
                }
                internal_data += aligned_data_size(entry);
            }
        }

        if (!offset)
        {
            throw std::runtime_error("The kernel image has no internal variable \"" + std::string(name) + "\"");
        }
        return page_size + align_page(std::max<size_t>(function_count * stub_size, 1)) + exported_data + *offset;
    }

} // namespace sogen::kernel
