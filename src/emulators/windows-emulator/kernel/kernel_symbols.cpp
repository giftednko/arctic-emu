#include "../std_include.hpp"
#include "kernel_symbols.hpp"

#include <utils/io.hpp>

namespace sogen::kernel
{
    namespace
    {
        class byte_reader
        {
          public:
            explicit byte_reader(const std::span<const std::byte> data)
                : data_(data)
            {
            }

            template <typename T>
            T read(const size_t offset) const
            {
                const auto source = this->bytes(offset, sizeof(T));
                T value{};

                std::memcpy(&value, source.data(), sizeof(T));

                return value;
            }

            std::span<const std::byte> bytes(const size_t offset, const size_t size) const
            {
                if (offset > this->data_.size() || size > this->data_.size() - offset)
                {
                    throw std::runtime_error("The file ends too early");
                }

                return this->data_.subspan(offset, size);
            }

            size_t size() const
            {
                return this->data_.size();
            }

          private:
            std::span<const std::byte> data_;
        };

        struct debug_identity
        {
            std::string pdb_name{};
            std::array<uint8_t, 16> guid{};
            uint32_t age{};
        };

        // The CodeView record (RSDS) in the debug directory of a 64-bit image file.
        std::optional<debug_identity> read_debug_identity(const byte_reader& file)
        {
            const size_t nt_headers = file.read<uint32_t>(0x3C);

            if (file.read<uint32_t>(nt_headers) != 0x00004550 || file.read<uint16_t>(nt_headers + 0x18) != 0x20B)
            {
                return std::nullopt;
            }

            const auto section_count = file.read<uint16_t>(nt_headers + 6);
            const auto sections = nt_headers + 0x18 + file.read<uint16_t>(nt_headers + 0x14);

            const auto file_offset = [&](const uint32_t rva) -> std::optional<size_t> {
                for (size_t i = 0; i < section_count; ++i)
                {
                    const auto header = sections + i * 40;
                    const auto virtual_address = file.read<uint32_t>(header + 12);

                    if (rva >= virtual_address && rva - virtual_address < file.read<uint32_t>(header + 16))
                    {
                        return size_t{file.read<uint32_t>(header + 20)} + (rva - virtual_address);
                    }
                }

                return std::nullopt;
            };

            constexpr size_t debug_directory = 0x18 + 112 + 6 * 8;
            constexpr size_t entry_size = 28;
            constexpr uint32_t codeview = 2;
            constexpr uint32_t rsds = 0x53445352;

            const auto directory = file_offset(file.read<uint32_t>(nt_headers + debug_directory));
            const auto directory_size = file.read<uint32_t>(nt_headers + debug_directory + 4);

            for (size_t entry = 0; directory && entry + entry_size <= directory_size; entry += entry_size)
            {
                const auto header = *directory + entry;
                const auto record_size = file.read<uint32_t>(header + 16);
                const size_t record = file.read<uint32_t>(header + 24);

                if (file.read<uint32_t>(header + 12) != codeview || record_size < 25
                    || file.read<uint32_t>(record) != rsds)
                {
                    continue;
                }

                debug_identity identity{};

                std::memcpy(
                    identity.guid.data(), file.bytes(record + 4, identity.guid.size()).data(), identity.guid.size()
                );

                identity.age = file.read<uint32_t>(record + 20);

                for (size_t offset = record + 24; offset < record + record_size; ++offset)
                {
                    const auto c = file.read<char>(offset);

                    if (c == '\0')
                    {
                        break;
                    }

                    identity.pdb_name.push_back(c);
                }

                if (const auto separator = identity.pdb_name.find_last_of("\\/"); separator != std::string::npos)
                {
                    identity.pdb_name.erase(0, separator + 1);
                }

                return identity;
            }

            return std::nullopt;
        }

        // The directory a symbol store keeps a PDB in: its GUID, as Windows prints one without the dashes, and its age.
        std::string store_key(const debug_identity& identity)
        {
            uint32_t data1{};
            uint16_t data2{};
            uint16_t data3{};

            std::memcpy(&data1, identity.guid.data(), sizeof(data1));
            std::memcpy(&data2, identity.guid.data() + 4, sizeof(data2));
            std::memcpy(&data3, identity.guid.data() + 6, sizeof(data3));

            std::array<char, 32> buffer{};
            std::string key{};

            (void)snprintf(buffer.data(), buffer.size(), "%08X%04X%04X", data1, data2, data3);
            key += buffer.data();

            for (size_t i = 8; i < identity.guid.size(); ++i)
            {
                (void)snprintf(buffer.data(), buffer.size(), "%02X", identity.guid.at(i));
                key += buffer.data();
            }

            (void)snprintf(buffer.data(), buffer.size(), "%X", identity.age);
            key += buffer.data();

            return key;
        }

        // A file of the multi-stream format PDBs are kept in (MSF 7.00): numbered streams, each spread over blocks.
        class msf_file
        {
          public:
            explicit msf_file(const byte_reader& file)
                : file_(file)
            {
                constexpr std::string_view magic{
                    "Microsoft C/C++ MSF 7.00\r\n\x1a"
                    "DS\0\0\0",
                    32,
                };

                const auto header = file.bytes(0, magic.size());

                if (std::memcmp(header.data(), magic.data(), magic.size()) != 0)
                {
                    throw std::runtime_error("Not a PDB of the MSF 7.00 format");
                }

                this->block_size_ = file.read<uint32_t>(32);

                const auto directory_bytes = file.read<uint32_t>(44);
                const auto block_map = file.read<uint32_t>(52);

                if (this->block_size_ < 512 || (this->block_size_ & (this->block_size_ - 1)) != 0)
                {
                    throw std::runtime_error("The PDB has an invalid block size");
                }

                const auto directory_blocks = (directory_bytes + this->block_size_ - 1) / this->block_size_;
                std::vector<uint32_t> blocks(directory_blocks);

                for (size_t i = 0; i < blocks.size(); ++i)
                {
                    blocks[i] = file.read<uint32_t>(size_t{block_map} * this->block_size_ + i * 4);
                }

                const auto directory = this->gather(blocks, directory_bytes);
                const byte_reader reader{directory};
                const auto count = reader.read<uint32_t>(0);
                size_t offset = 4 + size_t{count} * 4;

                for (uint32_t i = 0; i < count; ++i)
                {
                    auto size = reader.read<uint32_t>(4 + size_t{i} * 4);

                    if (size == 0xFFFFFFFF)
                    {
                        size = 0;
                    }

                    std::vector<uint32_t> stream_blocks((size + this->block_size_ - 1) / this->block_size_);

                    for (auto& block : stream_blocks)
                    {
                        block = reader.read<uint32_t>(offset);
                        offset += 4;
                    }

                    this->streams_.emplace_back(size, std::move(stream_blocks));
                }
            }

            std::vector<std::byte> stream(const size_t index) const
            {
                const auto& [size, blocks] = this->streams_.at(index);
                return this->gather(blocks, size);
            }

          private:
            std::vector<std::byte> gather(const std::vector<uint32_t>& blocks, const size_t size) const
            {
                std::vector<std::byte> data{};
                data.reserve(blocks.size() * this->block_size_);

                for (const auto block : blocks)
                {
                    const auto bytes = this->file_.bytes(size_t{block} * this->block_size_, this->block_size_);
                    data.insert(data.end(), bytes.begin(), bytes.end());
                }

                data.resize(std::min(data.size(), size));

                return data;
            }

            const byte_reader& file_;
            uint32_t block_size_{};
            std::vector<std::pair<uint32_t, std::vector<uint32_t>>> streams_{};
        };
    }

    std::optional<image_symbols> image_symbols::load(
        const std::filesystem::path& store,
        const std::span<const std::byte> image_file,
        std::string& error
    )
    {
        try
        {
            const auto identity = read_debug_identity(byte_reader{image_file});

            if (!identity || identity->pdb_name.empty())
            {
                error = "the image names no PDB";
                return std::nullopt;
            }

            const auto path = store / identity->pdb_name / store_key(*identity) / identity->pdb_name;
            std::vector<std::byte> data{};

            if (!utils::io::read_file(path, &data))
            {
                error = "there is no " + path.string();
                return std::nullopt;
            }

            const byte_reader file{data};
            const msf_file msf{file};

            // The stream of the PDB's own identity, and the one of the debug information (DBI).
            constexpr size_t info_stream = 1;
            constexpr size_t dbi_stream = 3;

            const auto info = msf.stream(info_stream);
            const byte_reader info_reader{info};

            if (std::memcmp(info_reader.bytes(12, 16).data(), identity->guid.data(), identity->guid.size()) != 0)
            {
                error = path.string() + " is the PDB of another image";
                return std::nullopt;
            }

            const auto dbi = msf.stream(dbi_stream);
            const byte_reader dbi_reader{dbi};

            if (dbi_reader.read<uint32_t>(8) != identity->age)
            {
                error = path.string() + " is the PDB of another build of the image";
                return std::nullopt;
            }

            // DBI header: the stream of the symbol records, and the sizes of the parts before the optional debug
            // header, whose sixth entry is the stream of the image's section headers.
            const auto record_stream = dbi_reader.read<uint16_t>(20);
            size_t optional_header = 64;

            for (const size_t field : {24, 28, 32, 36, 40, 52})
            {
                optional_header += dbi_reader.read<uint32_t>(field);
            }

            const auto section_stream = dbi_reader.read<uint16_t>(optional_header + 5 * 2);

            const auto section_headers = msf.stream(section_stream);
            const byte_reader sections{section_headers};
            std::vector<uint32_t> section_addresses{};

            for (size_t offset = 0; offset + 40 <= sections.size(); offset += 40)
            {
                section_addresses.push_back(sections.read<uint32_t>(offset + 12));
            }

            constexpr uint16_t public_symbol = 0x110E; // S_PUB32

            const auto records = msf.stream(record_stream);
            const byte_reader symbols{records};
            image_symbols result{};

            for (size_t offset = 0; offset + 4 <= symbols.size();)
            {
                const auto length = symbols.read<uint16_t>(offset);

                if (symbols.read<uint16_t>(offset + 2) == public_symbol && length >= 12)
                {
                    const auto symbol_offset = symbols.read<uint32_t>(offset + 8);
                    const auto segment = symbols.read<uint16_t>(offset + 12);
                    const auto name_bytes = symbols.bytes(offset + 14, length - 12);
                    const auto* name_start = reinterpret_cast<const char*>(name_bytes.data());
                    const std::string name{name_start, strnlen(name_start, name_bytes.size())};

                    if (segment > 0 && segment <= section_addresses.size() && !name.empty())
                    {
                        result.by_rva_.emplace_back(section_addresses.at(segment - 1) + symbol_offset, name);
                    }
                }

                offset += 2 + size_t{length};
            }

            std::ranges::sort(result.by_rva_);

            for (const auto& [rva, name] : result.by_rva_)
            {
                result.by_name_.try_emplace(name, rva);
            }

            return result;
        }
        catch (const std::exception& e)
        {
            error = e.what();
            return std::nullopt;
        }
    }

    std::optional<uint32_t> image_symbols::find(const std::string_view name) const
    {
        const auto entry = this->by_name_.find(std::string(name));

        if (entry == this->by_name_.end())
        {
            return std::nullopt;
        }

        return entry->second;
    }

    std::optional<std::pair<std::string_view, uint32_t>> image_symbols::nearest(const uint32_t rva) const
    {
        const auto after = std::ranges::upper_bound(this->by_rva_, rva, std::less{}, [](const auto& entry) {
            return entry.first;
        });

        if (after == this->by_rva_.begin())
        {
            return std::nullopt;
        }

        const auto& [start, name] = *std::prev(after);

        return std::pair<std::string_view, uint32_t>{name, rva - start};
    }
}
