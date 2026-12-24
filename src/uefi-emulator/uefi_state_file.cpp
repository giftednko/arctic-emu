#include "uefi_state_file.hpp"
#include "uefi_fingerprint.hpp"

#include <posix_file_system.hpp>
#include <utils/compression.hpp>
#include <utils/serialization.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <exception>
#include <functional>
#include <future>
#include <mutex>
#include <stdexcept>
#include <system_error>
#include <thread>

namespace sogen::uefi
{
    namespace
    {
        namespace zstd = utils::compression::zstd;

        constexpr size_t block_size = 0x100000;

        // How many blocks are in memory at a time beside what they are of.
        constexpr size_t blocks_at_once = 256;
        constexpr int compression_level = 1;

        struct file_header
        {
            std::array<char, 16>
                magic{'A', 'r', 'c', 't', 'i', 'c', ' ', 'm', 'a', 'c', 'h', 'i', 'n', 'e', '\n', '\0'};

            // To be raised when what is in the sections gets another meaning or another layout.
            uint32_t version{2};
            uint32_t sections{};
            uint64_t file_size{};
            uint64_t table_offset{};
            uint64_t table_size{};
            uint64_t table_checksum{};
            uint64_t always_zero{};
        };

        static_assert(sizeof(file_header) == 64);

        uint64_t checksum_of(const std::span<const std::byte> data)
        {
            fingerprint checksum{};
            checksum.add(data);

            return checksum.value();
        }

        // Calls the function for every number below the count, from several threads. The first exception comes out.
        void for_each_parallel(const size_t count, const std::function<void(size_t)>& function)
        {
            std::atomic<size_t> next{};
            std::exception_ptr failure{};
            std::mutex failure_mutex{};

            const auto work = [&] {
                try
                {
                    for (auto index = next++; index < count; index = next++)
                    {
                        function(index);
                    }
                }
                catch (...)
                {
                    const std::scoped_lock lock{failure_mutex};

                    failure = std::current_exception();
                    next = count;
                }
            };

            {
                std::vector<std::future<void>> others(
                    std::min<size_t>(std::max(std::thread::hardware_concurrency(), 1U), count) - 1
                );

                std::ranges::generate(others, [&] { return std::async(std::launch::async, work); });
                work();
            }

            if (failure)
            {
                std::rethrow_exception(failure);
            }
        }

        bool is_zero(const std::span<const std::byte> data)
        {
            return data.empty()
                || (data[0] == std::byte{} && std::memcmp(data.data(), data.data() + 1, data.size() - 1) == 0);
        }

        size_t blocks_of(const uint64_t size)
        {
            return static_cast<size_t>((size + block_size - 1) / block_size);
        }

        template <typename T>
        std::span<T> block_at(const std::span<T> data, const size_t index)
        {
            const auto offset = index * block_size;
            return data.subspan(offset, std::min(block_size, data.size() - offset));
        }
    }

    state_file_writer::state_file_writer(std::filesystem::path file)
        : file_(std::move(file)),
          unfinished_(this->file_)
    {
        this->unfinished_ += ".unfinished";
        this->stream_.exceptions(std::ios::failbit | std::ios::badbit);

        try
        {
            this->stream_.open(this->unfinished_, std::ios::binary | std::ios::trunc);

            const file_header header{};
            this->stream_.write(reinterpret_cast<const char*>(&header), sizeof(header));
        }
        catch (const std::ios::failure&)
        {
            throw std::runtime_error("The state cannot be written to " + utf8_path_string(this->file_));
        }
    }

    state_file_writer::~state_file_writer()
    {
        if (!this->finished_)
        {
            this->stream_.exceptions(std::ios::goodbit);
            this->stream_.close();

            std::error_code error{};
            std::filesystem::remove(this->unfinished_, error);
        }
    }

    void state_file_writer::add(const std::string_view name, const std::span<const std::byte> data)
    {
        std::vector<state_file_block> blocks{};
        const auto count = blocks_of(data.size());

        for (size_t first = 0; first < count; first += blocks_at_once)
        {
            std::vector<std::vector<std::byte>> compressed(std::min(blocks_at_once, count - first));
            std::vector<uint64_t> checksums(compressed.size());

            for_each_parallel(compressed.size(), [&](const size_t i) {
                const auto content = block_at(data, first + i);

                if (!is_zero(content))
                {
                    compressed[i] = zstd::compress(content, compression_level);
                    checksums[i] = checksum_of(compressed[i]);
                }
            });

            for (size_t i = 0; i < compressed.size(); ++i)
            {
                if (!compressed[i].empty())
                {
                    blocks.push_back({
                        .index = first + i,
                        .offset = this->write(compressed[i]),
                        .size = compressed[i].size(),
                        .checksum = checksums[i],
                    });
                }
            }
        }

        utils::buffer_serializer entry{};
        entry.write_string(name);
        entry.write<uint64_t>(data.size());
        entry.write_vector(blocks);

        this->table_.insert(this->table_.end(), entry.get_buffer().begin(), entry.get_buffer().end());
        ++this->sections_;
    }

    uint64_t state_file_writer::write(const std::span<const std::byte> bytes)
    {
        try
        {
            const auto offset = static_cast<uint64_t>(this->stream_.tellp());

            this->stream_.write(
                reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size())
            );

            return offset;
        }
        catch (const std::ios::failure&)
        {
            throw std::runtime_error(
                "The state cannot be written to " + utf8_path_string(this->file_) + ", for which there may be no room"
            );
        }
    }

    void state_file_writer::finish()
    {
        const auto table = zstd::compress(this->table_, compression_level);
        const auto table_offset = this->write(table);

        const file_header header{
            .sections = this->sections_,
            .file_size = table_offset + table.size(),
            .table_offset = table_offset,
            .table_size = table.size(),
            .table_checksum = checksum_of(table),
        };

        try
        {
            this->stream_.seekp(0);
            this->stream_.write(reinterpret_cast<const char*>(&header), sizeof(header));
            this->stream_.close();

            std::filesystem::rename(this->unfinished_, this->file_);
        }
        catch (const std::system_error& e)
        {
            throw std::runtime_error(
                "The state cannot be written to " + utf8_path_string(this->file_) + ": " + e.what()
            );
        }

        this->finished_ = true;
    }

    state_file_reader::state_file_reader(std::filesystem::path file)
        : file_(std::move(file)),
          stream_(this->file_, std::ios::binary)
    {
        std::error_code error{};
        const auto size = std::filesystem::file_size(this->file_, error);

        if (!this->stream_ || error)
        {
            this->fail("it cannot be opened");
        }

        file_header header{};

        if (size >= sizeof(header))
        {
            this->stream_.read(reinterpret_cast<char*>(&header), sizeof(header));
        }

        if (size < sizeof(header) || header.magic != file_header{}.magic)
        {
            this->fail("it is no state of a machine");
        }

        if (header.version != file_header{}.version)
        {
            this->fail(
                "it is in version " + std::to_string(header.version) + " of the format, and this build has version "
                + std::to_string(file_header{}.version)
            );
        }

        if (header.always_zero != 0 || header.file_size != size || header.table_offset > size
            || header.table_size != size - header.table_offset)
        {
            this->fail("it is cut short or damaged");
        }

        const auto compressed_table = this->read_bytes(header.table_offset, header.table_size);

        if (checksum_of(compressed_table) != header.table_checksum)
        {
            this->fail("it is damaged");
        }

        const auto table = zstd::decompress(compressed_table);

        utils::buffer_deserializer entries{table};

        for (uint64_t i = 0; i < header.sections; ++i)
        {
            auto name = entries.read_string();
            section entry{.size = entries.read<uint64_t>(), .blocks = entries.read_vector<state_file_block>()};

            for (const auto& part : entry.blocks)
            {
                if (part.index >= blocks_of(entry.size) || part.offset > header.table_offset
                    || part.size > header.table_offset - part.offset)
                {
                    this->fail("it is damaged");
                }
            }

            this->names_.push_back(name);
            this->sections_.emplace(std::move(name), std::move(entry));
        }
    }

    std::vector<std::byte> state_file_reader::read(const std::string_view name)
    {
        std::vector<std::byte> data(static_cast<size_t>(this->find(name).size));
        this->read(name, data);

        return data;
    }

    void state_file_reader::read(const std::string_view name, const std::span<std::byte> target)
    {
        const auto& entry = this->find(name);

        if (entry.size != target.size())
        {
            this->fail(std::string{name} + " has another size than here");
        }

        for (size_t first = 0; first < entry.blocks.size(); first += blocks_at_once)
        {
            const auto blocks = std::span{entry.blocks}.subspan(
                first, std::min(blocks_at_once, entry.blocks.size() - first)
            );

            std::vector<std::vector<std::byte>> compressed{};
            compressed.reserve(blocks.size());

            for (const auto& part : blocks)
            {
                compressed.push_back(this->read_bytes(part.offset, part.size));
            }

            for_each_parallel(blocks.size(), [&](const size_t i) {
                const auto place = block_at(target, static_cast<size_t>(blocks[i].index));

                const auto content = checksum_of(compressed[i]) == blocks[i].checksum ? zstd::decompress(compressed[i])
                                                                                      : std::vector<std::byte>{};

                if (content.size() != place.size())
                {
                    this->fail("it is damaged, in " + std::string{name});
                }

                std::ranges::copy(content, place.begin());
            });
        }
    }

    std::vector<std::byte> state_file_reader::read_bytes(const uint64_t offset, const uint64_t size)
    {
        std::vector<std::byte> bytes(static_cast<size_t>(size));

        this->stream_.seekg(static_cast<std::streamoff>(offset));
        this->stream_.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));

        if (!this->stream_)
        {
            this->fail("it cannot be read");
        }

        return bytes;
    }

    const state_file_reader::section& state_file_reader::find(const std::string_view name) const
    {
        const auto entry = this->sections_.find(name);

        if (entry == this->sections_.end())
        {
            this->fail("it does not have " + std::string{name});
        }

        return entry->second;
    }

    void state_file_reader::fail(const std::string_view reason) const
    {
        throw std::runtime_error(
            "The state " + utf8_path_string(this->file_) + " cannot be gone on with: " + std::string{reason}
        );
    }
}
