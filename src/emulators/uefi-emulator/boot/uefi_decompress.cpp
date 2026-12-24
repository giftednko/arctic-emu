#include "uefi_decompress.hpp"

#include "../uefi_internal.hpp"

#include <algorithm>
#include <cstring>
#include <stdexcept>

// The compression of option ROMs and firmware volumes (UEFI 2.10, chapter 19): LZ77 with a window of 8 KiB, and Huffman
// codes that each block of the stream begins with.

namespace sogen::uefi
{
    namespace
    {
        struct broken_stream : std::runtime_error
        {
            broken_stream()
                : std::runtime_error("broken")
            {
            }
        };

        // The first bit is the highest of the first byte.
        class bit_reader
        {
          public:
            explicit bit_reader(const std::span<const uint8_t> bytes)
                : bytes_(bytes)
            {
            }

            uint32_t read(const uint32_t count)
            {
                uint32_t value = 0;

                for (uint32_t i = 0; i < count; ++i)
                {
                    const auto byte = this->position_ / 8;

                    if (byte >= this->bytes_.size())
                    {
                        throw broken_stream{};
                    }

                    value = value << 1 | ((this->bytes_[byte] >> (7 - this->position_ % 8)) & 1U);
                    ++this->position_;
                }

                return value;
            }

          private:
            std::span<const uint8_t> bytes_{};
            size_t position_{};
        };

        // A canonical code: shorter codes come first, and among those of one length the lower symbols.
        class huffman_code
        {
          public:
            static constexpr uint32_t longest = 16;

            huffman_code() = default;

            // The code of a single symbol, which takes no bits.
            explicit huffman_code(const uint32_t symbol)
                : symbols_{static_cast<uint16_t>(symbol)},
                  single_(true)
            {
            }

            explicit huffman_code(const std::span<const uint8_t> lengths)
            {
                for (uint32_t length = 1; length <= longest; ++length)
                {
                    for (size_t symbol = 0; symbol < lengths.size(); ++symbol)
                    {
                        if (lengths[symbol] == length)
                        {
                            this->symbols_.push_back(static_cast<uint16_t>(symbol));
                            ++this->counts_.at(length);
                        }
                    }
                }

                uint32_t used = 0;

                for (uint32_t length = 1; length <= longest; ++length)
                {
                    used += this->counts_.at(length) << (longest - length);
                }

                if (used != 1U << longest)
                {
                    throw broken_stream{};
                }
            }

            uint32_t read(bit_reader& bits) const
            {
                if (this->single_)
                {
                    return this->symbols_.front();
                }

                uint32_t code = 0;
                uint32_t first = 0;
                uint32_t index = 0;

                for (uint32_t length = 1; length <= longest; ++length)
                {
                    code = code << 1 | bits.read(1);

                    const auto count = this->counts_.at(length);

                    if (code - first < count)
                    {
                        return this->symbols_.at(index + code - first);
                    }

                    index += count;
                    first = (first + count) << 1;
                }

                throw broken_stream{};
            }

          private:
            std::vector<uint16_t> symbols_{};
            std::array<uint32_t, longest + 1> counts_{};
            bool single_{};
        };

        constexpr uint32_t characters = 256;
        constexpr uint32_t shortest_match = 3;
        constexpr uint32_t length_symbols = 19;
        constexpr uint32_t text_symbols = characters + 254;
        constexpr uint32_t distance_symbols = 14;

        // The lengths of a small code: three bits each, and a one more for each bit above seven. After the third length
        // of the code for lengths two bits say how many more there are none of.
        huffman_code read_small_code(
            bit_reader& bits,
            const uint32_t symbols,
            const uint32_t number_bits,
            const uint32_t gap_after
        )
        {
            const auto number = bits.read(number_bits);

            if (number == 0)
            {
                return huffman_code{bits.read(number_bits)};
            }

            std::vector<uint8_t> lengths{};

            while (lengths.size() < number)
            {
                auto length = bits.read(3);

                if (length == 7)
                {
                    while (bits.read(1) != 0)
                    {
                        ++length;
                    }
                }

                lengths.push_back(static_cast<uint8_t>(std::min(length, huffman_code::longest + 1)));

                if (lengths.size() == gap_after)
                {
                    lengths.resize(lengths.size() + bits.read(2));
                }
            }

            if (lengths.size() > symbols || std::ranges::max(lengths) > huffman_code::longest)
            {
                throw broken_stream{};
            }

            return huffman_code{lengths};
        }

        huffman_code read_text_code(bit_reader& bits, const huffman_code& code_of_lengths)
        {
            constexpr uint32_t number_bits = 9;
            const auto number = bits.read(number_bits);

            if (number == 0)
            {
                return huffman_code{bits.read(number_bits)};
            }

            std::vector<uint8_t> lengths{};

            while (lengths.size() < number)
            {
                const auto symbol = code_of_lengths.read(bits);

                switch (symbol)
                {
                case 0:
                    lengths.push_back(0);
                    break;

                case 1:
                    lengths.resize(lengths.size() + 3 + bits.read(4));
                    break;

                case 2:
                    lengths.resize(lengths.size() + 20 + bits.read(number_bits));
                    break;

                default:
                    lengths.push_back(static_cast<uint8_t>(symbol - 2));
                    break;
                }
            }

            if (lengths.size() > text_symbols)
            {
                throw broken_stream{};
            }

            return huffman_code{lengths};
        }
    }

    std::optional<compressed_sizes> compressed_sizes_of(const std::span<const uint8_t> source)
    {
        compressed_sizes sizes{};

        if (source.size() < compressed_sizes::size)
        {
            return std::nullopt;
        }

        std::memcpy(&sizes.compressed, source.data(), sizeof(sizes.compressed));
        std::memcpy(&sizes.original, source.data() + sizeof(sizes.compressed), sizeof(sizes.original));

        return sizes.compressed <= source.size() - compressed_sizes::size ? std::optional{sizes} : std::nullopt;
    }

    std::optional<std::vector<uint8_t>> decompress(const std::span<const uint8_t> source)
    {
        const auto sizes = compressed_sizes_of(source);

        if (!sizes)
        {
            return std::nullopt;
        }

        try
        {
            bit_reader bits{source.subspan(compressed_sizes::size, sizes->compressed)};
            std::vector<uint8_t> result{};
            huffman_code text{};
            huffman_code distances{};

            for (uint32_t left = 0; result.size() < sizes->original; --left)
            {
                if (left == 0)
                {
                    left = bits.read(16);
                    text = read_text_code(bits, read_small_code(bits, length_symbols, 5, 3));
                    distances = read_small_code(bits, distance_symbols, 4, 0);

                    if (left == 0)
                    {
                        return std::nullopt;
                    }
                }

                const auto symbol = text.read(bits);

                if (symbol < characters)
                {
                    result.push_back(static_cast<uint8_t>(symbol));
                    continue;
                }

                const auto extra = distances.read(bits);
                const size_t distance = (extra > 1 ? (1U << (extra - 1)) + bits.read(extra - 1) : extra) + 1;

                if (distance > result.size())
                {
                    return std::nullopt;
                }

                for (auto length = symbol - characters + shortest_match; length != 0 && result.size() < sizes->original;
                     --length)
                {
                    result.push_back(result[result.size() - distance]);
                }
            }

            return result;
        }
        catch (const broken_stream&)
        {
            return std::nullopt;
        }
    }
}

namespace sogen
{
    void uefi_emulator::impl::build_decompression()
    {
        // What a decompressor written for the protocol needs besides the destination; this one asks for it and leaves
        // it alone.
        static constexpr uint32_t scratch_size = 0x3500;

        const auto source_of = [this](const call& c) {
            std::vector<uint8_t> source(c.arg(1) != 0 ? std::min<uint64_t>(c.arg<uint32_t>(2), this->ram_top) : 0);

            if (!source.empty() && !this->try_read_memory(c.arg(1), source.data(), source.size()))
            {
                source.clear();
            }

            return source;
        };

        std::map<std::string_view, handler> handlers{};

        handlers["GetInfo"] = [this, source_of](call& c) {
            const auto sizes = uefi::compressed_sizes_of(source_of(c));

            if (!sizes || c.arg(3) == 0 || c.arg(4) == 0)
            {
                return uefi::invalid_parameter;
            }

            this->write<uint32_t>(c.arg(3), sizes->original);
            this->write<uint32_t>(c.arg(4), scratch_size);

            return uefi::success;
        };

        handlers["Decompress"] = [this, source_of](call& c) {
            const auto source = source_of(c);
            const auto sizes = uefi::compressed_sizes_of(source);

            if (!sizes || c.arg(3) == 0 || c.arg<uint32_t>(4) < sizes->original || c.arg(5) == 0
                || c.arg<uint32_t>(6) < scratch_size)
            {
                return uefi::invalid_parameter;
            }

            const auto data = uefi::decompress(source);

            if (!data || !this->try_write_memory(c.arg(3), data->data(), data->size()))
            {
                return uefi::invalid_parameter;
            }

            return uefi::success;
        };

        constexpr std::array<std::string_view, 2> names{"GetInfo", "Decompress"};
        const auto protocol = this->allocate_firmware(names.size() * sizeof(uint64_t));

        this->fill_table(protocol, 0, "Decompress", names, handlers);

        uint64_t handle{};
        this->install_protocol(handle, uefi::guids::decompress, protocol);
    }
}
