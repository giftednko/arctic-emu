#include "uefi_ata_disk.hpp"
#include "../uefi_layout.hpp"

#include <algorithm>
#include <cstring>

namespace sogen
{
    namespace ata = uefi::ata;

    namespace
    {
        constexpr size_t sector_size = uefi::virtual_disk::sector_size;

        template <typename T>
        void put(const std::span<std::byte> bytes, const size_t offset, const T value)
        {
            std::memcpy(bytes.data() + offset, &value, sizeof(value));
        }
    }

    // --[ The commands that are for sectors
    // ]-----------------------------------------------------------------------------

    struct ata_disk::sector_command
    {
        enum class work : uint8_t
        {
            read,
            write,
            verify,
        };

        enum class way : uint8_t
        {
            by_itself,
            by_sector,
            by_block,
            queued,
        };

        uint8_t code{};
        work what{};

        // 48 bits of address and 16 of count, where the others have 28 and 8.
        bool is_long{};
        way moves{};
    };

    const ata_disk::sector_command* ata_disk::find_sector_command(const uint8_t code)
    {
        using enum sector_command::work;
        using enum sector_command::way;

        static constexpr auto commands = std::to_array<sector_command>({
            {ata::read_sectors, read, false, by_sector},
            {ata::read_sectors_ext, read, true, by_sector},
            {ata::read_multiple, read, false, by_block},
            {ata::read_multiple_ext, read, true, by_block},
            {ata::read_dma, read, false, by_itself},
            {ata::read_dma_ext, read, true, by_itself},
            {ata::read_queued, read, true, queued},
            {ata::write_sectors, write, false, by_sector},
            {ata::write_sectors_ext, write, true, by_sector},
            {ata::write_multiple, write, false, by_block},
            {ata::write_multiple_ext, write, true, by_block},
            {ata::write_multiple_fua_ext, write, true, by_block},
            {ata::write_dma, write, false, by_itself},
            {ata::write_dma_ext, write, true, by_itself},
            {ata::write_dma_fua_ext, write, true, by_itself},
            {ata::write_queued, write, true, queued},
            {ata::verify, verify, false, by_itself},
            {ata::verify_ext, verify, true, by_itself},
        });

        const auto found = std::ranges::find(commands, code, &sector_command::code);

        return found == commands.end() ? nullptr : &*found;
    }

    ata_disk::sector_range ata_disk::range_of(const sector_command& kind, const drive_command& command)
    {
        const auto is_queued = kind.moves == sector_command::way::queued;
        const uint32_t count = is_queued ? command.features : kind.is_long ? command.count : command.count & 0xFFU;
        const uint32_t most = kind.is_long ? 0x10000 : 0x100;

        return {
            .first = kind.is_long ? command.address
                                  : (command.address & 0xFFFFFF) | (uint64_t{command.device & 0xFU} << 24),
            .count = count != 0 ? count : most,
        };
    }

    bool ata_disk::has(const sector_range& range) const
    {
        const auto* disk = this->content_();
        return disk && range.first <= disk->sectors() && range.count <= disk->sectors() - range.first;
    }

    bool ata_disk::has_size(const sector_command& kind) const
    {
        return kind.moves != sector_command::way::by_block || this->settings_.block != 0;
    }

    drive_answer ata_disk::run_on_sectors(
        const sector_command& kind,
        const drive_command& command,
        const std::span<const std::byte> data
    )
    {
        using work = sector_command::work;

        const auto range = range_of(kind, command);

        if (!this->has(range))
        {
            return failure(ata::not_found, std::max(range.first, this->content_() ? this->content_()->sectors() : 0));
        }

        if (!this->has_size(kind))
        {
            return failure(ata::aborted);
        }

        this->wake();

        if (kind.what == work::write)
        {
            this->sectors_written_ += range.count;
            return this->content_()->write(range.first, data) ? drive_answer{} : failure(ata::aborted);
        }

        auto answer = this->read_sectors(range);

        if (kind.what == work::verify)
        {
            answer.data.clear();
        }

        return answer;
    }

    drive_answer ata_disk::read_sectors(const sector_range& range)
    {
        const auto& disk = *this->content_();
        drive_answer answer{.data = std::vector<std::byte>(static_cast<size_t>(range.count * sector_size))};

        if (disk.read(range.first, answer.data))
        {
            this->sectors_read_ += range.count;
            return answer;
        }

        // What the host does not hand out is a sector the disk cannot read, and it names the first one.
        this->notes_.cannot_read();

        auto bad = range.first;

        while (disk.read(bad, std::span{answer.data}.first(sector_size)))
        {
            ++bad;
        }

        return failure(ata::uncorrectable, bad);
    }

    std::vector<ata_disk::sector_range> ata_disk::ranges_to_discard(const std::span<const std::byte> data)
    {
        std::vector<sector_range> ranges{};

        for (size_t offset = 0; offset < data.size(); offset += sizeof(uint64_t))
        {
            uint64_t entry{};
            std::memcpy(&entry, data.data() + offset, sizeof(entry));

            if (const auto count = entry >> 48; count != 0)
            {
                ranges.push_back({.first = entry & 0xFFFFFFFFFFFF, .count = count});
            }
        }

        return ranges;
    }

    drive_answer ata_disk::discard(const drive_command& command, const std::span<const std::byte> data)
    {
        const auto ranges = ranges_to_discard(data);

        if (data.empty()
            || !std::ranges::all_of(ranges, [this](const sector_range& range) { return this->has(range); }))
        {
            return failure(ata::aborted, command.address);
        }

        for (const auto& range : ranges)
        {
            this->content_()->discard(range.first, range.count);
        }

        return {};
    }

    // --[ What the disk is, and how it is set up
    // ]------------------------------------------------------------------------

    ata_disk::ata_disk(std::function<uefi::virtual_disk*()> content, std::string serial_number, disk_notes notes)
        : content_(std::move(content)),
          serial_number_(std::move(serial_number)),
          notes_(std::move(notes))
    {
    }

    uint32_t ata_disk::signature() const
    {
        return ata::disk_signature;
    }

    std::array<uint16_t, 256> ata_disk::identity() const
    {
        identity_words words{};
        const std::span all{words};
        const auto* disk = this->content_();
        const auto sectors = disk ? disk->sectors() : 0;

        words[0] = 0x0040;
        words[1] = 16383;
        words[3] = 16;
        words[6] = 63;

        put_text(all.subspan(10, 10), this->serial_number_);
        put_text(all.subspan(23, 4), "1.0");
        put_text(all.subspan(27, 20), "ARCTIC DISK");

        words[47] = 0x8000 | ata::largest_block;

        // LBA, DMA, IORDY.
        words[49] = 0x2F00;
        words[50] = 0x4000;

        this->put_modes(words);
        words[59] = this->settings_.block != 0 ? static_cast<uint16_t>(0x0100 | this->settings_.block) : 0;

        const auto short_sectors = static_cast<uint32_t>(std::min<uint64_t>(sectors, 0x0FFFFFFF));
        words[60] = static_cast<uint16_t>(short_sectors);
        words[61] = static_cast<uint16_t>(short_sectors >> 16);

        // A sector that was given back reads as zeros, each time.
        words[69] = 0x4020;

        // A queue of 32 commands; SATA of the first three generations with queued commands.
        words[75] = uefi::ahci::slots - 1;
        words[76] = 0x010E;

        // NOP, READ BUFFER, WRITE BUFFER, look-ahead, the write cache, power management and SMART; addresses of 48 bits
        // and the two FLUSH CACHE; WRITE DMA FUA EXT and the logs. Behind them which of these are on.
        words[82] = 0x7069;
        words[83] = 0x7400;
        words[84] = 0x4060;

        words[85] = static_cast<uint16_t>(
            0x7008 | (this->settings_.looks_ahead ? 0x40 : 0) | (this->settings_.caches_writes ? 0x20 : 0)
            | (this->tells_health_ ? 0x01 : 0)
        );

        words[86] = 0x3400;
        words[87] = 0x4060;

        for (size_t i = 0; i < 4; ++i)
        {
            words[100 + i] = static_cast<uint16_t>(sectors >> (16 * i));
        }

        words[105] = ata::most_discard_blocks;
        words[106] = 0x4000;
        words[169] = 0x0001;
        words[217] = 0x0001;
        words[222] = 0x103E;

        seal(words);

        return words;
    }

    void ata_disk::reset()
    {
        ata_device::reset();

        if (this->queue_error_)
        {
            this->queue_error_->holds_queue = false;
        }
    }

    void ata_disk::forget_settings()
    {
        this->settings_ = {};
    }

    bool ata_disk::is_held() const
    {
        return this->queue_error_ && this->queue_error_->holds_queue;
    }

    drive_answer ata_disk::set_feature(const uint8_t feature, const uint8_t value)
    {
        namespace features = ata::feature;

        switch (feature)
        {
        case features::write_cache_on:
        case features::write_cache_off:
            this->settings_.caches_writes = feature == features::write_cache_on;
            return {};

        case features::look_ahead_on:
        case features::look_ahead_off:
            this->settings_.looks_ahead = feature == features::look_ahead_on;
            return {};

        default:
            return this->set_common_feature(feature, value).value_or(failure(ata::aborted));
        }
    }

    drive_answer ata_disk::set_block(const uint8_t sectors)
    {
        if (sectors > ata::largest_block || (sectors & (sectors - 1)) != 0)
        {
            return failure(ata::aborted);
        }

        this->settings_.block = sectors;

        return {};
    }

    // --[ The commands
    // ]--------------------------------------------------------------------------------------------------

    drive_transfer ata_disk::take(const drive_command& command)
    {
        const auto pages = uint64_t{command.count} * sector_size;
        const auto is_discard = (command.features & ata::is_discard) != 0 && command.count <= ata::most_discard_blocks;
        const auto health = static_cast<uint8_t>(command.features);

        if (const auto* kind = find_sector_command(command.code))
        {
            const auto range = range_of(*kind, command);
            const auto writes = kind->what == sector_command::work::write;

            const auto moves = kind->what != sector_command::work::verify && this->has_size(*kind) && this->has(range)
                && !this->is_held();

            if (moves)
            {
                this->notes_.uses(range.first, range.count, writes);
            }

            const auto block = kind->moves == sector_command::way::by_sector ? 1U
                : kind->moves == sector_command::way::by_block               ? uint32_t{this->settings_.block}
                                                                             : 0U;

            return {
                .bytes = moves ? range.count * sector_size : 0,
                .to_drive = writes,
                .block = static_cast<uint32_t>(block * sector_size),
                .queued = kind->moves == sector_command::way::queued,
            };
        }

        switch (command.code)
        {
        case ata::identify:
        case ata::read_buffer:
            return {.bytes = sector_size, .block = sector_size};

        case ata::write_buffer:
            return {.bytes = sector_size, .to_drive = true, .block = sector_size};

        case ata::read_log_ext:
            return {.bytes = pages, .block = sector_size};

        case ata::read_log_dma_ext:
            return {.bytes = pages};

        case ata::manage_data:
            return {.bytes = is_discard ? pages : 0, .to_drive = true};

        case ata::smart:
            return health == ata::health::values || health == ata::health::thresholds
                ? drive_transfer{.bytes = sector_size, .block = sector_size}
                : drive_transfer{};

        default:
            return {};
        }
    }

    drive_answer ata_disk::run(const drive_command& command, const std::span<const std::byte> data)
    {
        if (command.code == ata::read_log_ext || command.code == ata::read_log_dma_ext)
        {
            return this->read_log(command);
        }

        if (this->is_held())
        {
            return failure(ata::aborted);
        }

        if (auto answer = this->run_power_command(command.code))
        {
            return std::move(*answer);
        }

        if (const auto* kind = find_sector_command(command.code))
        {
            auto answer = this->run_on_sectors(*kind, command, data);

            if (answer.failed && kind->moves == sector_command::way::queued)
            {
                this->queue_error_ = {
                    .command = command,
                    .error = answer.error,
                    .address = answer.address,
                    .holds_queue = true,
                };
            }

            return answer;
        }

        switch (command.code)
        {
        case ata::identify:
            return answer_with(this->identity());

        case ata::read_buffer:
            return {.data = {this->buffer_.begin(), this->buffer_.end()}};

        case ata::write_buffer:
            std::ranges::copy(data, this->buffer_.begin());
            return {};

        case ata::manage_data:
            return this->discard(command, data);

        case ata::set_features:
            return this->set_feature(static_cast<uint8_t>(command.features), static_cast<uint8_t>(command.count));

        case ata::set_multiple:
            return this->set_block(static_cast<uint8_t>(command.count));

        case ata::smart:
            return this->answer_of_health(command);

        case ata::diagnose:
            // The disk is in order, and says again of which kind it is.
            return this->kind_of_drive();

        case ata::flush:
        case ata::flush_ext:
            return {};

        case ata::nop:
            return failure(ata::aborted);

        default:
            this->notes_.lacks(command.code);
            return failure(ata::aborted);
        }
    }

    // --[ The logs
    // ]------------------------------------------------------------------------------------------------------

    drive_answer ata_disk::read_log(const drive_command& command)
    {
        const auto log = static_cast<uint8_t>(command.address);
        const auto first = static_cast<uint16_t>(((command.address >> 8) & 0xFF) | ((command.address >> 24) & 0xFF00));

        if (this->is_held() && log != ata::log::queue_error)
        {
            return failure(ata::aborted);
        }

        drive_answer answer{};

        for (uint32_t i = 0; i < command.count; ++i)
        {
            const auto page = this->log_page(log, static_cast<uint16_t>(first + i));

            if (page.empty())
            {
                break;
            }

            answer.data.insert(answer.data.end(), page.begin(), page.end());
        }

        if (command.count == 0 || answer.data.size() != command.count * sector_size)
        {
            return failure(ata::aborted);
        }

        if (this->queue_error_ && log == ata::log::queue_error)
        {
            this->queue_error_->holds_queue = false;
        }

        return answer;
    }

    // Nothing for a page the disk does not have.
    std::vector<std::byte> ata_disk::log_page(const uint8_t log, const uint16_t page) const
    {
        if (log == ata::log::identity)
        {
            return this->page_of_identity(page);
        }

        if (page != 0)
        {
            return {};
        }

        if (log == ata::log::queue_error)
        {
            return this->page_of_queue_error();
        }

        if (log != ata::log::directory)
        {
            return {};
        }

        // The version of the directory, and for each log how many pages it has.
        std::vector<std::byte> directory(sector_size);
        put<uint16_t>(directory, 0, 1);
        put<uint16_t>(directory, ata::log::queue_error * sizeof(uint16_t), 1);
        put<uint16_t>(directory, ata::log::identity * sizeof(uint16_t), ata::log::identity_pages);

        return directory;
    }

    std::vector<std::byte> ata_disk::page_of_queue_error() const
    {
        // Set in the first byte while no command of the queue has failed.
        constexpr uint8_t of_no_queue = 0x80;
        std::vector<std::byte> page(sector_size);

        if (!this->queue_error_)
        {
            put(page, 0, of_no_queue);
        }
        else
        {
            const auto& [command, error, address, holds_queue] = *this->queue_error_;
            put(page, 0, static_cast<uint8_t>(command.count >> 3));
            put(page, 2, static_cast<uint8_t>(ata::ready | ata::seek_complete | ata::failed));
            put(page, 3, error);
            put(page, 4, static_cast<uint32_t>(address & 0xFFFFFF) | (uint32_t{command.device} << 24));
            put(page, 8, static_cast<uint32_t>((address >> 24) & 0xFFFFFF));
            put(page, 12, command.count);
        }

        seal(page);

        return page;
    }

    // The pages of the log with what the disk is: which there are, the answer to IDENTIFY DEVICE, and the capacity.
    std::vector<std::byte> ata_disk::page_of_identity(const uint16_t page) const
    {
        constexpr uint64_t is_valid = 0x8000000000000000;
        std::vector<std::byte> result(sector_size);

        if (page == 0)
        {
            put<uint64_t>(result, 0, 1);
            put(result, 8, static_cast<uint8_t>(ata::log::identity_pages));

            for (uint8_t i = 0; i < ata::log::identity_pages; ++i)
            {
                put(result, 9 + size_t{i}, i);
            }

            return result;
        }

        if (page == 1)
        {
            const auto words = this->identity();
            std::ranges::copy(std::as_bytes(std::span{words}), result.begin());

            return result;
        }

        if (page != 2)
        {
            return {};
        }

        put<uint64_t>(result, 0, is_valid | (uint64_t{page} << 16) | 1);
        put<uint64_t>(result, 8, is_valid | (this->content_() ? this->content_()->sectors() : 0));

        return result;
    }

    // --[ The disk's health
    // ]---------------------------------------------------------------------------------------------

    drive_answer ata_disk::answer_of_health(const drive_command& command)
    {
        namespace health = ata::health;

        const auto wanted = static_cast<uint8_t>(command.features);
        const auto is_meant = ((command.address >> 8) & 0xFFFF) == health::signature;

        if (!is_meant || (!this->tells_health_ && wanted != health::turn_on))
        {
            return failure(ata::aborted);
        }

        switch (wanted)
        {
        case health::values:
            return {.data = this->health_values()};

        case health::thresholds:
            return {.data = health_thresholds()};

        case health::keep_values:
            return {};

        case health::turn_on:
        case health::turn_off:
            this->tells_health_ = wanted == health::turn_on;
            return {};

        case health::status:
            // The signature as it came: no value is below its threshold.
            return {.address = uint64_t{health::signature} << 8};

        default:
            return failure(ata::aborted);
        }
    }

    std::vector<std::byte> ata_disk::health_values() const
    {
        // Each with its number, what kind of a value it is, how good it is and was at its worst, and what was counted
        // or measured.
        struct value
        {
            uint8_t number{};
            uint16_t kind{};
            uint8_t rating{};
            uint64_t raw{};
        };

        constexpr uint16_t is_counted = 0x0032;
        constexpr uint16_t is_measured = 0x0022;
        constexpr uint64_t degrees = 30;

        const std::array<value, ata::health::numbers.size()> values{
            {
                {ata::health::hours_on, is_counted, 100, 0},
                {ata::health::times_on, is_counted, 100, 1},
                {ata::health::temperature, is_measured, 100 - degrees, degrees},
                {ata::health::sectors_written, is_counted, 100, this->sectors_written_},
                {ata::health::sectors_read, is_counted, 100, this->sectors_read_},
            },
        };

        std::vector<std::byte> page(sector_size);
        put(page, 0, ata::health::version);

        for (size_t i = 0; i < values.size(); ++i)
        {
            const auto place = ata::health::first_value + i * ata::health::value_size;
            put(page, place + 5, values[i].raw);
            put(page, place, values[i].number);
            put(page, place + 1, values[i].kind);
            put(page, place + 3, values[i].rating);
            put(page, place + 4, values[i].rating);
            put(page, place + 11, uint8_t{0});
        }

        // It keeps the values over a loss of its power, and by itself.
        put<uint16_t>(page, 368, 3);
        seal(page);

        return page;
    }

    std::vector<std::byte> ata_disk::health_thresholds()
    {
        std::vector<std::byte> page(sector_size);
        put(page, 0, ata::health::version);

        for (size_t i = 0; i < ata::health::numbers.size(); ++i)
        {
            put(page, ata::health::first_value + i * ata::health::value_size, ata::health::numbers[i]);
        }

        seal(page);

        return page;
    }

    // --[ The state
    // ]-----------------------------------------------------------------------------------------------------

    template <typename Disk>
    auto ata_disk::parts(Disk& disk)
    {
        return std::tuple_cat(
            common_parts(disk),
            std::tie(
                disk.settings_,
                disk.tells_health_,
                disk.sectors_read_,
                disk.sectors_written_,
                disk.queue_error_,
                disk.buffer_
            )
        );
    }

    void ata_disk::serialize(utils::buffer_serializer& buffer) const
    {
        uefi::archive::write(buffer, parts(*this));
    }

    void ata_disk::deserialize(utils::buffer_deserializer& buffer)
    {
        auto members = parts(*this);
        uefi::archive::read(buffer, members);
    }
}
