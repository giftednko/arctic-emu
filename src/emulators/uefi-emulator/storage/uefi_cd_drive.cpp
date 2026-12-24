#include "uefi_cd_drive.hpp"
#include "../uefi_layout.hpp"

#include <algorithm>

namespace sogen
{
    namespace ata = uefi::ata;
    namespace mmc = uefi::mmc;

    namespace
    {
        constexpr uint32_t sectors_of_block = mmc::block_size / uefi::virtual_disk::sector_size;

        template <typename T>
        T get(const std::span<const uint8_t> packet, const size_t offset)
        {
            T value{};

            for (const auto byte : packet.subspan(offset, sizeof(T)))
            {
                value = static_cast<T>((uint64_t{value} << 8) | byte);
            }

            return value;
        }

        template <typename T>
        void set(std::vector<std::byte>& data, const size_t offset, const T value)
        {
            for (size_t i = 0; i < sizeof(T); ++i)
            {
                data[offset + i] = static_cast<std::byte>(uint64_t{value} >> (8 * (sizeof(T) - 1 - i)));
            }
        }

        template <typename T>
        void add(std::vector<std::byte>& data, const T value)
        {
            data.resize(data.size() + sizeof(T));
            set(data, data.size() - sizeof(T), value);
        }

        void add_bytes(std::vector<std::byte>& data, const std::initializer_list<uint8_t> bytes)
        {
            for (const auto byte : bytes)
            {
                add(data, byte);
            }
        }

        void add_text(std::vector<std::byte>& data, const std::string_view text, const size_t size)
        {
            for (size_t i = 0; i < size; ++i)
            {
                add(data, static_cast<uint8_t>(i < text.size() ? text[i] : ' '));
            }
        }

        // An answer is no longer than the system has room for, and says how long it would have been.
        void keep(std::vector<std::byte>& data, const size_t room)
        {
            data.resize(std::min(data.size(), room));
        }

        constexpr std::string_view maker = "ARCTIC";
        constexpr std::string_view product = "ARCTIC DVD-ROM";
        constexpr std::string_view revision = "1.0";
        constexpr size_t maker_size = 8;
        constexpr size_t product_size = 16;
        constexpr size_t revision_size = 4;
    }

    // --[ The drive
    // ]-----------------------------------------------------------------------------------------------------

    cd_drive::cd_drive(std::function<const uefi::virtual_disk*()> medium, std::string serial_number, disk_notes notes)
        : medium_(std::move(medium)),
          serial_number_(std::move(serial_number)),
          notes_(std::move(notes))
    {
    }

    uint32_t cd_drive::signature() const
    {
        return ata::packet_signature;
    }

    std::array<uint16_t, 256> cd_drive::identity() const
    {
        identity_words words{};
        const std::span all{words};

        // A drive for removable media of the kind of a CD, with packets of twelve bytes.
        words[0] = 0x85C0;

        put_text(all.subspan(10, 10), this->serial_number_);
        put_text(all.subspan(23, 4), revision);
        put_text(all.subspan(27, 20), product);

        // LBA, DMA, IORDY.
        words[49] = 0x0F00;
        words[50] = 0x4000;
        this->put_modes(words);

        // SATA of the first three generations.
        words[76] = 0x000E;

        // NOP, DEVICE RESET, the packets and power management, which are on.
        words[82] = 0x4218;
        words[83] = 0x4000;
        words[84] = 0x4000;
        words[85] = 0x4218;
        words[87] = 0x4000;
        words[222] = 0x103E;

        seal(words);

        return words;
    }

    void cd_drive::forget_settings()
    {
        this->is_locked_ = false;
    }

    const uefi::virtual_disk* cd_drive::medium() const
    {
        return this->tray_is_open_ ? nullptr : this->medium_();
    }

    uint32_t cd_drive::blocks() const
    {
        const auto* medium = this->medium();
        return medium ? static_cast<uint32_t>(std::min<uint64_t>(medium->sectors() / sectors_of_block, 0xFFFFFFFF)) : 0;
    }

    drive_transfer cd_drive::take(const drive_command& command)
    {
        constexpr uint32_t most_at_once = 0xFFFE;

        if (command.code == ata::identify_packet)
        {
            return {.bytes = sizeof(identity_words), .block = sizeof(identity_words)};
        }

        if (command.code != ata::packet)
        {
            return {};
        }

        const auto limit = static_cast<uint32_t>((command.address >> 8) & 0xFFFF);

        drive_transfer transfer{
            .block = (command.features & ata::packet_by_dma) != 0 ? 0
                : limit != 0                                      ? limit
                                                                  : most_at_once,
            .ends_apart = true,
        };

        const packet_view packet{command.packet};

        if (packet[0] == mmc::read_10 || packet[0] == mmc::read_12)
        {
            const uint64_t first = get<uint32_t>(packet, 2);
            const uint64_t count = packet[0] == mmc::read_10 ? get<uint16_t>(packet, 7) : get<uint32_t>(packet, 6);

            if (first + count <= this->blocks())
            {
                transfer.bytes = count * mmc::block_size;
                this->notes_.uses(first * sectors_of_block, count * sectors_of_block, false);
            }
        }

        return transfer;
    }

    drive_answer cd_drive::run(const drive_command& command, std::span<const std::byte>)
    {
        if (auto answer = this->run_power_command(command.code))
        {
            return std::move(*answer);
        }

        switch (command.code)
        {
        case ata::packet:
            return this->run_packet(command);

        case ata::identify_packet:
            return answer_with(this->identity());

        case ata::reset_device:
            this->reset();
            return this->kind_of_drive();

        case ata::diagnose:
            return this->kind_of_drive();

        case ata::set_features:
            return this->set_common_feature(static_cast<uint8_t>(command.features), static_cast<uint8_t>(command.count))
                .value_or(failure(ata::aborted));

        case ata::identify:
        case ata::read_sectors: {
            // Whoever takes it for a disk learns by its signature what it is.
            auto answer = this->kind_of_drive();
            answer.failed = true;
            answer.error = ata::aborted;

            return answer;
        }

        case ata::nop:
            return failure(ata::aborted);

        default:
            this->notes_.lacks(command.code);
            return failure(ata::aborted);
        }
    }

    // --[ The packets
    // ]---------------------------------------------------------------------------------------------------

    struct cd_drive::packet_command
    {
        uint8_t code{};
        bool needs_medium{};

        problem (cd_drive::*run)(packet_view packet, reply& data){};
    };

    const cd_drive::packet_command* cd_drive::find_packet_command(const uint8_t code)
    {
        static constexpr auto commands = std::to_array<packet_command>({
            {mmc::test_unit_ready, true, &cd_drive::test_ready},
            {mmc::request_sense, false, &cd_drive::tell_problem},
            {mmc::inquiry, false, &cd_drive::tell_kind},
            {mmc::start_stop_unit, false, &cd_drive::move_tray},
            {mmc::prevent_removal, false, &cd_drive::lock_tray},
            {mmc::read_capacity, true, &cd_drive::tell_capacity},
            {mmc::read_10, true, &cd_drive::read},
            {mmc::seek, true, &cd_drive::seek},
            {mmc::read_toc, true, &cd_drive::tell_contents},
            {mmc::get_configuration, false, &cd_drive::tell_features},
            {mmc::get_event_status, false, &cd_drive::tell_events},
            {mmc::read_disc_information, true, &cd_drive::tell_disc},
            {mmc::mode_sense, false, &cd_drive::tell_modes},
            {mmc::read_12, true, &cd_drive::read},
            {mmc::read_dvd_structure, true, &cd_drive::tell_structure},
            // The drive has one speed.
            {mmc::set_cd_speed, false, &cd_drive::test_ready},
            {mmc::mechanism_status, false, &cd_drive::tell_mechanism},
        });

        const auto found = std::ranges::find(commands, code, &packet_command::code);

        return found == commands.end() ? nullptr : &*found;
    }

    drive_answer cd_drive::run_packet(const drive_command& command)
    {
        const packet_view packet{command.packet};

        this->wake();

        drive_answer answer{.count = ata::packet_is_over};
        const auto wrong = this->run_packet_command(packet, answer.data);

        this->last_problem_ = wrong;

        if (wrong.key != 0)
        {
            answer.data.clear();
            answer.failed = true;
            answer.error = static_cast<uint8_t>(wrong.key << 4);
        }

        return answer;
    }

    cd_drive::problem cd_drive::run_packet_command(const packet_view packet, reply& data)
    {
        const auto* command = find_packet_command(packet[0]);

        if (!command)
        {
            this->notes_.lacks(packet[0]);
            return {.key = mmc::sense::illegal_request, .about = mmc::sense::unknown_command};
        }

        if (command->needs_medium)
        {
            if (!this->medium())
            {
                return {.key = mmc::sense::not_ready, .about = mmc::sense::no_medium};
            }

            if (std::exchange(this->medium_has_changed_, false))
            {
                return {.key = mmc::sense::unit_attention, .about = mmc::sense::medium_has_changed};
            }
        }

        return (this->*command->run)(packet, data);
    }

    cd_drive::problem cd_drive::test_ready(packet_view, reply&)
    {
        return {};
    }

    cd_drive::problem cd_drive::tell_problem(const packet_view packet, reply& data)
    {
        // The form with places of its own for everything, and how much of it is behind the eighth byte.
        add_bytes(data, {0x70, 0, this->last_problem_.key, 0, 0, 0, 0, 10, 0, 0, 0, 0});
        add(data, this->last_problem_.about);
        add_bytes(data, {0, 0, 0, 0});
        keep(data, packet[4]);

        return {};
    }

    cd_drive::problem cd_drive::tell_kind(const packet_view packet, reply& data)
    {
        constexpr uint8_t supported_pages = 0x00;
        constexpr uint8_t page_of_serial_number = 0x80;
        constexpr uint8_t page_of_identity = 0x83;

        const auto wants_page = (packet[1] & 1) != 0;
        const auto page = packet[2];

        add(data, mmc::kind_of_drive);

        if (!wants_page && page == 0)
        {
            add_bytes(data, {mmc::is_removable, 0, 0x32, 31, 0, 0, 0});

            add_text(data, maker, maker_size);
            add_text(data, product, product_size);
            add_text(data, revision, revision_size);
        }
        else if (wants_page && page == supported_pages)
        {
            add_bytes(data, {page, 0, 3, supported_pages, page_of_serial_number, page_of_identity});
        }
        else if (wants_page && page == page_of_serial_number)
        {
            add_bytes(data, {page, 0, static_cast<uint8_t>(this->serial_number_.size())});
            add_text(data, this->serial_number_, this->serial_number_.size());
        }
        else if (wants_page && page == page_of_identity)
        {
            // One name, in letters: who made the drive, and what tells it from his others.
            const auto size = static_cast<uint8_t>(maker_size + product_size + this->serial_number_.size());
            add_bytes(data, {page, 0, static_cast<uint8_t>(size + 4), 0x02, 0x01, 0, size});

            add_text(data, maker, maker_size);
            add_text(data, product, product_size);
            add_text(data, this->serial_number_, this->serial_number_.size());
        }
        else
        {
            return {.key = mmc::sense::illegal_request, .about = mmc::sense::invalid_field};
        }

        keep(data, get<uint16_t>(packet, 3));

        return {};
    }

    cd_drive::problem cd_drive::move_tray(const packet_view packet, reply&)
    {
        constexpr uint8_t starts = 0x01;
        constexpr uint8_t moves = 0x02;

        const auto closes = (packet[4] & starts) != 0;

        if ((packet[4] & moves) == 0 || closes != this->tray_is_open_)
        {
            return {};
        }

        if (!closes && this->is_locked_)
        {
            return {.key = mmc::sense::illegal_request, .about = mmc::sense::removal_prevented};
        }

        this->tray_is_open_ = !closes;
        this->medium_has_changed_ = closes;
        this->event_ = closes ? mmc::event::new_medium : mmc::event::medium_removed;

        return {};
    }

    cd_drive::problem cd_drive::lock_tray(const packet_view packet, reply&)
    {
        this->is_locked_ = (packet[4] & 1) != 0;
        return {};
    }

    // --[ The medium
    // ]----------------------------------------------------------------------------------------------------

    cd_drive::problem cd_drive::tell_capacity(packet_view, reply& data)
    {
        add(data, this->blocks() - 1);
        add(data, static_cast<uint32_t>(mmc::block_size));

        return {};
    }

    cd_drive::problem cd_drive::read(const packet_view packet, reply& data)
    {
        const uint64_t first = get<uint32_t>(packet, 2);
        const uint64_t count = packet[0] == mmc::read_10 ? get<uint16_t>(packet, 7) : get<uint32_t>(packet, 6);

        if (first + count > this->blocks())
        {
            return {.key = mmc::sense::illegal_request, .about = mmc::sense::behind_the_end};
        }

        data.resize(static_cast<size_t>(count * mmc::block_size));

        if (!this->medium()->read(first * sectors_of_block, data))
        {
            this->notes_.cannot_read();
            return {.key = mmc::sense::medium_error, .about = mmc::sense::unrecovered_read};
        }

        return {};
    }

    cd_drive::problem cd_drive::seek(const packet_view packet, reply&)
    {
        return get<uint32_t>(packet, 2) < this->blocks()
            ? problem{}
            : problem{.key = mmc::sense::illegal_request, .about = mmc::sense::behind_the_end};
    }

    // One session with one track of data, the whole medium.
    cd_drive::problem cd_drive::tell_contents(const packet_view packet, reply& data)
    {
        constexpr uint8_t of_tracks = 0;
        constexpr uint8_t of_sessions = 1;

        const auto form = static_cast<uint8_t>(packet[2] & 0xF);
        const auto by_time = (packet[1] & 2) != 0;
        const auto from = packet[6];

        const auto add_entry = [&](const uint8_t track, const uint32_t block) {
            add_bytes(data, {0, mmc::data_track, track, 0});

            // Minutes, seconds and frames, of which there are 75 in a second, from the beginning of the lead-in on.
            constexpr uint32_t frames = 75;
            constexpr uint32_t seconds = 60;

            const auto frame = block + 2 * frames;

            add(data,
                by_time ? (frame / (frames * seconds) << 16) | (frame / frames % seconds << 8) | frame % frames
                        : block);
        };

        if (form > of_sessions || (form == of_tracks && from > 1 && from != mmc::lead_out))
        {
            return {.key = mmc::sense::illegal_request, .about = mmc::sense::invalid_field};
        }

        add_bytes(data, {0, 0, 1, 1});

        if (form == of_sessions || from != mmc::lead_out)
        {
            add_entry(1, 0);
        }

        if (form == of_tracks)
        {
            add_entry(mmc::lead_out, this->blocks());
        }

        set(data, 0, static_cast<uint16_t>(data.size() - 2));
        keep(data, get<uint16_t>(packet, 7));

        return {};
    }

    cd_drive::problem cd_drive::tell_disc(const packet_view packet, reply& data)
    {
        // Complete, with a last session that is complete; the first track, the number of sessions, and the first and
        // the last track of the last session; free to use.
        add_bytes(data, {0, 32, 0x0E, 1, 1, 1, 1, 0x20});
        data.resize(16);
        add(data, uint64_t{0xFFFFFFFFFFFFFFFF});
        data.resize(34);
        keep(data, get<uint16_t>(packet, 7));

        return {};
    }

    cd_drive::problem cd_drive::tell_structure(const packet_view packet, reply& data)
    {
        constexpr uint8_t physical = 0x00;
        constexpr uint8_t copyright = 0x01;
        constexpr uint32_t first_sector = 0x030000;

        const auto form = packet[7];

        if (packet[6] != 0 || (form != physical && form != copyright))
        {
            return {.key = mmc::sense::illegal_request, .about = mmc::sense::invalid_field};
        }

        data.resize(4);

        if (form == copyright)
        {
            add(data, uint32_t{0});
        }
        else
        {
            // A DVD-ROM of 120 mm with one layer that was pressed, and where its data begins and ends.
            add_bytes(data, {0x01, 0x0F, 0x01, 0x00});
            add(data, first_sector);
            add(data, first_sector + this->blocks() - 1);
            data.resize(4 + mmc::block_size);
        }

        set(data, 0, static_cast<uint16_t>(data.size() - 2));
        keep(data, get<uint16_t>(packet, 8));

        return {};
    }

    // --[ What the drive can do, and what has happened to it
    // ]-------------------------------------------------------------

    void cd_drive::add_feature(reply& data, const uint16_t feature) const
    {
        namespace features = mmc::feature;

        constexpr uint8_t current = 0x01;
        constexpr uint8_t always = 0x03;

        const auto with_medium = static_cast<uint8_t>(this->medium() ? current : 0);

        const auto put = [&](const uint8_t version, const uint8_t when, const std::initializer_list<uint8_t> more) {
            add(data, feature);
            add_bytes(data, {static_cast<uint8_t>((version << 2) | when), static_cast<uint8_t>(more.size())});
            add_bytes(data, more);
        };

        switch (feature)
        {
        case features::profiles:
            put(0, always, {mmc::profile_dvd_rom >> 8, mmc::profile_dvd_rom & 0xFF, with_medium, 0});
            break;

        case features::core:
            // On a serial ATA link, with the events of a busy drive.
            put(2, always, {0, 0, 0, 7, 1, 0, 0, 0});
            break;

        case features::morphing:
            put(1, always, {0, 0, 0, 0});
            break;

        case features::removable_medium:
            // A tray, which the drive opens, closes and locks.
            put(2, always, {0x39, 0, 0, 0});
            break;

        case features::random_readable:
            put(0, with_medium, {0, 0, mmc::block_size >> 8, 0, 0, 0x10, 1, 0});
            break;

        case features::dvd_read:
            put(1, with_medium, {0, 0, 0, 0});
            break;

        case features::power_management:
            put(0, always, {});
            break;

        default:
            put(1, always, {0, 0, 0, 0});
            break;
        }
    }

    cd_drive::problem cd_drive::tell_features(const packet_view packet, reply& data)
    {
        namespace features = mmc::feature;

        constexpr std::array all{
            features::profiles,
            features::core,
            features::morphing,
            features::removable_medium,
            features::random_readable,
            features::dvd_read,
            features::power_management,
            features::timeouts,
        };

        constexpr uint8_t only_current = 1;
        constexpr uint8_t only_one = 2;

        const auto kind = static_cast<uint8_t>(packet[1] & 3);
        const auto from = get<uint16_t>(packet, 2);

        if (kind > only_one)
        {
            return {.key = mmc::sense::illegal_request, .about = mmc::sense::invalid_field};
        }

        add(data, uint32_t{0});
        add(data, uint16_t{0});
        add(data, this->medium() ? mmc::profile_dvd_rom : uint16_t{0});

        for (const auto feature : all)
        {
            const auto needs_medium = feature == features::random_readable || feature == features::dvd_read;
            const auto is_wanted = kind == only_one ? feature == from : feature >= from;

            if (is_wanted && (kind != only_current || !needs_medium || this->medium()))
            {
                this->add_feature(data, feature);
            }
        }

        set(data, 0, static_cast<uint32_t>(data.size() - 4));
        keep(data, get<uint16_t>(packet, 7));

        return {};
    }

    cd_drive::problem cd_drive::tell_events(const packet_view packet, reply& data)
    {
        constexpr uint8_t at_once = 0x01;
        constexpr uint8_t kinds = 1 << mmc::event::of_medium;
        constexpr uint8_t no_event = 0x80;

        if ((packet[1] & at_once) == 0)
        {
            return {.key = mmc::sense::illegal_request, .about = mmc::sense::invalid_field};
        }

        if ((packet[4] & kinds) == 0)
        {
            add_bytes(data, {0, 2, no_event, kinds});
        }
        else
        {
            const auto state = static_cast<uint8_t>((this->medium() ? 2 : 0) | (this->tray_is_open_ ? 1 : 0));

            add_bytes(
                data, {0, 6, mmc::event::of_medium, kinds, std::exchange(this->event_, mmc::event::none), state, 0, 0}
            );
        }

        keep(data, get<uint16_t>(packet, 7));

        return {};
    }

    void cd_drive::add_mode_page(reply& data, const uint8_t page) const
    {
        namespace pages = mmc::mode_page;

        // 1385 thousand bytes a second for each time a DVD is faster than one that is played.
        constexpr uint16_t speed = 16 * 1385;
        constexpr uint16_t kilobytes_of_buffer = 512;

        switch (page)
        {
        case pages::error_recovery:
            add_bytes(data, {page, 6, 0, 5, 0, 0, 0, 0});
            break;

        case pages::power:
            add_bytes(data, {page, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0});
            break;

        case pages::timeouts:
            add_bytes(data, {page, 8, 0, 0, 0, 0, 0, 30, 0, 30});
            break;

        default:
            // Reads DVD-ROMs and media of more than one session; the tray, which can be opened and locked, and whether
            // it is locked.
            add_bytes(data, {page, 20, 0x08, 0, 0x40, 0, static_cast<uint8_t>(0x29 | (this->is_locked_ ? 2 : 0)), 0});

            add(data, speed);
            add(data, uint16_t{0});
            add(data, kilobytes_of_buffer);
            add(data, speed);

            data.resize(data.size() + 6);
            break;
        }
    }

    cd_drive::problem cd_drive::tell_modes(const packet_view packet, reply& data)
    {
        namespace pages = mmc::mode_page;

        constexpr std::array all{pages::error_recovery, pages::power, pages::timeouts, pages::capabilities};
        constexpr uint8_t changeable = 1;
        constexpr uint8_t saved = 3;

        const auto page = static_cast<uint8_t>(packet[2] & 0x3F);
        const auto kind = packet[2] >> 6;

        if (kind == saved)
        {
            return {.key = mmc::sense::illegal_request, .about = mmc::sense::nothing_saved};
        }

        data.resize(8);

        for (const auto own : all)
        {
            if (page == own || page == pages::all)
            {
                const auto begin = data.size();

                this->add_mode_page(data, own);

                if (kind == changeable)
                {
                    std::fill(data.begin() + static_cast<ptrdiff_t>(begin) + 2, data.end(), std::byte{});
                }
            }
        }

        if (data.size() == 8)
        {
            return {.key = mmc::sense::illegal_request, .about = mmc::sense::invalid_field};
        }

        set(data, 0, static_cast<uint16_t>(data.size() - 2));
        keep(data, get<uint16_t>(packet, 7));

        return {};
    }

    cd_drive::problem cd_drive::tell_mechanism(const packet_view packet, reply& data)
    {
        constexpr uint8_t door_is_open = 0x10;

        add_bytes(data, {0, static_cast<uint8_t>(this->tray_is_open_ ? door_is_open : 0), 0, 0, 0, 1, 0, 0});
        keep(data, get<uint16_t>(packet, 8));

        return {};
    }

    // --[ The state of a machine
    // ]----------------------------------------------------------------------------------------

    template <typename Drive>
    auto cd_drive::parts(Drive& drive)
    {
        return std::tuple_cat(
            common_parts(drive),
            std::tie(
                drive.last_problem_, drive.tray_is_open_, drive.is_locked_, drive.medium_has_changed_, drive.event_
            )
        );
    }

    void cd_drive::serialize(utils::buffer_serializer& buffer) const
    {
        uefi::archive::write(buffer, parts(*this));
    }

    void cd_drive::deserialize(utils::buffer_deserializer& buffer)
    {
        auto members = parts(*this);
        uefi::archive::read(buffer, members);
    }
}
