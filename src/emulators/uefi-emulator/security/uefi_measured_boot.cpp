#include "../uefi_internal.hpp"
#include "../tables/uefi_smbios_layout.hpp"
#include "uefi_tcg2_layout.hpp"
#include "../devices/uefi_tpm_device.hpp"

#include <authenticode.hpp>

#include <algorithm>

// What the firmware does with the machine's TPM: it starts it, measures into its PCRs what decides how the machine
// starts, and keeps the log from which the PCRs can be computed again (TCG PC Client Platform Firmware Profile 1.05).
// The order of the events is the one of section 8.2.4.

namespace sogen
{
    namespace
    {
        using uefi::append_field;
        using uefi::bytes;
        namespace tcg2 = uefi::tcg2;
        namespace event_type = tcg2::event_type;
        namespace pcr = tcg2::pcr;
        namespace names = uefi::variable_names;

        constexpr uint16_t boot_driver = 11;
        constexpr uint16_t runtime_driver = 12;

        // A command without sessions.
        tpm::bytes make_command(const uint32_t code, const tpm::view parameters)
        {
            tpm::writer command{};

            command.put(tpm::tag::no_sessions)
                .put(static_cast<uint32_t>(tpm::header_size + parameters.size()))
                .put(code);

            return command.put_bytes(parameters).data();
        }

        // One with the authorization of the entity it is about, which is an empty password.
        tpm::bytes make_command(const uint32_t code, const uint32_t handle, const tpm::view parameters)
        {
            constexpr uint32_t authorization_size = 9;

            const auto authorization = tpm::numbers(
                authorization_size, tpm::rh::password, uint16_t{0}, uint8_t{0}, uint16_t{0}
            );

            const auto size = tpm::header_size + sizeof(handle) + authorization.size() + parameters.size();
            tpm::writer command{};

            command.put(tpm::tag::sessions).put(static_cast<uint32_t>(size)).put(code).put(handle);

            return command.put_bytes(authorization).put_bytes(parameters).data();
        }

        uint32_t code_of(const tpm::view response)
        {
            constexpr auto code_at = sizeof(uint16_t) + sizeof(uint32_t);
            return tpm::reader{response.subspan(code_at)}.get<uint32_t>();
        }

        mbedtls_md_type_t digest_type(const uint16_t algorithm)
        {
            switch (algorithm)
            {
            case tpm::alg::sha1:
                return MBEDTLS_MD_SHA1;
            case tpm::alg::sha256:
                return MBEDTLS_MD_SHA256;
            default:
                return MBEDTLS_MD_SHA384;
            }
        }

        auto digest_of(const tpm::view data)
        {
            return [data](const uint16_t algorithm) {
                return tpm::digest(algorithm, {data});
            };
        }

        template <typename T>
        std::span<const uint8_t> octets_of(const T& text)
        {
            const auto raw = std::as_bytes(std::span{text});
            return {reinterpret_cast<const uint8_t*>(raw.data()), raw.size()};
        }

        void append(std::vector<uint8_t>& event, const std::span<const uint8_t> part)
        {
            event.insert(event.end(), part.begin(), part.end());
        }

        // UEFI_VARIABLE_DATA
        std::vector<uint8_t> variable_event(const uefi::variable_key& key, const bytes data)
        {
            std::vector<uint8_t> event{};
            append_field(event, key.first);
            append_field(event, uint64_t{key.second.size()});
            append_field(event, uint64_t{data.size()});

            append(event, octets_of(key.second));
            append(event, data);

            return event;
        }

        // What begins with a description in a byte's length.
        std::vector<uint8_t> described_event(const std::string_view description)
        {
            std::vector<uint8_t> event{static_cast<uint8_t>(description.size())};
            append(event, octets_of(description));

            return event;
        }

        // Where the structures of the SMBIOS have the texts that are those of one machine alone.
        struct own_text
        {
            uint8_t type{};
            size_t place{};
        };

        constexpr std::array own_texts{
            own_text{uefi::smbios::system_information::type, offsetof(uefi::smbios::system_information, serial_number)},
            own_text{uefi::smbios::baseboard::type, offsetof(uefi::smbios::baseboard, serial_number)},
            own_text{uefi::smbios::baseboard::type, offsetof(uefi::smbios::baseboard, asset_tag)},
            own_text{uefi::smbios::enclosure::type, offsetof(uefi::smbios::enclosure, serial_number)},
            own_text{uefi::smbios::enclosure::type, offsetof(uefi::smbios::enclosure, asset_tag)},
            own_text{uefi::smbios::processor::type, offsetof(uefi::smbios::processor, serial_number)},
            own_text{uefi::smbios::processor::type, offsetof(uefi::smbios::processor, asset_tag)},
            own_text{uefi::smbios::memory_device::type, offsetof(uefi::smbios::memory_device, serial_number)},
            own_text{uefi::smbios::memory_device::type, offsetof(uefi::smbios::memory_device, asset_tag)},
        };

        void blank_text(const std::span<uint8_t> texts, const size_t number)
        {
            auto text = texts.begin();

            for (size_t i = 1; i < number && text != texts.end(); ++i)
            {
                text = std::find(text, texts.end(), uint8_t{0});
                text += text != texts.end() ? 1 : 0;
            }

            std::fill(text, number != 0 ? std::find(text, texts.end(), uint8_t{0}) : text, uint8_t{' '});
        }

        // Serial numbers and the like are not measured: PCR 1 is the same for all machines of a kind (3.3.4.2).
        void blank_own_texts(std::vector<uint8_t>& structures)
        {
            using uefi::smbios::system_information;

            constexpr std::array<uint8_t, 2> end_of_texts{};

            for (std::span rest{structures}; rest.size() >= sizeof(uefi::smbios::header);)
            {
                const size_t length = rest[offsetof(uefi::smbios::header, length)];

                if (length < sizeof(uefi::smbios::header) || length > rest.size())
                {
                    return;
                }

                const auto structure = rest.first(length);
                const auto end = std::ranges::search(rest.subspan(length), end_of_texts);
                const auto texts = std::span<uint8_t>{rest.begin() + static_cast<ptrdiff_t>(length), end.end()};

                for (const auto& [type, place] : own_texts)
                {
                    if (type == structure[0] && place < length)
                    {
                        blank_text(texts, structure[place]);
                    }
                }

                if (structure[0] == system_information::type && length >= sizeof(system_information))
                {
                    std::ranges::fill(
                        structure.subspan(
                            offsetof(system_information, identifier), sizeof(system_information::identifier)
                        ),
                        uint8_t{0}
                    );
                }

                rest = rest.subspan(length + texts.size());
            }
        }

        // Whether a device path leads through a partition of a GUID partition table.
        bool leads_through(const std::span<const std::byte> path, const uefi::partition& partition)
        {
            constexpr size_t signature = 24;
            constexpr size_t signature_type = 41;
            constexpr size_t node_size = 42;
            constexpr std::byte is_guid{2};

            std::array<std::byte, sizeof(partition.id)> id{};
            std::memcpy(id.data(), &partition.id, id.size());

            for (auto rest = path; rest.size() >= 4;)
            {
                const auto length = std::to_integer<size_t>(rest[2]) | (std::to_integer<size_t>(rest[3]) << 8);

                if (length < 4 || length > rest.size())
                {
                    return false;
                }

                if (rest[0] == std::byte{uefi::device_path::type_media}
                    && rest[1] == std::byte{uefi::device_path::subtype_hard_drive} && length >= node_size
                    && rest[signature_type] == is_guid && std::ranges::equal(rest.subspan(signature, id.size()), id))
                {
                    return true;
                }

                rest = rest.subspan(length);
            }

            return false;
        }
    }

    // --[ The start of the TPM ]--------------------------------------------------------------------------------------

    void uefi_emulator::impl::begin_measured_boot()
    {
        this->start_tpm();
        this->begin_measurement_logs();
        this->measure_firmware();
    }

    void uefi_emulator::impl::start_tpm()
    {
        const auto start = [this] {
            this->tpm->execute(make_command(tpm::cc::startup, tpm::numbers(tpm::startup_clear)));
            this->tpm->execute(make_command(tpm::cc::self_test, tpm::numbers(uint8_t{0})));
        };

        start();

        // The banks a program has asked for before this start. The TPM changes them when its power goes and comes.
        const uefi::variable_key wish{tcg2::own_variables, std::u16string{tcg2::wanted_banks}};

        if (const auto found = this->variables.find(wish); found != this->variables.end())
        {
            const auto banks = uefi::read_field<uint32_t>(octets_of(found->second.data), 0);

            this->variable_rules.write(wish, found->second.attributes, {}, false);
            this->measurements.answer_to_wish = this->allocate_banks(banks);
            this->shut_tpm_down();
            this->tpm->turn_off_and_on();
            start();
        }

        // Nobody but the firmware has a say in the name of the platform from here on (3.3.4 of the profile).
        constexpr uint16_t secret_size = 32;

        const auto random = this->tpm->execute(make_command(tpm::cc::get_random, tpm::numbers(secret_size)));
        const auto secret = tpm::view{random}.subspan(tpm::header_size);

        this->tpm->execute(make_command(tpm::cc::hierarchy_change_auth, tpm::rh::platform, secret));
    }

    uint32_t uefi_emulator::impl::allocate_banks(const uint32_t banks)
    {
        constexpr uint8_t selection_size = pcr::count / 8;
        tpm::writer selections{};

        selections.put(static_cast<uint32_t>(tpm::hash_algorithms.size()));

        for (size_t i = 0; i < tpm::hash_algorithms.size(); ++i)
        {
            const tpm::bytes pcrs(selection_size, (banks >> i & 1) != 0 ? uint8_t{0xFF} : uint8_t{0});
            selections.put(tpm::hash_algorithms.at(i)).put(selection_size).put_bytes(pcrs);
        }

        return code_of(this->tpm->execute(make_command(tpm::cc::pcr_allocate, tpm::rh::platform, selections.data())));
    }

    void uefi_emulator::impl::shut_tpm_down()
    {
        if (this->tpm != nullptr && !this->exited_boot_services)
        {
            this->tpm->execute(make_command(tpm::cc::shutdown, tpm::numbers(tpm::startup_clear)));
        }
    }

    uint32_t uefi_emulator::impl::active_banks() const
    {
        uint32_t banks{};
        const auto& allocation = this->tpm->chip().kept.allocation;

        for (size_t i = 0; i < allocation.size(); ++i)
        {
            banks |= allocation.at(i) != 0 ? 1U << i : 0;
        }

        return banks;
    }

    // --[ The logs ]--------------------------------------------------------------------------------------------------

    void uefi_emulator::impl::reserve_measurement_logs()
    {
        const auto reserve = [this](const uint32_t size, const uefi::memory_type type) {
            return uefi::measurement_log{.address = this->allocate_pages(type, size / uefi::page_size), .room = size};
        };

        // A system reads the first of them by the address in the table TPM2, and the last one by its own table.
        this->measurements.log = reserve(tcg2::log_size, uefi::acpi_memory_nvs);
        this->measurements.sha1_log = reserve(tcg2::log_size, uefi::boot_services_data);
        this->measurements.final_events = reserve(tcg2::final_events_size, uefi::acpi_memory_nvs);

        this->tpm->set_log(this->measurements.log.address, this->measurements.log.room);
    }

    bool uefi_emulator::impl::add_to_log(uefi::measurement_log& target, const uefi::bytes event)
    {
        target.is_full = target.is_full || target.room - target.used < event.size();

        if (target.is_full)
        {
            return false;
        }

        const auto own = this->write_as_firmware();

        this->write_memory(target.address + target.used, event.data(), event.size());
        target.last = target.used;
        target.used += static_cast<uint32_t>(event.size());

        return true;
    }

    // The first event has the form of the old log, with zeros for its digest.
    void uefi_emulator::impl::begin_measurement_logs()
    {
        namespace header = tcg2::log_header;

        const auto banks = this->active_banks();
        std::vector<uint8_t> description{};

        append(description, octets_of(header::signature));
        append_field(description, header::is_client);
        append(description, std::array{header::minor, header::major, header::revision, header::numbers_have_64_bits});
        append_field(description, static_cast<uint32_t>(std::popcount(banks)));

        for (size_t i = 0; i < tpm::hash_algorithms.size(); ++i)
        {
            if ((banks >> i & 1) != 0)
            {
                const auto algorithm = tpm::hash_algorithms.at(i);
                append_field(description, algorithm);
                append_field(description, static_cast<uint16_t>(tpm::digest_size(algorithm)));
            }
        }

        constexpr uint8_t vendor_information_size = 0;

        append_field(description, vendor_information_size);

        std::vector<uint8_t> event{};
        append_field(event, pcr::firmware);
        append_field(event, event_type::no_action);
        event.resize(event.size() + tpm::digest_size(tpm::alg::sha1));
        append_field(event, static_cast<uint32_t>(description.size()));
        append(event, description);
        this->add_to_log(this->measurements.log, event);

        auto& table = this->measurements.final_events;
        this->write<uint64_t>(table.address + tcg2::final_events::version, tcg2::final_events::current_version);
        this->write<uint64_t>(table.address + tcg2::final_events::count, 0);
        table.used = tcg2::final_events::events;
        this->set_configuration_table(uefi::guids::tcg2_final_events_table, table.address);
    }

    uefi_emulator::impl::measured_digests uefi_emulator::impl::digests_of(const digest_maker& make) const
    {
        measured_digests digests{};

        for (size_t i = 0; i < tpm::hash_algorithms.size(); ++i)
        {
            if ((this->active_banks() >> i & 1) != 0)
            {
                const auto algorithm = tpm::hash_algorithms.at(i);
                digests.emplace_back(algorithm, make(algorithm));
            }
        }

        return digests;
    }

    bool uefi_emulator::impl::extend_pcr(const uint32_t pcr, const measured_digests& digests)
    {
        tpm::writer values{};
        values.put(static_cast<uint32_t>(digests.size()));

        for (const auto& [algorithm, digest] : digests)
        {
            values.put(algorithm).put_bytes(digest);
        }

        return code_of(this->tpm->execute(make_command(tpm::cc::pcr_extend, pcr, values.data()))) == tpm::rc::success;
    }

    bool uefi_emulator::impl::log_measurement(
        const uint32_t pcr,
        const uint32_t type,
        const measured_digests& digests,
        const uefi::bytes event
    )
    {
        auto& state = this->measurements;
        std::vector<uint8_t> entry{};

        append_field(entry, pcr);
        append_field(entry, type);
        append_field(entry, static_cast<uint32_t>(digests.size()));

        for (const auto& [algorithm, digest] : digests)
        {
            append_field(entry, algorithm);
            append(entry, digest);
        }

        append_field(entry, static_cast<uint32_t>(event.size()));
        append(entry, event);

        const auto has_room = this->add_to_log(state.log, entry);

        if (state.was_read && this->add_to_log(state.final_events, entry))
        {
            const auto own = this->write_as_firmware();

            this->write<uint64_t>(state.final_events.address + tcg2::final_events::count, ++state.final_count);
        }

        if (!digests.empty() && digests.front().first == tpm::alg::sha1)
        {
            std::vector<uint8_t> old_entry{};
            append_field(old_entry, pcr);
            append_field(old_entry, type);
            append(old_entry, digests.front().second);
            append_field(old_entry, static_cast<uint32_t>(event.size()));
            append(old_entry, event);
            this->add_to_log(state.sha1_log, old_entry);
        }

        return has_room;
    }

    std::optional<uefi_emulator::impl::measured_digests> uefi_emulator::impl::digests_of_image(
        const uefi::bytes file
    ) const
    {
        const auto layout = code_signing::lay_out(file);

        if (!layout)
        {
            return std::nullopt;
        }

        return this->digests_of([&](const uint16_t algorithm) {
            return code_signing::image_digest(file, *layout, digest_type(algorithm));
        });
    }

    void uefi_emulator::impl::measure(
        const uint32_t pcr,
        const uint32_t type,
        const measured_digests& digests,
        const uefi::bytes event
    )
    {
        if (this->extend_pcr(pcr, digests))
        {
            this->log_measurement(pcr, type, digests, event);
        }
    }

    // --[ What is measured ]------------------------------------------------------------------------------------------

    void uefi_emulator::impl::measure_event(const uint32_t pcr, const uint32_t type, const uefi::bytes event)
    {
        this->measure(pcr, type, this->digests_of(digest_of(event)), event);
    }

    void uefi_emulator::impl::measure_variable(const uint32_t pcr, const uint32_t type, const variable_key& key)
    {
        const auto found = this->variables.find(key);

        this->measure_event(
            pcr, type, variable_event(key, found != this->variables.end() ? octets_of(found->second.data) : bytes{})
        );
    }

    void uefi_emulator::impl::measure_action(const uint32_t pcr, const std::string_view action)
    {
        if (this->tpm != nullptr)
        {
            this->measure_event(pcr, event_type::action, octets_of(action));
        }
    }

    void uefi_emulator::impl::measure_separator(const uint32_t pcr)
    {
        constexpr std::array<uint8_t, sizeof(uint32_t)> no_error{};

        this->measure_event(pcr, event_type::separator, no_error);
    }

    void uefi_emulator::impl::measure_firmware()
    {
        constexpr std::u16string_view version{u"1.0\0", 4};

        this->measure_event(pcr::firmware, event_type::firmware_version, octets_of(version));

        for (const auto& [name, area] :
             {std::pair{"boot services", this->boot_stubs}, std::pair{"runtime services", this->runtime_stubs}})
        {
            const auto size = area.end - area.begin;
            std::vector<uint8_t> code(static_cast<size_t>(size));

            this->read_memory(area.begin, code.data(), code.size());

            auto event = described_event(name);
            append_field(event, area.begin);
            append_field(event, size);
            this->measure(pcr::firmware, event_type::firmware_code, this->digests_of(digest_of(code)), event);
        }

        this->measure_secure_boot();
    }

    void uefi_emulator::impl::measure_secure_boot()
    {
        const auto measure = [this](const uint32_t pcr, const uefi::guid& vendor, const std::u16string_view name) {
            this->measure_variable(pcr, event_type::driver_configuration, {vendor, std::u16string{name}});
        };

        for (const auto name : {names::secure_boot, names::platform_key, names::key_exchange_key})
        {
            measure(pcr::secure_boot, uefi::guids::global_variable, name);
        }

        for (const auto name : {names::authorized, names::forbidden})
        {
            measure(pcr::secure_boot, uefi::guids::image_security_database, name);
        }

        for (const auto name : {names::time_stamps, names::recovery})
        {
            if (!this->variable_rules.database(name).empty())
            {
                measure(pcr::secure_boot, uefi::guids::image_security_database, name);
            }
        }

        const auto is_deployed = this->variable_rules.mode() == uefi::secure_boot_mode::deployed;

        for (const auto name : {names::audit_mode, names::deployed_mode})
        {
            measure(is_deployed ? pcr::configuration : pcr::secure_boot, uefi::guids::global_variable, name);
        }

        // What authorizes an image comes behind this one.
        this->measure_separator(pcr::secure_boot);
    }

    // A variable of secure boot that a program has changed counts for the images from then on.
    void uefi_emulator::impl::measure_change_of(const variable_key& key)
    {
        constexpr std::array databases{names::authorized, names::forbidden, names::time_stamps, names::recovery};
        constexpr std::array keys{names::platform_key, names::key_exchange_key};
        constexpr std::array modes{names::audit_mode, names::deployed_mode};

        const auto is_one_of = [&key](const uefi::guid& vendor, const auto& policy) {
            return key.first == vendor && std::ranges::find(policy, key.second) != policy.end();
        };

        const auto is_mode = is_one_of(uefi::guids::global_variable, modes);

        if (this->tpm == nullptr || this->exited_boot_services
            || (!is_mode && !is_one_of(uefi::guids::global_variable, keys)
                && !is_one_of(uefi::guids::image_security_database, databases)))
        {
            return;
        }

        const auto is_deployed = this->variable_rules.mode() == uefi::secure_boot_mode::deployed;

        this->measure_variable(
            is_mode && is_deployed ? pcr::configuration : pcr::secure_boot, event_type::driver_configuration, key
        );
    }

    void uefi_emulator::impl::measure_authority(const uefi::bytes signature)
    {
        auto& seen = this->measurements.authorities;
        std::vector<uint8_t> entry{signature.begin(), signature.end()};

        if (this->tpm == nullptr || this->exited_boot_services || std::ranges::find(seen, entry) != seen.end())
        {
            return;
        }

        this->measure_event(
            pcr::secure_boot,
            event_type::authority,
            variable_event({uefi::guids::image_security_database, std::u16string{names::authorized}}, signature)
        );

        seen.push_back(std::move(entry));
    }

    void uefi_emulator::impl::measure_boot_attempt()
    {
        if (this->tpm == nullptr)
        {
            return;
        }

        if (this->measurements.boot_attempts++ != 0)
        {
            this->measure_action(pcr::boot_manager, tcg2::actions::option_is_over);
            this->measure_action(pcr::boot_manager, tcg2::actions::starts_option);

            return;
        }

        this->measure_machine_description();
        this->measure_boot_options();
        this->measure_action(pcr::boot_manager, tcg2::actions::starts_option);

        for (uint32_t pcr = 0; pcr < pcr::secure_boot; ++pcr)
        {
            this->measure_separator(pcr);
        }
    }

    void uefi_emulator::impl::measure_machine_description()
    {
        const auto place = this->configuration_table(uefi::guids::smbios3_table);
        uefi::smbios::entry_point_64 entry{};

        if (place == 0 || !this->try_read_memory(place, &entry, sizeof(entry)))
        {
            return;
        }

        auto structures = read_octets(*this, entry.table, entry.greatest_table_size);

        if (!structures)
        {
            return;
        }

        blank_own_texts(*structures);

        auto event = described_event("SmbiosTable");
        append_field(event, uint64_t{1});
        append_field(event, uefi::guids::smbios3_table);
        append_field(event, place);

        this->measure(
            pcr::configuration, event_type::handed_over_tables, this->digests_of(digest_of(*structures)), event
        );
    }

    // The table of the partitions the first image comes from (UEFI_GPT_DATA): its header, and the entries that are
    // used.
    void uefi_emulator::impl::measure_partition_table(const uint64_t device)
    {
        const auto path = this->find_protocol(device, uefi::guids::device_path);

        if (this->measurements.has_partition_table || !path)
        {
            return;
        }

        constexpr size_t header_size = 92;
        constexpr size_t sector_size = 512;

        const auto nodes = this->read_device_path(*path);
        const auto& partitions = this->disk->partitions();

        const auto is_own = [&](const uefi::partition& candidate) {
            return candidate.kind == uefi::partition::table::gpt && leads_through(nodes, candidate);
        };

        std::array<std::byte, sector_size> sector{};

        if (std::ranges::none_of(partitions, is_own) || !this->disk->read(1, sector))
        {
            return;
        }

        std::vector<uint8_t> event{};
        append(event, octets_of(sector).first(header_size));
        append_field(event, uint64_t{partitions.size()});

        for (const auto& used : partitions)
        {
            append(event, octets_of(used.entry));
        }

        this->measure_event(pcr::boot_data, event_type::partition_table, event);
        this->measurements.has_partition_table = true;
    }

    // UEFI_IMAGE_LOAD_EVENT, with the digest that a signature of the image has.
    void uefi_emulator::impl::measure_image(
        const std::span<const std::byte> data,
        const uint64_t handle,
        const uint64_t device
    )
    {
        if (this->tpm == nullptr || this->exited_boot_services)
        {
            return;
        }

        this->measure_partition_table(device);

        const auto& loaded = *this->find_image(handle);
        const auto file = octets_of(data);

        constexpr size_t headers = 0x3C;
        constexpr size_t image_base = 24 + 24;

        const auto link_address = uefi::read_field<uint64_t>(
            file, uefi::read_field<uint32_t>(file, headers) + image_base
        );

        auto path = this->read_device_path(loaded.paths[0]);

        const std::array end_of_path{
            std::byte{uefi::device_path::type_end},
            std::byte{uefi::device_path::subtype_end_entire},
            std::byte{4},
            std::byte{0},
        };

        path.insert(path.end(), end_of_path.begin(), end_of_path.end());

        std::vector<uint8_t> event{};
        append_field(event, loaded.base);
        append_field(event, loaded.size);
        append_field(event, link_address);
        append_field(event, uint64_t{path.size()});

        append(event, octets_of(path));

        const auto digests = this->digests_of_image(file).value_or(this->digests_of(digest_of(file)));

        if (loaded.subsystem == boot_driver || loaded.subsystem == runtime_driver)
        {
            this->measure(
                pcr::drivers,
                loaded.subsystem == boot_driver ? event_type::boot_driver : event_type::runtime_driver,
                digests,
                event
            );

            return;
        }

        this->measure(pcr::boot_manager, event_type::boot_application, digests, event);
    }
}
