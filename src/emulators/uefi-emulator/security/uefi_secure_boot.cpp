#include "../uefi_internal.hpp"
#include "../state/uefi_fingerprint.hpp"
#include "uefi_image_verification.hpp"
#include "uefi_key_directory.hpp"

#include <algorithm>
#include <bit>

// Secure boot in the machine: the keys it starts with, and the images it lets start (UEFI 2.10, chapter 32).

namespace sogen
{
    namespace
    {
        namespace names = uefi::variable_names;

        std::vector<uefi::signature> signatures_of(const uefi::bytes database)
        {
            return uefi::read_signatures(database).value_or(std::vector<uefi::signature>{});
        }

        // EFI_IMAGE_EXECUTION_INFO
        std::vector<std::byte> make_record(
            const uint32_t action,
            const uefi_emulator::impl::image_origin& origin,
            const uefi::bytes signatures
        )
        {
            namespace layout = uefi::image_execution;

            constexpr std::array<uint8_t, 4> end_of_path{
                uefi::device_path::type_end,
                uefi::device_path::subtype_end_entire,
                4,
                0,
            };

            std::vector<std::byte> record(layout::name);

            const auto put = [&record](const std::span<const std::byte> part) {
                record.insert(record.end(), part.begin(), part.end());
            };

            const auto name = uefi_emulator::impl::file_of(origin);
            put(std::as_bytes(std::span{name.c_str(), name.size() + 1}));

            if (origin.path)
            {
                put(*origin.path);
            }

            put(std::as_bytes(std::span{end_of_path}));
            put(std::as_bytes(signatures));

            const auto size = static_cast<uint32_t>(record.size());

            std::memcpy(record.data() + layout::action, &action, sizeof(action));
            std::memcpy(record.data() + layout::info_size, &size, sizeof(size));

            return record;
        }
    }

    void uefi_emulator::impl::set_up_secure_boot()
    {
        const auto& directory = this->settings.secure_boot_keys;

        const auto makers = directory.empty() ? decltype(uefi::read_key_directory({})){}
                                              : uefi::read_key_directory(directory);

        const auto provisioned = this->variable_rules.is_provisioned();
        uefi::fingerprint keys{};

        for (const auto& [name, database] : makers)
        {
            keys.add(std::as_bytes(std::span{name}));
            keys.add(database.size());
            keys.add(std::as_bytes(std::span{database}));

            if (!this->variable_rules.set_default(name, database)
                || (!provisioned && !this->variable_rules.enrol(name, database)))
            {
                throw std::runtime_error(
                    "The variables have no room for the " + std::to_string(database.size())
                    + " bytes of signatures for " + uefi::to_utf8(name)
                );
            }

            this->log.info(
                "UEFI: secure boot has %zu signatures %s %s\n",
                signatures_of(database).size(),
                provisioned ? "as the default of" : "in",
                uefi::to_utf8(name).c_str()
            );
        }

        this->keys_fingerprint = makers.empty() ? 0 : keys.value();

        this->variable_rules.start();

        if (this->settings.secure_boot && !this->variable_rules.enforces())
        {
            if (this->variable_rules.mode() == uefi::secure_boot_mode::audit)
            {
                throw std::runtime_error(
                    "Secure boot cannot be on: the file of the variables has the machine in audit mode"
                );
            }

            if (!directory.empty() || this->variable_rules.is_provisioned())
            {
                throw std::runtime_error("Secure boot cannot be on without a platform key (PK) among the keys");
            }

            this->variable_rules.only_report();
            this->log.info("UEFI: secure boot is reported as on; there are no keys, and no image is verified\n");
        }

        if (this->verifies_images() && !this->publish_image_records())
        {
            throw std::runtime_error("The firmware has no memory left");
        }
    }

    bool uefi_emulator::impl::verifies_images() const
    {
        return this->variable_rules.enforces() || this->variable_rules.mode() == uefi::secure_boot_mode::audit;
    }

    uefi::status uefi_emulator::impl::authorize_image(const std::span<const std::byte> data, const image_origin& origin)
    {
        if (!this->verifies_images())
        {
            return uefi::success;
        }

        using kind = uefi::image_verdict::kind;

        const auto verdict = uefi::verify_image(
            {reinterpret_cast<const uint8_t*>(data.data()), data.size()},
            {
                .authorized = signatures_of(this->variable_rules.database(names::authorized)),
                .forbidden = signatures_of(this->variable_rules.database(names::forbidden)),
                .time_stamps = signatures_of(this->variable_rules.database(names::time_stamps)),
            }
        );

        const auto file = file_of(origin);
        const auto name = file.empty() ? std::string{"an image from memory"} : uefi::to_utf8(file);

        switch (verdict.result)
        {
        case kind::authorized:
            this->log.info("UEFI: %s is authorized by %s in db\n", name.c_str(), verdict.reason.c_str());
            break;

        case kind::unknown:
            this->log.info("UEFI: nothing in db authorizes %s\n", name.c_str());
            break;

        case kind::forbidden:
            this->log.info("UEFI: %s is forbidden by %s in dbx\n", name.c_str(), verdict.reason.c_str());
            break;

        case kind::damaged:
            this->log.info("UEFI: %s is no image, or its certificate table does not hold together\n", name.c_str());
            break;
        }

        if (!this->variable_rules.enforces())
        {
            std::vector<std::vector<std::byte>> records{};

            for (const auto& finding : verdict.findings)
            {
                records.push_back(
                    make_record(finding.action | uefi::image_execution::initialized, origin, finding.list)
                );
            }

            return records.empty() || this->add_image_records(std::move(records)) ? uefi::success
                                                                                  : uefi::out_of_resources;
        }

        if (verdict.result == kind::authorized)
        {
            this->measure_authority(verdict.authority);
            return uefi::success;
        }

        // Whoever has a say later finds in the table what was not started (32.4.2). An image that nobody forbids stays
        // loaded, for whom that is of use, and cannot be started; the others are not let in.
        const auto recorded = this->add_image_records({make_record(verdict.action, origin, verdict.list)});

        if (verdict.result != kind::unknown)
        {
            return uefi::access_denied;
        }

        return recorded ? uefi::security_violation : uefi::out_of_resources;
    }

    bool uefi_emulator::impl::add_image_records(std::vector<std::vector<std::byte>> records)
    {
        const auto published = this->image_records.size();

        std::ranges::move(records, std::back_inserter(this->image_records));

        if (!this->publish_image_records())
        {
            this->image_records.resize(published);
            return false;
        }

        return true;
    }

    bool uefi_emulator::impl::publish_image_records()
    {
        namespace layout = uefi::image_execution;

        uint64_t size = layout::table_size;

        for (const auto& record : this->image_records)
        {
            size += record.size();
        }

        // The pool hands a place that was given back only to who asks for as much. Tables that each have a size of
        // their own would leave as many places behind, in memory a system does not get back.
        const auto table = this->try_allocate_firmware(std::bit_ceil(size), uefi::runtime_services_data);

        if (table == 0)
        {
            return false;
        }

        this->write<uint64_t>(table + layout::number_of_images, this->image_records.size());

        auto at = table + layout::table_size;

        for (const auto& record : this->image_records)
        {
            this->emu.write_memory(at, record.data(), record.size());
            at += record.size();
        }

        if (!this->set_configuration_table(uefi::guids::image_security_database, table))
        {
            this->free_pool(table);
            return false;
        }

        if (this->image_record_table != 0)
        {
            this->free_pool(this->image_record_table);
        }

        this->image_record_table = table;

        return true;
    }
}
