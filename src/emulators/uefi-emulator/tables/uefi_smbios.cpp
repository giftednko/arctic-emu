#include "../uefi_internal.hpp"
#include "uefi_acpi.hpp"
#include "uefi_smbios_layout.hpp"

#include <algorithm>
#include <bit>
#include <initializer_list>

// What the machine is made of, for whoever asks the firmware and not the hardware: the tables of the System Management
// BIOS.
namespace sogen
{
    namespace
    {
        namespace smbios = uefi::smbios;

        // The structures one behind the other, each with its texts.
        class structure_table
        {
          public:
            template <typename Structure>
            uint16_t add(Structure structure, const std::initializer_list<std::string_view> texts)
            {
                const auto handle = this->count_++;
                structure.head = {.type = Structure::type, .length = sizeof(structure), .handle = handle};

                const auto start = this->bytes_.size();
                const auto raw = std::bit_cast<std::array<uint8_t, sizeof(structure)>>(structure);

                this->bytes_.insert(this->bytes_.end(), raw.begin(), raw.end());

                for (const auto text : texts)
                {
                    this->bytes_.insert(this->bytes_.end(), text.begin(), text.end());
                    this->bytes_.push_back(0);
                }

                // An empty text ends the texts, and a structure without any has two zeros all the same.
                this->bytes_.insert(this->bytes_.end(), texts.size() == 0 ? 2 : 1, 0);
                this->greatest_ = std::max(this->greatest_, this->bytes_.size() - start);

                return handle;
            }

            const std::vector<uint8_t>& bytes() const
            {
                return this->bytes_;
            }

            uint16_t count() const
            {
                return this->count_;
            }

            uint16_t greatest() const
            {
                return static_cast<uint16_t>(this->greatest_);
            }

          private:
            std::vector<uint8_t> bytes_{};
            size_t greatest_{};
            uint16_t count_{};
        };

        std::string text_of(const std::initializer_list<uint32_t> registers)
        {
            std::string text{};

            for (const auto value : registers)
            {
                const auto letters = std::bit_cast<std::array<char, sizeof(value)>>(value);
                text.append(letters.begin(), letters.end());
            }

            return text;
        }

        // The specification has a number for each associativity (7.8.5).
        uint8_t associativity_of(const uint32_t ways)
        {
            using number = std::pair<uint32_t, uint8_t>;

            constexpr std::array known{
                number{1U, uint8_t{3}},
                number{2U, uint8_t{4}},
                number{4U, uint8_t{5}},
                number{8U, uint8_t{7}},
                number{12U, uint8_t{9}},
                number{16U, uint8_t{8}},
                number{20U, uint8_t{14}},
                number{24U, uint8_t{10}},
                number{32U, uint8_t{11}},
                number{48U, uint8_t{12}},
                number{64U, uint8_t{13}},
            };

            const auto found = std::ranges::find(known, ways, &number::first);

            return found != known.end() ? found->second : smbios::cache::unknown_associativity;
        }
    }

    uefi_emulator::impl::processor_answer uefi_emulator::impl::ask_processor(
        const uint64_t scratch,
        const uint32_t leaf,
        const uint32_t subleaf
    )
    {
        constexpr std::array<uint8_t, 2> cpuid{0x0F, 0xA2};

        constexpr std::array used{
            x86_register::rip,
            x86_register::rax,
            x86_register::rbx,
            x86_register::rcx,
            x86_register::rdx,
        };

        std::array<uint64_t, used.size()> before{};

        std::ranges::transform(used, before.begin(), [this](const x86_register name) {
            return this->emu.reg<uint64_t>(name);
        });

        this->emu.write_memory(scratch, cpuid.data(), cpuid.size());
        this->emu.reg<uint64_t>(x86_register::rip, scratch);
        this->emu.reg<uint64_t>(x86_register::rax, leaf);
        this->emu.reg<uint64_t>(x86_register::rcx, subleaf);
        this->emu.start(1);

        const processor_answer answer{
            .eax = this->emu.reg<uint32_t>(x86_register::eax),
            .ebx = this->emu.reg<uint32_t>(x86_register::ebx),
            .ecx = this->emu.reg<uint32_t>(x86_register::ecx),
            .edx = this->emu.reg<uint32_t>(x86_register::edx),
        };

        for (size_t i = 0; i < used.size(); ++i)
        {
            this->emu.reg<uint64_t>(used[i], before[i]);
        }

        return answer;
    }

    void uefi_emulator::impl::build_machine_description()
    {
        constexpr std::string_view maker = "Arctic";
        constexpr uint64_t kibibyte = 0x400;
        constexpr uint64_t mebibyte = 0x100000;

        const auto place = this->allocate_pages(uefi::runtime_services_data, 1);

        const auto ask = [&](const uint32_t leaf, const uint32_t subleaf = 0) {
            return this->ask_processor(place, leaf, subleaf);
        };

        structure_table table{};

        table.add(
            smbios::firmware_information{
                .vendor = 1,
                .version = 2,
                .release_date = 3,
                .rom_size = 0x7F,
                .characteristics = smbios::firmware_information::has_pci
                    | smbios::firmware_information::selects_boot_device,
                .more_characteristics =
                    {
                        smbios::firmware_information::has_acpi,
                        smbios::firmware_information::has_uefi | smbios::firmware_information::is_virtual_machine,
                    },
                .major_release = 1,
                .controller_major_release = 0xFF,
                .controller_minor_release = 0xFF,
            },
            {maker, "1.0", "12/22/2026"}
        );

        table.add(
            smbios::system_information{
                .manufacturer = 1,
                .product = 2,
                .version = 3,
                .serial_number = 4,
                .identifier = smbios::machine_identifier,
                .wake_up_type = smbios::system_information::power_switch,
                .family = 5,
            },
            {maker, "Emulated PC", "1.0", "1", "Emulated PC"}
        );

        constexpr uint16_t enclosure_after_board = 3;

        table.add(
            smbios::baseboard{
                .manufacturer = 1,
                .product = 2,
                .version = 3,
                .serial_number = 4,
                .features = smbios::baseboard::is_motherboard,
                .enclosure = enclosure_after_board,
                .board_type = smbios::baseboard::motherboard,
            },
            {maker, "Emulated board", "1.0", "1"}
        );

        table.add(
            smbios::enclosure{
                .manufacturer = 1,
                .enclosure_type = smbios::enclosure::desktop,
                .version = 2,
                .serial_number = 3,
                .boot_state = smbios::enclosure::safe,
                .power_supply_state = smbios::enclosure::safe,
                .thermal_state = smbios::enclosure::safe,
                .security_status = smbios::enclosure::no_security,
                .power_cords = 1,
            },
            {maker, "1.0", "1"}
        );

        // Leaf 4 of an Intel processor has its caches one behind the other, and leaf 8000_001Dh of an AMD one in the
        // same form.
        const auto vendor = ask(0);
        const auto maker_of_processor = text_of({vendor.ebx, vendor.edx, vendor.ecx});
        const auto cache_leaf = maker_of_processor == "AuthenticAMD" ? 0x8000001D : 4U;
        std::array<uint16_t, 3> caches{smbios::no_handle, smbios::no_handle, smbios::no_handle};

        constexpr uint32_t most_caches = 8;
        constexpr uint32_t is_fully_associative = 1U << 9;

        for (uint32_t i = 0; i < most_caches; ++i)
        {
            const auto cache = ask(cache_leaf, i);
            const auto kind = cache.eax & 0x1F;
            const auto level = cache.eax >> 5 & 7;

            if (kind == 0)
            {
                break;
            }

            // The kinds are data, instructions and both; the first cache of a level stands for it.
            constexpr std::array<uint8_t, 4> kinds{0, 4, 3, smbios::cache::unified};

            if (level == 0 || level > caches.size() || kind >= kinds.size())
            {
                continue;
            }

            const auto ways = (cache.ebx >> 22) + 1;
            const auto partitions = (cache.ebx >> 12 & 0x3FF) + 1;
            const auto line = (cache.ebx & 0xFFF) + 1;

            const auto size = static_cast<uint32_t>(
                uint64_t{ways} * partitions * line * (uint64_t{cache.ecx} + 1) / kibibyte
            );

            // A size of more than 15 bits is in units of 64 KiB.
            const auto short_size = static_cast<uint16_t>(size < 0x8000 ? size : 0x8000 | size / 64);

            const auto handle = table.add(
                smbios::cache{
                    .socket = 1,
                    .configuration = static_cast<uint16_t>(
                        (level - 1) | uint32_t{smbios::cache::is_enabled} | uint32_t{smbios::cache::writes_back}
                    ),
                    .greatest_size = short_size,
                    .size = short_size,
                    .possible_memory = smbios::cache::unknown_memory,
                    .memory = smbios::cache::unknown_memory,
                    .error_correction = smbios::cache::unknown_correction,
                    .kind = kinds[kind],
                    .associativity = (cache.eax & is_fully_associative) != 0 ? smbios::cache::fully_associative
                                                                             : associativity_of(ways),
                    .greatest_size_2 = size,
                    .size_2 = size,
                },
                {"L" + std::to_string(level) + " cache"}
            );

            if (caches[level - 1] == smbios::no_handle)
            {
                caches[level - 1] = handle;
            }
        }

        std::string name{};

        for (uint32_t leaf = 0x80000002; leaf <= 0x80000004; ++leaf)
        {
            const auto part = ask(leaf);
            name += text_of({part.eax, part.ebx, part.ecx, part.edx});
        }

        name.resize(std::min(name.find('\0'), name.size()));

        const auto identity = ask(1);
        const auto extended = ask(0x80000001);

        constexpr uint32_t vmx = 1U << 5;
        constexpr uint32_t svm = 1U << 2;

        const auto is_intel = cache_leaf == 4;
        const auto runs_guests = is_intel ? (identity.ecx & vmx) != 0 : (extended.ecx & svm) != 0;

        constexpr auto megahertz = static_cast<uint16_t>(uefi::timestamp_ticks_per_nanosecond * 1000);

        table.add(
            smbios::processor{
                .socket = 1,
                .processor_type = smbios::processor::central_processor,
                .family = smbios::processor::unknown_family,
                .manufacturer = 2,
                .identifier = {identity.eax, identity.edx},
                .version = 3,
                .bus_megahertz = 100,
                .greatest_megahertz = megahertz,
                .megahertz = megahertz,
                .status = smbios::processor::populated_and_enabled,
                .upgrade = smbios::processor::no_upgrade,
                .caches = caches,
                .core_count = 1,
                .enabled_core_count = 1,
                .thread_count = 1,
                .characteristics = static_cast<uint16_t>(
                    smbios::processor::has_64_bits | smbios::processor::protects_from_execution
                    | (runs_guests ? smbios::processor::runs_guests : 0)
                ),
                .family_2 = smbios::processor::unknown_family,
                .core_count_2 = 1,
                .enabled_core_count_2 = 1,
                .thread_count_2 = 1,
            },
            {"CPU 0", maker_of_processor, name}
        );

        const auto array = table.add(
            smbios::memory_array{
                .location = smbios::memory_array::on_the_board,
                .use = smbios::memory_array::system_memory,
                .error_correction = smbios::memory_array::no_correction,
                .greatest_kibibytes = static_cast<uint32_t>(this->ram_top / kibibyte),
                .device_count = 1,
            },
            {}
        );

        table.add(
            smbios::memory_device{
                .array = array,
                .total_width = 64,
                .data_width = 64,
                .mebibytes = static_cast<uint16_t>(this->ram_top / mebibyte),
                .form_factor = smbios::memory_device::dimm,
                .locator = 1,
                .bank = 2,
                .memory_type = smbios::memory_device::ddr4,
                .type_detail = smbios::memory_device::synchronous,
                .manufacturer = 3,
            },
            {"DIMM 0", "BANK 0", maker}
        );

        table.add(
            smbios::mapped_memory_array{
                .last_kibibyte = static_cast<uint32_t>(this->ram_top / kibibyte - 1),
                .array = array,
                .partition_width = 1,
            },
            {}
        );

        table.add(smbios::boot_information{}, {});
        table.add(smbios::end_of_table{}, {});

        constexpr uint64_t second_entry = 0x20;
        constexpr uint64_t first_structure = 0x40;

        const auto structures = place + first_structure;
        const auto size = table.bytes().size();

        if (first_structure + size > uefi::page_size)
        {
            throw std::runtime_error("The description of the machine is longer than its page");
        }

        smbios::entry_point_64 entry{.greatest_table_size = static_cast<uint32_t>(size), .table = structures};

        const auto bytes_of = [](const auto& entry_point) {
            return std::span{reinterpret_cast<const uint8_t*>(&entry_point), sizeof(entry_point)};
        };

        entry.checksum = uefi::acpi::checksum_of(bytes_of(entry));

        smbios::entry_point_32 old_entry{
            .greatest_structure_size = table.greatest(),
            .table_size = static_cast<uint16_t>(size),
            .table = static_cast<uint32_t>(structures),
            .structure_count = table.count(),
        };

        constexpr auto intermediate = offsetof(smbios::entry_point_32, intermediate_anchor);

        old_entry.intermediate_checksum = uefi::acpi::checksum_of(bytes_of(old_entry).subspan(intermediate));
        old_entry.checksum = uefi::acpi::checksum_of(bytes_of(old_entry));

        this->emu.write_memory(place, &entry, sizeof(entry));
        this->emu.write_memory(place + second_entry, &old_entry, sizeof(old_entry));
        this->emu.write_memory(structures, table.bytes().data(), size);

        this->set_configuration_table(uefi::guids::smbios3_table, place);
        this->set_configuration_table(uefi::guids::smbios_table, place + second_entry);
    }
}
