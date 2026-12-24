#include "../std_include.hpp"
#include "hardware_profile.hpp"

#include "cpu_profile.hpp"
#include "../devices/io_device.hpp"
#include "../windows_emulator.hpp"

namespace sogen::hardware_profile
{
    namespace
    {
        using namespace std::string_view_literals;

        constexpr machine_strings machine{
            // ASUS leaves the system strings of its retail boards as the firmware vendor ships them.
            .system_manufacturer = "ASUS",
            .system_product = "System Product Name",
            .system_version = "System Version",
            .system_sku = "SKU",
            .system_family = "To be filled by O.E.M.",
            .board_manufacturer = "ASUSTeK COMPUTER INC.",
            .board_product = "PRIME B360M-A",
            .board_version = "Rev X.0x",
            .firmware_vendor = "American Megatrends Inc.",
            .firmware_version = "2812",
            .firmware_date = "09/27/2021",
            .firmware_major = 5,
            .firmware_minor = 13,
            // The ACPI tables of an AMI firmware carry these in their headers.
            .acpi_oem = "ALASKA",
            .acpi_oem_table = "A M I ",
            .acpi_oem_revision = 0x01072009,
            .disk_model = "ST1000DM010-2EP102",
            .disk_firmware = "CC43",
            // An ATA disk has no vendor. Where SCSI wants one, the port driver takes the first eight characters of a
            // model that has no space in them.
            .disk_vendor_part = "ST1000DM",
            .disk_product_part = "010-2EP102",
            .disk_instance = R"(SCSI\Disk&Ven_ST1000DM&Prod_010-2EP102\4&2f9f0ae5&0&000000)",
        };

        constexpr std::string_view default_string = "Default string";
        constexpr std::string_view unfilled_string = "To Be Filled By O.E.M.";
        constexpr std::string_view processor_socket = "LGA1151";
        constexpr std::string_view processor_manufacturer = "Intel(R) Corporation";

        constexpr std::string_view memory_manufacturer = "Kingston";
        constexpr std::string_view memory_asset = "9876543210";
        constexpr std::string_view memory_part = "KHX2666C16/16G";
        constexpr std::string_view small_memory_part = "KHX2666C16/8G";

        // Statuses the platform headers do not have everywhere.
        constexpr auto status_not_implemented = static_cast<NTSTATUS>(0xC0000002);
        constexpr auto status_invalid_device_request = static_cast<NTSTATUS>(0xC0000010);
        constexpr auto status_device_feature_not_supported = static_cast<NTSTATUS>(0xC0000463);

        uint64_t mix(uint64_t& state)
        {
            // splitmix64
            state += 0x9E3779B97F4A7C15ULL;

            auto value = state;
            value = (value ^ (value >> 30)) * 0xBF58476D1CE4E5B9ULL;
            value = (value ^ (value >> 27)) * 0x94D049BB133111EBULL;

            return value ^ (value >> 31);
        }

        std::string digits(uint64_t& state, const size_t count, const std::string_view alphabet)
        {
            std::string result{};

            for (size_t i = 0; i < count; ++i)
            {
                result.push_back(alphabet[mix(state) % alphabet.size()]);
            }

            return result;
        }

        // A random identifier (version 4), as firmware and the partitioning tools generate them.
        guid_bytes random_guid(uint64_t& state)
        {
            guid_bytes guid{};

            for (size_t i = 0; i < guid.size(); i += 8)
            {
                const auto value = mix(state);
                memcpy(guid.data() + i, &value, 8);
            }

            guid[7] = static_cast<uint8_t>((guid[7] & 0x0F) | 0x40);
            guid[8] = static_cast<uint8_t>((guid[8] & 0x3F) | 0x80);

            return guid;
        }

        template <typename T>
        void put_at(std::vector<uint8_t>& data, const size_t offset, const T value)
        {
            memcpy(data.data() + offset, &value, sizeof(value));
        }

        void append(std::vector<uint8_t>& target, const std::span<const uint8_t> source)
        {
            target.insert(target.end(), source.begin(), source.end());
        }

        // --- SMBIOS
        // ---------------------------------------------------------------------------------------------------

        // A structure of the SMBIOS table: the formatted part, then its strings.
        class smbios_structure
        {
          public:
            smbios_structure(const uint8_t type, const uint8_t length)
                : data_(length)
            {
                this->data_[0] = type;
                this->data_[1] = length;
            }

            template <typename T>
            smbios_structure& put(const size_t offset, const T value)
            {
                memcpy(this->data_.data() + offset, &value, sizeof(value));
                return *this;
            }

            // Appends a string and stores the number that refers to it.
            smbios_structure& text(const size_t offset, const std::string_view value)
            {
                if (!value.empty())
                {
                    this->strings_.emplace_back(value);
                    this->data_[offset] = static_cast<uint8_t>(this->strings_.size());
                }

                return *this;
            }

            // A string that no field refers to by number (the structures that are only a list of strings).
            smbios_structure& listed_text(const std::string_view value)
            {
                this->strings_.emplace_back(value);
                return *this;
            }

            void append_to(std::vector<uint8_t>& table, const uint16_t handle)
            {
                this->put<uint16_t>(2, handle);
                table.insert(table.end(), this->data_.begin(), this->data_.end());

                for (const auto& string : this->strings_)
                {
                    table.insert(table.end(), string.begin(), string.end());
                    table.push_back(0);
                }

                table.push_back(0);

                if (this->strings_.empty())
                {
                    table.push_back(0);
                }
            }

          private:
            std::vector<uint8_t> data_{};
            std::vector<std::string> strings_{};
        };

        class smbios_table
        {
          public:
            // The structures get their handles in the order they are added.
            uint16_t add(smbios_structure& structure)
            {
                structure.append_to(this->data_, this->next_handle_);
                return this->next_handle_++;
            }

            uint16_t next_handle() const
            {
                return this->next_handle_;
            }

            // RawSMBIOSData: the version, then the table.
            std::vector<uint8_t> finish() const
            {
                std::vector<uint8_t> raw(8);
                raw[1] = 3;
                raw[2] = 1;
                put_at<uint32_t>(raw, 4, static_cast<uint32_t>(this->data_.size()));
                append(raw, this->data_);

                return raw;
            }

          private:
            std::vector<uint8_t> data_{};
            uint16_t next_handle_{};
        };

        // The memory modules: four slots, filled with 16 GB and 8 GB modules until they hold what is installed.
        std::array<uint32_t, 4> memory_modules(const uint64_t physical_memory)
        {
            constexpr uint64_t gigabyte = 1024ULL * 1024 * 1024;

            auto remaining = (physical_memory + 8 * gigabyte - 1) / (8 * gigabyte) * 8;
            std::array<uint32_t, 4> modules{};

            for (auto& module : modules)
            {
                uint64_t size = 0;

                if (remaining >= 16)
                {
                    size = 16;
                }
                else if (remaining >= 8)
                {
                    size = 8;
                }

                module = static_cast<uint32_t>(size * 1024);
                remaining -= size;
            }

            return modules;
        }

        std::vector<uint8_t> build_smbios(
            const machine_identity& identity,
            const uint32_t processor_count,
            const uint64_t physical_memory
        )
        {
            smbios_table table{};

            {
                // Type 0: the firmware
                smbios_structure firmware{0, 0x1A};

                firmware.text(0x04, machine.firmware_vendor)
                    .text(0x05, machine.firmware_version)
                    .put<uint16_t>(0x06, 0xF000)
                    .text(0x08, machine.firmware_date)
                    .put<uint8_t>(0x09, 0xFF)
                    // PCI, upgradeable, shadowed, boot from CD, selectable boot, EDD and the legacy interrupt services
                    .put<uint64_t>(0x0A, 0x000000017C099880ULL)
                    .put<uint8_t>(0x12, 0x03) // ACPI, USB legacy
                    .put<uint8_t>(0x13, 0x0D) // boot specification, targeted content distribution, UEFI
                    .put<uint8_t>(0x14, machine.firmware_major)
                    .put<uint8_t>(0x15, machine.firmware_minor)
                    .put<uint8_t>(0x16, 0xFF)
                    .put<uint8_t>(0x17, 0xFF)
                    .put<uint16_t>(0x18, 0x0010); // a 16 MB flash

                table.add(firmware);
            }

            {
                // Type 1: the system
                smbios_structure system{1, 0x1B};

                system.text(0x04, machine.system_manufacturer)
                    .text(0x05, machine.system_product)
                    .text(0x06, machine.system_version)
                    .text(0x07, "System Serial Number");

                for (size_t i = 0; i < identity.system_uuid.size(); ++i)
                {
                    system.put<uint8_t>(0x08 + i, identity.system_uuid[i]);
                }

                system
                    .put<uint8_t>(0x18, 0x06) // woken by the power switch
                    .text(0x19, machine.system_sku)
                    .text(0x1A, machine.system_family);

                table.add(system);
            }

            {
                // Type 2: the board, in the chassis that follows it
                smbios_structure board{2, 0x0F};

                board.text(0x04, machine.board_manufacturer)
                    .text(0x05, machine.board_product)
                    .text(0x06, machine.board_version)
                    .text(0x07, identity.board_serial)
                    .text(0x08, default_string)
                    .put<uint8_t>(0x09, 0x09) // hosting board, replaceable
                    .text(0x0A, default_string)
                    .put<uint16_t>(0x0B, static_cast<uint16_t>(table.next_handle() + 1))
                    .put<uint8_t>(0x0D, 0x0A); // motherboard

                table.add(board);
            }

            {
                // Type 3: the chassis, a desktop
                smbios_structure chassis{3, 0x16};

                chassis.text(0x04, default_string)
                    .put<uint8_t>(0x05, 0x03)
                    .text(0x06, default_string)
                    .text(0x07, default_string)
                    .text(0x08, default_string)
                    .put<uint8_t>(0x09, 0x03)
                    .put<uint8_t>(0x0A, 0x03)
                    .put<uint8_t>(0x0B, 0x03)
                    .put<uint8_t>(0x0C, 0x03)
                    .put<uint8_t>(0x12, 0x01)
                    .text(0x15, default_string);

                table.add(chassis);
            }

            // Type 8: the connectors on the back, and type 9: the slots
            for (const auto& [internal, external, connector, port] : {
                     std::tuple{"J1A1"sv, "PS2Keyboard"sv, 0x0F, 0x0D},
                     std::tuple{"J3A1"sv, "USB1"sv, 0x12, 0x10},
                     std::tuple{"J3A1"sv, "USB2"sv, 0x12, 0x10},
                     std::tuple{"J5A1"sv, "LAN"sv, 0x0B, 0x1F},
                     std::tuple{"J6B2"sv, "AUDIO"sv, 0x1F, 0x1D},
                 })
            {
                smbios_structure connection{8, 0x09};

                connection.text(0x04, internal)
                    .text(0x06, external)
                    .put<uint8_t>(0x07, static_cast<uint8_t>(connector))
                    .put<uint8_t>(0x08, static_cast<uint8_t>(port));

                table.add(connection);
            }

            {
                uint16_t slot_id = 1;

                for (const auto& [designation, type, width, slot_length, device] : {
                         std::tuple{"PCIEX16_1"sv, 0xB6, 0x0D, 0x04, 0x08},
                         std::tuple{"PCIEX1_1"sv, 0xB1, 0x08, 0x03, 0xE0},
                         std::tuple{"PCIEX1_2"sv, 0xB1, 0x08, 0x03, 0xE8},
                     })
                {
                    smbios_structure slot{9, 0x11};

                    slot.text(0x04, designation)
                        .put<uint8_t>(0x05, static_cast<uint8_t>(type))
                        .put<uint8_t>(0x06, static_cast<uint8_t>(width))
                        .put<uint8_t>(0x07, 0x03) // available
                        .put<uint8_t>(0x08, static_cast<uint8_t>(slot_length))
                        .put<uint16_t>(0x09, slot_id++)
                        .put<uint8_t>(0x0B, 0x0C)
                        .put<uint8_t>(0x0C, 0x01)
                        .put<uint8_t>(0x10, static_cast<uint8_t>(device));

                    table.add(slot);
                }
            }

            {
                // Types 11 and 12: the strings the board maker did not fill in, and type 32: the system booted
                // without errors
                smbios_structure oem_strings{11, 0x05};
                oem_strings.put<uint8_t>(0x04, 1).listed_text(default_string);
                table.add(oem_strings);

                smbios_structure options{12, 0x05};
                options.put<uint8_t>(0x04, 1).listed_text(default_string);
                table.add(options);

                smbios_structure boot{32, 0x14};
                table.add(boot);
            }

            {
                // Type 16: the memory array, type 17: its four slots, and type 19: the addresses they are mapped at
                const auto modules = memory_modules(physical_memory);
                uint64_t installed{};

                for (const auto module : modules)
                {
                    installed += module;
                }

                smbios_structure memory_array{16, 0x17};

                memory_array.put<uint8_t>(0x04, 0x03)
                    .put<uint8_t>(0x05, 0x03)
                    .put<uint8_t>(0x06, 0x03)
                    .put<uint32_t>(0x07, 64U * 1024 * 1024) // 64 GB at most
                    .put<uint16_t>(0x0B, 0xFFFE)
                    .put<uint16_t>(0x0D, 4);

                const auto array = table.add(memory_array);

                constexpr std::array<std::string_view, 4> locators{
                    "ChannelA-DIMM1",
                    "ChannelA-DIMM2",
                    "ChannelB-DIMM1",
                    "ChannelB-DIMM2",
                };

                constexpr std::array<std::string_view, 4> banks{"BANK 0", "BANK 1", "BANK 2", "BANK 3"};

                for (size_t i = 0; i < modules.size(); ++i)
                {
                    smbios_structure device{17, 0x28};

                    device.put<uint16_t>(0x04, array)
                        .put<uint16_t>(0x06, 0xFFFE)
                        .put<uint8_t>(0x0E, 0x09) // DIMM
                        .text(0x10, locators[i])
                        .text(0x11, banks[i]);

                    if (modules[i] == 0)
                    {
                        device.put<uint8_t>(0x12, 0x02); // an empty slot
                    }
                    else
                    {
                        const auto large = modules[i] >= 16 * 1024;

                        device.put<uint16_t>(0x08, 64)
                            .put<uint16_t>(0x0A, 64)
                            .put<uint16_t>(0x0C, static_cast<uint16_t>(modules[i]))
                            .put<uint8_t>(0x12, 0x1A) // DDR4
                            .put<uint16_t>(0x13, 0x4080)
                            .put<uint16_t>(0x15, 2666)
                            .text(0x17, memory_manufacturer)
                            .text(0x18, identity.memory_serials[i])
                            .text(0x19, memory_asset)
                            .text(0x1A, large ? memory_part : small_memory_part)
                            .put<uint8_t>(0x1B, static_cast<uint8_t>(large ? 2 : 1))
                            .put<uint16_t>(0x20, 2666)
                            .put<uint16_t>(0x22, 1200)
                            .put<uint16_t>(0x24, 1200)
                            .put<uint16_t>(0x26, 1200);
                    }

                    table.add(device);
                }

                smbios_structure mapping{19, 0x1F};

                mapping.put<uint32_t>(0x08, static_cast<uint32_t>(installed * 1024 - 1))
                    .put<uint16_t>(0x0C, array)
                    .put<uint8_t>(0x0E, 4);

                table.add(mapping);
            }

            {
                // Type 7: the caches, counted for the whole processor, and type 4: the processor, with the signature
                // and the features of CPUID leaf 1
                const auto cores = cpu_profile::core_count(processor_count);
                std::array<uint16_t, 3> cache_handles{};
                size_t index = 0;

                for (const auto& [name, level, size, associativity] : {
                         std::tuple{"L1 Cache"sv, 0U, 64 * cores, 0x07},
                         std::tuple{"L2 Cache"sv, 1U, 256 * cores, 0x05},
                         std::tuple{"L3 Cache"sv, 2U, 4096U, 0x08},
                     })
                {
                    smbios_structure cache{7, 0x1B};

                    cache.text(0x04, name)
                        .put<uint16_t>(0x05, static_cast<uint16_t>(0x0180 | level)) // enabled, internal, write back
                        .put<uint16_t>(0x07, static_cast<uint16_t>(size))
                        .put<uint16_t>(0x09, static_cast<uint16_t>(size))
                        .put<uint16_t>(0x0B, 0x0020)
                        .put<uint16_t>(0x0D, 0x0020)
                        .put<uint8_t>(0x10, 0x05)
                        .put<uint8_t>(0x11, 0x05)
                        .put<uint8_t>(0x12, static_cast<uint8_t>(associativity))
                        .put<uint32_t>(0x13, size)
                        .put<uint32_t>(0x17, size);

                    cache_handles[index++] = table.add(cache);
                }

                const auto leaf = cpu_profile::cpuid({.leaf = 1, .processor_count = processor_count});
                const auto brand = processor_brand(processor_count);
                smbios_structure processor{4, 0x30};

                processor.text(0x04, processor_socket)
                    .put<uint8_t>(0x05, 0x03)
                    .put<uint8_t>(0x06, 0x0B) // Pentium
                    .text(0x07, processor_manufacturer)
                    .put<uint32_t>(0x08, leaf.eax)
                    .put<uint32_t>(0x0C, leaf.edx)
                    .text(0x10, brand)
                    .put<uint8_t>(0x11, 0x8A) // 1.0 V
                    .put<uint16_t>(0x12, 100)
                    .put<uint16_t>(0x14, 8300)
                    .put<uint16_t>(0x16, 3700)
                    .put<uint8_t>(0x18, 0x41) // populated and enabled
                    .put<uint8_t>(0x19, 0x01)
                    .put<uint16_t>(0x1A, cache_handles[0])
                    .put<uint16_t>(0x1C, cache_handles[1])
                    .put<uint16_t>(0x1E, cache_handles[2])
                    .text(0x20, unfilled_string)
                    .text(0x21, unfilled_string)
                    .text(0x22, unfilled_string)
                    .put<uint8_t>(0x23, static_cast<uint8_t>(cores))
                    .put<uint8_t>(0x24, static_cast<uint8_t>(cores))
                    .put<uint8_t>(0x25, static_cast<uint8_t>(processor_count))
                    // 64-bit, several cores and threads, execute protection, virtualization, power control
                    .put<uint16_t>(0x26, 0x00FC)
                    .put<uint16_t>(0x28, 0x000B)
                    .put<uint16_t>(0x2A, static_cast<uint16_t>(cores))
                    .put<uint16_t>(0x2C, static_cast<uint16_t>(cores))
                    .put<uint16_t>(0x2E, static_cast<uint16_t>(processor_count));

                table.add(processor);
            }

            {
                // Type 13: the language of the firmware's setup, and type 127: the end of the table
                smbios_structure language{13, 0x16};
                language.put<uint8_t>(0x04, 1).text(0x15, "en|US|iso8859-1");
                table.add(language);

                smbios_structure end{127, 0x04};
                table.add(end);
            }

            return table.finish();
        }

        // --- ACPI
        // -----------------------------------------------------------------------------------------------------

        // The few constructs of ACPI machine language that a namespace of devices takes.
        namespace aml
        {
            using bytes = std::vector<uint8_t>;

            bytes concat(const std::initializer_list<bytes> parts)
            {
                bytes result{};

                for (const auto& part : parts)
                {
                    append(result, part);
                }

                return result;
            }

            // An opcode, the length of what follows it - which counts its own bytes - and the content.
            bytes block(const std::initializer_list<uint8_t> opcode, const bytes& content)
            {
                bytes result(opcode);

                if (content.size() + 1 < 0x40)
                {
                    result.push_back(static_cast<uint8_t>(content.size() + 1));
                }
                else if (content.size() + 2 < 0x1000)
                {
                    const auto length = content.size() + 2;
                    result.push_back(static_cast<uint8_t>(0x40 | (length & 0xF)));
                    result.push_back(static_cast<uint8_t>(length >> 4));
                }
                else
                {
                    const auto length = content.size() + 3;
                    result.push_back(static_cast<uint8_t>(0x80 | (length & 0xF)));
                    result.push_back(static_cast<uint8_t>(length >> 4));
                    result.push_back(static_cast<uint8_t>(length >> 12));
                }

                append(result, content);

                return result;
            }

            bytes segment(const std::string_view name)
            {
                bytes result(4, static_cast<uint8_t>('_'));
                memcpy(result.data(), name.data(), std::min<size_t>(name.size(), 4));

                return result;
            }

            // "\_SB_" or "\_SB_.PCI0"
            bytes path(std::string_view name)
            {
                bytes result{};

                if (name.starts_with('\\'))
                {
                    result.push_back(static_cast<uint8_t>('\\'));
                    name.remove_prefix(1);
                }

                const auto segments = static_cast<size_t>(std::ranges::count(name, '.')) + 1;

                if (segments == 2)
                {
                    result.push_back(0x2E);
                }
                else if (segments > 2)
                {
                    result.push_back(0x2F);
                    result.push_back(static_cast<uint8_t>(segments));
                }

                while (!name.empty())
                {
                    const auto end = name.find('.');
                    append(result, segment(name.substr(0, end)));
                    name = end == std::string_view::npos ? std::string_view{} : name.substr(end + 1);
                }

                return result;
            }

            bytes integer(const uint64_t value)
            {
                if (value <= 1)
                {
                    return {static_cast<uint8_t>(value)};
                }

                // The prefix says how many bytes the number takes.
                uint8_t prefix = 0x0E;
                int size = 8;

                if (value <= 0xFF)
                {
                    prefix = 0x0A;
                    size = 1;
                }
                else if (value <= 0xFFFF)
                {
                    prefix = 0x0B;
                    size = 2;
                }
                else if (value <= 0xFFFFFFFF)
                {
                    prefix = 0x0C;
                    size = 4;
                }

                bytes result{prefix};

                for (int i = 0; i < size; ++i)
                {
                    result.push_back(static_cast<uint8_t>(value >> (8 * i)));
                }

                return result;
            }

            // EisaId ("PNP0A08"): three letters in five bits each, then the number.
            bytes eisa_id(const std::string_view id)
            {
                const auto letter = [&](const size_t index) {
                    return static_cast<uint16_t>((id[index] - 0x40) & 0x1F);
                };

                const auto vendor = static_cast<uint16_t>((letter(0) << 10) | (letter(1) << 5) | letter(2));
                const auto product = static_cast<uint16_t>(std::stoul(std::string(id.substr(3)), nullptr, 16));

                return {
                    0x0C,
                    static_cast<uint8_t>(vendor >> 8),
                    static_cast<uint8_t>(vendor),
                    static_cast<uint8_t>(product >> 8),
                    static_cast<uint8_t>(product),
                };
            }

            bytes name(const std::string_view object, const bytes& value)
            {
                bytes result{0x08};
                append(result, segment(object));
                append(result, value);

                return result;
            }

            bytes scope(const std::string_view location, const bytes& content)
            {
                return block({0x10}, concat({path(location), content}));
            }

            bytes device(const std::string_view object, const bytes& content)
            {
                return block({0x5B, 0x82}, concat({segment(object), content}));
            }

            bytes thermal_zone(const std::string_view object, const bytes& content)
            {
                return block({0x5B, 0x85}, concat({segment(object), content}));
            }

            bytes processor(
                const std::string_view object,
                const uint8_t id,
                const uint32_t block_address,
                const uint8_t block_length
            )
            {
                auto content = segment(object);
                content.push_back(id);

                for (int i = 0; i < 4; ++i)
                {
                    content.push_back(static_cast<uint8_t>(block_address >> (8 * i)));
                }

                content.push_back(block_length);

                return block({0x5B, 0x83}, content);
            }

            bytes package(const std::initializer_list<bytes> elements)
            {
                bytes content{static_cast<uint8_t>(elements.size())};

                for (const auto& element : elements)
                {
                    append(content, element);
                }

                return block({0x12}, content);
            }

            // A method without arguments that returns a value.
            bytes constant_method(const std::string_view object, const bytes& value)
            {
                auto content = segment(object);
                content.push_back(0x00);
                content.push_back(0xA4);
                append(content, value);

                return block({0x14}, content);
            }

            // A device that is nothing but its hardware identifier.
            bytes plain_device(const std::string_view object, const std::string_view id)
            {
                return device(object, name("_HID", eisa_id(id)));
            }

            bytes addressed_device(const std::string_view object, const uint32_t address, const bytes& content = {})
            {
                return device(object, concat({name("_ADR", integer(address)), content}));
            }
        }

        struct acpi_header
        {
            std::string_view oem{machine.acpi_oem};
            std::string_view oem_table{machine.acpi_oem_table};
            uint32_t oem_revision{machine.acpi_oem_revision};
            std::string_view creator{"AMI "};
            uint32_t creator_revision{0x00010013};
        };

        // An ACPI table: the header every table has, then its body. The checksum makes the bytes add up to zero.
        std::vector<uint8_t> build_acpi_table(
            const std::string_view table_signature,
            const uint8_t revision,
            const std::span<const uint8_t> body,
            const acpi_header& header = {}
        )
        {
            std::vector<uint8_t> table(36);
            memcpy(table.data(), table_signature.data(), 4);
            put_at<uint32_t>(table, 4, static_cast<uint32_t>(table.size() + body.size()));
            table[8] = revision;
            memcpy(table.data() + 10, header.oem.data(), std::min<size_t>(header.oem.size(), 6));
            memcpy(table.data() + 16, header.oem_table.data(), std::min<size_t>(header.oem_table.size(), 8));
            put_at<uint32_t>(table, 24, header.oem_revision);
            memcpy(table.data() + 28, header.creator.data(), std::min<size_t>(header.creator.size(), 4));
            put_at<uint32_t>(table, 32, header.creator_revision);
            append(table, body);

            uint8_t sum = 0;

            for (const auto byte : table)
            {
                sum = static_cast<uint8_t>(sum + byte);
            }

            table[9] = static_cast<uint8_t>(0 - sum);

            return table;
        }

        // Where the firmware left the tables in physical memory, in the region it reserves for them.
        constexpr uint32_t facs_address = 0x8B7FDF80;
        constexpr uint32_t dsdt_address = 0x8B2CB220;

        constexpr std::array<uint64_t, 9> table_addresses{
            0x8B2EE4F8, 0x8B2EE610, 0x8B2EE6D8, 0x8B2EE720, 0x8B2EE8C0, 0x8B2EE908, 0x8B2F0A30, 0x8B2F0A70, 0x8B2F0AB0,
        };

        // Generic address structure: an I/O port block of the power management registers.
        void put_port_block(
            std::vector<uint8_t>& body,
            const size_t offset,
            const uint32_t port,
            const uint8_t bits,
            const uint8_t access
        )
        {
            body[offset] = 1;
            body[offset + 1] = bits;
            body[offset + 3] = access;

            put_at<uint64_t>(body, offset + 4, port);
        }

        constexpr uint32_t compiler_revision = 0x20160527;

        namespace aml
        {
            // The namespace of the machine: its sleep states, its processors, the devices of the board and a thermal
            // zone.
            bytes definition_block(const uint32_t processor_count)
            {
                bytes processors{};

                for (uint32_t i = 0; i < processor_count; ++i)
                {
                    const std::array<char, 4> object{
                        'P',
                        'R',
                        static_cast<char>('0' + (i / 10) % 10),
                        static_cast<char>('0' + i % 10),
                    };

                    append(
                        processors,
                        processor(
                            std::string_view{object.data(), object.size()}, static_cast<uint8_t>(i + 1), 0x1810, 6
                        )
                    );
                }

                const auto sleep_state = [](const uint64_t type) {
                    return package({integer(type), integer(0), integer(0), integer(0)}); //
                };

                const auto bridge = addressed_device(
                    "SBRG",
                    0x001F0000,
                    concat({
                        plain_device("PIC_", "PNP0000"),
                        plain_device("TMR_", "PNP0100"),
                        plain_device("HPET", "PNP0103"),
                        plain_device("RTC0", "PNP0B00"),
                        plain_device("SPKR", "PNP0800"),
                        plain_device("COPR", "PNP0C04"),
                        plain_device("PS2K", "PNP0303"),
                        device("SIO1", concat({name("_HID", eisa_id("PNP0C02")), name("_UID", integer(0x111))})),
                    })
                );

                const auto root_bridge = device(
                    "PCI0",
                    concat({
                        name("_HID", eisa_id("PNP0A08")),
                        name("_CID", eisa_id("PNP0A03")),
                        name("_ADR", integer(0)),
                        name("_UID", integer(0)),
                        name("_BBN", integer(0)),
                        addressed_device("XHC_", 0x00140000),
                        addressed_device("SAT0", 0x00170000),
                        addressed_device("RP05", 0x001C0004, addressed_device("PXSX", 0)),
                        bridge,
                        addressed_device("HDAS", 0x001F0003),
                        addressed_device("SBUS", 0x001F0004),
                    })
                );

                // A thermal zone that reads 27 degrees and shuts the machine down at 100.
                const auto thermal = thermal_zone(
                    "TZ00", concat({constant_method("_TMP", integer(0x0BB8)), constant_method("_CRT", integer(0x0E94))})
                );

                const auto body = concat({
                    name("_S0_", sleep_state(0)),
                    name("_S3_", sleep_state(5)),
                    name("_S4_", sleep_state(6)),
                    name("_S5_", sleep_state(7)),
                    scope("\\_PR_", processors),
                    scope("\\_SB_", concat({root_bridge, plain_device("PWRB", "PNP0C0C")})),
                    scope("\\_TZ_", thermal),
                });

                return body;
            }
        }

        std::vector<uint8_t> build_dsdt(const uint32_t processor_count)
        {
            return build_acpi_table(
                "DSDT",
                2,
                aml::definition_block(processor_count),
                {.creator = "INTL", .creator_revision = compiler_revision}
            );
        }

        std::vector<uint8_t> build_fadt()
        {
            // The fixed description table of ACPI 6: a desktop with the power management ports of an Intel chipset.
            std::vector<uint8_t> body(276 - 36);

            const auto at = [](const size_t offset) {
                return offset - 36;
            };

            put_at<uint32_t>(body, at(36), facs_address);
            put_at<uint32_t>(body, at(40), dsdt_address);
            put_at<uint8_t>(body, at(45), static_cast<uint8_t>(acpi_preferred_profile));
            put_at<uint16_t>(body, at(46), 9);      // the SCI interrupt
            put_at<uint32_t>(body, at(48), 0xB2);   // the SMI command port
            put_at<uint8_t>(body, at(52), 0xA0);    // ACPI enable
            put_at<uint8_t>(body, at(53), 0xA1);    // ACPI disable
            put_at<uint32_t>(body, at(56), 0x1800); // PM1a event block
            put_at<uint32_t>(body, at(64), 0x1804); // PM1a control block
            put_at<uint32_t>(body, at(72), 0x1850); // PM2 control block
            put_at<uint32_t>(body, at(76), 0x1808); // the power management timer
            put_at<uint32_t>(body, at(80), 0x1860); // GPE0 block
            put_at<uint8_t>(body, at(88), 4);
            put_at<uint8_t>(body, at(89), 2);
            put_at<uint8_t>(body, at(90), 1);
            put_at<uint8_t>(body, at(91), 4);
            put_at<uint8_t>(body, at(92), 0x20);
            put_at<uint16_t>(body, at(96), 101); // C2 and C3 latencies beyond use
            put_at<uint16_t>(body, at(98), 1001);
            put_at<uint16_t>(body, at(100), 0x0400);
            put_at<uint16_t>(body, at(102), 0x0010);
            put_at<uint8_t>(body, at(104), 1);
            put_at<uint8_t>(body, at(105), 3);
            put_at<uint8_t>(body, at(106), 0x0D); // the day alarm of the clock
            put_at<uint8_t>(body, at(108), 0x32); // and its century register
            put_at<uint16_t>(body, at(109), static_cast<uint16_t>(acpi_boot_architecture));
            put_at<uint32_t>(body, at(112), acpi_capabilities);

            put_port_block(body, at(116), 0xCF9, 8, 0); // the reset register

            put_at<uint8_t>(body, at(128), 0x06);
            put_at<uint8_t>(body, at(131), 1); // FADT minor version
            put_at<uint64_t>(body, at(140), dsdt_address);

            put_port_block(body, at(148), 0x1800, 0x20, 2);
            put_port_block(body, at(160), 0, 0, 2);
            put_port_block(body, at(172), 0x1804, 0x10, 2);
            put_port_block(body, at(184), 0, 0, 2);
            put_port_block(body, at(196), 0x1850, 0x08, 1);
            put_port_block(body, at(208), 0x1808, 0x20, 3);
            put_port_block(body, at(220), 0x1860, 0x00, 1);
            put_port_block(body, at(232), 0, 0, 1);

            return build_acpi_table("FACP", 6, body);
        }

        std::vector<uint8_t> build_madt(const uint32_t processor_count)
        {
            // The interrupt controllers: a local APIC per logical processor, with the APIC id CPUID gives it - the
            // first thread of every core, then the second ones - their NMI inputs, the I/O APIC and the usual
            // overrides.
            std::vector<uint32_t> apic_ids{};

            for (const auto odd : {false, true})
            {
                for (uint32_t i = 0; i < processor_count; ++i)
                {
                    const auto id = cpu_profile::apic_id(i, processor_count);

                    if (((id & 1) != 0) == odd)
                    {
                        apic_ids.push_back(id);
                    }
                }
            }

            std::vector<uint8_t> body(8);
            put_at<uint32_t>(body, 0, 0xFEE00000);
            put_at<uint32_t>(body, 4, 1);

            for (size_t i = 0; i < apic_ids.size(); ++i)
            {
                const std::array<uint8_t, 8> local{
                    0,
                    8,
                    static_cast<uint8_t>(i + 1),
                    static_cast<uint8_t>(apic_ids[i]),
                    1,
                    0,
                    0,
                    0,
                };

                append(body, local);
            }

            for (size_t i = 0; i < apic_ids.size(); ++i)
            {
                const std::array<uint8_t, 6> nmi{4, 6, static_cast<uint8_t>(i + 1), 5, 0, 1};
                append(body, nmi);
            }

            constexpr std::array<uint8_t, 12> io_apic{1, 12, 2, 0, 0x00, 0x00, 0xC0, 0xFE, 0, 0, 0, 0};

            append(body, io_apic);

            constexpr std::array<uint8_t, 10> timer_override{2, 10, 0, 0, 2, 0, 0, 0, 0, 0};

            append(body, timer_override);

            constexpr std::array<uint8_t, 10> sci_override{2, 10, 0, 9, 9, 0, 0, 0, 0x0D, 0};

            append(body, sci_override);

            return build_acpi_table("APIC", 4, body);
        }

        std::vector<uint8_t> build_facs()
        {
            // The firmware control structure has no header of the common kind, and no checksum.
            std::vector<uint8_t> table(64);
            memcpy(table.data(), "FACS", 4);
            put_at<uint32_t>(table, 4, 64);
            put_at<uint32_t>(table, 8, 0x5C3E9D41); // the hardware signature
            table[32] = 2;

            return table;
        }

        std::vector<uint8_t> build_xsdt()
        {
            std::vector<uint8_t> body{};

            for (const auto address : table_addresses)
            {
                std::array<uint8_t, 8> entry{};
                memcpy(entry.data(), &address, sizeof(address));
                append(body, entry);
            }

            return build_acpi_table("XSDT", 1, body, {.creator_revision = 0x01000013});
        }

        // The tables the enumeration lists, in the firmware's order.
        constexpr std::array<std::string_view, 9>
            enumerated_tables{"MCFG", "FACP", "APIC", "HPET", "FPDT", "SSDT", "SSDT", "BGRT", "WSMT"};
    }

    const machine_strings& strings()
    {
        return machine;
    }

    std::string processor_brand(const uint32_t processor_count)
    {
        std::string brand{};

        for (const uint32_t leaf : {0x80000002U, 0x80000003U, 0x80000004U})
        {
            const auto result = cpu_profile::cpuid({.leaf = leaf, .processor_count = processor_count});

            for (const auto value : {result.eax, result.ebx, result.ecx, result.edx})
            {
                brand.append(reinterpret_cast<const char*>(&value), sizeof(value));
            }
        }

        return brand.substr(0, brand.find('\0'));
    }

    std::string guid_string(const guid_bytes& guid)
    {
        std::array<char, 40> text{};

        snprintf(
            text.data(),
            text.size(),
            "{%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
            guid[3],
            guid[2],
            guid[1],
            guid[0],
            guid[5],
            guid[4],
            guid[7],
            guid[6],
            guid[8],
            guid[9],
            guid[10],
            guid[11],
            guid[12],
            guid[13],
            guid[14],
            guid[15]
        );

        return text.data();
    }

    machine_identity make_identity(const uint64_t seed)
    {
        constexpr std::string_view decimal = "0123456789";
        constexpr std::string_view alphanumeric = "0123456789ABCDEFGHJKLMNPQRSTVWXYZ";

        auto state = seed;
        machine_identity identity{};

        identity.system_uuid = random_guid(state);

        // ASUS numbers its boards with fifteen digits; Seagate its disks with "ZN1" and five characters.
        identity.board_serial = "19" + digits(state, 13, decimal);
        identity.disk_serial = "ZN1" + digits(state, 5, alphanumeric);

        for (auto& serial : identity.memory_serials)
        {
            serial = digits(state, 8, "0123456789ABCDEF");
        }

        // A world wide name from the block of Seagate.
        const auto name = mix(state);

        identity.disk_name = {
            0x50,
            0x00,
            0xC5,
            static_cast<uint8_t>(name & 0x0F),
            static_cast<uint8_t>(name >> 8),
            static_cast<uint8_t>(name >> 16),
            static_cast<uint8_t>(name >> 24),
            static_cast<uint8_t>(name >> 32),
        };

        identity.disk_id = random_guid(state);

        for (auto& id : identity.partition_ids)
        {
            id = random_guid(state);
        }

        // An address from one of the blocks of ASUSTek.
        const auto address = mix(state);

        identity.network_address = {
            0x04,
            0xD4,
            0xC4,
            static_cast<uint8_t>(address),
            static_cast<uint8_t>(address >> 8),
            static_cast<uint8_t>(address >> 16),
        };

        identity.network_interface = random_guid(state);
        identity.volume_serial = static_cast<uint32_t>(mix(state)) | 0x00010000;

        // Formatted on some day between June 2021 and the end of 2022.
        constexpr uint64_t june_2021 = 132669792000000000ULL;
        constexpr uint64_t second = 10000000ULL;

        identity.volume_creation_time = june_2021 + (mix(state) % (579ULL * 24 * 60 * 60)) * second;

        identity.local_address = {
            gateway_address[0],
            gateway_address[1],
            gateway_address[2],
            static_cast<uint8_t>(2 + mix(state) % 250),
        };

        return identity;
    }

    uint32_t volume_serial(const machine_identity& identity, const char drive)
    {
        if (drive == 'c' || drive == 'C')
        {
            return identity.volume_serial;
        }

        auto state = (uint64_t{identity.volume_serial} << 8) | static_cast<uint8_t>(drive | 0x20);

        return static_cast<uint32_t>(mix(state)) | 0x00010000;
    }

    uint64_t volume_long_serial(const machine_identity& identity, const char drive)
    {
        const auto serial = volume_serial(identity, drive);
        auto state = uint64_t{serial};

        return ((mix(state) & 0x7FFFFFFF) << 32) | serial;
    }

    guid_bytes volume_id(const machine_identity& identity, const char drive)
    {
        if (drive == 'c' || drive == 'C')
        {
            return identity.partition_ids[system_partition_number - 1];
        }

        auto state = (uint64_t{identity.volume_serial} << 16) | static_cast<uint8_t>(drive | 0x20);

        return random_guid(state);
    }

    std::vector<uint8_t> acpi_table(const std::string_view table_signature, const uint32_t processor_count)
    {
        if (table_signature == "FACP")
        {
            return build_fadt();
        }

        if (table_signature == "APIC")
        {
            return build_madt(processor_count);
        }

        if (table_signature == "HPET")
        {
            constexpr std::array<uint8_t, 20> body{0x01, 0xA2, 0x86, 0x80, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00,
                                                   0xD0, 0xFE, 0x00, 0x00, 0x00, 0x00, 0x00, 0xEE, 0x37, 0x00};

            return build_acpi_table("HPET", 1, body, {.oem_table = "A M I", .creator_revision = 0x00000005});
        }

        if (table_signature == "MCFG")
        {
            // One PCI segment, buses 0 to 255, configured through memory at 0xE0000000.
            constexpr std::array<uint8_t, 24> body{0, 0, 0, 0, 0, 0, 0, 0,    0x00, 0x00, 0x00, 0xE0,
                                                   0, 0, 0, 0, 0, 0, 0, 0xFF, 0,    0,    0,    0};

            return build_acpi_table(
                "MCFG", 1, body, {.oem_table = "A M I", .creator = "MSFT", .creator_revision = 0x00000097}
            );
        }

        if (table_signature == "FPDT")
        {
            // Where the firmware keeps its boot and resume performance records.
            constexpr std::array<uint8_t, 32> body{0x00, 0x00, 0x10, 0x01, 0,    0,    0,    0,    0x18, 0xE0, 0x65,
                                                   0x8B, 0,    0,    0,    0,    0x01, 0x00, 0x10, 0x01, 0,    0,
                                                   0,    0,    0x38, 0xE0, 0x65, 0x8B, 0,    0,    0,    0};

            return build_acpi_table("FPDT", 1, body, {.creator_revision = 0x01000013});
        }

        if (table_signature == "BGRT")
        {
            // The boot logo: shown, a bitmap, and where it is on the screen.
            constexpr std::array<uint8_t, 20> body{0x01, 0x00, 0x01, 0x00, 0x18, 0x50, 0x1B, 0x87, 0x00, 0x00,
                                                   0x00, 0x00, 0xC2, 0x02, 0x00, 0x00, 0x2E, 0x01, 0x00, 0x00};

            return build_acpi_table("BGRT", 1, body);
        }

        if (table_signature == "WSMT")
        {
            constexpr std::array<uint8_t, 4> body{0x07, 0x00, 0x00, 0x00};
            return build_acpi_table("WSMT", 1, body);
        }

        if (table_signature == "SSDT")
        {
            return acpi_secondary_tables(processor_count).front();
        }

        if (table_signature == "DSDT")
        {
            return build_dsdt(processor_count);
        }

        if (table_signature == "XSDT")
        {
            return build_xsdt();
        }

        if (table_signature == "FACS")
        {
            return build_facs();
        }

        return {};
    }

    std::vector<std::vector<uint8_t>> acpi_secondary_tables(const uint32_t processor_count)
    {
        // What the reference code for the processor and for the graphics adds to the namespace.
        const auto processors = aml::scope(
            "\\_PR_",
            aml::concat({aml::name("CFGD", aml::integer(0x0570F6FB)), aml::name("NCPU", aml::integer(processor_count))})
        );

        const auto graphics = aml::scope("\\_SB_.PCI0", aml::addressed_device("GFX0", 0x00020000));

        return {
            build_acpi_table(
                "SSDT",
                2,
                processors,
                {
                    .oem = "CpuRef",
                    .oem_table = "CpuSsdt",
                    .oem_revision = 0x3000,
                    .creator = "INTL",
                    .creator_revision = compiler_revision,
                }
            ),
            build_acpi_table(
                "SSDT",
                2,
                graphics,
                {
                    .oem = "SaSsdt",
                    .oem_table = "SaSsdt ",
                    .oem_revision = 0x3000,
                    .creator = "INTL",
                    .creator_revision = compiler_revision,
                }
            ),
        };
    }

    firmware_reply query_firmware(
        const machine_identity& identity,
        const firmware_request& request,
        const uint32_t processor_count,
        const uint64_t physical_memory
    )
    {
        constexpr uint32_t provider_acpi = 0x41435049;   // 'ACPI'
        constexpr uint32_t provider_smbios = 0x52534D42; // 'RSMB'
        constexpr uint32_t action_enumerate = 0;
        constexpr uint32_t action_get = 1;

        // A firmware without a compatibility module has no 'FIRM' provider: there is no legacy BIOS area to read.
        if (request.provider != provider_acpi && request.provider != provider_smbios)
        {
            return {.status = status_not_implemented};
        }

        if (request.action != action_enumerate && request.action != action_get)
        {
            return {.status = STATUS_INVALID_PARAMETER_1};
        }

        if (request.provider == provider_smbios)
        {
            // One table, whatever identifier is asked for.
            if (request.action == action_enumerate)
            {
                return {.status = STATUS_SUCCESS, .data = std::vector<uint8_t>(4)};
            }

            return {.status = STATUS_SUCCESS, .data = build_smbios(identity, processor_count, physical_memory)};
        }

        if (request.action == action_enumerate)
        {
            firmware_reply reply{.status = STATUS_SUCCESS};

            for (const auto table : enumerated_tables)
            {
                reply.data.insert(reply.data.end(), table.begin(), table.end());
            }

            return reply;
        }

        // The firmware control structure is not one of the description tables.
        std::array<char, 4> table_signature{};
        memcpy(table_signature.data(), &request.table_id, sizeof(request.table_id));

        const std::string_view name{table_signature.data(), table_signature.size()};
        auto table = name == "FACS" ? std::vector<uint8_t>{} : acpi_table(name, processor_count);

        if (table.empty())
        {
            return {.status = STATUS_NOT_FOUND};
        }

        return {.status = STATUS_SUCCESS, .data = std::move(table)};
    }

    // --- the disk and its volumes -----------------------------------------------------------------------------------

    namespace
    {
        constexpr uint32_t ioctl_storage_check_verify = 0x002D4800;
        constexpr uint32_t ioctl_storage_check_verify2 = 0x002D0800;
        constexpr uint32_t ioctl_storage_get_media_types_ex = 0x002D0C04;
        constexpr uint32_t ioctl_storage_get_hotplug_info = 0x002D0C14;
        constexpr uint32_t ioctl_storage_get_device_number = 0x002D1080;
        constexpr uint32_t ioctl_storage_get_device_number_ex = 0x002D1104;
        constexpr uint32_t ioctl_storage_query_property = 0x002D1400;
        constexpr uint32_t ioctl_storage_read_capacity = 0x002D5140;
        constexpr uint32_t ioctl_disk_get_drive_geometry = 0x00070000;
        constexpr uint32_t ioctl_disk_is_writable = 0x00070024;
        constexpr uint32_t ioctl_disk_get_partition_info_ex = 0x00070048;
        constexpr uint32_t ioctl_disk_get_drive_layout_ex = 0x00070050;
        constexpr uint32_t ioctl_disk_get_drive_geometry_ex = 0x000700A0;
        constexpr uint32_t ioctl_disk_get_disk_attributes = 0x000700F0;
        constexpr uint32_t ioctl_disk_get_length_info = 0x0007405C;
        constexpr uint32_t ioctl_disk_check_verify = 0x00074800;
        constexpr uint32_t ioctl_disk_get_cache_information = 0x000740D4;

        constexpr uint32_t smart_get_version = 0x00074080;

        constexpr uint32_t ioctl_scsi_get_address = 0x00041018;
        constexpr uint32_t ioctl_volume_get_volume_disk_extents = 0x00560000;
        constexpr uint32_t ioctl_volume_is_clustered = 0x00560030;
        constexpr uint32_t ioctl_volume_get_gpt_attributes = 0x00560038;
        constexpr uint32_t ioctl_mountdev_query_unique_id = 0x004D0000;
        constexpr uint32_t ioctl_mountdev_query_device_name = 0x004D0008;
        constexpr uint32_t ioctl_mountdev_query_stable_guid = 0x004D0018;

        constexpr uint32_t fsctl_is_volume_mounted = 0x00090028;
        constexpr uint32_t fsctl_get_ntfs_volume_data = 0x00090064;

        constexpr uint32_t device_type_disk = 7;
        constexpr uint32_t bus_type_sata = 11;
        constexpr uint32_t fixed_media = 12;
        constexpr uint32_t tracks_per_cylinder = 255;
        constexpr uint32_t sectors_per_track = 63;
        constexpr uint32_t partition_style_gpt = 1;
        constexpr size_t partition_information_size = 144;

        constexpr ACCESS_MASK file_read_data = 0x0001;
        constexpr ACCESS_MASK file_write_data = 0x0002;

        // The types of the four partitions: EFI system, Microsoft reserved, basic data and Windows recovery.
        constexpr std::array<guid_bytes, 4> partition_types{
            {
                {0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B},
                {0x16, 0xE3, 0xC9, 0xE3, 0x5C, 0x0B, 0xB8, 0x4D, 0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15, 0xAE},
                {0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7},
                {0xA4, 0xBB, 0x94, 0xDE, 0xD1, 0x06, 0x40, 0x4D, 0xA1, 0x6A, 0xBF, 0xD5, 0x01, 0x79, 0xD6, 0xAC},
            },
        };

        constexpr std::array<std::u16string_view, 4>
            partition_names{u"EFI system partition", u"Microsoft reserved partition", u"Basic data partition", u""};

        constexpr std::array<uint64_t, 4>
            partition_attributes{0x8000000000000000ULL, 0x8000000000000000ULL, 0, 0x8000000000000001ULL};

        // What a request gives back: the data, or the reason there is none.
        struct storage_reply
        {
            NTSTATUS status{STATUS_SUCCESS};
            std::vector<uint8_t> data{};

            // The least room the caller has to have. Past that, it gets as much of the data as fits.
            size_t minimum{};

            // The status of a buffer under the minimum.
            NTSTATUS too_small{STATUS_BUFFER_TOO_SMALL};
        };

        storage_reply failure(const NTSTATUS status)
        {
            return {.status = status};
        }

        storage_reply whole(std::vector<uint8_t> data)
        {
            const auto size = data.size();
            return {.data = std::move(data), .minimum = size};
        }

        std::vector<uint8_t> geometry()
        {
            std::vector<uint8_t> data(24);

            put_at<uint64_t>(
                data, 0, disk_size / (uint64_t{tracks_per_cylinder} * sectors_per_track * bytes_per_sector)
            );

            put_at<uint32_t>(data, 8, fixed_media);
            put_at<uint32_t>(data, 12, tracks_per_cylinder);
            put_at<uint32_t>(data, 16, sectors_per_track);
            put_at<uint32_t>(data, 20, bytes_per_sector);

            return data;
        }

        // PARTITION_INFORMATION_EX of a partition, or of the disk as a whole when the number is 0.
        std::vector<uint8_t> partition_information(const machine_identity& identity, const uint32_t number)
        {
            std::vector<uint8_t> data(partition_information_size);
            put_at<uint32_t>(data, 0, partition_style_gpt);

            if (number == 0 || number > partitions.size())
            {
                put_at<uint64_t>(data, 16, disk_size);
                memcpy(data.data() + 48, identity.disk_id.data(), identity.disk_id.size());

                return data;
            }

            const auto index = number - 1;
            put_at<uint64_t>(data, 8, partitions[index].offset);
            put_at<uint64_t>(data, 16, partitions[index].length);
            put_at<uint32_t>(data, 24, number);

            memcpy(data.data() + 32, partition_types[index].data(), 16);
            memcpy(data.data() + 48, identity.partition_ids[index].data(), 16);
            put_at<uint64_t>(data, 64, partition_attributes[index]);
            memcpy(data.data() + 72, partition_names[index].data(), partition_names[index].size() * sizeof(char16_t));

            return data;
        }

        std::vector<uint8_t> device_descriptor(const machine_identity& identity)
        {
            // STORAGE_DEVICE_DESCRIPTOR as the storage port driver fills it: room for a vendor of 16 characters, a
            // product of 64, a revision of 16 and a serial number of 256. An ATA disk has no vendor, and its serial
            // number is right-aligned in twenty characters.
            constexpr size_t header = 40;
            constexpr size_t product_offset = header + 17;
            constexpr size_t revision_offset = product_offset + 65;
            constexpr size_t serial_offset = revision_offset + 17;
            constexpr size_t size = serial_offset + 257;

            const auto serial = std::string(20 - std::min<size_t>(identity.disk_serial.size(), 20), ' ')
                + identity.disk_serial;

            std::vector<uint8_t> data(size);
            put_at<uint32_t>(data, 0, static_cast<uint32_t>(header));
            put_at<uint32_t>(data, 4, static_cast<uint32_t>(size));
            data[11] = 1; // command queueing

            put_at<uint32_t>(data, 16, static_cast<uint32_t>(product_offset));
            put_at<uint32_t>(data, 20, static_cast<uint32_t>(revision_offset));
            put_at<uint32_t>(data, 24, static_cast<uint32_t>(serial_offset));
            put_at<uint32_t>(data, 28, bus_type_sata);

            memcpy(data.data() + product_offset, machine.disk_model.data(), machine.disk_model.size());
            memcpy(data.data() + revision_offset, machine.disk_firmware.data(), machine.disk_firmware.size());
            memcpy(data.data() + serial_offset, serial.data(), serial.size());

            return data;
        }

        std::vector<uint8_t> device_id_descriptor(const machine_identity& identity)
        {
            // STORAGE_DEVICE_ID_DESCRIPTOR with one identifier: the world wide name, in binary.
            std::vector<uint8_t> data(12 + 20 + identity.disk_name.size());
            put_at<uint32_t>(data, 0, 16);
            put_at<uint32_t>(data, 4, static_cast<uint32_t>(data.size()));
            put_at<uint32_t>(data, 8, 1);
            put_at<uint32_t>(data, 12, 1); // binary
            put_at<uint32_t>(data, 16, 3); // a name of the NAA format
            put_at<uint16_t>(data, 20, static_cast<uint16_t>(identity.disk_name.size()));

            memcpy(data.data() + 32, identity.disk_name.data(), identity.disk_name.size());

            return data;
        }

        std::vector<uint8_t> sized(const uint32_t size)
        {
            // The descriptors start with their version, which is their size, and their size.
            std::vector<uint8_t> data(size);
            put_at<uint32_t>(data, 0, size);
            put_at<uint32_t>(data, 4, size);

            return data;
        }

        storage_reply query_property(
            windows_emulator& win_emu,
            const io_device_context& context,
            const machine_identity& identity
        )
        {
            constexpr uint32_t query_standard = 0;
            constexpr uint32_t query_exists = 1;

            if (context.input_buffer_length < 12)
            {
                return failure(STATUS_INFO_LENGTH_MISMATCH);
            }

            const auto property = win_emu.emu().read_memory<uint32_t>(context.input_buffer);
            const auto query = win_emu.emu().read_memory<uint32_t>(context.input_buffer + 4);

            std::vector<uint8_t> data{};

            switch (property)
            {
            case 0: // the device
                data = device_descriptor(identity);
                break;

            case 1: // the AHCI controller
                data = sized(32);

                put_at<uint32_t>(data, 8, 0x00020000);
                put_at<uint32_t>(data, 12, 0x21);
                put_at<uint32_t>(data, 16, 1);

                data[20] = 1;
                data[22] = 1;
                data[23] = 1;
                data[24] = static_cast<uint8_t>(bus_type_sata);

                put_at<uint16_t>(data, 26, 1);
                data[30] = 1;
                data[31] = 1;
                break;

            case 2: // the device's identifiers
                data = device_id_descriptor(identity);
                break;

            case 3: {
                // STORAGE_DEVICE_UNIQUE_IDENTIFIER: the identifiers, then the device descriptor.
                const auto ids = device_id_descriptor(identity);
                const auto descriptor = device_descriptor(identity);

                data.resize(20);

                put_at<uint32_t>(data, 0, 1);
                put_at<uint32_t>(data, 4, static_cast<uint32_t>(20 + ids.size() + descriptor.size()));
                put_at<uint32_t>(data, 8, 20);
                put_at<uint32_t>(data, 12, static_cast<uint32_t>(20 + ids.size()));

                append(data, ids);
                append(data, descriptor);
                break;
            }

            case 4: // the write cache: on, and the user may turn it off
                data = sized(28);

                put_at<uint32_t>(data, 8, 2);
                put_at<uint32_t>(data, 12, 2);
                put_at<uint32_t>(data, 16, 2);
                put_at<uint32_t>(data, 20, 2);

                data[24] = 1;
                break;

            case 5: // the miniport, on the storage port driver
                data = sized(24);
                put_at<uint32_t>(data, 8, 1);
                data[12] = 1;
                data[13] = 1;
                put_at<uint16_t>(data, 14, 10);
                data[16] = 1;
                data[17] = 1;
                break;

            case 6: // the sectors
                data = sized(28);
                put_at<uint32_t>(data, 16, bytes_per_sector);
                put_at<uint32_t>(data, 20, bytes_per_physical_sector);
                break;

            case 7: // a hard disk: it seeks
                data = sized(12);
                data[8] = 1;
                break;

            case 8: // and it does not trim
                data = sized(12);
                break;

            case 11: // nor is it thinly provisioned
                data = sized(40);
                break;

            case 12: // power: idle power management, without a timeout
                data = sized(20);
                data[10] = 1;
                put_at<uint32_t>(data, 16, 0xFFFFFFFF);
                break;

            case 13:
                return failure(status_device_feature_not_supported);

            case 15: // the medium's product type: not one of the card formats
                data = sized(12);
                break;

            case 48: // the queue depth of the unit and of the controller
                data = sized(16);
                put_at<uint32_t>(data, 8, 32);
                put_at<uint32_t>(data, 12, 32);
                break;

            case 49:
            case 50:
                // The protocol's own data, which this query has no room to ask for.
                return failure(STATUS_INVALID_PARAMETER_1);

            default:
                return failure(status_invalid_device_request);
            }

            if (query == query_exists)
            {
                return {};
            }

            if (query != query_standard)
            {
                return failure(STATUS_NOT_SUPPORTED);
            }

            // A caller asks with a buffer for the header alone to learn the size, and gets as much as fits.
            return {.data = std::move(data)};
        }

        constexpr std::u16string_view volume_device_prefix = u"HarddiskVolume";

        // \Device\Harddisk0\DR0, or the volume on one of the disk's partitions.
        class storage_device final : public stateless_device
        {
          public:
            storage_device(std::u16string name, const uint32_t partition)
                : name_(std::move(name)),
                  partition_(partition)
            {
            }

            NTSTATUS io_control(windows_emulator& win_emu, const io_device_context& context) override
            {
                // The I/O manager refuses a request whose control code asks for an access the file was not opened with.
                const auto required = (context.io_control_code >> 14) & 3;

                if (((required & 1) && !(context.granted_access & file_read_data))
                    || ((required & 2) && !(context.granted_access & file_write_data)))
                {
                    return STATUS_ACCESS_DENIED;
                }

                if (context.io_control_code == ioctl_mountdev_query_device_name)
                {
                    return this->query_device_name(win_emu, context);
                }

                const auto reply = this->handle(win_emu, context);

                if (reply.status != STATUS_SUCCESS)
                {
                    return reply.status;
                }

                if (context.output_buffer_length < reply.minimum)
                {
                    return reply.too_small;
                }

                const auto copied = std::min<size_t>(context.output_buffer_length, reply.data.size());

                if (copied)
                {
                    win_emu.emu().write_memory(context.output_buffer, reply.data.data(), copied);
                }

                if (context.io_status_block)
                {
                    IO_STATUS_BLOCK<EmulatorTraits<Emu64>> block{};
                    block.Information = copied;
                    context.io_status_block.write(block);
                }

                return STATUS_SUCCESS;
            }

          private:
            std::u16string name_{};

            // 0 for the disk.
            uint32_t partition_{};

            // IOCTL_MOUNTDEV_QUERY_DEVICE_NAME: the length of the name, then the name. A buffer with room for the
            // length and not for the name gets the length and STATUS_BUFFER_OVERFLOW; one with no room for the length
            // and a character is refused.
            NTSTATUS query_device_name(windows_emulator& win_emu, const io_device_context& context) const
            {
                const auto path = u"\\Device\\" + this->name_;
                const auto name_length = static_cast<uint16_t>(path.size() * sizeof(char16_t));

                if (!context.output_buffer || context.output_buffer_length < sizeof(name_length) + sizeof(char16_t))
                {
                    return STATUS_INVALID_PARAMETER;
                }

                win_emu.emu().write_memory(context.output_buffer, name_length);

                const auto fits = context.output_buffer_length >= sizeof(name_length) + name_length;

                if (fits)
                {
                    win_emu.emu().write_memory(context.output_buffer + sizeof(name_length), path.data(), name_length);
                }

                if (context.io_status_block)
                {
                    IO_STATUS_BLOCK<EmulatorTraits<Emu64>> block{};
                    block.Information = sizeof(name_length) + (fits ? name_length : 0);
                    context.io_status_block.write(block);
                }

                return fits ? STATUS_SUCCESS : STATUS_BUFFER_OVERFLOW;
            }

            bool is_volume() const
            {
                return this->partition_ != 0;
            }

            // A volume other than the system's is described with the system partition's place on the disk.
            uint32_t layout_partition() const
            {
                return this->partition_ <= partitions.size() ? this->partition_ : system_partition_number;
            }

            uint64_t length() const
            {
                return this->is_volume() ? partitions[this->layout_partition() - 1].length : disk_size;
            }

            // The volumes are numbered after their drive letters.
            char drive() const
            {
                return static_cast<char>('a' + (this->partition_ - 1) % 26);
            }

            storage_reply handle(windows_emulator& win_emu, const io_device_context& context) const
            {
                const auto& identity = win_emu.hardware();

                switch (context.io_control_code)
                {
                case ioctl_storage_query_property:
                    return query_property(win_emu, context, identity);

                case ioctl_storage_get_device_number: {
                    std::vector<uint8_t> data(12);
                    put_at<uint32_t>(data, 0, device_type_disk);
                    put_at<uint32_t>(data, 8, this->partition_);

                    return whole(std::move(data));
                }

                case ioctl_storage_get_device_number_ex:
                    return failure(STATUS_BUFFER_TOO_SMALL);

                case ioctl_storage_get_hotplug_info: {
                    std::vector<uint8_t> data(8);
                    put_at<uint32_t>(data, 0, 8);

                    return whole(std::move(data));
                }

                case ioctl_storage_get_media_types_ex: {
                    // GET_MEDIA_TYPES with one DEVICE_MEDIA_INFO: the geometry, one side, mounted, read and write.
                    std::vector<uint8_t> data(8);
                    put_at<uint32_t>(data, 0, device_type_disk);
                    put_at<uint32_t>(data, 4, 1);
                    append(data, geometry());
                    data.resize(40);
                    put_at<uint32_t>(data, 32, 1);
                    put_at<uint32_t>(data, 36, 0x80000008);

                    return whole(std::move(data));
                }

                case ioctl_storage_read_capacity: {
                    std::vector<uint8_t> data(32);
                    put_at<uint32_t>(data, 0, 32);
                    put_at<uint32_t>(data, 4, 32);
                    put_at<uint32_t>(data, 8, bytes_per_sector);
                    put_at<uint64_t>(data, 16, this->length() / bytes_per_sector);
                    put_at<uint64_t>(data, 24, this->length());

                    return whole(std::move(data));
                }

                case ioctl_disk_get_drive_geometry:
                    return whole(geometry());

                case ioctl_disk_get_drive_geometry_ex: {
                    // DISK_GEOMETRY_EX: the geometry and the size, then - where there is room for each - how the disk
                    // is partitioned and how its geometry was found.
                    auto data = geometry();
                    data.resize(32);
                    put_at<uint64_t>(data, 24, this->length());

                    if (context.output_buffer_length >= 56)
                    {
                        data.resize(56);
                        put_at<uint32_t>(data, 32, 24);
                        put_at<uint32_t>(data, 36, partition_style_gpt);
                        memcpy(data.data() + 40, identity.disk_id.data(), identity.disk_id.size());
                    }

                    if (context.output_buffer_length >= 112)
                    {
                        data.resize(112);
                        put_at<uint32_t>(data, 56, 56);
                    }

                    return {.data = std::move(data), .minimum = 32};
                }

                case ioctl_disk_get_length_info: {
                    std::vector<uint8_t> data(8);
                    put_at<uint64_t>(data, 0, this->length());

                    return whole(std::move(data));
                }

                case ioctl_disk_get_partition_info_ex:
                    return whole(partition_information(identity, this->is_volume() ? this->layout_partition() : 0));

                case ioctl_disk_get_drive_layout_ex: {
                    // DRIVE_LAYOUT_INFORMATION_EX of a GPT disk: its identifier, the usable part and the partitions.
                    std::vector<uint8_t> data(48);
                    put_at<uint32_t>(data, 0, partition_style_gpt);
                    put_at<uint32_t>(data, 4, static_cast<uint32_t>(partitions.size()));
                    memcpy(data.data() + 8, identity.disk_id.data(), identity.disk_id.size());

                    put_at<uint64_t>(data, 24, uint64_t{34} * bytes_per_sector);
                    put_at<uint64_t>(data, 32, disk_size - uint64_t{67} * bytes_per_sector);
                    put_at<uint32_t>(data, 40, 128);

                    for (uint32_t i = 1; i <= partitions.size(); ++i)
                    {
                        append(data, partition_information(identity, i));
                    }

                    return whole(std::move(data));
                }

                case ioctl_disk_get_disk_attributes: {
                    std::vector<uint8_t> data(16);
                    put_at<uint32_t>(data, 0, 16);

                    return whole(std::move(data));
                }

                case ioctl_disk_get_cache_information: {
                    // DISK_CACHE_INFORMATION: the read and the write cache are on.
                    std::vector<uint8_t> data(24);
                    data[1] = 1;
                    data[2] = 1;

                    return whole(std::move(data));
                }

                case smart_get_version: {
                    // GETVERSIONINPARAMS: a drive on the first channel that takes ATA, ATAPI and SMART commands.
                    std::vector<uint8_t> data(24);
                    data[0] = 1;
                    data[1] = 1;
                    data[3] = 1;

                    put_at<uint32_t>(data, 4, 7);

                    return whole(std::move(data));
                }

                case ioctl_scsi_get_address: {
                    // The first unit of the first bus of the first port.
                    std::vector<uint8_t> data(8);
                    put_at<uint32_t>(data, 0, 8);

                    return whole(std::move(data));
                }

                case ioctl_storage_check_verify:
                case ioctl_storage_check_verify2:
                case ioctl_disk_check_verify:
                case ioctl_disk_is_writable:
                    return {};

                case ioctl_volume_is_clustered:
                    return failure(STATUS_UNSUCCESSFUL);

                default:
                    break;
                }

                if (this->is_volume())
                {
                    return this->handle_volume(win_emu, context);
                }

                // What the disk says to a request that is for a volume.
                return failure(
                    context.io_control_code == ioctl_mountdev_query_unique_id ? STATUS_INVALID_PARAMETER
                                                                              : status_invalid_device_request
                );
            }

            storage_reply handle_volume(windows_emulator& win_emu, const io_device_context& context) const
            {
                const auto& identity = win_emu.hardware();
                const auto& location = partitions[this->layout_partition() - 1];
                const auto id = volume_id(identity, this->drive());

                switch (context.io_control_code)
                {
                case ioctl_volume_get_volume_disk_extents: {
                    // VOLUME_DISK_EXTENTS: one extent, on the disk.
                    std::vector<uint8_t> data(32);
                    put_at<uint32_t>(data, 0, 1);
                    put_at<uint64_t>(data, 16, location.offset);
                    put_at<uint64_t>(data, 24, location.length);

                    auto reply = whole(std::move(data));
                    reply.too_small = STATUS_INVALID_PARAMETER;

                    return reply;
                }

                case ioctl_volume_get_gpt_attributes:
                    return whole(std::vector<uint8_t>(8));

                case ioctl_mountdev_query_unique_id: {
                    // "DMIO:ID:" and the partition's identifier, which is how the mount manager knows a GPT volume.
                    constexpr std::string_view prefix = "DMIO:ID:";
                    std::vector<uint8_t> data(2);

                    put_at<uint16_t>(data, 0, static_cast<uint16_t>(prefix.size() + id.size()));
                    data.insert(data.end(), prefix.begin(), prefix.end());
                    append(data, id);

                    return whole(std::move(data));
                }

                case ioctl_mountdev_query_stable_guid:
                    return whole(std::vector<uint8_t>(id.begin(), id.end()));

                case fsctl_is_volume_mounted:
                    // The file system answers on a volume that was opened for its data.
                    return (context.granted_access & file_read_data) ? storage_reply{}
                                                                     : failure(status_invalid_device_request);

                case fsctl_get_ntfs_volume_data: {
                    if (!(context.granted_access & file_read_data))
                    {
                        return failure(status_invalid_device_request);
                    }

                    // NTFS_VOLUME_DATA_BUFFER
                    std::vector<uint8_t> data(96);
                    put_at<uint64_t>(data, 0, volume_long_serial(identity, this->drive()));
                    put_at<uint64_t>(data, 8, location.length / bytes_per_sector - 1);
                    put_at<uint64_t>(data, 16, volume_cluster_count);
                    put_at<uint64_t>(data, 24, volume_free_cluster_count);
                    put_at<uint64_t>(data, 32, 4096);
                    put_at<uint32_t>(data, 40, bytes_per_sector);
                    put_at<uint32_t>(data, 44, bytes_per_cluster);
                    put_at<uint32_t>(data, 48, 1024);
                    put_at<uint64_t>(data, 56, 0x3FB00000);
                    put_at<uint64_t>(data, 64, 0xC0000);
                    put_at<uint64_t>(data, 72, 2);
                    put_at<uint64_t>(data, 80, 0xFF8E0);
                    put_at<uint64_t>(data, 88, 0x10C820);

                    return whole(std::move(data));
                }

                default:
                    return failure(status_invalid_device_request);
                }
            }
        };
    }

    bool is_volume_device(const std::u16string_view device)
    {
        if (!device.starts_with(volume_device_prefix) || device.size() == volume_device_prefix.size()
            || device.size() > volume_device_prefix.size() + 3)
        {
            return false;
        }

        return std::ranges::all_of(device.substr(volume_device_prefix.size()), [](const char16_t c) {
            return c >= u'0' && c <= u'9';
        });
    }

    std::unique_ptr<io_device> create_disk_device(const device_creation_context&)
    {
        return std::make_unique<storage_device>(std::u16string(disk_device_name), 0);
    }

    std::unique_ptr<io_device> create_volume_device(const device_creation_context& context)
    {
        uint32_t number = 0;

        if (is_volume_device(context.device_name))
        {
            for (const auto digit : context.device_name.substr(volume_device_prefix.size()))
            {
                number = number * 10 + static_cast<uint32_t>(digit - u'0');
            }
        }

        // Without a number - which only a test that makes every kind of device gives - it is the system volume.
        const auto partition = number ? number : system_partition_number;

        return std::make_unique<storage_device>(
            std::u16string(volume_device_prefix) + u8_to_u16(std::to_string(partition)), partition
        );
    }

    std::optional<ACCESS_MASK> storage_access(const ACCESS_MASK desired_access, const bool elevated)
    {
        constexpr ACCESS_MASK generic_read = 0x80000000;
        constexpr ACCESS_MASK generic_write = 0x40000000;
        constexpr ACCESS_MASK generic_execute = 0x20000000;
        constexpr ACCESS_MASK generic_all = 0x10000000;

        constexpr ACCESS_MASK maximum_allowed = 0x02000000;

        constexpr ACCESS_MASK file_generic_read = 0x00120089;
        constexpr ACCESS_MASK file_generic_write = 0x00120116;
        constexpr ACCESS_MASK file_generic_execute = 0x001200A0;
        constexpr ACCESS_MASK file_all_access = 0x001F01FF;

        // The device's security descriptor lets everyone execute - which is enough to ask the device about itself -
        // and administrators do anything.
        const auto allowed = elevated ? file_all_access : file_generic_execute;

        auto access = desired_access
            & ~(generic_read | generic_write | generic_execute | generic_all | maximum_allowed);

        access |= (desired_access & generic_read) ? file_generic_read : 0;
        access |= (desired_access & generic_write) ? file_generic_write : 0;
        access |= (desired_access & generic_execute) ? file_generic_execute : 0;
        access |= (desired_access & generic_all) ? file_all_access : 0;
        access |= (desired_access & maximum_allowed) ? allowed : 0;

        if (access & ~allowed)
        {
            return std::nullopt;
        }

        return access;
    }
}
