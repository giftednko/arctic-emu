#include "../std_include.hpp"
#include "hardware_profile.hpp"

#include "cpu_profile.hpp"
#include "../registry/registry_manager.hpp"

// What the registry says about the hardware (hardware_profile.hpp). The hives of an emulation root were saved on some
// machine, mostly a virtual one, and describe that machine: its firmware, its processors, its disks and the devices
// its hypervisor gave it. The parts that describe hardware are replaced here with the ones of the emulated machine, in
// the registry's overlay, so that the hive files stay as they are.

namespace sogen::hardware_profile
{
    namespace
    {
        using namespace std::string_view_literals;
        using key_path = std::filesystem::path;

        constexpr std::string_view class_system = "{4d36e97d-e325-11ce-bfc1-08002be10318}";
        constexpr std::string_view class_display = "{4d36e968-e325-11ce-bfc1-08002be10318}";
        constexpr std::string_view class_net = "{4d36e972-e325-11ce-bfc1-08002be10318}";
        constexpr std::string_view class_disk = "{4d36e967-e325-11ce-bfc1-08002be10318}";
        constexpr std::string_view class_storage_controller = "{4d36e96a-e325-11ce-bfc1-08002be10318}";
        constexpr std::string_view class_usb = "{36fc9e60-c465-11cf-8056-444553540000}";
        constexpr std::string_view class_keyboard = "{4d36e96b-e325-11ce-bfc1-08002be10318}";
        constexpr std::string_view class_processor = "{50127dc3-0f36-415e-a6cc-4cb3be910b65}";
        constexpr std::string_view class_computer = "{4d36e966-e325-11ce-bfc1-08002be10318}";

        constexpr std::string_view no_container = "{00000000-0000-0000-ffff-ffffffffffff}";
        constexpr std::string_view video_adapter_key = "{5B45201D-F2F2-4F3B-85BB-30FF1F953599}";

        constexpr std::string_view display_name = "Intel(R) UHD Graphics 610";
        constexpr std::string_view network_name = "Realtek PCIe GbE Family Controller";
        constexpr std::string_view network_device = R"(PCI\VEN_10EC&DEV_8168&SUBSYS_86771043&REV_15)";
        constexpr std::string_view network_instance = "01000000684CE00000";

        // What a hypervisor's devices are called. Words such as "virtual" alone are not among them: a physical machine
        // has its virtual buses and adapters too.
        constexpr std::array guest_words{
            "vmbus"sv,        "hyper-v"sv,     "hyperv"sv,          "hyper_v"sv,
            "vmware"sv,       "vbox"sv,        "virtualbox"sv,      "qemu"sv,
            "virtio"sv,       "bochs"sv,       "parallels"sv,       "ven_1414"sv,
            "ven_15ad"sv,     "ven_80ee"sv,    "ven_1af4"sv,        "ven_1234"sv,
            "ven_1b36"sv,     "ven_5853"sv,    "virtual_disk"sv,    "virtual_dvd"sv,
            "virtual disk"sv, "virtual dvd"sv, "virtual machine"sv, "virtual ethernet"sv,
            "xenbus"sv,       "red hat"sv,     "vrtual"sv,          "msft&prod"sv,
            "gen_counter"sv,
        };

        std::string lower(const std::string_view text)
        {
            std::string result(text);

            for (auto& c : result)
            {
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            }

            return result;
        }

        bool names_guest_device(const std::string_view text)
        {
            const auto lowered = lower(text);

            return std::ranges::any_of(guest_words, [&](const std::string_view word) {
                return lowered.find(word) != std::string::npos;
            });
        }

        std::u16string widen(const std::string_view text)
        {
            return {text.begin(), text.end()};
        }

        key_path operator+(const key_path& base, const std::string_view component)
        {
            return base / key_path{widen(component)};
        }

        std::string join(const std::initializer_list<std::string_view> parts)
        {
            std::string result{};

            for (const auto part : parts)
            {
                result += part;
            }

            return result;
        }

        std::string hex(const uint32_t value, const int width)
        {
            std::array<char, 16> text{};
            snprintf(text.data(), text.size(), "%0*X", width, value);

            return text.data();
        }

        // A key of the registry that takes values.
        class key_writer
        {
          public:
            key_writer(registry_manager& registry, std::optional<registry_key> key)
                : registry_(&registry),
                  key_(std::move(key))
            {
            }

            explicit operator bool() const
            {
                return this->key_.has_value();
            }

            const key_writer& string(
                const std::string_view name,
                const std::string_view value,
                const uint32_t type = REG_SZ
            ) const
            {
                const auto text = widen(value);
                return this->set(name, type, std::as_bytes(std::span{text.data(), text.size() + 1}));
            }

            const key_writer& strings(const std::string_view name, const std::span<const std::string> values) const
            {
                std::u16string text{};

                for (const auto& value : values)
                {
                    text += widen(value);
                    text.push_back(u'\0');
                }

                return this->set(name, REG_MULTI_SZ, std::as_bytes(std::span{text.data(), text.size() + 1}));
            }

            const key_writer& strings(
                const std::string_view name,
                const std::initializer_list<std::string> values
            ) const
            {
                return this->strings(name, std::span{values.begin(), values.size()});
            }

            const key_writer& number(const std::string_view name, const uint32_t value) const
            {
                return this->set(name, REG_DWORD, std::as_bytes(std::span{&value, 1}));
            }

            const key_writer& large_number(const std::string_view name, const uint64_t value) const
            {
                return this->set(name, REG_QWORD, std::as_bytes(std::span{&value, 1}));
            }

            const key_writer& binary(
                const std::string_view name,
                const std::span<const uint8_t> value,
                const uint32_t type = REG_BINARY
            ) const
            {
                return this->set(name, type, std::as_bytes(value));
            }

            const key_writer& remove(const std::string_view name) const
            {
                if (this->key_)
                {
                    this->registry_->delete_value(*this->key_, name);
                }

                return *this;
            }

            // Takes away every value the key has in the hive.
            const key_writer& clear() const
            {
                if (!this->key_)
                {
                    return *this;
                }

                std::vector<std::string> names{};

                for (size_t i = 0; i < this->registry_->get_value_count(*this->key_); ++i)
                {
                    if (const auto value = this->registry_->get_value(*this->key_, i))
                    {
                        names.emplace_back(value->name);
                    }
                }

                for (const auto& name : names)
                {
                    this->registry_->delete_value(*this->key_, name);
                }

                return *this;
            }

          private:
            registry_manager* registry_{};
            std::optional<registry_key> key_{};

            const key_writer& set(
                const std::string_view name,
                const uint32_t type,
                const std::span<const std::byte> data
            ) const
            {
                if (this->key_)
                {
                    this->registry_->set_value(*this->key_, std::string(name), type, data);
                }

                return *this;
            }
        };

        class editor
        {
          public:
            explicit editor(registry_manager& registry)
                : registry_(&registry)
            {
            }

            std::optional<registry_key> find(const key_path& location) const
            {
                return this->registry_->get_key(utils::path_key{location});
            }

            // The key, created if the hive it belongs to is there.
            key_writer make(const key_path& location) const
            {
                return {*this->registry_, this->registry_->create_key(location)};
            }

            std::vector<std::string> children(const key_path& location) const
            {
                std::vector<std::string> names{};
                const auto key = this->find(location);

                if (!key)
                {
                    return names;
                }

                const auto count = this->registry_->get_sub_key_count(*key);

                for (size_t i = 0; i < count; ++i)
                {
                    if (const auto name = this->registry_->get_sub_key_name(*key, i))
                    {
                        names.emplace_back(*name);
                    }
                }

                return names;
            }

            // The text of a value, or of the first string of a list.
            std::string text(const key_path& location, const std::string_view value) const
            {
                const auto key = this->find(location);

                if (!key)
                {
                    return {};
                }

                const auto entry = this->registry_->get_value(*key, value);

                if (!entry || (entry->type != REG_SZ && entry->type != REG_MULTI_SZ && entry->type != REG_EXPAND_SZ))
                {
                    return {};
                }

                std::string result{};

                for (size_t i = 0; i + 1 < entry->data.size(); i += 2)
                {
                    const auto c = static_cast<char16_t>(
                        static_cast<uint8_t>(entry->data[i]) | (static_cast<uint8_t>(entry->data[i + 1]) << 8)
                    );

                    if (!c)
                    {
                        break;
                    }

                    result.push_back(c < 0x80 ? static_cast<char>(c) : '?');
                }

                return result;
            }

            // Hides a key and everything under it. A key that is made again afterwards starts empty.
            void hide(const key_path& location) const
            {
                if (const auto key = this->find(location))
                {
                    this->registry_->discard_key(*key);
                }
            }

            void hide_children(const key_path& location) const
            {
                for (const auto& child : this->children(location))
                {
                    this->hide(location + child);
                }
            }

            template <typename Predicate>
            void hide_children_if(const key_path& location, const Predicate& predicate) const
            {
                for (const auto& child : this->children(location))
                {
                    if (predicate(child))
                    {
                        this->hide(location + child);
                    }
                }
            }

          private:
            registry_manager* registry_{};
        };

        // --- the device tree
        // ------------------------------------------------------------------------------------------

        struct pci_device
        {
            uint16_t vendor;
            uint16_t device;
            uint32_t subsystem;
            uint8_t revision;
            uint32_t class_code;
            uint8_t slot;
            uint8_t function;
            std::string_view description;
            std::string_view manufacturer;
            std::string_view service;
            std::string_view device_class;
        };

        constexpr uint32_t board_subsystem = 0x86941043;

        // A device of the first PCI bus, in the order the table below is written in.
        constexpr pci_device on_board(
            const uint16_t vendor,
            const uint16_t device,
            const uint32_t subsystem,
            const uint8_t revision,
            const uint32_t class_code,
            const uint8_t slot,
            const uint8_t function,
            const std::string_view description,
            const std::string_view manufacturer,
            const std::string_view service,
            const std::string_view device_class
        )
        {
            return {
                .vendor = vendor,
                .device = device,
                .subsystem = subsystem,
                .revision = revision,
                .class_code = class_code,
                .slot = slot,
                .function = function,
                .description = description,
                .manufacturer = manufacturer,
                .service = service,
                .device_class = device_class,
            };
        }

        // What is on the board's first PCI bus: the processor's own devices, then the chipset's.
        constexpr std::array<pci_device, 12> pci_devices{
            {
                on_board(
                    0x8086,
                    0x3E0F,
                    board_subsystem,
                    0x08,
                    0x060000,
                    0x00,
                    0,
                    "PCI standard host CPU bridge",
                    "(Standard system devices)",
                    "",
                    class_system
                ),
                on_board(
                    0x8086,
                    0x3E90,
                    board_subsystem,
                    0x00,
                    0x030000,
                    0x02,
                    0,
                    display_name,
                    "Intel Corporation",
                    "igfx",
                    class_display
                ),
                on_board(
                    0x8086,
                    0xA379,
                    board_subsystem,
                    0x10,
                    0x118000,
                    0x12,
                    0,
                    "Intel(R) Thermal Subsystem - A379",
                    "Intel",
                    "",
                    class_system
                ),
                on_board(
                    0x8086,
                    0xA36D,
                    board_subsystem,
                    0x10,
                    0x0C0330,
                    0x14,
                    0,
                    "Intel(R) USB 3.1 eXtensible Host Controller - 1.10 (Microsoft)",
                    "Generic USB xHCI Host Controller",
                    "USBXHCI",
                    class_usb
                ),
                on_board(
                    0x8086,
                    0xA36F,
                    board_subsystem,
                    0x10,
                    0x050000,
                    0x14,
                    2,
                    "PCI standard RAM Controller",
                    "(Standard system devices)",
                    "",
                    class_system
                ),
                on_board(
                    0x8086,
                    0xA360,
                    board_subsystem,
                    0x10,
                    0x078000,
                    0x16,
                    0,
                    "Intel(R) Management Engine Interface",
                    "Intel",
                    "MEIx64",
                    class_system
                ),
                on_board(
                    0x8086,
                    0xA352,
                    board_subsystem,
                    0x10,
                    0x010601,
                    0x17,
                    0,
                    "Standard SATA AHCI Controller",
                    "Standard SATA AHCI Controller",
                    "storahci",
                    class_storage_controller
                ),
                on_board(
                    0x8086,
                    0xA33C,
                    board_subsystem,
                    0xF0,
                    0x060400,
                    0x1C,
                    4,
                    "Intel(R) PCI Express Root Port #5 - A33C",
                    "Intel",
                    "pci",
                    class_system
                ),
                on_board(
                    0x8086,
                    0xA308,
                    board_subsystem,
                    0x10,
                    0x060100,
                    0x1F,
                    0,
                    "Intel(R) LPC Controller (B360) - A308",
                    "Intel",
                    "msisadrv",
                    class_system
                ),
                on_board(
                    0x8086,
                    0xA348,
                    0x87231043,
                    0x10,
                    0x040300,
                    0x1F,
                    3,
                    "High Definition Audio Controller",
                    "Microsoft",
                    "HDAudBus",
                    class_system
                ),
                on_board(
                    0x8086,
                    0xA323,
                    board_subsystem,
                    0x10,
                    0x0C0500,
                    0x1F,
                    4,
                    "Intel(R) SMBus - A323",
                    "Intel",
                    "",
                    class_system
                ),
                on_board(
                    0x8086,
                    0xA324,
                    board_subsystem,
                    0x10,
                    0x0C8000,
                    0x1F,
                    5,
                    "Intel(R) SPI (flash) Controller - A324",
                    "Intel",
                    "",
                    class_system
                ),
            },
        };

        struct acpi_device
        {
            std::string_view id;
            std::string_view instance;
            std::string_view description;
            std::string_view service;
            std::string_view device_class;
        };

        constexpr std::string_view bridge_children = "4&1a0e23b3&0";

        constexpr acpi_device in_namespace(
            const std::string_view id,
            const std::string_view instance,
            const std::string_view description,
            const std::string_view service,
            const std::string_view device_class
        )
        {
            return {
                .id = id,
                .instance = instance,
                .description = description,
                .service = service,
                .device_class = device_class,
            };
        }

        // The devices of the ACPI namespace (the DSDT of hardware_profile.cpp).
        constexpr std::array<acpi_device, 12> acpi_devices{
            {
                in_namespace("PNP0A08", "0", "PCI Express Root Complex", "pci", class_system),
                in_namespace("PNP0000", bridge_children, "Programmable interrupt controller", "", class_system),
                in_namespace("PNP0100", bridge_children, "System timer", "", class_system),
                in_namespace("PNP0103", bridge_children, "High precision event timer", "", class_system),
                in_namespace("PNP0B00", bridge_children, "System CMOS/real time clock", "", class_system),
                in_namespace("PNP0800", bridge_children, "System speaker", "", class_system),
                in_namespace("PNP0C04", bridge_children, "Numeric data processor", "", class_system),
                in_namespace("PNP0303", bridge_children, "Standard PS/2 Keyboard", "i8042prt", class_keyboard),
                in_namespace("PNP0C02", "111", "Motherboard resources", "", class_system),
                in_namespace("PNP0C0C", "2&daba3ff&1", "ACPI Power Button", "", class_system),
                in_namespace("FixedButton", "2&daba3ff&1", "ACPI Fixed Feature Button", "", class_system),
                in_namespace("ThermalZone", "TZ00", "ACPI Thermal Zone", "", class_system),
            },
        };

        std::string pci_key_name(const pci_device& device)
        {
            return "VEN_" + hex(device.vendor, 4) + "&DEV_" + hex(device.device, 4) + "&SUBSYS_"
                + hex(device.subsystem, 8) + "&REV_" + hex(device.revision, 2);
        }

        void describe_device(
            const key_writer& key,
            const std::string_view description,
            const std::string_view manufacturer,
            const std::string_view service,
            const std::string_view device_class,
            const uint32_t class_index
        )
        {
            key.string("DeviceDesc", description)
                .string("Mfg", manufacturer)
                .string("ClassGUID", device_class)
                .string("Driver", std::string(device_class) + "\\" + hex(class_index, 4))
                .string("ContainerID", no_container)
                .number("ConfigFlags", 0);

            if (!service.empty())
            {
                key.string("Service", service);
            }
        }

        void write_pci_devices(const editor& registry, const key_path& enumeration)
        {
            const auto bus = enumeration + "PCI";
            registry.hide_children(bus);

            uint32_t class_index = 0;

            for (const auto& device : pci_devices)
            {
                const auto vendor = "PCI\\VEN_" + hex(device.vendor, 4);
                const auto id = join({vendor, "&DEV_", hex(device.device, 4)});
                const auto subsystem = "&SUBSYS_" + hex(device.subsystem, 8);
                const auto revision = "&REV_" + hex(device.revision, 2);
                const auto base_class = hex(device.class_code >> 8, 4);
                const auto full_class = hex(device.class_code, 6);

                const auto instance = "3&11583659&0&"
                    + hex(static_cast<uint32_t>((device.slot << 3) | device.function), 2);

                const auto location = join({
                    "@System32\\drivers\\pci.sys,#65536;PCI bus %1, device %2, function %3;(0,",
                    std::to_string(device.slot),
                    ",",
                    std::to_string(device.function),
                    ")",
                });

                const auto key = registry.make(bus + pci_key_name(device) + instance);

                describe_device(
                    key, device.description, device.manufacturer, device.service, device.device_class, class_index++
                );

                key.strings(
                       "HardwareID",
                       {
                           join({id, subsystem, revision}),
                           id + subsystem,
                           join({id, "&CC_", full_class}),
                           join({id, "&CC_", base_class}),
                       }
                )
                    .strings(
                        "CompatibleIDs",
                        {
                            id + revision,
                            id,
                            join({vendor, "&CC_", full_class}),
                            join({vendor, "&CC_", base_class}),
                            vendor,
                            "PCI\\CC_" + full_class,
                            "PCI\\CC_" + base_class,
                        }
                    )
                    .string("LocationInformation", location)
                    .number("Capabilities", 0)
                    .number("UINumber", device.slot)
                    .number("Address", (static_cast<uint32_t>(device.slot) << 16) | device.function);
            }

            // The network adapter, behind the root port. Its instance is the serial number of the device, which every
            // adapter of the kind has the same.
            const auto adapter = std::string(network_device.substr(4));
            const auto key = registry.make(bus + adapter + network_instance);

            describe_device(key, network_name, "Realtek", "rt640x64", class_net, 0);

            key.strings(
                   "HardwareID",
                   {
                       std::string(network_device),
                       R"(PCI\VEN_10EC&DEV_8168&SUBSYS_86771043)",
                       R"(PCI\VEN_10EC&DEV_8168&CC_020000)",
                       R"(PCI\VEN_10EC&DEV_8168&CC_0200)",
                   }
            )
                .strings(
                    "CompatibleIDs",
                    {
                        R"(PCI\VEN_10EC&DEV_8168&REV_15)",
                        R"(PCI\VEN_10EC&DEV_8168)",
                        R"(PCI\VEN_10EC&CC_020000)",
                        R"(PCI\VEN_10EC&CC_0200)",
                        R"(PCI\VEN_10EC)",
                        R"(PCI\CC_020000)",
                        R"(PCI\CC_0200)",
                    }
                )
                .string(
                    "LocationInformation",
                    "@System32\\drivers\\pci.sys,#65536;PCI bus %1, device %2, function %3;(2,0,0)"
                )
                .string("FriendlyName", network_name)
                .number("Capabilities", 0)
                .number("UINumber", 0)
                .number("Address", 0);
        }

        void write_acpi_devices(const editor& registry, const key_path& enumeration, const uint32_t processor_count)
        {
            const auto bus = enumeration + "ACPI";
            registry.hide_children(bus);

            uint32_t class_index = 20;

            for (const auto& device : acpi_devices)
            {
                const auto key = registry.make(bus + device.id + device.instance);

                describe_device(
                    key,
                    device.description,
                    "(Standard system devices)",
                    device.service,
                    device.device_class,
                    class_index++
                );

                key.strings("HardwareID", {"ACPI\\" + std::string(device.id), "*" + std::string(device.id)})
                    .number("Capabilities", 0);
            }

            // The processors: the key is named after the vendor, the family and model, and the processor's name.
            const auto brand = processor_brand(processor_count);
            auto name = "GenuineIntel_-_Intel64_Family_6_Model_158_-_" + brand;

            std::ranges::replace(name, ' ', '_');

            for (uint32_t i = 0; i < processor_count; ++i)
            {
                const auto key = registry.make(bus + name + ("_" + std::to_string(i)));
                describe_device(key, "Intel Processor", "Intel", "intelppm", class_processor, i);

                key.string("FriendlyName", brand)
                    .strings(
                        "HardwareID",
                        {
                            "ACPI\\GenuineIntel_-_Intel64_Family_6_Model_158",
                            "*GenuineIntel_-_Intel64_Family_6_Model_158",
                            "ACPI\\GenuineIntel_-_Intel64_Family_6",
                            "*GenuineIntel_-_Intel64_Family_6",
                            "ACPI\\GenuineIntel_-_Intel64",
                            "*GenuineIntel_-_Intel64",
                        }
                    )
                    .strings("CompatibleIDs", {"ACPI\\Processor"})
                    .number("Capabilities", 0);
            }

            const auto hal = enumeration + "ACPI_HAL";
            registry.hide_children(hal);

            const auto system = registry.make(hal + "PNP0C08" + "0");
            describe_device(system, "Microsoft ACPI-Compliant System", "Microsoft", "ACPI", class_system, 19);
            system.strings("HardwareID", {"ACPI_HAL\\PNP0C08", "*PNP0C08"}).number("Capabilities", 0);

            // The computer itself is a device of the root.
            const auto computer = registry.make(enumeration + "ROOT" + "ACPI_HAL" + "0000");

            describe_device(
                computer, "ACPI x64-based PC", "(Standard computers)", "\\Driver\\ACPI_HAL", class_computer, 0
            );

            computer.strings("HardwareID", {"acpiapic"}).number("Capabilities", 0);
        }

        void write_disk_device(const editor& registry, const key_path& enumeration)
        {
            // The disks of the machine the hives come from are not this machine's.
            registry.hide_children(enumeration + "SCSI");
            registry.hide_children(enumeration + "IDE");

            const auto& machine = strings();
            const auto model = std::string(machine.disk_model);

            const auto padded = std::string(machine.disk_vendor_part) + std::string(machine.disk_product_part)
                + "______";

            const auto instance = std::string(machine.disk_instance);
            const auto separator = instance.rfind('\\');

            const auto key = registry.make(
                enumeration + "SCSI" + instance.substr(5, separator - 5) + instance.substr(separator + 1)
            );

            describe_device(key, "Disk drive", "(Standard disk drives)", "disk", class_disk, 0);

            key.string("FriendlyName", model)
                .strings(
                    "HardwareID",
                    {
                        "SCSI\\Disk" + padded + std::string(machine.disk_firmware),
                        "SCSI\\Disk" + padded,
                        "SCSI\\Disk" + std::string(machine.disk_vendor_part),
                        "SCSI\\" + padded + machine.disk_firmware[0],
                        padded + machine.disk_firmware[0],
                        "GenDisk",
                    }
                )
                .strings("CompatibleIDs", {"SCSI\\Disk", "SCSI\\RAW"})
                .string("LocationInformation", "Bus Number 0, Target Id 0, LUN 0")
                .number("Capabilities", 0x60)
                .number("UINumber", 0)
                .number("Address", 0);
        }

        // Guest devices on the buses that are otherwise left as they are.
        void hide_guest_devices(const editor& registry, const key_path& enumeration)
        {
            for (const auto* bus : {"VMBUS", "VPCI", "XENBUS", "XEN"})
            {
                registry.hide(enumeration + bus);
            }

            for (const auto& bus : registry.children(enumeration))
            {
                const auto lowered = lower(bus);

                if (lowered == "pci" || lowered == "scsi" || lowered == "ide" || lowered == "acpi"
                    || lowered == "acpi_hal")
                {
                    continue;
                }

                registry.hide_children_if(enumeration + bus, [&](const std::string& device) {
                    // "MSH" is the monitor a Hyper-V display adapter announces.
                    return names_guest_device(device) || (lowered == "display" && lower(device).starts_with("msh"));
                });
            }
        }

        // --- the device classes
        // ---------------------------------------------------------------------------------------

        bool is_instance(const std::string_view name)
        {
            return name.size() == 4 && std::ranges::all_of(name, [](const char c) { return c >= '0' && c <= '9'; });
        }

        void write_classes(const editor& registry, const key_path& control, const machine_identity& identity)
        {
            const auto classes = control + "Class";

            // Drivers of guest devices in the classes that hold hardware, and the adapters of the other machine in the
            // classes whose devices are replaced.
            constexpr std::array hardware_classes{
                class_system,
                class_display,
                class_net,
                class_disk,
                class_storage_controller,
                class_usb,
                class_keyboard,
                class_computer,
                "{4d36e97b-e325-11ce-bfc1-08002be10318}"sv, // SCSI and RAID controllers
                "{4d36e965-e325-11ce-bfc1-08002be10318}"sv, // DVD drives
                "{4d36e96e-e325-11ce-bfc1-08002be10318}"sv, // monitors
                "{4d36e96f-e325-11ce-bfc1-08002be10318}"sv, // mice
                "{745a17a0-74d3-11d0-b6fe-00a0c90f57da}"sv, // human interface devices
            };

            for (const auto device_class_name : hardware_classes)
            {
                const auto device_class = std::string(device_class_name);
                const auto replaced = lower(device_class) == class_display || lower(device_class) == class_net;

                registry.hide_children_if(classes + device_class, [&](const std::string& instance) {
                    if (!is_instance(instance))
                    {
                        return false;
                    }

                    const auto location = classes + device_class + instance;
                    const auto matching = lower(registry.text(location, "MatchingDeviceId"));

                    if (names_guest_device(registry.text(location, "DriverDesc")) || names_guest_device(matching))
                    {
                        return true;
                    }

                    return replaced && (lower(device_class) == class_display || matching.starts_with("pci\\"));
                });
            }

            registry.make(classes + class_display + "0000")
                .string("DriverDesc", display_name)
                .string("ProviderName", "Intel Corporation")
                .string("DriverDate", "6-1-2021")
                .string("DriverVersion", "27.20.100.9664")
                .string("InfPath", "oem4.inf")
                .string("InfSection", "iCFL_w10_DS")
                .string("MatchingDeviceId", R"(PCI\VEN_8086&DEV_3E90)")
                .string("HardwareInformation.AdapterString", display_name)
                .string("HardwareInformation.BiosString", "Intel Video BIOS")
                .string("HardwareInformation.ChipType", "Intel(R) UHD Graphics Family")
                .string("HardwareInformation.DacType", "Internal")
                .number("HardwareInformation.MemorySize", 0x40000000)
                .large_number("HardwareInformation.qwMemorySize", 0x40000000);

            const auto interface = guid_string(identity.network_interface);

            registry.make(classes + class_net + "0000")
                .string("DriverDesc", network_name)
                .string("ProviderName", "Realtek")
                .string("DriverDate", "5-11-2021")
                .string("DriverVersion", "10.50.511.2021")
                .string("InfPath", "oem12.inf")
                .string("InfSection", "RTL8168H.ndi")
                .string("MatchingDeviceId", R"(PCI\VEN_10EC&DEV_8168&REV_15)")
                .string("DeviceInstanceID", std::string(network_device) + "\\" + std::string(network_instance))
                .string("ComponentId", network_device)
                .string("NetCfgInstanceId", interface)
                .string("BusType", "5")
                .number("*IfType", 6)
                .number("*MediaType", 0)
                .number("*PhysicalMediaType", 14)
                .number("Characteristics", 0x84)
                .number("IfTypePreStart", 6)
                .number("NetLuidIndex", 0x8000);

            // The display adapter's settings, and where the list of video devices points for them.
            const auto video = control + "Video";
            registry.hide_children(video);

            registry.make(video + video_adapter_key + "Video")
                .string("Service", "igfx")
                .string("DeviceDesc", display_name);

            registry.make(video + video_adapter_key + "0000")
                .string("DriverDesc", display_name)
                .string("Device Description", display_name)
                .string("HardwareInformation.AdapterString", display_name)
                .string("HardwareInformation.BiosString", "Intel Video BIOS")
                .string("HardwareInformation.ChipType", "Intel(R) UHD Graphics Family")
                .string("HardwareInformation.DacType", "Internal")
                .number("HardwareInformation.MemorySize", 0x40000000)
                .large_number("HardwareInformation.qwMemorySize", 0x40000000);
        }

        // --- the hardware description
        // ---------------------------------------------------------------------------------

        void write_description(const editor& registry, const key_path& machine_root, const uint32_t processor_count)
        {
            const auto& machine = strings();
            const auto description = machine_root + "HARDWARE" + "DESCRIPTION" + "System";

            if (const auto system = registry.make(description))
            {
                // A firmware without a compatibility module has no BIOS dates and no video BIOS.
                system.remove("SystemBiosDate")
                    .remove("VideoBiosVersion")
                    .remove("VideoBiosDate")
                    .string("Identifier", "AT/AT COMPATIBLE")
                    .strings(
                        "SystemBiosVersion",
                        {
                            std::string(machine.acpi_oem) + " - " + hex(machine.acpi_oem_revision, 0),
                            std::string(machine.firmware_version),
                            "American Megatrends - "
                                + hex(
                                    (static_cast<uint32_t>(machine.firmware_major) << 16) | machine.firmware_minor, 0
                                ),
                        }
                    )
                    .number("BootArchitecture", acpi_boot_architecture)
                    .number("PreferredProfile", acpi_preferred_profile)
                    .number("Capabilities", acpi_capabilities);
            }

            registry.make(description + "BIOS")
                .clear()
                .number("BiosMajorRelease", machine.firmware_major)
                .number("BiosMinorRelease", machine.firmware_minor)
                .number("ECFirmwareMajorRelease", 0xFF)
                .number("ECFirmwareMinorRelease", 0xFF)
                .number("EnclosureType", 3)
                .string("BaseBoardManufacturer", machine.board_manufacturer)
                .string("BaseBoardProduct", machine.board_product)
                .string("BaseBoardVersion", machine.board_version)
                .string("BIOSReleaseDate", machine.firmware_date)
                .string("BIOSVendor", machine.firmware_vendor)
                .string("BIOSVersion", machine.firmware_version)
                .string("SystemFamily", machine.system_family)
                .string("SystemManufacturer", machine.system_manufacturer)
                .string("SystemProductName", machine.system_product)
                .string("SystemSKU", machine.system_sku)
                .string("SystemVersion", machine.system_version);

            // The processors of another machine go, with the values only their vendor has.
            const auto signature = cpu_profile::cpuid({.leaf = 1, .processor_count = processor_count}).eax;
            const auto family = ((signature >> 8) & 0xF) + ((signature >> 20) & 0xFF);
            const auto model = ((signature >> 4) & 0xF) | ((signature >> 12) & 0xF0);

            const auto identifier = "Intel64 Family " + std::to_string(family) + " Model " + std::to_string(model)
                + " Stepping " + std::to_string(signature & 0xF);

            const auto brand = processor_brand(processor_count);

            registry.hide_children(description + "CentralProcessor");
            registry.hide_children(description + "FloatingPointProcessor");

            for (uint32_t i = 0; i < processor_count; ++i)
            {
                std::array<uint8_t, 16> component{};
                component[8] = static_cast<uint8_t>(i);
                component[14] = static_cast<uint8_t>(i);

                constexpr std::array<uint8_t, 16> configuration{
                    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0
                };

                constexpr std::array<uint8_t, 8> microcode{0x00, 0x00, 0x00, 0x00, 0xF4, 0x00, 0x00, 0x00};

                registry.make(description + "CentralProcessor" + std::to_string(i))
                    .binary("Component Information", component)
                    .string("Identifier", identifier)
                    .binary("Configuration Data", configuration, REG_FULL_RESOURCE_DESCRIPTOR)
                    .string("ProcessorNameString", brand)
                    .string("VendorIdentifier", "GenuineIntel")
                    .number("FeatureSet", 0x3D1B3FFF)
                    .number("~MHz", cpu_profile::processor_megahertz)
                    .binary("Update Revision", microcode)
                    .number("Update Status", 0)
                    .binary("Previous Update Revision", microcode)
                    .number("Platform Specific Field 1", 2);

                registry.make(description + "FloatingPointProcessor" + std::to_string(i))
                    .binary("Component Information", component)
                    .string("Identifier", identifier)
                    .binary("Configuration Data", configuration, REG_FULL_RESOURCE_DESCRIPTOR);
            }
        }

        void write_device_map(const editor& registry, const key_path& machine_root, const machine_identity& identity)
        {
            const auto& machine = strings();
            const auto map = machine_root + "HARDWARE" + "DEVICEMAP";

            // The SATA controller's six ports are buses of one SCSI port, and the disk is on the first.
            const auto scsi = map + "Scsi";
            registry.hide_children(scsi);

            const auto port = scsi + "Scsi Port 0";
            registry.make(port).number("Interrupt", 0x10).number("Dma64BitAddresses", 1).string("Driver", "storahci");

            for (int bus = 0; bus < 6; ++bus)
            {
                registry.make(port + ("Scsi Bus " + std::to_string(bus)) + "Initiator Id 255");
            }

            // The inquiry data the port driver made up for the ATA disk, and the page with its world wide name.
            const auto pad = [](const std::string_view text, const size_t size) {
                auto result = std::string(text.substr(0, size));
                result.resize(size, ' ');

                return result;
            };

            const auto inquiry_text = pad(machine.disk_vendor_part, 8) + pad(machine.disk_product_part, 16)
                + pad(machine.disk_firmware, 4);

            std::vector<uint8_t> inquiry{0x00, 0x00, 0x05, 0x02, 0x1F, 0x00, 0x00, 0x02};
            inquiry.insert(inquiry.end(), inquiry_text.begin(), inquiry_text.end());

            std::vector<uint8_t> identifier_page{0x00, 0x83, 0x00, 0x0C, 0x01, 0x03, 0x00, 0x08};
            identifier_page.insert(identifier_page.end(), identity.disk_name.begin(), identity.disk_name.end());

            registry.make(port + "Scsi Bus 0" + "Target Id 0" + "Logical Unit Id 0")
                .binary("InquiryData", inquiry)
                .string(
                    "SerialNumber",
                    std::string(20 - std::min<size_t>(identity.disk_serial.size(), 20), ' ') + identity.disk_serial
                )
                .string("Identifier", inquiry_text)
                .string("DeviceType", "DiskPeripheral")
                .binary("DeviceIdentifierPage", identifier_page);

            if (const auto video = registry.make(map + "VIDEO"))
            {
                video.clear()
                    .string(
                        "\\Device\\Video0",
                        R"(\Registry\Machine\System\CurrentControlSet\Control\Video\)" + std::string(video_adapter_key)
                            + R"(\0000)"
                    )
                    .number("MaxObjectNumber", 0);
            }
        }

        // The registry's copies of the ACPI tables: a key for the table, its OEM, its OEM table - with underscores for
        // the spaces - and its OEM revision.
        void write_acpi_tables(const editor& registry, const key_path& machine_root, const uint32_t processor_count)
        {
            const auto acpi = machine_root + "HARDWARE" + "ACPI";
            registry.hide_children(acpi);

            const auto mirror = [&](const std::string_view key_name, const std::vector<uint8_t>& table) {
                const auto field = [&](const size_t offset, const size_t size) {
                    std::string text(reinterpret_cast<const char*>(table.data() + offset), size);
                    text = text.substr(0, text.find('\0'));
                    std::ranges::replace(text, ' ', '_');

                    return text;
                };

                uint32_t revision{};
                memcpy(&revision, table.data() + 24, sizeof(revision));

                registry.make(acpi + key_name + field(10, 6) + field(16, 8) + hex(revision, 8))
                    .binary("00000000", table);
            };

            mirror("DSDT", acpi_table("DSDT", processor_count));
            mirror("FADT", acpi_table("FACP", processor_count));

            // The root table is called RSDT here even where the firmware only has the extended one.
            mirror("RSDT", acpi_table("XSDT", processor_count));

            registry.make(acpi + "FACS").binary("00000000", acpi_table("FACS", processor_count));

            int index = 1;

            for (const auto& table : acpi_secondary_tables(processor_count))
            {
                mirror("SSD" + std::to_string(index++), table);
            }
        }

        std::vector<std::string> hardware_ids()
        {
            // The identifiers Windows computes from the firmware's strings, the same on every machine of the model.
            uint64_t state = 0x415355535F423336ULL;

            const auto next = [&] {
                state = state * 6364136223846793005ULL + 1442695040888963407ULL;
                return static_cast<uint8_t>(state >> 56);
            };

            std::vector<std::string> ids{};

            for (int i = 0; i < 10; ++i)
            {
                guid_bytes guid{};

                for (auto& byte : guid)
                {
                    byte = next();
                }

                guid[7] = static_cast<uint8_t>((guid[7] & 0x0F) | 0x50);
                guid[8] = static_cast<uint8_t>((guid[8] & 0x3F) | 0x80);
                ids.push_back(lower(guid_string(guid)));
            }

            return ids;
        }

        void write_system_information(
            const editor& registry,
            const key_path& machine_root,
            const machine_identity& identity
        )
        {
            const auto& machine = strings();
            const auto system = machine_root + "SYSTEM";
            const auto ids = hardware_ids();

            registry.make(system + "CurrentControlSet" + "Control" + "SystemInformation")
                .strings("ComputerHardwareIds", ids)
                .string("ComputerHardwareId", ids.front())
                .string("BIOSVersion", machine.firmware_version)
                .string("BIOSReleaseDate", machine.firmware_date)
                .string("SystemManufacturer", machine.system_manufacturer)
                .string("SystemProductName", machine.system_product)
                .number("InformationSource", 1);

            // The hardware configurations Windows has booted on: this machine's, named after its SMBIOS identifier.
            const auto configurations = system + "HardwareConfig";

            if (!registry.find(configurations))
            {
                return;
            }

            const auto configuration = lower(guid_string(identity.system_uuid));

            registry.hide_children(configurations);
            registry.make(configurations).string("LastConfig", configuration).number("LastId", 0);

            for (const auto& name : {configuration, std::string("Current")})
            {
                registry.make(configurations + name)
                    .number("Id", 0)
                    .strings(
                        "SystemBiosVersion",
                        {
                            std::string(machine.acpi_oem) + " - " + hex(machine.acpi_oem_revision, 0),
                            std::string(machine.firmware_version),
                            "American Megatrends - "
                                + hex(
                                    (static_cast<uint32_t>(machine.firmware_major) << 16) | machine.firmware_minor, 0
                                ),
                        }
                    )
                    .number("EnclosureType", 3)
                    .string("SystemManufacturer", machine.system_manufacturer)
                    .string("SystemFamily", machine.system_family)
                    .string("SystemProductName", machine.system_product)
                    .string("SystemSKU", machine.system_sku)
                    .string("BIOSVendor", machine.firmware_vendor)
                    .string("BIOSVersion", machine.firmware_version)
                    .string("BaseBoardManufacturer", machine.board_manufacturer)
                    .string("BaseBoardProduct", machine.board_product)
                    .string("BIOSReleaseDate", machine.firmware_date)
                    .string("SystemVersion", machine.system_version)
                    .number("BootDriverFlags", 0);
            }
        }

        void write_services(const editor& registry, const key_path& machine_root, const uint32_t processor_count)
        {
            const auto services = machine_root + "SYSTEM" + "CurrentControlSet" + "Services";

            // The devices a driver is bound to. A physical machine has the drivers of the hypervisors too, without
            // devices; and it has no processors of the other vendor.
            for (const auto* service : {
                     "vmbus",
                     "VMBusHID",
                     "storvsc",
                     "netvsc",
                     "hyperkbd",
                     "HyperVideo",
                     "hvservice",
                     "gencounter",
                     "vmgid",
                     "vpci",
                     "vmicheartbeat",
                     "vmickvpexchange",
                     "vmicshutdown",
                     "vmictimesync",
                     "vmicvss",
                     "vmicrdv",
                     "vmicguestinterface",
                     "vmicvmsession",
                     "hvcrash",
                     "kdnic",
                     "mlx5",
                     "storflt",
                     "AmdPPM",
                     "vm3dmp",
                     "vmci",
                     "vmhgfs",
                     "vmmouse",
                     "vmrawdsk",
                     "vmusbmouse",
                     "vmx_svga",
                     "vmxnet3ndis6",
                     "VBoxGuest",
                     "VBoxMouse",
                     "VBoxSF",
                     "VBoxWddm",
                     "viostor",
                     "vioscsi",
                     "netkvm",
                     "balloon",
                     "intelppm",
                     "disk",
                     "storahci",
                     "atapi",
                     "pciide",
                     "stornvme",
                     "BasicDisplay",
                 })
            {
                registry.hide(services + service + "Enum");
            }

            const auto& machine = strings();

            registry.make(services + "disk" + "Enum")
                .string("0", machine.disk_instance)
                .number("Count", 1)
                .number("NextInstance", 1);

            registry.make(services + "storahci" + "Enum")
                .string("0", R"(PCI\VEN_8086&DEV_A352&SUBSYS_86941043&REV_10\3&11583659&0&B8)")
                .number("Count", 1)
                .number("NextInstance", 1);

            const auto brand = processor_brand(processor_count);
            auto name = "ACPI\\GenuineIntel_-_Intel64_Family_6_Model_158_-_" + brand;

            std::ranges::replace(name, ' ', '_');

            const auto processors = registry.make(services + "intelppm" + "Enum");

            for (uint32_t i = 0; i < processor_count; ++i)
            {
                processors.string(std::to_string(i), name + "\\_" + std::to_string(i));
            }

            processors.number("Count", processor_count).number("NextInstance", processor_count);
        }

        std::string dotted(const std::array<uint8_t, 4>& address)
        {
            return std::to_string(address[0]) + "." + std::to_string(address[1]) + "." + std::to_string(address[2])
                + "." + std::to_string(address[3]);
        }

        // The adapter's connection, and its address: one that was set by hand, with the router as its DNS server.
        void write_network(const editor& registry, const key_path& control_set, const machine_identity& identity)
        {
            const auto interface = guid_string(identity.network_interface);
            const auto connections = control_set + "Control" + "Network" + "{4D36E972-E325-11CE-BFC1-08002BE10318}";

            registry.hide_children_if(connections, [](const std::string& name) { return name.starts_with("{"); });

            registry.make(connections + interface + "Connection")
                .string("Name", "Ethernet")
                .string("PnPInstanceId", std::string(network_device) + "\\" + std::string(network_instance))
                .number("DefaultNameResourceId", 1803)
                .number("DefaultNameIndex", 0);

            const auto parameters = control_set + "Services" + "Tcpip" + "Parameters";
            const auto router = dotted(gateway_address);

            for (const auto* list : {"Interfaces", "Adapters"})
            {
                registry.hide_children_if(parameters + list, [](const std::string& name) {
                    return name.starts_with("{");
                });
            }

            registry.make(parameters + "Adapters" + interface)
                .number("LLInterface", 0)
                .strings("IpConfig", {R"(Tcpip\Parameters\Interfaces\)" + interface});

            registry.make(parameters + "Interfaces" + interface)
                .number("EnableDHCP", 0)
                .string("Domain", "")
                .string("NameServer", router)
                .strings("IPAddress", {dotted(identity.local_address)})
                .strings("SubnetMask", {"255.255.255.0"})
                .strings("DefaultGateway", {router})
                .strings("DefaultGatewayMetric", {"0"})
                .number("AddressType", 0)
                .number("RegistrationEnabled", 1)
                .number("RegisterAdapterName", 0);
        }

        void write_software(const editor& registry, const key_path& machine_root, const machine_identity& identity)
        {
            const auto microsoft = machine_root + "SOFTWARE" + "Microsoft";

            // What the integration services of the hypervisors leave behind.
            registry.hide(microsoft + "Virtual Machine");
            registry.hide(microsoft + "Windows Azure");
            registry.hide(microsoft + "GuestAgent");
            registry.hide(machine_root + "SOFTWARE" + "VMware, Inc.");
            registry.hide(machine_root + "SOFTWARE" + "Oracle" + "VirtualBox Guest Additions");

            const auto cards = microsoft + "Windows NT" + "CurrentVersion" + "NetworkCards";

            if (registry.find(cards))
            {
                registry.hide_children(cards);

                registry.make(cards + "1")
                    .string("ServiceName", guid_string(identity.network_interface))
                    .string("Description", network_name);
            }

            // The volumes the mount manager remembers: the system volume, by its partition.
            if (const auto mounted = registry.make(machine_root + "SYSTEM" + "MountedDevices"))
            {
                constexpr std::string_view prefix = "DMIO:ID:";

                const auto id = volume_id(identity, 'c');
                std::vector<uint8_t> data(prefix.begin(), prefix.end());

                data.insert(data.end(), id.begin(), id.end());
                mounted.clear().binary("\\DosDevices\\C:", data).binary("\\??\\Volume" + lower(guid_string(id)), data);
            }
        }
    }

    void apply_registry(registry_manager& registry, const machine_identity& identity, const uint32_t processor_count)
    {
        if (registry.profile_mode())
        {
            return;
        }

        const editor edit{registry};
        const key_path machine_root = key_path{R"(\Registry\Machine)"};
        const auto control_set = machine_root + "SYSTEM" + "CurrentControlSet";

        // Whether a hive is there shows on a key of it: the hive's own root is not looked up like one.
        if (edit.find(machine_root + "HARDWARE" + "DESCRIPTION"))
        {
            write_description(edit, machine_root, processor_count);
            write_device_map(edit, machine_root, identity);
            write_acpi_tables(edit, machine_root, processor_count);
        }

        if (edit.find(control_set))
        {
            const auto enumeration = control_set + "Enum";
            hide_guest_devices(edit, enumeration);
            write_pci_devices(edit, enumeration);
            write_acpi_devices(edit, enumeration, processor_count);
            write_disk_device(edit, enumeration);
            write_classes(edit, control_set + "Control", identity);
            write_network(edit, control_set, identity);
            write_services(edit, machine_root, processor_count);
            write_system_information(edit, machine_root, identity);
        }

        if (edit.find(machine_root + "SOFTWARE" + "Microsoft"))
        {
            write_software(edit, machine_root, identity);
        }
    }
}
