#pragma once

#include "../std_include.hpp"

namespace sogen
{
    class registry_manager;
    class windows_emulator;
    struct io_device;
    struct device_creation_context;

    // The machine around the emulated processor (cpu_profile.hpp), as a program can ask about it: a desktop built on
    // an ASUS PRIME B360M-A, with a Seagate BarraCuda of 1 TB on the chipset's SATA controller and the board's Realtek
    // network adapter. That is a machine that exists with this processor, and each of its parts is described once,
    // here, for every way there is to ask:
    //
    // - the firmware tables (GetSystemFirmwareTable): SMBIOS with the board, the firmware, the processor and the
    //   memory modules, and the ACPI tables of an AMI firmware;
    // - the registry: the hardware description, the device tree, the device classes and the ACPI tables' copies
    //   (hardware_registry.cpp);
    // - the disk: its model, serial number, geometry, partitions and bus, on the disk device and on the volumes;
    // - the volume: sector and cluster sizes, its size on that disk, and its serial number.
    //
    // The emulation root is usually a dump of a virtual machine, and without this the program finds that machine's
    // names next to the emulated processor, or nothing at all.
    namespace hardware_profile
    {
        using guid_bytes = std::array<uint8_t, 16>;

        // What tells one machine from another of the same build. Derived from emulator_settings::machine_seed.
        struct machine_identity
        {
            guid_bytes system_uuid{};
            std::string board_serial{};
            std::string disk_serial{};

            // The disk's world wide name, and the identifiers in its partition table.
            std::array<uint8_t, 8> disk_name{};
            guid_bytes disk_id{};
            std::array<guid_bytes, 4> partition_ids{};
            std::array<std::string, 4> memory_serials{};
            std::array<uint8_t, 6> network_address{};
            guid_bytes network_interface{};

            // The address the router gave the machine.
            std::array<uint8_t, 4> local_address{};
            uint32_t volume_serial{};

            // When the system volume was formatted, as a FILETIME.
            uint64_t volume_creation_time{};
        };

        machine_identity make_identity(uint64_t seed);

        // The router of the local network the machine is on, which is also its DHCP and DNS server.
        constexpr std::array<uint8_t, 4> gateway_address{192, 168, 1, 1};

        // "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}"
        std::string guid_string(const guid_bytes& guid);

        // The disk, in bytes, and its file system volumes: 512-byte sectors over 4 KB physical ones, 4 KB clusters.
        constexpr uint64_t disk_size = 1000204886016ULL;
        constexpr uint32_t bytes_per_sector = 512;
        constexpr uint32_t bytes_per_physical_sector = 4096;
        constexpr uint32_t sectors_per_cluster = 8;
        constexpr uint32_t bytes_per_cluster = bytes_per_sector * sectors_per_cluster;

        // The partitions Windows setup makes on an empty disk. The system volume is the third.
        struct partition
        {
            uint64_t offset;
            uint64_t length;
        };

        constexpr uint64_t megabyte = 1024ULL * 1024;

        constexpr std::array<partition, 4> partitions{
            {
                {.offset = 1 * megabyte, .length = 100 * megabyte},      // EFI system partition
                {.offset = 101 * megabyte, .length = 16 * megabyte},     // Microsoft reserved partition
                {.offset = 117 * megabyte, .length = 953127 * megabyte}, // the system volume
                {.offset = 953244 * megabyte, .length = 625 * megabyte}, // the recovery partition
            },
        };

        constexpr uint32_t system_partition_number = 3;

        constexpr uint64_t volume_cluster_count = (partitions[2].length - bytes_per_sector) / bytes_per_cluster;
        constexpr uint64_t volume_free_cluster_count = 139613217;

        // The serial number of the volume a drive letter is on, and the identifier of its partition, which names the
        // volume (\\?\Volume{...}). The system volume has the identity's.
        uint32_t volume_serial(const machine_identity& identity, char drive);
        guid_bytes volume_id(const machine_identity& identity, char drive);

        // The serial number as NTFS keeps it: 64 bits, of which the lower half is the one the volume shows.
        uint64_t volume_long_serial(const machine_identity& identity, char drive);

        // The processor's name, as CPUID spells it.
        std::string processor_brand(uint32_t processor_count);

        // Replaces what the registry says about the hardware. Hives the root does not have are left out, and so is a
        // registry that replays a recording.
        void apply_registry(registry_manager& registry, const machine_identity& identity, uint32_t processor_count);

        // NtQuerySystemInformation(SystemFirmwareTableInformation): the request's header, and what to answer.
        struct firmware_request
        {
            uint32_t provider{};
            uint32_t action{};
            uint32_t table_id{};
        };

        struct firmware_reply
        {
            NTSTATUS status{};

            // The table, or the list of table identifiers. With a status that is not a success, nothing of the caller's
            // buffer changes.
            std::vector<uint8_t> data{};
        };

        firmware_reply query_firmware(
            const machine_identity& identity,
            const firmware_request& request,
            uint32_t processor_count,
            uint64_t physical_memory
        );

        // An ACPI table by its signature, including the ones the enumeration does not list (DSDT, XSDT, FACS).
        std::vector<uint8_t> acpi_table(std::string_view table_signature, uint32_t processor_count);

        // The secondary description tables, in the order the firmware lists them.
        std::vector<std::vector<uint8_t>> acpi_secondary_tables(uint32_t processor_count);

        // What the fixed ACPI description table says about the machine, which the registry repeats.
        constexpr uint32_t acpi_boot_architecture = 0x0010;
        constexpr uint32_t acpi_preferred_profile = 1;
        constexpr uint32_t acpi_capabilities = 0x000384A5;

        // The devices behind \Device\Harddisk0\DR0 (\\.\PhysicalDrive0) and \Device\HarddiskVolumeN (\\.\C:).
        std::unique_ptr<io_device> create_disk_device(const device_creation_context& context);
        std::unique_ptr<io_device> create_volume_device(const device_creation_context& context);

        constexpr std::u16string_view disk_device_name = u"Harddisk0\\DR0";
        constexpr std::u16string_view disk_partition_device_name = u"Harddisk0\\Partition0";

        // "HarddiskVolume" and a number.
        bool is_volume_device(std::u16string_view device);

        inline bool is_storage_device(const std::u16string_view device)
        {
            return device == disk_device_name || device == disk_partition_device_name || is_volume_device(device);
        }

        // The access a disk or volume device grants to a caller that asks for desired_access, or nothing when it
        // refuses: reading and writing the device is for administrators.
        std::optional<ACCESS_MASK> storage_access(ACCESS_MASK desired_access, bool elevated);

        // The strings of the machine, for the registry and for whoever else describes it.
        struct machine_strings
        {
            std::string_view system_manufacturer;
            std::string_view system_product;
            std::string_view system_version;
            std::string_view system_sku;
            std::string_view system_family;

            std::string_view board_manufacturer;
            std::string_view board_product;
            std::string_view board_version;

            std::string_view firmware_vendor;
            std::string_view firmware_version;
            std::string_view firmware_date;
            uint8_t firmware_major;
            uint8_t firmware_minor;

            std::string_view acpi_oem;
            std::string_view acpi_oem_table;
            uint32_t acpi_oem_revision;

            std::string_view disk_model;
            std::string_view disk_firmware;

            // The model as a SCSI inquiry splits it.
            std::string_view disk_vendor_part;
            std::string_view disk_product_part;
            std::string_view disk_instance;
        };

        const machine_strings& strings();
    }
}
