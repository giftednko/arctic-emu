#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

// The security of the platform as Windows 11 asks for it, and as the drivers of games make sure of before they run:
// secure boot, a TPM 2.0, and virtualization-based security with memory integrity (HVCI). On a machine with
// emulator_settings::secure_platform all of it is on, and the system says so wherever it is asked: the system
// information classes, the firmware's variables, the registry, the TPM's own answers. The values are the ones a
// Windows 11 machine with all of it on gives; where they tell one machine from another they follow from the
// machine's seed.
namespace sogen::platform_security
{
    // SYSTEM_CODEINTEGRITY_INFORMATION.CodeIntegrityOptions: code integrity is on, and so is the hypervisor's
    // enforcement of it for kernel code (HVCI) in strict mode, with isolated user mode.
    constexpr uint32_t code_integrity_options = 0x0000F401;
    constexpr uint32_t code_integrity_options_without = 0x00000001;

    // SYSTEM_SECUREBOOT_POLICY_INFORMATION: Microsoft's policy, {77FA9ABD-0359-4D32-BD60-28F4E78F784B}, version 1.
    constexpr std::array<uint8_t, 24> secure_boot_policy = {0xBD, 0x9A, 0xFA, 0x77, 0x59, 0x03, 0x32, 0x4D,
                                                            0xBD, 0x60, 0x28, 0xF4, 0xE7, 0x8F, 0x78, 0x4B,
                                                            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

    // SYSTEM_ISOLATED_USER_MODE_INFORMATION: the secure kernel runs, HVCI is on and strict, the firmware's pages are
    // protected and the encryption key is there and stays.
    constexpr std::array<uint8_t, 16> isolated_user_mode = {0x37, 0x10, 0x01};

    // SYSTEM_VSM_PROTECTION_INFORMATION: DMA protection is there and in use, and the processor has mode-based
    // execute control.
    constexpr std::array<uint8_t, 4> vsm_protection = {1, 1, 1, 0};

    // A variable of the UEFI firmware. The ones secure boot is read from are answered: SecureBoot, SetupMode,
    // AuditMode and DeployedMode of the global vendor.
    struct firmware_variable
    {
        std::vector<uint8_t> data{};
        uint32_t attributes{};
    };

    std::optional<firmware_variable> get_firmware_variable(
        bool secure,
        std::u16string_view name,
        std::span<const uint8_t> vendor
    );

    // TPM_DEVICE_INFO: a TPM 2.0 that is hardware of the machine.
    struct tpm_device_info
    {
        uint32_t struct_version{1};
        uint32_t tpm_version{2};
        uint32_t interface_type{3};
        uint32_t implementation_revision{0};
    };

    // Executes a TPM 2.0 command and returns the response. The TPM is the firmware TPM of the machine's chipset: it
    // says what it is and what it can do, gives random numbers, reads its PCRs and shows its endorsement and storage
    // keys, whose public parts follow from the machine's seed. It does not make keys, sign or seal: those commands
    // answer that the command is not there.
    std::vector<uint8_t> execute_tpm_command(uint64_t machine_seed, std::span<const uint8_t> command);
} // namespace sogen::platform_security
