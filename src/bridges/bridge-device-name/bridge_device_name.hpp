#pragma once

#include <cstdint>
#include <string>
#include <string_view>

// The emulator has devices of its own: the bridges that carry the graphics and Steam calls of a guest's shim to the
// host. A device with a name of its own is something a program can look for, so they have none. Each bridge is found
// under a name made from the identity of the machine, a GUID in braces like the names Windows makes for device
// interfaces. The shim and the emulator make it from the same thing - the MachineGuid of the Windows installation the
// program runs in (HKLM\SOFTWARE\Microsoft\Cryptography) - so it is the same on both sides and another one on every
// machine.
namespace sogen::bridge_device
{
    enum class kind : uint64_t
    {
        gpu = 0x6770752D62726467ULL,
        steam = 0x73746D2D62726467ULL,
    };

    constexpr uint64_t mix(uint64_t value)
    {
        value ^= value >> 30;
        value *= 0xBF58476D1CE4E5B9ULL;
        value ^= value >> 27;
        value *= 0x94D049BB133111EBULL;
        value ^= value >> 31;

        return value;
    }

    // The name of the bridge on the machine with this MachineGuid: {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}. The case of
    // the GUID's letters does not matter.
    inline std::u16string name(const std::u16string_view machine_guid, const kind which)
    {
        auto hash = 0xCBF29CE484222325ULL ^ static_cast<uint64_t>(which);

        for (const auto character : machine_guid)
        {
            const auto folded = character >= u'A' && character <= u'Z' ? static_cast<char16_t>(character + 32)
                                                                       : character;

            hash = (hash ^ static_cast<uint64_t>(folded)) * 0x100000001B3ULL;
        }

        const auto high = mix(hash);
        const auto low = mix(high ^ static_cast<uint64_t>(which));

        constexpr std::u16string_view digits = u"0123456789abcdef";

        std::u16string result = u"{";

        const auto append = [&](const uint64_t value, const int count) {
            for (int i = count - 1; i >= 0; --i)
            {
                result.push_back(digits[static_cast<size_t>((value >> (i * 4)) & 0xF)]);
            }
        };

        append(high >> 32, 8);
        result.push_back(u'-');
        append(high >> 16, 4);
        result.push_back(u'-');
        append(high, 4);
        result.push_back(u'-');
        append(low >> 48, 4);
        result.push_back(u'-');
        append(low, 12);
        result.push_back(u'}');

        return result;
    }

#if defined(_WIN32) && defined(SOGEN_BRIDGE_DEVICE_GUEST)
    // The guest's side: reads the MachineGuid and opens the bridge. A shim defines SOGEN_BRIDGE_DEVICE_GUEST and
    // includes <windows.h> before this header. INVALID_HANDLE_VALUE when there is no bridge, as outside the emulator.
    inline HANDLE open(const kind which)
    {
        wchar_t guid[64]{};
        DWORD size = sizeof(guid) - sizeof(wchar_t);

        // The value is in the 64-bit view of the registry only.
        constexpr DWORD subkey_wow64_64key = 0x00010000;

        if (RegGetValueW(
                HKEY_LOCAL_MACHINE,
                L"SOFTWARE\\Microsoft\\Cryptography",
                L"MachineGuid",
                RRF_RT_REG_SZ | subkey_wow64_64key,
                nullptr,
                guid,
                &size
            )
            != ERROR_SUCCESS)
        {
            guid[0] = 0;
        }

        std::u16string machine_guid{};

        for (const auto* character = guid; *character; ++character)
        {
            machine_guid.push_back(static_cast<char16_t>(*character));
        }

        std::wstring path = L"\\\\.\\";

        for (const auto character : name(machine_guid, which))
        {
            path.push_back(static_cast<wchar_t>(character));
        }

        return CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    }
#endif
} // namespace sogen::bridge_device
