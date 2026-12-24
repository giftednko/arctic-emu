#include "../uefi_internal.hpp"

#include <algorithm>

// The reset notification protocol (UEFI 2.10, 37.4): functions of programs that are called with what ResetSystem was
// given, while the boot services are there, before the machine is reset.

namespace sogen
{
    void uefi_emulator::impl::build_reset_notification()
    {
        std::map<std::string_view, handler> handlers{};

        handlers["RegisterResetNotify"] = [this](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            if (std::ranges::find(this->reset_functions, c.arg(1)) != this->reset_functions.end())
            {
                return uefi::already_started;
            }

            this->reset_functions.push_back(c.arg(1));

            return uefi::success;
        };

        handlers["UnregisterResetNotify"] = [this](call& c) {
            return std::erase(this->reset_functions, c.arg(1)) != 0 ? uefi::success : uefi::invalid_parameter;
        };

        constexpr std::array<std::string_view, 2> names{"RegisterResetNotify", "UnregisterResetNotify"};
        const auto protocol = this->allocate_firmware(names.size() * sizeof(uint64_t));

        this->fill_table(protocol, 0, "ResetNotification", names, handlers);

        uint64_t handle{};
        this->install_protocol(handle, uefi::guids::reset_notification, protocol);
    }
}
