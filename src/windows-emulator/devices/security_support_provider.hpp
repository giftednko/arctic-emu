#pragma once

#include "../io_device.hpp"

namespace sogen
{

    std::unique_ptr<io_device> create_security_support_provider(const device_creation_context& context);
    std::unique_ptr<io_device> create_cng_device(const device_creation_context& context);

} // namespace sogen
