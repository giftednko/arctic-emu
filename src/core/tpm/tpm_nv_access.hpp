#pragma once

#include "tpm_core.hpp"

// Who may read and write an NV index, for the commands that do (part 3, chapter 31).
namespace sogen::tpm
{
    void require_nv_read(const core& tpm, uint32_t authorizer, uint32_t handle);
    void require_nv_write(const core& tpm, uint32_t authorizer, uint32_t handle);
}
