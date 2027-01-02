#pragma once

#include "../process/process_context.hpp"

namespace sogen
{
    inline NTSTATUS set_process_instrumentation_callback(
        process_context& process,
        uint32_t version,
        uint32_t reserved,
        uint64_t callback
    )
    {
        if (reserved)
        {
            return STATUS_INVALID_PARAMETER;
        }

        if (version)
        {
            return static_cast<NTSTATUS>(0xc0000058);
        }

        const auto upper = callback >> 47;

        if (upper != 0 && upper != 0x1ffff)
        {
            return STATUS_INVALID_PARAMETER;
        }

        if (process.is_wow64_process)
        {
            return STATUS_NOT_SUPPORTED;
        }

        if (process.exit_status.has_value())
        {
            return static_cast<NTSTATUS>(0xc000010a);
        }

        process.instrumentation_callback = callback;

        return STATUS_SUCCESS;
    }

    // KiSetupForInstrumentationReturn: a thread on its way to user mode goes to the callback, which finds in R10 where
    // the thread was to go.
    inline void enter_instrumentation_callback(x86_64_cpu& cpu, const uint64_t callback)
    {
        cpu.reg(x86_register::r10, cpu.reg(x86_register::rip));
        cpu.reg(x86_register::rip, callback);
    }
}
