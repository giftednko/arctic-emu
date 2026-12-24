#pragma once

#include "../devices/io_device.hpp"

namespace sogen
{
    // A file opened on a device object that an emulated driver created. Requests on it become IRPs, which the driver
    // manager sends to the driver, so the regular io_control path is never used.
    class driver_device final : public io_device
    {
      public:
        driver_device(const uint64_t device_object, const uint64_t file_object)
            : device_object_(device_object),
              file_object_(file_object)
        {
        }

        uint64_t device_object() const
        {
            return this->device_object_;
        }

        uint64_t file_object() const
        {
            return this->file_object_;
        }

        NTSTATUS io_control(windows_emulator&, const io_device_context&) override
        {
            return STATUS_NOT_SUPPORTED;
        }

        NTSTATUS close(windows_emulator& win_emu, const vcpu_context& vcpu) override;

        bool supports_serialization() const override
        {
            return false;
        }

        void serialize_object(utils::buffer_serializer&) const override
        {
            throw std::runtime_error("Files of emulated drivers cannot be serialized");
        }

        void deserialize_object(utils::buffer_deserializer&) override
        {
            throw std::runtime_error("Files of emulated drivers cannot be deserialized");
        }

      private:
        uint64_t device_object_{};
        uint64_t file_object_{};
    };

} // namespace sogen
