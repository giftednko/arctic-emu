#pragma once

#include "../state/uefi_archive.hpp"
#include "uefi_legacy_device.hpp"

#include <array>
#include <chrono>

namespace sogen
{
    // The real-time clock of a PC with its memory, an MC146818A as the chipset has it: the time and the date, an alarm,
    // a periodic interrupt, and two banks of 128 bytes, the first of which begins with the clock's registers.
    class uefi_clock final : public uefi_legacy_device
    {
      public:
        struct alarm
        {
            bool enabled{};

            // It has come, and nobody has taken notice of it.
            bool pending{};
            std::optional<uefi::time> time{};
        };

        // `start` is the time the clock shows when the machine's time begins.
        uefi_clock(uefi_legacy_bus bus, std::chrono::system_clock::time_point start, uint64_t memory_size);

        std::string_view name() const override;
        std::vector<port_range> ports() const override;
        std::optional<uint64_t> next_event() const override;
        void service(uint64_t now) override;
        uefi::aml::code namespace_entry() const override;

        // An interrupt of the clock waits for a program to read register C.
        bool holds_line() const;
        void serialize(utils::buffer_serializer& buffer) const override;
        void deserialize(utils::buffer_deserializer& buffer) override;

        // The clock of a machine that was reset, which its battery kept running: what the last run's clock remembered,
        // set up again as a firmware does with it.
        void go_on(std::span<const std::byte> state);

        // The clock as the firmware's time services read and set it, in whatever format its registers are. The time is
        // none when what is in the registers is no time.
        std::optional<uefi::time> read_time();
        void set_time(const uefi::time& time);
        alarm read_alarm();

        // Sets the alarm to a time, or switches it off. False for a time that is not the next one with its day of the
        // month and its time of the day: these are all the clock compares.
        bool set_alarm(const std::optional<uefi::time>& time);

      protected:
        uint8_t read_byte(uint16_t port) override;
        void write_byte(uint16_t port, uint8_t value) override;

      private:
        // The registers of the time and the date, in numbers. The day of the week and the century are nothing the clock
        // looks at itself, and may be anything.
        struct calendar
        {
            uint32_t second{};
            uint32_t minute{};
            uint32_t hour{};
            uint32_t day{};
            uint32_t month{};
            uint32_t year{};
            std::optional<uint32_t> weekday{};
            std::optional<uint32_t> century{};

            uint32_t days_in_month() const;
            void next_day();
            void previous_day();
            void next_second();
            uefi::time to_time() const;
        };

        // What the alarm asks of the time. A field without a value is not asked.
        struct alarm_condition
        {
            std::optional<uint32_t> second{};
            std::optional<uint32_t> minute{};
            std::optional<uint32_t> hour{};
            std::optional<uint32_t> day{};

            // A byte of the alarm is no number, and no time has it.
            bool never{};

            bool holds(const calendar& at) const;
        };

        std::array<uint8_t, uefi::cmos::bank_size> bytes{};
        std::array<uint8_t, uefi::cmos::bank_size> upper_bytes{};
        uint8_t index{};
        uint8_t upper_index{};

        // The clock's own times lie so far above the machine's that all it reckons with is above zero.
        static constexpr uint64_t ahead = 4'000'000'000;

        // When the last update ended, also one that was stopped from changing the time; and up to when the clock was
        // looked after.
        uint64_t updated_at{};
        uint64_t looked_after{};

        std::optional<uint32_t> decoded(uint8_t byte) const;
        std::optional<uint32_t> decoded_hour(uint8_t byte) const;
        uint8_t encoded(uint32_t number) const;
        uint8_t encoded_hour(uint32_t hour) const;
        std::optional<calendar> read_calendar() const;
        void write_calendar(const calendar& value);
        alarm_condition read_alarm_condition() const;

        // The alarm names no month. The time it stands for is the next one that has what it asks, or when it has come
        // and waits for somebody to take notice, the last.
        enum class alarm_time : uint8_t
        {
            next,
            last,
        };

        std::optional<calendar> find_alarm(const alarm_condition& condition, alarm_time which) const;

        bool divider_runs() const;
        bool updates_stopped() const;
        bool is_updating() const;
        uint64_t periodic_rate() const;

        // A time before the last update that is in the middle of a period of the periodic interrupt, whatever its rate.
        // The periods are numbered from the next one on.
        uint64_t middle_of_a_period() const;
        uint64_t period_at(uint64_t time) const;
        uint64_t start_of_period(uint64_t period) const;
        void bring_up(uint64_t now);
        void update(uint64_t seconds);
        void settle_line();
        void leave_firmware_bytes(uint64_t memory_size);
        uint8_t read_register(size_t place);
        void write_register(size_t place, uint8_t value);

        template <typename Device>
        static auto parts(Device& device);
    };
}
