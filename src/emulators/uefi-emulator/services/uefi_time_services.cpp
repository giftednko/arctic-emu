#include "../uefi_internal.hpp"

// The time services of the firmware (UEFI 2.10, 8.3). The time is that of the machine's real-time clock, which a system
// may set by itself as well, and the wakeup time is the clock's alarm. The clock knows nothing of the time zone and of
// daylight saving time, which the firmware remembers as it was told.

namespace sogen
{
    namespace
    {
        bool is_time(const uefi::time& time)
        {
            constexpr uint16_t first_year = 1900;
            constexpr uint16_t last_year = 9999;
            constexpr int16_t minutes_per_day = 1440;
            constexpr uint8_t daylight_bits = 0x3;

            const std::chrono::year_month_day date{
                std::chrono::year{time.year},
                std::chrono::month{time.month},
                std::chrono::day{time.day},
            };

            const auto has_zone = time.time_zone >= -minutes_per_day && time.time_zone <= minutes_per_day;

            return time.year >= first_year && time.year <= last_year && date.ok() && time.hour < 24 && time.minute < 60
                && time.second < 60 && time.nanosecond < 1'000'000'000
                && (has_zone || time.time_zone == uefi::unspecified_time_zone) && (time.daylight & ~daylight_bits) == 0;
        }
    }

    std::optional<uefi::time> uefi_emulator::impl::clock_time() const
    {
        auto now = this->real_time_clock->read_time();

        if (now)
        {
            now->time_zone = this->time_zone;
            now->daylight = this->daylight;
        }

        return now;
    }

    uefi::time uefi_emulator::impl::time_of_day() const
    {
        // The registers of the clock can hold what is no time. A file is marked with the first day a FAT volume knows
        // then.
        return this->clock_time().value_or(uefi::time{.year = 1980, .month = 1, .day = 1});
    }

    void uefi_emulator::impl::register_time_services(std::map<std::string_view, handler>& handlers)
    {
        handlers["GetTime"] = [this](call& c) {
            if (c.arg(0) == 0)
            {
                return uefi::invalid_parameter;
            }

            this->pass_a_moment();

            const auto now = this->clock_time();

            if (!now)
            {
                return uefi::device_error;
            }

            this->write(c.arg(0), *now);

            if (c.arg(1) != 0)
            {
                // EFI_TIME_CAPABILITIES: a clock that counts seconds, to 50 parts in a million, and keeps what is below
                // a second when it is set.
                this->write<uint32_t>(c.arg(1), 1);
                this->write<uint32_t>(c.arg(1) + 4, 50'000'000);
                this->write<uint8_t>(c.arg(1) + 8, 0);
            }

            return uefi::success;
        };

        handlers["SetTime"] = [this](call& c) {
            if (c.arg(0) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto time = this->read<uefi::time>(c.arg(0));

            if (!is_time(time))
            {
                return uefi::invalid_parameter;
            }

            this->real_time_clock->set_time(time);
            this->time_zone = time.time_zone;
            this->daylight = time.daylight;

            this->log.info(
                "UEFI: %s set the clock to %04u-%02u-%02u %02u:%02u:%02u\n",
                c.caller().c_str(),
                time.year,
                time.month,
                time.day,
                time.hour,
                time.minute,
                time.second
            );

            return uefi::success;
        };

        // GetWakeupTime(Enabled, Pending, Time)
        handlers["GetWakeupTime"] = [this](call& c) {
            if (c.arg(0) == 0 || c.arg(1) == 0 || c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            auto alarm = this->real_time_clock->read_alarm();

            if (!alarm.time)
            {
                return uefi::device_error;
            }

            alarm.time->time_zone = this->time_zone;
            alarm.time->daylight = this->daylight;

            this->write<uint8_t>(c.arg(0), alarm.enabled ? 1 : 0);
            this->write<uint8_t>(c.arg(1), alarm.pending ? 1 : 0);
            this->write(c.arg(2), *alarm.time);

            return uefi::success;
        };

        // SetWakeupTime(Enable, Time)
        handlers["SetWakeupTime"] = [this](call& c) {
            if (c.arg<uint8_t>(0) == 0)
            {
                (void)this->real_time_clock->set_alarm(std::nullopt);
                return uefi::success;
            }

            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto time = this->read<uefi::time>(c.arg(1));

            if (!is_time(time))
            {
                return uefi::invalid_parameter;
            }

            // The clock compares the day of the month and the time of the day, so a time that is further away than the
            // next one of these cannot be waited for.
            return this->real_time_clock->set_alarm(time) ? uefi::success : uefi::unsupported;
        };
    }
}
