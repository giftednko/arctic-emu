#include "uefi_clock.hpp"
#include "../uefi_internal.hpp"

#include <algorithm>
#include <numeric>

namespace sogen
{
    namespace reg = uefi::cmos;

    namespace
    {
        constexpr uint64_t second_length = 1'000'000'000;
        constexpr uint64_t seconds_of_a_day = 86'400;

        // Whatever day of the month and time of the day an alarm names comes within so many days.
        constexpr uint64_t longest_wait_in_days = 62;
        constexpr uint32_t this_century = 20;
    }

    // --[ The calendar ]----------------------------------------------------------------------------------------------

    uint32_t uefi_clock::calendar::days_in_month() const
    {
        constexpr std::array<uint32_t, 12> days{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};

        // The clock knows two digits of the year, and takes every fourth for a leap year.
        return days.at(this->month - 1) + (this->month == 2 && this->year % 4 == 0 ? 1 : 0);
    }

    void uefi_clock::calendar::next_day()
    {
        if (this->weekday)
        {
            this->weekday = *this->weekday % 7 + 1;
        }

        if (++this->day <= this->days_in_month())
        {
            return;
        }

        this->day = 1;

        if (++this->month <= 12)
        {
            return;
        }

        this->month = 1;

        if (++this->year < 100)
        {
            return;
        }

        this->year = 0;

        // The chipset tells the firmware that a century is over, and the firmware is who counts it.
        if (this->century)
        {
            this->century = (*this->century + 1) % 100;
        }
    }

    void uefi_clock::calendar::previous_day()
    {
        if (this->weekday)
        {
            this->weekday = (*this->weekday + 5) % 7 + 1;
        }

        if (--this->day != 0)
        {
            return;
        }

        if (--this->month == 0)
        {
            this->month = 12;

            if (this->year == 0 && this->century)
            {
                this->century = (*this->century + 99) % 100;
            }

            this->year = (this->year + 99) % 100;
        }

        this->day = this->days_in_month();
    }

    void uefi_clock::calendar::next_second()
    {
        if (++this->second < 60)
        {
            return;
        }

        this->second = 0;

        if (++this->minute < 60)
        {
            return;
        }

        this->minute = 0;

        if (++this->hour < 24)
        {
            return;
        }

        this->hour = 0;
        this->next_day();
    }

    uefi::time uefi_clock::calendar::to_time() const
    {
        return uefi::time{
            .year = static_cast<uint16_t>(this->century.value_or(this_century) * 100 + this->year),
            .month = static_cast<uint8_t>(this->month),
            .day = static_cast<uint8_t>(this->day),
            .hour = static_cast<uint8_t>(this->hour),
            .minute = static_cast<uint8_t>(this->minute),
            .second = static_cast<uint8_t>(this->second),
        };
    }

    bool uefi_clock::alarm_condition::holds(const calendar& at) const
    {
        const auto fits = [](const std::optional<uint32_t>& asked, const uint32_t value) {
            return asked.value_or(value) == value;
        };

        return !this->never && fits(this->second, at.second) && fits(this->minute, at.minute)
            && fits(this->hour, at.hour) && fits(this->day, at.day);
    }

    std::optional<uint32_t> uefi_clock::decoded(const uint8_t byte) const
    {
        if ((this->bytes[reg::register_b] & reg::binary) != 0)
        {
            return byte;
        }

        const auto tens = uint32_t{byte} >> 4;
        const auto ones = uint32_t{byte} & 0xF;

        return tens < 10 && ones < 10 ? std::optional{tens * 10 + ones} : std::nullopt;
    }

    uint8_t uefi_clock::encoded(const uint32_t number) const
    {
        const auto is_binary = (this->bytes[reg::register_b] & reg::binary) != 0;
        return static_cast<uint8_t>(is_binary ? number : ((number / 10) << 4) | (number % 10));
    }

    std::optional<uint32_t> uefi_clock::decoded_hour(const uint8_t byte) const
    {
        const auto whole_day = (this->bytes[reg::register_b] & reg::whole_day) != 0;
        const auto hour = this->decoded(whole_day ? byte : byte & static_cast<uint8_t>(~reg::afternoon));

        if (whole_day)
        {
            return hour && *hour < 24 ? hour : std::nullopt;
        }

        return hour && *hour >= 1 && *hour <= 12 ? std::optional{*hour % 12 + ((byte & reg::afternoon) != 0 ? 12 : 0)}
                                                 : std::nullopt;
    }

    uint8_t uefi_clock::encoded_hour(const uint32_t hour) const
    {
        if ((this->bytes[reg::register_b] & reg::whole_day) != 0)
        {
            return this->encoded(hour);
        }

        return static_cast<uint8_t>(this->encoded((hour + 11) % 12 + 1) | (hour >= 12 ? reg::afternoon : 0));
    }

    std::optional<uefi_clock::calendar> uefi_clock::read_calendar() const
    {
        const auto below = [this](const size_t place, const uint32_t limit) {
            const auto number = this->decoded(this->bytes.at(place));
            return number && *number < limit ? number : std::nullopt;
        };

        const auto second = below(reg::seconds, 60);
        const auto minute = below(reg::minutes, 60);
        const auto hour = this->decoded_hour(this->bytes[reg::hours]);
        const auto day = this->decoded(this->bytes[reg::day_of_month]);
        const auto month = below(reg::month, 13);
        const auto year = below(reg::year, 100);

        if (!second || !minute || !hour || !day || !month || !year || *month == 0)
        {
            return std::nullopt;
        }

        const calendar result{
            .second = *second,
            .minute = *minute,
            .hour = *hour,
            .day = *day,
            .month = *month,
            .year = *year,
            .weekday = below(reg::day_of_week, 8),
            .century = below(reg::century, 100),
        };

        return *day >= 1 && *day <= result.days_in_month() ? std::optional{result} : std::nullopt;
    }

    void uefi_clock::write_calendar(const calendar& value)
    {
        this->bytes[reg::seconds] = this->encoded(value.second);
        this->bytes[reg::minutes] = this->encoded(value.minute);
        this->bytes[reg::hours] = this->encoded_hour(value.hour);
        this->bytes[reg::day_of_month] = this->encoded(value.day);
        this->bytes[reg::month] = this->encoded(value.month);
        this->bytes[reg::year] = this->encoded(value.year);

        if (value.weekday)
        {
            this->bytes[reg::day_of_week] = this->encoded(*value.weekday);
        }

        if (value.century)
        {
            this->bytes[reg::century] = this->encoded(*value.century);
        }
    }

    uefi_clock::alarm_condition uefi_clock::read_alarm_condition() const
    {
        alarm_condition result{};

        const auto asked =
            [&result](const uint8_t byte, const std::optional<uint32_t>& number) -> std::optional<uint32_t> {
            if ((byte & reg::any_time) == reg::any_time)
            {
                return std::nullopt;
            }

            result.never = result.never || !number;

            return number;
        };

        const auto second = this->bytes[reg::seconds_alarm];
        const auto minute = this->bytes[reg::minutes_alarm];
        const auto hour = this->bytes[reg::hours_alarm];
        const auto day = this->bytes[reg::register_d];

        result.second = asked(second, this->decoded(second));
        result.minute = asked(minute, this->decoded(minute));
        result.hour = asked(hour, this->decoded_hour(hour));
        result.day = day == 0 ? std::nullopt : asked(day, this->decoded(day));

        return result;
    }

    std::optional<uefi_clock::calendar> uefi_clock::find_alarm(
        const alarm_condition& condition,
        const alarm_time which
    ) const
    {
        const auto now = this->read_calendar();

        if (!now || condition.never || !condition.second || !condition.minute || !condition.hour)
        {
            return std::nullopt;
        }

        auto at = *now;
        at.second = *condition.second;
        at.minute = *condition.minute;
        at.hour = *condition.hour;

        const auto go_on = which == alarm_time::next ? &calendar::next_day : &calendar::previous_day;

        const auto time_of_day = [](const calendar& value) {
            return (value.hour * 60 + value.minute) * 60 + value.second;
        };

        const auto is_later = time_of_day(at) > time_of_day(*now);

        if (is_later != (which == alarm_time::next))
        {
            (at.*go_on)();
        }

        for (uint64_t days = 0; days <= longest_wait_in_days; ++days)
        {
            if (condition.holds(at))
            {
                return at;
            }

            (at.*go_on)();
        }

        return std::nullopt;
    }

    // --[ The passing of time ]---------------------------------------------------------------------------------------

    bool uefi_clock::divider_runs() const
    {
        return (this->bytes[reg::register_a] & reg::divider) == reg::divider_running;
    }

    bool uefi_clock::updates_stopped() const
    {
        return (this->bytes[reg::register_b] & reg::updates_stopped) != 0;
    }

    bool uefi_clock::is_updating() const
    {
        return this->divider_runs() && !this->updates_stopped()
            && this->looked_after - this->updated_at >= second_length - reg::before_update - reg::update_length;
    }

    uint64_t uefi_clock::periodic_rate() const
    {
        const auto selected = this->bytes[reg::register_a] & reg::rate;

        if (selected == 0)
        {
            return 0;
        }

        // The first two are the taps of a faster crystal, which are those of 256 and 128 Hz with this one.
        constexpr uint64_t crystal = 32'768;

        return crystal >> (selected < 3 ? selected + 6 : selected - 1);
    }

    uint64_t uefi_clock::middle_of_a_period() const
    {
        // The "update in progress" bit rises in the middle of a period (MC146818A data sheet, "Update cycle").
        return this->updated_at - second_length - reg::before_update - reg::update_length;
    }

    uint64_t uefi_clock::period_at(const uint64_t time) const
    {
        const auto half_periods = (time - this->middle_of_a_period()) * 2 * this->periodic_rate() / second_length;
        return (half_periods - 1) / 2;
    }

    uint64_t uefi_clock::start_of_period(const uint64_t period) const
    {
        const auto half_rate = 2 * this->periodic_rate();
        return this->middle_of_a_period() + ((2 * period + 1) * second_length + half_rate - 1) / half_rate;
    }

    void uefi_clock::bring_up(const uint64_t now)
    {
        const auto time = now + ahead;

        if (time <= this->looked_after)
        {
            return;
        }

        auto& happened = this->bytes[reg::register_c];

        if (this->divider_runs())
        {
            if (this->periodic_rate() != 0
                && (time - this->looked_after >= second_length
                    || this->period_at(time) != this->period_at(this->looked_after)))
            {
                happened |= reg::periodic_interrupt;
            }

            if (const auto seconds = (time - this->updated_at) / second_length; seconds != 0)
            {
                this->updated_at += seconds * second_length;

                if (!this->updates_stopped())
                {
                    this->update(seconds);
                }
            }
        }

        this->looked_after = time;
        this->settle_line();
    }

    void uefi_clock::update(uint64_t seconds)
    {
        auto& happened = this->bytes[reg::register_c];
        happened |= reg::update_interrupt;

        auto at = this->read_calendar();

        // What an update makes of bytes that are no time is not defined. Here it leaves them alone.
        if (!at)
        {
            return;
        }

        constexpr auto longest_wait = longest_wait_in_days * seconds_of_a_day;

        while (seconds >= longest_wait + seconds_of_a_day)
        {
            at->next_day();
            seconds -= seconds_of_a_day;
        }

        const auto condition = this->read_alarm_condition();

        for (; seconds != 0; --seconds)
        {
            at->next_second();

            if (condition.holds(*at))
            {
                happened |= reg::alarm_interrupt;
            }
        }

        this->write_calendar(*at);
    }

    void uefi_clock::settle_line()
    {
        const auto asked = this->holds_line();
        auto& happened = this->bytes[reg::register_c];

        happened &= reg::interrupts;

        const auto asks = (happened & this->bytes[reg::register_b]) != 0;
        happened |= asks ? reg::interrupt_requested : uint8_t{0};

        if (asks != asked)
        {
            this->bus.hold_line(uefi::legacy::clock_line, asks);
        }
    }

    std::optional<uint64_t> uefi_clock::next_event() const
    {
        const auto enabled = this->bytes[reg::register_b];

        if (!this->divider_runs() || this->holds_line())
        {
            return std::nullopt;
        }

        std::optional<uint64_t> next{};

        if ((enabled & reg::periodic_interrupt) != 0 && this->periodic_rate() != 0)
        {
            next = this->start_of_period(this->period_at(this->looked_after) + 1);
        }

        if ((enabled & (reg::alarm_interrupt | reg::update_interrupt)) != 0 && !this->updates_stopped())
        {
            const auto update_ends = this->updated_at + second_length;
            next = std::min(next.value_or(update_ends), update_ends);
        }

        return next ? std::optional{*next - ahead} : std::nullopt;
    }

    bool uefi_clock::holds_line() const
    {
        return (this->bytes[reg::register_c] & reg::interrupt_requested) != 0;
    }

    void uefi_clock::service(const uint64_t now)
    {
        this->bring_up(now);
    }

    // --[ The registers ]---------------------------------------------------------------------------------------------

    uefi_clock::uefi_clock(
        uefi_legacy_bus bus,
        const std::chrono::system_clock::time_point start,
        const uint64_t memory_size
    )
        : uefi_legacy_device(std::move(bus))
    {
        this->bytes[reg::register_a] = reg::firmware_register_a;
        this->bytes[reg::register_b] = reg::whole_day;

        const auto begun = std::chrono::floor<std::chrono::seconds>(start);
        const auto passed = std::chrono::duration_cast<std::chrono::nanoseconds>(start - begun);

        this->looked_after = ahead;
        this->updated_at = ahead - static_cast<uint64_t>(passed.count());
        this->set_time(uefi::to_time(start));
        this->leave_firmware_bytes(memory_size);
    }

    void uefi_clock::go_on(const std::span<const std::byte> state)
    {
        utils::buffer_deserializer buffer{state};
        this->deserialize(buffer);

        // What a clock that lost its time is set to.
        constexpr calendar begin{.day = 1, .month = 1, .weekday = 7, .century = this_century};

        const auto time = this->read_calendar().value_or(begin);
        const auto alarm = this->read_alarm();

        this->write_register(reg::register_a, reg::firmware_register_a);
        this->write_register(reg::register_b, reg::whole_day);
        this->bytes[reg::register_c] = 0;
        this->write_calendar(time);
        (void)this->set_alarm(alarm.enabled ? alarm.time : std::nullopt);
    }

    void uefi_clock::leave_firmware_bytes(const uint64_t memory_size)
    {
        constexpr uint64_t kibibyte = 0x400;
        constexpr uint64_t megabyte = 0x100000;
        constexpr uint64_t most = 0xFFFF;

        const auto put_word = [this](const size_t place, const uint64_t value) {
            this->bytes.at(place) = static_cast<uint8_t>(value);
            this->bytes.at(place + 1) = static_cast<uint8_t>(value >> 8);
        };

        const auto extended = std::min((memory_size - megabyte) / kibibyte, most);

        this->bytes[reg::equipment] = reg::equipment_value;

        put_word(reg::base_memory, 640);
        put_word(reg::extended_memory, extended);
        put_word(reg::extended_memory_found, extended);
        put_word(reg::memory_above_16_megabytes, std::min((memory_size - 16 * megabyte) / (64 * kibibyte), most));

        const auto summed = std::span{this->bytes}.subspan(reg::first_summed, reg::last_summed + 1 - reg::first_summed);
        const auto sum = std::accumulate(summed.begin(), summed.end(), 0U);

        this->bytes[reg::checksum] = static_cast<uint8_t>(sum >> 8);
        this->bytes[reg::checksum + 1] = static_cast<uint8_t>(sum);
    }

    std::string_view uefi_clock::name() const
    {
        return "the real-time clock";
    }

    std::vector<uefi_device::port_range> uefi_clock::ports() const
    {
        return {{reg::first_port, reg::ports}};
    }

    uefi::aml::code uefi_clock::namespace_entry() const
    {
        namespace aml = uefi::aml;

        return aml::device(
            "RTC",
            aml::join({
                aml::named("_HID", aml::integer(aml::eisa_id("PNP0B00"))),
                aml::named(
                    "_CRS",
                    aml::resources(
                        {aml::ports_at(reg::first_port, reg::ports), aml::interrupt_line(uefi::legacy::clock_line)}
                    )
                ),
            })
        );
    }

    template <typename Device>
    auto uefi_clock::parts(Device& device)
    {
        return std::tie(
            device.bytes, device.upper_bytes, device.index, device.upper_index, device.updated_at, device.looked_after
        );
    }

    void uefi_clock::serialize(utils::buffer_serializer& buffer) const
    {
        uefi::archive::write(buffer, parts(*this));
    }

    void uefi_clock::deserialize(utils::buffer_deserializer& buffer)
    {
        auto members = parts(*this);
        uefi::archive::read(buffer, members);
    }

    uint8_t uefi_clock::read_register(const size_t place)
    {
        this->bring_up(this->bus.now());

        const auto value = this->bytes.at(place);

        switch (place)
        {
        case reg::register_a:
            return static_cast<uint8_t>(value | (this->is_updating() ? reg::update_in_progress : 0));

        case reg::register_c:
            this->bytes[reg::register_c] &= reg::interrupt_requested;
            this->settle_line();

            return value;

        case reg::register_d:
            return static_cast<uint8_t>(value | reg::battery_good);

        default:
            return value;
        }
    }

    void uefi_clock::write_register(const size_t place, const uint8_t value)
    {
        this->bring_up(this->bus.now());

        auto& byte = this->bytes.at(place);

        switch (place)
        {
        case reg::seconds:
            byte = value & 0x7F;
            break;

        case reg::register_a: {
            const auto ran = this->divider_runs();

            byte = value & static_cast<uint8_t>(~reg::update_in_progress);

            if (!ran && this->divider_runs())
            {
                // The first update begins half a second after the divider chain is let go.
                this->updated_at = this->looked_after + second_length / 2 + reg::update_length - second_length;
            }

            break;
        }

        case reg::register_b:
            byte = (value & reg::updates_stopped) != 0 ? value & static_cast<uint8_t>(~reg::update_interrupt) : value;
            this->settle_line();
            break;

        case reg::register_c:
            break;

        case reg::register_d:
            byte = value & reg::alarm_day;
            break;

        default:
            byte = value;
            break;
        }
    }

    uint8_t uefi_clock::read_byte(const uint16_t port)
    {
        switch (port)
        {
        case reg::data_port:
        case reg::second_data_port:
            return this->read_register(this->index);

        case reg::upper_data_port:
        case reg::second_upper_data_port:
            return this->upper_bytes.at(this->upper_index);

        case reg::readable_index_port:
            return this->index;

        case reg::readable_upper_index_port:
            return this->upper_index;

        default:
            return 0xFF;
        }
    }

    void uefi_clock::write_byte(const uint16_t port, const uint8_t value)
    {
        // The highest bit of a number is the mask of the chipset's non-maskable interrupt, which has no source here:
        // the board reports no error of its memory or its bus. It is told in the chipset's alternate access mode alone,
        // and is 0 where the number is read back (ICH9 data sheet, 13.6.1, note 2; 13.7.2 says otherwise).
        const auto number = static_cast<uint8_t>(value & ~reg::non_maskable_masked);

        switch (port)
        {
        case reg::index_port:
        case reg::readable_index_port:
            this->index = number;
            break;

        case reg::upper_index_port:
        case reg::readable_upper_index_port:
            this->upper_index = number;
            break;

        case reg::data_port:
        case reg::second_data_port:
            this->write_register(this->index, value);
            break;

        default:
            this->upper_bytes.at(this->upper_index) = value;
            break;
        }
    }

    // --[ For the firmware ]------------------------------------------------------------------------------------------

    std::optional<uefi::time> uefi_clock::read_time()
    {
        this->bring_up(this->bus.now());

        const auto at = this->read_calendar();

        if (!at)
        {
            return std::nullopt;
        }

        auto result = at->to_time();

        result.nanosecond = this->divider_runs() && !this->updates_stopped()
            ? static_cast<uint32_t>(this->looked_after - this->updated_at)
            : 0;

        return result;
    }

    void uefi_clock::set_time(const uefi::time& time)
    {
        this->bring_up(this->bus.now());

        const auto date = std::chrono::year_month_day{
            std::chrono::year{time.year},
            std::chrono::month{time.month},
            std::chrono::day{time.day},
        };

        const std::chrono::weekday weekday{std::chrono::sys_days{date}};

        this->write_calendar(
            calendar{
                .second = time.second,
                .minute = time.minute,
                .hour = time.hour,
                .day = time.day,
                .month = time.month,
                .year = time.year % 100U,
                .weekday = weekday.c_encoding() + 1,
                .century = time.year / 100U,
            }
        );

        this->bytes[reg::register_b] &= static_cast<uint8_t>(~reg::updates_stopped);
    }

    uefi_clock::alarm uefi_clock::read_alarm()
    {
        this->bring_up(this->bus.now());

        const auto enabled = (this->bytes[reg::register_b] & reg::alarm_interrupt) != 0;
        const auto pending = enabled && (this->bytes[reg::register_c] & reg::alarm_interrupt) != 0;
        const auto at = this->find_alarm(this->read_alarm_condition(), pending ? alarm_time::last : alarm_time::next);

        return alarm{
            .enabled = enabled,
            .pending = pending,
            .time = at ? std::optional{at->to_time()} : std::nullopt,
        };
    }

    bool uefi_clock::set_alarm(const std::optional<uefi::time>& time)
    {
        this->bring_up(this->bus.now());

        if (time)
        {
            const auto next = this->find_alarm(
                {.second = time->second, .minute = time->minute, .hour = time->hour, .day = time->day}, alarm_time::next
            );

            const auto same_date = [](const uefi::time& a, const uefi::time& b) {
                return a.year == b.year && a.month == b.month;
            };

            if (!next || !same_date(next->to_time(), *time))
            {
                return false;
            }

            this->bytes[reg::seconds_alarm] = this->encoded(time->second);
            this->bytes[reg::minutes_alarm] = this->encoded(time->minute);
            this->bytes[reg::hours_alarm] = this->encoded_hour(time->hour);
            this->bytes[reg::register_d] = this->encoded(time->day);
        }

        this->bytes[reg::register_c] &= static_cast<uint8_t>(~reg::alarm_interrupt);

        auto& control = this->bytes[reg::register_b];
        control = static_cast<uint8_t>((control & ~reg::alarm_interrupt) | (time ? reg::alarm_interrupt : 0));
        this->settle_line();

        return true;
    }
}
