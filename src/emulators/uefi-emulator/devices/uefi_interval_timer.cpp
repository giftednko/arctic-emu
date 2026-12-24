#include "uefi_interval_timer.hpp"

#include <algorithm>
#include <utility>

namespace sogen
{
    namespace reg = uefi::pit;

    namespace
    {
        constexpr size_t tick = 0;
        constexpr size_t refresh = 1;
        constexpr size_t speaker = 2;

        uint64_t clocks_at(const uint64_t nanoseconds)
        {
            return ticks_at(nanoseconds, uefi::power::timer_frequency) / reg::power_ticks_per_clock;
        }

        uint64_t time_of_clock(const uint64_t clock)
        {
            return time_of_tick(clock * reg::power_ticks_per_clock, uefi::power::timer_frequency);
        }

        uint32_t from_decimal(const uint16_t value)
        {
            return (value >> 12) * 1000U + ((value >> 8) & 0xFU) * 100U + ((value >> 4) & 0xFU) * 10U + (value & 0xFU);
        }

        uint16_t to_decimal(const uint32_t value)
        {
            return static_cast<uint16_t>(
                ((value / 1000) << 12) | ((value / 100 % 10) << 8) | ((value / 10 % 10) << 4) | (value % 10)
            );
        }
    }

    // --[ A counter ]-------------------------------------------------------------------------------------------------

    uint8_t uefi_interval_timer::counter::mode() const
    {
        // The highest bit of the modes 2 and 3 is not looked at.
        const auto written = static_cast<uint8_t>((this->control >> reg::mode_shift) & 7);
        return written > 5 ? static_cast<uint8_t>(written - 4) : written;
    }

    uint8_t uefi_interval_timer::counter::access() const
    {
        return static_cast<uint8_t>((this->control >> reg::access_shift) & 3);
    }

    bool uefi_interval_timer::counter::is_decimal() const
    {
        return (this->control & reg::decimal) != 0;
    }

    uint32_t uefi_interval_timer::counter::modulus() const
    {
        return this->is_decimal() ? 10'000 : 0x10000;
    }

    bool uefi_interval_timer::counter::is_periodic() const
    {
        return this->mode() == 2 || this->mode() == 3;
    }

    bool uefi_interval_timer::counter::runs() const
    {
        return this->counts && (this->gate || this->mode() == 1 || this->mode() == 5);
    }

    void uefi_interval_timer::counter::program(const uint8_t word)
    {
        const counter programmed{.clock = this->clock, .control = word, .gate = this->gate, .element = this->element};
        *this = programmed;
        this->output = this->mode() != 0;
    }

    void uefi_interval_timer::counter::take_count(const uint16_t written)
    {
        const auto value = this->is_decimal() ? from_decimal(written) : uint32_t{written};
        this->count = value == 0 || value > this->modulus() ? this->modulus() : value;
        this->null_count = true;

        switch (this->mode())
        {
        case 0:
            this->output = false;
            this->loads = true;
            break;

        case 4:
            this->loads = true;
            break;

        case 2:
        case 3:
            // While it counts, the period goes to its end first.
            this->loads = this->loads || !this->counts;
            break;

        default:
            break;
        }
    }

    void uefi_interval_timer::counter::write(const uint8_t value)
    {
        switch (this->access())
        {
        case reg::access_low:
            this->take_count(value);
            break;

        case reg::access_high:
            this->take_count(static_cast<uint16_t>(value << 8));
            break;

        default:
            if (std::exchange(this->writes_high, !this->writes_high))
            {
                this->take_count(static_cast<uint16_t>(this->low_written | (value << 8)));
                break;
            }

            this->low_written = value;

            if (this->mode() == 0)
            {
                this->output = false;
                this->loads = false;
                this->counts = false;
            }

            break;
        }
    }

    uint16_t uefi_interval_timer::counter::shown_count() const
    {
        const auto value = this->element % this->modulus();
        return this->is_decimal() ? to_decimal(value) : static_cast<uint16_t>(value);
    }

    void uefi_interval_timer::counter::keep_count()
    {
        this->kept_count = this->kept_count.value_or(this->shown_count());
    }

    void uefi_interval_timer::counter::keep_status()
    {
        this->kept_status = this->kept_status.value_or(
            static_cast<uint8_t>(
                this->control | (this->output ? reg::status_output : 0)
                | (this->null_count ? reg::status_null_count : 0)
            )
        );
    }

    uint8_t uefi_interval_timer::counter::read()
    {
        if (this->kept_status)
        {
            return *std::exchange(this->kept_status, std::nullopt);
        }

        const auto value = this->kept_count.value_or(this->shown_count());

        const auto high = this->access() == reg::access_high
            || (this->access() == reg::access_both && std::exchange(this->reads_high, !this->reads_high));

        if (high || this->access() == reg::access_low)
        {
            this->kept_count.reset();
        }

        return static_cast<uint8_t>(high ? value >> 8 : value);
    }

    void uefi_interval_timer::counter::set_gate(const bool open)
    {
        const auto was_open = std::exchange(this->gate, open);
        const auto level_only = this->mode() == 0 || this->mode() == 4;

        if (was_open == open || level_only || this->count == 0)
        {
            return;
        }

        if (open)
        {
            this->loads = true;
        }
        else if (this->is_periodic())
        {
            this->output = true;
        }
    }

    void uefi_interval_timer::counter::load()
    {
        this->loads = false;
        this->null_count = false;
        this->loaded = this->count;
        this->element = this->mode() == 3 ? this->count & ~1U : this->count;

        // A period of one clock pulse is none the part can make.
        this->counts = !this->is_periodic() || this->count > 1;
        this->armed = !this->is_periodic();
        this->strobes = false;

        if (this->mode() != 0)
        {
            this->output = this->mode() != 1;
        }
    }

    uint32_t uefi_interval_timer::counter::clocks_to_change() const
    {
        switch (this->mode())
        {
        case 2:
            // The output is low for the last clock pulse of the period.
            return this->output ? this->element - 1 : 1;

        case 3:
            // The count goes down by two, and the half with the output high has the odd pulse.
            return this->element / 2 + (this->output ? this->loaded & 1 : 0);

        default:
            return this->strobes ? 1 : (this->element == 0 ? this->modulus() : this->element);
        }
    }

    uint64_t uefi_interval_timer::counter::advance(const uint64_t to)
    {
        uint64_t rises{};

        while (this->clock < to)
        {
            const auto was_high = this->output;

            if (this->loads)
            {
                ++this->clock;
                this->load();
                rises += this->output && !was_high ? 1 : 0;

                continue;
            }

            if (!this->runs())
            {
                this->clock = to;
                break;
            }

            const auto left = to - this->clock;
            const auto periodic = this->is_periodic();

            if (periodic && !this->null_count && left >= this->loaded)
            {
                this->clock += left / this->loaded * this->loaded;
                rises += left / this->loaded;

                continue;
            }

            const auto changes = periodic || this->armed || this->strobes;
            const uint32_t change = this->clocks_to_change();

            if (!changes || left < change)
            {
                const auto step = this->mode() == 3 ? 2 : 1;
                const auto passed = static_cast<uint32_t>(left * step % this->modulus());

                this->element = this->element >= passed ? this->element - passed
                                                        : this->element + this->modulus() - passed;

                this->clock = to;
                break;
            }

            this->clock += change;

            if (periodic)
            {
                const auto ends_period = this->mode() == 3 || !was_high;

                if (ends_period)
                {
                    this->load();
                }
                else
                {
                    this->element = 1;
                }

                this->output = !was_high;
            }
            else if (this->strobes)
            {
                this->strobes = false;
                this->element = this->modulus() - 1;
                this->output = true;
            }
            else
            {
                this->armed = false;
                this->element = 0;
                this->strobes = this->mode() >= 4;
                this->output = !this->strobes;
            }

            rises += this->output && !was_high ? 1 : 0;
        }

        return rises;
    }

    std::optional<uint64_t> uefi_interval_timer::counter::next_change() const
    {
        if (this->loads)
        {
            return this->clock + 1;
        }

        if (!this->runs() || (!this->is_periodic() && !this->armed && !this->strobes))
        {
            return std::nullopt;
        }

        return this->clock + this->clocks_to_change();
    }

    // --[ The timer ]-------------------------------------------------------------------------------------------------

    uefi_interval_timer::uefi_interval_timer(uefi_legacy_bus bus)
        : uefi_legacy_device(std::move(bus))
    {
        // As a PC's firmware leaves it: counter 0 makes a square wave of 18.2 Hz, counter 1 asks for a refresh every
        // 15 microseconds, and counter 2 has its gate closed.
        constexpr uint8_t square_wave = 3 << reg::mode_shift;
        constexpr uint8_t rate_generator = 2 << reg::mode_shift;
        constexpr uint8_t refresh_period = 18;

        const auto control_of = [](const size_t index, const uint8_t access, const uint8_t mode) {
            return static_cast<uint8_t>((index << reg::counter_shift) | (access << reg::access_shift) | mode);
        };

        this->counters[speaker].gate = false;
        this->command(control_of(tick, reg::access_both, square_wave));
        this->write_byte(reg::first_port + tick, 0);
        this->write_byte(reg::first_port + tick, 0);
        this->command(control_of(refresh, reg::access_low, rate_generator));
        this->write_byte(reg::first_port + refresh, refresh_period);
        this->command(control_of(speaker, reg::access_both, square_wave));
    }

    std::string_view uefi_interval_timer::name() const
    {
        return "the interval timer";
    }

    std::vector<uefi_device::port_range> uefi_interval_timer::ports() const
    {
        return {{reg::first_port, 4}, {reg::control_and_status_port, 1}};
    }

    uefi::aml::code uefi_interval_timer::namespace_entry() const
    {
        namespace aml = uefi::aml;

        const auto timer = aml::device(
            "TIMR",
            aml::join({
                aml::named("_HID", aml::integer(aml::eisa_id("PNP0100"))),
                aml::named(
                    "_CRS",
                    aml::resources({aml::ports_at(reg::first_port, 4), aml::interrupt_line(uefi::legacy::timer_line)})
                ),
            })
        );

        const auto speaker_device = aml::device(
            "SPKR",
            aml::join({
                aml::named("_HID", aml::integer(aml::eisa_id("PNP0800"))),
                aml::named("_CRS", aml::resources({aml::ports_at(reg::control_and_status_port, 1)})),
            })
        );

        return aml::join({timer, speaker_device});
    }

    bool uefi_interval_timer::holds_line() const
    {
        return this->counters[tick].output;
    }

    template <typename Device>
    auto uefi_interval_timer::parts(Device& device)
    {
        return std::tie(device.counters, device.control, device.refresh_toggle);
    }

    void uefi_interval_timer::serialize(utils::buffer_serializer& buffer) const
    {
        uefi::archive::write(buffer, parts(*this));
    }

    void uefi_interval_timer::deserialize(utils::buffer_deserializer& buffer)
    {
        auto members = parts(*this);
        uefi::archive::read(buffer, members);
    }

    void uefi_interval_timer::drive_line(const uint64_t rises)
    {
        const auto hold = [this](const bool held) {
            this->bus.hold_line(uefi::legacy::timer_line, held);
        };

        if (rises != 0)
        {
            hold(false);
            hold(true);
        }

        hold(this->holds_line());
    }

    uefi_interval_timer::counter& uefi_interval_timer::bring_up(const size_t index, const uint64_t now)
    {
        auto& unit = this->counters.at(index);
        const auto rises = unit.advance(clocks_at(now));

        if (index == tick)
        {
            this->drive_line(rises);
        }
        else if (index == refresh)
        {
            this->refresh_toggle = this->refresh_toggle != ((rises & 1) != 0);
        }

        return unit;
    }

    std::optional<uint64_t> uefi_interval_timer::next_event() const
    {
        const auto change = this->counters[tick].next_change();

        return change && this->bus.line_is_heard(uefi::legacy::timer_line) ? std::optional{time_of_clock(*change)}
                                                                           : std::nullopt;
    }

    void uefi_interval_timer::service(const uint64_t now)
    {
        this->bring_up(tick, now);
    }

    void uefi_interval_timer::command(const uint8_t value)
    {
        const auto now = this->bus.now();
        const auto index = static_cast<size_t>(value >> reg::counter_shift);

        if (index == reg::read_back)
        {
            for (size_t i = 0; i < this->counters.size(); ++i)
            {
                if ((value & (2U << i)) == 0)
                {
                    continue;
                }

                auto& unit = this->bring_up(i, now);

                if ((value & reg::keeps_count) == 0)
                {
                    unit.keep_count();
                }

                if ((value & reg::keeps_status) == 0)
                {
                    unit.keep_status();
                }
            }

            return;
        }

        auto& unit = this->bring_up(index, now);

        if (((value >> reg::access_shift) & 3) == reg::access_latch)
        {
            unit.keep_count();
            return;
        }

        unit.program(value & 0x3F);

        if (index == tick)
        {
            this->drive_line(0);
        }
    }

    uint8_t uefi_interval_timer::read_byte(const uint16_t port)
    {
        const auto now = this->bus.now();

        if (port == reg::control_and_status_port)
        {
            const auto& tone = this->bring_up(speaker, now);

            this->bring_up(refresh, now);

            return static_cast<uint8_t>(
                this->control | (this->refresh_toggle ? reg::refresh_toggle : 0)
                | (tone.output ? reg::speaker_output : 0)
            );
        }

        if (port == reg::control_port)
        {
            return 0xFF;
        }

        return this->bring_up(port - reg::first_port, now).read();
    }

    void uefi_interval_timer::write_byte(const uint16_t port, const uint8_t value)
    {
        if (port == reg::control_port)
        {
            this->command(value);
            return;
        }

        const auto now = this->bus.now();

        if (port == reg::control_and_status_port)
        {
            this->control = value & reg::writable;
            this->bring_up(speaker, now).set_gate((value & reg::speaker_gate) != 0);

            return;
        }

        const size_t index = port - reg::first_port;
        this->bring_up(index, now).write(value);

        if (index == tick)
        {
            this->drive_line(0);
        }
    }
}
