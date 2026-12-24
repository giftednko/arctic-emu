#pragma once

#include "time.hpp"

#include <limits>
#include <stdexcept>

namespace sogen::utils
{
    struct execution_clock_profile
    {
        uint64_t epoch_100ns{};
        uint64_t initial_elapsed_100ns{};
        uint64_t tsc_frequency_hz{};
        uint64_t ticks_per_instruction{};
    };

    class execution_clock final : public clock
    {
      public:
        static constexpr uint64_t frequency = 10'000'000;
        static constexpr uint64_t max_time_100ns = static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) / 100;

        execution_clock(const uint64_t& instructions, const execution_clock_profile profile)
            : instructions_(instructions),
              profile_(profile),
              offset_100ns_(profile.initial_elapsed_100ns)
        {
            if (profile.epoch_100ns < WINDOWS_EPOCH_DIFFERENCE
                || profile.epoch_100ns - WINDOWS_EPOCH_DIFFERENCE > max_time_100ns || profile.tsc_frequency_hz == 0
                || profile.tsc_frequency_hz > 32'000'000'000ULL || profile.ticks_per_instruction == 0
                || profile.ticks_per_instruction > 50)
            {
                throw std::invalid_argument("Invalid execution clock profile");
            }

            this->check_elapsed(this->elapsed_100ns());
            static_cast<void>(this->timestamp_counter());
        }

        uint64_t elapsed_100ns() const
        {
            const auto elapsed = add(this->execution_time(), this->offset_100ns_);
            this->check_elapsed(elapsed);

            return elapsed;
        }

        void advance_to(const uint64_t elapsed)
        {
            if (elapsed < this->elapsed_100ns())
            {
                throw std::invalid_argument("Execution clock cannot move backwards");
            }

            this->check_elapsed(elapsed);

            const auto offset = elapsed - this->execution_time();
            static_cast<void>(this->tsc_at(offset));
            this->offset_100ns_ = offset;
        }

        system_time_point system_now() override
        {
            const auto elapsed = this->profile_.epoch_100ns - WINDOWS_EPOCH_DIFFERENCE + this->elapsed_100ns();

            return system_time_point{
                std::chrono::duration_cast<system_duration>(std::chrono::nanoseconds(elapsed * 100)),
            };
        }

        steady_time_point steady_now() override
        {
            return steady_time_point{
                std::chrono::duration_cast<steady_duration>(std::chrono::nanoseconds(this->elapsed_100ns() * 100)),
            };
        }

        uint64_t timestamp_counter() override
        {
            return this->tsc_at(this->offset_100ns_);
        }

        uint64_t performance_counter() override
        {
            return this->elapsed_100ns();
        }

        uint64_t performance_frequency() const override
        {
            return frequency;
        }

        uint64_t saved_offset() const
        {
            return this->offset_100ns_;
        }

        const execution_clock_profile& profile() const
        {
            return this->profile_;
        }

        void restore_offset(const uint64_t offset)
        {
            this->check_elapsed(add(this->execution_time(), offset));
            static_cast<void>(this->tsc_at(offset));
            this->offset_100ns_ = offset;
        }

      private:
        const uint64_t& instructions_;
        const execution_clock_profile profile_;
        uint64_t offset_100ns_{};

        static uint64_t add(const uint64_t left, const uint64_t right)
        {
            if (right > std::numeric_limits<uint64_t>::max() - left)
            {
                throw std::overflow_error("Execution clock addition overflow");
            }

            return left + right;
        }

        static uint64_t multiply(const uint64_t left, const uint64_t right)
        {
            if (left > std::numeric_limits<uint64_t>::max() / right)
            {
                throw std::overflow_error("Execution clock multiplication overflow");
            }

            return left * right;
        }

        static uint64_t scale(const uint64_t value, const uint64_t numerator, const uint64_t denominator)
        {
            return add(
                multiply(value / denominator, numerator), multiply(value % denominator, numerator) / denominator
            );
        }

        uint64_t execution_time() const
        {
            return scale(
                this->instructions_, this->profile_.ticks_per_instruction * frequency, this->profile_.tsc_frequency_hz
            );
        }

        uint64_t tsc_at(const uint64_t offset) const
        {
            return add(
                multiply(this->instructions_, this->profile_.ticks_per_instruction),
                scale(offset, this->profile_.tsc_frequency_hz, frequency)
            );
        }

        void check_elapsed(const uint64_t elapsed) const
        {
            if (elapsed > max_time_100ns - (this->profile_.epoch_100ns - WINDOWS_EPOCH_DIFFERENCE))
            {
                throw std::overflow_error("Execution clock exceeds the representable system time");
            }
        }
    };
}
