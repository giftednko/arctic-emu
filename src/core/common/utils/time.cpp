#include "time.hpp"

#include <algorithm>
#include <cstring>
#include <limits>
#include <ratio>

namespace sogen
{

    namespace utils
    {
        namespace
        {
            using windows_ticks = std::chrono::duration<int64_t, std::ratio<1, HUNDRED_NANOSECONDS_IN_ONE_SECOND>>;

            // A due time can be 29,000 years away, and the steady clock holds 292. What is farther away than half of
            // them has long been, or never comes.
            clock::steady_time_point move_by(const clock::steady_time_point now, const windows_ticks distance)
            {
                constexpr auto farthest = std::chrono::floor<windows_ticks>(clock::steady_duration::max() / 2);
                const auto bounded = std::clamp(distance, -farthest, farthest);

                return now + std::chrono::duration_cast<clock::steady_duration>(bounded);
            }
        }

        std::chrono::steady_clock::time_point convert_delay_interval_to_time_point(
            clock& c,
            const LARGE_INTEGER delay_interval,
            const LARGE_INTEGER infinite_value
        )
        {
            if (delay_interval.QuadPart == infinite_value.QuadPart)
            {
                return std::chrono::steady_clock::time_point::min();
            }

            if (!is_absolute_due_time(delay_interval))
            {
                constexpr int64_t longest_interval = std::numeric_limits<int64_t>::max();
                const int64_t interval = std::max<int64_t>(delay_interval.QuadPart, -longest_interval);

                return move_by(c.steady_now(), windows_ticks{-interval});
            }

            const auto now = c.system_now().time_since_epoch();
            const auto now_in_ticks = std::chrono::floor<windows_ticks>(now);
            const auto rest_of_tick = std::chrono::duration_cast<clock::steady_duration>(now - now_in_ticks);

            const windows_ticks due_since_1970{delay_interval.QuadPart - WINDOWS_EPOCH_DIFFERENCE};

            return move_by(c.steady_now(), due_since_1970 - now_in_ticks) - rest_of_tick;
        }

        KSYSTEM_TIME convert_to_ksystem_time(const std::chrono::system_clock::time_point& tp)
        {
            const auto duration = tp.time_since_epoch();
            const auto ns_duration = std::chrono::duration_cast<std::chrono::nanoseconds>(duration);

            const auto total_ticks = ns_duration.count() / 100 + WINDOWS_EPOCH_DIFFERENCE;

            KSYSTEM_TIME time{};
            time.LowPart = static_cast<uint32_t>(total_ticks);
            time.High1Time = static_cast<int32_t>(total_ticks >> 32);
            time.High2Time = time.High1Time;

            return time;
        }

        void convert_to_ksystem_time(volatile KSYSTEM_TIME* dest, const std::chrono::system_clock::time_point& tp)
        {
            const auto time = convert_to_ksystem_time(tp);
            memcpy(const_cast<KSYSTEM_TIME*>(dest), &time, sizeof(*dest));
        }

        std::chrono::system_clock::time_point convert_from_ksystem_time(const KSYSTEM_TIME& time)
        {
            auto totalTicks = (static_cast<int64_t>(time.High1Time) << 32) | time.LowPart;
            totalTicks -= WINDOWS_EPOCH_DIFFERENCE;

            const auto duration = std::chrono::system_clock::duration(totalTicks * 100);

            return std::chrono::system_clock::time_point(duration);
        }

        std::chrono::system_clock::time_point convert_from_ksystem_time(const volatile KSYSTEM_TIME& time)
        {
            return convert_from_ksystem_time(*const_cast<const KSYSTEM_TIME*>(&time));
        }

#ifndef OS_WINDOWS
        using __time64_t = int64_t;
#endif

        LARGE_INTEGER convert_unix_to_windows_time(const __time64_t unix_time)
        {
            LARGE_INTEGER windows_time{};

            windows_time.QuadPart = (unix_time + EPOCH_DIFFERENCE_1601_TO_1970_SECONDS)
                * HUNDRED_NANOSECONDS_IN_ONE_SECOND;

            return windows_time;
        }
    }
} // namespace sogen
