#pragma once

#include <coroutine>
#include <exception>
#include <optional>
#include <utility>

namespace sogen
{
    // Work of the firmware that calls functions of the program and goes on with what they return. It begins when
    // somebody waits for it, or when it is started, and belongs to whoever holds it.
    template <typename T>
    class guest_task
    {
      public:
        struct promise_type
        {
            std::optional<T> value{};
            std::exception_ptr error{};
            std::coroutine_handle<> waiting{std::noop_coroutine()};

            // The task at the beginning of those that wait for this one, which may be this one.
            const void* outermost{};

            struct hand_back
            {
                bool await_ready() const noexcept
                {
                    return false;
                }

                std::coroutine_handle<> await_suspend(const std::coroutine_handle<promise_type> over) const noexcept
                {
                    return over.promise().waiting;
                }

                void await_resume() const noexcept
                {
                }
            };

            guest_task get_return_object()
            {
                const auto handle = std::coroutine_handle<promise_type>::from_promise(*this);
                this->outermost = handle.address();

                return guest_task{handle};
            }

            std::suspend_always initial_suspend() const noexcept
            {
                return {};
            }

            hand_back final_suspend() const noexcept
            {
                return {};
            }

            void return_value(T result)
            {
                this->value = std::move(result);
            }

            void unhandled_exception()
            {
                this->error = std::current_exception();
            }
        };

        explicit guest_task(const std::coroutine_handle<promise_type> handle)
            : handle_(handle)
        {
        }

        guest_task(guest_task&& other) noexcept
            : handle_(std::exchange(other.handle_, nullptr))
        {
        }

        guest_task& operator=(guest_task&& other) noexcept
        {
            std::swap(this->handle_, other.handle_);
            return *this;
        }

        guest_task(const guest_task&) = delete;

        guest_task& operator=(const guest_task&) = delete;

        ~guest_task()
        {
            if (this->handle_)
            {
                this->handle_.destroy();
            }
        }

        void start() const
        {
            this->handle_.resume();
        }

        bool is_over() const
        {
            return this->handle_.done();
        }

        std::exception_ptr error() const
        {
            return this->handle_.promise().error;
        }

        const void* id() const
        {
            return this->handle_.address();
        }

        bool await_ready() const noexcept
        {
            return false;
        }

        template <typename Promise>
        std::coroutine_handle<> await_suspend(const std::coroutine_handle<Promise> waiting) const noexcept
        {
            this->handle_.promise().waiting = waiting;
            this->handle_.promise().outermost = waiting.promise().outermost;

            return this->handle_;
        }

        T await_resume() const
        {
            auto& promise = this->handle_.promise();

            if (promise.error)
            {
                std::rethrow_exception(promise.error);
            }

            return std::move(*promise.value);
        }

      private:
        std::coroutine_handle<promise_type> handle_{};
    };
}
