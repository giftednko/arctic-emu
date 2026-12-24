#include "../std_include.hpp"
#include "byte_range_locks.hpp"

#include "../devices/io_device.hpp"
#include "../process/process_context.hpp"
#include "../windows_emulator.hpp"

namespace sogen::byte_range_locks
{
    namespace
    {
        // The first and the last byte of a range. One without bytes ends before it begins.
        bool is_valid(const range& where)
        {
            return where.length == 0 || where.offset + where.length - 1 >= where.offset;
        }

        bool overlaps(const range& first, const range& second)
        {
            if (first.length == 0 && second.length == 0)
            {
                return false;
            }

            if (first.length == 0)
            {
                return second.offset < first.offset && first.offset <= second.offset + second.length - 1;
            }

            if (second.length == 0)
            {
                return first.offset < second.offset && second.offset <= first.offset + first.length - 1;
            }

            return first.offset <= second.offset + second.length - 1
                && second.offset <= first.offset + first.length - 1;
        }

        range range_of(const file_lock_range& existing)
        {
            return {.offset = existing.offset, .length = existing.length};
        }

        bool is_of(const file_lock_range& existing, const owner& who)
        {
            return existing.owner == who.file && existing.process == who.process && existing.key == who.key;
        }

        const std::vector<file_lock_range>* locks_of(const process_context& process, const std::u16string& path)
        {
            const auto entry = process.file_locks.find(path);
            return entry == process.file_locks.end() ? nullptr : &entry->second.locks;
        }

        template <typename Conflict>
        bool is_free(
            const process_context& process,
            const std::u16string& path,
            const range& where,
            const Conflict& conflicts
        )
        {
            const auto* locks = locks_of(process, path);

            return !locks || std::ranges::none_of(*locks, [&](const file_lock_range& existing) {
                return overlaps(range_of(existing), where) && conflicts(existing);
            });
        }

        void forget_if_empty(process_context& process, const std::u16string& path)
        {
            if (const auto entry = process.file_locks.find(path);
                entry != process.file_locks.end() && entry->second.locks.empty())
            {
                process.file_locks.erase(entry);
            }
        }
    }

    bool can_lock(
        const process_context& process,
        const std::u16string& path,
        const owner& who,
        const range& where,
        const bool exclusive
    )
    {
        return is_valid(where) && is_free(process, path, where, [&](const file_lock_range& existing) {
                   return exclusive || (existing.exclusive && !is_of(existing, who));
               });
    }

    NTSTATUS lock(
        process_context& process,
        const std::u16string& path,
        const owner& who,
        const range& where,
        const bool exclusive
    )
    {
        if (!is_valid(where))
        {
            return STATUS_INVALID_LOCK_RANGE;
        }

        if (!can_lock(process, path, who, where, exclusive))
        {
            return STATUS_LOCK_NOT_GRANTED;
        }

        process.file_locks[path].locks.push_back(
            file_lock_range{
                .offset = where.offset,
                .length = where.length,
                .key = who.key,
                .exclusive = exclusive,
                .owner = who.file,
                .process = who.process,
            }
        );

        return STATUS_SUCCESS;
    }

    NTSTATUS unlock(process_context& process, const std::u16string& path, const owner& who, const range& where)
    {
        const auto entry = process.file_locks.find(path);

        if (entry == process.file_locks.end())
        {
            return STATUS_RANGE_NOT_LOCKED;
        }

        auto& locks = entry->second.locks;

        const auto find = [&](const bool exclusive) {
            return std::ranges::find_if(locks, [&](const file_lock_range& existing) {
                return existing.exclusive == exclusive && is_of(existing, who) && existing.offset == where.offset
                    && existing.length == where.length;
            });
        };

        auto found = find(true);

        if (found == locks.end())
        {
            found = find(false);
        }

        if (found == locks.end())
        {
            return STATUS_RANGE_NOT_LOCKED;
        }

        locks.erase(found);
        forget_if_empty(process, path);

        return STATUS_SUCCESS;
    }

    NTSTATUS unlock_all(process_context& process, const std::u16string& path, const owner& who, const bool with_key)
    {
        const auto entry = process.file_locks.find(path);

        if (entry == process.file_locks.end())
        {
            return STATUS_RANGE_NOT_LOCKED;
        }

        std::erase_if(entry->second.locks, [&](const file_lock_range& existing) {
            return existing.owner == who.file && existing.process == who.process
                && (!with_key || existing.key == who.key);
        });

        forget_if_empty(process, path);

        return STATUS_SUCCESS;
    }

    void forget_handle(process_context& process, const object_reference& file)
    {
        for (auto entry = process.file_locks.begin(); entry != process.file_locks.end();)
        {
            std::erase_if(entry->second.locks, [&](const file_lock_range& existing) { return existing.owner == file; });
            entry = entry->second.locks.empty() ? process.file_locks.erase(entry) : std::next(entry);
        }
    }

    uint64_t enqueue(process_context& process, waiting_file_lock request)
    {
        request.id = process.next_waiting_file_lock++;
        process.waiting_file_locks.push_back(std::move(request));

        return process.waiting_file_locks.back().id;
    }

    std::vector<waiting_file_lock> grant(process_context& process)
    {
        std::vector<waiting_file_lock> granted{};
        std::vector<waiting_file_lock> waiting{};

        for (auto& request : process.waiting_file_locks)
        {
            const owner who{.file = request.lock.owner, .process = request.lock.process, .key = request.lock.key};
            const range where{.offset = request.lock.offset, .length = request.lock.length};

            const auto has_it = byte_range_locks::lock(process, request.path, who, where, request.lock.exclusive)
                == STATUS_SUCCESS;

            (has_it ? granted : waiting).push_back(std::move(request));
        }

        process.waiting_file_locks = std::move(waiting);

        return granted;
    }

    std::vector<waiting_file_lock> withdraw(
        process_context& process,
        const std::function<bool(const waiting_file_lock&)>& which
    )
    {
        std::vector<waiting_file_lock> withdrawn{};
        std::vector<waiting_file_lock> waiting{};

        for (auto& request : process.waiting_file_locks)
        {
            (which(request) ? withdrawn : waiting).push_back(std::move(request));
        }

        process.waiting_file_locks = std::move(waiting);

        return withdrawn;
    }

    void finish(windows_emulator& win_emu, const waiting_file_lock& request, const NTSTATUS status)
    {
        auto& process = win_emu.process;
        auto* thread = process.find_thread_by_id(request.thread_id);

        if (request.synchronous)
        {
            if (thread)
            {
                thread->file_lock_outcome = status;
            }

            win_emu.wake_idle_vcpu();

            return;
        }

        if (request.io_status_block)
        {
            IO_STATUS_BLOCK<EmulatorTraits<Emu64>> block{};
            block.Status = status;
            win_emu.memory.write_memory(request.io_status_block, &block, sizeof(block));
        }

        if (auto* event = process.events.get(request.event))
        {
            win_emu.signal_event(*event);
        }

        if (request.apc_routine && thread && !thread->is_terminated())
        {
            thread->pending_apcs.push_back({
                .flags = 0,
                .apc_routine = request.apc_routine,
                .apc_argument1 = request.apc_context,
                .apc_argument2 = request.io_status_block,
                .apc_argument3 = 0,
            });
        }

        if (const auto* opened = process.files.get_by_index(request.lock.owner.index);
            opened && opened->completion_association && request.apc_context)
        {
            io_device_context context{win_emu.memory};
            context.event = process.reference_of(make_handle(request.event));
            context.apc_context = request.apc_context;
            context.io_status_block.set_address(request.io_status_block);
            context.completion_port = opened->completion_association->completion_port;
            context.completion_key = opened->completion_association->key;

            io_device::queue_io_completion(win_emu, context);
        }

        win_emu.wake_idle_vcpu();
    }

    namespace
    {
        void tell(windows_emulator& win_emu, const std::vector<waiting_file_lock>& requests, const NTSTATUS status)
        {
            for (const auto& request : requests)
            {
                if (request.irp)
                {
                    win_emu.drivers.complete_lock_request(request.irp, static_cast<int32_t>(status));
                }
                else
                {
                    finish(win_emu, request, status);
                }
            }
        }
    }

    void settle(windows_emulator& win_emu)
    {
        if (!win_emu.process.waiting_file_locks.empty())
        {
            tell(win_emu, grant(win_emu.process), STATUS_SUCCESS);
        }
    }

    size_t end(
        windows_emulator& win_emu,
        const std::function<bool(const waiting_file_lock&)>& which,
        const NTSTATUS status
    )
    {
        if (win_emu.process.waiting_file_locks.empty())
        {
            return 0;
        }

        const auto ended = withdraw(win_emu.process, which);
        tell(win_emu, ended, status);

        return ended.size();
    }

    bool can_read(const process_context& process, const std::u16string& path, const owner& who, const range& where)
    {
        return where.length == 0 || is_free(process, path, where, [&](const file_lock_range& existing) {
                   return existing.exclusive && !is_of(existing, who);
               });
    }

    bool can_write(const process_context& process, const std::u16string& path, const owner& who, const range& where)
    {
        return where.length == 0 || is_free(process, path, where, [&](const file_lock_range& existing) {
                   return !existing.exclusive || !is_of(existing, who);
               });
    }
}
