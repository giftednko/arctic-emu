#pragma once

#include "../objects/handles.hpp"

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

// The locks of the ranges of a file's bytes (NtLockFile, IRP_MJ_LOCK_CONTROL and the fast I/O routines for locks), with
// the rules of the kernel's FsRtl, as Windows 11 24H2 applies them:
// - A lock belongs to the open of the file it was asked through - the object its handle and the duplicates of it
//   name - to the process that asked and to the key that came with the request.
// - An exclusive lock is refused where any lock overlaps, the owner's own included. A shared lock is refused where an
//   exclusive lock of another owner overlaps; it may overlap the owner's own exclusive lock and any shared lock.
// - A read is refused where an exclusive lock of another owner overlaps. A write is refused where any shared lock
//   overlaps, the writer's own included, or an exclusive lock of another owner.
// - A range may have no bytes. Such a lock is at its offset: it overlaps a range that begins before the offset and
//   reaches it, and no other lock without bytes. A range must not run past the last offset there is.
// - An unlock names a lock exactly - owner, key, offset and length - and takes one away, the exclusive one first.
// - A lock that cannot be had at once and may wait is a request in a queue. When locks go, the queue is walked in
//   the order the requests came, and each that can have its lock now gets it. A request ends without a lock when
//   it is cancelled (STATUS_CANCELLED) and when all the locks of its owner are let go, as they are when the handle
//   is closed (STATUS_RANGE_NOT_LOCKED).
namespace sogen
{
    struct process_context;
    struct waiting_file_lock;
    class windows_emulator;

    namespace byte_range_locks
    {
        struct range
        {
            uint64_t offset{};
            uint64_t length{};
        };

        // Who asks: the open, the process and the key of the request. The program, which makes the system calls, is
        // process 0; a request of the emulated kernel may be made for another process, which is then named by a
        // number of the kernel's own.
        struct owner
        {
            object_reference file{};
            uint64_t process{};
            ULONG key{};
        };

        // STATUS_SUCCESS, with the lock taken, STATUS_LOCK_NOT_GRANTED or STATUS_INVALID_LOCK_RANGE.
        NTSTATUS lock(
            process_context& process,
            const std::u16string& path,
            const owner& who,
            const range& where,
            bool exclusive
        );

        // Whether lock would succeed now.
        bool can_lock(
            const process_context& process,
            const std::u16string& path,
            const owner& who,
            const range& where,
            bool exclusive
        );

        // STATUS_SUCCESS or STATUS_RANGE_NOT_LOCKED.
        NTSTATUS unlock(process_context& process, const std::u16string& path, const owner& who, const range& where);

        // Takes away every lock the open and the process have on the file, or those of them with the key.
        // STATUS_RANGE_NOT_LOCKED for a file nobody has a lock on, and STATUS_SUCCESS for any other, whether or not a
        // lock went.
        NTSTATUS unlock_all(process_context& process, const std::u16string& path, const owner& who, bool with_key);

        // Takes away the locks asked through an open whose last handle is closed.
        void forget_handle(process_context& process, const object_reference& file);

        // The queue of the requests that wait. One is put at its end and given its number; those that can have their
        // lock now are taken out in the order they came, each with its lock; and those a caller picks are taken out
        // without one.
        uint64_t enqueue(process_context& process, waiting_file_lock request);
        std::vector<waiting_file_lock> grant(process_context& process);

        std::vector<waiting_file_lock> withdraw(
            process_context& process,
            const std::function<bool(const waiting_file_lock&)>& which
        );

        // Tells whoever asked that a request is over and how: the thread that waits in the call, or the status block,
        // the event, the APC and the completion port of an overlapped request. Not for a request of a driver, which
        // the emulated kernel completes.
        void finish(windows_emulator& win_emu, const waiting_file_lock& request, NTSTATUS status);

        // What a system call does once locks have gone: the requests that can have theirs now get them and are told,
        // those of drivers through a thread of their own.
        void settle(windows_emulator& win_emu);

        // Ends the requests a caller picks with a status, tells them, and says how many there were.
        size_t end(
            windows_emulator& win_emu,
            const std::function<bool(const waiting_file_lock&)>& which,
            NTSTATUS status
        );

        bool can_read(const process_context& process, const std::u16string& path, const owner& who, const range& where);

        bool can_write(
            const process_context& process,
            const std::u16string& path,
            const owner& who,
            const range& where
        );
    }
}
