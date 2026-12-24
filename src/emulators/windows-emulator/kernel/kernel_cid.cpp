#include "kernel_internal.hpp"

// PspCidTable: the kernel's table of the ids of processes and threads (Windows 11 24H2). It is a handle table whose
// handles are the ids and whose entries name the objects themselves, an EPROCESS or an ETHREAD, where the entries of a
// process's handle table name the headers before the objects. The kernel finds a process or a thread by its id here
// (PsLookupProcessByProcessId, PsLookupThreadByThreadId), and drivers that do not trust the list of processes walk it.
namespace sogen
{
    namespace
    {
        using table_layout = kernel::handle_table_layout;

        constexpr uint64_t page_ids = table_layout::entries_per_page * 4;
        constexpr uint64_t page_bytes = table_layout::entries_per_page * table_layout::entry_size;

        // A directory of pages is one page of pointers, which is as far as the ids of this table go.
        constexpr uint64_t directory_pages = 0x200;
    }

    void driver_manager::impl::refresh_cid_table()
    {
        // Each thread there is has its object from now on, as every thread of Windows has.
        const auto threads_changed = this->refresh_threads();
        const auto foreign_count = this->process_objects.size() + this->foreign_threads.size();

        if (!this->cid_table_variable
            || (this->cid_table && !threads_changed && foreign_count == this->cid_foreign_count))
        {
            return;
        }

        if (!this->cid_table)
        {
            this->cid_table = this->allocate(table_layout::size);
            this->cid_directory = this->allocate(directory_pages * sizeof(uint64_t));
            this->initialize_list(this->cid_table + table_layout::handle_table_list);
            this->write<uint64_t>(this->cid_table + table_layout::table_code, this->cid_directory | 1);
            this->write<uint64_t>(this->cid_table_variable, this->cid_table);
        }

        std::map<uint64_t, uint64_t> wanted{};

        for (const auto& [id, object] : this->process_objects)
        {
            if (id != 0)
            {
                wanted.emplace(id, object);
            }
        }

        // A thread that has ended keeps its id until its object is deleted.
        for (const auto& [id, record] : this->thread_records)
        {
            wanted.try_emplace(id, record.object);
        }

        for (const auto& [id, object] : this->foreign_threads)
        {
            wanted.try_emplace(id, object);
        }

        for (const auto& [id, object] : this->cid_entries)
        {
            const auto kept = wanted.find(id);

            if (kept == wanted.end() || kept->second != object)
            {
                const auto entry = this->cid_pages.at(id / page_ids) + (id % page_ids) * 4;
                this->write<uint64_t>(entry, 0);
                this->write<uint64_t>(entry + 8, 0);
            }
        }

        for (auto entry = wanted.begin(); entry != wanted.end();)
        {
            const auto [id, object] = *entry;
            const auto page_index = id / page_ids;

            if ((id & 3) != 0 || page_index >= directory_pages)
            {
                entry = wanted.erase(entry);
                continue;
            }

            // The kernel looks an id up without asking whether its page is there: every page up to the last is.
            for (uint64_t index = this->cid_pages.size(); index <= page_index; ++index)
            {
                const auto page = this->allocate(static_cast<size_t>(page_bytes));
                this->cid_pages.emplace(index, page);
                this->write<uint64_t>(this->cid_directory + index * sizeof(uint64_t), page);
            }

            // HANDLE_TABLE_ENTRY: unlocked, with references to spare, and the object where a handle has its header.
            if (const auto kept = this->cid_entries.find(id); kept == this->cid_entries.end() || kept->second != object)
            {
                const auto slot = this->cid_pages.at(page_index) + (id % page_ids) * 4;

                this->write<uint64_t>(
                    slot,
                    ((object >> 4) << table_layout::object_pointer_shift) | table_layout::entry_references
                        | table_layout::entry_unlocked
                );

                this->write<uint64_t>(slot + 8, 0);
            }

            ++entry;
        }

        this->write<uint32_t>(
            this->cid_table + table_layout::next_handle_needing_pool,
            static_cast<uint32_t>(this->cid_pages.size() * page_ids)
        );

        this->cid_entries = std::move(wanted);
        this->cid_foreign_count = foreign_count;
    }

    uint64_t driver_manager::impl::object_of_id(const uint64_t id, const uint8_t dispatcher_type)
    {
        this->refresh_cid_table();

        const auto entry = this->cid_entries.find(id);

        if (entry == this->cid_entries.end() || (this->read<uint8_t>(entry->second) & 0x7F) != dispatcher_type)
        {
            return 0;
        }

        // PsLookupThreadByThreadId finds no thread that has ended, though its entry is still there.
        constexpr auto life = kernel::ethread_layout::cross_flag_inserted
            | kernel::ethread_layout::cross_flag_terminated;

        if (dispatcher_type == kernel::dispatcher_thread
            && (this->read<uint32_t>(entry->second + kernel::ethread_layout::cross_thread_flags) & life)
                != kernel::ethread_layout::cross_flag_inserted)
        {
            return 0;
        }

        return entry->second;
    }
}
