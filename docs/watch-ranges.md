# `--watch-read` / `--watch-write`: reads and writes by address range

## Why it exists

`-f` (`--foreign`) logs a read **only if its target lies inside a known module**:

```cpp
// src/analyzers/windows-analyzer/main.cpp, in the block of options.log_foreign_module_access
const auto* mod = win_emu->mod_manager.find_by_address(address);
if (!mod || mod == *accessor)
{
    return;                 // no module -> the event is dropped
}
```

An image a process maps **by hand** (a module loaded by a loader of its own, a blob decrypted in
memory, a region from `VirtualAlloc`) is no module to `mod_manager`, so with `-f` alone nothing that
is read or written inside such a region **is seen**. Measured: in one run with two million
`foreign_module_read` records, those whose target was inside the hand-mapped image were **zero**.

`--watch-read` and `--watch-write` hook an address range and log **every** access that falls into
it, whoever makes it and whatever the target is. There is no filter by module, neither on who reads
nor on what is read.

## Usage

```
--watch-read  BASE:SIZE[:NAME]     repeatable
--watch-write BASE:SIZE[:NAME]     repeatable
--watch-max-events N               events written out in full PER SITE (default: 4; 0 = all)
--watch-max-sites N                sites (accessing instructions) aggregated per range and direction (default: 4096; 0 = all)
--watch-max-pages N                distinct pages remembered in all (default: 1000000; 0 = all)
```

`BASE` and `SIZE` are written in any base (`0x...` included). `NAME` is optional and only serves to
read the report; without a name the range is called `0xBASE+0xSIZE`. The same `BASE:SIZE:NAME` given
to `--watch-read` and to `--watch-write` is **one** range watched in both directions. A malformed
specification stops the program before it starts, and says what is wrong.

An example, for a program that maps an image of 0x5B9000 bytes at 0x104F00000 by itself:

```
arctic.exe -e C:\root --network offline -s --reproducible \
  --watch-read  0x104F00000:0x5B9000:image \
  --watch-write 0x104F00000:0x5B9000:image \
  --watch-max-events 4 \
  --report run\report.jsonl --stdout run\stdout.txt \
  --mount run\work:c:/work:rw --working-directory c:/work \
  c:/work/loader.exe
```

## What comes out

### The events: `watch_read` and `watch_write`

They go into the jsonl like all the others, with the common header of the observations (`ic`, `tid`,
`rip`, `mod`, `prev`, `prevMod`) and:

| field   | meaning                                        |
|---------|------------------------------------------------|
| `addr`  | the address read or written                    |
| `size`  | the bytes of the access                        |
| `value` | the bytes involved, up to 8, little endian     |
| `range` | the name of the range                          |

`rip` and `mod` say **who** made the access; `mod` is `<N/A>` when the rip is in no module, which is
the case of a hand-mapped image. On the console the line is pink, like those of `-f`.

### The summary: `watch_summary`

One summary event at the end of the run (in the jsonl, and printed on the console also with `-s`,
because the line that says how many events were left out is not a line to lose). For every range:

| field                                         | meaning                                                         |
|-----------------------------------------------|-----------------------------------------------------------------|
| `range`, `base`, `size`                       | the range                                                       |
| `reads`, `writes`                             | the **exact total** of the accesses, with no cap                |
| `reportedReads`, `reportedWrites`             | how many were written out in full                               |
| `omittedReads`, `omittedWrites`               | how many were **not**                                           |
| `untrackedReadEvents`, `untrackedWriteEvents` | accesses counted in the totals but with no site line, being past `--watch-max-sites` |
| `pagesCapped`                                 | true if `--watch-max-pages` was reached: the totals stay exact, the column of pages does not |
| `sites[]`                                     | one record per accessing instruction                            |

And for every site: `access` (read/write), `rip`, `ripMod`, `count` (how many times), `inFull` (how
many of its events were written out in full), `minAddr`, `maxAddr`, `pages` (distinct pages touched).

## The volume, and why the cap does not lie

Watching a few megabytes through a phase of work makes millions of accesses: in one measured run,
18,595,635 reads and 5,322,375 writes in 26.5 seconds. Three things keep that manageable, and none
of the three hides what it cuts:

1. **Aggregation per site.** Every access updates the record of the instruction that made it: how
   many times, the lowest and the highest address touched, the distinct pages. The totals per range
   are always exact.
2. **Events in full per site, not per range** (`--watch-max-events`, default 4). The cap is per
   instruction because otherwise a single `rep movsb` eats the whole budget and nothing is written
   of the four thousand other sites. What is not written is counted in `omittedReads` /
   `omittedWrites` and printed on the console.
3. **Declared caps on sites and pages** (`--watch-max-sites`, `--watch-max-pages`). Past the cap on
   sites an access **is counted** in the totals and in `untrackedReadEvents`; past the cap on pages
   the counters stay exact and the report says `pagesCapped`.

A silent truncation would read as "it read little", which is the opposite of the truth: that is why
every number that was cut has its count next to it.

Two pieces of advice, both measured:

- **`-f` together with `--watch-*` is expensive**: in the same run the two million
  `foreign_module_read` records make a report of 444 MB. Without `-f` only the events of the ranges
  remain.
- **Who watches is seen**: if the program that hosts the watched region copies or compares it, its
  instructions are among the sites with the highest counts (in that run: 12,001,112 reads from one
  instruction and 6,000,640 from another, the host program's own `memcpy` and `memcmp`). They are
  told apart by the `mod` of the rip: those of the hand-mapped target have `mod` = `<N/A>`.

## Where the code is

| file                                          | what                                                                 |
|-----------------------------------------------|----------------------------------------------------------------------|
| `src/analyzers/windows-analyzer/main.cpp`               | `parse_memory_watch_spec`, `build_memory_watch_ranges`, `handle_memory_watch_access`, `build_memory_watch_summary`, the hooks `hook_memory_read` / `hook_memory_write`, the CLI options |
| `src/analyzers/windows-analyzer/analysis.hpp`           | `memory_watch_site`, `memory_watch_range`, `memory_watch_state`, the pointer in `analysis_context` |
| `src/analyzers/windows-analyzer/analysis_event.hpp`     | `watch_read_event`, `watch_write_event`, `watch_summary_event`        |
| `src/analyzers/windows-analyzer/analysis_reporter.cpp`  | the names and the fields in the jsonl                                |
| `src/analyzers/windows-analyzer/console_reporter.cpp`   | the lines on the console and `print_watch_summary`                   |

The execution context (rip, the rip's module, thread) is built **lazily**: at some millions of
accesses per run, building it every time would be the whole cost of the option, because it allocates
strings. It is built only when the site is new or when the event is written out in full.
