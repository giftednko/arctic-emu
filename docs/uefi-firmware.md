# Boot programs: the emulated UEFI firmware

Arctic runs the programs a PC runs before Windows - EFI applications and drivers, boot loaders, and the bootkits
that put themselves in front of a boot loader - in an emulated UEFI firmware:

```
arctic.exe [--esp <directory>] [--data-partition] [--ntfs] [--disk-free <MiB>] [--disk <file>]
           [--add-disk <file>] [--new-disk <MiB>] [--dump-added-disk <file>] [--cdrom <file>]
           [--processor intel|amd] [--network-card] [--network-files <directory>] [--network-boot] [--http-boot]
           [--serial <where>] [--serial-console]
           [--secure-boot] [--secure-boot-keys <directory>] [--tpm] [--tpm-state <file>]
           [--variables <file>] [--power-button <instructions>]
           [--load-options <text>] [--dump-disk <file>] [--dump-screen <file>] [--screen-every <instructions>]
           [--display <width>x<height>] [--boot-logo <file.bmp>] [--window] [--input "<when> <what>"]
           [--dump-memory <file>] [--memory <MiB>] [--clock <seconds since 1970>] [--watch <address>]
           [--watch-after <instructions>] [--watch-bytes <bytes>] [--watch-if <register>=<value>]
           [--watch-also <register>+<offset>] [--watch-text <register>+<offset>+<offset>...]
           [--stop-at-watch] [--sample <instructions>]
           [--save-state <file>] [--save-state-at <instructions>] [--load-state <file>]
           [--max-instructions <instructions>] [-s] <image.efi or image of a disk>
```

An argument that names an EFI image, or the image of a disk, selects the firmware by itself; `--efi` or the environment variable
`EMULATOR_UEFI=1` select it outright. The image is loaded as the firmware loads a boot option, handed the system
table, and run until it returns, calls `Exit`, resets the machine or cannot go on. What it prints through the
console protocol is printed, and is on the machine's display. Every call of a service is logged (`UEFI BootServices.LoadImage called from
boot.efi+0x1234`) - the first 16 calls of a service from one place each, and then every time their number doubles
- and at the end the firmware lists the images that were loaded and what the program did to the firmware and to
other images. `-s` leaves the log out and prints only the program's own output and that summary.

`--esp` names the directory of the host that is served as the EFI system partition the image was started from.
Without it the partition is the directory above the `EFI` directory in the image's path, or else the directory
of the image. A program reads, makes, writes, renames and deletes files on it through the file protocol, and
what it did is said in the summary; the files of the host stay as they are.

The same directory is the disk the image was started from. The disk has a protective MBR and a GUID partition
table with one EFI system partition, formatted FAT32, that holds the directory's files under their long and
their 8.3 names. It is laid out when the firmware starts (at most 200,000 files, and none of 4 GiB), and a
file's sectors are read from the host when a program reads them - by whatever path the file has there, also one
of more than 260 characters, which Windows opens only when it is asked to in a way of its own. A file the host
does not hand out when its sectors are wanted is an error of the disk, for Block I/O and as a sector the SATA
controller's disk cannot read, and the log names the file; it is not sectors of zeros. What a program writes to
the disk, by its sectors or by the file protocol, which is a FAT32 driver on the same sectors, is kept in
memory. `--dump-disk` writes the disk, with what was written to it, to a file when the program is over. The
partition has free space of an eighth of its files' size; `--disk-free <MiB>` gives it that much more, for a
system that lives there and writes - a paging file, profiles, logs. And `--disk <file>` serves a disk that
`--dump-disk` wrote in place of one made from the directory, so a system goes on from what it wrote the last
time - a second start in place of a first one again. The directory is still given: it says where on the
partition the boot program is. The file is only read; to keep what this run writes, dump the disk to another
file.

The disk may also be one of another machine: the image of a drive, or the ISO file of a system. Named in place of
the EFI image - `arctic.exe linux.iso` -, or with `--disk` and no image, it is started from as a PC starts from a
stick it is written to: by `\EFI\BOOT\BOOTX64.EFI` on its EFI system partition. Where that is the disk says itself:
in a GUID partition table, which counts where the boot record says that there is one, with its second copy where the
first is damaged; in the boot record's own four entries; or in the boot catalog of a CD (El Torito), by its entry for
machines with EFI. The partition is read as FAT12, FAT16 or FAT32, whichever it is by the number of its clusters. A
disk without partitions, a partition without a FAT file system and one without that program are each refused with
what is missing. The machine has it as a drive with sectors of 512 bytes on its SATA controller, not as a CD.

A CD is what `--cdrom <file>` makes of it: a DVD drive with the medium in it, blocks of 2048 bytes, and nothing that writes to
it. Where that is all the machine is given it starts from it, by the boot catalog, whatever else the file has for a stick.
Beside an EFI image or a disk it is a further drive. Further disks are there by `--add-disk <file>`, for any file `--disk`
takes, and by `--new-disk <MiB>`, which makes an empty one, as a system wants that is to be installed:

```
arctic.exe --cdrom <file>.iso --new-disk 20480 --dump-added-disk installed.img
```

Both can be given more than once, up to five drives beside the one the machine starts from. They are on the ports of the
controller behind it: the disks of `--add-disk` in their order, the new ones, and the CD. `--dump-added-disk` writes the first
of these disks to a file when the program is over, and given again the next one. Of a disk that is written out the parts with
nothing but zeros take no room on the host, where its file system can leave them out.

The firmware finds the partitions of every one of them, and the files of those that are FAT. A drive with `\EFI\BOOT\BOOTX64.EFI`
on one is a boot option of its own, behind the others. A table of partitions that a program writes counts from the machine's next
start on, so a system that installs itself on the empty disk and restarts the machine is started from there.

The file is the disk itself, sector for sector, or one a virtual machine keeps its disk in: a VHD or a VHDX of Hyper-V
and Windows, a VMDK of VMware, a VDI of VirtualBox or a QCOW2 of QEMU, of a fixed size or one that grows with what is
written. Of a VMDK in several files the one with the text that lists them is named, and they lie beside it: a name that
leads out of that directory is refused. All of them are only read, and `--dump-disk` writes the disk sector for sector. A
file that has only what differs from another one, one with changes still in its log - it is in use, or was not closed in
order -, one whose sectors are compressed or encrypted and one with sectors of 4096 bytes are refused with that reason,
and so is a damaged one; of the parts a VHD and a VHDX have twice the second is taken where the first is not whole.

The variables of the firmware last as long as the run. With `--variables <file>` those that are not volatile are
read from the file at the start and written to it whenever one changes, and the file is made if it is not there: a
second start finds the boot order, the keys of secure boot and what a system has stored, as it does on a PC.
"Secure boot" below says what is in the file.

The machine has the power button of ACPI's fixed hardware, and the one state of sleep S5, off.
`--power-button <instructions>` presses the button once the program has run for so long: a system that has
taken ACPI gets the event, shuts itself down - which is when it writes what it still holds in memory to its
disk - and switches the machine off, and that ends the run (`The program switched the machine off`). A disk
dumped after that is one a system left in order.

A reset ends the run: `ResetSystem`, the reset control register, the reset line of the keyboard controller, the
watchdog or Ctrl+Alt+Delete. With `--restarts <n>` the machine starts again after it, up to `n` times, as a PC does:
with its memory and its devices as new - of the memory only the capsules are kept that a system handed over -, its
disk and its variables as they were left, and its clock gone on. Its boot manager starts what the variables name, as
"What is started, and in which order" says; an image is read from the disk, and gets the option's data as its load
options, not those of the command line. The instructions are counted on from the last start, so `--input`,
`--max-instructions` and the numbers of `--screen-every` mean the whole run, and the summary comes once for each
start. A system that is switched off stays off.

With `--data-partition` the partition is one of basic data and no EFI system partition, as the partition of a
removable drive is that a firmware starts from all the same; nothing else of the disk changes. A system has rules
of its own for an EFI system partition. Windows keeps one to the system and to the administrators, and a Windows
that lives on it cannot start a program for another account from it: see "How far Windows gets".

With `--ntfs` the partition is formatted NTFS in place of FAT32, and is one of basic data: the file system a
Windows lives on, with what FAT has not - security, links, reparse points, transactions -, and some of what a
Windows does it does on nothing else. The volume is NTFS of version 3.1 as a format leaves one, with the
directory's files in it: the master file table with a record for every file, the index of every directory as a
tree of blocks, in the order of the names by the upper-case table the volume carries (Windows' own), a log that
was never written to, and two security descriptors, one for all the files and one for all the directories, that
let everyone do everything, the programs of packages in their app containers too - which is what a volume without
security comes to. A file is one run of clusters of
4 KiB that is read from the host when it is asked for, as on the FAT32 volume, and may be of any size. A name has
no short form beside it.

With `--network-boot` the machine starts its image from the network and not from its disk, as a PC does that is told
to start by PXE: its card asks for an address, is told the image's name with it, and gets the image by TFTP, a block
at a time. The network is the emulator's own, and nothing of it reaches one of the host. Its server has the files of
the directory the image is in, or of the one that `--network-files <directory>` names, in which the image has to be
then:

```
arctic.exe --network-files C:\tftp --network-boot C:\tftp\boot\loader.efi
```

With `--http-boot` in the place of `--network-boot` the machine starts by HTTP (UEFI 2.10, 24.7): what it is told with its
address is that of a page, `http://10.0.2.2/boot/loader.efi` for the same file, and it asks the router's web server for that.

A boot program that was started so asks the same server for more: a boot loader for its configuration, a Windows Boot
Manager for `\Boot\BCD` and its fonts. `--network-files` alone gives the machine the card and the server, and starts
it from its disk. The same files are the pages of every web server the network has, those of a directory with a
server's name (`example.com\index.html`) for that server before the others. The log has every file that is asked for.
Nothing is written to the directory, and no path leads out of it.

The machine has a display, and the summary says how much is on it when the program is over (`The display has 1024
by 768 pixels, 6566 of them not black`). `--dump-screen <file>` writes the picture to a bitmap file then; with
`--screen-every <instructions>` the picture is written every so many instructions as well, to numbered files
beside that one, which shows a system coming up. And `--window` shows the display in a window of the host while
the program runs.

The machine has a keyboard and a mouse, on the keyboard controller of a PC. `--input "<when> <what>"`
does something at them once the program has run for so many instructions, or at a time of the machine since it was
started, and may be given more than once:

```
--input "80000000000 key win+r"     keys pressed together and let go again
--input "81000000000 type notepad"  a text, on a keyboard of the US layout
--input "82000000000 move 40 -12"   the mouse, so many counts to the right and down
--input "83000000000 click left"    a button: left, right or middle
--input "84000000000 wheel -2"      the wheel, away from the hand for a number above zero
--input "85000000000 power"         the power button, as --power-button presses it
--input "3s key f8"                 the same at a time, in seconds or milliseconds (1500ms)
```

`press` and `release` are the two halves of a key's stroke, `button-down` and `button-up` those of a click. The
keys are `a` to `z`, `0` to `9`, `f1` to `f12`, `enter`, `esc`, `tab`, `space`, `backspace`, `up`, `down`,
`left`, `right`, `home`, `end`, `pgup`, `pgdn`, `insert`, `delete`, `ctrl`, `shift`, `alt`, `win` (`lctrl`,
`rctrl` and so on for one side), `menu`, `capslock`, `numlock`, `scrolllock`, `printscreen`, `minus`, `equals`,
`lbracket`, `rbracket`, `backslash`, `semicolon`, `quote`, `grave`, `comma`, `period`, `slash`, and on the number
pad `kp0` to `kp9`, `kpenter`, `kpplus`, `kpminus`, `kpstar`, `kpslash` and `kpperiod`. A stroke takes the time a
hand takes, a few hundredths of a second of the machine's time, and the mouse moves a few counts with each of the
hundred reports it makes a second. A program that waits with nothing else to wake it - its processor halted, or
in `WaitForEvent` for a key - gets the next input at once, whatever its number of instructions. A program that counts
down runs next to no instructions while it waits, so a key for the third second of a countdown is given by its time.

With `--window` the keyboard and the mouse are the host's. What is typed in the window is typed at the machine. A
click in the window takes the host's mouse for the machine, which is told how far a mouse moved and not where a
pointer is, and the right Ctrl key gives it back - the one key the machine does not get; held with Delete it is
Ctrl+Alt+Delete for the machine, which the host keeps to itself. Closing the window ends the run.
A machine with a window waits by the host's clock: a halted processor comes to its next event when that is due and not
at once, and the firmware's `Stall`, `WaitForEvent` and the services a program asks again and again take their time as
well, so that a click is as long for the machine as it was for the hand, and ten seconds to press a key are ten seconds. What the processor
runs it runs at some hundreds of millions of instructions a second, and a system at the window answers accordingly.

The machine has a serial port, COM1, and `--serial <where>` says where its line leads: a file, which takes what the
machine sends; `stdio`, the standard output and input; or `pipe:<name>`, a named pipe of the host (`\\.\pipe\<name>`;
a socket of that path where the host is no Windows), as virtual machines offer one, to which a terminal or a debugger
connects at any time and as often as it likes:

```
arctic.exe --serial sent.txt <image.efi>                     what the program sends, in a file
arctic.exe --serial stdio --serial-console <image.efi>       the firmware's console in the terminal
arctic.exe --serial pipe:debug <directory>\EFI\Microsoft\Boot\bootmgfw.efi
```

A Windows whose boot configuration has debugging over a serial port switched on (`debug yes`, `debugtype serial`,
`debugport 1`, `baudrate 115200`) looks there for its debugger, which is given the pipe (`-k
com:pipe,port=\\.\pipe\debug,resets=0,reconnect`). With `--serial-console` the firmware's console is on a terminal at
the other end as well: what is written to the console goes there in UTF-8, with the sequences of a VT100 for the
colours, the place and the cursor, and what is typed there are keys of the console. A key that the terminal sends as a
sequence - an arrow, F1, Delete - is that key, in the ways of xterm, of the VT220 and of VT-UTF8, and an escape with
nothing behind it for a twentieth of a second is the key Escape. The character `0x7F` is Delete, also from a terminal
that sends it for Backspace. For `stdio` the console of a Windows host is made such a terminal, with a Backspace that is
one, for as long as the machine runs; that of another host has to be told to hand on each key as it is typed (`stty
-icanon -echo`). Ctrl+C there is the host's and ends the run. With an end that can send - `stdio` or a pipe - the
machine waits by the host's clock, as it does with a window, and what comes from the host is no two times the same
run. What the host sends faster than the machine takes it waits at the host. A run with a file, or with no line at
all, stays one that can be repeated.

The machine's clock starts at the host's time. `--clock <seconds since 1970>` starts it at a given time, and two
runs of one program on one partition that start at the same time are the same run, instruction for instruction: a
system takes the addresses it loads its images at from the time among other things, so with the clock fixed a
place that was found in one run - in a memory dump, say - can be watched in the next by its address.

`--dump-memory <file>` writes the machine's memory to a file when the program is over, byte for byte at its
address and with every bit set where the machine has none, and the summary says where the processor's page tables
are. What a system was doing when the run ended is in that file, for whoever reads the system's own structures:
its processes, their threads, and what each of them waits for.

`--save-state <file>` writes the whole machine to a file when the run ends before the program does, and
`--load-state <file>` goes on from it in another run: see "A machine that is put away and gone on with".

### What is started, and in which order

At each start the boot manager goes through three kinds of options (UEFI 2.10, 3.1), the active ones of each kind in
the order of its variable, and gives each image the data of its option:

1. `Driver####`, by `DriverOrder`. A driver that ends well stays. Behind the last one the devices are offered to the
   drivers that have come (`ConnectController`), and where one of them has the attribute
   `LOAD_OPTION_FORCE_RECONNECT`, those devices as well that have a driver already, which is taken off them first.
2. `SysPrep####`, by `SysPrepOrder`: programs that prepare the system and end.
3. `Boot####`: at the first start the image of the command line, by the option that leads to it, and nothing behind it;
   at a later one the option `BootNext` names, once, and then those of `BootOrder`. `BootCurrent` names the option.
4. `PlatformRecovery0000`, which is the firmware's own and leads to the system a drive brings with it,
   `\EFI\BOOT\BOOTX64.EFI`: behind the last boot option of a later start, or in the place of them all where a system
   asked for it with `EFI_OS_INDICATIONS_START_PLATFORM_RECOVERY` in `OsIndications`, which is for one start.

Before each image of the last two kinds the events of `EFI_EVENT_GROUP_READY_TO_BOOT` are signalled, and then those of
`EFI_EVENT_GROUP_AFTER_READY_TO_BOOT`. An option may name its image by the whole path, by one that begins with the
partition, by the file alone, which is one of the partition the machine starts from, or by the drive or the partition alone, which
stands for `\EFI\BOOT\BOOTX64.EFI`. A path that begins with the partition is looked for on every disk, by the partition's
signature. An option with the path of a device that has `LoadFile`, as the network card has, starts what that loads.

An option that leads to no image, that secure boot refuses or that returns with an error is followed
by the next one, and a boot option that returns without an error ends the run; behind the last one the run ends with
what the last image returned. The image of the command line is the exception: one that cannot be started at all is an
error of the run. Each image has five minutes of the machine's time to stop the watchdog.

## What a program gets

- The system table with the firmware's vendor and revision, the console handles and the two service tables; the
  three tables carry their signature, the revision of the specification (2.10) and their CRC32.
- The boot services: memory (`AllocatePages` from the top down as firmware does, `AllocatePool`, `GetMemoryMap` with a
  map key that changes with the map), events and timers, the handle database with every protocol service, `LoadImage`
  from memory or from the device its path leads to - through the file system or the loader a program has installed
  there, or put its own functions into, as well -, `StartImage`, `Exit`, `UnloadImage`, `ExitBootServices`,
  `InstallConfigurationTable`, and the small ones (`Stall`, `CalculateCrc32`, `CopyMem`, `SetMem`, the monotonic
  count). The groups of events are signalled that are the firmware's to signal: before and at the exit from the boot
  services, at a change of the memory map, for a new configuration table and before a reset. A service has the
  statuses the specification gives it, also `EFI_OUT_OF_RESOURCES` on a machine whose memory is used up, and what is
  closed, uninstalled or unloaded gives its memory back. Page tables of a program can lead to one page from any number
  of addresses, so that a size or a list it names has no end: `LoadImage` and `Exit` answer `EFI_OUT_OF_RESOURCES` to
  more than the machine has memory, a list is read as far as it could be long in that memory, and neither takes more
  of the host.
- An image of the firmware's own, which has the services in it: the parent of the images its boot manager starts, and
  the agent that has open what `HandleProtocol` gives out.
- A watchdog, which a program has five minutes to stop, as a boot option has, and which it can set itself. When it is
  not stopped in time, it ends the run and says so. It is looked at when a service is called.
- The driver model: the firmware knows who has a protocol of a handle open, for which controller and how
  (`OpenProtocol` with every attribute, `CloseProtocol`, `OpenProtocolInformation`), brings the drivers a program
  has installed to the controllers they support (`ConnectController`, by the caller's list, the overrides of the
  platform, of a family of drivers and of the bus, and the version of the driver binding) and stops them again
  (`DisconnectController`, an open that wants the protocol alone, a protocol that is taken away or replaced). A
  protocol whose driver does not let go of it stays. What an image installed while it ran is connected when it is over.
  The children of a controller are connected however deep they lie, and each of them once, also one that has several
  parents or is among its own descendants. `DisconnectController` answers as the specification has it, where EDK II
  says `EFI_NOT_FOUND`: `EFI_SUCCESS` for a driver that does not manage the controller, and `EFI_DEVICE_ERROR` where
  the drivers could not be stopped.
  The devices of the firmware's own have no driver binding: their protocols are there from the start.
- The runtime services: the time of the host, or the one a program sets, variables (`GetVariable`,
  `GetNextVariableName`, `SetVariable`, `QueryVariableInfo`), `SetVirtualAddressMap`, which moves the services, their
  tables and the addresses in the images of runtime drivers to where the system has them - unless the map leaves out
  memory of the runtime services (`EFI_NO_MAPPING`) or has an address for memory there is not (`EFI_NOT_FOUND`), and
  then nothing has changed -, and `ResetSystem`, which ends the run and hands on what the program said of it. A
  configuration table tells a system which runtime services there are: all of them, the wakeup time as far away as the
  alarm of the real-time clock can be.
- Capsules (`UpdateCapsule`, `QueryCapsuleCapabilities`) that a system leaves for itself over a warm reset
  (`CAPSULE_FLAGS_POPULATE_SYSTEM_TABLE`), up to 16 MiB of them, from the blocks their list names. With `--restarts` the
  machine that starts again has them in memory of the runtime services, under the identifier of each kind in the
  configuration table. One with `CAPSULE_FLAGS_INITIATE_RESET` resets the machine by itself.
- Tables that follow what a program does: `EFI_MEMORY_ATTRIBUTES_TABLE`, by which a system maps the memory of the runtime
  services - the code of a runtime driver is not written, its data and that of the services not executed -, and what a
  debugger looks for: `EFI_DEBUG_IMAGE_INFO_TABLE` with each image that is loaded, and the `EFI_SYSTEM_TABLE_POINTER` at the
  highest multiple of 4 MiB that was free.
- The description of the machine by its firmware (SMBIOS 3.3, with both entry points): the firmware, the machine, its
  board and its enclosure, the processor and its caches as CPUID has them, and the memory. It says of the machine what
  it is, an emulated one of the maker "Arctic", and has the bit for a virtual machine.
- What a system asks of the start itself: the table `FPDT` leads to the times, in nanoseconds since the machine started, at
  which the boot program was loaded and started and at which the boot services were left. And the picture of
  `--boot-logo <file.bmp>`, a bitmap of 24 or 32 bits a pixel that is not packed and no larger than the display, is shown
  from the start and described in the table `BGRT`: Windows leaves it where it is, and turns its ring below it. The table
  says that the picture is there until text, a cleared screen or another mode has taken its place.
- Protocols: the loaded image protocol and the device path of each image, text output and input on the console
  (`ReadKeyStroke` and the event to wait on hand out what the firmware's driver reads from the machine's keyboard:
  a character, with shift, Ctrl and the locks, or the scan code of a cursor or function key; the extended input
  beside it tells which of those keys are held, has them as keys of their own if asked to, and calls the functions
  registered for a key), the simple pointer on the same handle, which is the machine's mouse with its two buttons and
  its wheel, and on every partition of a disk a device path
  (`PciRoot(0x0)/Pci(0x1F,0x2)/Sata(0x0,0xFFFF,0x0)/HD(1,GPT,...)`), Block I/O and Disk I/O, the GUID of its type where the table
  has one, and the simple file system if it is FAT. The firmware leaves the mouse alone until a program asks for the pointer.
- Files, through the file protocol: read, made, written, cut off, renamed, moved, given attributes and deleted,
  each by its long or its short name, with the volume's label and free space. A file that is written is on the
  disk's sectors at once, and sectors that are written are in the file. A disk of `--disk` whose partition is not
  FAT has the files of the directory instead, and those to be read only. `OpenEx`, `ReadEx`, `WriteEx` and `FlushEx`
  do the same at once and signal the event of their token. The files are read from the disk itself:
  functions a program puts into Block I/O are not asked.
- A firmware's library: device paths put together and taken apart, their texts both ways
  (`DevicePathUtilities`, `DevicePathToText`, `DevicePathFromText`), the processors (`MpServices`, which has one),
  random numbers (`Rng`; the same ones in every run with the same `--clock`), a counter of nanoseconds (`Timestamp`),
  functions that are called before the machine is reset (`ResetNotification`), and names compared without their case
  (`UnicodeCollation`). The partition's handle carries the GUID of the partition's type.
- Data compressed as in a firmware's volume, unpacked (`Decompress`); ACPI tables a program adds to the machine's and
  takes away again (`AcpiTable`), which the summary tells of; and pages of memory that are not to be read, written or
  executed (`MemoryAttribute`), which the firmware's page tables hold the program to.
- A display, through the Graphics Output Protocol: on a device of its own, whose device path ends at an output
  of a display adapter (`PciRoot(0x0)/Pci(0x2,0x0)/AcpiAdr(0x80010100)`), and on the handle of the console. It
  has eleven modes, from 640 by 480 to 1920 by 1080, each of 32 bits a pixel with blue first. It starts in 1024 by 768,
  or in the one `--display` names, and its EDID says that this is its native picture. `QueryMode` describes a mode in memory the caller frees, `SetMode` changes
  the mode and blanks the screen, and `Blt` fills a rectangle, draws a buffer, reads the screen into one and moves
  a part of the screen, also onto itself. The frame buffer is 16 MiB of memory right behind the machine's own,
  below 4 GiB (`0x80000000`, or `0xC0000000` on a machine of more than 2 GiB), and in no memory map: what a
  program writes there is on the screen, and a system that takes the frame buffer over from its loader goes on
  drawing into it once the boot services are gone.
- The console's text is on the display as well as in the program's output: characters of 8 by 19 pixels in the middle
  of the screen, in the sixteen colours of `SetAttribute`, with the cursor, and moved up by a row where the last one is
  full. It has 80 by 25 characters, or as many as fit: at 1024 by 768 pixels also 100 by 31 and 128 by 40. The font has
  Latin and its supplement, and the lines, blocks, triangles and arrows the specification asks for; `TestString` and
  `OutputString` say so when a program wants others.
- Block I/O and disk I/O on the whole disk and on its partitions, each a device with its device path, and the second
  revision of both, which signals the event of a token. A request is over when its service returns. The disk says what
  it is (`DiskInfo`), and the partition has its entry of the table of partitions (`PartitionInfo`).
- The PCI bus for drivers: a handle for the root bridge (`PciRootBridgeIo`) and one for each function of the bus
  (`PciIo`), with its device path, its configuration space, the registers behind its base addresses, and memory its
  device reads and writes. A driver finds its device by them and works it as on a PC.
- The database of the human interface (`HiiDatabase`, `HiiString`), where a program made with EDK II's libraries keeps
  its strings: lists of packages that are put in, changed, exported and announced to whoever asked, strings by number
  and language, and keyboard layouts. An image that has such a list among its resources gets it as a protocol
  (`HiiPackageList`) when it is loaded.
- Variables: `BootCurrent`, `BootOrder` and the boot option `Boot0000` they name, which leads to the image of the
  command line, the consoles in use (`ConIn`, `ConOut`, `ErrOut`) and those there are (`ConInDev` and so on), each the
  device path of the keyboard or the display, `Timeout`, `PlatformLang`, `PlatformLangCodes`,
  `OsIndicationsSupported`, and those of secure boot, which has a section of its own below. `SetVariable` holds a
  write to the rules of the specification: the attributes a variable can have and those it has, the names under the
  firmware's own identifiers with the attributes, the size and the form each of them has there - a `Boot####` is a
  load option with a device path that has an end, a `BootOrder` a list of whole numbers -, 64 KiB for a variable and
  256 KiB for all of a kind, volatile or not - its name and the nonce and the authority an authenticated one is kept
  with count like its value -, and once the boot services are left no write of a variable that is volatile and no new
  one that is not there at runtime.
- The processor in long mode and ring 0 with paging on: the firmware's page tables map the first 4 GiB to
  themselves in 2 MiB pages, and tables a program makes itself are obeyed once it loads them into CR3, which is
  what a loader does before it runs at addresses of its own. Flat segments and a table of interrupt handlers of
  256 empty entries.
- The memory of a PC: 640 KiB from address 0, whose first page is the firmware's; nothing to use from there to
  1 MiB, where a PC has its display adapter and its ROMs; and the rest up to 512 MiB, or up to what `--memory`
  gives the machine, from 64 MiB to the 3 GiB below which its devices have their registers. All of it is there
  whether it was allocated or not, as memory is, and what `AllocatePages` hands out is empty.
- The ACPI tables, through the configuration table: the root pointer, the RSDT and the XSDT, the fixed table (`FACP`)
  with the firmware's control structure (`FACS`), the differentiated table (`DSDT`) with the namespace, the APIC table
  with the one processor, the I/O APIC, the old interrupt controllers, the interval timer's line 0 as line 2 of the
  I/O APIC and the line of ACPI's own interrupt, the table of the event timer (`HPET`), the one of the PCI bus's
  configuration space in memory (`MCFG`), and the serial port as the console's (`SPCR`) and as a debugger's (`DBG2`). They describe the machine as it is: of ACPI's fixed hardware it has
  the power management registers and their timer, the power button and the event of the real-time clock; and it has
  the keyboard controller and the old devices, the clock's place for the century, and no VGA. The
  namespace has `\_SB.PCI0`: a PCI bus (`PNP0A03`) with what it has for its devices (`_CRS`) - the bus numbers, the
  ports, and the memory between the machine's own and the APICs (`0x80000000` to `0xFEBFFFFF`) but for the
  bus's own configuration space in it - and with where the interrupt pins of its functions lead (`_PRT`): to lines of
  the I/O APIC for a system that says so through the method `\_PIC`, and else to devices that stand for the old
  interrupt controllers' lines; and below the bus the bridge to the old devices with those eight (`LNKA` to `LNKH`,
  `PNP0C0F`), whose methods tell, choose and cut off the line of a pin, the keyboard (`PNP0303`, with the two ports of
  the keyboard controller and line 1), the mouse (`PNP0F13`, with line 12), the interrupt controllers (`PNP0000`), the
  interval timer (`PNP0100`), the speaker (`PNP0800`), the clock (`PNP0B00`), the serial port (`PNP0501`), the event
  timer (`PNP0103`) and what belongs to the board (`PNP0C02`): its ports, those of the power management, the registers
  of the APICs, and the PCI bus's configuration space. `\_S5` is the state the
  machine is off in, and `\_SB.CPU0` the processor (`ACPI0007`), which has no states of rest but the one of `HLT`.
- The interrupt hardware of a PC, where a PC has it: the local APIC of the processor at `0xFEE00000`, with its timer
  in the one-shot, the periodic and the deadline mode; an I/O APIC of 24 lines at `0xFEC00000`; and a high precision
  event timer of three timers at `0xFED00000`, which interrupts through the I/O APIC. A line whose entry takes it as a
  level interrupts for as long as its device holds it: again after each end of interrupt, which the I/O APIC is told
  by the local one or, where a program has switched that off, by its own register for it. The local APIC knows which
  of its interrupts were levels, notes a vector it may not send or receive as an error, and takes no interrupt while
  the register of its spurious vector has it switched off, which also masks its own. A timer of the event timer that
  is given a value the counter has passed waits until the counter comes there again. Its legacy routes take the lines
  of the interval timer and of the clock, 0 and 8, for its first two timers as long as they are on. Between 640 KiB
  and 1 MiB nothing answers: a read finds every bit set. So it is behind the machine's memory wherever no device is,
  up to the 40 bits an address of the processor has, and the log names the place.
- The power management registers of ACPI at the ports `0x1800` to `0x180B`, where the chipset of a PC has them: the
  events that have happened and the events that interrupt, the control register, and the power management timer, which
  counts 3.579545 MHz in 32 bits. The control register says that ACPI has the machine, and a write that puts the
  machine to sleep ends the run. The events are the timer's, when the highest bit of its counter changes, the power
  button's and the clock's alarm, and ACPI's interrupt is line 9 of the I/O APIC. The fixed table also names the reset
  register: the chipset's reset control, one byte at port `0xCF9`, between the two ports of the PCI configuration
  space. A write that sets its bit for the processor resets the machine, which ends the run (`The program reset the
  machine at hvix64+0x224178: a hard reset through the reset control register (port 0xCF9)`).
- The real-time clock and its memory (MC146818A, at the ports `0x70` and `0x71`, with the chipset's upper 128 bytes
  behind `0x72` and `0x73`, and the ports at which the numbers can be read back): the time in binary or in decimal
  digits, with 12 or 24 hours, and the century at the place the fixed table names. It counts the machine's time and
  never the host's. Its bit for an update in progress rises 244 microseconds before one, an update takes two
  milliseconds, and it interrupts on line 8 for its alarm, behind an update and 2 to 8192 times a second. It is the
  one clock of the machine: `GetTime` reads it, `SetTime` sets it, the time of a file is its time, and the wakeup time
  of the runtime services is its alarm, which can be no further away than the day of the month and the time of the day
  say. One that has come is told of with its time until register C is read. The alarm is an event of ACPI's fixed
  hardware too, one each time the clock raises its line. The memory has what a firmware leaves there - the memory's
  sizes, the equipment, a sum over them, no reason for a shutdown -, its battery is good, and it lasts over a reset.
  The bit at port `0x70` that masks the non-maskable interrupt is no part of the number and is not kept: the machine
  has nothing it would keep away, and the chipset has it read as 0 at `0x74`.
- The pair of old interrupt controllers (8259A, at `0x20` and `0xA0`, with the registers for edges and levels at
  `0x4D0`): initialized by their four words, with masks, requests and what is in service to be read, the ways to end
  an interrupt - any, one that is named, by itself, with the priorities turned -, the special mask, the poll, and the
  vector of line 7 for a request that has gone. Every line of the PC's old bus leads to them and to the I/O APIC at
  the same time. The interrupt pins of the PCI functions, which have the lines from 16 of the I/O APIC, lead to them
  through the registers `0x60` to `0x63` and `0x68` to `0x6B` of the bridge to the old devices (`PIRQA` to `PIRQH`):
  to line 11 or 10 as the firmware leaves them, which take levels, to another where a system writes it there, or to
  none. The register for the interrupt line in a function's configuration space names that line. What they ask for
  reaches the processor through the first local interrupt of its APIC, which the firmware leaves open for them
  (virtual wire), or through line 0 of the I/O APIC. An edge on a line that is masked is among their requests and
  comes when the line is opened; at the I/O APIC it is lost. The firmware leaves all their lines masked, at the
  vectors from 0x68.
- The interval timer (8254, at `0x40` to `0x43`): three counters of 1.193182 MHz in all six modes, in binary or in
  decimal digits, by halves, latched and with their status. The first interrupts on line 0, the second is the refresh
  of the memory that the toggling bit of port `0x61` shows, and the third has its gate and its output there and is the
  speaker's, which is not heard. It counts the same time as the power management timer and the event timer.
- A serial port (16550A, at `0x3F8`, line 4), whose other end `--serial` names: with both of its FIFOs and their
  trigger levels, the divisor, the line's and the modem's status, a break, an overrun, the loopback, and its four
  interrupts by their urgency, the one of characters that wait among them. A character takes the time it has at the
  rate that is set. With somebody at the other end the modem's lines are up. The firmware's driver of it is
  `SerialIo`, on a device path that ends with the attributes of the line
  (`PciRoot(0x0)/Pci(0x1F,0x0)/Serial(0x0)/Uart(115200,8,N,1)`): attributes, control bits and time-outs as the
  specification has them.
- The ports of the board: the byte of a firmware's progress at `0x80`, and port `0x92` with the gate of address line
  20, which is always open, and a reset. No super I/O chip answers at `0x2E` and `0x4E`.
- The keyboard controller of a PC at the ports `0x60` and `0x64`, with a keyboard on its first port and a mouse
  on its second. A byte of either waits where the program reads it, and interrupts - the keyboard's on line 1 of
  the I/O APIC, the mouse's on line 12 - where the controller's configuration lets it. The controller has its
  commands: the configuration read and written, its self test and the tests of its two ports, either device
  switched off and on, a byte put where the program reads it as if a device had sent it, a byte for the mouse, and
  the reset line, which ends the run as the reset register does. It turns the keyboard's codes of the second set
  into those of the first where its configuration says so, which is how firmware leaves it. The keyboard is a PS/2
  keyboard: it is reset, says what it is, echoes, takes its lights, its rate and the first or the second set of
  codes, and a key that is held comes again after the delay and at the rate it was given, half a second and
  eleven a second to begin with. The mouse is a PS/2 mouse: it reports its buttons and how far it was moved in
  three bytes, by itself or when it is asked, tells its state, and reports in four bytes, with its wheel, once a
  driver has asked for that with the three rates.
- A PCI bus behind the two ports of its configuration mechanism (`0xCF8` and `0xCFC`) and, the same once more, in the
  256 MiB of memory from `0xE0000000` on, with 4 KiB for each function; and on it what the chipset of a PC has: the
  host bridge at `00:00.0`, the bridge to the old devices at `00:1F.0`, and at `00:1F.2` - the place the device path of
  the boot device names - a SATA controller; and the display adapter at `00:02.0`. Any other function reads as every bit
  set. The controller's registers are 2 KiB of memory behind its sixth base address register, where the firmware has
  put them (`0xFEBF0000`) and turned them on. A program that sizes the register finds the size, and one that
  moves the registers finds them where it put them. Any other port is one no device answers: a read finds every
  bit set, a write is lost, and the log names the port the first time.
- The display adapter is the one QEMU has for machines without the old VGA (`1234:1111`, its `bochs-display`): 16 MiB for
  the picture behind the first base address register, which are the frame buffer of the graphics output, and behind the
  third (`0xFEBE0000`) the few registers of Bochs' display interface - the size of the picture, the length of its lines,
  and the part of the memory that is shown - and the 128 bytes the display tells of itself. The firmware sets it to its own
  modes; a system with a driver for it, as Linux has, sets any other.
- The SATA controller is one of AHCI (1.3.1) with six ports, and the disk on its first port is the one the firmware
  starts from: what a program reads through the controller's registers is what Block I/O reads, and a sector written
  the one way is there the other way. A command takes the machine's time: twenty microseconds, and what its data takes
  on a link of 600 MB/s. The disk says what it is (`ARCTIC DISK`) and what it is set to, takes addresses of 48 bits
  and up to 32 commands at a time, and has the commands of ACS-3 the driver of a system gives a disk: reads and writes
  by DMA, sector by sector, in blocks and queued; verification, the flushes of its cache, its buffer, SET FEATURES and
  the power commands, behind which it stands by or sleeps; its health (SMART) with the sectors that were read and
  written; its logs, among them the one with the error of a queued command; and DATA SET MANAGEMENT, by which a system
  gives sectors back (TRIM): they read as zeros from then on, and take no memory of the host. A command it does not
  have it aborts, and the port takes no other until its engine was stopped and started; after a queued command has
  failed the disk wants its log to be read first. A mistake in the list of memory for the data is an error of the
  port, and not of the disk. The controller interrupts through its pin A, as a level on line 16 of the I/O APIC, and
  line 11 of the old controllers, that it holds until its status is taken back, or, once a system has turned that on
  in its configuration space, by a message to the local APIC for everything new. Its power management turns it off,
  which leaves its registers unanswered, and on again as it was; and the link to the disk is reset, turned off and
  limited in its speed by the port's control register. Every further disk has a port, a serial number and a cache of
  its own.
- A CD drive on that controller takes the packets of MMC-6: it tells what it is, what medium is in it and that this has one
  track of data, reads it in blocks of 2048 bytes by DMA or in pieces, and says by its sense data why it did not. Its tray opens and closes
  with the medium in it when it is told to and not locked, and whoever asks for its events learns of it.
- With `--network-card`, an Intel 82540EM on the PCI bus at `00:03.0` (`8086:100E`), the gigabit card systems have had a
  driver for the longest: 128 KiB of registers behind its first base address register (`0xFEBC0000`), the same ones
  through 64 ports behind its third (`0xC000`), and its interrupt pin on line 17 of the I/O APIC, and line 10 of the
  old controllers. It has the rings of
  descriptors in both directions with all three kinds of them, puts the checksums of IP, TCP and UDP in and says of what
  comes whether they are right, cuts a large packet into segments, puts in and takes out the tag of a virtual network,
  filters by address and by the table of hashes, waits with its interrupts as long as it is told, counts what goes
  through it, and has its memory of settings, readable both ways, and its PHY, whose negotiation takes a tenth of a
  second. Without the right to be master of the bus it reads and writes no memory. A system finds it as a reset leaves it.
- The firmware's own driver of that card, which a program has as `SimpleNetwork` on a handle of its own, behind the card's
  on the bus and with the card's address at the end of its path. It works the card by its registers, with rings of 32
  descriptors for what comes and 16 for what goes, in memory it asks for when the interface is initialized and gives back
  when it is shut down. A packet is sent from the program's buffer, which `GetStatus` hands back once the card has read it.
  The filters are the card's, and groups it lets in only because their addresses look like one of the list are left out by
  the driver. The event for a packet is signaled as long as one waits, and a program that waits for it wakes when the
  packet comes. The statistics are the card's counters, and those it does not count are told as unknown. Left to a system
  that ends the boot services, the card neither sends nor receives any more.
- Above the driver, the firmware's own side of the network: ARP, IPv4, UDP, DHCP, DNS and TCP, with their questions asked
  again where nobody answers. A program has it as `PxeBaseCode` (UEFI 2.10, 24.3), on a handle that has the card's path with
  a node for IPv4 behind it, with `LoadFile` - which is how the boot manager starts from there - and with `SimpleNetwork`,
  which boot programs look for on the handle they were loaded from. `Start` brings the card up and `Stop` shuts it down
  again, where no program had it up already. `Dhcp` says what a PC of 64 bits says of itself (RFC 4578) and keeps the
  question and the answer for the program, `Mtftp` tells the size of a file and reads it, in the largest blocks that a
  packet holds where the program wants no others, `UdpWrite` and `UdpRead` have the filters of the specification, and `Arp`,
  `SetIpFilter`, `SetParameters`, `SetStationIp` and `SetPackets` do what they are for. A program that has put a callback on
  the handle hears of the packets of an address, of a file and of its datagrams, and can end each. While one of these waits,
  the machine's time passes and its timers fire.
- Beside that handle there is one for the start by HTTP, whose path ends with nodes for the machine's place on the network
  and for the page's address. They are empty until `LoadFile` was told the address and has loaded what is there: the program
  that is started finds in the path of its device where it came from, with the server of names between the two. The address
  has a zero behind it, which the specification leaves open: Windows' boot manager takes the last byte for one.
- What lies between those two, on the card's handle as service bindings that make children: `Udp4`, `Tcp4`, `Dns4` and
  `Http` (UEFI 2.10, 28.1, 29.3, 29.6 and 30.1), and `Ip4Config2` (28.5) for the card's address. What a child is asked for is
  under way until its token says how it ended, and the token's event wakes a program that waits for it; a program that
  halts, or asks `GetModeData` again and again, comes to the end as well, for the firmware looks after the network at its
  tick. The machine has one address, which is asked for by DHCP when the first child wants the default one - `Configure` says
  `EFI_NO_MAPPING` until it is there -, or is set by hand. `Udp4` shares a port between children that both allow it, `Tcp4`
  opens connections and closes them in order or at once, `Dns4` finds the addresses of a name, and `Http` asks for a page
  of `http://`, gives the head of the answer with its fields, and the page in as many parts as the program wants. So a boot
  program that loads something from a server does it here to the end, from the files of `--network-files`, and the log says what
  it asked for.
- `ManagedNetwork` (UEFI 2.10, 25.1), made the same way, for a program that has a network of its own above the frames, as
  iPXE does: each child says which it wants - of one type, those for the card, for everybody, for the groups it has joined, or
  all of them -, gets each in memory of its own that it gives back with an event, and sends one with its header or without. The
  firmware's own side and all the children have the card at the same time.
- The network behind the card is a play of the emulator's own, and nothing of it reaches a network of the host. It is
  `10.0.2.0/24`: a router at `10.0.2.2`, which hands out the address `10.0.2.15` (DHCP), and a name server at
  `10.0.2.3`, which knows every name that has a domain and gives each an address of its own out of `198.18.0.0/15`, a
  range that is nobody's. With `--network-files` the router has a server for files (TFTP, RFC 1350, with the options
  for the size of a block and of the file and for more than one block at a time), which are there to be read. Every
  address beyond the router answers an echo, tells the machine's own time (NTP) and takes connections at port 80,
  where it has the pages of `--network-files` and the two by which a Windows finds out whether it is connected to the
  Internet, and says of every other that it is not there. Connections at any other port are refused, and so are
  datagrams. The log has each name that is asked for and each request, once. The same run has the same network to the
  last byte.
- The memory type range registers on, as firmware leaves them: memory is write-back, the 640 KiB at the bottom by
  fixed ranges as well, and a variable range keeps what lies behind the memory below 4 GiB, where the devices
  answer, out of the caches.
- Interrupts and exceptions as the processor takes them in long mode: the processor itself delivers them to the
  handler in the interrupt descriptor table the program has loaded, on the stack the gate or the task state
  segment names, with the frame it pushes, the error code where the exception has one, and for a page fault the
  address in CR2. The resume flag in the frame is set for a fault, clear for what an instruction asks for, and set
  for what comes between two rounds of a repeated string instruction, so that a breakpoint on an instruction is met
  once - but for a debug exception there on AMD's processor, which clears it. A vector the table has no gate for is
  the processor's general protection fault, with the vector in its error code; where that was an `INT n`, the fault is
  at the instruction and not behind it. A gate that leads to an address that is not canonical, or in 32-bit code
  behind the end of its segment, is the same fault, and names no gate. An instruction the processor does not have is
  its invalid opcode exception, and goes the same way. An interrupt waits while the program has interrupts off, behind
  the instruction after `STI`, while the task priority in CR8 is not below its own, and for the end of the one in
  service; one the processor sends itself is there with the next instruction. `HLT` waits for the next interrupt. A
  non-maskable interrupt - one the processor sends itself through the APIC's interrupt command, or a line of the I/O
  APIC that is set up for it - asks neither the interrupt flag nor the task priority, and the next one waits for the
  `IRET` of its handler.
- The trap flag as a debugger uses it: a debug exception behind every instruction, or, with DebugCtl.BTF set, behind
  every branch that is taken, `SYSCALL` and `SYSRET` among them. The exception clears that bit, an `INT 1` does not.
  The way into a handler is no such branch, because a handler begins with the trap flag clear. The last branch is
  recorded by the AMD processor alone (DebugCtl.LBR); the Intel processor keeps the bit and records nothing.
- The breakpoints of the debug registers. One on an instruction is a fault in front of it, and the resume flag goes
  past it. One on data, or on a port with CR4.DE set, is a trap: the instruction is done and memory is written, DR6
  has a bit for every breakpoint it has met, and BS as well where the trap flag was set, and there is one exception
  for all of them. What counts is the bytes that were really read or written, at any alignment and over the end of a
  page too. A repeated instruction traps behind each round that has touched one. An instruction that faults meets
  none, and behind `MOV SS` and `POP SS` the trap waits for the end of the next instruction, together with what that
  one meets. A breakpoint on the instruction behind them is lost on Intel's processor and not on AMD's.
- The rings of a system: code in ring 3, on pages and a stack that the page tables call the user's, with the way
  back through a gate onto the stack the task state segment names. With supervisor mode access prevention on,
  what ring 0 may not touch is still the user's own, also for the instructions that are the supervisor's by habit:
  an `IRETQ` in ring 3 - which `ntdll.dll` runs to go on in a context - takes its frame from the user's stack, and
  so does a far return, and a far call pushes onto it.
- A processor of one make or the other. The default is Intel's, with VMX; `--processor amd` gives the machine
  AMD's, with SVM. See "Hypervisors" below. For a leaf it does not have, Intel's answers `CPUID` as for its highest
  basic one, and AMD's with zeros. Either has the virtual-8086 mode extensions and the protected-mode
  virtual interrupts (CR4.VME and CR4.PVI, the VME bit of CPUID), as every processor a Windows runs on has: a
  virtual interrupt flag for a task that may not touch the real one, and for a virtual-8086 task its own handlers
  for `INT n`. The system calls are off (EFER.SCE), as on a machine that has just started: `SYSCALL` is an
  invalid opcode until a system turns them on, and from then on the way into the kernel it has named in STAR,
  LSTAR and the flag mask, with `SYSRET` back.

The firmware's clock is its own. It begins at the time of the host and does not pass by itself: `Stall` and a
wait for a timer take no time of the host, and the clock jumps to when the wait is over, by way of whatever a device
does until then. A program that asks again
and again - for a key, for an event, for the time - is taken to be waiting, and each asking takes a millisecond.
So a program that shows a screen and waits half a minute for a key is over at once.

A program begins with interrupts on, and the timers of its events interrupt it (UEFI 2.10, 7.1): the firmware has a tick of
a millisecond, on vector 0x68 as EDK II has the timer of a PC, and with the tick at which a timer is due the processor takes
the interrupt through the firmware's gate - also while the program computes and asks for nothing. The functions of the
timers' events run then, in front of the instruction the program has come to, with interrupts on, so that a function of a
higher task priority level comes while one of a lower level works; the program has its registers and its flags again
afterwards. A level that is kept out comes with `RestoreTPL`, and the highest level is without interrupts, until
`RestoreTPL` or the end of the image or of the function that has raised it. `HLT` ends with the next tick. A program that
loads an interrupt table without that gate, or puts one of its own in its place, has the tick no more: its timers come due
when it asks for an event or waits. `ExitBootServices` ends the tick and turns interrupts off.

The interrupts of a device a program has set up itself - the local APIC's timer, the event timer, a device of the PCI
bus - come on time as well, while the program computes and while `Stall` and `WaitForEvent` wait, where the caller has
interrupts on. The handler of one can signal the event the program waits for. Where the caller has them off, one that
waited is there once it turns them on.

The machine's time is what the devices and the time stamp counter (3 GHz) count and what the time of day goes by. It
is the firmware's clock, and
on top of it: a nanosecond for every instruction the processor runs while a device counts time, a timer is set or once the boot
services are left; what the processor waits in a `HLT`, which is over at once; and 30 ns for every reading of a
counter, so that a program that reads one in a loop sees time pass. A program that measures one counter against
another, or against `Stall`, finds the frequencies they say they have. An instruction that raises an exception counts
as one that ran, also when it cannot even be fetched or has a breakpoint on it. So time passes, interrupts come and
the run has its end for a program whose handler begins with such an instruction, although it takes the exception for
ever.

## Secure boot

`--secure-boot-keys <directory>` gives the firmware the keys of secure boot, and with a platform key among them it
does what the UEFI specification (2.10, chapter 32) has a firmware do: it verifies every image before it starts it,
the first one as well, and nobody changes the keys and the databases who does not have the key for that. A file of
the directory belongs to the variable its name begins with - up to the first dot, dash, underscore or space, in
letters of any case, and with anything behind it in any script -, and a variable may have any number of files:

```
PK.cer                       the platform key, one certificate
KEK.cer  KEK-2.pem           the key exchange keys
db-windows.cer  db-own.esl   the certificates images are signed under, and digests of images
dbx-update.bin               what may not start: certificates, their digests and digests of images
dbt.cer  dbr.cer             who stamps the time of a signature, and who signs what a system recovers with
```

A file holds certificates (X.509, as DER or as PEM, of which there may be several in one text), signature lists as
the variable has them (`EFI_SIGNATURE_LIST`), or such lists behind the descriptor of a signed update, whose
signature nobody asks for here: who enrols these keys is the machine's maker. A file with a variable's name and
nothing of that in it ends the start, and any other file is left alone. So does what `SetVariable` would not take
either: for `PK` more than one certificate or something else, and more signatures than there is room for in a
variable. What the directory has is also in `PKDefault`, `KEKDefault`, `dbDefault` and so on. Without a `PK` the rest
is enrolled, the machine is in setup mode, and nothing is verified; `--secure-boot` beside the directory asks for
secure boot to be on, and a machine that cannot have it on then does not start.

With `--secure-boot` alone there are no keys and nothing is verified. `SecureBoot` is 1 and `SetupMode` 0 for the
program that asks, writes to the variables of secure boot are refused, and the log says once that this is all there
is. That is for a machine that never had keys: with a file of variables that has it in audit mode, or in setup mode
after its keys were deleted, secure boot cannot be on, and the machine does not start. Without either option the
machine is in setup mode with no key enrolled, as a PC is whose keys were cleared, and a program can enrol its own.

Windows' boot manager wants one file more where `SecureBoot` is 1, with keys or without: `boot.stl`, which is in
`C:\Windows\Boot\EFI` of a Windows, has to be beside the store of boot configuration data in `\EFI\Microsoft\Boot`
of the system partition. Without it the boot manager shows its recovery screen with `0xc000000f`, which names no
file, and switches the machine off before it has loaded `winload.efi`.

### Whose keys a PC has

There is no certificate of anybody in this repository. The platform key of a PC is its maker's, and so may be a
key exchange key. The other key exchange keys are Microsoft's: `Microsoft Corporation KEK CA 2011` and
`Microsoft Corporation KEK 2K CA 2023`. In `db` are `Microsoft Windows Production PCA 2011` and `Windows UEFI CA
2023`, under which Windows' boot manager is signed, and mostly `Microsoft Corporation UEFI CA 2011` and `Microsoft
UEFI CA 2023`, under which Microsoft signs the boot programs and drivers of others. `dbx` has the digests of
programs that let more through than they should, and a growing number of certificates.

A Windows system hands out its own PC's with administrator rights, in PowerShell, as signature lists - and `KEK`,
`dbx` and `PK` the same way:

```
[IO.File]::WriteAllBytes("$pwd\db.esl", (Get-SecureBootUEFI db).Bytes)
```

Without those rights there is what comes with Windows itself. A signature has the certificate it was made under
along with it, so the one for `db` is in the boot manager:

```
$c = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
$c.Import("C:\Windows\Boot\EFI\bootmgfw.efi")
$c | Where-Object Subject -Like "*PCA*" | ForEach-Object { [IO.File]::WriteAllBytes("$pwd\db.cer", $_.RawData) }
```

`C:\Windows\System32\SecureBootUpdates` has the updates Windows applies to `db` and `dbx`, signed by a key exchange
key of Microsoft's: a copy of one goes into the directory under the variable's name, or a program writes it with
`SetVariable` as Windows does, appending with the attributes `0x67`. A platform key and a key exchange key for a
machine of one's own are any two certificates (`openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=Platform -days
3650 -keyout PK.key -out PK.pem`), and the private keys stay with whoever made them: a `PK.key` in the directory
would be taken for a file of `PK`.

### Which images start

An image is authorized by its Authenticode digest in `db` (SHA-256, SHA-384, SHA-512, SHA-224 or SHA-1), or by one
of the signatures in its certificate table: the signature is one over the image's digest (SHA-256, SHA-384 or
SHA-512), and the certificates that come with it lead from the signer's to one in `db`. How long a certificate is
valid is not looked at, as on a PC. An image is forbidden by its digest in `dbx`, whatever else speaks for it, and
by any of its signatures whose signer has a certificate in `dbx` or one that was issued under such a certificate.
Where `dbx` has the digest of a certificate with a time, the certificate is revoked from then on: a signature
with a time stamp from before, by someone whose certificate leads to one in `dbt`, is good. An image whose header has
fewer than five data directories has no place for a certificate table: it is one without a signature, and its digest
covers all of the file but the checksum.

- What is authorized is loaded and starts, and the log says on whose word (`UEFI: \EFI\BOOT\BOOTX64.EFI is authorized
  by the certificate "Authority" in db`).
- An image nobody authorizes and nobody forbids - it has no signature, one of a stranger, or was changed after it
  was signed - `LoadImage` loads and answers with `EFI_SECURITY_VIOLATION`. There is a handle for it, and `StartImage`
  refuses it with the same status.
- An image that is forbidden is not loaded: `EFI_ACCESS_DENIED` and no handle. So it is with one whose certificate
  table does not hold together, since what the table hides is in no digest: it reaches out of the file, into the
  headers or into a section, its entries do not fill it, or bytes follow it.

If the image the run is to start with is not authorized, the run ends with that (`The firmware did not start
boot.efi: secure boot does not let it`). Every image that was not let start is in the image execution information
table, which the configuration table has under `EFI_IMAGE_SECURITY_DATABASE_GUID`, with its name, its device path,
its digest if it was signed, and what was wrong with it. The summary has it as well. An image that would be loaded and
has to be in that table is not loaded where the machine has no memory left for the entry: `EFI_OUT_OF_RESOURCES`, and
the table stays as it was.

`LoadImage` asks through `EFI_SECURITY2_ARCH_PROTOCOL`, as the firmware of a PC does. A program that puts a function
of its own there is asked about every image from then on, with the whole file, and has the last word on it: any status
that is no error lets the image in. The log names the replacement. That is how loaders bring a list of their own, and
how one gets around secure boot.

### Who writes the keys

The modes are those of the specification. The variables that say so - `SetupMode`, `AuditMode`, `DeployedMode`,
`SecureBoot`, and with them `VendorKeys` and `SignatureSupport` - are the firmware's to write.

- In setup mode there is no platform key and nothing is enforced. `PK`, `KEK` and the databases are written with
  the descriptor of a signed update in front of the value, and nobody looks at the signature or compares the times;
  writing `PK` leads to user mode.
- In user mode `PK` and `KEK` are written with a signature of the platform key, and `db`, `dbx`, `dbt` and `dbr` with
  one of a key exchange key, of a certificate issued under it, or of the platform key. Deleting `PK` leads back to
  setup mode, 1 in `AuditMode` to audit mode, which takes the platform key away, and 1 in `DeployedMode` to deployed
  mode.
- In audit mode the keys are written as in setup mode, every image is verified and starts whatever comes out, and
  the table has an entry for each signature of each image and one for its digest. Writing `PK` leads to deployed
  mode.
- In deployed mode the rules are those of user mode, and only the deletion of `PK` leads out of it.

A variable written with `EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS` has the time and a PKCS #7 signature
(RSA with SHA-256, SHA-384 or SHA-512) over its name, its vendor, the attributes, the time and the value in front
of the value. The time has to be later than that of the last write, except where the write appends. Appending to a
database leaves out what is there already, and an empty value deletes the variable. A variable that is none of
secure boot's belongs to who writes it first: the next writes are signed under the same certificate. With
`EFI_VARIABLE_ENHANCED_AUTHENTICATED_ACCESS` the descriptor has a time or a nonce, `GetVariable` hands it out with the
identity of the variable's authority in front of the value, and the authority can hand the variable over to
another. A signature or a time that does not hold is `EFI_SECURITY_VIOLATION`, attributes a variable cannot have and
a value that is no database `EFI_INVALID_PARAMETER`, and one of the firmware's own variables `EFI_WRITE_PROTECTED`.

A program has the firmware's cryptography for itself: `EFI_PKCS7_VERIFY_PROTOCOL` verifies a signature against lists
the program brings, up to 16 MiB of them in each argument (`EFI_ABORTED` for more), and `EFI_HASH2_PROTOCOL`, behind
its service binding, computes MD5, SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512, at once or piece by piece.

### The file of the variables

The file of `--variables` holds what a PC keeps in its flash memory: every variable that is not volatile, with its
attributes and, where it is an authenticated one, the time or the nonce of its last write and its authority; the mode
of secure boot; and the high half of the monotonic count, which goes up with every start. It does not hold the time a
program has set. The keys in the file are the machine's keys. Those of `--secure-boot-keys` are enrolled once, at the
first start with a file whose machine never had any; from then on they are only the defaults, and what a program
enrolled, revoked or deleted stays that way, up to the last key, and so does audit mode. To begin again, delete the
file. The image of the command line is started, whatever `BootOrder` in the file says, by the boot option that leads to
it: `BootCurrent` names that one, the image gets the option's data as its load options unless `--load-options` has
others, and an image no option leads to gets a new one behind the rest. The file is replaced as a whole when a variable
changes, so a run that is ended leaves a whole file behind, and a damaged one is refused with its
name. A system that goes on from a disk of `--dump-disk` wants the file of the same start: its boot entries and its
counters are in the variables, and the rest of them is on the disk.

## The TPM and the measured boot

`--tpm` puts a TPM 2.0 on the machine's board, as Windows 11 asks for one: a chip of its own with registers at
`0xFED40000`, which the firmware starts, measures the way to the system into, and describes to it. Without the option
there is none, and nothing of it: no table, no device, no protocol.

```
arctic.exe --tpm --tpm-state tpm.bin --data-partition --disk windows.img <directory>/EFI/Microsoft/Boot/bootmgfw.efi
```

The TPM is the same one at every start, with the same endorsement key, and as new as it left its maker. What a TPM
remembers without power is in the file of `--tpm-state`, which is made if it is not there: its seeds, the persistent
keys, the NV indexes with their values, the authorizations and policies of the hierarchies, the banks of its PCRs, its
clock and its counters. The file is replaced as a whole whenever one of these changes, and one that is damaged or cut
short is refused with its name. A system that has sealed something to its TPM wants the same file at its next start, as
it wants its disk and its variables. Whoever has the file has the TPM: nothing in it is encrypted.

### What the chip does

It carries out the 103 commands of the TPM 2.0 library specification, revision 1.59, that `GetCapability` names: keys
under RSA 2048 and 3072 and on the curves P-256 and P-384, with SHA-1, SHA-256 and SHA-384, HMAC, and AES in five modes;
sealed data, imported and duplicated keys; signatures, attestation and quotes; every kind of policy; NV memory with
counters, bit fields and indexes that are extended; sessions with encrypted parameters, audit, the protection against
guessing, and contexts that are saved and loaded again. Its cryptography is OpenSSL's, and the random numbers come from
the TPM's own generator, which begins with what the chip was made with: two runs with the same `--clock` get the same
numbers.

It has both interfaces of the PC client profile (1.05) - the FIFO, with which it starts, and the buffer for commands
and responses -, one at a time: what is written to `TPM_INTERFACE_ID` selects the one that answers after the next
reset. It has five localities that are requested, seized and given back, and its interrupt on line 5. A command takes
the machine's time, 20 ms if it makes or uses an asymmetric key and 0.2 ms if not, and until it is over it can be
cancelled. The firmware tells of the chip in the ACPI table `TPM2` and as the device `MSFT0101`.

The maker is called `ARCT`. Its certificates for the endorsement keys of RSA 2048, P-256 and P-384 are in the NV indexes
`0x01C00002`, `0x01C0000A` and `0x01C00016`, where systems look for them. They are well-formed and prove nothing: the
key they are signed with comes from a number in the source code, so that nobody can take this TPM for one of a real
maker's.

Windows 11 starts its own driver on the chip, `tpm.sys`. Its `tpmtool getdeviceinformation` says that there is a TPM 2.0 by
the specification 1.59 and the profile 1.05, that it is initialized and ready for storage, and that it is not ready for
attestation: the certificate of its endorsement key is from nobody that Windows trusts. What Linux makes of it is in
"How far Linux gets".

### What the firmware measures

Before it hands over, the firmware extends into the PCRs what decides how the machine starts (TCG PC Client Platform
Firmware Profile 1.05), in every bank that is active:

| PCR | What goes into it |
| --- | --- |
| 0 | the version of the firmware and the code of its services |
| 1 | the machine's description (SMBIOS, without serial numbers), the variables `BootOrder` and `Boot####`, and in deployed mode the modes of secure boot |
| 2 | the drivers that are loaded, with the digest their signatures have |
| 4 | the boot programs, with that digest, and each attempt to start one |
| 5 | the partition table the first image comes from, and the call of `ExitBootServices` |
| 7 | the state of secure boot, its keys and databases, and the certificate that let an image start |

A separator in each of the first eight says where the system's part begins. The firmware's own events do not depend on the
moment of the start, so a key that is sealed to these PCRs is given back at the next start of the same machine, and not
after a change to its boot program, its keys or its firmware.

What was measured is in the log, from which the PCRs can be computed again. A boot program gets it by `EFI_TCG2_PROTOCOL`,
in the form with the digests of all banks or in the older one with SHA-1 alone; what comes behind that call is also in
the table of the last events (`EFI_TCG2_FINAL_EVENTS_TABLE`); and a system finds the log by its address in the table
`TPM2`. With the protocol a boot program sends commands to the chip, measures what it loads itself (`HashLogExtendEvent`,
for a file or an image), and asks for other banks, which are there from the next start on.

A start behind which another one comes - a reset, or a second run with the same file - is one more in the chip's count of
resets, as on a PC. In a state of `--save-state` is the whole TPM, with what it has loaded: `--tpm-state` beside
`--load-state` names the file from then on, and gets the state's content.

## When an instruction faults

An instruction that cannot be done raises the exception a processor raises for it, with the error code and the address
that one has, and leaves the registers and the memory as they were:

- **Operands.** An instruction touches the bytes its operand has and no others, so that one at the end of the last
  page there is does not fault for what lies behind it. Where an operand lies in two pages and one of them forbids the
  access, the fault is at the first byte in that page, and nothing was written to the other. An instruction that reads
  its operand and writes it back faults for the write, also where it could not have read either.
- **Alignment.** An SSE operand of 16 bytes has to be aligned, but for the instructions that are there for those that
  are not. A program in ring 3 that asks for it (CR0.AM with RFLAGS.AC) is told of every operand that is not aligned,
  by the exception 17. For `MOVUPS` and its kind that means a multiple of 16 bytes on AMD's processor and one of 8 on
  Intel's. An address that is not canonical is found before all this, and a page that is not there after it.
- **Encodings** that the manuals give no meaning are invalid opcodes: a register where the instruction wants memory,
  memory where it wants a register, a prefix that makes no other instruction of it, and what CPUID does not name.
- **System registers.** CR0, CR3, CR4, CR8, DR6, DR7, EFER and MXCSR take no bit that the processor does not have -
  CR4 those of the features CPUID names -, and no value that does not go with the mode the processor is in. Those are
  general protection faults. The bits in the lower half of CR0 that mean nothing are the exception: a program can
  write them, and they stay as they are.
- **SSE.** The operands come first: a flag of MXCSR for one that is invalid or denormal, or for a division by zero.
  The flags of the result - overflow, underflow, inexact - come with the calculation. An exception that is not masked
  leaves its flag and no result, and is the exception 19, or an invalid opcode as long as the system has not said that
  it handles these (CR4.OSXMMEXCPT).
- **The x87 unit.** A result is calculated exactly and rounded once, to the precision and in the direction that the
  control word asks for, and C1 tells whether it went up. An exception that is not masked keeps the operands, or for
  an overflow and an underflow gives a result whose exponent is moved by 24576, and keeps the result out of memory. It
  stays in the status word, and is the exception 16 at the next instruction that waits, one of MMX included. An empty
  register and a stack without room are invalid operations. The environment names the last instruction, its operand and
  its opcode: on Intel's processor without selectors, and with the opcode only of one that left such an exception, and
  on AMD's with both, but in `FXSAVE` and `XSAVE` only while an exception waits.
- **The way to a handler.** The error code of a fault at a gate or at a segment says in its lowest bit whether the
  program asked for the handler itself, by `INT n`, `INT3` or `INTO`, or something else did.

What ring 3 can see of this was compared with a real processor, one of AMD's Zen 5: the results and the flags of the
SSE and MMX instructions for operands with something special about them, loads and stores of every size at every
alignment and at the end of a page, the x87 unit with every encoding it has and in two million calculations, and the
breakpoints of the debug registers and the trap flag in 92 cases. What a kernel alone sees, and what Intel's
processors do in their own way, is as the manuals have it.

Some things are other than there. `FXSAVE`, `XSAVE`, `FNSAVE` and `FNSTENV` name the first byte of a second page that
forbids them, where the real processor names a later one. `SGDT`, `SIDT`, `PUSHA` and `ENTER` can have written a part
in front of such a page. No segment limits are checked outside of the descriptor tables. And the functions of the x87
unit - the sine, the tangent, the logarithm and the others - give the nearest number, where the real processor is one
unit in the last place away from it in one to ten cases of a hundred.

## Hypervisors

A hypervisor is a program like any other here - an EFI image, or what a boot loader starts - that takes the
processor's virtualization for itself, and the machine's processor has it:

- With `--processor amd`: SVM, of a processor of the Zen 4 generation. The program sets the enable bit in EFER and the
  address of its host save area, fills a virtual machine control block and enters its guest with `VMRUN`. The guest
  runs on the same processor, behind the control block's intercepts, and comes back out with an exit code. What there
  is of it is below, under "SVM".
- With the default processor, Intel's: VMX, as volume 3 of Intel's manual has it for the processor CPUID names, but
  for what is named below as not there. The firmware has allowed it in the feature control register and locked that,
  as the firmware of a machine with virtualization switched on in its setup has.

### VMX

The program sets CR4.VMXE, enters VMX operation with `VMXON`, makes a control structure the current one (`VMCLEAR`,
`VMPTRLD`), fills it with `VMWRITE` and enters its guest with `VMLAUNCH` or `VMRESUME`. The guest comes back out with
an exit reason, the length of the instruction it was left at and what else the exit has to tell.

- **The instructions** look at what they are given in the manual's order: the mode of the processor, the privilege
  level, the feature control register and the bits of CR0 and CR4 that VMX operation wants, the operand, and then the
  region - its alignment, its bits above the width of a physical address, its revision and whether it is a shadow.
  What is wrong is the exception, the carry flag or the zero flag with the number of the error, which stays in the
  control structure. In VMX operation CR0 and CR4 take no value the two pairs of registers for them (0x486 to 0x489)
  do not allow, and INIT waits until the processor has left it. `INVEPT` and `INVVPID` have every type, with the
  checks of their operands. A hypervisor may be one of 32 bits as well.
- **An entry** checks the controls (error 7), the state of the host (error 8) and the state of the guest (reason 33
  with bit 31), in that order, and then loads the registers of the hypervisor's list (reason 34 with the number of the
  entry that cannot be loaded). The checks of the guest are the manual's: control registers, debug registers and model
  specific registers, every segment in each mode - virtual-8086 mode and unrestricted guests among them -, the
  descriptor tables, RIP and RFLAGS, the activity and the interruptibility against the event that is handed in, the
  pending debug exceptions, the link pointer and the four entries of a guest with PAE paging. RIP needs the same bits
  from 48 on and need not be canonical: a guest that is entered behind the end of the lower half has the general
  protection fault for it itself. An entry behind `MOV SS` and one from a structure in the wrong launch state are
  refused with their numbers.
- **An exit** comes for the instructions that always leave - `CPUID`, `INVD`, `XSETBV`, `VMCALL` and the other
  instructions of VMX, so that a hypervisor can have a hypervisor for its guest -, for a task switch, a triple fault
  and INIT, and for what the hypervisor asked for: `HLT`, `INVLPG`, `INVPCID`, `RDTSC`, `RDTSCP`, `RDPMC`, `MWAIT`,
  `MONITOR`, `PAUSE`, `WBINVD` (and `WBNOINVD`, which is that on this processor), `RDRAND`, `RDSEED`, the instructions
  of the descriptor tables, the moves to and from the control and debug registers with the masks and shadows of CR0
  and CR4 and the CR3 targets, `IN` and `OUT` by their bitmaps, `RDMSR` and `WRMSR` by theirs, the exceptions of the
  exception bitmap with the mask and match of a page fault's error code, and interrupts of the machine, acknowledged
  on the way out if the hypervisor says so. An instruction the guest may not run at its privilege level is its fault
  before it is an exit, but for those the manual names. The exit has the qualification, the information on the
  instruction and its operand, the linear and the physical address where there is one, what was being delivered when
  the guest had to be left, and a double fault as what it is made of.
- **What is saved and loaded.** The guest's state is what it was at the instruction, with the resume flag where the
  processor would have pushed it, blocking by `STI`, by `MOV SS` and by an NMI, debug exceptions that wait, and
  segments that cannot be used marked as such. The host has its segments with the hidden parts the manual gives them,
  DR7 of 0x400, no IA32_DEBUGCTL and no blocking. Entry and exit load and save IA32_DEBUGCTL and DR7, PAT, EFER and
  the bounds configuration register by their controls, and the areas of model specific registers read and write what
  `RDMSR` and `WRMSR` do - the machine's own registers too, such as the time stamp counter and the base of the APIC. A
  list of the exit that cannot be done is a VMX abort: its number is in the control structure, and the processor
  stands still.
- **The activity states.** A guest that runs `HLT` without the exit for it is halted, and stays the processor's guest:
  an interrupt, a virtual interrupt, an NMI, a debug exception, the preemption timer or a window of the hypervisor
  ends the wait or takes the processor out, and the exit says that the guest was halted. It can be entered halted,
  shut down - where an NMI, INIT or the timer reach it - or waiting for its start, which nothing on a machine of one
  processor sends it.
- **Between two instructions** the events come in the order of the manual's priorities: the write to the APIC's page
  that has still to be carried out, the threshold of the task priority, INIT, the monitor trap flag, a debug exception
  that waits, the preemption timer, NMIs and their window, interrupts and theirs. The monitor trap flag leaves the
  guest behind one instruction or one round of a repeated one, or before the first instruction of the handler where
  the entry handed the guest an event, and can itself be handed in. With virtual NMIs the blocking is the guest's own.
- **The extended page tables** have four levels with pages of 4 KiB, 2 MiB and 1 GiB, pages that can only be executed,
  and accessed and dirty flags where the pointer asks for them; a walk of the guest's own page tables then is a write
  to them. A violation comes out with the guest's address, the rights the entry had and what the guest's page tables
  say of the address, and an entry no processor takes - a reserved bit, a memory type there is none of, a right to
  write without one to read - as a misconfiguration. An access over two pages is a violation at the page that is
  missing. With execute rights by the guest's mode an entry has one for its kernel and one for its programs. A guest
  with PAE paging has its four entries from the control structure, and only a load of CR3 takes them from memory.
- **Page-modification logging** writes the address of a page into the hypervisor's list when the page's dirty flag is
  set, and comes out when the list is full, before the flag is set.
- **The virtualization exception** gives a violation to the guest itself, as exception 20, where the entry does not
  suppress it and the guest's information area is free: the area gets what an exit would have said, with the index of
  the extended page tables. `VMFUNC` gives the guest the one function there is, another root out of the hypervisor's
  list of 512, without leaving; a function or a number the guest was not given comes out.
- **The time stamp counter** is multiplied and offset for the guest as the hypervisor says, alike for `RDTSC`,
  `RDTSCP` and `RDMSR`. The preemption timer goes by the machine's own counter, once for every 32 of it, takes the
  processor out of the guest at zero - before the guest's first instruction where it starts there - and an exit for
  something else can keep what was left of it. That counter moves when a slice of the processor's run ends: the exit
  comes with the first slice that ends behind the timer's time, and a slice ends there.
- **A loop of `PAUSE`** in the guest's kernel comes out when it goes on for longer than the hypervisor's window, with
  no more than its gap between two of them. Both are counted in the instructions the processor ran, because the
  machine's counter stands still inside of a slice.
- **A shadow of the control structure**: the guest's `VMREAD` and `VMWRITE` go to the structure the link of the
  current one names, without leaving, but for the fields the hypervisor keeps to itself in its two bitmaps. A link has
  to lead to a shadow exactly when the hypervisor shadows, and no guest is entered from a shadow. Every field can be
  written, those of the exits too.
- **An unrestricted guest** may be without paging and without protection: it starts in real mode over the extended
  page tables, as a machine does, and takes itself into protected mode and long mode without leaving. An exit leaves
  the guest's mode in the entry control for it.
- **The virtual APIC.** With the shadow of the task priority the guest's CR8 is in the page of its virtual APIC, and a
  priority below the hypervisor's threshold comes out. In the page the hypervisor names for its guest's APIC an access
  comes out with its place in the page and its kind, but for the registers that are the virtual APIC's, which are read
  and written in its page: the task priority alone, with virtual interrupts also a write of the registers that end and
  send them, or with the hypervisor's say the APIC's other registers. What a write does is done behind its
  instruction - a priority below the threshold comes out there, and so does the write of a register the processor does
  nothing with. Where the hypervisor virtualizes the x2APIC the same registers are those of the x2APIC (`RDMSR` and
  `WRMSR` of 0x800 to 0x8FF).
- **Virtual interrupts** the processor delivers itself. The guest's interrupt status says what the virtual APIC has
  requested and what is in service. An interrupt the guest's priority lets in goes to the guest's handler once the
  guest lets interrupts in, without the guest being left: at the entry, and behind a write of the task priority, the
  end of an interrupt or an interrupt the guest sends itself. The end of an interrupt comes out for the vectors the
  hypervisor names in its four bitmaps.
- **Posted interrupts.** The interrupt of the machine with the hypervisor's notification vector does not take the
  processor out of the guest: the processor acknowledges it, ends it in the machine's APIC, takes the requests of the
  hypervisor's descriptor into the virtual APIC and delivers what the guest lets in. Any other interrupt of the
  machine comes out with its vector.

The capability registers (0x480 to 0x491) name this and no more, and 0x48D to 0x490 say which of the controls that
were always on can be off. The secondary controls let the guest have `RDTSCP`, `INVPCID` and `XSAVES` with `XRSTORS`,
which are invalid opcodes without them. Not there, and not in the registers:

- the controls for IA32_PERF_GLOBAL_CTRL, because the machine's processor announces no performance counters;
- an exit for `XSAVES` and `XRSTORS`: they come out for a state that is in IA32_XSS and in the hypervisor's bitmap,
  and this processor has no state for IA32_XSS. The bitmap can be read and written;
- what came with later processors: `RDPID`, `TPAUSE`, `UMONITOR` and `UMWAIT`, which are invalid opcodes in a guest as
  they are outside of one, the tertiary controls and the secondary exit controls (registers 0x492 and 0x493), and the
  exits for bus locks and for a guest that lets no interrupt in for too long;
- SGX, processor trace, write rights for parts of a page, and system-management mode, with its exits and its monitor;
- a machine check during an entry, which nothing here raises; and more than one processor, so that the exit for a
  start-up interrupt never comes.

One thing of the processor itself shows in a hypervisor: it checks no segment limits outside of its descriptor tables,
so that a guest of 16 or 32 bits that goes over one is not left with a general protection exception. And of an
instruction that reads its operand and writes it back an exit for the extended page tables names the write and not the
read, which the manual leaves to the processor.

This is the firmware's machine, which has physical memory for a control structure to lie in. The Windows emulator
has that memory through the page tables it keeps for drivers, and a hypervisor that is a driver runs there as well:
see [kernel-drivers.md](kernel-drivers.md), "Hypervisors that are drivers".

What the guest of a hypervisor does is the hypervisor's business and not the firmware's: the log says that an
exception went "to the guest of the program's hypervisor" and that an interrupt came "while the processor runs the
guest of the program's hypervisor" - whether the guest gets that one or the hypervisor takes the processor back
for it is between the two -, with addresses as numbers, because the guest's memory lies behind page tables of the
hypervisor that the firmware does not walk.

### SVM

The processor of `--processor amd` virtualizes as chapter 15 of the second volume of AMD's manual says. Leaf
0x8000000A of CPUID names what it has beyond the first processors with SVM: nested paging, branch records of the
guest's own, the lock of SVM, the address behind an intercepted instruction, a ratio for the time stamp counter, clean
bits, the flush of one address space, the decode assists, the filter of `PAUSE` with its threshold, the virtual
interrupt controller (AVIC), `VMLOAD` and `VMSAVE` of a guest's own, the guest's own global interrupt flag, the
execute trap of the guest's mode, and virtual NMIs. For a guest of it that means:

- `VMRUN` refuses what makes no sense, a state of the guest or a control, with the exit code -1, and takes the rest:
  real mode with paging among it, and an instruction pointer nothing can be fetched from, which is the guest's first
  exception. What `VMLOAD` and `VMSAVE` carry over is left to them.
- Everything that can be intercepted comes out with the code and the details the manual has for it: the control and
  debug registers with the register the instruction names, `INVLPG` with its address, `INT n` with its vector, `IN`
  and `OUT` with the port, the size, the segment and the address behind them, by a map that is looked at for every
  port of the access, `RDMSR` and `WRMSR` by theirs, a page fault with the bytes of its instruction, and a task switch
  with the selector, its cause and its error code. Where one instruction has both an exception and an intercept, the
  one comes that the manual puts first.
- Whatever takes the guest out while an event is being delivered to it - an exception, a nested page fault, a task
  switch, the shutdown - has the event with it, whether the hypervisor handed it in or it was the guest's own, so that
  it can be handed in again. An event that is handed in may be any the manual allows. An exception on its way that the
  hypervisor does not ask for is the guest's own again: its handler gets it with its error code, and it is the event
  of an exit from there on.
- Nested paging walks the hypervisor's tables in the hypervisor's paging mode, sets their accessed and dirty flags,
  and tells of a fault what the access was, what was wrong, and whether it was the guest's own page tables that could
  not be read. The guest has a page attribute table of its own then.
- The virtual interrupt with its priority, the virtual masking of the machine's interrupts, and with them the task
  priority; the global interrupt flag, which also holds back NMIs and the debug registers' breakpoints; virtual NMIs,
  which wait for the `IRET` of the one before.
- AVIC. The guest's accesses to its local APIC go to the backing page, and what a write does is done behind its
  instruction: the task priority, the end of an interrupt, and the interrupts processors send each other, by the
  tables of the physical and the logical identifiers. A register the processor does nothing with comes out before or
  behind the access as the manual's table has it, and so does an interrupt for a processor of the guest that does not
  run or is none. Requests in the backing page are delivered at `VMRUN`, and when the doorbell rings.
- `SKINIT` starts a secure loader in its block of 64 KiB, on a processor as an INIT leaves it, with the global
  interrupt flag off.
- `RDPRU` reads the two counters of the clocks the processor was awake for (MPERF and APERF), and `MONITORX` and
  `MWAITX` are there beside `MONITOR` and `MWAIT`; each has its intercept.

Not there, and not in the leaf: encrypted guests (SEV and what is built on it), and with them the traps behind a write
of EFER and of the control registers, which only those have; the check of supervisor shadow stacks in the nested
tables, a guest's own speculation control, the virtual interrupt controller as an x2APIC, the sampling of instructions
and the counters of performance as the guest's own, and the exit for a halted processor without work; the instructions
`INVLPGB`, `TLBSYNC` and `MCOMMIT`; and the extended registers of the local APIC, from 0x400 on. The secure loader's
image is not told to a TPM. An address space and the clean bits only say what may be remembered: nothing of a guest's
translations is kept over a `VMRUN`, and every field of the control block is read each time.

What the machine never does, a hypervisor never sees: no device raises an SMI or an INIT, so that their intercepts,
and the redirection of INIT, wait for nothing; and with one processor in the machine no two processors of a guest run
at the same time. The segment limits the processor does not check, which "VMX" tells of, are not checked here either.

## What the firmware notices

A bootkit lives by changing the firmware or the boot program that comes next. The firmware records each of these
as it happens, with the image and the offset of the code that did it:

- a pointer of a service table or of a protocol is written - the program has put a function of its own in the
  place of a service (`boot.efi+0x1080 replaced BootServices.LoadImage: it leads to boot.efi+0x1010 now`);
- a field of the system table is written, the number of configuration tables among them;
- an image writes into another image, with the section it wrote into and how many bytes
  (`boot.efi+0x11b9 wrote 16 bytes into next.efi+0x500e (.text)`);
- an entry of the interrupt descriptor table is written;
- memory is allocated that outlives the boot services (runtime services code or data, ACPI NVS, reserved);
- a variable is written or deleted, or the firmware refuses that because the caller has no right to it;
- sectors are written, of the disk or of its partition, with the file they belong to, or that the boot record or the
  partition table is there
  (`boot.efi+0x14c9 wrote 1 sector of the system partition from sector 139277 on, where \efi\boot\bootx64.efi is`);
- an image is loaded through `LoadImage`, or secure boot does not let it start;
- `ExitBootServices` is called;
- a service is called after it that went with it. The system table names no boot services and no console anymore, and a
  program that kept the address of one is still answered here, where a PC would do anything at all.

It makes no difference how a program writes there: by a store of its own, by a service that writes where it is told -
`CopyMem`, `SetMem`, a read of the disk or of a file, a pointer a service gives back -, or through the disk's controller,
which reads into the memory a command names. Who wrote is whoever called the service or gave the command. A pointer
that is written over with itself has not changed, and what the firmware changes in its own tables is not listed. The
sectors a system writes through the controller once it has left the boot services are only on the log: that is its work.

An image a program puts into memory itself, as a boot manager does with the loader it starts and a loader with
the kernel, is no image the firmware knows. When code of such an image calls a service or the run ends in it, the
firmware finds the image's headers in front of the code - at the addresses of the page tables the program has
loaded, so also where a loader has put a kernel - and calls it by the name of its symbol file
(`winload_prod+0x46f12`, `ntkrnlmp+0x4fe4e1`). These images are listed with the others when the run is over.
An image is found wherever in the machine's memory it lies, also where nothing was allocated through the firmware,
which is where a system puts what it loads once it has the machine to itself. And a system of the NT kind tells
its debugger of every image it loads - `INT 0x2D` with the service 3 in EAX and, behind RDX, where the image is.
The firmware hears that, so a driver is known, and a place in it can be watched (`--watch win32kbase+0x2f6372`),
before any of its code has run.

A program with a file system of its own asks the firmware for sectors and for no file. The disk knows whose
sectors they are, and the log says so the first time a read comes to another file or directory
(`winload_prod+0x5f991 read sectors of \windows\system32\ntoskrnl.exe`).

The log also has, the first times and then every time their number doubles: each register of a device that is
read or written - those of the SATA controller and of the configuration space of a PCI function among them -,
each model specific register (once), and each interrupt, each exception and each `INT n` that goes to a handler of
the program, counted by vector, with the place, and for a page fault the address and the error code. A scan of the
PCI bus is on it as well: each function of the bus that is looked for and not there is named once, and any other
bus the first time (`winload_prod+0x1d8a23 looked for the PCI function 00:01.0, which the machine does not have`).
A command the disk does not have is named with whoever gave it, and so are the files whose sectors are read
through the controller.

A fault that comes again and again at one place is on the log once more, by itself: when the same exception has
come 1024 times in a row at the same instruction, and for a page fault for the same address, its handler does not
settle it, and what the processor makes of the instruction is not what the system makes of it. The log then has
the bytes of the instruction, the code segment, the flags and the control registers, the registers, and for a page
fault the entries of the page tables for the address (`exception 14 comes for the 1024th time in a row at an
image+0x1245b0 with the error code 0x1: its handler does not settle it`). That is how the `IRETQ` in ring 3 was
found. The log also names each place a program gets the graphics output from (`winload_prod+0x46314 has the
graphics output`).

When a run ends by a fault of the program - an exception it has no handler for, or memory that is not there - the
log has the registers and the return addresses that lie on the stack, nearest first. `--watch <address>`, which
may be given more than once, logs the same every time the processor comes to that address and goes on: the
registers, the four arguments behind them on the stack, what the arguments point at - as text where it is text,
and else its first 32 bytes, or as many as `--watch-bytes` says, up to 4096 - and the return addresses. That is
how a loader that ends with a status and no word about its reason is asked which file it looked for, and a kernel
that ends because a process died which process that was. Where an image is at another address in every run, as a
kernel is, `--watch` takes the place as the log names it, the image and an offset in it
(`--watch ntkrnlmp+0x4fe4e1`), and watches it from when the firmware knows of the image. A place a system comes
to a million times - the routine every wait of a kernel goes through - is watched for the moment that matters
with `--watch-after <instructions>`: the watched places stay silent until the program has run for so long. And
`--watch-if <register>=<value>` keeps them silent wherever the register has another value: the place every
system call of a kernel returns through is watched for the one call that fails with a given status
(`--watch ntkrnlmp+0x6c4f55 --watch-if rax=0xc0000022`). Given more than once, every condition has to hold; `!=`
in place of `=` is any other value, a register with an offset (`rcx+0x28=0`) is the eight bytes there, and `cr3`,
the root of the page tables, is one program of a system. `--stop-at-watch` ends the run the first time the
processor comes to a watched place that is not silent, with the machine as it is in front of the place's
instruction - which, with `--dump-memory`, is a system at the moment of its error. A watched place's line has the
root of the page tables the processor is on (`cr3=`), which says whose code it is where a system runs many
programs, and `--watch-also <register>+<offset>` adds the eight bytes at a register plus an offset: what a system
keeps there, such as the instruction a system call returns to, behind the kernel's frame pointer
(`--watch-also rbp+0xe8` at the place above). `--watch-text <register>+<offset>+<offset>...` adds the text a
chain of pointers ends at, which is how a system passes a name: the register points at a structure, that has a
pointer at the first offset, and so on to the characters. At the routine of a Windows kernel that opens a file
the third argument is the object's attributes, which point at a counted string, which points at the name - so
`--watch ntkrnlmp+0x8ab210 --watch-text r8+0x10+0x8` lists every file that kernel is asked for, with the `cr3`
of who asked.

A program that has gone quiet is asked what it is busy with by `--sample <instructions>`: every so many
instructions the log says where the processor is, in which ring, whether as the guest of a hypervisor, and the
return addresses on its stack (`after 20000018660 instructions the processor is at ntkrnlmp+0x96ec47 in ring 0, as
the guest of the program's hypervisor, called from: ntkrnlmp+0x96d493, ...`). That is how a kernel that says
nothing for a long time is found to be checking a registry hive of 200 MB, and not to be waiting for a device. The
instructions of `--sample`, `--watch-after` and `--max-instructions` are those the processor was given the time
for: a processor that is halted uses the count up without running any, as the time it waits is over at once.

The tables are ordinary memory of the machine and the services are addresses in it, so a hook works as it does on a
PC: the program's function is called by whoever calls the service, and calls the firmware's. A hook in the code of a
service works too: each begins with two instructions of 9 and 7 bytes that do nothing, and a program that moves them
into a trampoline of its own and jumps back behind them has the service as before. A hypervisor can put the hook into a
copy of the page and have its guest run that.

A service is entered by a `SYSCALL` in that code, and it is one only where the processor runs the firmware's code in ring 0,
at whatever address the page tables have it. A system that has a page of its own at the address of a service, and a process
in ring 3, have their system calls to themselves.

What a service is given it finds where the caller's page tables have it: the arguments, the buffers they lead to and
the stack, before `ExitBootServices` as behind it, and for the guest of a hypervisor behind the hypervisor's tables
too. An address no page is mapped at ends the run with a message, where a PC would have a page fault, or an exit to
the hypervisor whose tables lack the page; once the boot services are left it is `EFI_INVALID_PARAMETER`. It is the
same with a size that goes beyond the last page there is: the service comes as far as the pages do.

## A machine that is put away and gone on with

A system takes minutes to its desktop, and what is of interest often begins there. A run writes its whole machine
to a file, and another run goes on from the file as if there had been no end in between:

```
arctic.exe --esp <directory> --disk <file> --memory 3072 --clock 1797507200 --max-instructions 70000000000
           --save-state desktop.state <directory>\EFI\Microsoft\Boot\bootmgfw.efi
arctic.exe --esp <directory> --disk <file> --load-state desktop.state --input "70500000000 key win+r"
           <directory>\EFI\Microsoft\Boot\bootmgfw.efi
```

`--save-state` writes the machine when the run ends while the program could go on: after `--max-instructions`, at the
place of `--stop-at-watch`, when the window is closed, or where the program waits for a key and no input is left. With
`--save-state-at <instructions>` it is written when the program has run for so many, to the instruction, and the run
goes on as it would have without that. The run goes in stretches of up to ten million instructions. Where the
processor stands halted at that place, or the firmware is at work it cannot be put away in (below), the machine is
saved between two stretches behind it: a program that is over before that has no state, and the summary says so. A run
that ends there and could go on is saved where it ends. The end after `--max-instructions` is not to the instruction,
but between two stretches as well.
The file is there under its name only when it is whole.

A state fits no other disk than the one its machine was saved with, and what lies in the directory a disk is made from
is on that disk; nor does it fit other files of the network than those. So the files of a run that writes a state or
goes on from one have to be outside of the directory that is served, which without `--esp` is that of the program,
and of that of `--network-files`, or the program's where the machine starts from the network: the state itself, those
of `--dump-disk`, `--dump-memory` and `--dump-screen`, and that of `--variables`. A place in one of these directories
is refused before the run begins, and so is a `--save-state-at` behind `--max-instructions`. With `--disk` and without
files of the network the files may be anywhere.

The run that goes on is the one that was never interrupted, bit for bit: its memory, its screen, its disk and what
it prints at any later point are the same, for as long as nothing else is done at the machine. Its numbers of
instructions go on as well, so those of `--max-instructions`, `--input`, `--watch-after`, `--save-state-at`,
`--sample` and `--screen-every` count from the start of the program in both. The inputs, the watched places, the
samples and the pictures are those of the run that goes on and may be others; an input that lies before the state is
not done, and the log says how many were left out.

A machine that starts again (`--restarts`) can be put away in any of its starts, and goes on in that one; the number of
restarts is counted from the state on.

The file has what the run has made of the machine: the processor with what it does not show - the guest of a
hypervisor it is in, a preemption timer that counts, an interrupt that waits, the instruction behind an `STI` -, the
memory and the frame buffer, the devices, the sectors written to the disk, and what the firmware remembers: its
handles, protocols, events, variables, images and open files, the memory map, what it is in the middle of while a
function of the program runs, and what the summary will say. It does not have the disk image or the directory, the
files of the network, the image that was started, or the settings: they are given again, and a file that does not fit
them is refused with what differs: the size of the memory, the make of the processor, the boot program and its load
options, the keys of `--secure-boot-keys`, the boot logo, the disk, the display, the clock, whether there is a network
card, whether the machine started from the network, how and with which file of it, the files of `--network-files`, the
build where its firmware lies elsewhere. The memory, the processor, the load options, the display, the clock, the kind
of partition, the network card and the start from the network need not be given: they are then those of the state. The
directory of `--network-files` has to be given again. A disk made from a directory is another one when a file in it
was changed, and so are the files of the network, which are known by their paths, sizes and times, without what a link
among them leads to; of a disk image its time and some of its content are looked at, and of the directory beside it
nothing. A file that is cut short or damaged is refused too. A state belongs to the build that wrote it: another one
takes it only as long as the machine is the same there, and refuses it with the build's name and the part of the
machine that is new, gone or made of other things. A memory of 3 GB with a Windows in it is a file of some hundred
megabytes to a gigabyte; pages of zeros take no room.

The variables, the mode of secure boot and the record of the images that were not started are the state's. A file
given with `--variables` has the state's variables from then on, whatever a later run had put into it: whoever wants
to keep those gives a copy, or the name of a file that is not there yet.

There are moments at which a machine cannot be put away, because the firmware is in the middle of work of its own that
a function of the program is a part of: while it connects drivers to controllers (`ConnectController`) or takes them
away again, while it loads an image through a file system or a loader of the program or asks a function of the program
whether an image may be loaded, and while it tells the program of a package of strings that came or went. Nor can it
be while a digest that a program has begun with `EFI_HASH2_PROTOCOL` is not finished; one that nobody finishes is over
when the program leaves the boot services. `--save-state-at` waits for the end of any of this; a run that ends before
it says that the machine was not saved, and what it was in the middle of. And a run at a window goes by the clock of
the host: it can be put away and gone on with, but no two of them are the same. The same holds for one with somebody
at the serial port. Where that port leads is given again too, and may be another place; whether the firmware's console
is on it has to be as it was.

In the code, the parts of a state are in `uefi_state.cpp`. The members of the firmware are listed there: a new one is
an error of the compiler until it is in the list, and no state is written while one is neither in a part nor among
those that are said to belong to none. A structure whose members changed is an error of the compiler too, and so is a
service that keeps something in its function in place of the firmware. A device in a file of its own
(`uefi_device.hpp`) has `serialize` and `deserialize`, which hand what it remembers to `uefi_archive.hpp`. In front of
every value that is written there stands what its type is made of, so that a build does not take what another one has
written for what it is not. The format has a version for what that does not show, which is raised when what is in a part
gets another meaning and stays of the same type.

## What is not there

- Of the TPM: no commands for anonymous attestation and the key exchange in two phases (`TPM2_Commit`,
  `TPM2_EC_Ephemeral`, `TPM2_ZGen_2Phase`), for X.509 certificates it writes itself, for attached components and timers,
  and for an update of its own firmware. Nobody is asked whether somebody sits at the machine: there is no physical
  presence interface in the namespace, and what it would ask for is done by the firmware's protocol. `SKINIT` tells the
  TPM nothing of the image it starts.
- Of the network's protocols there are no `Arp`, `Ip4`, `Dhcp4` and `Mtftp4`, none for IPv6,
  and no TLS, without which `Http` refuses an address of `https://`. The machine has one address at a time. `Tcp4` can listen,
  and nobody of the network ever calls. `Udp4` joins no groups. `Dns4` keeps no answers and finds no name for an address, and
  `Http` sends no page in parts and is no server. A start by HTTP loads an EFI image and no image of a disk, and asks for no
  name and password. `SimpleNetwork` takes no buffers beyond its own (`Initialize`)
  and does not write the card's memory of settings (`NvData`). `PxeBaseCode` has no IPv6, no servers that are looked for
  besides the one the address came with (`Discover`), and no boot integrity services; of `Mtftp` it has what reads, by TFTP,
  and nothing that writes, lists a directory or takes a file that is sent to many at once.
- Of disks: no drive comes or goes while the machine runs, and a CD drive writes nothing, plays no music and keeps the medium
  it has. FAT is all the firmware reads: no ISO 9660, no UDF, no NTFS. The partitions inside an extended one are
  not looked for, and those a program makes have no handles before the next start. Of the files of virtual
  machines those that build on another one are not read (a snapshot), nor compressed ones, and the log of a VHDX is not
  played back.
- Of the boot manager: `OsRecovery####` and `Key####` are kept and not acted on. A reset leaves nothing of the memory, also a warm one, but the capsules a system has handed
  over.
- No capsules for the firmware itself, which has nothing they could replace: they are `EFI_UNSUPPORTED`, and there is no
  table of what could be brought up to date (`EFI_SYSTEM_RESOURCE_TABLE`). There is no table of conformance profiles either,
  which means the whole of what the specification asks for.
- Of the services: `SetWatchdogTimer` takes every code, also those the specification keeps for the firmware, as EDK II
  does. The boot services still answer a program that calls them after `ExitBootServices`, and the summary tells of
  it. A guest of a program's hypervisor that waits in `Stall` or `WaitForEvent` gets no interrupts of the machine's
  devices meanwhile.
- No set-up pages: the database of the human interface keeps packages of forms, images and fonts and hands them out
  again, but nothing shows them, and there is no protocol for the settings behind them.
- The display adapter has a picture and its mode, and nothing that draws: no 3D, no pointer of its own, no interrupt when a
  picture was shown, and pixels of 32 bits alone. It is no VGA, with none of the old ports and modes. The picture is seen as
  files, or in a window.
- No devices but the interrupt hardware, the power management registers, the keyboard controller, the PCI bus with its
  SATA controller and, if it is asked for, its network card, and the old devices of a PC: none of the chipset's other
  functions, no second serial port, no parallel port, no floppy disks and no sound. The local APIC stays on and at its
  address, whatever is written to `IA32_APIC_BASE`, and has no x2APIC mode, the I/O APIC takes the polarity of a line
  as it is written and does not act on it, and the power management registers are where they are whatever the bridge's
  configuration space is told. The old interrupt controllers know the 8086 mode alone. A transmitter that works by DMA
  and an answer of the modem to a call are not there. The keyboard has no third set of codes and no Pause key, the
  mouse no fourth and fifth button, and neither is there as a USB device. The functions of the PCI
  bus are of the conventional kind, with nothing behind the 256 bytes of their configuration space; the network card has
  neither power management nor message signalled interrupts, and no function has the table of them (MSI-X). The
  SATA controller has no port multipliers, and no states between a link that is on and one that is off; the
  disk has no passwords, runs no tests of itself, and takes TRIM as a command of its own and not in the queue. One
  processor.
- A Windows boot application (`winload.efi`, `memtest.efi`: PE subsystem 16) is started by the Windows Boot
  Manager with parameters of its own. The firmware says so and does not start it.
- Of secure boot: a signature list of RSA keys without a certificate is stored and authorizes nothing, an image's
  signature over a SHA-1 digest counts for nothing, and signatures of images are looked for in the entries of the
  certificate table alone, not nested in one another. The authentication with a counter
  (`EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS`), which the specification has given up, is `EFI_UNSUPPORTED`, and so is a
  nonce the firmware is to choose, since its random numbers can be foretold. `dbr` is kept, and no recovery is started.
  Nobody is physically present: the keys are not cleared but with a signature or with the file. A variable is signed
  with RSA alone. An image that `LoadImage` answers with `EFI_SECURITY_VIOLATION` stays with who loaded it: there is
  no `EFI_DEFERRED_IMAGE_LOAD_PROTOCOL` by which a boot manager would find it. And in setup and audit mode the time of
  a write to a database is not compared with that of the last one, although the specification waives only the
  signature there: EDK II and U-Boot do not compare it either.
- An exception the program has no handler for - nor for the general
  protection fault or the double fault that the processor makes of a missing gate - stops the run and is
  reported, a page fault with the address that no page is mapped at and the entries of the page tables on the way
  to it. A processor that is halted with its interrupts off, or with no device that will ever wake it and no
  input or window that a key could come from, also ends the run; while the firmware's tick wakes it, it does so after a
  minute of the machine in which the program has done nothing else. The tick is told of when a timer is due; it wakes a
  processor that the program has halted, and not a guest that the program's hypervisor has running, which waits for the
  machine's devices. What the firmware notices it notices at the addresses the firmware's own page tables give: a write
  that reaches a table or an image through another address of a program's tables is not seen. Once the boot
  services are left, the memory of the boot programs and of the firmware's interrupt table is the system's, and
  writes to it are no longer taken for patches; nor are writes to the table of the boot services and to the
  protocols, which are gone with them. The system table and the runtime services stay, and a function put into
  their table then is still noticed.
- After `ExitBootServices` the program runs on in the same machine. The emulated firmware and the emulated
  Windows are two separate runs: the Windows emulator plays the kernel, and here a kernel is a program that runs.
- Only the Unicorn backend was tried, and it has to be the Unicorn of this repository: the firmware learns of a
  `HLT` through a hook that Unicorn does not have upstream.

## How far Windows gets

Windows comes up in the firmware to its desktop. Its boot chain (Windows 11 26200) runs through the boot manager
and the loader, starts Windows' own hypervisor, and the kernel starts up under it, finds its boot disk, loads the
drivers of the system and starts its processes - the Windows subsystem and the graphics kernel, which has the
machine's display, `wininit.exe`, `winlogon.exe`, the service control manager and the services of the system -,
a user is logged on, and `explorer.exe` draws the desktop: the wallpaper, the icon of the recycle bin, and the
taskbar with the Start button, the search box, the notification area and the clock. That is the second start of a
Windows that lives on a partition of NTFS, and some eighty-five billion instructions; its first start, in which it
registers the packages its shell is made of, is some three hundred billion and ends with the power button. And
that desktop is used: Windows' own driver finds the machine's keyboard and mouse, the pointer goes where the mouse
is moved, a click with the right button opens the desktop's menu, and what is typed is typed - into the Run box
that Windows+R opens, and into the command prompt started from there. With `--processor amd` the same disk comes to
the same desktop, after about as many instructions: the hypervisor is `hvax64.exe` then, and the kernel its guest
under SVM with nested paging.

A restart asked for in that Windows (`shutdown /r /t 0`) is one, with `--restarts 1`: Windows ends its session and its
services, its hypervisor resets the machine through port `0xCF9`, and the machine starts again from its disk with the
variables and the clock it had. The boot manager takes the option Windows' own is in, the loader leaves the firmware a
second time, and the second Windows comes to its logo with the ring turning below it, where the run that was made of this
ended at the number of instructions it was given; its desktop was not waited for.

With `--http-boot` and the partition's directory as `--network-files`, Windows' boot manager starts from a page and gets the
rest the same way, with `Http` and `Ip4Config2`: its store, its fonts and `winload.efi`, which it starts. There it ends, with
the boot manager's error `0xc00000bb` (not supported) for `\windows\system32\config\system`. No request for that file
reaches the server, so the loader refuses before it asks. A ramdisk, from which Windows' install media start, was not tried.

What stood in the way is below, as the Intel processor met it, in the order it did; where Windows ends in a bug check,
the screen it draws for that is on the display:

- The Windows Boot Manager (`bootmgfw.efi`) starts, sets up its interrupt handlers, finds the disk it was started
  from, reads the system partition with its own FAT driver and writes its policy variables. On a partition without
  a store of boot configuration data it shows its screen for that (`File: \EFI\Microsoft\Boot\BCD`, `Status:
  0xc000000f`). With a store whose loader entry is on the boot device it maps `winload.efi` and starts it.
- The loader makes its own page tables and calls the firmware from behind them. It reads the system registry and
the code integrity policies, then the kernel, the HAL and what they import, and every boot driver the registry
names - some two hundred files - checking the signature of each, and then calls `ExitBootServices` and
`SetVirtualAddressMap` and jumps into the kernel. On the way it ends with a status for anything that is missing:
the registry (`0xc000000f` with the file's name), the policy that guards against an older Windows (`0xc0430001`),
the ACPI tables (`0xc0000225`), a module the kernel imports (`0xc000000f` without a name), a driver whose
signature is in a catalog that is not there (`0xc0000428`). - Before that hand-over the loader has its hypervisor
loader (`hvloader.dll`) look at the machine, and reads `hvix64.exe` when the machine is one the hypervisor can
have. What the loader wants is what a PC with virtualization switched on has: VMX with, among the rest,
non-maskable interrupts as exits, virtual NMIs, the shadow of the task priority and exits for the descriptor
tables; the features in CPUID that every such processor has, the virtual-8086 mode extensions among them; memory
type range registers that are on; and the power management registers of ACPI's fixed hardware in the fixed table.
Behind the hand-over it launches the hypervisor, whether or not the store of boot configuration data asks for one.
`hvix64` sets the processor up for itself, measures the APIC's timer against the power management timer - the
event timer alone is no clock it takes -, looks at VMX again, where a processor with MPX has to load and clear the
bounds configuration register on the way into a guest and out of it and one with RDRAND to have that as an exit,
enters VMX operation, and comes back into the loader, which is its guest from there on.
- The kernel (`ntkrnlmp`) starts as the hypervisor's guest. Its HAL finds the local APIC, the I/O APIC, the event
  timer and the power management registers in the ACPI tables, reads the power management timer, and takes the date
  from the real-time clock, by its registers and with the century from the place the fixed table names; the old
  interrupt controllers the hypervisor has set up and masked before. The memory manager starts and takes page faults
  by the thousand; the first system thread runs the second phase of the start-up (`Phase1Initialization`), which
  reaches the I/O manager and the start of the boot drivers (`IopInitializeBootDrivers`). The hypervisor's own timer
  interrupt takes the processor out of the guest again and again.
- The boot drivers find the machine. `acpi.sys` reads the namespace, in which `serial.sys` finds the serial port that
  it sets up later, `pci.sys` scans the bus - through the hypervisor, which keeps the two ports of the configuration
  space to itself and does the reading (`hvix64+0x25c6e0 read 0x29228086 from register 0x0 of the configuration of the
  SATA controller`) -, and `storahci.sys` takes the controller: it resets it, starts its ports, asks the disk who it
  is (IDENTIFY DEVICE, and SECURITY FREEZE LOCK, which the disk does not have) and reads with queued commands, each
  ended by the controller's interrupt. The kernel's own FAT driver mounts the partition - it reads `\`, `\windows`,
  `\windows\system32` and its `drivers` through the controller and marks the volume as in use in its boot sector - and
  the boot device is there: a machine without a disk had waited for it, and ended in `INACCESSIBLE_BOOT_DEVICE`
  (0x7B).
- From there on the kernel is stopped by what the partition lacks, not by the machine. With the partition as it
  was, it looks for the system's DLLs (`PsLocateSystemDlls`) and ends in `PROCESS1_INITIALIZATION_FAILED` (0x6B)
  with `0xC0000034`: there is no `ntdll.dll`. With `ntdll.dll` there it maps that and goes on to the drivers that
  start with the system (`IopInitializeSystemDrivers`). Their signatures are in catalogs, which the kernel's code
  integrity reads from `\windows\system32\CatRoot` through the controller; a driver the system cannot do without
  whose catalog is not there ends the start-up in `CRITICAL_SERVICE_FAILED` (0x5A) with `0xC0000428` - for
  `\FileSystem\FileCrypt` (`filecrypt.sys`) on a partition without catalogs, and with the catalogs of
  `cdrom.sys` and `filecrypt.sys` some twenty drivers later for `\Driver\npsvctrig`.
- With the catalogs that list the partition's drivers under `CatRoot`, the drivers of the system load - some
  thirty of them, each read through the controller, and those whose signature is in a catalog held against it -
  and the kernel starts the first process, the session manager (`smss.exe`, with `ntdll.dll` mapped into it). That
  process runs in user mode and makes system calls: the processor's own `SYSCALL`, into the kernel that has named
  itself in the processor's registers. The session manager asks for the registry, and the kernel, which has the
  `SYSTEM` hive from the loader, looks for the other hives in `\windows\system32\config`. Without them it ends
  in `BAD_SYSTEM_CONFIG_INFO` (0x74) with `0xC0000034`, from `CmpLoadHiveThread`.
- With the hives of an installed Windows there, the kernel loads and checks them, and the session manager goes
  on: it makes the sections of the known DLLs, runs `autochk.exe`, which ends with 0, reads the store of boot
  configuration data, sets up the crash dump (a second `storahci.sys` with `Diskdump.sys`) and has the kernel
  load the window manager. A `SOFTWARE` hive of 200 MB that was last reorganized more than a week ago is copied
  and written back whole first, which is a long part of the run: the copy on the partition was marked as
  reorganized that day. `win32kbase.sys` loads `win32kbase_rs.sys` by itself, and where that file is missing the start-up
  ends in `WIN32K_CRITICAL_FAILURE` (0x164, 0x3E).
- With the window manager started, the session manager starts the Windows subsystem: `csrss.exe` with
  `csrsrv.dll`, `basesrv.dll`, `winsrv.dll` and `winsrvext.dll`. Where `winsrv.dll` cannot initialize for want of
  what it needs - fonts, tables for sorting, language resources -, the kernel ends in
  `FATAL_UNHANDLED_HARD_ERROR` (0x4C) with `0xC0000142`. With all of `System32`, the fonts and the sorting tables
  there, the subsystem's start-up comes to the graphics kernel: `dxgkrnl.sys`, called from `win32kbase` on the
  subsystem's thread, waits without a time limit for an event of its own (`KeWaitForSingleObject` from
  `dxgkrnl+0x19eb82`, with no timeout), and no display driver is loaded. From there on the system is idle - the
  hypervisor's idle loop, the kernel's timers, and the disk's driver asking the disk how it is (SMART, READ LOG
  EXT, which the disk did not have then) - until the run's instructions are used up. No bug check comes. What the
  graphics kernel waits for is the driver of the device `ROOT\BasicDisplay` that the registry names:
  `BasicDisplay.sys`, and with it `BasicRender.sys`, under `System32\DriverStore\FileRepository`, where the
  partition had nothing. It is not the display it waits for: with the two drivers there, the wait ended on a
  machine that had no display yet.
- With the drivers of the driver store there, the graphics kernel goes on (`dxgmms2.sys`, `cdd.dll`) and the
  session manager starts `wininit.exe` and `winlogon.exe`. The boot manager and the loader have taken the
  firmware's graphics output before that (`bootmgfw.efi+0x5b28c has the graphics output`), called none of its
  functions - the display is in the mode they want - and handed the frame buffer on to the kernel.
  `winlogon.exe` then came to an `IRETQ` in ring 3, by which `ntdll.dll` goes on in a context, and the engine
  read the frame the instruction takes from the stack as the supervisor would: a page fault with the error code
  1, which the kernel looked at, found nothing wrong with and returned from, sixteen million times at the one
  instruction. That was the engine's error and is mended; "What the firmware notices" says how it showed.
- `wininit.exe` then loads its extension and the keyboard layout and starts `services.exe`. On the partition as
  it was, that start fails in the side-by-side step of the Windows subsystem: `csrss.exe` loads `sxs.dll` for
  the new process, and the process is ended with `0xC0150002` (`STATUS_SXS_CANT_GEN_ACTCTX`). `wininit.exe`
  ends itself with the error 14001, and as it is a critical process the kernel ends in `CRITICAL_PROCESS_DIED`
  (0xEF), from `PspCatchCriticalBreak` under `NtTerminateProcess`. Windows draws its screen for that onto the
  machine's display, through the frame buffer the loader handed on - `Your device ran into a problem and needs
  to restart`, `100% complete`, `Stop Code: CRITICAL_PROCESS_DIED (0xEF)` - and `--dump-screen` has it.
- What failed there is the partition's: every program depends on the assembly
  `Microsoft.Windows.SystemCompatible` and through it on others, each in the version the registry names as its
  winner (`SideBySide\Winners` in the `SOFTWARE` hive), by a manifest under `\Windows\WinSxS\Manifests`. The
  partition had no such directory; and as its registry and its files are of two installations, the registry's
  winners are versions the files' store does not have (`1.0.26100.32860` of
  `Microsoft.Windows.IsolationAutomation`, where the store has `1.0.26100.5074`). With the manifests there and
  the winners of the scratch registry set to the versions that have one, `services.exe` starts, and after it
  `lsass.exe`, `fontdrvhost.exe`, `svchost.exe` with the services for Plug and Play and for power, and
  `upfc.exe`; the service control manager loads the drivers that start with the system's services (`http.sys`,
  `mrxsmb.sys`, `srv2.sys` and others), and the fonts are read. At some fifty-five billion instructions the
  system goes idle, without a bug check and with nothing drawn on the display: neither `LogonUI.exe` nor
  `dwm.exe` was started.
- That idle system has not crashed and has not hung: every one of its threads waits, and its memory
  (`--dump-memory`) says what for. `winlogon.exe` waits for the event `TermSrvReadyEvent`, which a service
  would set. Of the services, those that share the first `svchost.exe` run - `DcomLaunch`, `PlugPlay`, `Power`.
  `RpcEptMapper` is stopped with the error 5, and everything that depends on it, which is nearly everything, with
  1068; and a service host that is started all the same (`svchost.exe -k netsvcs`) ends with the status 1 half
  a second later, because COM's security cannot be set up without the RPC service (`CoInitializeSecurity`, then
  `ExitProcess(1)`). So nothing sets the event, and the system has nothing left to do.
  The error 5 is the kernel's: `NtCreateUserProcess` of `svchost.exe -k RPCSS -p` returns
  `STATUS_ACCESS_DENIED`, in the stage in which the image file is opened - found by ending the run at the first
  system call that returns that status once the first services run (`--watch-if`, `--stop-at-watch`). The first
  service host runs as the system; `RpcEptMapper` runs as `NT AUTHORITY\NetworkService`, and the file it is to
  be started from lies on an EFI system partition, which Windows keeps to the system and to the administrators.
  It is the machine's disk that is in the way, whose one partition is both: a Windows lives on a partition of
  basic data.
- With `--data-partition` the partition is one, and the RPC service starts, and after it the services of the
  system, each in the `svchost.exe` of its group and under its account - user profiles, group policy, remote
  desktop, the firewall and the network's among them -, with `dllhost.exe` and `upfc.exe`: some thirty-five
  processes after a minute and a half of the machine's time. `dwm.exe` is started too, and `WerFault.exe`
  after it, and `dwm.exe` is gone again; `winlogon.exe` ends with the status 0 twenty seconds after it started;
  `LogonUI.exe` is never started, and the display stays black. Both were for what the partition did not have and
  the registry said. `dwm.exe` raised an error of its own, "not found", from the start of its desktop manager: the
  partition had no themes (`\Windows\Resources`), and with them it stays. And `winlogon.exe` ran as it does in a
  deployment: the hive was another machine's, the running system marks that (`SYSTEM\Setup\Respecialize`) and
  runs the command the hive has for it, which was not on the partition, and restarts when that fails - unless
  the value `RespecializeOptional` says the command may fail.
- Past that a user is logged on, where the hive logs one on by itself: `LogonUI.exe` draws "Applying computer
  settings", then the wallpaper and the user's picture, and `userinit.exe` starts `explorer.exe`, on a partition
  that has it and the files of the desktop - the themes, the wallpapers, the cursors, `SystemResources`,
  `SystemApps`. Two things of the hive showed on the way: a dialog about a temporary paging file, for a paging
  file on a drive `D:` that the machine has not; and the engine of Windows Update, which fails fast and takes the
  service host with it that it shares with the user's session on a machine of 3 GiB - its services are disabled
  in the hive since.
- On FAT32 the desktop does not come. `explorer.exe` ends itself twenty seconds after its start - a fail fast
  from where it makes the taskbar, which it asks the registered packages for: Windows 11's taskbar is an extension
  that the package `MicrosoftWindows.Client.Core` of `\Windows\SystemApps` brings, and no package is registered.
  The service that registers them at a first logon runs - once the hive's list of the built-in packages is the
  one of the files that are there -, and it writes into its log why it fails: `error 0x80070001: Cannot register
  the MicrosoftWindows.Client.Core ... package because the following error was encountered while registering the
  windows.appExecutionAlias extension: Incorrect function.` An execution alias is a reparse point, and FAT has
  none. Found by ending the run where a program fails fast (`--watch` on the kernel's exception dispatcher with
  `--watch-if` on the exception record), and by the names of the files a program asks for (`--watch-text`).
- With `--ntfs` the packages are registered: twenty-two of them in a hundred billion instructions after the
  logon, each for the system and for the user. The `explorer.exe` of that first logon still ends itself, once - it
  asks for the taskbar before the registration is through, which is how a real Windows 11 fails whose packages are
  registered late - and is not started again; the screen stays dark. So the first start is ended by the power
  button (`--power-button`): Windows draws `Notifying services that Windows is shutting down`, shuts itself down
  and switches the machine off (`The program switched the machine off`), and the disk is written out
  (`--dump-disk`).
- The second start, from that disk (`--disk`), is a Windows that is set up: the logon after thirty-two billion
  instructions, the user's session after forty, the wallpaper and the recycle bin's icon from fifty-six, and from
  eighty-four the taskbar - Start button, search box, task view, the icons of the network and the sound, the
  clock with the machine's date. (On a machine without the keyboard and the mouse, as it was before, the taskbar
  was there from seventy-six.)
- The keyboard and the mouse need nothing done for them. When the kernel configures the devices the namespace
  names, its driver database in the `SYSTEM` hive knows the keyboard of a PC and the PS/2 mouse by their
  identifiers, and `i8042prt.sys` takes the keyboard controller: it resets the keyboard, resets the mouse, asks it
  for its wheel with the three rates, and has it report. A pointer is on the desktop then, in the middle of the
  screen. The run was given inputs (`--input`), and the pictures of the display show what became of them: the
  mouse moved 40 counts to the right and 30 down, and the pointer went that way, a little less far, as Windows
  has it for a slow hand; a click with the right button opened the desktop's menu at the pointer - View, Sort by,
  Refresh, New, Display settings, Personalize, Show more options -, and Esc closed it; Windows+R opened the Run
  box, `cmd` and Enter in it started a command prompt, and `ver` and Enter in that printed the version of
  Windows.
- The Windows key opens the Start menu: pressed after ninety-four billion instructions, it had the menu on the display two
  billion later, with the search box, `Settings` among what is pinned and under `All`, the account and the power button. It
  had stayed closed before, and what kept it closed was the partition, one thing behind the other; each showed in the
  memory of the run, or in the dumps the programs that failed had written to their disk. The `SYSTEM` hive, older than the
  files, lacked 31 names of Windows' notification facility (`Control\Notifications`), and the part of the shell that
  waits for the key asks for one of them and gives up. `ahcache.sys` builds its table out of `apppatch\sysmain.sdb` once,
  and refuses every start of a packaged program where that failed: the database was not there, and the `SOFTWARE` hive
  led on to a merged one of another installation (`AppCompatFlags\SdbUpdates`). The menu's program and the search's want
  `System32\ShellExperiences` and `System32\WinMetadata`. And the volume let everyone read its files, which
  is not enough for a program in an app container, as the search is one: the packages have to be named themselves. The
  descriptors of the volume that `--ntfs` makes name them (`S-1-15-2-1` and `S-1-15-2-2`).
- A bug check ends as it does on a PC under Windows' hypervisor. A non-maskable interrupt comes; the interrupt
  table is one of 32 vectors by then, in which the kernel's debug print (`INT 0x2D`) is a general protection fault
  (`exception 13 at ... with the error code 0x16a (the gate of vector 0x2d, in an interrupt table of 512 bytes)`);
  and the hypervisor resets the machine through the reset register the fixed table names, which ends the run (`The
  program reset the machine at hvix64+0x224178`).
- Without the interrupt hardware the kernel stopped itself in the HAL's start-up: `HalpInitializeInterrupts`
  calls `KeBugCheckEx` with `HAL_INITIALIZATION_FAILED` (0x5C) when the ACPI tables name no interrupt controller.

So a bootkit is seen while the boot manager and the loader run, through the hand-over, and while the hypervisor,
the kernel and the system above them run; what it does there is on the log as far as it calls no service - the
firmware's services are gone by then - through the registers of the devices it touches, the ports, the model
specific registers, the interrupts and the exceptions. The kernel's own data is not looked at, nor what the
hypervisor keeps of its guest.

The partition this was tried with is not part of Arctic: a directory with the boot manager, a store made as below, the
`SYSTEM` hive of an installed Windows under `\windows\system32\config`, and from a Windows 11 of the same build
`winload.efi`, the kernel with what it imports, the files of `System32\CodeIntegrity` with its active policies, the
code pages, and `System32\drivers`; and for the hypervisor `hvloader.dll`, `hvix64.exe` (`hvax64.exe` for the AMD
processor), `kdstub.dll` and what else the loader reads with them. The hive and the files were not of one
installation, which the loader takes as long as the hive names no driver it cannot do without. For the steps behind
the boot disk the partition got, one after the other, `ntdll.dll` and `smss.exe`; under `System32\CatRoot` the
catalogs of that Windows that list its drivers; the other hives of the installation the `SYSTEM` hive is from; all the
files of `System32`, the fonts and the sorting tables of that Windows, with the catalogs that list them; the drivers
the `SYSTEM` hive names under `System32\DriverStore\FileRepository`; and the manifests of that Windows' side-by-side
store, with the winners in a copy of the `SOFTWARE` hive set to them - 40,000 files and 3.9 GiB in the end, on a
machine of 3 GiB (`--memory 3072`). A run to where the services are up is some sixty-five billion instructions and
four minutes.

For the desktop it got more: the files of `\Windows` itself, `explorer.exe` among them, with its themes,
wallpapers and cursors, `SystemResources`, `ShellExperiences`, `ShellComponents`, `SystemApps` and
`ImmersiveControlPanel`, and the profile of the default user; in the `SOFTWARE` hive the classes, the classes of
the Windows Runtime and the list of the built-in packages (`Appx\AppxAllUserStore\InboxApplications`) of the
Windows the files are of, for the hive was an older one's; and in the `SYSTEM` hive `RespecializeOptional`, the
paging file on `C:` and the services of Windows Update disabled - 54,000 files and 6.3 GiB. The two starts were:

```
arctic.exe --esp <partition> --ntfs --disk-free 6144 --memory 3072 --clock 1797500000
           --power-button 280000000000 --dump-disk first.disk <partition>\EFI\Microsoft\Boot\bootmgfw.efi
arctic.exe --esp <partition> --data-partition --memory 3072 --clock 1797507200 --disk first.disk
           --max-instructions 90000000000 --dump-screen desktop.bmp <partition>\EFI\Microsoft\Boot\bootmgfw.efi
```

On a PC that did other things besides, the first took twenty-two minutes, and the second six to the taskbar. The clock
of the second is later than the first one's, as a second start's is. The second start with the inputs was the same with
these behind `--max-instructions 152000000000 --screen-every 2000000000`:

```
--input "90000000000 move 40 30" --input "92000000000 click right" --input "96000000000 key esc"
--input "112000000000 key win+r" --input "120000000000 type cmd" --input "124000000000 key enter"
--input "136000000000 type ver" --input "138000000000 key enter"
```

And with `--window` in place of the inputs and of the limit, the desktop is in a window, with the host's keyboard
and mouse for the machine's. A number of instructions is a measure of the run and not of the processor's work: a
stretch in which the processor stands halted counts in full, so an idle desktop goes through its billions fast.

What the system does in such a run was read from its memory with scripts that are not part of Arctic either:
they find the kernel's page tables by the entry that leads to itself, take the layouts of the kernel's structures
from its symbol file, and walk the processes and their threads - the state of each, what it waits for and until
when, the system call it is in, and the return addresses on its kernel and its user stack, named by the kernel's
symbols and by what the system's DLLs export.

## How far Linux gets

The installation medium of a distribution starts as it is, by its ISO file, and comes up to the program it is there for:

```
arctic.exe --memory 3072 --max-instructions 80000000000 --dump-screen linux.bmp <file>.iso
```

It was a medium of an Arch Linux derivative with a kernel 7.3.3, made for sticks and for CDs. The firmware finds the EFI system
partition by the medium's boot record and starts the loader on it (systemd-boot), which reads the kernel and 220 MiB of its
first file system through the firmware's file protocol and starts the kernel by its EFI stub. The kernel leaves the boot
services, takes the machine's time from the event timer and the power management timer, its interrupts from the I/O APIC,
finds the disk on the SATA controller and the display by the firmware's frame buffer, and calls the runtime services for the
variables. Behind it the medium's own system comes up from the 7 GB of compressed files on the disk: systemd, the logon of
`root` on the console after some 47 billion instructions, and after 61 billion the graphical installer, with the pointer of
its mouse; at 75 billion it waits for the first key. That is under five minutes on a PC that did other things besides.

Without the medium's disk behind it, from a directory with the loader, the kernel and the first file system alone, the start
ends in the shell of that first file system within ten billion instructions, and takes what is typed (`--input`).

The kernel's own messages come out of the serial port (`--serial <file>`, for the medium names it as a console), and a
shell answers there (`--serial pipe:<name>`). It reaches the configuration space of the PCI bus in memory, gets the
interrupts of the SATA controller as messages, and its own driver takes the display adapter. With `--network-card` the
played network gives it an address, names and the answers to its pings, and `poweroff` switches the machine off. What
it complains of are two things the machine does not have: TDX, and the ports of the chipset's bridge that are for
general use.

With `--tpm` its driver takes the chip, and systemd finds all that it asks for of a TPM (`systemd-analyze has-tpm2`). The
PCRs that Linux reads are the ones its copy of the firmware's log gives. Behind the firmware's own events, systemd-boot has
measured the kernel's command line into PCR 12, and the kernel's EFI stub the same line and the first file system into
PCR 9. A secret that `systemd-creds` seals to the PCRs 0, 4 and 7 is opened again.

With the same file as the CD in the CD drive (`--cdrom <file>`) the kernel starts as well, but the medium's own system
does not find its files there: it fails to attach the drive as a loop device, and goes no further.

## A store of boot configuration data without admin rights

The boot manager wants `\EFI\Microsoft\Boot\BCD`, a registry hive, on the system partition. `bcdedit` writes one
and needs elevation even for a file. `src/tools/bcd_tool.py` reads a store (`dump`) and writes a copy whose loader
entries are on the device the boot manager was started from (`boot`), which is what the firmware's one partition
can serve: the store of Windows' install media (`C:\Windows\Boot\DVD\EFI\BCD`) names
`\windows\system32\boot\winload.efi` on a ramdisk, and its copy names the same path on the system partition.
`set` writes a copy with other bytes in an element: `set <store> <output> 26000022 00` turns off the Windows PE
mode of that entry, in which the loader takes along drivers of the install media that an installed Windows signs
by catalog.

## Trying it

`src/samples/efi-samples` has EFI images built with the regular MSVC toolchain, without the C runtime:

- `efi-test-app.efi` asks the firmware for what the specification says a boot program gets and prints `PASS` or
  `FAIL` for each of its answers.
- `efi-test-child.efi` is the image the others load.
- Each `efi-test-<subject>.efi` of `checks/` asks about one subject: the services, the images and their paths, the
  console, the files, the runtime services, the boot options, the devices, the processor, secure boot, and what a
  program must not be able to do. Four of them are about the machine's old devices and its interrupts, each held to
  its data sheet and to the other clocks of the machine: `efi-test-clock`, `-legacy`, `-serial` and `-interrupts`.
  Four are hypervisors for an AMD processor, `efi-test-svm.efi`, `-events`, `-memory` and `-avic`: what `VMRUN`
  refuses, every intercept, every event and whatever breaks its delivery off, nested paging, the time, and the virtual
  interrupt controller, 80 answers against the manual. On an Intel processor there is one: SVM is not there.
- `efi-hook-sample.efi` does, harmlessly, what a boot program does to take hold of the next one: it replaces
  `LoadImage` and `ExitBootServices` with functions of its own that count their calls and pass them on, loads the
  child and writes into its code section before starting it, allocates runtime memory, writes a variable and
  leaves the boot services.

`efi-test-app.efi` also holds the disk to itself: the partition table with its CRC32s, the partition where the
table says it is, and a file read through the allocation table of the FAT32 volume against the same file read
through the file protocol; and the processor: paging on, an address mapped to itself, a page reached through
tables of the program's own, the time stamp counter against `Stall`; and the machine: the memory map of a PC,
memory that is there without having been allocated, the ACPI tables from the root pointer down with their
checksums and the kinds of memory they lie in, and its own processor in the APIC table under the number CPUID
gives it; and the interrupt hardware: the local APIC enabled at its address under the processor's number and the
I/O APIC with its version, a breakpoint that goes to a handler of the program's own and comes back, a page fault
whose handler gets the address and the error code and puts the missing page in so that the write goes through, the
APIC's timer counting down and interrupting once, the event timer counting the millisecond `Stall` takes, and the
event timer interrupting through the line of the I/O APIC it was given, an interrupt the processor sends itself,
and the task priority holding one back; and what came to the machine later, each against something that is not
itself: the power management registers and their timer, the reset register, `SYSCALL` off and on, a vector
without a gate, a copy of the image where nobody allocated memory, the PCI bus and its SATA controller against
the firmware's own disk, the display's protocol against its frame buffer, the keyboard controller with what it,
the keyboard and the mouse answer and with a byte of either interrupting on its line, and code in ring 3 - there
and back through a gate onto the stack the task state segment names, and with an `IRETQ` of its own while
supervisor mode access prevention is on. That makes 123 answers on either processor. The program is a small
hypervisor as well, and holds the processor's virtualization to its manual. On the AMD processor seven more
answers are about SVM: the enable bit, a guest whose `CPUID` comes out with the address behind it and that goes on
with the hypervisor's answer to its `VMMCALL`, an intercepted exception, a nested page fault that is repaired, an
`OUT` of the guest's kernel to a port of the hypervisor's map, and the timer's interrupt taking the processor out
of a guest that spins. On the Intel processor 30 more are about VMX: `VMXON` on a processor whose firmware has
allowed it; a control structure that keeps what is written to it and refuses a field it does not have; a guest
entered with `VMLAUNCH` whose `CPUID` comes out with the length of the instruction; the guest going on after
`VMRESUME` with the hypervisor's answer to its `VMCALL`; an exception from the exception bitmap; a violation of
the extended page tables that is repaired; a register loaded for the guest, stored when it is left and loaded
again for the hypervisor; a write of CR3, an `OUT`, an `RDMSR` and a `HLT` of the guest's kernel coming out one
after the other, each with what it was and its length; the timer's interrupt taking the processor out of a guest
that spins with interrupts off; the same with the interrupt acknowledged on the way out; an interrupt the
hypervisor hands the guest with the entry, which the guest's handler gets; an `INT n` of the guest whose delivery
faults, which comes out with the interrupt that was on its way and reaches the guest's handler when it is handed in
again; a non-maskable interrupt going to the guest's handler, coming out where the hypervisor asked for it, and
as a virtual one with its window; the shadow of the task priority; the exits for the descriptor tables and for
`RDRAND`; the bounds configuration register, loaded and saved; the accessed and dirty flags of the extended page
tables after a read and after a write; another root of those tables taken with `VMFUNC`, and a number the list does
not have coming out; the preemption timer at zero, counting down under a guest that spins, and kept by an exit for
something else; a shadow of the control structure that the guest reads and writes, with a field kept back coming
out; the monitor trap flag; a guest in real mode that computes in 16 bits and takes itself into protected mode; the
task priority in the page named for the APIC, with another register of the page coming out; the same priority as a
register of the x2APIC; a virtual interrupt the processor delivers at the entry, which the guest's handler ends in
the virtual APIC; the APIC's registers in the page of the virtual APIC, with an interrupt the guest sends itself,
its end and the write of a register coming out; and the notification of posted interrupts, which the processor
takes without leaving the guest. That makes 130 answers on the AMD processor and 153 on the Intel processor.

The programs `efi-test-vmx-<subject>.efi` go through the manual's chapters on VMX point by point, each with small
guests whose exits are compared with what the manual says: `entry` every check of an entry, one wrong value at a time;
`exits` what an exit says and what it saves and loads; `waiting` the activity states, the windows, the monitor trap
flag and the order of what comes between two instructions; `memory` the extended page tables, page-modification
logging, the virtualization exception and the page of the APIC; `instructions` what the hypervisor's own instructions
refuse, the capability registers, the time stamp counter and its timer; and `modes` guests in ring 3, in compatibility
mode, in real mode, in virtual-8086 mode and in protected mode. `efi-test-instructions.efi` holds what came to the
processor with them, in and out of a guest: process context identifiers, the compacted extended states, debug
registers that are guarded, the trap flag that asks for branches, the operands of 32-bit code, and the leaves behind
the last of `CPUID`. On the AMD processor, which has no VMX, those of VMX ask nothing and pass.

`uefi-emulator-test` runs them: the first must pass every check with nothing noticed but the two images it loads,
the one block it writes and the five interrupt vectors it takes, and for the second the firmware must have
noticed each of the seven things, in the order they were done. One test runs the first program on either processor
and expects its 153 and its 130 answers. More tests hold the firmware to what it says of a run: the entry points
of the two copies of the child are watched and must be come to once each, in the order the copies are started; the
sector of the disk that begins as a file of the host does must be that file's, the root directory's sector the
root's, and the sectors in front of the partition and of its file system nobody's; and the display must show 1024
by 768 pixels that are black but for a line of text after a program that writes one, and after the test program, in the
mode that one set, the 1200 pixels of the rectangle it filled through the firmware and the one pixel it wrote into the
frame buffer.
Three more are about what a run can be asked: the machine's memory, read at the address an image was loaded at,
begins as the image's file does, has every bit set where a PC has no memory, and ends where the machine's does; a
watched place ends the run the first time the processor comes to it, or - at the entry point of an image, where
RCX is the image's handle - the first time a register has the value asked for, and not at all where it never
has; and the partition table says basic data where that was asked for, with the image started from the
partition as before.

Five more came with taking a Windows to its desktop. Whoever runs the firmware is told how far the run is every so
many instructions. A watched place is silent unless every one of its conditions holds: a register that has a value,
a register that has any other, the eight bytes at a register plus an offset. A disk read out to a file and served
again from the file is the same disk sector for sector, with the directory it was made from gone, and a file that
is no such disk is refused. The power button, pressed before the test program looks, is the one event of the power
management registers that it finds. And an NTFS partition, which is one of basic data, gives up every file of a
directory - one in the root, an empty one, one of three clusters two directories down, and six hundred in one
directory, whose index is a tree of blocks over blocks - to a reader that goes down the indexes by the order of
the names as a file system does, in whatever case a name is asked for, and that finds none of the names that are
not there.

`efi-test-pci-bus.efi` holds the configuration space in memory against the one behind the ports, function by function;
turns the SATA controller off and on by its power management; resets, slows down and turns off its link; and counts the
messages it sends: one for what is new, none for what it has told already, another when a system says that all is done and
something is left, and none, but the level of its pin, once messages are off.

`efi-test-sata.efi` gives the disk behind the controller commands of its own: eight of the queue at a time, which are with the
disk together and end one by one; one that fails, with all that are in the queue, and is found in the log; data for a region of
memory that is too small, or is none; and a byte written to a register whose other bytes have something to tell. It sets the
disk to something else, asks it for its health, gives sectors back that read as zeros then, sends it to sleep, and finds that
nobody answers on a port without a disk.

`efi-test-drives.efi` wants three more drives: a disk with a boot record, an empty one, and a CD. It finds them and their
partitions by their device paths, reads the CD in blocks of 2048 bytes, writes to the empty disk by the firmware and by the
controller, and gives the CD drive its packets - what it is, what is in it, blocks that are there and blocks that are not -, with
the tray locked, open and closed again. `efi-test-install.efi`, on a further disk as well, makes a file there, loads itself from
there, and copies the disk onto an empty one with an option that names the copy's partition; the machine starts from the copy, and
from its own disk again when the copy has lost its table. `efi-test-files.efi`, started from a CD, finds its file there and nothing it can change.

`efi-test-adapter.efi` holds the display adapter's registers against the graphics output, moves its memory and turns it off
with a picture in it, and leaves a mode of its own behind, which has to be the run's last picture.

`efi-test-power.efi` asks for the power management: the turn of the timer's highest bit is an event that only a written 1
takes back, it wakes a halted processor with the interrupt the tables name, and as a level that comes again until it is
taken back. With a load option it brings its machine to an end, each in another way, and the test looks at what end the
run had: switched off by the type of sleep `\_S5` names, by `ResetSystem`, or after the power button had woken the halted
machine; put to sleep by another type; and reset, softly or hard, through the chipset's register, the keyboard
controller's command and its output port, after each of which the machine starts again.

Four more came with the keyboard and the mouse. Started with the load option `input`, the test program waits, its
processor halted, for what is done at them, and the run's settings do it: two keys together, which come as their
codes of the second set, pressed in their order and let go in the other; a key of the extended kind through the
controller's translation; a key that stays down, whose repeats the power management timer times; the mouse moved
and clicked, and its wheel turned; and a text and a cursor key, read from the firmware's console - six more
answers, of which exactly the one about the two keys is another when another key is pressed. The same is done
from the host, through the calls a window makes, each time the machine waits for it. The host is called at least
every so many instructions where it asks for that. And an input is read as a command line has it, and refused
for a key or a button the machine does not have, and for too little or too much behind it.

Secure boot is tested with keys, certificates, signatures and images the tests make while they run, and with
`efi-test-secure-boot.efi`, which does what a test has written for it to a file on the partition: writes of
variables, images to load and to start, signatures to verify, each with the status it has to end with. The writes
go through the four modes, with every key where it may sign and where it may not, with times that are too old, and
with a name, attributes, a time or a value that is not what was signed. The images are signed over certificates
between and without them, more than once, by strangers and by the revoked, with time stamps of either kind on either
side of a revocation, and with certificate tables bent in nine ways. A run that ends hands its variables to the next:
keys that were enrolled, keys that were deleted, and audit mode.
The digests of two images are those Windows computes for the same files, and OpenSSL and Windows took the
signatures the tests make for good. By hand, the firmware was also given what was signed by others: the update files
of a Windows 11 for `db` and `dbx` are accepted with the certificates of Microsoft's key exchange keys enrolled, and
not with one byte changed or without the append they were signed for; and Windows' boot manager is authorized by the
certificate it is signed under, and refused once the update that revokes that certificate is applied.

The disks of other machines are made in the tests, by the specifications of their tables: a boot record, a GUID
partition table whole and with its first copy damaged, and a CD with and without a boot record, each with a volume of
FAT12 or FAT16 behind other data. From each the machine starts `efi-test-disk.efi`, which reads the table with a reader
of its own and holds the paths, the descriptions and the sectors of all partitions to it, and `efi-test-files.efi`,
which makes, grows, renames and deletes files and finds them again by the clusters of the volume; and the file with the
image is byte for byte what it was. The files of virtual machines are made there by their specifications too, with the
blocks of the disk in the file from the last to the first, and leave the same disk behind as the plain image. Files
that Windows wrote (`CreateVirtualDisk`; VHD and VHDX, fixed and growing, 100 MiB and 9 GiB with data on both sides of
the fourth and the eighth) were read back sector for sector. For VMDK, VDI and QCOW2 there was no file of VMware,
VirtualBox or QEMU at hand: ones made by the specifications, of 100 MiB, are the same disk to 7-Zip as to the machine.

The disk was also held to readers not written here: 7-Zip reads the partition table and the FAT32 volume of a
dumped disk and extracts its files, long names and all, byte for byte as they are on the host, and the Windows
Boot Manager finds and reads the volume; and of an NTFS volume 7-Zip lists and extracts every file the same,
while the Windows Boot Manager and the loader find their files in it down the indexes of its directories, and
the NTFS driver of the Windows kernel mounts it and writes to it. And Windows' own check of a disk, run by a
Windows at its start over a volume of 54,190 files in 2,288 directories as it was made here, says of it:
`Windows has scanned the file system and found no problems.`
