# Kernel Drivers

Arctic can load Windows kernel drivers (`.sys`) into an emulated process, so user-mode code can open their devices and
send them requests. There is no real kernel behind them. The kernel is emulated at a high level, in the way
[Speakeasy](https://github.com/mandiant/speakeasy) (MIT, see `src/emulators/windows-emulator/kernel/SPEAKEASY_LICENSE.txt`) does
it: the exports of `ntoskrnl.exe` and `hal.dll` are implemented in C++, and the driver's own code runs on the CPU, in
ring 0, in the kernel half of the address space.

## Loading and unloading a driver

From the analyzer, pass the driver next to the program that talks to it. `--driver` can be repeated:

```bash
arctic.exe -e C:\root --driver C:\drivers\example.sys C:\client.exe
```

From Python, pass `drivers`:

```python
emu = arctic.windows.create_application(r"C:\client.exe", emulation_root=root, drivers=[r"C:\drivers\example.sys"])
```

From C++, call `win_emu.drivers.add_driver(path)` before the emulation starts.

These paths are host paths. The drivers are mapped when the process is set up. Their `DriverEntry` runs at the
process's first system call after ntdll has set up the process heap. That system call then runs normally. The registry
path a driver receives is `\Registry\Machine\System\CurrentControlSet\Services\<file name without extension>`.

A guest program can also load a driver itself with `NtLoadDriver`, as a service installer would. It creates the
service key, sets `ImagePath`, and calls `NtLoadDriver` with the key's name. `ImagePath` can be `\??\C:\...`,
`\SystemRoot\...` or relative to the Windows directory, and it names a file in the guest file system (an emulation root
file or a `--mount`). `DriverEntry` runs inside the call, and its status is the call's result. A second load of the
same service returns `STATUS_IMAGE_ALREADY_LOADED`. No privilege is checked.

The kernel records the image under the path its service names, in the object namespace:
`\??\C:\Vendor\example.sys` stays what it is, a path relative to the Windows directory becomes
`\SystemRoot\System32\drivers\example.sys`, and that is also what a driver given with `--driver` gets. It is the
`FullDllName` of the driver's entry in the list of loaded modules, where a driver reads where it was installed.

`NtUnloadDriver` with the same key unloads it, however it was loaded: the driver's unload routine runs inside the
call, then the image is unmapped and leaves the list of modules. What the driver left behind - a device, a symbolic
link, a notification routine - goes with it. A driver without an unload routine fails the call with
`STATUS_INVALID_DEVICE_REQUEST`, a driver that is not loaded with `STATUS_OBJECT_NAME_NOT_FOUND`. The driver can be
loaded again afterwards.

## Talking to a driver

The client opens the device by a symbolic link that the driver created with `IoCreateSymbolicLink`, such as
`\\.\Example`, or by its `\Device\...` name. The emulator then sends:

| Guest call | Request |
| --- | --- |
| `NtCreateFile` / `CreateFile` | `IRP_MJ_CREATE`. A path after the device name is the FILE_OBJECT's file name |
| `NtDeviceIoControlFile` / `DeviceIoControl` | `IRP_MJ_DEVICE_CONTROL`. All four buffer methods are supported |
| `NtFsControlFile` | `IRP_MJ_FILE_SYSTEM_CONTROL` |
| `NtReadFile` / `ReadFile` | `IRP_MJ_READ`. The buffer is passed as the device asks with `DO_BUFFERED_IO` or `DO_DIRECT_IO` |
| `NtWriteFile` / `WriteFile` | `IRP_MJ_WRITE`, in the same way |
| closing the last handle | `IRP_MJ_CLEANUP`, then `IRP_MJ_CLOSE`; the call returns when the driver has had both |
| `NtCancelIoFileEx`, `NtCancelIoFile`, `NtCancelSynchronousIoFile` / `CancelIoEx`, `CancelIo`, `CancelSynchronousIo` | `IoCancelIrp` for the requests the driver keeps |

Drivers can also send each other IRPs with `IoCallDriver`, attach to device stacks, build requests with
`IoAllocateIrp`, complete them later (`STATUS_PENDING`, cancel-safe queues, `IoStartPacket`), and queue work items,
DPCs and timers. `IoCompleteRequest` walks up the stack locations and calls the completion routines that apply to the
request's status. A routine that returns `STATUS_MORE_PROCESSING_REQUIRED` keeps the request. A timer is signaled, and
its DPC queued, once it is due by the emulated clock, and a periodic one again each period; `KeCancelTimer` takes it
back. It fires whether or not a thread is in the kernel then: the scheduler looks at the timers each time it chooses a
thread, and when every thread waits the clock goes on to the next timer that is due.

A thread that waits in the kernel - `KeWaitForSingleObject`, `KeWaitForMultipleObjects`, `KeDelayExecutionThread`, a
wait for rundown protection to be released - does not run while it waits. It is parked until what it waits for can be
taken or its timeout is over, as a thread of the program is that waits in a system call, and the routine then runs
once more and returns: with the object, or with `STATUS_TIMEOUT` when the time the driver gave has passed and no
more.

A request the driver keeps (`IoMarkIrpPending`, `STATUS_PENDING`) is over when the driver completes it. Through an
overlapped open the call returns `STATUS_PENDING`, and the status block, the event and the completion port tell
later; through an open whose requests come one after another the thread waits in the call, as the I/O manager has
it, and gets the status the request was completed with. Such a request is cancelled the way Windows cancels.
`IoCancelIrp` - which a driver calls itself, and which the system calls for cancelling call for the requests they
name - sets `Irp->Cancel`, takes the cancel routine out of the request and, if there was one, calls it with the
cancel spin lock held: at `DISPATCH_LEVEL`, with the level before in `Irp->CancelIrql`. The routine lets go of the
lock (`IoReleaseCancelSpinLock`) and completes the request, with `STATUS_CANCELLED` if it keeps to the custom; a
request without a cancel routine is marked and stays with the driver, and `IoCancelIrp` answers `FALSE`.
`IoAcquireCancelSpinLock` raises the level and tells what it was. Of the system calls, `NtCancelIoFileEx` names a
handle and, if the caller wants, the status block of one request, and is `STATUS_NOT_FOUND` when no request of the
kind is left that was not marked before; `NtCancelIoFile` cancels the requests of the calling thread and succeeds
whether or not there were any; `NtCancelSynchronousIoFile` names a thread and cancels what it waits for in the
call. Each writes its status and nothing more to its status block, as the kernel's routines do.

A handle to a driver's device can be waited for. `FILE_OBJECT.Event` is cleared when a request to the file begins
and set when one that has no event of its own is over, or any request of a synchronous open: that is what
`GetOverlappedResult` waits for when the `OVERLAPPED` names no event.

A cancel-safe queue (`IoCsqInitialize`, `IoCsqInitializeEx`) works as the kernel's does. The queue is the driver's
own, a list and a lock behind six routines. `IoCsqInsertIrp` and `IoCsqInsertIrpEx` have the driver queue a request
with the queue's lock held, mark the request pending, give it the kernel's cancel routine (`IopCsqCancelRoutine`,
at the kernel's own address when the root has the kernel) and note the queue, or the `IO_CSQ_IRP_CONTEXT` the
driver gave for the request, in `DriverContext[3]`. `IoCsqRemoveNextIrp` and `IoCsqRemoveIrp` hand a request back
to the driver - the first that the driver's `CsqPeekNextIrp` picks, or the one a context names - and take the
cancel routine out of it, so that nobody cancels what the driver has again; a request that is being cancelled is
passed over. A request that is cancelled while it is queued is taken out through `CsqRemoveIrp` under the lock and
handed to `CsqCompleteCanceledIrp` once the lock is let go, and so is one that was marked cancelled before it was
queued. A queue of the extended kind may refuse a request, which is then neither pending nor cancellable.

A routine of a driver that the kernel calls leaves the interrupt level as it is when it returns: the level a
queue's lock routine raises stays raised until its release routine has run. Where the kernel raises the level for
a routine, it gives its caller's level back afterwards, whatever the routine left: `KeIpiGenericCall` runs its
routine at `IPI_LEVEL`, `KeSynchronizeExecution` at the level of the interrupt it is given, and `IoStartPacket`
runs the driver's `DriverStartIo` at `DISPATCH_LEVEL`.

`KeIpiGenericCall` runs its routine once on every processor of the machine - one after the other, the asking one
last, each run as the processor it is on - and its result is that of the processor that asked. A thread that binds
itself to processors with `KeSetSystemAffinityThread`, `KeSetSystemAffinityThreadEx` or
`KeSetSystemGroupAffinityThread` is on one of them from then on, with that processor's control region under `GS`
and its number from `KeGetCurrentProcessorNumberEx`, until it reverts.

The log shows every kernel API call (`Kernel API IoCreateDevice called from ...`) and the devices and links that drivers
create. `DbgPrint` output is printed as `DbgPrint: ...` and reaches the debug string callback. An import without an
implementation is listed when the driver is mapped, and it returns `STATUS_NOT_IMPLEMENTED` when called.

## Drivers built on the Windows Driver Frameworks

Most drivers are not written against the kernel directly but against the Kernel-Mode Driver Framework (KMDF): of the
drivers of the Windows 11 machine this was written on, 144 are. Such a driver imports two functions from `WDFLDR.SYS`
and reaches everything else through a table of some 450 functions that the framework hands it.

The framework is not emulated. It is the `Wdf01000.sys` of the emulation root, loaded and run as the driver it is,
so a driver gets the framework's own code, in the version Windows has. What is emulated is what stands around it:

- `WDFLDR.SYS`, the loader between a driver and the framework, is an image of the emulated kernel like
  `ntoskrnl.exe`. The framework registers with it when it starts; a driver that binds (`WdfVersionBind`) is checked
  for its version and handed to the framework.
- A driver that imports `WDFLDR.SYS` brings the framework with it: it is loaded from
  `C:\Windows\System32\drivers\Wdf01000.sys` of the emulation root and started before the driver, also inside
  `NtLoadDriver`. `create-root.bat` collects the file; the root that Sogen publishes does not have it, and then the
  log says that the driver needs it and the driver's entry point fails.
- `WppRecorder.sys`, the trace recorder that drivers log to, is an image as well. Its functions do nothing.

`src/samples/kmdf-test-driver` is such a driver, built without the WDK. It creates a control device with a security
descriptor, a symbolic link and a queue, and its client opens the device, sends requests through the framework's
queue, closes files, unloads the driver and loads it again. Loaded under another service name the same driver is a
plug and play driver, which is the next section.

## Plug and play

A driver that is written for a device does nothing in its entry point but register an `AddDevice` routine - for a
driver of the frameworks, `EvtDriverDeviceAdd` - and then waits for the system to hand it a device. The emulated
kernel has a plug and play manager for that, as much of one as a driver without hardware needs:

- Every driver that registers `AddDevice` is handed one device after its entry point has returned, also inside
  `NtLoadDriver`. The device is one the manager enumerates itself, like the devices under `Enum\Root` that Windows
  has for drivers installed without hardware: its instance is `ROOT\<SERVICE>\0000`, its driver is
  `\Driver\PnpManager`, and its name is `\Device\000000nn`.
- The driver builds its own device on top of it, and the manager sends `IRP_MN_START_DEVICE` to the top of the
  stack. The framework then brings the device up as it does on Windows: `EvtDevicePrepareHardware`,
  `EvtDeviceD0Entry`, the queues that wait for power, the device interfaces.
- At the bottom of the stack the manager's device answers what reaches it the way the root bus does. Starting,
  stopping and removing succeed; capabilities, ids, the target device relation and the (empty) resources are
  answered; power requests succeed. What the root bus does not know keeps the status it came with, so a query for
  the interface of some bus (`IRP_MN_QUERY_INTERFACE`) fails with `STATUS_NOT_SUPPORTED`.
- `IoGetDeviceProperty` answers for the device: hardware id `ROOT\<SERVICE>`, enumerator `ROOT`, class `System`, the
  name of the physical device object and so on. `IoSetDevicePropertyData` and `IoGetDevicePropertyData` keep the
  properties a driver sets. `IoOpenDeviceRegistryKey` opens the device's `Device Parameters` key or its driver's
  key, which are made when they are first asked for.
- A device interface (`IoRegisterDeviceInterface`, `WdfDeviceCreateDeviceInterface`) gets the name Windows gives
  it, `\??\ROOT#<SERVICE>#0000#{interface guid}`, and is a symbolic link to the device while the interface is
  enabled. A program opens it as `\\?\ROOT#<SERVICE>#0000#{interface guid}`.
- The requests a driver sends down its own stack are real requests. `IoBuildSynchronousFsdRequest`,
  `IoBuildAsynchronousFsdRequest` and `IoBuildDeviceIoControlRequest` build them, and the I/O manager finishes them
  as on Windows: the answer is copied back, the status block written, the event signaled, the request freed.
- `NtUnloadDriver` answers `STATUS_INVALID_DEVICE_REQUEST` for a driver with an `AddDevice` routine, as Windows
  does. Such a driver goes when its devices have been removed, and nothing removes them here.

What this is worth to a driver depends on what its device is. A driver for a software device runs: `vdrvroot.sys`
of Windows - the Microsoft Virtual Drive Enumerator, a bus driver of the frameworks that Windows itself enumerates
from the root - is handed its device, asks for its properties, registers its interface, creates its link and starts.
A driver for a device on a real bus is handed a device of the root bus all the same, asks the bus for what only its
own bus has, and refuses the device: `bcmfn2.sys`, the driver of a device on the SD bus, fails its
`EvtDriverDeviceAdd` with `STATUS_NOT_SUPPORTED`, which is what it does on a PC without that hardware. There is no
emulated PCI, USB, HID or SD bus, and a device has no interrupts, ports or memory.

## The kernel of the emulation root

When the emulation root has `C:\Windows\System32\ntoskrnl.exe` (`create-root.bat` copies it from the PC it runs on),
that file is the kernel's image: its headers, sections, export directory, data and code are Windows' own, at the
kernel's address, with its relocations applied. A driver that reads, disassembles, checksums or searches the kernel's
code finds what it would find on that Windows. Without the file the emulator builds an image of its own, whose
functions are stubs (see "How it works").

The code of the root's kernel does not run, apart from a few routines. The emulator takes over whatever enters it: an
export the emulator implements goes to its routine, one that ntdll has goes to ntdll's routine, and any other address
names itself in the log and returns `STATUS_NOT_IMPLEMENTED`. The routines that only raise a breakpoint for the
debugger (`DbgPrompt`, `DebugPrompt`, `DbgBreakPoint`, `DbgBreakPointWithStatus` and `DbgUserBreakPoint`) run as they
are, so the exception a driver catches when no debugger answers comes from inside the kernel, as on Windows. The
kernel's variables hold what the file has, which is what the kernel starts with, apart from the ones the emulator fills
in: the exported ones described below and the processor's entries for the queued spin locks.

The kernel's public symbols tell where it keeps what it does not export. `create-root.bat` downloads them from
Microsoft's symbol server (`fetch-kernel-symbols.ps1`) into the root's symbol store,
`symbols\ntkrnlmp.pdb\<GUID><age>\ntkrnlmp.pdb`, which is outside the guest's file system. With them:

- `MmAllocateIndependentPages`, `MmFreeIndependentPages` and `MmSetPageProtection`, which drivers find by searching
  the kernel's code, are implemented where the kernel has them. Independent pages are whole pages outside the pool,
  which a driver can make executable, except under memory integrity.
- The default dispatch routine of a driver object is the kernel's `IopInvalidDeviceRequest`, and the plug and play
  manager's devices are dispatched by its `IopPnPDispatch`.
- A routine the emulator calls returns into `PnpCallDriverEntry`, where `DriverEntry` returns to on Windows, and a
  system thread starts at `KiStartSystemThread`.
- The log names any other routine a driver calls by its symbol, such as `ntoskrnl.exe!MiReservePtes`.

A PDB that is not the image's (another GUID or age) is not used. The log says whether the symbols were found
(`Kernel symbols: 49406 public symbols of ntoskrnl.exe`).

## What a driver sees

Drivers do not only call the kernel. They read its structures at the offsets of the Windows build they find, walk its
lists and read the processor's system registers, and many do it to make sure the kernel is the real one.

- **Processes and threads.** `EPROCESS` and `ETHREAD` have the layout of Windows 11 24H2
  (`kernel_layout.hpp`), at the offsets the kernel's own accessors read: the process id, the list of active processes,
  the image name, the token, the PEB, the page directory, the parent's id; for a thread its ids, its process, its
  stack bounds and `PreviousMode`. `PsGetProcessId` and its relatives read these fields, so a driver that reads them
  itself finds the same. The list of active processes has the System process, the processes of a populated system,
  the program and the children it starts.
- **The table of ids.** `PspCidTable`, the variable the kernel's debugger data names, holds the handle table the
  kernel finds processes and threads in by their ids (`kernel_cid.cpp`), and a driver that does not trust the
  list of processes walks it. The ids are its handles: a directory of pages of 16-byte entries, looked up as
  `ExpLookupHandleTableEntry` does, every page up to `NextHandleNeedingPool` there. An entry names the object
  itself, the `EPROCESS` or the `ETHREAD` - not its header, as the entries of a process's handle table do - in
  the bits `ExGetHandlePointer` takes it from. Every process of the list of active processes has its entry,
  and so has every thread of every process, from when it is created until its object is deleted; each thread
  has its `ETHREAD` for that. `PsLookupProcessByProcessId`, `PsLookupThreadByThreadId` and
  `PsLookupProcessThreadByCid` answer from the table, with `STATUS_INVALID_CID` for an id that names nothing, the
  other kind of object or a thread that has ended. The ids are ids Windows could have handed out: a thread never gets the id of a
  process, nor a multiple of 0x400, where a page of the table begins and the kernel's own lookup refuses the id;
  on a populated system the program is given a process id and a first thread id past those of the listed
  processes, where the emulator's default for a process, 0x1000, is an id no Windows process has.
- **The threads of a process.** Every thread is in the two lists of its process as Windows keeps them: the one
  of the `EPROCESS` (`ThreadListHead`, through `ETHREAD.ThreadListEntry`), which a thread leaves when its object
  is deleted, and the one of the `KPROCESS`, which it leaves when it ends. `ActiveThreads` counts the threads
  that have not ended. A thread that has ended and has a handle left is terminated in its `CrossThreadFlags`, has
  its exit status, and keeps its place in the first list and in the table of ids, where no lookup finds it any
  more; when the last handle goes, so do both. A thread a driver starts with `PsCreateSystemThread`, and the
  threads that run work items, DPCs and timers, are threads of the System process: their `ETHREAD` names it,
  their client id has its id 4, `PsGetCurrentProcess` and `PsGetCurrentProcessId` answer with it, and the
  processor they run on has its page directory in CR3. `StartAddress` and `Win32StartAddress` are the routine
  such a thread was created for - for a worker `ExpWorkerThread`, where the root has the kernel - and for a
  thread of the program `RtlUserThreadStart` and the routine the program named, as `PspAllocateThread` sets
  them. On a populated system each listed process has the threads the program is shown for it, with the same
  ids (`system_population::threads`); their kernel stacks are out of memory, as Windows takes the stack of a
  thread that waits for long: `KernelStackResident` is clear and the addresses are there with nothing at them. A
  child process has its first thread.
- **What a thread does.** `KTHREAD.State` says it (`kernel_threads.cpp`): a thread on a processor is running
  (2, and its `Running` byte is set), one that could run is ready (1), one that has ended is terminated (4), and
  one that waits is waiting (5) and says for what and how, as `KeWaitForSingleObject` and its relatives write it
  when a wait begins: `WaitReason`, `WaitMode`, the alertable flag and `WaitTime`, the tick count then. A wait a
  driver makes has the reason and the mode the driver gave. A wait of the program has the reason Windows gives
  that system call, in user mode: `UserRequest` for the objects it named, `DelayExecution` for a sleep, `WrQueue`
  for work of the thread pool or a completion port, `WrUserRequest` for messages, `WrAlertByThreadId` for a
  wait on an address; a suspended thread waits in the kernel as `Suspended`. The system's list of threads
  (`SystemProcessInformation`) tells the program the same state and reason for each thread. A thread that has
  ended has no stack any more: its `InitialStack` is zero, as the kernel's reaper leaves it, and its stack goes
  to the next thread as it is, as Windows keeps the stacks of dead threads. `KPROCESS.StackCount` counts the
  stacks of a process's threads that are in memory, from the start of a thread until it is reaped; a thread
  whose stack was taken out says so (`ProcessStackCountDecremented`) and is not counted, and a process that has
  threads and none of their stacks is out of memory itself, the state `KiOutSwapProcesses` leaves it in. So are
  the listed processes of a populated system, whose threads all wait in user mode - those of the kernel's own
  processes for work in a queue, the others for an object - except the System process: its first thread waits
  in the kernel with its stack in memory, as some thread of that process always does.
- **Attaching.** `KeStackAttachProcess`, `KeUnstackDetachProcess`, `KeAttachProcess` and
  `KeDetachProcess` do to the thread what the kernel's do: the process it runs in changes and CR3 with it, what
  it left is kept in the thread or - for a thread that was attached already - in the caller's state,
  `KeIsAttachedProcess` says so, and the process the thread is a thread of and its process id stay what they
  were.
- **Modules.** `PsLoadedModuleList` is the list `NtQuerySystemInformation(SystemModuleInformation)` shows the program,
  entry for entry, with `ntoskrnl.exe` first. A driver's `DriverSection` is its own entry. `RtlPcToFileHeader` is the
  kernel's: it finds the image of the kernel or of a driver for an address in it, and nothing for an address of the
  program. Next to the kernel and `hal.dll`, `CI.dll` (code integrity) and `cng.sys` (the kernel's cryptography) are
  loaded, as they are on every Windows, with the exports theirs have. Every module of the list is in memory where
  the list says it is: the others a populated system lists (`system_population.hpp`) are images of their size, with
  a header, sections and an entry point and none of the driver's code, so that a driver that reads the header of
  each module, or asks `RtlPcToFileHeader` or `MmIsAddressValid` about an address in one, finds an image there.
  A driver that is loaded for real takes the place of the listed module of its name, as the framework does.
  The header of each of these images has the size, the time stamp and the checksum of the file of Windows it
  stands for, the module's entry of the list has them, and so has the file the emulator supplies for the module
  where the root has none: a module's entry, its header in memory and its file on the disk tell the same, and
  the time stamp and the size are the pair a symbol server knows the file by.
  `SystemModuleInformationEx` is filled the way the
  kernel fills it: every entry names the offset of the next one, the last entry too, and a zero offset after it ends
  the list; the checksum and the time stamp are those of the image's header, the time stamp only for a caller in the
  kernel or an elevated program; the mapped base and the default base are zero. The entries of `PsLoadedModuleList`
  have the same checksum and time stamp. A program is told them on a populated system before any driver is
  loaded too, when none of the kernel's images is in memory yet.
- **Exports.** `ntoskrnl.exe` exports every one of the 3360 names the kernel of Windows 11 24H2 does, and `hal.dll`
  its 91, whether a driver imports them, asks `MmGetSystemRoutineAddress` or reads the export directory itself, as
  packed drivers do. A function the emulator has no implementation for is there all the same: it says so in the log
  when it is called, and returns `STATUS_NOT_IMPLEMENTED`. `MmGetSystemRoutineAddress` finds what the kernel exports
  and nothing else - not a function that only ntdll has.
- **The processor.** In the kernel `GS` is on the processor control region (`KPCR`), as on Windows, with the thread's
  TEB behind it in the register `SWAPGS` exchanges it with. The region names itself, its control block (`KPRCB`),
  the descriptor tables `SIDT` and `SGDT` show, and the TEB of the thread that is on the processor; the control block
  has the current thread at `gs:[0x188]`, the processor's number, group and node, its speed and model, the special
  registers Windows saves there, and the processor's entries for the kernel's queued spin locks, which are variables
  inside `ntoskrnl.exe`. There is one region per processor. The control block names the thread its processor runs:
  a thread of the emulator that is on it, or its idle thread.
- **The idle process.** The idle threads are threads of the idle process, `KiInitialProcess`: a process with the id
  0, the name `Idle` and the page directory of the System process, in neither the list of active processes nor
  the table of ids. Where the root has the kernel and its symbols it is the kernel's own variable, and the first
  processor's idle thread is `KiInitialThread`, since the kernel tells a thread of that process by the address
  (`KiIsPrcbThread`); `PsIdleProcess` points to it. Each processor has its idle thread there, as
  `KiAllocatePrcbThread` and `KiStartPrcbThread` make and start it: named `Idle Thread`, with the id 0, bound to
  the processor, begun at `KiIdleLoop`, in both lists of the process, its stack counted, running while the
  processor has nothing else to run and the next to run while it has. On a populated system each processor has
  the two other threads Windows 11 24H2 gives it, which the control block names as well
  (`DpcDelegateThread`, `SmtIsolationThread`): the `DPC Delegate Thread`, which is the next to run, and the `SMT
  Isolation Thread`, which has never run. They have ids (`PsAssignThreadId`), the first after those of the first
  threads of the System process, and are filed in the table of ids under them. The program is shown the same
  three threads for each processor, with the states the objects have and the priority 1 that
  `KeQueryValuesThread` reports for any thread of the idle process.
- **Registers.** `CR0` and `CR4` are what Windows sets on the emulated processor, `CR3` is the page directory the
  process object names, and `EFER`, `STAR`, `LSTAR`, `CSTAR` and `SFMASK` are what Windows writes: the system call
  entry is an address inside `ntoskrnl.exe`. The interrupt descriptor table names handlers inside it too. Nothing goes
  through these: the emulator handles system calls and exceptions itself.
- **Model-specific registers.** `rdmsr` and `wrmsr` reach the registers of the emulated processor, an Intel Pentium Gold
  G5400, as that processor has them (`cpu_profile::describe_msr`): the ones its CPUID announces, with the values such a
  processor has, and those of Microsoft's hypervisor only when the machine runs under it. Any other index - a register
  of KVM, one of AMD's processors, one that does not exist - faults with `#GP`, which Windows reports as
  `STATUS_PRIVILEGED_INSTRUCTION`, and so do a read of a register that can only be written and a write of one that can
  only be read. What a driver writes to a register is kept for the processor it ran on. The capability registers of
  the virtual machine extensions (`0x480` to `0x491`) are the backend processor's own, so that a hypervisor is told
  what the extensions here do.
- **Processors.** `KeNumberProcessors`, `KeQueryActiveProcessorCount` and their relatives count the processors the
  program counts.
- **Notification routines.** The routines registered with `PsSetCreateThreadNotifyRoutine`,
  `PsSetLoadImageNotifyRoutine` and `PsSetCreateProcessNotifyRoutine` (and their `Ex` forms) are called: for a new
  thread on the thread that creates it, and for its end on the thread itself; for an image when it is mapped, with
  its device path, base and size; for a child process the program starts; and for the end of the program's own
  process. They run in the kernel, before the system call that caused them returns. Registering fails as on Windows:
  the same routine twice for processes is `STATUS_INVALID_PARAMETER`, and the extended routine for processes is
  `STATUS_ACCESS_DENIED` unless the image was linked with `/INTEGRITYCHECK`.
- **Exceptions.** A driver's `__try`/`__except` works: its unwind data is registered when it starts, and the fault of
  a bad pointer reaches its handler.
- **Interrupts.** In ring 0 a driver may raise any vector with `INT n`. The kernel's software interrupt (0x20), the
  APC and DPC interrupts and those of devices return to the driver, as their handlers in the kernel do; nothing those
  handlers would do happens here.
- **The address space.** The driver's image, its objects, the pool and its stack are in the kernel half, and it reads
  the kernel's shared page at `0xFFFFF78000000000` and the memory of the process it was called from.
  `MmIsAddressValid` answers for both halves.
- **Paging and physical memory.** The machine has 50 GB of memory in three runs, as `MmGetPhysicalMemoryRanges`,
  `SystemBasicInformation` and the debugger data block's `MmPhysicalMemoryBlock` say. Each process has its page
  directory, the frame its process object names and `CR3` holds, and the directory maps itself at a slot of the
  kernel half picked at random while the system starts, so the page tables are at `PteBase` as on Windows.
  `MmPteBase`, the block's `PteBase` and, with the root's `ntoskrnl.exe`, the constants of the kernel's code that the
  image's table of dynamic value relocations lists (those of `MiGetPteAddress` among them) say where. The tables are
  made from the memory there is when they are read: an entry is present when its page is committed, writable and
  executable as the page's protection says, with the bits Windows keeps for pages that are copied on write and for
  pages that can be written. Each page that is looked at gets a frame of its own, picked at random among the free
  ones. `MmGetPhysicalAddress`, which reads only the low 48 bits of an address as Windows does,
  `MmGetVirtualForPhysical`, `MmIsAddressValid`, `MmCopyMemory`, `MmMapIoSpace`, the frames of MDLs
  (`MmBuildMdlForNonPagedPool`, `MmProbeAndLockPages` and `MmAllocatePagesForMdl`) and
  `MmAllocateContiguousMemory(SpecifyCache)` work with them. `MmCopyMemory` checks and fails as on Windows: flags
  other than one kind of copy, addresses beyond the processor's 39 bits, memory that is not RAM, and pages that are
  not mapped. A mapping of `MmMapIoSpace` is a second view of the same memory, and `MmProbeAndLockPages` raises an
  access violation in the caller's frame for a page that is not there or that the access would write and cannot.
  Code can run from `NonPagedPool` (`NonPagedPoolExecute`) and from `ExAllocatePool2` with
  `POOL_FLAG_NON_PAGED_EXECUTE`, and not from the other kinds of pool.
- **The PFN database** is at a slot of its own as well, where `MmPfnDatabase` and the constants of the kernel's code
  say, and mapped for the runs of memory. The entry of a frame that holds a page or a page table names the page
  table entry that maps it, which is how `MmGetVirtualForPhysical` finds an address on Windows, and the frame of
  the table that entry is in; it says the page is active and cached, with one reference and one share. The entry of
  a frame that holds nothing says only that the frame exists.
- **File objects.** A handle to a file stands for a `FILE_OBJECT` as the I/O manager and a file system leave it
  (`kernel_file_objects.cpp`; the layouts are read from the kernel's symbols). It tells how the file was opened:
  `Flags` from the options of the open (`FO_SYNCHRONOUS_IO`, `FO_ALERTABLE_IO`, `FO_NO_INTERMEDIATE_BUFFERING`,
  `FO_WRITE_THROUGH`, `FO_SEQUENTIAL_ONLY`, `FO_RANDOM_ACCESS`, `FO_OPENED_CASE_SENSITIVE`), with
  `FO_CACHE_SUPPORTED` for a file that is not opened without buffering and `FO_HANDLE_CREATED`; `ReadAccess`,
  `WriteAccess`, `DeleteAccess` and the three bytes of sharing as `IoSetShareAccess` sets them; `FileName`, the
  path from the root of the volume as it was asked for; `CurrentByteOffset` for synchronous I/O; the `Event`, the
  `Lock` of synchronous I/O and an empty `IrpList`; a `CompletionContext` when the file is bound to a completion
  port. `DeviceObject` is the device of the volume, `\Device\HarddiskVolumeN` of `\Driver\volmgr`, and `Vpb` the
  volume's `VPB`, mounted, with the volume's serial number, whose `DeviceObject` is the device of the file
  system, of `\FileSystem\Ntfs`: `IoGetRelatedDeviceObject`, `IoGetBaseFileSystemDeviceObject` and
  `IoGetDiskDeviceObject` walk them as the kernel's own code does. `FsContext` is what the file system keeps for
  the file, the same for every open of it and another for another file: an `FSRTL_ADVANCED_FCB_HEADER` with the
  file's sizes, its two resources and its fast mutex, which says that it takes the contexts of filters.
  `FsContext2` is each open's own. `SectionObjectPointer` is the file's too: it has an image section, a
  `CONTROL_AREA` that points back at a file object, while a module of the program is mapped from the file or a
  section of it as an image exists, and a data section while another section of the file exists.
  `ObQueryNameString` names a file object by its device and its own name, and devices and drivers by theirs;
  `IoQueryFileDosDeviceName` gives the path programs use, `IoVolumeDeviceToDosName` the drive letter of a volume's
  device, `FsRtlGetFileSize` the size, and `IoGetDeviceObjectPointer` finds a volume's device by its name. The
  program's process has the file it runs at `EPROCESS.ImageFilePointer`, opened as the loader opened it and with
  no handle left (`FO_CLEANUP_COMPLETE`); `PsReferenceProcessFilePointer` hands it out, and
  `SeLocateProcessImageName` and `SeAuditProcessCreationInfo` have its name. A file object lasts while a driver
  holds it: `ObReferenceObjectByHandle`, `ObfReferenceObject` and `ObReferenceObjectByPointer` count, the file
  stays open after its handle is closed, the emulator answers `IoQueryFileInformation`, `MmCreateSection` and
  `CiValidateFileObject` for it through a handle of the kernel's own, and `ObfDereferenceObject` lets go of it.
  One that no driver holds goes with the last handle of its open, and the file is closed then - a program can
  delete a file a driver has looked at.
  `ObReferenceObjectByHandle` answers `STATUS_INVALID_HANDLE` for a file handle that is not open and
  `STATUS_OBJECT_TYPE_MISMATCH` for an object of another type than was asked for. The handle to a driver's own
  device names the file object its requests carry, and a handle to a device the emulator plays itself - the
  network, the console, pipes, the volume - a file object on a device with that name.
- **Requests to the file system.** A driver reads and changes a file without the system calls of a program by
  sending the file system's device requests: the ones the I/O manager builds for it
  (`IoBuildSynchronousFsdRequest`) and the
  ones it makes itself (`IoAllocateIrp`, a stack location, a completion routine, `IoCallDriver`). The requests to
  the device of `\FileSystem\Ntfs` arrive at the routines in `Ntfs.sys` that its major functions name, and the
  emulator answers for the file of the request's file
  object what the system call of the kind answers for a handle: `IRP_MJ_READ`, into the buffer of a memory
  descriptor list, the system buffer or the caller's buffer, with the position of a synchronous file following
  it; `IRP_MJ_QUERY_INFORMATION` and `IRP_MJ_QUERY_VOLUME_INFORMATION`; `IRP_MJ_DIRECTORY_CONTROL` with
  `IRP_MN_QUERY_DIRECTORY`, with the name asked for and the flags of the stack location. A read that pages the
  file in or goes past the cache (`IRP_PAGING_IO`, `IRP_NOCACHE`) has to be in whole sectors, as on Windows, and
  one that pages leaves the file's position alone; a read of a directory is `STATUS_INVALID_DEVICE_REQUEST`.
  `IRP_MJ_WRITE` writes from the same three kinds of buffer, at the place the stack location names, at the end
  of the file (`FILE_WRITE_TO_END_OF_FILE`) or at the file's position, and the file grows to hold what is written
  past its end. A write that pages never makes the file longer, as file systems have it: it is cut at the end of
  the file, and past the end it writes nothing and succeeds; a write of no bytes succeeds and changes nothing,
  and a directory is not written. `IRP_MJ_SET_INFORMATION` makes the changes the emulator makes for a program:
  the end of the file (`FileEndOfFileInformation`; with `AdvanceOnly`, the lazy writer's kind, only forward),
  the position, the mark that deletes the file when it is closed (`FileDispositionInformation` and its extended
  form, which `FILE_OBJECT.DeletePending` then shows), and a new name in the file's own directory
  (`FileRenameInformation` without a file object of another directory: the name is no path, and whether a file
  of that name is replaced is what the stack location says). `FileBasicInformation` and
  `FileAllocationInformation` are accepted, and a class the file system has nothing for is
  `STATUS_INVALID_PARAMETER`. The header the file system keeps for the file has the new sizes once the request
  is completed.
  `IRP_MJ_LOCK_CONTROL` asks for the locks of a file's ranges, and the file system answers it with the rules
  `NtLockFile` has for a program - one set of locks, whoever asks. A lock belongs to the open of the request's
  file object, to the process the request is made for (`IoGetRequestorProcess`: the process of the request's
  thread) and to the key in the stack location, so what a driver asks for the program through the program's
  open is the program's own, and what a system thread asks through the same open is not. `IRP_MN_LOCK` takes a
  shared lock or, with `SL_EXCLUSIVE_LOCK`, an exclusive one: an exclusive lock is refused where any lock
  overlaps, the owner's own included, a shared one where another owner's exclusive lock does; a range may have
  no bytes, and one that runs past the last offset is `STATUS_INVALID_LOCK_RANGE`. A lock that cannot be had at
  once is `STATUS_LOCK_NOT_GRANTED` when the request says `SL_FAIL_IMMEDIATELY`. Otherwise the request is
  marked pending, `IoCallDriver` returns `STATUS_PENDING`, and the file system keeps the request until the
  range is free, when it is completed with the lock taken - in the thread that lets the range go and before
  that thread's unlock returns when a driver does it, as in FsRtl, and on a thread of the program when the
  program does it with `NtUnlockFile` or by closing a handle. While it waits the request has FsRtl's cancel
  routine (`FsRtlPrivateCancelFileLockIrp`, at the kernel's own address when the root has the kernel):
  `IoCancelIrp` ends it with `STATUS_CANCELLED` and without the lock, and a request that is marked cancelled
  before it comes to wait is ended at once, though the file system answers `STATUS_PENDING` for it. The
  requests that wait, of drivers and of the program, are one queue, walked in the order they came whenever
  locks go. A program's `NtLockFile` that has to wait is in it too: through an overlapped open the call returns
  `STATUS_PENDING`, with the event reset and the status block untouched, and the block, the event, the APC and
  the completion port tell when the request is over; through a synchronous open the thread waits in the call.
  `NtCancelIoFileEx` cancels either, by the handle or by the status block, `NtCancelSynchronousIoFile` the
  second by its thread, `NtCancelIoFile` the first for the thread that asked, and a thread that ends cancels
  its own; closing the handle ends an overlapped request with `STATUS_RANGE_NOT_LOCKED`, and has to wait for a
  thread that waits through the handle. `IRP_MN_UNLOCK_SINGLE` takes away one lock that
  the request names exactly, the exclusive one first, or is `STATUS_RANGE_NOT_LOCKED`; `IRP_MN_UNLOCK_ALL` and
  `IRP_MN_UNLOCK_ALL_BY_KEY` take away the locks of who asks, whatever their keys or with the request's, end the
  requests of that owner that wait for more with `STATUS_RANGE_NOT_LOCKED`, and give that status themselves
  only for a file nobody has a lock on. A directory has no ranges to lock (`STATUS_INVALID_PARAMETER`), and
  another minor function is `STATUS_INVALID_DEVICE_REQUEST`. A read or a write sent to the file system is
  `STATUS_FILE_LOCK_CONFLICT` where a lock says so for the open, the process and the key of the request
  (`Parameters.Read.Key`): a read through another owner's exclusive lock, a write through any shared lock or
  another owner's exclusive one. What pages is never refused. `FILE_OBJECT.LockOperation` is set for an open
  `NtLockFile` was called for, which is where the I/O manager sets it.
  `IRP_MJ_CLEANUP`, `IRP_MJ_CLOSE` and `IRP_MJ_FLUSH_BUFFERS` succeed and do nothing: what is written is in the
  file when the write returns. The request is completed as
  any other is, through the completion routines of its stack locations, and it works for a file object whose
  handle is closed.
- **The drivers of Windows the kernel plays.** The file system and the volume manager behind a file, and the
  drivers of the devices the emulator has for programs (`\Driver\AFD`, `\Driver\KSecDD`, `\Driver\CNG`,
  `\FileSystem\Npfs`, `\Driver\nsiproxy`, `\Driver\mountmgr`, `\Driver\condrv`, `\Driver\tdx`), have driver
  objects as a driver of Windows leaves its own. `DriverStart` and `DriverSize` are the driver's module -
  `Ntfs.sys`, `volmgr.sys`, `afd.sys` and so on, which every system lists and maps for that, populated or not -
  `DriverSection` is the module's entry of `PsLoadedModuleList`, `DriverInit` its entry point, and the
  `DriverExtension` names the service. The major functions are routines inside the module, laid out as the
  `DriverEntry` of each driver fills them in on Windows 11 (read from the drivers' images of build 26200): a
  function the driver leaves alone is at the kernel's `IopInvalidDeviceRequest`, and functions that share a
  routine on Windows share one here. `Ntfs.sys` has fifteen: one answers the queries about a file and its
  extended attributes and quotas, another those about the volume and about security, and thirteen functions have
  their own; six are left to the kernel. A device of these drivers is found by its name
  (`IoGetDeviceObjectPointer`) before any program has opened it. A driver that checks whether the routines of a
  driver object are inside the driver's image, as code that looks for hooks does, finds them there.
- **Fast I/O.** The drivers that have a `FAST_IO_DISPATCH` on Windows have one here, 0xE0 bytes as the kernel of
  24H2 has the type, with the routines their `DriverEntry` fills in and the rest empty (read from the same
  images as the major functions). `Ntfs.sys` keeps its table in its image and fills in 20 of the 27 routines:
  18 are its own, and the two that finish a transfer through a memory descriptor list are the kernel's
  `FsRtlMdlReadCompleteDev` and `FsRtlMdlWriteCompleteDev`; `FastIoDeviceControl`,
  `AcquireFileForNtCreateSection`, `FastIoDetachDevice` and the four for compressed files are empty. `afd.sys`
  has the routines for reads, writes, `FastIoUnlockAll` and device control, `ksecdd.sys` and `condrv.sys` the
  one for device control, and `Npfs.sys` those for reads and writes, in a table it allocates from the pool;
  the other drivers the kernel plays have none. Of the routines, the file system's three queries answer:
  `FastIoQueryBasicInfo`, `FastIoQueryStandardInfo` and `FastIoQueryNetworkOpenInfo` tell of a file what the
  system call tells and return `TRUE`. So do its four routines for locks, as those of Ntfs do, for the process
  and the key their caller names: `FastIoLock` puts `STATUS_SUCCESS`, `STATUS_LOCK_NOT_GRANTED` or
  `STATUS_INVALID_LOCK_RANGE` in the status block and returns `TRUE`, and returns `FALSE` with the block
  untouched for a lock that would have to wait, which its caller then sends a request for;
  `FastIoUnlockSingle`, `FastIoUnlockAll` and `FastIoUnlockAllByKey` give the status of the request of their
  kind, with nothing more to tell, and complete the requests that waited for what they let go before they
  return. For a directory all four answer `STATUS_INVALID_PARAMETER`. Every other routine declines, which is
  the answer that has its caller send a request instead: the routines for reads and writes return `FALSE` -
  the files have no cache, `PrivateCacheMap` is empty and the header the file system keeps says that fast I/O
  is not possible - `AcquireForModWrite` returns `STATUS_CANT_WAIT`, and the ones that take and give back the
  file's resources have nothing to hold.
- **Files and sections.** `IoQueryFileInformation` answers for the file object of a handle what
  `NtQueryInformationFile` answers for the handle. `MmCreateSection` creates a section as `NtCreateSection` does,
  from a handle or from a file object, and `MmMapViewInSystemSpace`, `MmMapViewInSystemSpaceEx` and the routines for
  session space map a view of it in the kernel half: an image as its headers lay it out, each of its sections with
  the protection the section asks for, or the file as it is. `MmMapViewOfSection` maps the view into the program's
  address space.
- **Objects and handles.** Processes, threads, drivers, devices, files, keys, tokens and the objects behind the
  program's handles have the header Windows puts before an object, which names the object's type in a byte mixed
  with a cookie and the header's address. The 73 object types of Windows 11 24H2 are there, each with its index, its
  name, its access masks and its pool charges, and `ObGetObjectType` finds the type of an object as the kernel
  does; with the kernel's symbols `ObTypeIndexTable` and `ObHeaderCookie` hold what the headers were made with. A
  process's handle table (`EPROCESS.ObjectTable`) is made when a driver calls `ObReferenceProcessHandleTable` or
  `ExEnumHandleTable`: every handle of the program has its entry where the kernel's lookup finds it, with the
  object's header and the access the handle has. `ExEnumHandleTable` calls the driver's routine for one entry after
  another, each locked for it, until the routine answers `TRUE`, and access a driver takes from an entry is taken
  from the handle. `PsAcquireProcessExitSynchronization` and `PsReleaseProcessExitSynchronization` count in the
  process's rundown protection, as `ObReferenceProcessHandleTable` does.
- **Cryptography.** `cng.sys` hashes with MD5, SHA-1, SHA-256, SHA-384 and SHA-512, with a key as HMAC
  (`BCryptCreateHash`, `BCryptHashData`, `BCryptFinishHash`, `BCryptDuplicateHash`, `BCryptHash`), imports RSA and
  ECDSA public keys (`BCryptImportKeyPair`) and verifies signatures with them (`BCryptVerifySignature`: PKCS #1 and
  PSS for RSA, P-256, P-384 and P-521 for ECDSA), and gives random bytes (`BCryptGenRandom`), which follow from the
  machine's seed. `BCryptGetProperty` answers the lengths cng.sys of Windows answers, and what Windows refuses is
  refused with its statuses.
- **Code integrity.** `CI.dll` verifies the Authenticode signature a file carries. `CiCheckSignedFile` takes the
  digest of a file and its certificate table, and `CiValidateFileObject` a file object, whose digest it computes
  itself by the algorithm of the signature. The signature is verified as the PKCS #7 it is: the signer's signature
  over its authenticated attributes, the digest of the signed content they hold, each certificate from the signer's
  up to one of the machine's root stores (`ROOT` and `AuthRoot` in the registry of the emulation root), and the
  time stamp, a token of RFC 3161 or a counter signature, which tells the time the certificates must be valid at;
  without one they must be valid now. A signature nested in another is taken when it has the algorithm that was
  asked for. The answers are `STATUS_INVALID_IMAGE_HASH` for a signature that does not verify or signs another
  digest and `STATUS_IMAGE_CERT_EXPIRED`, and the `PolicyInfo` structures for the signer and for the time stamp are
  filled as drivers read them: the chain with the signer's certificate first, each with the digest of its body, the
  common names of its subject and issuer, the certificate and its key, then the uses of the signer's certificate
  and its authenticated attributes. `CiFreePolicyInfo` frees them. `NtQuerySystemInformation` with
  `SystemCodeIntegrityCertificateInformation` validates a file that is open for reading alone as an image, which
  here means that its signature verifies and leads to one of Microsoft's roots.
- **Catalogs.** Most files of Windows carry no signature: a catalog signs them, a signed list of digests. `CI.dll`
  reads the catalogs of the emulation root, the files named `*.cat` in
  `C:\Windows\System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}`, when a digest is first looked up: the SHA-1
  and SHA-256 digests each lists, which are the identifiers of its members or, in a list of the older kind, the
  digests of their `SpcIndirectDataContent` attributes. `CiVerifyHashInCatalog` looks a digest up in them, in the
  order of their names, and the first catalog that lists it and whose own signature verifies - as a file's does,
  with its time stamp - signs it: the `PolicyInfo` structures and the signing time are the catalog's, and the name
  of its file is handed out as a copy the driver frees with `RtlFreeUnicodeString`. The algorithm tells the size
  of the digest, as in Windows, and what Windows refuses is `STATUS_INVALID_IMAGE_HASH` here too: an algorithm
  weaker than SHA-1, which leaves the signing time alone, and a digest no catalog lists or a mask that names no
  kind of catalog, which clear it. `CiValidateFileObject` and `SystemCodeIntegrityCertificateInformation` look
  the Authenticode digest of a file up, by SHA-256 and then by SHA-1, when the file carries no signature or its
  own does not hold. `create-root.bat` collects the catalogs, about a hundred megabytes; the root that Sogen
  publishes has none, and then no file is signed through one.
- **Priorities.** `KeSetBasePriorityThread`, `KeSetActualBasePriorityThread`, `KeSetPriorityThread` and
  `KeQueryPriorityThread` keep a thread's priority and base priority in its thread object, and a process has its
  base priority in its process object. `KeSetBasePriorityThread` returns the increment the thread had and keeps
  the new base inside the range of the process's class, as Windows does. Nothing is scheduled by them.
- **The kernel's description of itself.** `KdDebuggerDataBlock`, the block a debugger reads (`KDDEBUGGER_DATA64`), is
  the kernel's own with the root's `ntoskrnl.exe` - where its symbols put it, or the one in its data that names the
  kernel's exported variables - and without it a block laid out as the one of Windows 11 24H2. It is filled in as
  Windows fills it while it starts: it names the kernel's base, and the variables it names hold what the emulator has,
  such as `PsActiveProcessHead`, which is the list of processes, `KiProcessorBlock`, the processors' control blocks,
  and `KeTimeIncrement`. With the symbols it is on the list of debugger data blocks and kept encoded, as on a system
  that started without a debugger, with keys picked at random. `KeCapturePersistentThreadState` writes the triage dump
  Windows writes for a thread, 0x40000 bytes: the header with the context and a breakpoint at its instruction pointer,
  the decoded block, copies of the processor's control block, the process and the thread, the thread's kernel stack,
  and below `DISPATCH_LEVEL` the loaded drivers and the code around the instruction pointer.

The other way around, the program does not see the kernel's threads: the threads that run work items, timers and
`PsCreateSystemThread` routines are the System process's, and the program's list of threads, `NtGetNextThread` and
`OpenThread` leave them out. Where the program is shown a System process, they are among its threads.

## Callbacks for handles and for the registry

Security software does not only watch. It registers callbacks that are asked before something happens and can
change it: the handles to processes and threads (`ObRegisterCallbacks`) and the registry (`CmRegisterCallback`,
`CmRegisterCallbackEx`). They are called, and what they decide holds.

- **Handles.** `NtOpenProcess`, `NtOpenThread` and `NtDuplicateObject` of a handle to a process or a thread are
  announced to the callbacks registered for that type and operation, highest altitude first: before the handle is
  made, with the object, its type, the access that was asked for and, for a copy, the processes; and after it, in the
  opposite order, with the status and the access that was granted. A callback gets its registration context, and the
  context it leaves before the operation comes back to it afterwards.
- **The access a callback takes away is gone.** A callback before the operation can remove rights from the access
  (and cannot add any). The system calls that need a right the handle no longer has fail with
  `STATUS_ACCESS_DENIED`: reading, writing, protecting and allocating the process's memory, ending or suspending the
  process, creating a thread in it, setting and querying its information, duplicating handles from it; ending,
  suspending and resuming a thread, its context, its APCs and its information. The pseudo handles of the current
  process and thread are not handles that were opened, and keep everything.
- **Registering fails as on Windows.** `ObRegisterCallbacks` answers `STATUS_ACCESS_DENIED` unless the image the
  callbacks are in was linked with `/INTEGRITYCHECK`, `STATUS_FLT_INSTANCE_ALTITUDE_COLLISION` for an altitude that
  is taken, and `STATUS_INVALID_PARAMETER` for another version, an object type that cannot be watched or an entry
  without a callback. `ObUnRegisterCallbacks` and `CmUnRegisterCallback` take the callbacks back, and so does the
  unloading of the driver.
- **The registry.** Creating and opening a key, setting, deleting and querying a value and deleting a key are
  announced to every registry callback before and after (`RegNtPreCreateKeyEx`, `RegNtPreOpenKeyEx`,
  `RegNtPreSetValueKey`, `RegNtPreDeleteValueKey`, `RegNtPreQueryValueKey`, `RegNtPreDeleteKey` and their `Post`
  classes), with the structures Windows hands them: the complete name of the key that is opened, the key object of a
  key that is open, the value's name, type, data and size. Afterwards a callback gets the status, the structure it
  was handed before and its own context.
- **A registry callback can refuse or take over.** The status a callback answers before the operation, if it is
  not success, is the status of the system call, and the registry is not touched; the callbacks after it are not
  asked. `STATUS_CALLBACK_BYPASS` makes the call succeed without the registry doing anything.
- **Key objects.** A key reaches a callback as an object, and `CmCallbackGetKeyObjectID` and
  `CmCallbackGetKeyObjectIDEx` give its id and its name (`\REGISTRY\MACHINE\...`). `CmGetCallbackVersion` answers 1.1.

The callbacks run in the kernel on the thread that made the system call. The ones before the operation run first, and
the thread makes the system call again when they are done (`kernel_callbacks.cpp`).

## Hypervisors that are drivers

A driver may be a hypervisor: one that takes the processors of the machine into VMX operation while Windows runs and
launches the system that runs as its guest. On a machine without Microsoft's hypervisor (`--stealth` in the analyzer,
`hypervisor_present` unset in the library) the emulated processor has the virtual machine extensions: CPUID announces
them, the feature control register allows them and is locked, and `VMXON`, the control structure, `VMLAUNCH`,
`VMRESUME` and the exits are the processor's own - [uefi-firmware.md](uefi-firmware.md), "Hypervisors", says what
there is of VMX. From the launch on, everything on that processor is the guest: the driver, the kernel's routines,
the program in ring 3 and the threads that start later. An instruction the hypervisor asked for leaves to the driver's
exit handler, which runs in ring 0 on a stack of its own and goes back in with `VMRESUME`; `VMXOFF` gives the
processor back.

- **Physical addresses.** What a hypervisor names by a physical address - the region `VMXON` wants, the control
  structure, the bitmaps, the areas of model specific registers, its extended page tables - is found through the page
  tables the emulator keeps (`MmGetPhysicalAddress`, `MmAllocateContiguousMemorySpecifyCache`), where the driver put
  it.
- **Extended page tables.** An access of the guest is translated as on a machine: from the linear address to the
  physical one by the system's page tables, and from there through the hypervisor's. A page the hypervisor protects
  leaves with an EPT violation that names the page's physical address and the linear one; a page it maps to another
  frame is read from that frame.
- **Every processor.** What a hypervisor has done to a processor is that processor's. A driver takes them one by one,
  bound to each by its system affinity or from `KeIpiGenericCall`, and a thread is in the guest of the processor it
  is on.
- **Segments.** The guest's segments go into the control structure as the descriptor table has them, as on a
  processor.
- **The exit handler has the processor.** No other thread is put on the processor while the hypervisor serves an
  exit, as on a machine, where it runs with interrupts off.

Under Microsoft's hypervisor - the analyzer's machine without `--stealth`, and `--secure-platform` - the extensions
are that hypervisor's and CPUID shows none, as in a partition of Hyper-V.

- **A page that is watched.** With the monitor trap flag a hypervisor lets its guest through for one instruction:
  it gives the right to write a page back for the write that came out, and takes it away again behind that
  instruction, so that the next write comes out as well.
- **The preemption timer.** It counts by the emulator's clock, as `RDTSC` does, and the guest is left at the first
  instruction boundary the processor looks at after the timer's time.

Not there is what the firmware's machine has not either, and what follows. The capability registers do not name the
parts of the processor among these.

- What needs the machine's own paging under the guest, because the emulator runs the processor without paging: a guest
  without paging, the page a hypervisor names for its guest's APIC, execute rights by the guest's mode, the
  virtualization exception, and what a violation says of the guest's own page tables.
- A guest that waits, and the exit for a loop of `PAUSE`: a processor that waits is given to another thread by the
  emulator, and a thread that loops too.
- Interrupts of the machine for the hypervisor, because the emulator delivers none, and with them what a hypervisor
  does with interrupts for its guest: the APIC's registers in the virtual APIC, virtual interrupts the processor
  delivers and posted interrupts.
- The controls for IA32_PERF_GLOBAL_CTRL. CPUID names performance counters here, which count nothing.
- AMD's SVM, because the emulated processor is Intel's.
- A snapshot of a process while a hypervisor has the processor, whose VMX operation is not in it.

## Secure boot, the TPM, VBS and HVCI

The drivers of games refuse to go on unless the platform has the security Windows 11 asks for: secure boot, a TPM
2.0, and virtualization-based security (VBS) with memory integrity (HVCI). `--secure-platform`
(`emulator_settings::secure_platform`) gives the machine all of it, and the system says so wherever a driver or a
program asks (`platform_security.hpp`). The answers are the ones a Windows 11 machine with all of it on gives.

- **Secure boot.** `SystemSecureBootInformation` says it is on, `SystemSecureBootPolicyInformation` names Microsoft's
  policy, and the firmware's `SecureBoot`, `SetupMode`, `AuditMode` and `DeployedMode` variables are read through
  `ExGetFirmwareEnvironmentVariable` and `NtQuerySystemEnvironmentValueEx` - a program needs a privilege for the
  latter, as on Windows, which an elevated one has. The registry has `Control\SecureBoot\State`.
- **Code integrity and VBS.** `SystemCodeIntegrityInformation` answers `0xF401`: code integrity is enforced by the
  hypervisor, in strict mode. `SystemIsolatedUserModeInformation` says that the secure kernel runs with HVCI,
  `SystemVsmProtectionInformation` that DMA protection is in use, and the `DeviceGuard` keys of the registry are set.
- **The hypervisor.** Virtualization-based security runs under Microsoft's hypervisor, so the machine does: CPUID has
  the hypervisor bit and no VMX, and the leaves from `0x40000000` are those of the partition Windows itself runs in.
  `SystemHypervisorDetailInformation` gives the same. With `--stealth` alone the machine is bare metal; with both
  options it is a Windows 11 machine as most of them are.
- **The TPM.** `tbs.sys`, the kernel's interface to the TPM, is an image of the emulated kernel. `Tbsi_GetDeviceInfo`
  says TPM 2.0, and `Tbsi_Context_Create` and `Tbsip_Submit_Command` reach a TPM that answers `TPM2_GetCapability`
  (the firmware TPM of an Intel platform: its properties, handles and PCR banks), `TPM2_PCR_Read`, `TPM2_GetRandom`,
  the self test, and `TPM2_ReadPublic` of the endorsement key and the storage root key - RSA 2048, with the
  template of the TCG and a modulus that follows from the machine's seed.

- **Memory integrity holds.** Under HVCI the hypervisor lets no page be both written and executed, and here it is
  so. The pool is for data: code a driver writes into it does not run - the attempt is an access violation, which
  reaches the driver's exception handler. A driver whose image has a section that is writable and executable, or
  sections that are not whole pages, is not loaded: `NtLoadDriver` answers `STATUS_DRIVER_BLOCKED`. Kernel stacks are
  not executable, with or without the option. The framework of Windows and the test drivers run under it unchanged.

Without the option the same questions are answered for a machine that has none of it: secure boot off, plain code
integrity, a pool that is executable as `NonPagedPool` is, and no TPM (`TBS_E_TPM_NOT_FOUND`).

## How it works

The emulated kernel lives in `src/emulators/windows-emulator/kernel/`:

- `ntoskrnl.exe`, `hal.dll` and the other modules of the kernel are PE images built at startup, with the export
  names of the real ones (`kernel_export_names.hpp`). An exported function is one of three stubs. What the emulator
  implements traps into it (`mov r10, rcx; mov eax, <id>; syscall; ret`) and is dispatched to `kernel_api.cpp`. What
  ntdll has under the same name or an alias (`Rtl*`, string and CRT functions, `Zw*`, whose system calls Arctic
  handles as usual) is a jump to ntdll's routine. The rest traps too, to be named in the log. Data exports such as
  `MmUserProbeAddress`, `PsLoadedModuleList`, the object types and `SeExports` are variables in the image. The same
  images are the kernel's files on disk.
- The root's `ntoskrnl.exe` takes the place of the built one (`kernel_code.cpp`). A hook on the execution of its image
  moves a thread that enters it to the stub of the address, which traps as above, to ntdll's routine or, with the
  symbols, to the emulator's routine for a routine of the kernel's own; the routines that raise breakpoints are left to
  run. The PDB of the root's kernel is read by `kernel_symbols.cpp` (public symbols of an MSF 7.00 file).
- The model-specific registers are answered by a hook on `rdmsr` and `wrmsr` that the instruction translator calls in
  ring 0 (the `unicorn-custom` branch of the backend): the processor's own registers of system calls, segment bases,
  memory types and machine checks stay the translator's, the profile answers for the others, and an index the profile
  does not have raises `#GP(0)` in the translator, which reaches the driver as the fault of the instruction.
- A driver's imports are resolved against these exports, then against the exports of other loaded drivers, and
  finally to a thunk that logs the call.
- Kernel code runs in ring 0, with the kernel's code and stack selectors (`0x10`, `0x18`), while the program runs in
  ring 3. Privileged instructions such as `rdmsr` or `mov` from a control register work in a driver and fault in the
  program. The thread goes back to ring 3 when the driver returns.
- The kernel's images, the drivers, the pool and the kernel stacks are in the kernel half of the address space
  (`kernel_address_space.hpp`), which only ring 0 reaches. The backend has no paging, so the kernel half is backed by
  the upper half of the 48-bit physical address space.
- Kernel code runs on the thread that entered it, on that thread's kernel stack, the way a system call runs on a real
  kernel. When the emulator calls into a driver, it saves the thread's registers and restores them once the driver
  returns. A kernel return stub tells the emulator that the driver has returned. Work items, DPCs, timers,
  `PsCreateSystemThread` and close requests run on threads the kernel starts. Such a thread begins in the kernel and
  never runs the thread start of ntdll, so a driver can wait in `DriverEntry` for a thread it has just created.
- On the way into the kernel `GS` moves to the processor control region and the TEB to `KERNEL_GS_BASE`, as `SWAPGS`
  does it (`kernel_processor.cpp`). The routines of ntdll that stand in for the kernel's run in ring 0 too and read
  the TEB through `GS`: the backend lets ring 0 code in the user half of the address space address `GS` through
  `KERNEL_GS_BASE`, so each side finds what it expects.
- Process and thread objects, the module list and the notification routines are in `kernel_objects.cpp` and
  `kernel_notify.cpp`.

## Limitations

- Only native x64 processes and the Unicorn backend are supported.
- **About 500 functions** of `ntoskrnl.exe` and `hal.dll` are implemented, of the 3283 they export. A driver that
  calls another one gets `STATUS_NOT_IMPLEMENTED` from it, and the log says which. Asynchronous procedure calls
  (`KeInitializeApc`, `KeInsertQueueApc`) are among those. Of `cng.sys` only what is listed
  above works: there are no ciphers, no key agreement, no private keys and no signing.
- **Code integrity is what is listed above and no more.** The other exports of `CI.dll` answer
  `STATUS_NOT_IMPLEMENTED`. Nothing is revoked - neither a certificate nor a digest Windows has banned -, page
  hashes are not checked, and the roots are those of the machine's root stores, not the ones `CI.dll` has built
  in: a driver that is signed under another root through a cross-certificate of Microsoft's does not validate as a
  driver image. `PolicyInfo` and what it points to are laid out as they are known from drivers that use them,
  which `CI.dll` does not document. Of catalogs, only those of the system's directory are read, once: one that is
  added later is not seen, a catalog is found by the digest alone - the kinds of catalog the arguments of
  `CiVerifyHashInCatalog` choose among are not told apart, beyond a mask that names none -, which of two catalogs
  that list a digest Windows names is not known, and only an image is looked up, by its Authenticode digest. A
  file is signed through a catalog only when the root has the catalog of that very file: the files and the
  catalogs of a root have to come from the same Windows. The emulator itself still loads any driver without
  looking at its signature, so the routines of `SeRegisterImageVerificationCallback` are registered after the
  checks Windows makes and never called.
- **Without the root's `ntoskrnl.exe`, the kernel's code is stubs.** A driver that reads, disassembles or checksums
  the functions of `ntoskrnl.exe`, looks for the service table, or expects its own code to be checked by the kernel,
  sees that there is no kernel. So does a driver that searches the kernel's code for the instructions of a routine or
  a variable the kernel does not export: it finds none.
- **With it, the kernel's code is there and, but for the routines that raise breakpoints, does not run.** Of the
  routines the kernel does not export only the ones listed in "The kernel of the emulation root" work, and only with
  the symbols; the others answer `STATUS_NOT_IMPLEMENTED`. The variables it does not export hold what the file has,
  not what Windows puts there while it starts, apart from the ones the debugger data block names that the emulator has:
  a driver that finds `PspCidTable` or `PiDDBCacheTable` by searching the code finds them empty. An entry of the PFN
  database has the fields listed above and no others, and it is made when it is read, so a write to it is lost. The
  interrupt descriptor table and the system call registers point into the image, not at the kernel's handlers, and
  the sections Windows discards after it starts (`INIT`) stay mapped. Only what a driver reaches through exports, the
  routines above and the structures listed earlier is emulated.
- `IoCreateFile`, `IoCreateFileEx` and `IoCreateFileSpecifyDeviceObjectHint` are `NtCreateFile` with the arguments
  they share; what they say beyond that is ignored. Rundown protection keeps one count for all processors, and a
  mutant does not remember that it was abandoned.
- **The plug and play manager is minimal.** A driver gets one device of the root bus, once. There are no other
  buses and no hardware resources, so a driver for real hardware refuses its device or finds nothing to drive.
  Devices are never stopped or removed. The children a bus driver reports are not enumerated
  (`IoInvalidateDeviceRelations` does nothing), so no driver is ever loaded for them. A program cannot look devices
  up through SetupAPI or the configuration manager; it has to know the name of the interface or the driver's
  symbolic link.
- **There is no power manager.** The system never sleeps and no power request is ever sent to a device.
  `PoRequestPowerIrp` fails with `STATUS_NOT_SUPPORTED`, so a driver that powers its device down while it is idle
  finds that it cannot.
- Of the Windows Driver Frameworks, only KMDF runs, and of that what a driver without hardware uses was tested:
  control devices, devices on the root bus with their start, device interfaces, files, queues and requests. Requests
  to other drivers through the framework's I/O targets were not tested, class extensions do not bind
  (`WdfVersionBindClass`), and UMDF drivers do not run.
- **The secure platform is not all of what Windows has.** Memory integrity is enforced for the pool and for the
  images that are loaded, and nothing more: no signature is checked against a code integrity policy, there is no
  second level of address translation behind the protection of a page, and the secure kernel is not there to be
  called. The TPM has no private keys behind the public parts it shows. It does not create keys, sign, quote or seal (`TPM_RC_COMMAND_CODE`), so a driver that has the TPM
  prove itself - an attestation that leads to the manufacturer's certificate - is not satisfied. There is no
  endorsement certificate, no log of the measured boot (`Tbsi_Get_TCG_Log`) and no `\Device\TPM`. A program has no
  TPM at all: `tbs.dll` is not in the emulation root, and its way to the device is not emulated. The firmware's key
  databases (`PK`, `KEK`, `db`, `dbx`) are not there, the ACPI tables have no `TPM2` table, and Windows reports no
  second level address translation under its hypervisor where the emulator still does.
- **Callbacks for handles** are asked about the handles a program opens or copies itself. The handles that come with
  a new thread or a new process are not announced, nor are the handles drivers open. A program has one handle per
  object here, so the access that was left of the latest handle to an object is the access of all its handles to it.
  Only the system calls listed above check the access; a handle that lost a right no call of the list needs still
  has it in effect.
- **Callbacks for the registry** are not told of enumerating and querying keys, renaming, flushing, security,
  hives, transactions or the closing of a key handle, and not of what drivers do to the registry themselves. The
  names of keys are in the case the emulator's registry keeps them in, lower case below the root. A callback after
  the operation cannot change its result, and contexts attached to key objects (`CmSetCallbackObjectContext`) are
  not supported.
- The routine for processes cannot refuse a process: the process is there when the routine is asked.
- Only the fields of the process and thread objects that `kernel_layout.hpp` lists are filled in. A driver that
  reads another field reads zero.
- **The threads of other processes are only objects.** Nothing runs them: their kernel stacks are out of memory,
  they have no TEB and no `Win32StartAddress`, all of a process's were created when the process was, and they
  have waited since the system started. The one stack that is in memory, of the first thread of the System
  process, has nothing in it, where a thread that waits has the frames it waits in. A process that is out of
  memory says so in `KPROCESS.StackCount` alone, not in the flags of its `EPROCESS`. Without a populated system
  the System process has no threads but the ones drivers start.
- **A thread whose wait is over stays waiting until it runs again**: the emulator finds out that a wait has
  ended when it looks for a thread to run, so no thread is seen ready because the object it waited for was
  set, and none is ever standby. What a thread waits on is asked each time the scheduler chooses a thread, not
  told when it is set: the thread's wait blocks (`WaitBlockList`) and the lists of the threads that wait on an
  object are not kept, so code of the kernel itself that sets an object wakes nobody at that moment. Frozen
  threads are not told from suspended ones.
- **The threads of the idle process never run.** No processor of the emulator idles in its idle thread, and no
  DPC is handed to the thread for long DPCs: their stacks are in memory and empty, and where the root has no
  kernel they begin at the address a worker of the kernel begins at. Without a populated system a processor has
  its idle thread alone, since the ids of the other two are the program's to take there. Beyond 64 processors
  the others have no such threads either.
- **Every thread runs in the one address space the emulator has.** Attaching to another process changes what the
  thread and CR3 say, not the memory the thread reads, and a thread of the System process reads the program's
  memory without attaching to it. `NtCurrentProcess()` names the program on every thread, a thread of the System
  process included, and a thread a driver creates in the process a handle names is a thread of the program. The
  thread that carries out the close of a file is a thread of the program that the program is not shown, where
  Windows sends those requests in the thread that closes the handle.
- **The objects of threads are never freed**, since the references drivers take to them are not counted: a
  thread whose last handle is closed leaves the lists and the table, and its `ETHREAD` stays. In `PspCidTable` the references an entry counts are never taken or given back, the entries
  that are free are zero and not chained into the table's list of free entries, and how many references a fresh
  entry has is as for a process's handles, not read from this table on a running Windows. An id of 0x80000 or
  more is not in the table, which is one directory of pages, and without a populated system the program still
  has the process id 0x1000, which is filed and found here and would not be on Windows.
- Of the processor control region and its control block only the fields listed above are filled in; the rest is
  zero. Nothing is ever queued on a processor, the next thread it names is none, and the queued spin locks are
  never taken.
- **The page tables are for reading.** They are made from the emulator's memory whenever they are read, so what a
  driver writes to them changes nothing (the log says so once), and the processor does not walk them: `SMEP` and
  `SMAP` are bits in `CR4` and nothing more. There are no large pages and no global pages. Only the program's
  address space has a user half; the directories of the other processes map the kernel half alone. A page keeps its
  frame for as long as the emulation runs.
- **A view of a section in system space is a copy.** Two views of a section do not share memory, a view does not
  follow the file, and what is written through it is not written back.
- **A file object is what is listed above, and the file system behind it answers what is listed above.** A
  request to control the file system (`IRP_MJ_FILE_SYSTEM_CONTROL`), to open a file
  (`IRP_MJ_CREATE`), or about extended attributes, security or quotas is refused with
  `STATUS_INVALID_DEVICE_REQUEST`, and so is every request about a file object that is not a file's or a
  directory's; Windows answers them. A write or a change goes through the handle the file was opened with, so
  it is refused with `STATUS_ACCESS_DENIED` where that handle may not write or delete - a file system does not
  ask, the I/O manager did when the handle was made - and where the guest may not write to the file at all
  (the emulation root without `--root-mode rw`). A rename takes effect when the file is closed, not when the
  request is completed; one into another directory (with the file object the I/O manager opens for it), a link,
  a short name, the valid length and the names of streams are not done, and the times and attributes of
  `FileBasicInformation` are accepted and not kept. `FO_FILE_MODIFIED` and
  `FO_FILE_SIZE_CHANGED` are not set. The locks of a file's ranges are kept by the emulator, not in the
  structures FsRtl has for them: `FILE_OBJECT.LastLock` stays empty, a request that waits does not have the
  lock information in `IoStatus.Information` as FsRtl leaves it there, and an oplock does not stand in a lock's
  way because there are no oplocks. The rules are those a real Windows 11 showed for the system calls and those
  of the kernel's FsRtl routines for what only a driver can ask - another process, a request that stays
  pending. Of cancelling, what is not there: a thread that ends cancels its lock
  requests but not the requests drivers keep for it; `FILE_OBJECT.IrpList` and the thread's list of requests
  are empty; `NtCancelIoFile` does not wait for the requests it cancelled, which here are over when their
  cancel routines return; and a thread that is at a raised interrupt level is switched away from like any
  other, so a spin lock keeps nobody out. What a write that
  pages does at the end of the file, and the status of a name that is a path, are as the published sources of
  Windows' file systems have them, not read from this build of `Ntfs.sys`. Fast I/O answers the three queries
  about a file and the four routines for locks, and declines the rest: no read or write goes around a request,
  and `FastIoQueryOpen` does not open. The table is the 0xE0 bytes of the kernel's type; `Ntfs.sys` of build 26200
  has two more routines after it, which are not there. A request always
  completes before `IoCallDriver` returns, but for a lock that has to wait. The devices of a volume are the two a file object names: the filters
  Windows
  has between them and above them are not there, their flags and stack sizes are those such devices are known
  to have, not read from a running Windows, and the volume's own device refuses every request, where Windows
  reads the volume's sectors. The drivers the kernel plays have their routines in their modules, but each routine
  is a stub of the emulator: those of every driver but the file system refuse the request, whichever function it
  is. Their driver objects have no `DriverUnload` and no
  `HardwareDatabase`, and which of them takes devices from the plug and play manager is not modelled. The driver
  of a device that is not among them still has the kernel's image for its own.
  What NTFS keeps behind the common header of `FsContext`, and in `FsContext2`, is not there; the header's version
  is not established. The cache is not modelled: `PrivateCacheMap` and `SharedCacheMap` stay empty, and a data
  section exists only for a section a program made. A control area is its first fields. A file object is brought
  up to date when a driver asks for it by its handle, not while the driver holds it. `EPROCESS.SectionObject` is
  empty, and only the program's process has an image file. `ObQueryNameString` knows files, devices and drivers;
  the status for a buffer that takes a device's name and not the file's is as it is commonly described, not read
  from the kernel. Only file objects are counted: the other objects stay for good, as before.
- **A listed module is an image with nothing in it.** What a populated system lists beyond the modules the
  emulator has functions of is a header, three or four sections and filler: no code of the driver, no exports,
  imports, resources or unwind data, and the characteristics of a DLL whatever the module is. A driver that
  reads a routine of such a module, or compares the rest of its header with the real file's, finds that; the
  checksum in the header is the real file's, not one of the image the emulator built, and the file the emulator
  supplies for a module is that image, not the driver. The paths, sizes, time stamps and checksums are those of
  one Windows 11 (the files that come with `ntoskrnl.exe` 10.0.26100.9711), not of the files of the emulation
  root: beside the kernel of a root made from another build they are the modules of this one. The dispatch
  tables of the drivers the kernel plays come from the same files.
  The images take about 60 MB of the kernel half on a populated system.
- **The handle table is made when a driver asks for it**, with the two routines above: a driver that reads
  `EPROCESS.ObjectTable` without them finds no entries. The emulator's handles have the kind of their object in
  their high bits, so the table is a directory of directories where Windows would need one page. Only the program
  has handles: the table of the System process is empty, every process handle names the program, and the objects
  behind handles other than threads, processes and files are blank but for their header. What a driver writes to
  an entry, other than the access it takes away, is lost when the table is made again.
- `STATUS_PENDING` from a synchronous handle is not waited for.
- DPCs and work items run on threads of their own, not at `DISPATCH_LEVEL`, and a wait in the kernel is never ended
  by an alert or an APC.
- `ProbeForRead` and `ProbeForWrite` accept every address, and spin locks and other locks do nothing.
- `DriverUnload` is not called when the process exits.
- A process with drivers cannot be saved to a snapshot.

## Tests

`src/samples/test-driver` is a small WDM driver built with MSVC without the WDK. Its import library is generated from
`ntoskrnl.def`, and its structure layouts are checked with `_Static_assert`. `src/samples/driver-test-sample` is its
client. It checks the device, symbolic link, buffered, direct and neither I/O, work items, `IoCallDriver` between
devices, a completion routine, `ReadFile` and `WriteFile`, privileged instructions in ring 0 and the kernel half of
the address space. It has the driver read the process, the thread, the lists and the system registers the way drivers
do - at fixed offsets and with `rdmsr` - and compares that with what the program is told. It has the driver register
notification routines, starts a thread and loads a library, guards a read of a bad pointer, starts a system thread and
looks for it among its own, and unloads the driver and loads it again. It has the driver describe the machine under
it: the processor control region through `GS`, the images `RtlPcToFileHeader` finds, the kernel's export directory
and what `MmGetSystemRoutineAddress` finds, `CI.dll` and `cng.sys`, rundown protection, a mutant taken twice by its
owner, a file opened with `IoCreateFileEx`, pages from `MmAllocatePagesForMdl`, and the path its image is recorded
under. It has the driver read and write model-specific registers - one the processor does not have, one of the other
vendor's processors, one of the hypervisor, `IA32_DEBUGCTL`, `IA32_PRED_CMD`, the time stamp counter and `IA32_LSTAR` -
and compares the checksum and time stamp of the driver's header with its entry of `SystemModuleInformationEx`, whose
format it checks. It has the driver set and cancel a timer, wait for one, and raise `INT 0x20` in ring 0. It has the
driver capture its own state with `KeCapturePersistentThreadState` and checks the dump against what the driver finds
itself, and has it ask `MmIsAddressValid` about its code, the pool and `NULL`. It has the driver find where the page
directory maps itself from `CR3`, read the entries of its code, of pool and of a mapping of `MmMapIoSpace` there,
copy physical memory and lock pages, and checks what it found against `SystemBasicInformation` and against each
other; it reads the PFN database's entries of a page and of the page directory and compares them with the page
tables. It has the driver open the system's `ntdll.dll`, ask its file object for the file's size, and map it into
system space as an image and as data, and compares what the driver read there with the file and with the program's
own `ntdll.dll`. It has the driver change the base priority of the calling thread and register for the verification
of images. It has the driver hash the test vectors of the standards with `cng.sys`, verify the ECDSA signature of
RFC 6979 and an RSA signature, and a changed one of each. It has the driver walk the program's handle table with
`ExEnumHandleTable`, look an entry up as the kernel does, find the type of the object behind it, and take access
from a thread handle, which the program then finds gone. It has `CI.dll` verify the signature of a file of Windows
and compares the digest with the Authenticode digest the program computes itself, the certificates with Microsoft's,
and the time stamp with the signer's time; another digest, another algorithm and a changed signature are refused,
and the system call that validates a file as an image agrees. It opens a file of Windows twice and another file
once and has the driver read the `FILE_OBJECT` behind each handle: the flags, the access and the sharing are those
of each open, the offset is where the program stopped reading, two opens of a file share `FsContext` and another
file has its own, the VPB has the serial number the program is told for the volume, the header has the file's size,
a file a module is mapped from has an image section and one that is only read has none, `ObQueryNameString` gives
the name `NtQueryObject` gives the program, the process's image file has the name of the program's own file, and a
file the driver opens, holds and closes still tells its size. It has the driver read the system's `ntdll.dll`
through requests to the file system - one the I/O manager builds, one of the driver's own with a completion
routine, one that pages through a memory descriptor list - and compares what comes back with what the program
reads at the same places, the size and the name the queries tell with the file's, the serial number with the
volume's, and the entry the directory lists with the file; a read that is not in whole sectors, one at the end
of the file and one of the directory are refused as Windows refuses them. It has the driver walk the kernel's
list of modules, read the header of each and find each by an address inside it, and compares the list with the one
the program is shown; the driver objects behind a file and behind the device of named pipes are in `Ntfs.sys`,
`volmgr.sys` and `Npfs.sys`, each with the major functions that driver has on Windows and the rest at the
kernel's routine. The file system has the table of fast I/O that Ntfs has, in its image, and the driver of pipes
its own in the pool; the driver calls the file system's fast queries for `ntdll.dll`, and the size, the
attributes and the time of the last write they tell are those the program is told for the file. Every module
has a time stamp and a checksum in its header and the same in its entry, `SystemModuleInformationEx` tells the
program a checksum for each, and the header of the file of `Ntfs.sys` on the disk is the one the driver reads
of the module in memory. It has the driver find `PspCidTable` through the debugger data and look ids up in it as
the kernel does: the program's process, the calling thread and the System process are there, every entry names
an object with the id it is filed under, every process of the active list is found, a thread the program starts
is there while it lives and gone once it has ended, and the kernel's three lookups agree with the table. It has
the driver walk the two lists of threads of the program, of the System process and of every other process, and
compare them with the count of each process and with the table of ids; look for a thread that has ended while
the program still has a handle to it, and again once the handle is closed; and start a thread that tells whose
thread it is, where it began and which page directory its processor has, attaches itself to the program, to the
System process from there, and comes back. It has the driver read what the threads do: the calling thread runs,
a thread that waits for an event, one that sleeps and one that is suspended each say for what and in which
mode they wait, a thread that has ended is terminated without a stack, the driver's own thread finds the thread
that waits for it waiting in the kernel for the reason it gave, and every process counts the stacks of its
threads that are in memory. It has the driver go through the control block of every processor: the idle threads
are threads of one process that is not the System process and is in no list, each has the id 0 and its
processor's number and runs unless the processor runs another thread, the two threads with ids are named, bound
and filed in the table of ids, the idle process has all of them in its lists, and they are the threads the
program is shown for it. It has the driver wait and tell how each wait ended and after how much interrupt time:
for an event nobody sets, with a timeout and with none to spare; for a delay; for an event the routine of a timer
sets while every thread waits; and for any and for both of two events another thread sets one after the other.
It has the driver keep requests of the program and the program cancel them: one with a cancel routine, by its
`OVERLAPPED`, which the routine finds marked cancelled, with the cancel spin lock held at `DISPATCH_LEVEL` and
the level before in `CancelIrql`, and completes; one without a routine, which is marked once and stays until the
driver completes it; one by `CancelIo` of the thread that asked; and one a thread waits for in the call through a
synchronous open, by `CancelSynchronousIo`. `CancelIoEx` finds nothing for another `OVERLAPPED` or a second time,
the cancel spin lock raises the level and gives it back, and `IoCancelIrp` answers `FALSE` for a request nobody
gave a routine. It has the driver keep a cancel-safe queue whose six routines note that they ran and at which
level, and compares their order with the kernel's: a request is queued under the lock, marked pending and given a
cancel routine; cancelled, it is taken out under the lock and handed over once the lock is let go; the driver gets
the first of two back, which nobody can cancel then, and nothing from an empty queue; a context names its request
until the request leaves the queue, by `IoCsqRemoveIrp` once or by being cancelled; a queue of the extended kind
refuses a request; and a request that was cancelled before it is queued comes straight back as a cancelled one.
The handle to the device is signaled when a request made through it without an event is over, and not before.
In
`DriverEntry` the driver starts a
system thread and waits for it. That is 228 checks with the driver preloaded, and one
more with the `load` argument, which loads it through `NtLoadDriver` first. With the `kmdf` argument it runs its 12
checks of `src/samples/kmdf-test-driver` instead, on the framework of the emulation root. With the `pnp` argument it
loads that driver as a plug and play driver and runs 12 other checks: the device opens through the interface the
driver registered, the framework told the driver of the device's start in the right order, the driver found its
device's bus and its key in the registry, requests are answered, and the driver is not unloaded while it has its
device. With the `callbacks` argument it runs 25 checks of the callbacks for handles and for the registry: the
kernel refuses the callbacks of `test-driver.sys` and takes those of `test-driver-ic.sys`, the same driver linked with
`/INTEGRITYCHECK`; the driver takes the right to write the process's memory out of a handle to the process and the
right to suspend out of a handle to a thread, and the program finds that it cannot; the driver refuses one value of
a key and takes over another, and neither is set. With the `hypervisor` argument, on a machine without Microsoft's
hypervisor, it runs 11 checks of the driver as a hypervisor (`hypervisor.c`): `VMXON` on each of the machine's four
processors; `VMLAUNCH` on each, after which the driver's own CPUID is answered by its exit handler; the program's
CPUID in ring 3 answered by it too, on every processor and in a thread that starts afterwards; a write to a page the
hypervisor has protected in its extended page tables, which comes out with the page's physical address and goes
through once it is let; a page it puts another frame under, which reads as that frame; every exit served; and
`VMXOFF` on each processor, after which the program's CPUID is the processor's again. Under Microsoft's hypervisor it
runs 3: the processor shows no extensions and the driver leaves it alone. With the `secure` argument, on a machine
started with
`--secure-platform`, it runs 13 checks of the platform as the driver finds it: secure boot from the system and from
the firmware's variable, code integrity enforced by the hypervisor, the secure kernel, the hypervisor, a TPM 2.0 that
names its family and manufacturer and shows its endorsement key, code in the pool that does not run, and
`test-driver-wx.sys` - the driver with code that can be written - that is not loaded. With the `catalogs` argument,
on a root that has the catalogs of the Windows its files come from, it runs 9 checks of a file of Windows that
carries no signature: `CI.dll` finds it signed and computes the Authenticode digest the program computes itself,
the catalog `CiVerifyHashInCatalog` names is a file of the catalog directory in which the program finds that
digest, and the one it names for the file's SHA-1 digest holds that one, the catalog's signature leads from
Microsoft Windows to one of Microsoft's roots, what no catalog lists is refused, and the program itself, which no
catalog lists, is not signed. With the `writes` argument, where the guest may write to `C:\` (`--root-mode rw`),
it runs 26 checks. Nine are of a file the driver makes in `C:\sogen-scratch` through requests to the file system: a write
the I/O manager builds and one of the driver's own past the end, a write that pages across the end of the file
and one past it, a write at the end and one of no bytes, a new end of the file, the lazy writer's kind of it and
a new position, a write to the directory and a name that is a path, a new name, and the mark that deletes the
file. The program then reads the file under its new name and compares every byte and the length with what the
driver was to write, and finds the file gone after the mark. Seventeen are of the locks of a file's ranges, on a
file the program has open twice: the driver asks for locks by requests and by the file system's fast I/O
routines, for the program and for the System process, with keys and without, and reads and writes through
them; a request of its own waits and is completed with the lock by the unlock that frees the range, another
ends when all the locks of its owner are let go, a third has the file system's cancel routine and is ended by
`IoCancelIrp` without the lock, and one that is cancelled before it is sent ends at once; a thread of the program that waits in `NtLockFile` gets its
lock when the driver lets the range go, a request of the driver that waits gets its lock when the program
does, and ends without one when the program closes the handle it was made through; a directory, a range past
the last offset and an unknown kind of lock request are refused with the statuses of Windows; and the file is
gone when the program has closed its handles and deletes it, since a file object goes with the last handle of
its open unless a driver holds it. `KernelDriverTest` in `windows-emulator-test` runs
all eight, the last in a directory of the host; the two on the
framework are skipped where the root has no `Wdf01000.sys`, and the one of the catalogs where it has no catalogs.
Like the other emulation tests, it needs `EMULATOR_ROOT`.
