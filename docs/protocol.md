# The protocol between the fuzzer and the target

A target that is built with [`splicefuzz cc`](cli.md#splicefuzz-cc) has a small runtime in it. The runtime counts which edges of the program an input reaches, in memory that the fuzzer owns. It can also be a *forkserver*: the target is started once and creates a child for each input, or one child for many. This document says what is in the shared memory, which messages go through the channel, in which order things happen, and what each side may believe. It is meant to be enough to write another runtime.

This is version 2 of the protocol. Version 1, of splicefuzz 0.3.0, had only the shared memory. The layouts of the two regions have not changed apart from the number of the version. Since splicefuzz 0.6.0 there is also [the comparison log](#the-comparison-log), which a target can have or not. It has a flag and not another version, so a target of 0.5.0 still works.

On the side of the fuzzer, there are two users:

- `ForkExec` starts a process for each input, and uses only the shared memory. [`showmap`](cli.md#splicefuzz-showmap) uses it, and [`fuzz`](cli.md#splicefuzz-fuzz) does to confirm a finding, or for every input if it is asked to.
- `Session`, in [`splicefuzz-exec`](../crates/splicefuzz-exec), uses the channel. The executors `Forkserver` and `Persistent` of `fuzz` are built on it. No other command uses it.

The one definition of every number here is the crate [`splicefuzz-proto`](../crates/splicefuzz-proto/src/layout.rs). `cargo xtask proto-header` writes the C header of the runtime from it, and CI fails if the two differ.

## Guards and positions

Clang puts a *guard*, a number of 32 bits, at each edge of the program ([ADR 0004](adr/0004-instrumentation-with-stock-clang.md)). The runtime gives the guards the numbers 1, 2, 3 and so on, in the order in which their modules register ([ADR 0005](adr/0005-numbered-guards-and-exact-map.md)). A module is the program itself or a shared library. The number of a guard is its position in the map, so two edges never share one.

Position 0 is for guards without a position of their own.

## The variables

| Variable | Value |
| --- | --- |
| `SPLICEFUZZ_MAP_FD` | Number of the descriptor of the coverage region, in decimal |
| `SPLICEFUZZ_TABLE_FD` | Number of the descriptor of the table of addresses, in decimal. It is optional, and is only looked at if there is a coverage region |
| `SPLICEFUZZ_LOG_FD` | Number of the descriptor of [the comparison log](#the-comparison-log), in decimal. It is optional, and only a runtime that announced the log looks at it |
| `SPLICEFUZZ_CONTROL_FD` | Number of the descriptor from which the target reads commands, in decimal: the reading end of a pipe |
| `SPLICEFUZZ_STATUS_FD` | Number of the descriptor to which the target writes reports, in decimal: the writing end of another pipe |
| `SPLICEFUZZ_INPUT_FD` | Number of the descriptor of the [input region](#the-input-region), in decimal |

The last three are for [the channel](#the-channel). The fuzzer refuses all six names in the environment that a user gives to a target.

The descriptor of a region is a memory file (`memfd_create`) that the fuzzer made. The coverage region, the table and the comparison log must be open for reading and writing. All of them must have the seals `F_SEAL_SHRINK`, `F_SEAL_GROW` and `F_SEAL_SEAL`. With the first two, neither side can get a SIGBUS from the other. The third one keeps a target from adding a seal against writing, which would leave the next target without a map.

The runtime maps each file, closes the descriptor and leaves the variable empty. The program then gets the same numbers of descriptors as without a fuzzer. A program that the target executes finds no region: its guards would have the numbers of other edges. A child made with `fork` keeps the map and counts in it.

An empty variable is the same as none.

## The coverage region

Numbers have the byte order of the machine. Both sides always run on the same one.

| Position | Size | Field |
| --- | --- | --- |
| 0 | 8 | Magic number: the bytes `splcfmap` on a little-endian machine |
| 8 | 4 | Version of the protocol: 2 |
| 12 | 4 | Flags |
| 16 | 4 | Guards of the modules loaded at the start, also those without a position |
| 20 | 4 | Guards of the modules loaded later. None of them has a position |
| 24 | 8 | Not used |
| 32 | 4064 | Not used. A reader ignores it |
| 4096 | the rest | One byte for each position, from position 0 |

| Flag | Meaning |
| --- | --- |
| 1 | The map is fixed: every module loaded at the start has registered |
| 2 | An instrumented module was loaded after that, with `dlopen` |
| 4 | The region has no position for some guards |
| 8 | There are more than 256 instrumented modules. The guards of the rest have no position |
| 16 | The program has [the comparison log](#the-comparison-log) |

A region for *n* guards has 4096 + *n* + 1 bytes. A region of exactly 4096 bytes asks for a greeting.

A count goes from 0 to 255 and stays there. Two threads that hit the same edge at once can lose a hit.

The fuzzer clears the header and the counts before each execution.

## The table of addresses

It says where each guard is, for a person or a symbolizer. It has 64 + 16 × *n* + 256 × 1024 bytes for *n* guards.

The header:

| Position | Size | Field |
| --- | --- | --- |
| 0 | 8 | Magic number: the bytes `splcftab` on a little-endian machine. It is written last |
| 8 | 4 | Version of the protocol: 2 |
| 12 | 4 | Flags. 1: the table is too small for the guards, and has no modules. 2: more than 256 modules are loaded, and the rest are missing |
| 16 | 4 | Number of guards |
| 20 | 4 | Number of modules |
| 24 | 40 | Not used |

Then an entry of 16 bytes for each guard, from guard 1:

| Position | Size | Field |
| --- | --- | --- |
| 0 | 8 | Address of the edge in the process, or 0 if it is not known |
| 8 | 4 | Flags. 1: the edge is the start of a function |
| 12 | 4 | Not used |

Then a record of 1024 bytes for each module that is loaded, also those without instrumentation, in the order that `dl_iterate_phdr` gives:

| Position | Size | Field |
| --- | --- | --- |
| 0 | 8 | Load bias: what was added to the addresses of its file |
| 8 | 8 | First address |
| 16 | 8 | Address after the last one |
| 24 | 4 | Length of the path |
| 28 | 4 | Flags. 1: the path was longer, and its end is missing |
| 32 | 992 | Path, without a zero at the end. It is empty for the program itself |

The offset of a guard is its address minus the bias of its module. It does not change when the program is loaded somewhere else, and it is what `llvm-symbolizer --obj` expects.

An address is not known if some file of the module was compiled with the guards and without `pc-table`: nothing then says which addresses belong to which guards.

## The order of events in the shared memory

1. **The greeting.** The fuzzer starts the target with a coverage region of 4096 bytes. The runtime counts the guards of every module loaded at the start, writes the header and calls `_exit(0)`. **`main` does not run**, and no input is needed. The fuzzer gives it a deadline and ends what it left running, as in an execution.
2. If the fuzzer wants the table, it sends another greeting with a table of the right size.
3. The fuzzer creates a region with a position for each guard, within a maximum of its own.
4. For each execution it clears the region, starts the target with it, waits for the end, ends every process that the target left, and then takes the counts. It takes them also if the header is missing or damaged. If a process could not be ended, the next execution gets a new region, because the old one may still have a writer.

Inside the target:

1. The constructors of the shared libraries run first. Each instrumented one registers its guards, and they get their numbers. The first one that registers makes the runtime read the variables, so the constructors of the libraries are counted too.
2. The guards of the program register. Clang does it in a constructor with the priority 2.
3. The constructor of the runtime, with the priority 101, completes the table and fixes the map. In a greeting, the process ends here. **The constructors of the shared libraries have already run in a greeting**, and those of the program with a priority below 101. The other constructors of the program have not.
4. If there is a channel, this constructor also takes its variables, so that nothing of the program finds them.
5. The other constructors of the program and `main` run. [The forkserver](#where-the-forkserver-starts) starts among them, if there is a channel. A module that registers from now on is late: its guards stay at 0.

Whatever ends the process, the counts are already in the memory of the fuzzer. A crash, `_exit` and SIGKILL lose nothing.

## The comparison log

A target that is built with [`splicefuzz cc --cmp`](cli.md#splicefuzz-cc) can say what it compares: the operands of its comparisons of integers, the cases of its `switch` statements, and what it gives to `memcmp`, `bcmp`, `strcmp`, `strncmp`, `strcasecmp` and `strncasecmp`. The reasons for all of this are in [ADR 0013](adr/0013-comparison-log.md). `splicefuzz showmap --cmp` asks for it, and so does `fuzz` with [`--cmp` or `--auto-dictionary`](cli.md#what-the-target-compares).

The target says that it has the log with a flag in [the header of the coverage region](#the-coverage-region), and the fuzzer gives a log only to a target that said so in the greeting. If the flag is a lie, the fuzzer has made a region that nobody uses.

### The region of the log

It is a region like the others, with the same seals, and always has 393 312 bytes: a header of 96 bytes and 4096 records of 96 bytes.

| Position | Size | Field |
| --- | --- | --- |
| 0 | 8 | Magic number: the bytes `splcflog` on a little-endian machine |
| 8 | 4 | Version of the protocol: 2 |
| 12 | 4 | **Written by the fuzzer.** 1: record the comparisons of the next input. 0: do not |
| 16 | 4 | Number of records |
| 20 | 4 | Not used |
| 24 | 8 | Comparisons that were equal to a record of the same place |
| 32 | 8 | Comparisons that are missing because their place had as many records as it may |
| 40 | 8 | The same, because there were as many places as there may be |
| 48 | 8 | The same, because there were 4096 records |
| 56 | 8 | The same, because their code was loaded after the start |
| 64 | 8 | The same, because another comparison was being recorded |
| 72 | 24 | Not used |

A record:

| Position | Size | Field |
| --- | --- | --- |
| 0 | 8 | Offset of the place in its module |
| 8 | 8 | Length. For memory, how many bytes the program compared, which is not 0. For strings, the limit of the call, or 2^64 - 1 if it has none. For numbers, 0 |
| 16 | 4 | Module: its index among the records of [the table of addresses](#the-table-of-addresses) |
| 20 | 1 | Kind. 1: two integers. 2: a case of a `switch`. 3: memory. 4: strings |
| 21 | 1 | Bytes of each number: 1, 2, 4 or 8. For memory and strings, 0 |
| 22 | 1 | Flags. 1: the first operand is a constant. 2: upper and lower case are the same. 4: the first operand goes on after what is here. 8: the second one does |
| 23 | 1 | Bytes of the first operand, at most 32 |
| 24 | 1 | Bytes of the second one |
| 25 | 7 | Zero |
| 32 | 32 | First operand, and zeros |
| 64 | 32 | Second operand, and zeros |

A number has the byte order of the machine. A string has no zero in it: it ends before its zero, or at the limit of the call. For a case, the first operand is the constant and the second one is the value of the `switch`.

**The place** is the address of the call into the runtime, minus one, minus the bias of its module, so that it is inside the instruction that called. It is the same in every run, wherever the program and its libraries are loaded, and `llvm-symbolizer` gives its line. A library that is loaded at the start has a module of its own. Code that comes later, with `dlopen`, has none, because the fuzzer could not name it: its comparisons are only counted.

### When the target records

1. The fuzzer clears the region, writes 1 in the field that it owns, and only then starts the process, sends spawn or sends run. At that moment nobody runs an input.
2. The target looks at the field once for each input, at the same point of the program in every mode: where [the forkserver would start](#where-the-forkserver-starts) in a process for one input, in the child of one input after `fork`, and in a persistent child after it reads run. If it is 1, the target writes the magic number and the version, and records from there on.
3. A persistent child stops recording before it writes done.
4. The fuzzer reads the region when the process has ended, or when the child has said done. It makes one copy and reads only that.

So **what the program compares before it takes an input is not in the log**, in none of the modes: the constructors that come before that point and `LLVMFuzzerInitialize`.

If nobody wants the comparisons, a process for one input gets no log. A target that stays alive gets one at its start, if the fuzzer may want it later, and the field is 0 then.

### What is not recorded

The checks are in this order, and a comparison counts for the first one that it does not pass:

1. **Another one is being recorded** by a thread, or by the code that a signal handler interrupted. Nobody waits.
2. **The code was loaded after the start.**
3. **There are 2048 places already**, and this is another one.
4. **The place has 8 records already**, or 64 if it is a `switch`. A `switch` makes a record for each of its first 64 cases, and the cases after them count here.
5. **An equal record** of the same place is there. It is not lost, and is counted apart.
6. **There are 4096 records.**

The first ones stay. With one thread, which ones they are depends only on the program and the input, and not on the time or on the addresses. With several threads it depends on who comes first.

A comparison with `size` or limit 0 compares nothing and is not counted. A record of bytes is made after the function of the C library came back, so a bad pointer ends the program where it would without the log. After the first difference, the function may not have read the next page. The runtime asks the kernel for what is there (`process_vm_readv`), and if there is nothing the operand is cut.

A process that the target creates with `fork` records in the same log. It has its own memory of what is there, so a record can be there twice.

### Who can write in it, and when

A persistent child whose threads go on after done breaks the rule of this document, as [with the counts](#the-counts-of-a-child). A record of one of them can be half written when the fuzzer copies the region, or be in the log of the next input. A process that is killed in the middle of a record leaves one without a kind.

### What the fuzzer makes of it

`decode_log`, in `splicefuzz-proto`, reads the copy. If the header is wrong, nothing is used:

| What it finds | What it is |
| --- | --- |
| Zeros in the place of the magic number, after an execution that was asked | The program ended before the point where it records, or it lies about having the log |
| Another magic number, another version, or more than 4096 records | Something wrote over the header |

If a record is wrong, that one is left out and counted, and the others are used, because a target that was killed in the middle of one is no reason to lose the rest. Each record has one valid form: a kind, a flag or a number of bytes that is not in the tables above, a module above 255, a length that contradicts the operand, or anything but zero in what is not used makes it wrong.

None of these is an error of the execution, which keeps its verdict and its counts. **What the log says can be false**, as with everything that a target writes.

## The channel

It has two pipes. The fuzzer writes *commands* to the control pipe, and the target writes *reports* to the status pipe. The target is told about both with the variables above, in the same start in which it gets a coverage region of the exact size. So the number of guards is already known, from [the greeting](#the-order-of-events-in-the-shared-memory).

If one of the two descriptors is missing or is not that end of a pipe, the runtime writes one line to the standard error and there is no channel: the program runs once, as in a new process.

### The message

Every message, in both directions, has 40 bytes. That is less than `PIPE_BUF`, so the kernel never mixes the bytes of two writers inside one, and never writes a part of one. Numbers have the byte order of the machine.

| Position | Size | Field |
| --- | --- | --- |
| 0 | 4 | Magic number: the bytes `splm` on a little-endian machine |
| 4 | 4 | Kind |
| 8 | 8 | Generation: the number of a child |
| 16 | 8 | Iteration: the number of an input of a persistent child |
| 24 | 4 | Value. Its meaning depends on the kind |
| 28 | 4 | Guards |
| 32 | 4 | Capabilities |
| 36 | 4 | Zero |

**A field that a kind does not use is zero**, and a message with something else there is refused by the fuzzer. So each message has exactly one form.

Commands, from the fuzzer:

| Kind | Name | Fields | Meaning |
| --- | --- | --- | --- |
| 1 | mode | value: 1 for one child for each input, 2 for persistent children. capabilities: 1 if the input is in the input region | Answers the hello. It is sent once |
| 2 | spawn | generation. value: length of the input, if a child for one input finds it in the input region, and otherwise 0 | Create a child |
| 3 | run | generation, iteration. value: length of the input | Run one input in the persistent child |
| 4 | retire | generation | The persistent child calls `_exit(0)` |
| 5 | exit | | The forkserver calls `_exit(0)` |

Reports, from the target:

| Kind | Name | Fields | Meaning |
| --- | --- | --- | --- |
| 16 | hello | value: version of the protocol. guards. capabilities: 1 if the program has [the driver](#the-driver) | The forkserver is there. It is the first message |
| 17 | refused | value: the reason, below | The runtime cannot go on, and ends with `_exit(1)` |
| 18 | started | generation. value: PID of the child | The child was created. **The PID is for the log.** The fuzzer never sends a signal to it |
| 19 | done | generation, iteration | The persistent child has run the input |
| 20 | ended | generation. value: status of the child, as `waitpid` gives it | The child has ended |

No kind is in both tables, so a command that a target sends back is not a report.

| Reason | Meaning |
| --- | --- |
| 1 | The mode is not one, or the program cannot do it: persistent without the driver, or an input where the program does not read it |
| 2 | The program has the driver, and there is no usable input region |
| 3 | The length of the input is larger than the region |
| 4 | A command is not one, or came when it could not |
| 5 | `fork` failed |
| 6 | There is no memory |
| 7 | `waitpid` failed |

The fuzzer chooses the numbers. The first child has the generation 1, and each one has the next number. The first input of a persistent child has the iteration 1.

### Where the forkserver starts

- **A program with its own `main`**: in a constructor without a priority. It runs after all the constructors that have one, and after those without one that are linked before it. `splicefuzz cc` links it after everything else, so the constructors of the program, in C and in C++, run once. A constructor that still comes later runs in every child, which is slower and still correct. That happens to files that are given after a `--`, and it can happen with `-flto`.
- **A program with the driver**: in the `main` of the driver, after `LLVMFuzzerInitialize`.

A child has only the thread that called `fork`. A program whose constructors start threads does not work under the forkserver.

### The side of the target

The forkserver does one thing at a time. **It never reads the control pipe while a child is alive.**

| State | What it does |
| --- | --- |
| Start | Takes the counts that the program has until now [out of the map](#the-counts-of-a-child), writes the hello and reads one command. If it is a mode that the program can do, it goes on. If it is exit, it ends. Any other is refused |
| Idle | Reads a command. For spawn it calls `fork`, writes started, and waits. Run and retire were for a child that ended before it read them, and are dropped. Exit, and the end of the pipe, end the process with `_exit(0)`. Any other is refused |
| Waiting | Calls `waitpid` for the child, writes ended with the status, and is idle again |

A child for one input closes both pipes, runs the program, and ends as the program does.

A persistent child keeps the pipes and is in a loop:

1. It reads a command. For run, with its own generation and a length that is not larger than the region, it goes on. For retire, and at the end of the pipe, it calls `_exit(0)`. Any other is refused.
2. It copies the input, calls the harness, and frees the copy.
3. If it is not the process that the forkserver created, it calls `_exit(0)`: the harness called `fork` and both processes came back. Otherwise it writes done.

So the round trip of an input does not go through the forkserver, which is the one that reports the end of the child, however it ends.

### The side of the fuzzer

`Dialogue`, in `splicefuzz-proto`, is this table. Anything that is not in it is a violation, and after one nothing else is accepted.

```mermaid
stateDiagram-v2
    [*] --> Launched
    Launched --> Greeted: hello
    Greeted --> Idle: send mode
    Idle --> Starting: send spawn
    Starting --> Single: started, one input
    Starting --> Waiting: started, persistent
    Single --> Idle: ended
    Waiting --> Busy: send run
    Busy --> Waiting: done
    Busy --> Idle: ended
    Waiting --> Retiring: send retire
    Waiting --> Idle: ended
    Retiring --> Idle: ended
    Idle --> [*]: send exit
```

Every `started`, `done` and `ended` must have the current generation, and `done` the current iteration. Before each command, the fuzzer looks at what is in the status pipe already. Between two inputs that can only be an `ended` of the persistent child, which died after its last answer: then the new input was not run, and the fuzzer says so. Anything else there is a violation. Without this step, a report that was written too early could pass for the answer to a command that comes after it.

If the persistent child dies after that step and before it reads the command, its end is taken for the end of the new input. A fuzzer has to repeat a crash in a new process before it believes which input caused it.

### Deadlines

| Wait | Deadline |
| --- | --- |
| hello, started, the end of a child that was retired, the end of a forkserver that was told to exit | One for what is not an input. 10 seconds by default |
| done, or the ended of a child for one input | The one of the input. For a child of its own it counts from started |
| Writing a command | None is needed: the write does not wait. There are never more than two commands that nobody read, so a full pipe means that the target filled it or does not read, and is a violation |

**No pipe is taken for a sign of life.** Any descendant can hold one open, and any can close it. The fuzzer keeps the ends of the target open too, so it never sees an end of file or gets a SIGPIPE. A child has ended if the report says so. The forkserver has ended if the kernel says so, through the pidfd of the process that the fuzzer started itself.

### What the fuzzer does about it

| What happens | What it is | What the fuzzer does |
| --- | --- | --- |
| ended or done, in its turn | What happened to the input | Goes on |
| The deadline of an input passes | A timeout | Kills the target. The session is over |
| Bytes that are no report: another magic number, kind or version, or a field with an impossible value | A violation | The same |
| A hello with another number of guards than the greeting | A violation | The same |
| A report out of its turn, or of another generation or iteration | A violation | The same |
| A status that is not one of a process that has ended | A violation | The same |
| refused | A violation, with the reason | The same |
| A part of a message, and nothing more until the deadline or the next command | A violation | The same |
| A control pipe that is full | A violation | The same |
| Another deadline passes | An error | The same |
| The forkserver ends | An error, with its exit code or signal | The same |

A violation or an error is never a verdict about an input. To kill the target is to kill the process group of the forkserver, which the fuzzer started, and then every process that it adopts. **No signal is ever sent to a number that came from the target.** Then the fuzzer can start another forkserver.

A process that leaves the group and its parent is adopted by the fuzzer. The fuzzer looks for those after each child that ends, and every 100 inputs of a persistent child. A child of the persistent child that is not left by its parent stays until that one ends.

### The input region

It is a memory file with the input of a program that has the driver, in both modes. The fuzzer maps it for writing before it adds the seals `F_SEAL_SHRINK`, `F_SEAL_GROW`, `F_SEAL_FUTURE_WRITE` and `F_SEAL_SEAL`. The last mapping that can write is then the one of the fuzzer, and the descriptor of the target is only open for reading. It has no header. The input is at its start, and **its length is only in the command**. What is after it can be the rest of an earlier input.

The fuzzer passes it in every start of a forkserver, because it does not know yet whether the program has the driver. It never reads it: what it saves comes from its own copy.

### The input of a program with its own `main`

It is the standard input or a path, as in a new process. The forkserver inherits one descriptor, and its children share it, with its offset. Before each spawn the fuzzer writes the new input, sets the length and moves the offset to the start.

This file cannot have a seal against writing, because the fuzzer writes to it. So a target can open it again and change it, also while a later child reads it. It harms its own input and nothing else: the fuzzer does not read the file, and no seal can be added to it that would stop the fuzzer.

### The counts of a child

- **What the program reached before the forkserver started belongs to every input.** The forkserver takes those counts out of the map, and each child adds them again: a child for one input before it goes on, and a persistent child after it reads run. So an input has the same counts as in a new process, from the first input of a child on.
- **A persistent child may write counts between reading run and writing done**, and at no other moment. In between the fuzzer takes the counts and leaves zeros. A thread of the harness that goes on after done breaks this rule, and its counts go to one input or the next.
- Code that runs after the harness, such as a destructor or an `atexit` handler, runs for each input in the other modes. In a persistent child it does not run: a child that is told to end does it with `_exit`. It only runs if the harness itself calls `exit`.
- The header of the region is written once, at the start.

### Signals and descriptors

- **SIGCHLD.** The forkserver sets it to its default, because with `SIG_IGN` the kernel gives no status, and a handler of the program could take it. Each child gets back what the program had.
- **SIGPIPE** is not touched. If the fuzzer is gone, a write of a report ends the process, by the signal or by `_exit(1)`.
- **The end of the fuzzer.** The kernel kills the forkserver with it. Each child asks the kernel to be killed when the forkserver ends (`PR_SET_PDEATHSIG`), and the end of the control pipe ends the ones that wait.
- **Descriptors.** The runtime marks both pipes to be closed when a program is executed, and closes the descriptors of the regions. A child for one input has neither pipe. A persistent child needs them, so the harness can find them and write to them.
- A read or a write that is interrupted or partial is continued.

## The driver

It is the `main` of a program that only has `LLVMFuzzerTestOneInput`, as a harness for libFuzzer. It is [linked on request](cli.md#a-harness-for-libfuzzer).

It calls `LLVMFuzzerInitialize(&argc, &argv)` if the program has it. Then, if there is a channel, it is the forkserver. Otherwise it runs each file of its arguments once, in order, or the standard input if there is none. An argument that starts with `-` is ignored with one line on the standard error. A file that cannot be read ends it with 1.

**The harness gets a private copy of the input**, in a block of the heap with exactly its length, so that AddressSanitizer sees a read of one byte more. For an empty input the pointer is not null.

**What the harness returns is not used.** libFuzzer documents 0, and -1 for an input that should not enter the corpus, and reserves every other value. libFuzzer of clang 23 goes on after another value, and so does the driver. -1 has no effect yet.

## Without a fuzzer

Without `SPLICEFUZZ_MAP_FD`, every guard stays at 0 and counts in one private byte. The program does the same as without instrumentation, only slower. The variables of the channel are looked at also without a map.

If a variable is there and what it names cannot be used, the runtime writes one line to the standard error, `splicefuzz: ignoring `, the name of the variable and the reason, and goes on as if it were not there. In the case of the map, the fuzzer then finds no magic number.

## What each side may believe

**The runtime believes the fuzzer**, once the file has the three seals and at least the size of a header. It writes nothing to a file without them. It checks a command only to stop early if the two sides do not understand each other.

**The fuzzer believes nothing.** The target can write anything in the map and in the table, and any bytes to the status pipe, at any moment, also after it has ended, if a process that it started is still alive. So:

- The fuzzer never has a reference to the shared memory. It copies the bytes and looks at the copy.
- Each number is checked before it is used, and a violation is a typed error of `splicefuzz-proto`, never a verdict about an input.
- A target can lie. It can hide edges, invent them, or say that it has fewer guards than it has. The campaign then wastes time, and nothing else is at risk.
- With the channel, a target can lie about its verdict too. The forkserver is a process of the target, so a target that took it over can say that an input was done, or that a child ended with a signal, when it did not. In a new process for each input the verdict comes from the kernel. `fuzz` believes a crash of a session only if a new process repeats it, and a crash that the target hides is lost.
- A target cannot make the fuzzer wait beyond a deadline, send a signal to another process, or take an old answer for a new one.

What the fuzzer finds in the shared memory:

| What the fuzzer finds | What it means |
| --- | --- |
| No magic number | The target was not linked with `splicefuzz cc`, or ended before the runtime started, or something wrote over the header |
| Another version | The target was built with another version of `splicefuzz cc`. It has to be built again |
| A flag that is not defined | Something wrote over the header, or the target was built with a later version of `splicefuzz cc`. 0.5.0 says this about a target with the comparison log |
| A greeting that is not fixed | The program ended in a constructor of a library, before the runtime had seen all the modules |
| No guards | Only the link used `splicefuzz cc`, and no code was compiled with it |
| More guards than the maximum | The program is too large for the limit of the fuzzer, or it lies |
| A table for another number of guards, with too many modules, cut short, or with an address outside every module | The target wrote over it, or loads other modules each time |
| A region with counts and no valid header, after an execution | The target wrote over the header. The counts are used as they are |

## Changes of the protocol

There is one version for the layouts and the messages. A reader refuses every version that is not its own. The version changes when a reader of the old protocol would misunderstand the new one. In the regions, the fields that are not used are written as zeros or not at all, and a reader ignores them, so they can get a meaning together with a new flag. A flag that a reader does not know is an error, so a new one needs no new version if the target can do without it: the comparison log is one. In a message, the fuzzer refuses them if they are not zero. The version is read before the rest of a hello, because the rest can mean something else in another version.
