# splicefuzz

**English** | [Español](README.es.md)

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18888/badge)](https://www.bestpractices.dev/projects/18888)

A coverage-guided grey-box fuzzer for C and C++ programs on Linux, with its engine written from scratch in Rust. It runs a program with many mutated inputs, keeps the ones that reach new code, and saves the ones that make it crash or hang. It treats that program as hostile, and its campaigns can be repeated from their seed.

The name comes from splicing, the mutation that joins the beginning of one input to the end of another. splicefuzz has had it since 0.5.0.

## Status

**splicefuzz 0.8.0 is guided by coverage and, if you ask for it, by what the target compares its input with. It keeps the target alive from one input to the next, chooses which inputs are worth more changes, says which of the crashes it found are probably the same bug, and runs the target in a sandbox.** What works today:

- `splicefuzz cc` and `splicefuzz c++` compile a program, or a harness of libFuzzer, with stock clang, so that it reports which of its edges an input reaches. AddressSanitizer and UndefinedBehaviorSanitizer are options.
- `splicefuzz fuzz` runs that program on random changes of some seeds, goes on from the inputs that reach something new, and saves the ones that make it crash or hang. It goes through its queue in cycles and changes the most promising inputs more often. With `--trim` it also makes each new one shorter. With `--deterministic`, the same seed and the same number of executions save the same inputs, byte by byte, if the program depends only on its input and nothing times out ([`docs/reproducibility.md`](docs/reproducibility.md)). With `--blind` it takes any program and does not look at the coverage.
- A campaign that was killed goes on with `fuzz --resume`, from the last checkpoint that it wrote. With `--deterministic` it leaves the same files as one that was never cut, however often that happens, if the program keeps nothing from one input to the next ([`docs/cli.md`](docs/cli.md#going-on-with-a-campaign)).
- With `splicefuzz cc --cmp`, the target can also say what it compares: numbers, the cases of a `switch`, and what it gives to `memcmp`, `strcmp` and four more. `fuzz --cmp` looks for one side of each comparison in the input and writes the other one there, and `fuzz --auto-dictionary` learns the words of the program. With them, a campaign gets through a number or a word that is compared all at once, without a dictionary. Neither is on by default, because each one was a little worse on one library of [the ablation](docs/ablation.md#comparisons). `showmap --cmp` lists the comparisons of one input.
- The target runs in one of three ways. A program with its own `main` is started once and makes a copy of itself for each input (a *forkserver*). A harness of libFuzzer runs many inputs in one process (*persistent*). With `--executor forkexec`, each input has a new process.
- What a target that stays alive says about itself is not enough for a finding: each crash and each timeout is run again in a new process, which has the last word. A crash that does not happen there is saved apart, with the inputs that came before it.
- `splicefuzz showmap` lists the edges that one input reaches, with function, file and line.
- `fuzz` also takes dictionaries (`-x`), and joins the start of one input with the end of another when its queue gives nothing new. Each mechanism has a switch, and [`docs/ablation.md`](docs/ablation.md) has what each one is worth, also where it is worth nothing that could be measured.
- `splicefuzz cmin` copies to a new directory a few files of a corpus that together reach exactly what all of them do.
- `splicefuzz lineage` rebuilds a saved input from the seed it comes from, and shows each operation.
- `splicefuzz repro` runs a program once on an input, says how it ended (exit code, signal, timeout or a limit) and reads the report of AddressSanitizer or UndefinedBehaviorSanitizer it left.
- `splicefuzz triage` runs the crashes and the hangs of a campaign again and puts the ones that are probably the same bug in one group. It writes a report in Markdown, JSON and SARIF, and for each group a directory with an input and the command that runs it again. A group is a guess, and [`docs/triage.md`](docs/triage.md#what-this-does-not-tell) says where it fails.
- `splicefuzz tmin` makes one input smaller while it shows the same bug, or while it reaches the same edges.
- `splicefuzz doctor` says what the host offers, and what to do about what is missing: kernel, namespaces, Landlock, core dumps, clang and its sanitizers.
- The parser of the reports of the sanitizers and the rules of the groups are a library of their own, [`splicefuzz-triage`](crates/splicefuzz-triage), which treats a report as hostile text.

What it does not do yet: `fuzz` does not group or minimize the crashes by itself, `triage` and `tmin` do it afterwards. It only gets through a comparison if the program compares the bytes of the input as they are. A value that is changed first, such as a number in decimal, or a change that needs a new checksum, still stops it ([`docs/roadblocks.md`](docs/roadblocks.md#what-comparisons-do-not-buy)).

**The target runs in a [sandbox](docs/cli.md#sandbox), and splicefuzz gives up its own rights too**, as far as the system allows it:

- **What you get.** The target writes only in its own temporary directories and in what `--sandbox-write` names. It does not find your home directory, has no network, sees no other process, and nothing that it starts outlives it. It has limits on its memory, on its processes and on the size of each file. The process that reads what it writes can write only in its output and execute nothing.
- **What stays open.** Where namespaces are denied, as in most containers, Landlock still denies those writes and your home directory, and less of the rest. A target can read what is outside of your home and is not hidden. Resident memory has no limit. An error in the kernel crosses all of it. Without Landlock and namespaces there is no sandbox.

The output says what was in place, `--sandbox require` refuses to run without all of it, and `splicefuzz doctor` says what is missing and what to do about it. [The list of what stays open](docs/threat-model.md#what-the-sandbox-leaves-open) is complete as far as we know, with a test for each promise next to it. **Run what you do not trust in a disposable machine.**

### Requirements

- Linux 5.11 or newer on x86-64.
- clang 14 or newer, for `splicefuzz cc`. CI runs all the tests with clang 23, and compiles and fuzzes one target with clang 14. The versions between them are not tested.
- `llvm-symbolizer`, optional: without it, `showmap` and the reports have addresses instead of names.

### Try it

Here Docker is the only requirement, because the development container has the rest. The target is [`magic-bytes.c`](targets/roadblocks/magic-bytes.c), which has a bug on purpose behind an obstacle: the input has to start with the word `BOOM`, which is compared one byte at a time. The only seed is `AAAAAAAA`.

```sh
./dev.sh images stable
./dev.sh fetch
./dev.sh cargo build --release --package splicefuzz-cli
./dev.sh target/release/splicefuzz cc -- -O2 -o target/magic-bytes targets/roadblocks/magic-bytes.c
./dev.sh sh -c 'mkdir -p target/seeds && printf AAAAAAAA > target/seeds/a'
./dev.sh target/release/splicefuzz fuzz -i target/seeds -o target/guided --seed 9 --max-len 48 --budget 10000x --deterministic -- target/magic-bytes
```

```text
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/guided, reads only /work/target/guided, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
started    --seed 9, 1 seed in the queue, 9 positions in the map, forkserver executor
progress   1000 executions in 0.2 s (4115 per second), no findings, 2 entries, 3 of 9 positions seen, 100.0% stable, cycle 3 with 2 favored
...
progress   10000 executions in 2.3 s (4210 per second), 1 finding saved, 0 more not saved, 4 entries, 5 of 9 positions seen, 100.0% stable, cycle 14 with 4 favored
seed       9
ended      the budget is spent
ran        10000 executions in 2.4 s (4140 per second)
findings   1 finding saved, 0 more not saved
  SIGSEGV (signal 11): 1 saved, 0 repeated, 0 over the limit, 0 with nothing new
guards     8 in the target
coverage   4 entries, 5 of 9 positions seen, 100.0% stable
queue      explore, in cycle 14, 4 favored
compared   nothing: the target was built without --cmp
executor   forkserver, with a deadline of 1000 ms, and 1 input run again in a new process
limits     1GiB for a file, 2GiB of address space
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/guided, reads only /work/target/guided, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; a new one after 50000 inputs
repeat     --seed 9 --budget 10000x --deterministic --schedule explore --executor forkserver
seeds      1 used, 0 skipped
target     /work/target/magic-bytes
output     target/guided
```

The output is cut where the dots are. `fuzz` chose the forkserver, because the target has its own `main`. Each byte of the word that is right reaches an edge that no input had reached, so that input is kept and the next byte is searched from it. The crash came at the execution 5286, and a new process repeated it. With the seeds 1 to 10 it takes from 5286 executions to 180 923, as [`docs/roadblocks.md`](docs/roadblocks.md) says. A campaign with findings ends with the exit code 1.

`lineage` rebuilds the input from the seed. It shows the inputs on the way, each with its operations, which are cut here:

```sh
./dev.sh target/release/splicefuzz lineage target/guided/crashes/id:000000,sig:11
```

```text
seed       queue/id:000000
input      queue/id:000001, after 64 operations
  insert-copy 0 0 8
  insert-run 3 23 cd
...
input      queue/id:000002, after 10 operations
  delete 7 13
  insert-bytes 7 (1 byte) A
...
input      queue/id:000003, after 16 operations
  insert-run 1 31 4f
  delete 8 25
...
input      crashes/id:000000,sig:11, after 8 operations
  set u16le 10 2049
  add u16be 25 -31
...
rebuilt    42 bytes, equal to the stored file
```

`repro` runs it again. This target has no sanitizer, so there is only the signal:

```sh
./dev.sh target/release/splicefuzz repro --no-core target/guided/crashes/id:000000,sig:11 -- target/magic-bytes
```

```text
verdict    crashed with SIGSEGV (signal 11)
elapsed    1.9 ms
input      target/guided/crashes/id:000000,sig:11 (42 bytes)
target     /work/target/magic-bytes
limits     1GiB for a file, 2GiB of address space
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes nothing, reads nothing, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
report     no AddressSanitizer or UndefinedBehaviorSanitizer report
standard error: empty
```

`showmap` says how far it got, up to the function `copy`, where the bug is. Line 65 is the one after the last byte of the word. Clang leaves out the edges that others imply, so the bytes before it have no line of their own:

```sh
./dev.sh target/release/splicefuzz showmap --no-core target/guided/crashes/id:000000,sig:11 -- target/magic-bytes
```

```text
verdict    crashed with SIGSEGV (signal 11)
input      target/guided/crashes/id:000000,sig:11 (42 bytes)
target     /work/target/magic-bytes
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine is not confined: this command starts a symbolizer on files that the target names
reached    3 of 8 edges
position  count  place
       1      1  /work/target/magic-bytes+0x1250 main /work/targets/roadblocks/magic-bytes.c:44
       7      1  /work/target/magic-bytes+0x12bf main /work/targets/roadblocks/magic-bytes.c:65:13
       8      1  /work/target/magic-bytes+0x1340 copy /work/targets/roadblocks/magic-bytes.c:38
```

**The same campaign without coverage finds nothing**, in the same number of executions. It also starts a new process for each input, which is slower. It ends with the exit code 0:

```sh
./dev.sh target/release/splicefuzz fuzz --blind -i target/seeds -o target/blind --seed 9 --max-len 48 --budget 10000x --deterministic --quiet -- target/magic-bytes
```

```text
seed       9
ended      the budget is spent
ran        10000 executions in 15.5 s (643 per second)
findings   no findings
executor   forkexec, with a deadline of 1000 ms
limits     1GiB for a file, 2GiB of address space
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/blind, reads only /work/target/blind, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
repeat     --seed 9 --budget 10000x --deterministic --executor forkexec
seeds      1 used, 0 skipped
target     /work/target/magic-bytes
output     target/blind
```

[`docs/roadblocks.md`](docs/roadblocks.md) has fifty campaigns of each kind on this target, with a larger budget: all of those with coverage find the bug, and none of the blind ones does.

A campaign that is run again in another directory leaves the same files. Only the log and the checkpoint, which have times, and what the target wrote, which can have addresses, are left out of the comparison. The summary comes first, and then `diff` finds no difference:

```sh
./dev.sh target/release/splicefuzz fuzz -i target/seeds -o target/again --seed 9 --max-len 48 --budget 10000x --deterministic --quiet -- target/magic-bytes
./dev.sh diff -r -x events.jsonl -x diagnostics -x checkpoint target/guided target/again && echo equal
```

```text
...
equal
```

**A word that is compared all at once needs a dictionary, or comparisons.** In [`whole-word.c`](targets/roadblocks/whole-word.c) the obstacle is a word of eight bytes, and seven right ones reach nothing new. Coverage alone does not get through it. With a file of eight words, one of which is the right one, the crash comes at the execution 252:

```sh
./dev.sh target/release/splicefuzz cc -- -O2 -o target/whole-word targets/roadblocks/whole-word.c
./dev.sh target/release/splicefuzz fuzz -i target/seeds -o target/dictionary -x targets/roadblocks/whole-word.dict --seed 1 --max-len 48 --budget 5000x --deterministic --quiet -- target/whole-word
```

```text
seed       1
ended      the budget is spent
ran        5000 executions in 1.2 s (4095 per second)
findings   1 finding saved, 24 more not saved
  SIGSEGV (signal 11): 1 saved, 0 repeated, 0 over the limit, 24 with nothing new
guards     5 in the target
coverage   1 entry, 2 of 6 positions seen, 100.0% stable
queue      explore, in cycle 39, 1 favored
dictionary 8 words
compared   nothing: the target was built without --cmp
executor   forkserver, with a deadline of 1000 ms, and 25 inputs run again in a new process
limits     1GiB for a file, 2GiB of address space
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/dictionary, reads only /work/target/dictionary, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; a new one after 50000 inputs
repeat     --seed 1 --budget 5000x --deterministic --schedule explore -x targets/roadblocks/whole-word.dict --executor forkserver
seeds      1 used, 0 skipped
target     /work/target/whole-word
output     target/dictionary
```

**With `--cmp`, the target says what it compares, and the campaign uses it.** In [`magic-64.c`](targets/roadblocks/magic-64.c) the obstacle is a number of 64 bits, compared all at once, and nobody gives `fuzz` a dictionary. The program compares the first eight bytes of the seed with the number, `fuzz` writes the number there, and the crash comes at the execution 8:

```sh
./dev.sh target/release/splicefuzz cc --cmp -- -O2 -o target/magic-64 targets/roadblocks/magic-64.c
./dev.sh target/release/splicefuzz fuzz -i target/seeds -o target/compared --seed 1 --max-len 48 --budget 5000x --deterministic --quiet --cmp --auto-dictionary -- target/magic-64
./dev.sh target/release/splicefuzz lineage target/compared/crashes/id:000000,sig:11
```

```text
seed       1
ended      the budget is spent
ran        5000 executions in 1.4 s (3360 per second)
findings   1 finding saved, 138 more not saved
  SIGSEGV (signal 11): 1 saved, 0 repeated, 0 over the limit, 138 with nothing new
guards     5 in the target
coverage   1 entry, 2 of 6 positions seen, 100.0% stable
queue      explore, in cycle 38, 1 favored
compared   1 entry: 2 inputs from comparisons, 2 words learned
executor   forkserver, with a deadline of 1000 ms, and 139 inputs run again in a new process
limits     1GiB for a file, 2GiB of address space
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/compared, reads only /work/target/compared, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; a new one after 50000 inputs
repeat     --seed 1 --budget 5000x --deterministic --schedule explore --cmp --auto-dictionary --executor forkserver
seeds      1 used, 0 skipped
target     /work/target/magic-64
output     target/compared
seed       queue/id:000000
input      crashes/id:000000,sig:11, after 1 operation
  overwrite-bytes 0 (8 bytes) \x89\xab\x12\xcd4\xefVx
rebuilt    8 bytes, equal to the stored file
```

The crash is the seed with one change. The number was also learned as a word, in both byte orders, and it is in `target/compared/splicefuzz/auto-dictionary`. **The same campaign without the two options finds nothing:**

```sh
./dev.sh target/release/splicefuzz fuzz -i target/seeds -o target/not-compared --seed 1 --max-len 48 --budget 5000x --deterministic --quiet -- target/magic-64
```

```text
seed       1
ended      the budget is spent
ran        5000 executions in 1.1 s (4545 per second)
findings   no findings
guards     5 in the target
coverage   1 entry, 2 of 6 positions seen, 100.0% stable
queue      explore, in cycle 39, 1 favored
compared   nothing: neither --cmp nor --auto-dictionary was given
executor   forkserver, with a deadline of 1000 ms
limits     1GiB for a file, 2GiB of address space
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/not-compared, reads only /work/target/not-compared, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; a new one after 50000 inputs
repeat     --seed 1 --budget 5000x --deterministic --schedule explore --executor forkserver
seeds      1 used, 0 skipped
target     /work/target/magic-64
output     target/not-compared
```

This works when the program compares the bytes of the input as they are. [`docs/roadblocks.md`](docs/roadblocks.md#what-comparisons-buy) has six more programs that it gets through and that coverage alone does not, and [two that it does not solve](docs/roadblocks.md#what-comparisons-do-not-buy).

**A harness of libFuzzer runs in one process.** [`echo-records.c`](targets/harnesses/echo-records.c) answers records that say how long they are, and believes the length before it checks it. That reads memory after the input, and without AddressSanitizer nobody notices. `-fsanitize=fuzzer` gives it a `main`, as it does with clang, and `fuzz` chooses the persistent mode by itself:

```sh
./dev.sh target/release/splicefuzz cc --asan -- -fsanitize=fuzzer -O1 -g -o target/echo-records targets/harnesses/echo-records.c
./dev.sh sh -c 'mkdir -p target/records && printf "n\005hello" > target/records/a'
./dev.sh target/release/splicefuzz fuzz -i target/records -o target/persistent --seed 1 --budget 20000x --deterministic --quiet -- target/echo-records
```

```text
seed       1
ended      the budget is spent
ran        20000 executions in 24.5 s (815 per second)
findings   8 findings saved, 1688 more not saved
  SIGABRT (signal 6): 8 saved, 0 repeated, 12 over the limit, 1676 with nothing new
guards     8 in the target
coverage   27 entries, 8 of 9 positions seen, 100.0% stable
queue      explore, in cycle 4, 4 favored
compared   nothing: the target was built without --cmp
executor   persistent, with a deadline of 1000 ms, and 1696 inputs run again in a new process
limits     1GiB for a file, 2GiB for one allocation and none for all together, because of a sanitizer
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/persistent, reads only /work/target/persistent, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; a new one after 50000 inputs
repeat     --seed 1 --budget 20000x --deterministic --schedule explore --executor persistent --iterations 1000
seeds      1 used, 0 skipped
target     /work/target/echo-records
output     target/persistent
```

Of the 20 000 inputs, 1696 crashed. Each of those cost a new process that repeated it, and another process to go on with, which is why this is far from the [70 000 to 85 000 per second](docs/performance.md) of a harness that never crashes. `repro` shows the bug in the second one, whose record says 101 bytes and has fewer. The rest of the report is cut:

```sh
./dev.sh target/release/splicefuzz repro --no-core target/persistent/crashes/id:000001,sig:06 -- target/echo-records
```

```text
verdict    crashed with SIGABRT (signal 6)
elapsed    36.4 ms
input      target/persistent/crashes/id:000001,sig:06 (27 bytes)
target     /work/target/echo-records
limits     1GiB for a file, 2GiB for one allocation and none for all together, because of a sanitizer
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes nothing, reads nothing, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
report     AddressSanitizer: heap-buffer-overflow
access     read of 101 bytes at 0x7c0b083e005b
stack
  #0   __asan_memcpy /work/target/echo-records+0xdbb9f
  #1   answer /work/targets/harnesses/echo-records.c:31:5
  #2   LLVMFuzzerTestOneInput /work/targets/harnesses/echo-records.c:44:13
...
```

**`triage` says how many bugs these are**, as far as it can tell. Here the 8 saved crashes are one:

```sh
./dev.sh target/release/splicefuzz triage target/persistent --no-core --source-root /work --report target/triage -- target/echo-records
```

```text
found      8 findings in 1 group
  d0da7d2c5722990f invalid-read: heap-buffer-overflow read in answer at /work/targets/harnesses/echo-records.c:31:5 (8 inputs, such as crashes/id:000004,sig:06)
signature  3-functions
names      from /usr/lib/llvm-23/bin/llvm-symbolizer
campaign   target/persistent
target     /work/target/echo-records
limits     1GiB for a file, 2GiB for one allocation and none for all together, because of a sanitizer
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/triage, reads only /work/target/persistent, /work/target/triage, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
report     target/triage
```

`target/triage` has the report in its three forms, and in `groups/d0da7d2c5722990f/` the smallest of these inputs with the command that runs it again.

**`tmin` makes one of them smaller.** The result is `e0`: a record that says it has 48 bytes and has none.

```sh
./dev.sh target/release/splicefuzz tmin target/persistent/crashes/id:000001,sig:06 -o target/small -- target/echo-records
```

```text
size       2 of 27 bytes
kept       signature d0da7d2c5722990f (3-functions): heap-buffer-overflow read in answer
verdict    crashed with SIGABRT (signal 6)
ran        3 executions of the input and 16 smaller or simpler ones: 6 did the same, and 0 failed in another way
stopped    at a fixed point
input      target/persistent/crashes/id:000001,sig:06
target     /work/target/echo-records
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/small, reads nothing, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
output     target/small
```

**`cmin` reduces the queue** to the files that are needed to reach what all of them do:

```sh
./dev.sh target/release/splicefuzz cmin -i target/persistent/queue -o target/reduced -- target/echo-records
```

```text
kept       16 of 27 files (15148 of 19456 bytes)
reached    8 positions with 35 buckets, the same as the whole corpus
findings   0 files: 0 crashed and 0 timed out
ran        54 executions
target     /work/target/echo-records
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/reduced, reads only /work/target/reduced, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
output     target/reduced
```

The output directory of a new campaign must not exist, or be empty: to run this again, remove `target/guided`, `target/blind`, `target/again`, `target/dictionary`, `target/compared`, `target/not-compared`, `target/persistent`, `target/triage`, `target/small` and `target/reduced` with `./dev.sh rm -r`. The values given to the target with `--env` are written in `splicefuzz/parameters` of that directory, so look at it before you share one.

[`docs/cli.md`](docs/cli.md) has every option and exit code, with an example of each output.

### Speed

On two small targets and one processor, the forkserver of splicefuzz has 89 % of the executions per second of the one of AFL++. In persistent mode it has 60 % on one target and 54 % on the other, where 0.4.0 had 59 % and 38 %. [`docs/performance.md`](docs/performance.md) has the table, how it was measured, and what it does not say.

### Versions

The decisions the project starts from are in [`docs/adr`](docs/adr/README.md), the threats it has to withstand in [`docs/threat-model.md`](docs/threat-model.md), and the code that exists in [`docs/architecture.md`](docs/architecture.md). Everything beyond 0.8.0 is a design and a plan, described below.

| Version | What it adds |
| --- | --- |
| v0.1.0 | `repro`, which runs a target once and gives a typed verdict; a parser for AddressSanitizer reports; a first `doctor`; and the release pipeline: reproducible build, bill of materials and signed provenance |
| v0.2.0 | `fuzz`, a blind fuzzer whose campaigns can be repeated from their seed, with its own random generator and mutations stored as data; an output directory in which a kill leaves no half-written input; and `lineage`, which rebuilds each saved input from its seed |
| v0.3.0 | Guided by coverage, with `fork` and `exec` for each input: `splicefuzz cc`, which links a runtime in C into the target; a specified layout for the memory that both sides share; `showmap`, with file and line; and the first roadblock, with its measurements |
| v0.4.0 | The forkserver and the persistent mode, with messages added to the protocol and hostile targets for them; a `main` for harnesses of libFuzzer; findings that a new process confirms; and the first [measurements](docs/performance.md) next to AFL++ |
| v0.5.0 | A queue in cycles with favored entries and two power schedules, splicing, dictionaries, optional trimming and walks; `cmin`, which reduces a corpus; two more roadblocks; and the [ablation](docs/ablation.md), which measures each mechanism against itself switched off |
| v0.6.0 | Comparisons: a target that is built with `cc --cmp` says what it compares, `fuzz --cmp` writes it in the input, and `fuzz --auto-dictionary` learns words from it; `showmap --cmp`; and eight more roadblocks, two of which nothing here solves |
| v0.7.0 | Triage: `triage` puts the crashes of a campaign in groups by a signature, with a class and the CWE, and writes reports in Markdown, JSON and SARIF; `tmin` makes an input smaller while it shows the same bug; reports of UndefinedBehaviorSanitizer are read; and the groups were measured on known bugs, next to CASR |
| v0.8.0 | Confinement: the target in namespaces of its own and under Landlock, the engine without the rights that it does not need, and limits for memory, files and processes; `fuzz --resume`, for campaigns that are killed; and a chaos suite that kills them |
| v0.9.0 | The evaluation against AFL++ and libFuzzer, with its raw data, and the table of what stops the fuzzer |
| v1.0.0 | A mode for CI with a GitHub action, and a campaign on real projects |

## Install and verify

Each [release](https://github.com/santyxswc/splicefuzz/releases) has a static binary for Linux on x86-64. It needs no installation and no libraries, but `splicefuzz cc` needs [clang](#requirements). With the [GitHub CLI](https://cli.github.com), logged in:

```sh
archive=splicefuzz-0.8.0-x86_64-unknown-linux-musl.tar.gz
gh release download v0.8.0 --repo santyxswc/splicefuzz --pattern "$archive" --pattern SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify "$archive" --repo santyxswc/splicefuzz \
  --signer-workflow santyxswc/splicefuzz/.github/workflows/build-release.yml
tar -xzf "$archive"
```

`gh attestation verify` fails unless the archive was built by the release workflow of this repository. Next to the binary, `licenses/` has the license files of the third-party crates it is built with. [`docs/supply-chain.md`](docs/supply-chain.md) explains how to verify without a connection, how to check the bill of materials, how to build the same archive yourself, and what these checks do not cover.

The archive also has `splicefuzz-cc` and `splicefuzz-c++`, two links to `splicefuzz`. Under those names it takes the arguments of a compiler, which is what a build system wants. With the unpacked directory in `PATH`:

```sh
CC=splicefuzz-cc CXX=splicefuzz-c++ ./configure
```

An absolute path works too.

The crates are on [crates.io](https://crates.io/crates/splicefuzz-cli) from 0.5.0 on, and `cargo install --locked splicefuzz-cli` builds the program from them. They have no signed provenance, which the archive has ([`docs/supply-chain.md`](docs/supply-chain.md#what-is-not-covered)). `cargo install` gives only `splicefuzz`; [`docs/cli.md`](docs/cli.md#in-a-build-system) says how to make the two names.

## How it is designed

This is the design of 1.0. 0.8.0 has all of this paragraph: a campaign confirms its crashes in a new process, and `triage` and `tmin` group and reduce them afterwards. `splicefuzz cc` compiles the target with stock clang and links a small runtime in C, which numbers the edges of the program and counts them in shared memory. The engine picks an input from the corpus, mutates it, and runs the target through a forkserver or a persistent loop. If the execution touched an edge, or a range of counts, that had not been seen before, the input joins the corpus. If the target was built to say what it compares, that can be written in the input too. Crashes are confirmed in a new process, grouped by a signature and reduced to a small input that still triggers the same bug.

- **The target is treated as hostile.** What it writes is read with limits and escaped before it is shown. The process that reads it has no permission to start the target, and the one that starts it reads nothing from it ([ADR 0017](docs/adr/0017-confined-engine-and-auxiliary-process.md)). The engine never judges memory that the target can still change: it judges a copy.
- **The engine cannot look at the clock.** It is built without the standard library, and receives the time and the seed from outside. That is what lets a campaign be repeated ([ADR 0007](docs/adr/0007-unsafe-in-one-crate-and-pure-crates.md)).
- **`unsafe` lives in one crate**, and [every block is listed](docs/unsafe.md) with the reason why it is correct.
- **The tests are tested.** In the code that decides what is new, what comes next and which crashes are the same, the lines are changed one at a time to see whether a test notices. [`docs/mutation-testing.md`](docs/mutation-testing.md) has the results, and what they do not say.
- **Each edge has its own byte.** The map has the size the program needs, so that there are no collisions and a small program does not pay for a large map ([ADR 0005](docs/adr/0005-numbered-guards-and-exact-map.md)).
- **Linux first, with the seams for other systems left open** ([ADR 0010](docs/adr/0010-one-platform-now-seams-for-the-others.md)).

## How it differs from other fuzzers

It does not aim to beat them. For finding bugs in production today, use one of these:

- **[AFL++](https://github.com/AFLplusplus/AFLplusplus)** is the reference. It supports many more kinds of target, and has years of use behind it. splicefuzz learns from its design, credits it, and copies none of its code ([ADR 0003](docs/adr/0003-aflpp-as-design-reference.md)).
- **[LibAFL](https://github.com/AFLplusplus/LibAFL)** is a library for building fuzzers in Rust, and the right choice for someone who needs one. splicefuzz writes its own engine because the engine is what it studies ([ADR 0002](docs/adr/0002-own-engine-instead-of-libafl.md)).
- **[libFuzzer](https://llvm.org/docs/LibFuzzer.html)** ships with clang and runs inside the process of the target. splicefuzz accepts the same harnesses, compiled with `splicefuzz cc`, and keeps the fuzzer in another process.

What this project wants to contribute is a set of measurements: how much each mechanism is worth when it is switched off, which obstacles stop the fuzzer, and how far it is from AFL++ and why.

These are goals for 1.0. O1 and O4 have been measured, and [how O2 and O3 will be](docs/evaluation.md) was written down before the first run. O1 is reached on the two small targets of the measurement, on one of them by little in persistent mode ([the numbers](docs/performance.md#the-goal)). **On libxml2 it is not reached**: 77 % with the forkserver and 45 % in persistent mode ([the numbers](docs/performance.md#what---cmp-costs-a-campaign)). O4 is reached on eleven planted bugs and nine CVEs: no group with two bugs, two groups at most for one bug with a median of one, and no input that changed its group in 396 minimizations. **Those bugs could hardly have shown two in one group** ([the numbers and their limits](docs/triage.md#how-good-the-grouping-is)).

| Goal | Threshold |
| --- | --- |
| O1. Speed | On one core, with the same targets and machine: at least 80 % of the executions per second of AFL++ with the forkserver, and at least 50 % in persistent mode |
| O2. Coverage | After 6 hours, with 10 repetitions on five targets from FuzzBench: a median of at least 85 % of the coverage of AFL++ in four of the five, measured on a neutral binary |
| O3. Real bugs | At least three out of four known CVEs in pinned versions, each found in more than half of 10 one-hour repetitions, with the time of AFL++ next to it. Every planted bug found in 10 of 10, within its budget |
| O4. Triage | No crash group mixes two bugs. Each bug falls into three groups at most, with a median of one. Minimization never moves an input to another group |

If a goal is not met, the real number will be published with its explanation. The targets will not be changed to make it fit.

## What 1.0 will not do

No Windows, macOS or arm64. No binaries without source code, and no targets in languages other than C and C++. No full terminal interface, no compatibility with binaries built for AFL++, and no exchange of inputs between instances. No detection of uninitialized memory or leaks. The complete list, with the reasons, is in [ADR 0001](docs/adr/0001-scope-of-1-0.md).

The confinement of the target is defense in depth, not a proven boundary. The severity of a crash will be a heuristic, not a proof that it can be exploited.

## Contributing and security

Bugs, questions and feature requests go to the [issue tracker](https://github.com/santyxswc/splicefuzz/issues); [`CONTRIBUTING.md`](CONTRIBUTING.md#reporting-bugs) says what to include, and describes how changes are made. Vulnerabilities are reported in private, as described in [`SECURITY.md`](SECURITY.md). Changes between versions are in [`CHANGELOG.md`](CHANGELOG.md).

## Responsible use

Fuzz only software you are authorised to test, on your own machine and never against services of others. Report what you find in third-party software to its maintainers in private before publishing it. Accessing systems without permission is a crime in most places; in Colombia, Ley 1273 de 2009.

## License

[Apache-2.0](LICENSE).
