---
status: accepted
date: 2026-12-27
---

# Talk to a forkserver, and to its persistent child, through two pipes

## Context and Problem Statement

A fuzzer that starts a process for each input spends most of its time on that. A forkserver is a target that was started once and calls `fork` for each input. A persistent child runs many inputs in a loop. Both ideas are from AFL and AFL++, of which no code is used here ([ADR 0003](0003-aflpp-as-design-reference.md)). Both need a way to tell the target to go on and to hear what happened, many thousands of times per second.

The target is hostile ([ADR 0009](0009-target-is-hostile.md)). It has its end of whatever is chosen, and so does every process that it creates.

What carries these messages, who reads them, and what does the fuzzer believe?

## Decision Drivers

* A target must not be able to block the fuzzer, to make it take an old answer for a new one, or to make it send a signal to another process.
* The time of a round trip limits the persistent mode.
* The runtime in the target has to stay small, and may use nothing but the C library.
* A campaign gets one processor.
* It has to be possible to test the rules without a process.

## Considered Options

1. Two pipes with messages of a fixed size
2. Two `eventfd` counters, with the data in shared memory
3. A pair of stream sockets
4. A pair of `SOCK_SEQPACKET` sockets
5. SIGSTOP and SIGCONT, with the data in shared memory
6. Busy waiting on shared memory

## Decision Outcome

Chosen option: "Two pipes with messages of a fixed size".

* **Messages have 40 bytes and one form.** A write of that size is never split or mixed with another. Every field without a meaning is zero, and commands and reports have different kinds.
* **Every message names the child and the input that it is about**, with numbers that the fuzzer chose. A report about any other is a violation.
* **The persistent child answers by itself.** The forkserver is blocked in `waitpid` meanwhile and reports only the end of the child. If the round trip went through the forkserver, each input would need two of them, and it would take twice the time.
* **Only one process reads commands at a time.** The forkserver does not read while a child is alive.
* **The end of a process is never deduced from a pipe.** A descendant can hold it open. The fuzzer even keeps the ends of the target open, so that a pipe that was closed looks like silence, and silence has a deadline. The one process that the fuzzer started is watched with a pidfd.
* **Writing never waits.** The write is not blocking, and there are never more than two commands that nobody read. If one does not fit, the target is at fault. A deadline for writing would be one more wait to get right, and it would never be used for an honest target.
* **The process id in a report is only for the log.** After a timeout, the fuzzer kills the process that it started, with its group, and what it adopts.
* **The rules are a pure type**, `Dialogue`, which is tested and fuzzed without a process.

The bytes, the states and the deadlines are in [`protocol.md`](../protocol.md#the-channel).

### Consequences

* Good, because a child for an input takes about a sixth of the time of a new process, and an input in a persistent child about a hundredth, on the machine and the day of [these measurements](../architecture.md#a-target-that-stays-alive).
* Good, because a violation has a name and is never a verdict.
* Good, because the order of the messages is tested completely up to twelve steps.
* Bad, because the verdict comes from a process of the target. A finding has to be repeated in a new process.
* Bad, because the harness of a persistent child has the pipes, and can write in them. It can lie about its own input, and about nothing else.
* Bad, because a round trip has two changes of process, which busy waiting would not have.

### Confirmation

`crates/splicefuzz/tests/session/hostile.rs` has a target for each way to break the protocol, and a limit of time for each test. `crates/splicefuzz-proto/tests/suite/channel.rs` tries every order of messages up to twelve steps. `fuzz/fuzz_targets/channel.rs` fuzzes the decoder and the order together. The bytes that C writes are compared with the ones that Rust reads.

## Pros and Cons of the Options

The times are of one round trip between two processes on one processor. They are from the measurements before the design that the [index](README.md) describes.

### Two pipes

6.5 µs.

* Good, because a write is whole or does not happen, and the reader needs nothing but `read`.
* Good, because the data and the wake-up are one thing, so no order between them can be wrong.
* Bad, because a process that has the pipe can take a message that is not for it.

### Two `eventfd` counters

6.0 µs.

* Good, because it is the fastest one that sleeps.
* Bad, because a counter says only that something happened. What happened would be in shared memory that the target can change at any moment, and repeated answers would add up instead of being seen.

### A pair of stream sockets

8.9 µs.

* Good, because one descriptor has both directions.
* Bad, because it is slower, and it can also carry descriptors, which the fuzzer would have to refuse.

### A pair of `SOCK_SEQPACKET` sockets

9.3 µs.

* Good, because the kernel keeps the limits of the messages.
* Bad, because it is slower, and for a fixed size under `PIPE_BUF` a pipe gives the same.

### SIGSTOP and SIGCONT

10.3 µs.

* Good, because the target needs no descriptor.
* Bad, because it is the slowest, and the fuzzer would have to send signals to a process that it did not start.
* Bad, because a target can stop itself or be stopped by others, and that would look like an answer.

### Busy waiting on shared memory

35 to 80 ns.

* Good, because it is a hundred times faster.
* Bad, because it needs a second processor for each campaign. On one, both sides wait for the other to be interrupted.
* Left for later. It would replace the wait and not the messages.

## More Information

* `pipe(7)`, `fork(2)` and `pidfd_open(2)` in the Linux manual pages.
* libFuzzer, on what a harness is: <https://llvm.org/docs/LibFuzzer.html>
* [ADR 0006](0006-target-runtime-in-c.md), on the runtime.

## Notes

**Note of 0.4.0 (2026-12-27).** `splicefuzz fuzz` uses the channel. This is what the version decided on top of this record:

* **A finding is repeated in a new process, which has the last word.** A crash there with any signal confirms the one of the session, and its signal is the one that is saved. A crash that is not repeated is saved apart, with the last 8 inputs of the same process, and still ends the campaign with the exit code 1. A confirmation is not counted as an execution.
* **A target is started up to 3 times in a row.** Then the campaign ends with an error.
* **The deadline of an input** is 10 times the slowest run of the seeds and their calibration, rounded up to 10 ms, between 100 ms and 1 s. With `--deterministic` it is not measured and stays at 1 s. An input that reaches it is a hang only if a new process does not end either in 3 times that time, and at least 1 s.
* **LeakSanitizer is off** in every executor.
* **The proportions above are from before this version was finished.** A new process for each input became faster when the fuzzer stopped reading the parts of the standard error that have no data. In [the same measurements](../architecture.md#a-target-that-stays-alive), a child for an input now takes about two fifths of the time of a new process, and an input in a persistent child about a sixtieth.
* **A gap stays open.** A target that took over its forkserver can say that an input completed, and nothing repeats that one. The [threat model](../threat-model.md#what-a-session-opens) has it, with the others.
