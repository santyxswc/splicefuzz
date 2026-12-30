---
status: accepted
date: 2026-12-28
---

# Confine the fuzzer itself, and start the target from another process

## Context and Problem Statement

[ADR 0009](0009-target-is-hostile.md) treats the target as hostile and describes three processes. Two of them existed: the target, under [a launcher](0015-launcher-of-the-target.md), and one process that started the launcher and also read everything that the target wrote. That one had all the permissions of the user. An error in it that the output of a target exploits would have made the whole sandbox of the target useless.

The process that reads what the target writes, the **engine**, needs very little: its output directory, and a way to start the same target again. How does it give up the rest, and who starts the target then?

## Decision Drivers

* What reads hostile data must not be able to do more than its work.
* What can do more must not read hostile data, and must be small enough to be read in one sitting.
* The results of a campaign must not depend on it.
* It must work where namespaces are denied, which is most containers.

## Considered Options

1. The engine confines itself with Landlock, and an auxiliary process starts a target that was fixed before
2. The engine confines itself and stays the parent of the launchers
3. An auxiliary process that takes a program and its arguments from the engine
4. A seccomp filter for the engine

## Decision Outcome

**The first one.** It is on wherever Landlock is one of the layers of the sandbox, in `fuzz`, `repro`, `cmin`, `tmin` and `triage`.

**The order is what makes it safe.** The command reads its inputs, creates its output, describes every start of the target that it will need, creates the auxiliary process, waits until that one is ready, and confines itself. Only then does a target run for the first time. The engine has one thread at that moment, and it is an error if it has more, because Landlock would leave the others as they were.

**The engine keeps** reading and writing in its output directory, and what it has open. It executes nothing. As far as [the ABI of the kernel](../cli.md#what-landlock-denies) goes, it has no TCP and no UDP, and no signal or abstract socket of it reaches another process. With every ABI it cannot trace a process outside or read its memory. The list of what it can read and write is short enough to be printed, and is printed.

**The auxiliary process** is this program again, with a private first argument, for the reasons that [ADR 0015](0015-launcher-of-the-target.md) gives for the launcher. It is not confined. It is the parent of every launcher, adopts what they leave, and creates and removes the temporary directories of the targets.

* **What it can start is fixed when it is created.** Each start is a sealed order, as the launcher takes it: the program, the arguments, the environment, the sandbox, the limits. There is no message that adds or changes one. The descriptors of a target have fixed numbers, so that its environment is the same each time.
* **It understands three requests of 16 bytes:** start the order with this number, end the start with this number, look for what is left. The descriptors of a start travel with the request. They have to be as many as the order takes, and each one has to be a pipe or a memory file, so that no path of the engine becomes one of the target. A socket could carry such a path later, so the only one is the connection to the launcher, which the target never has.
* **It trusts nothing.** A message that is not exactly one of these ends it, and everything that it started ends with it. At most four starts are alive at once. The numbers are its own, and no request has a PID. It signals only a child that it has not waited for, through its descriptor.

**If one of the two ends, so does the other.** The auxiliary process watches the socket and the process of the engine. The launchers die with the auxiliary process. An engine without it cannot start anything, and the command ends with an error and never with a verdict.

**`showmap` does without it.** It starts a symbolizer with paths that come from the target, so what it starts cannot be fixed before. It runs one input, and says that its engine is not confined.

What was rejected:

* **The engine as the parent of the launchers.** What a confined process creates is confined too, and the target would get the rules of the engine below its own. A launcher needs mounts, which Landlock denies. And a process that may execute the launcher may execute it with an order of its own.
* **A list of commands from the engine**, or a program and its arguments that are checked. Every check would be a parser in the process that has all the permissions. An engine in the hands of somebody else could ask for `sh`. A number leaves nothing to check but the number.
* **A seccomp filter for the engine.** It sees numbers and pointers and not the file that a path leads to, so it cannot allow the output directory only. It could remove system calls that Landlock does not know, and can be one more layer later.

### Consequences

* Good, because an error in a parser no longer gives the files, the network and the processes of the user.
* Good, because the executors did not change. They ask the supervisor for a child, and do not see who started it. The contract has the same rows and results, and a campaign the same executions, findings and files.
* Good, because the auxiliary process outlives a fuzzer that is killed for a moment, and removes the temporary directory that such a fuzzer used to leave.
* Bad, because each start costs one more exchange of messages, and each command one more process ([measured](../performance.md#what-the-confinement-of-the-engine-costs)).
* Bad, because the output has to exist before the engine is confined. The auxiliary process removes it if the command fails before it uses it. The file of `tmin` is there from the start, empty and without permissions, until the result is complete.
* Bad, because a program that uses the library has to ask for it (`SandboxOptions::confine_engine`). It lasts until the process ends, which a library cannot decide for somebody else.
* Bad, because the engine can still destroy its own output, and can give a target the descriptors that it has. The [threat model](../threat-model.md#what-the-confinement-of-the-engine-leaves-open) has the list.

### Confirmation

`testing/e2e/tests/engine/main.rs` runs a fuzzer that attacks the machine in the middle of a campaign, in the three executors, and the same attacks succeed with `--sandbox off`. The tests in `crates/splicefuzz-os/src/auxiliary/tests.rs` play a hostile engine against the auxiliary process. `testing/e2e/tests/contract/auxiliary.rs` runs the contract of the executors through it. `crates/splicefuzz-cli/tests/suite/engine.rs` kills each of the two, and compares campaigns with and without them.

## More Information

**Note (2026-12-28).** Without a PID namespace the engine asked for a sweep after every input. It asks no more if the only child of the auxiliary process is the target that is alive. It reads that in the list of children that the kernel keeps, `/proc/PID/task/PID/children`, which it opens before it confines itself. The auxiliary process adopts every orphan, so a process that an input left is in that list, or is still below the target and is found with its end. If the list is not there, or says anything else, it asks. That saves about 40 µs for each input of a forkserver ([measured](../performance.md#what-a-start-costs-and-what-was-saved)).

* Linux kernel documentation, "Landlock: unprivileged access control": <https://docs.kernel.org/userspace-api/landlock.html>
* `unix(7)`, for `SOCK_SEQPACKET` and `SCM_RIGHTS`, and `pidfd_open(2)` in the Linux manual pages.
