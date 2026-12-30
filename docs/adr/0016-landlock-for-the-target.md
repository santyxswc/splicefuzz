---
status: accepted
date: 2026-12-28
---

# Deny files, the network and signals to the target with Landlock

## Context and Problem Statement

The namespaces of [ADR 0015](0015-launcher-of-the-target.md) hide files from a target. They do not keep it from writing in the ones that it sees, with the permissions of the user. And in most containers, and on a hosted runner as it comes, the system allows no namespaces at all. The target then did whatever the user could.

Landlock is a part of the Linux kernel with which a process gives up rights for ever, without a privilege. It works where namespaces are denied. How does splicefuzz use it, and what does it do where Landlock is the only layer?

## Decision Drivers

* A target must not change a file that nobody gave it, whatever path leads there.
* What the output says was denied has to be what was denied. Each version of Landlock (the ABI) can deny more than the one before.
* A step that fails must not become a run with less.
* No new dependency that would have to be admitted and audited.

## Considered Options

1. Landlock, with the three system calls made directly
2. Landlock, through the `landlock` crate
3. A seccomp filter
4. Nothing where there are namespaces, because a mount can be read-only too

## Decision Outcome

**Landlock, with direct system calls.** They are three, with two small structures, in `crates/splicefuzz-os/src/sandbox/landlock.rs`. The rights are numbers of the kernel that never change, and each one is there with the ABI that brought it.

**It is one more layer, and needs no other.** It is in place if the kernel can deny every kind of write, truncating a file included. That is ABI 3, of Linux 6.2. An older one lets a target empty every file of the user, so it counts as missing. A right that a newer ABI has is used if the running kernel has it. [The table](../cli.md#what-landlock-denies) says which. The fuzzer asks for the ABI once, and the launcher uses exactly that one. If it were not there any more, the kernel would refuse the rules and the target would not start.

**The process that executes the target restricts itself**, as its last step before `exec`. The rules are built before that by the launcher, a process with one thread, and after the mounts, because a rule is about a file and not about a path. So a target is started through the launcher whenever there is any layer. Process 1 of the PID namespace restricts itself too: it only has to read `/proc` and to send signals. The outer process does not, because it does nothing after it creates that one but wait.

**What can be written** are the temporary directories, five devices without content, and what the user names with `--sandbox-write`. A path that would let the target write in the result of the command is refused before anything runs.

**Where nothing can be mounted, Landlock hides files too.** It has no rule that denies: a directory that is allowed is allowed with all that is in it. So for each hidden path, every other entry of the directories above it gets a rule of its own. What appears there later has none, and cannot be read. That is the safe side. A directory with more than 4096 entries is an error and not a shorter list. The target gets one temporary directory of the host for itself, which `TMPDIR` names, and which is removed after the last of its processes has ended.

What was rejected:

* **The `landlock` crate** is well made. It would be one more dependency with `unsafe` in the most delicate process, to replace about a hundred lines. Its habit of using what is there without an error is the opposite of what is needed here, although it can be turned off. And a right of a new kernel would have to wait for a release of it.
* **A seccomp filter** sees numbers and pointers, and not the file that a path leads to. It cannot tell a write that is allowed from one that is not. It could close what Landlock leaves open in the network, and can be one more layer later.
* **Only the mounts.** Everything could be mounted again read-only, where mounts are allowed. That does nothing in a container that denies them, nor against a device or a socket.

### Consequences

* Good, because a target writes nothing outside, with namespaces and without them.
* Good, because in a container and on a hosted runner the target can no longer read the keys of the user, reach a TCP port, or, from ABI 6 on, send a signal to anybody.
* Good, because the output names what the kernel of that machine could deny.
* Bad, because a program that writes next to its input, or in `/tmp` by its name where nothing can be mounted, gets an error that it did not get before. It has to be given `--sandbox-write` or `--sandbox off`.
* Bad, because in the fallback the cost of a start grows with the number of entries next to what is hidden ([measured](../performance.md#what-the-sandbox-costs)).
* Bad, because in the fallback nothing limits the size of the temporary directory, and a fuzzer that is killed leaves it behind.
* Bad, because Landlock does not know everything. It does not hide that a file exists, nor deny changing its mode or its dates, nor a connection over MPTCP. The [threat model](../threat-model.md#what-the-sandbox-leaves-open) has the list.

### Confirmation

`crates/splicefuzz-cli/tests/suite/landlock.rs` has the attacks for a place that denies namespaces, and `namespaces.rs` next to it the ones that also run behind them. Where it is possible the same attack runs with `--sandbox off`, and succeeds. `testing/e2e/tests/contract/landlock.rs` runs the contract of the three executors. The unit tests in `landlock.rs` compare the rights of each ABI with the ones that the kernel documents.

## More Information

* Linux kernel documentation, "Landlock: unprivileged access control": <https://docs.kernel.org/userspace-api/landlock.html>
* `include/uapi/linux/landlock.h` in the Linux sources, and `landlock(7)` in the manual pages, which has the version of Linux of each ABI.

**Second note after 0.7.0 (2026-12-28).** The engine confines itself with the same module ([ADR 0017](0017-confined-engine-and-auxiliary-process.md)). The temporary directory of a target without mounts is created and removed by the auxiliary process, so a fuzzer that is killed does not leave it any more.

**Third note after 0.7.0 (2026-12-28).** Where Landlock hides the files, the launcher no longer builds all of the rules at each start. The auxiliary process keeps the places that every target of a command can use, builds a new set of rules from them for each start, and the launcher adds the temporary directory, the program and the descriptors of that one. It looks before each start whether a directory that it listed or a path that was named has changed, and then finds everything again. So what appears next to a hidden path can be read from the next start on, as before. What cannot be kept is left to the launcher: more than 256 places, or directories that changed 16 times. A set of rules is never given to two targets, because one of them could then read the temporary directory of the other.
