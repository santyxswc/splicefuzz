---
status: accepted
date: 2026-12-25
---

# Treat the target as hostile: separate privileges and judge a copy of the map

## Context and Problem Statement

A fuzzer runs a program with memory errors, on purpose, millions of times, with inputs chosen to trigger those errors. Finding a memory corruption means that the target did something its author did not intend. It may write a file, send a signal to every process it can reach, leave a child behind, or write over the memory it shares with the fuzzer. No attacker is needed for this, and an input from an untrusted corpus can add one.

The usual assumption is that the target is a buggy but cooperative program. This project assumes that it is compromised in every execution. That raises two problems:

* **Who starts the target.** The process that reads what the target writes should have as few permissions as possible. The process that starts it needs to create namespaces and mounts. According to the kernel documentation, a process restricted by Landlock on files cannot call `mount` or `pivot_root`, and its children inherit the restriction. If the engine confined itself and also started the target, the first restart of the forkserver would fail.
* **What the engine reads.** A thread or a descendant of the target can keep writing to the map while the engine judges it. In Rust, a shared reference to memory that changes underneath is undefined behavior, and not only a strange value.

Measurements taken before the design was fixed, on the development machine, showed how easily a target escapes simple controls: a SIGKILL to the target left its child alive, and a descendant that had called `setsid` also survived a SIGKILL to the process group.

How is the fuzzer protected from the program it runs?

## Decision Drivers

* The process that touches hostile data must not have permissions, and the one that has them must not touch the data.
* Killing a target must kill everything it created.
* No byte that the target can write may be used through a Rust reference, or stored as a finding.
* Each layer must work without the others, because not every host offers all of them.
* What is active must be visible, and must be recorded with the results.

## Considered Options

1. Three privilege levels (auxiliary process, engine, target), and a private copy of the map
2. The engine starts the target, and only the target is confined
3. Rely on an external container or virtual machine

## Decision Outcome

Chosen option: "Three privilege levels, and a private copy of the map".

| Process | Permissions | Data it reads |
| --- | --- | --- |
| Auxiliary process (spawner) | Creates launchers, with their namespaces and mounts | Only requests from the engine. It parses nothing from the target |
| Engine | Confined with Landlock after it opens its directories. It cannot mount, or write outside them | The map, the messages, the output and the reports of the target |
| Target | Every available layer | The input |

The auxiliary process is created before the engine confines itself. The engine asks it for a new forkserver over a Unix socket, and receives the descriptors of the channel and a pidfd of the launcher. This is the structure of OpenSSH and of web browsers.

**The launcher.** Between the auxiliary process and the target there is a small launcher, which is process 1 of a PID namespace. It collects orphans, and killing it makes the kernel kill everything in the namespace. The target is never process 1, because the kernel does not deliver to that process the signals it does not handle, and an `abort` would look like something else. The launcher dies with the auxiliary process, which ends when its socket with the engine closes.

**The layers around the target** are independent: no new privileges; an empty environment, except for what the user passes; limits on file size and core dumps; a user namespace with a uid other than zero and no capabilities; a network namespace without interfaces; a mount namespace with its own `/proc`, a tmpfs with a maximum size, and the home directory and `/run` hidden; Landlock with a list of what can be read; and a maximum number of processes. In each launch the order is namespaces, mounts, dropping capabilities, Landlock and `exec`.

`--sandbox auto`, the default, uses the layers the host has and says which. `--sandbox require` refuses to run if one is missing. `--sandbox off` disables them with a warning.

**The copy.** The shared map is never exposed as `&[u8]`. `splicefuzz-os` copies it to a private buffer, with reads that the compiler cannot assume to be stable, in the same pass that clears it. The engine judges the copy. What is saved to disk comes from the fuzzer's private copy of the input, and never from memory the target could touch.

**The channel.** Every message is untrusted. Messages have a fixed size and carry the iteration and the generation of the child, so that a late answer cannot validate another execution. Every wait has a deadline.

### Consequences

* Good, because an error in the engine that hostile output manages to exploit happens in a process that cannot mount, or write outside its directories.
* Good, because killing one process ends everything the target created.
* Good, because a target that keeps writing to the map can only produce a wrong trace, not undefined behavior.
* Bad, because there are more processes and a second protocol, between the engine and the auxiliary process.
* Bad, because each execution pays for a copy of the map. It is done in the pass that was needed anyway ([ADR 0005](0005-numbered-guards-and-exact-map.md)), and its extra cost has not been measured.
* Bad, because creating and destroying the namespaces at each restart of the forkserver has a cost that has not been measured either. If it is high, restarts will be less frequent.
* Bad, because a target can still lie about its own coverage and waste the time of the campaign.
* Bad, because the layers depend on the host. All of them were available on the development machine, with Landlock ABI 11. The default seccomp profile of Docker allows Landlock and does not allow unprivileged namespaces. What a container and a hosted CI runner really allow has not been tested.
* Bad, because the full confinement is planned for v0.8.0. Until then the controls are process groups, deadlines and limits, and targets should only be run in a disposable environment.

This is defense in depth and not a proven boundary. An error in the kernel crosses it.

### Confirmation

There will be one hostile target for each threat in the [threat model](../threat-model.md), and each test will check a typed result, an intact canary and that no process is left. With the engine confined, a test will try to write outside the output directory, to connect and to mount, and the kernel must deny it. Another test will restart the forkserver a thousand times with the engine confined. The type that wraps the map will offer no reference to the shared memory, and Miri will check it on a simulated map. A chaos test will kill the fuzzer 100 times and look for processes that survive.

## Pros and Cons of the Options

### Three privilege levels and a copy

* Good, because permissions and hostile data never meet in one process.
* Bad, because of the additional process and its protocol.

### The engine starts the target, and only the target is confined

* Good, because it is simpler: there is no auxiliary process.
* Bad, because the process that parses hostile text keeps the permission to create namespaces and mounts, and access to every file of the user.
* Bad, because confining it later is not possible without breaking the restart of the forkserver.

### An external container or virtual machine

* Good, because a virtual machine is a stronger boundary than any of these layers. It is still recommended for targets nobody trusts.
* Bad, because it protects the host and not the fuzzer. Inside the container, the target could still kill the fuzzer, corrupt its corpus or forge its reports.
* Bad, because the protection would depend on how each user sets it up.

## More Information

* Linux kernel documentation, "Landlock: unprivileged access control": <https://docs.kernel.org/userspace-api/landlock.html>
* `pid_namespaces(7)` and `user_namespaces(7)` in the Linux manual pages.
* N. Provos, M. Friedl, P. Honeyman, "Preventing Privilege Escalation", USENIX Security, 2003: the privilege separation of OpenSSH.

## Notes

**Note of 0.3.0 (2026-12-26).** The copy of the map exists. The separate processes, the confinement and the channel do not.

* The counts are copied and cleared in one pass, after every process of the target was ended. Its cost is in [the architecture document](../architecture.md#what-it-costs).
* `showmap` runs `llvm-symbolizer` on the debug information of the target. It is a process of its own, with an empty environment, a deadline and a maximum for its answer, and it is not confined. The [threat model](../threat-model.md#what-coverage-opens) says what that leaves open.

**Note of 0.4.0 (2026-12-27).** The channel exists ([ADR 0012](0012-two-pipes-to-a-forkserver.md)), and `splicefuzz fuzz` uses it. The separate processes and the confinement do not exist.

* Every message has the number of the child and of the input, every wait has a deadline, and the fuzzer sends no signal to a number that came from the target.
* The verdict of a session comes from a process of the target. So a finding of a session is a claim until it is repeated in a new process, and `fuzz` does that before it saves one ([the executors](../architecture.md#the-executors-of-a-campaign)). A crash that the target hides is not found out. The [threat model](../threat-model.md#what-a-session-opens) lists this and the other things that a session opens.

**Note after 0.7.0 (2026-12-28).** The launcher and the namespaces exist ([ADR 0015](0015-launcher-of-the-target.md)). So does Landlock for the target ([ADR 0016](0016-landlock-for-the-target.md)). The auxiliary process and the confinement of the engine do not.

* The engine starts the launcher itself. A launcher is two processes, and the second one is process 1 of the namespace. It dies with the engine, through the first one.
* `--sandbox off` is told in the line `sandbox` of the output, and is no warning.
* The home of the user and `/run` are hidden. Landlock denies writing. It does not have a list of what can be read: every file that is not hidden can be.

**Second note after 0.7.0 (2026-12-28).** The auxiliary process and the confinement of the engine exist ([ADR 0017](0017-confined-engine-and-auxiliary-process.md)), so there are the three processes of this record. The engine no longer starts the launcher. `showmap` is the exception, and so is a machine without Landlock.
