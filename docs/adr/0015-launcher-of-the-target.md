---
status: accepted
date: 2026-12-28
---

# Start the target through a launcher that is this program again

## Context and Problem Statement

A target can do whatever the user can ([ADR 0009](0009-target-is-hostile.md)). Linux lets a normal user put a process in namespaces of its own, where it has no network, sees no other process and does not find the files of the user. Somebody has to create them, prepare the mounts and stay between the target and the fuzzer.

Who does that, and what happens on a machine that does not allow it?

## Decision Drivers

* The verdict has to be the one that the target gets without a sandbox: the same exit code, the same signal.
* Whatever ends the fuzzer or the launcher has to end the target too.
* Code between `fork` and `exec` in a program with threads can hardly do anything. Mounts need more than that.
* What is announced has to be true. A step that fails must not become a run with less confinement.
* No new dependency, and nothing to install.

## Considered Options

1. The splicefuzz binary, executed again with a private first argument
2. A `fork` of the engine that goes on as the launcher
3. [bubblewrap](https://github.com/containers/bubblewrap) as a dependency
4. A seccomp filter in place of the namespaces

## Decision Outcome

**The binary, executed again through `/proc/self/exe`.** It is a new process with one thread, where ordinary code is safe. It checks that before anything else. There are three processes for one target:

```text
engine ── A, the launcher ── B, process 1 of the new PID namespace ── C, the target or its forkserver
```

* **A** creates the namespaces, denies `setgroups`, writes each map of identities once, prepares the mounts and creates B. It waits for it, and ends the way the target ended: with the same code, or by the same signal. So the engine reads the verdict from its own child, as without a sandbox.
* **B** mounts the new `/proc`, creates C, reaps whatever loses its parent, and ends everything when C ends. The kernel does the same if B dies.
* **C** takes the limits and executes the target. The limits are only for it: with them, a small `--memory-limit` would stop the launcher.

**The target is never process 1.** The kernel does not deliver to that process a signal that it sends to itself and does not handle. An `abort` there would not end it by SIGABRT, and the verdict would be another one.

**The identity is the one of the user**, mapped to itself, and not 0. A target behaves as without a sandbox, and no program believes that it is root. The capabilities that A and B need for the mounts are gone before the target is executed, also from the bounding set, and `no_new_privs` is set. The number of user namespaces inside the new one is 0, so it cannot get them back in another.

**The order travels in a sealed memory file**, and what the launcher answers in a socket that the target never has. An order in the arguments would show the paths of the user in the list of processes, and has a maximum length. The private entry believes nothing: an order that is not sealed, too long, or with one byte too many is an error, and nothing is executed.

**A launcher that is killed is told apart by what is missing.** B says in the socket how the target ended, and A ends the same way. If A ends and there is no such message, or it is another one, nobody knows how the target ended. That is an error and never a verdict. A target cannot write in the socket and cannot reach A or B, so it cannot forge it, and any code or signal that it ends with is a verdict.

**The program of the target is executed by its own path**, although its directory may be hidden. It is opened before anything is hidden, put back in its place, and checked to be the same file. By a descriptor it would have another name, and would not find the libraries that are searched next to it.

**`auto` is the default.** Before the first run, a probe does the real thing in a process that is thrown away: maps, mounts, a new `/proc`, the limit on processes. A system can allow the namespace and then give no capability in it, so only that tells. Each layer that works is used and must then work each time. The output names the ones that are in place, and says why the others are not. `require` refuses to run without all of them, and `off` uses none.

What was rejected:

* **A `fork` of the engine** is a copy of a program with threads, whose locks can be held by nobody, with all of its memory: the queue, the inputs, the secrets of its environment.
* **bubblewrap** is not on every machine, and what it does would depend on its version. It gives no way to tell a target that was killed from a launcher that was. It is a good program, and the mounts here follow the same ideas.
* **A seccomp filter** hides no file. A list of forbidden calls has to be kept up to date with the kernel, and one that is too strict changes what the target does, which is what a fuzzer looks at. It can be one more layer later.

### Consequences

* Good, because no process of a target outlives the launcher, whatever it did.
* Good, because the executors did not change what they read: a child, its status and two pipes.
* Good, because each layer is refused or used alone, and the user namespace is the only one that the others need.
* Bad, because each start costs some milliseconds more ([measured](../performance.md#what-the-sandbox-costs)). A campaign with a forkserver starts its target rarely, and one with a new process for each input pays it each time.
* Bad, because a program that uses the library has to call the entry in its `main`, or name one that does. Otherwise it has no sandbox, and its report says so.
* Bad, because the files that are not hidden can still be written. Landlock is what will deny that.
* Bad, because a target that needs a file of the home of the user does not start. The error says what is hidden and which options help.

### Confirmation

`crates/splicefuzz-cli/tests/suite/namespaces.rs` has one attack for each claim, made by [`testing/programs/escape.c`](../../testing/programs/escape.c). Where it is possible the same attack also runs with `--sandbox off`, and succeeds. `testing/e2e/tests/contract/namespaces.rs` runs the contract of the executors with a target in the sandbox, with the rows and the results that it has without one. Both are skipped where namespaces are denied. CI runs them in a container that allows them.

## More Information

* `user_namespaces(7)`, `pid_namespaces(7)` and `mount_namespaces(7)` in the Linux manual pages.
* What a target can still do is in the [threat model](../threat-model.md#what-the-sandbox-leaves-open).

**Note after 0.7.0 (2026-12-28).** Landlock exists ([ADR 0016](0016-landlock-for-the-target.md)), and so does one more namespace, for System V objects and message queues. A target is started through the launcher whenever there is any layer, also with Landlock and no namespace.

**Second note after 0.7.0 (2026-12-28).** The launcher is started by an auxiliary process where the engine confines itself ([ADR 0017](0017-confined-engine-and-auxiliary-process.md)), and dies with that one. The descriptors of a target have fixed numbers now, from 3 on.
