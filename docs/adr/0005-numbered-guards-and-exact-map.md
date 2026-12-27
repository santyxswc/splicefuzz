---
status: accepted
date: 2026-12-25
---

# Number the edges and keep their counts in a sealed map of exact size

## Context and Problem Statement

The target reports its coverage in memory it shares with the fuzzer. Two questions decide how useful and how expensive that memory is: which byte belongs to which edge, and how large the map is.

The original AFL computed the position with a hash over a fixed map of 64 KiB. Two different edges could fall on the same byte, and the second one was then invisible. CollAFL (2018) measured what those collisions hide. AFL++ numbers the guards by default today.

The map is also read, compared and cleared after every execution. This is what one pass cost in measurements taken before the design was fixed, on the development machine under load, with 2 % of the bytes not zero. They will be repeated for `docs/performance.md`.

| Map | One pass |
| --- | --- |
| 64 KiB, byte by byte | 30 µs |
| 64 KiB, skipping 64-bit words that are zero | 2.4 to 7 µs, depending on how the edges are grouped |
| 4 KiB, skipping words | 0.2 to 0.4 µs |
| 1 MiB, skipping words | 40 to 186 µs |

Byte by byte, the 64 KiB map alone would limit the fuzzer to about 33,000 executions per second.

There is a third question. The target can misuse whatever it shares with the fuzzer. In the same measurements, a child that shrank the shared file killed the parent with SIGBUS at its next read.

How are edges identified, how large is the map, and what carries it?

## Decision Drivers

* Two edges must never share a byte.
* The cost of a pass should depend on the size of the program and not on a constant.
* The target must not be able to resize the map or take it away from the fuzzer.
* Nothing may stay behind in the system when the fuzzer is killed.

## Considered Options

1. Numbered guards and a map of exact size, in a sealed memfd
2. A hash over a fixed map of 64 KiB
3. Numbered guards in System V shared memory

## Decision Outcome

Chosen option: "Numbered guards and a map of exact size, in a sealed memfd".

* **Identity.** When a module is loaded, the runtime numbers each guard that clang emitted, from 1 upwards. Each number is a position in the map, one byte per edge, without a hash.
* **Size.** The map has the size the program needs. The target announces its number of guards, the fuzzer checks it against a maximum, and the fuzzer decides the size. The order of the greeting, the sizing and the sealing belongs to the specification of the protocol, which is not written yet.
* **Late modules.** A library loaded with `dlopen` after the size is fixed cannot enlarge the map. Its guards share position 0, and the fuzzer warns about it.
* **Counts.** Each byte is a counter that stays at its maximum instead of wrapping to zero.
* **Reading.** Copying, clearing and classifying skip the 64-bit words that are zero.
* **Carrier.** The map is a memfd with the seals against shrinking and growing, and the seal that forbids adding seals. Without the last one, the target could add the seal against future writes, and the next forkserver could not map the memory. The target receives the descriptor by number, always through `exec`.

The input travels in a second memfd, which also has the seal against future writes. In the measurements, a target started with `exec` could then map it only for reading, while the fuzzer kept writing through the mapping it already had. A child of `fork` without `exec` keeps the writable mapping of its parent, and that is why `exec` is mandatory.

A fixed map of 64 KiB remains available as an option, only so that the ablation can measure the difference.

### Consequences

* Good, because each edge has its own byte, and a new edge is never hidden by another.
* Good, because a small program pays for a small map.
* Good, because a number leads back to a file and a line through the table of addresses.
* Good, because a memfd disappears with its last descriptor, even after a SIGKILL.
* Bad, because the number of an edge is only valid for one binary. Adding a sanitizer changes the number of guards, so maps of two builds cannot be compared.
* Bad, because a very large program has a very large map, and pays for it in every execution.
* Bad, because coverage of late modules is almost lost.
* Bad, because the number of guards comes from the target and has to be treated as hostile.
* Bad, because memfd and its seals exist only on Linux. Another host needs another carrier ([ADR 0010](0010-one-platform-now-seams-for-the-others.md)).

### Confirmation

`splicefuzz showmap` will have to give the same result in different runs with address space randomization. Hostile targets will try to truncate the map, to add a seal and to announce a false size, and each attempt will have to end in a typed error, without SIGBUS. The ablation will compare the exact map with the fixed one. The cost of a pass by map size will be a benchmark.

## Pros and Cons of the Options

### Numbered guards, exact size, sealed memfd

* Good, because it removes collisions and the attack on the size at the same time.
* Bad, because the size has to be agreed before the first execution.

### A hash over 64 KiB

* Good, because no agreement on a size is needed, and late modules work.
* Bad, because of the collisions, which grow with the program.
* Bad, because small programs pay for the whole map.

### System V shared memory

* Good, because it is the traditional carrier in AFL.
* Bad, because the segment survived the SIGKILL of its creator in the measurements, and had to be removed by hand.
* Bad, because it has no seals.

## More Information

* S. Gan et al., "CollAFL: Path Sensitive Fuzzing", IEEE Symposium on Security and Privacy, 2018.
* `memfd_create(2)` and `fcntl(2)`, "File Sealing", in the Linux manual pages.
* [ADR 0009](0009-target-is-hostile.md), on why the fuzzer judges a copy of the map.

## Notes

**Note of 0.3.0 (2026-12-26).** The protocol is specified in [`protocol.md`](../protocol.md). It settles what this record left open:

* **The greeting has no channel.** The fuzzer starts the target with a region that has only a header, of 4096 bytes. The runtime writes in it how many guards there are, and ends the process before `main`. No message is needed. The constructors of the libraries of the target have already run by then.
* **One byte for each guard, and the exact size.** The region has the header, position 0 and one position for each guard. It is not rounded up to a power of two. The default maximum is 1048576 guards.
* **The table of addresses is a second region.** Only `showmap` asks for it, with a second greeting, so a campaign does not pay for it.
* **The region is replaced if a process of the target could not be ended**, because that process could still write in it.

The fixed map of 64 KiB for the ablation does not exist yet.

**Note of 0.4.0 (2026-12-27).** The layout of the map has not changed for the forkserver, apart from the number of the version, which is also the one of the messages. The greeting still has no channel. The hello of a forkserver repeats the number of guards, and another number than in the greeting is an error. In a persistent child the counts are taken while the child waits for its next input.
