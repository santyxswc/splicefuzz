---
status: accepted
date: 2026-12-28
---

# Go on with a campaign from a memento of the engine, and take back what came after it

## Context and Problem Statement

A campaign runs for hours. The machine is turned off, the disk fills up, somebody kills the process. Until 0.7.0 the inputs that it had saved were whole after that, and the campaign was over: nothing could continue it, and a new one had to find everything again.

How does a campaign go on after it was cut at any moment, and is it still the same campaign?

## Decision Drivers

* [A campaign can be repeated](../reproducibility.md) from its seed. One that was cut must not lose that.
* There must be no moment at which a kill leaves a directory from which another campaign would go on.
* It must cost less than 1 % of the fastest campaign.
* An output directory can come from somebody else. What is read back is hostile ([ADR 0009](0009-target-is-hostile.md)), and the process that reads it is confined ([ADR 0017](0017-confined-engine-and-auxiliary-process.md)).

## Considered Options

1. A memento: the engine writes down all that its next execution depends on, now and then, and what is newer is removed and done again
2. A log of every decision, which is replayed
3. A checkpoint for each entry and each finding
4. A memento, and what came after it is kept
5. The queue as the seeds of a new campaign, as other fuzzers do

## Decision Outcome

**The first one.** `splicefuzz fuzz --resume` goes on from `splicefuzz/checkpoint` in the output directory.

**The property.** A deterministic campaign that is cut at any moment and resumed, any number of times, leaves the same tree as one that was never cut. Everything else follows from it, and the tests hold on to it.

**A memento.** Only the engine makes one and only the engine reads it. The store writes its bytes and does not know what they mean. It has the two random streams, what was seen so far, the state of the scheduler, of each entry and of the stages, the counters, and the place where the campaign is, down to the block that is being cut out of an entry. It also says how many entries, findings and bytes of the log there were, and has a hash of the queue and one of the findings. [`architecture.md`](../architecture.md#what-a-checkpoint-has) has the list with the reason for each part.

**When it is made** depends on the number of executions and never on the clock: before the first one, after the seeds, every 100 000, at a clean end, and at once after a resume. It is made before anything that only happens because the campaign ends. So an end is not visible in what comes later.

**How it is written.** The log is synced, then a new file is written, synced and renamed over the old one, and the directory is synced. At every moment there is one whole checkpoint or none.

**What came after it is taken back.** Files are only added to the directory, so everything up to the numbers of the checkpoint is as it was. The newer entries and findings are removed and the log is cut. The campaign then does the same executions again. Taking back twice is the same as once, so a kill in the middle of it does no harm.

* **Everything is checked before the first change.** The whole memento is read, compared with the target, the queue and the findings, and put into the engine. Only then a file is removed. A refusal leaves the directory as it was.
* **Only names that a campaign gives are removed**, with a number that is too high, in the directories of the campaign, without following a link.
* **The log is not truncated.** Its first part is copied to a new file that is renamed over it. The engine has no right to truncate, and this is no reason to give it one. The price is a copy of the log at each resume.

**One process at a time.** Whoever works in a directory has a lock (`flock`) on `splicefuzz/format`, a file that is never replaced. The kernel releases it when the process ends, however it ends.

### What is read before the confinement

The checkpoint, the queue, the findings and the log are read after the engine confined itself. Three things have to be read before:

| What | Why it cannot be later |
| --- | --- |
| `splicefuzz/format` | It says whether the directory is a campaign of a layout that this version knows, and it is the file with the lock. Without it, two processes could prepare the same campaign, and the auxiliary process would be started for a directory that is something else. It is compared with one line |
| `splicefuzz/parameters` | Each start of the target is fixed before the confinement, and it depends on the executor, the deadline, the longest input and whether there is coverage. A user who does not repeat them on the command line gets them from here. It is text of at most 16 MiB, and each value is a number, a switch or one of some names. Nothing in it is a path that is opened or a program that is started: the target, its arguments and its variables come from the command line, and have to be equal to the ones in the file |
| The program under test | Its hash is compared with the one in the checkpoint. It is outside of the output directory, and the confined engine opens nothing there. It is read as bytes and comes from the command line, not from the directory |

The checkpoint names no program, no path, no option of the sandbox and no limit.

### What can change on a resume

The budget, the limits, the options of the sandbox, how often there is a checkpoint, and how the output looks. The budget only says where the campaign ends. The limits and the sandbox say what the target may do on this machine now, and that is for the person at the command line and not for a file. If they are other ones the target may do something else, and then the property does not hold: there is a warning.

Everything else decides which inputs are made. It keeps its value, and an option that says something else is refused by its name. So is another program, and another version of splicefuzz, because the memento has the state of its algorithms.

What was rejected:

* **A log that is replayed.** The decisions are a function of the seed and of what the target did, so replaying them means to run the target again. That is starting over. A log that also has what each execution reached would be larger than everything else in the directory.
* **A checkpoint for each entry.** Entries come in bursts of hundreds at the start, and each checkpoint waits three times for the disk. And it would not be enough: most executions add nothing, but each one moves the random streams.
* **Keeping what came after.** The files are good inputs, but the engine at the checkpoint does not know them. It would find them again and save them under another number, or not, because the feedback had seen them. The tree would depend on the moment of the cut, and an entry could have a parent that means something else. What is lost is time: at most the executions since the last checkpoint.
* **The queue as new seeds.** It keeps the inputs and loses the rest: the energy, the cycles, what is left of each stage, the counts of the findings, the numbers and the lineage.
* **A moment that the clock decides**, such as one each minute. The number of executions says the same and repeats.

### Consequences

* Good, because a campaign survives a kill, a full disk and a restart of the machine, and nobody can tell from its results.
* Good, because a campaign that ended can go on with a larger budget.
* Bad, because everything that decides something later has to be in the memento. A new part of the state that is forgotten makes a resumed campaign another one. The test that cuts after each of the first 150 executions, and at many later ones, is there to find that.
* Bad, because a campaign can only be resumed with the version that began it.
* Bad, because up to 100 000 executions are done again. With a new process for each input that can be some minutes.
* Bad, because what a target keeps in its memory is not in it. With `persistent`, a harness that remembers earlier inputs can do something else after a resume.
* Neutral: the hash in the file finds accidents and no forgery. Whoever writes a false checkpoint writes its hash too. So each length is compared with what is left before it is used, and each number with its limit.

### Confirmation

`testing/synthetic/tests/suite/resuming.rs` cuts campaigns of the engine at every kind of place, with every stage on. The chaos suite, `crates/splicefuzz-cli/tests/chaos/main.rs`, does it to the program: a hundred kills over the three executors, a kill between any two steps of a write, a full disk, a forkserver and a launcher that are killed, and checkpoints that lie. `fuzz/fuzz_targets/checkpoint.rs` changes real checkpoints, with a right hash, and lets the engine go on from every one that it accepts. `testing/e2e/tests/engine/main.rs`, which attacks from a confined engine, did not change. [What it costs](../performance.md#what-the-checkpoints-cost) was measured.

## More Information

* E. Gamma, R. Helm, R. Johnson and J. Vlissides, *Design Patterns*, 1994, for the memento.
* `rename(2)`, `fsync(2)` and `flock(2)` in the Linux manual pages.
