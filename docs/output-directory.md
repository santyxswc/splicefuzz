# The output directory of a campaign

This is the specification of the directory in which splicefuzz keeps what a campaign finds. The crate [`splicefuzz-store`](../crates/splicefuzz-store) writes and reads it, and its tests check what is said here. [`splicefuzz fuzz`](cli.md#splicefuzz-fuzz) creates one and [can go on with it](cli.md#going-on-with-a-campaign), and [`splicefuzz lineage`](cli.md#splicefuzz-lineage) reads it.

```text
<out>/
  queue/id:000000              an input that others are made from: the seeds, and what a campaign with coverage adds
  crashes/id:000000,sig:06     an input that made the target crash, with the number of the signal
  hangs/id:000000              an input that timed out, also in a new process
  not-reproduced/              crashes that a new process did not repeat
    id:000000,sig:06           the input with which a process of the target died
    id:000000,sig:06,before:01 the input that the same process had run just before it
    id:000000,sig:06,before:02 the one before that, and so on
  events.jsonl                 what happened, as JSON Lines
  splicefuzz/                  what only splicefuzz reads
    format                     the version of this layout
    seeds                      which file each seed was
    parameters                 what decides the campaign
    auto-dictionary            the words that the target gave, if it gave some
    checkpoint                 where the campaign was, to go on from there
    lineage/queue/000000       where each input comes from
    lineage/crashes/000000
    lineage/hangs/000000
    lineage/not-reproduced/000000
    diagnostics/crashes/000000 what the target wrote on its standard error
    diagnostics/hangs/000000
    diagnostics/not-reproduced/000000
```

The first three directories follow the layout of AFL, which other tools already read. `not-reproduced/` is ours. It is apart from `crashes/` so that whoever reads that one can rely on it: every input in it made a new process crash.

[`splicefuzz triage`](cli.md#splicefuzz-triage) reads `crashes/` and `hangs/` and changes nothing here. Its report goes to [a directory of its own](cli.md#the-report-directory).

**A crash that was not reproduced** comes from a target that stays alive ([`--executor`](cli.md#how-an-input-is-run)). A process of it died with an input, or was found dead after it, and a new process with the same input did not crash. The cause can be in what earlier inputs left in the memory of the process, so the last ones are there too. They are plain bytes in the order in which they can be given to the target again: the highest number first, then down to `before:01`, and then the input.

## Names

- A number is decimal and has at least six digits, with zeros on the left. From 1000000 on it has more, without zeros. It fits in 32 bits.
- The queue, the crashes, the hangs and the crashes that were not reproduced are counted apart, each from 0. The numbers of the queue have no gaps: the seeds come first, and each entry that is added has the next one. In the others a number is missing if storing that finding failed.
- `sig:` is followed by the number of the signal, from 01 to 64, with two digits.
- `before:` is followed by how many inputs earlier it was, from 01 to 64, with two digits. This version keeps up to 8.
- An input has exactly one name. A reader refuses any other form, such as `id:0` or `id:000000,sig:6`.
- No part of a name comes from the target or from the name of a seed, and none is a time.
- A name that starts with `.splicefuzz-tmp-` is a file that is being written, or that a killed process left. Its contents mean nothing, and readers ignore it.

A colon is not allowed in file names on Windows, so the directory has to be packed in an archive before it is copied there.

## Contents

**Inputs** are the bytes that the target received, and nothing else. An earlier input of a crash that was not reproduced has no lineage and no diagnostics.

**A trimmed entry**, with [`--trim`](cli.md#which-entry-is-changed-next), is saved once, in its short form. The last operations of its lineage are then the blocks that were removed. A seed keeps its bytes. If it could be made shorter, the short form is another entry, whose parent is the seed and whose operations are only `delete`. The campaign goes on from that one, and the seed is only there because the short form comes from it.

**`splicefuzz/format`** is the line `splicefuzz-output 1`. It is the last file that is written when a campaign is created, after everything else is on the disk. A directory without it is not opened: the campaign was killed or failed before it started, and no file in it means anything. The number changes when a reader of version 1 could no longer read the directory correctly.

**`splicefuzz/seeds`** has a line for each seed: its number in the queue, its length in bytes, and the name that its file had, separated by one space. The name goes up to the end of the line. In it a backslash is written `\\`, and every byte that is not printable ASCII is written `\xNN`. It is there for people, and splicefuzz does not read it.

**`splicefuzz/parameters`** has what decides the campaign, apart from the seeds: with the same values and the same version, it can be run again. Each line is a word, a space and a value up to the end of the line, escaped like the names in `splicefuzz/seeds`. [`--resume`](cli.md#going-on-with-a-campaign) reads it, and refuses a campaign whose file was changed.

```text
splicefuzz-parameters 1
version 0.5.0
seed 7
deterministic off
max-len 1048576
max-block 4096
max-stack 64
max-findings 4
coverage blind
max-edges none
buckets classic
calibration-runs 5
schedule uniform
favored off
cost none
trim-executions none
block-sizes small
splice off
walk-inputs none
dictionary-tokens 0
comparisons off
auto-dictionary off
budget-executions 2000
executor forkexec
iterations none
timeout-us 1000000
hang-timeout-us default
file-size-limit 1073741824
memory-limit 2147483648
memory-limit-kind single_allocation
oom-is-bug off
sandbox landlock
sandbox-tmp-size none
process-limit none
sandbox-restart 50000
target target/planted-overflow
argument @@
```

`deterministic` is `on` with [`--deterministic`](cli.md#splicefuzz-fuzz), and exists since 0.8.0. `max-block` and `max-stack` are limits of the mutator that no option changes. `coverage` is `edges`, or `blind` with [`--blind`](cli.md#splicefuzz-fuzz), and `max-edges` is the most edges that the target may have, or `none` if it is blind. `buckets` is the table of [`--buckets`](cli.md#splicefuzz-fuzz), and `calibration-runs` says how many times an entry is run when it enters, which no option changes. Both decide nothing in a blind campaign. `schedule` is [which entry is changed next](cli.md#which-entry-is-changed-next), and `favored` is `on` if the cheapest entries come first. `cost` is `time` or `work`, or `none` with `uniform`: with `time`, how long an entry takes decides how often it is changed, and the campaign cannot be repeated. `trim-executions` is the most executions to trim an entry, or `none`. `block-sizes` is [`--block-sizes`](cli.md#how-an-entry-is-changed), `splice` is `on` if entries are joined, which is never so with `uniform`, and `walk-inputs` is the most inputs of `--walk` for an entry, or `none`. `dictionary-tokens` is how many different words the dictionaries have together. `comparisons` is `on` if [what the target compares](cli.md#what-the-target-compares) is written in the inputs, and `auto-dictionary` if it gives words. Both are `off` in a blind campaign, and for a target that was built without `--cmp`. `budget-executions` is `none` if the campaign has no budget or a time for one, and then the log says how many executions there were. `executor` is the one that ran, also if `auto` chose it, and `iterations` is the most inputs of one process, or `none` if each input had its own. `timeout-us` is the deadline of an execution, or `calibrated` if it came from the seeds: the measured value is another one in each run, and is only in the log. `hang-timeout-us` is the one of `--hang-timeout`, or `default`. `file-size-limit` and `memory-limit` are [the limits that were in place](cli.md#limits), in bytes or `none`, `memory-limit-kind` is `address_space`, `single_allocation` or `none`, and `oom-is-bug` is the option with that name. `sandbox` has the layers of [the sandbox](cli.md#sandbox) that were in place, with commas, or `none`. If there is one, `sandbox-tmp-size`, `process-limit` and `sandbox-restart` have the options with those names, or `none` for a limit whose layer was not in place, and there is a line `sandbox-hide`, `sandbox-show` or `sandbox-write` for each path that was given. There is a line `argument` for each argument and a line `env` for each variable, as `NAME=VALUE`. A line `token` for each word of the dictionaries comes last. **The values of the variables can be secrets**: look at this file before you share the directory. The words are written as in a dictionary, so [the dictionary does not have to be kept](reproducibility.md#what-it-depends-on) to repeat the campaign, and its path is not here. If the words are secret, this file is too. The path of the output directory is not in it, so that two campaigns that repeat each other have the same file.

**`splicefuzz/auto-dictionary`** has the words that the campaign [learned from the comparisons](architecture.md#the-words-of-the-target) of the target, in the order in which they came: a first line with a comment, and then one word between quotes on each line, escaped like the ones of the parameters. It is a dictionary, so another campaign can take it with `-x`, also on a build without `--cmp`. The campaign does not read it, and does not need it to be repeated. It is written once, at the end of the campaign, also if an error ended it. A campaign that goes on removes it, and writes it again at its end. It is there whole or not at all: a campaign that was killed, or one that learned nothing, has none. If it cannot be written, there is a warning and everything else is as it was. There are at most 256 words, of at most 32 bytes. **The target chose them.** They are what it compares, and that can be a secret that it read from somewhere else.

**`splicefuzz/checkpoint`** is all that the next execution of the campaign depended on when it was written, as bytes that only the same version of splicefuzz reads. It starts with the line `splicefuzz-checkpoint 1`. Then come five lengths of 64 bits, the lowest byte first, the five parts that have them, and a hash (FNV-1a, 64 bits) of everything before it. The parts are the head, the campaign, the feedback, the scheduler and the stages, and [`architecture.md`](architecture.md#what-a-checkpoint-has) says what is in each. The [module `memento`](../crates/splicefuzz-engine/src/memento.rs) of `splicefuzz-engine` is its specification. The file has a few hundred bytes for a small campaign, and [about 15 for each entry](performance.md#what-the-checkpoints-cost) of a large queue.

It refers to what is next to it: how many entries, findings of each kind and bytes of the log there were, with a hash of the bytes of the queue and one of the findings. It names no file, no program and no option. There is none with `--checkpoint-every none`.

**`splicefuzz/lineage/`** has a text record for each input. It says that the input is a seed, or names an entry of the queue and the operations that were done to it. The format is specified in the module [`lineage`](../crates/splicefuzz-core/src/lineage.rs) of `splicefuzz-core`. An entry of the queue only comes from one with a smaller number, so the records of an input form a **chain** that ends in a seed: a finding can come from entry 40, that one from entry 12, and that one from the seed 3. A reader refuses a record that names a later entry or the entry itself, a parent that is not there, and a finding that ends the chain itself. A finding always names a parent: a seed that is itself a finding comes from its own entry, with no operations. A record that says that a finding is a seed is refused.

Two operations have bytes of their own, in hexadecimal: `insert-bytes` and `overwrite-bytes`. They exist since 0.5.0, for the words of a dictionary and for the end of another input, and since 0.6.0 what the target compared its input with is written by an `overwrite-bytes` too. The record names one parent and not where those bytes came from, because rebuilding does not need it. An input that was joined from two entries is a `delete` and an `insert-bytes` on the first one, and then the operations of the random stage. So a record can be longer than in 0.4.0: by two digits for each byte of the other entry.

**The number in `format` stays 1, and so does the one in the first line of a record.** Everything that 0.4.0 wrote is read as before. The other way round, `splicefuzz lineage` of 0.4.0 refuses a record with one of these operations and says `unknown operation` with the number of the line, with the exit code 4. It rebuilds the other inputs of the directory. It never gives wrong bytes, and that is what the number is for.

**`splicefuzz/diagnostics/`** has the start of what the target wrote on its standard error, up to a limit that is 1 MiB by default. It is what the new process wrote that confirmed the finding. For a crash that was not reproduced, it is what the process that died had written since its last input came. The target controls these bytes: they can have escape sequences for the terminal.

## The log

`events.jsonl` tells the campaign while it runs. Each line is a JSON object ([JSON Lines](https://jsonlines.org)) with the fields `schema`, which is `splicefuzz.event/1`, and `event`:

| `event` | When | Other fields |
| --- | --- | --- |
| `started` | First | `seed`, `entries` (seeds in the queue), `budget`, `progress` (how often there is a `progress` event), `max_findings`, `deterministic`, `mutations`, `coverage` |
| `resumed` | The campaign goes on from a checkpoint. What came before in the log is what happened up to that checkpoint | `times` (how often it was resumed, with this one), `executions` (before it), `entries` (in the queue), `budget`, `taken_back` (`entries`, `findings` and `log_bytes` that were newer, and were removed) |
| `executor_chosen` | After `started`, and after `resumed` | `executor` (`forkexec`, `forkserver` or `persistent`), and `iterations` with `persistent` |
| `seed_skipped` | After `executor_chosen`, for each entry of the directory of seeds that is not used | `name`, `reason` |
| `seed_run` | A seed was run for the first time | `entry` (its number in the queue), `verdict`, `slow` (whether it was running at the deadline and ended later) |
| `deadline_chosen` | After the seeds and their calibration, if the deadline comes from them | `slowest_us` (the longest of their runs), `timeout_us` (the deadline from there on) |
| `reproducibility_lost` | The first execution that was running at its deadline. From there on the campaign may not repeat | `execution` |
| `finding_saved` | A finding is in the output directory | `verdict`, `execution`, `parent` (an entry of the queue), `operations` (how many were done to it; 0 if the finding is the entry itself) |
| `entry_added` | An input is in the queue, because it reached something new or because it is the short form of a seed. Only with coverage | `entry`, `parent`, `operations`, `execution`, `novelty`, `positions` |
| `entry_calibrated` | A seed that completed, or a new entry, was run several times. Only with coverage | `entry`, `execution` (of its last run), `runs`, `reached`, `unstable`, `outcome`, `verdict`, `positions` |
| `entry_trimmed` | It was tried to make an entry shorter. Only with coverage and `--trim`, and not for an entry of less than 8 bytes | `entry`, `execution` (of the last attempt), `executions` (attempts), `before` and `after` (its length in bytes) |
| `cycle_started` | The queue is gone through once more. Only the cycles 1, 2, 4, 8 and so on have a line. Not with `uniform` | `cycle`, `executions` (before it), `entries` (those that have turns), `favored` |
| `progress` | Every second, or every 1000 executions with `--deterministic` | `executions`, `findings`, `slow`, `limited`, `coverage`, `queue`, `elapsed_us` |
| `finished` | Last, if the campaign ended without an error. It is removed if the campaign goes on, so a log has at most one | `executions`, `findings`, `slow`, `limited`, `stop`, `first_timeout`, `coverage`, `queue`, `elapsed_us` |

```json
{"schema":"splicefuzz.event/1","event":"finding_saved","verdict":{"kind":"crashed","signal":6,"signal_name":"SIGABRT"},"execution":2,"parent":0,"operations":64}
```

- `budget` and `progress` are `{"executions":N}` or `{"duration_us":N}`. `budget` is `null` if there is none.
- `verdict` has the form that it has in [`repro`](cli.md#json). In `finding_saved` it can also be `{"kind":"not_reproduced","signal":6,"signal_name":"SIGABRT"}`. `findings`, `slow`, `limited`, `stop` and `first_timeout` have the form that they have in [`fuzz`](cli.md#summary-as-json).
- After a resume the number of executions and `elapsed_us` go on from the checkpoint, and do not start again.
- Executions are counted from 1, and the runs of the seeds and of the calibration count. So does the one in which an entry is run to see what the target compares.
- **Without coverage, which is with `--blind`, there is no field `coverage` or `queue`, and no event `entry_added`, `entry_calibrated`, `entry_trimmed` or `cycle_started`.**
- `mutations` has `block_sizes`, `splice`, `walk_inputs`, `dictionary_tokens`, `comparisons` and `auto_dictionary`, as in [`fuzz`](cli.md#summary-as-json). The words are only in the parameters.
- `coverage` in `started` has `map_len` (positions of the map), `buckets` (`classic` or `v5`), `calibration_runs`, and `schedule`, `favored`, `cost` and `trim_executions` as in [`fuzz`](cli.md#summary-as-json). In `progress` and `finished` it has the form that it has in [`fuzz`](cli.md#summary-as-json).
- `queue` has the `cycle`, how many entries are `favored`, and what trimming did: `trim_executions`, `trimmed_entries` and `trimmed_bytes`.
- An entry that is trimmed is added after its calibration and its trimming, so `entry_added`, `entry_calibrated` and `entry_trimmed` come together then. The `execution` of `entry_added` is the one that found it, and can be hundreds before the last one of `progress`. The findings of those runs come before the three, and name the parent of the entry. A seed is calibrated first, and then its short form is added.
- `novelty` is `nothing` for the short form of a seed, `new_position` if the input reached a position that no input that completed had, and `new_bucket` if it only reached a known one another number of times. `positions` is how many were reached up to there, by all the inputs that completed.
- `reached` is how many positions some run of the entry reached, and `unstable` how many of them were not the same in all the runs. `outcome` is `stable`, `unstable`, `finding` if the last run crashed or timed out, `slow` if it was running at the deadline and ended later, `limited` if it went over [a limit](cli.md#limits), or `unfinished` if the campaign ended before. Only with `finding` there is a `verdict`. The entry stays in the queue in every case.
- The first `finding_saved` with a crash is about `crashes/id:000000`, the second about `crashes/id:000001`, and so on. The timeouts and `hangs/` are the same, and so are `not_reproduced` and `not-reproduced/`. One execution can have two of them: the crash that was not reproduced, and a timeout of the new process. The seeds are the first entries of `queue/`, and each `entry_added` has the number of its file.
- Every string is printable ASCII, also after a JSON reader has undone its own escapes. Nothing that the target wrote is in the log.

A line is written whole, in one call and after what it tells. If the program is killed, the last line can be cut: **a reader has to ignore a last line without a line feed**. If the log cannot be written, for example because the disk is full, the campaign goes on and writes nothing more to it, and at the end there is a warning and the exit code is 4. The log is synced at each checkpoint and not in between, so what came after the last one can be lost if the power fails. If it could not be written for some time and the campaign goes on later, the events of that time are missing.

It is created once the directory is complete, only if there is nothing with that name, and it is not opened through a link.

## The part that repeats

`queue/`, `crashes/`, `hangs/`, `not-reproduced/`, `splicefuzz/lineage/`, `splicefuzz/format`, `splicefuzz/seeds`, `splicefuzz/parameters` and `splicefuzz/auto-dictionary` are the **reproducible part**. They depend only on the files of the seeds, with their names, on the parameters, and on what the campaign decided. When the same version of splicefuzz stores the same inputs in the same order, these files are equal byte by byte, names included. The names of the seeds are in this part because they already decide the order of the queue.

`splicefuzz/diagnostics/` is not in it: a report has process numbers and addresses, which change in each execution. Neither is `events.jsonl`, which has times, nor `splicefuzz/checkpoint`, which has them too, nor are temporary files.

## How it is written

- The path must not exist, or be an empty directory. A link is refused. A campaign overwrites nothing but its checkpoint. To go on with it, [`--resume`](cli.md#going-on-with-a-campaign) needs a directory that has one.
- Directories have the mode 0700 and files 0600, because an input can show a bug that is not fixed yet. An empty directory that already existed keeps its own permissions, so choose one in which other users cannot write.
- A file is written under a temporary name and renamed without replacing. Whoever sees a final name sees all of the contents, also if the process was killed.
- The files of a finding, those of an entry that is added to the queue, `auto-dictionary` and `format` are also synced before they are renamed, and their directory after it. They are on the disk before the campaign goes on.
- The other files of a new campaign, which are the seeds, their lineage, the list of their names and the parameters, are not synced one by one. The whole file system is synced once when all of them are written, and `format` is created after that. If the power fails before, they can be lost or incomplete, and there is no `format`.
- An input is written after its lineage and its diagnostics, and after the inputs that came before it. Whoever sees an input finds all of them. An entry of the queue has no diagnostics. There can be a lineage or an earlier input without the input, if the process was killed between the two.
- Before each file, its directory is opened again without following links, and compared with the one that the campaign created. If it is a link or another directory, nothing is written.

The file system has to support renaming without replacing (`RENAME_NOREPLACE`). Where it does not, creating the campaign fails.

## After a kill

A campaign can be killed at any moment, by a signal, by the lack of memory or by a machine that is turned off. This is what a reader finds then:

- **Every file that has its final name is whole.** Temporary files can be left, and mean nothing.
- **There is one whole checkpoint, or none.** It is written under a temporary name, synced, and renamed over the one before, and then its directory is synced. The log is synced before it. There is none before the campaign has begun: that is a directory without `format`, or one with `format` whose first execution never came.
- **There can be entries and findings that are newer than the checkpoint.** They are good inputs with their lineage. Whoever only reads the directory can use them.

**When the campaign goes on, what is newer is removed**, and the campaign makes it again. These are the entries of the queue and the findings with a number that the checkpoint does not have, with their lineage, their diagnostics and their earlier inputs; temporary files; `auto-dictionary`; and the end of the log. Only names that a campaign gives are removed, and only in the directories above, without following a link. Another file stays as it is. The log is not cut in place: its first part is copied to a new file that is renamed over it. So a program that follows the log has to open it again.

Nothing is removed before the whole checkpoint was read and agrees with the target, the queue, the findings and the options. **A refusal changes nothing.** If the program is killed while it removes files, the next resume removes the rest.

**One process at a time works in a directory.** It has a lock (`flock`) on `splicefuzz/format` until it ends, also if it is killed. Another one is refused. A reader does not look at the lock.

## How it is read

A directory can have been edited, or come from somebody else, so nothing in it is trusted. Only regular files are read, without following links and up to a limit. A lineage record is decoded strictly.

The limits are not part of the format. The library reads inputs of up to 1 MiB by default, and a larger limit gives the same bytes: the limit only says when an operation is refused, and none of the recorded ones was. A record can have 256 KiB, and two bytes more for each byte that an input can have, because an operation can carry a whole input. `splicefuzz lineage` reads with 256 MiB, which is the most that `--max-len` accepts.

**Rebuilding** an input follows its parents to a seed, and performs the operations from there. After each step the result is compared with the stored file, and the first difference is an error that names the input. This shows that the record and the files agree. It does not show that the seed is the original one: whoever changes a seed and everything that was made from it is not noticed.

## What is stable

Until 1.0 the layout can change between versions, and then the number in `format` changes too. `not-reproduced/` was added in 0.4.0, `auto-dictionary` in 0.6.0 and `checkpoint` in 0.8.0 without another number, because a reader of the rest does not need to know them. Tools of others should rely only on `queue/`, `crashes/` and `hangs/` and their names, and accept more fields after a comma, because later versions can add them.
