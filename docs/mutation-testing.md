# Mutation testing

The tests of splicefuzz execute more than 95 % of its lines. That does not say that they would notice if a line were wrong. [cargo-mutants](https://mutants.rs/) asks that: it changes the code in one place, for example `<` into `<=`, or the body of a function into `Ok(())`, and runs the tests. The changed program is a **mutant**. If a test fails, the mutant is **caught**. If all of them pass, it is **missed**: there is logic that no test looks at.

A missed mutant fails the CI. The reasons are in [ADR 0019](adr/0019-missed-mutants-fail.md).

## What is examined

The decisions that a wrong line changes without a crash. A campaign with one of these errors runs to its end and finds less, puts two bugs into one group, or goes on from a checkpoint that it should refuse.

| Area | What it decides | Files |
| --- | --- | --- |
| Buckets | Which counts of an edge are the same behavior | `buckets.rs` in `splicefuzz-core` |
| Novelty | Whether an execution reached something new, and which positions do not count | The rest of the coverage in `splicefuzz-core`, and `feedback.rs` in `splicefuzz-engine` |
| Energy and favored set | Which entry is mutated next, and how often | The schedulers in `splicefuzz-engine` |
| Protocol | What is accepted from the target: its messages, the header of the map, the table of addresses | `splicefuzz-proto`, without the comparison log and the generator of the C header |
| Signature and groups | Which crashes are the same bug | `signature` and `report.rs` in `splicefuzz-triage` |
| Checkpoint | What is read back when a campaign goes on, and what is refused | `memento.rs`, `campaign/resuming.rs`, `policy.rs` and `blocks.rs` in `splicefuzz-engine` |

The last two files of the checkpoint are there for one function each: `policy.rs` compares the saved findings with what the checkpoint says of them, and `blocks.rs` says whether a trimming can be where it says. The feedback and the scheduler read their own parts, in files of the areas above.

[`.cargo/mutants.toml`](../.cargo/mutants.toml) has the exact list. The tests that run for each mutant are those of the four crates and the campaigns on synthetic targets in `testing/synthetic`. With only the tests of the crate that has the mutant, a run of the first five areas took 4 minutes instead of 19, but missed 116 of their 703: all the 107 of the schedulers that compile, and 9 of `feedback.rs`. The tests of `splicefuzz-engine` for them are in `testing/synthetic`, because they need its targets. The other three crates catch all of theirs with their own tests.

## How to run it

```sh
./dev.sh cargo xtask mutants                         # all of them
./dev.sh cargo xtask mutants --re 'favored\.rs'      # those of a file
git diff main > mutants.diff
./dev.sh cargo xtask mutants --in-diff mutants.diff  # those of the lines that you changed
```

The arguments are the ones of cargo-mutants. `--file` adds a file to those of the configuration and leaves none out, so it does not make a run shorter. `--re` does, but version 27.1.0 always adds the 32 mutants that leave out a field of a structure. The command first runs the tests without a mutant, all of them: cargo-mutants only does it for the crates that have mutants, and a test of `testing/synthetic` that always fails would make every mutant look caught. Then it prints a table and the names of what was missed or timed out, and fails if there is any. The logs of each mutant are in `target/mutants/mutants.out/` of the build volume, until the next run.

All of them took 26 minutes with four at a time on the development machine (a Ryzen 7 5700G, with four processors for the container). The copies need about 1.1 GB of the build volume while it runs, and are removed at the end.

[`mutants.yml`](../.github/workflows/mutants.yml) runs the mutants of the lines that a pull request changes, if it changes one of the files above, and all of them once a week and on request.

## The results

Before, with the tests as they were on 2026-12-30. The checkpoint was examined after the others, on the same day:

| Area | Mutants | Caught | Missed | Timed out | Unviable |
| --- | --- | --- | --- | --- | --- |
| Buckets | 25 | 25 | 0 | 0 | 0 |
| Novelty | 144 | 102 | 9 | 0 | 33 |
| Energy and favored set | 113 | 100 | 8 | 0 | 5 |
| Protocol | 264 | 235 | 6 | 0 | 23 |
| Signature and groups | 164 | 109 | 10 | 0 | 45 |
| Checkpoint | 208 | 152 | 15 | 0 | 41 |
| All | 918 | 723 | 48 | 0 | 147 |

After the tests and the exclusions below:

| Area | Mutants | Caught | Missed | Timed out | Unviable |
| --- | --- | --- | --- | --- | --- |
| Buckets | 25 | 25 | 0 | 0 | 0 |
| Novelty | 143 | 110 | 0 | 0 | 33 |
| Energy and favored set | 112 | 107 | 0 | 0 | 5 |
| Protocol | 259 | 236 | 0 | 0 | 23 |
| Signature and groups | 164 | 119 | 0 | 0 | 45 |
| Checkpoint | 211 | 170 | 0 | 0 | 41 |
| All | 914 | 767 | 0 | 0 | 147 |

An **unviable** mutant does not compile, so it says nothing. Of the 106 in the first five areas, 48 only fail because the tool writes `vec!` or `::std`, and these crates are built without the standard library. Of the 41 of the checkpoint, 19 fail because it writes `vec!` or `Box`. They are changes that nobody tried. No mutant timed out: none of these makes a loop that does not end.

### What was missed, and the answer

**No mutant showed that the program was wrong.** For 41 of the 48 there is a test now. The other 7 are the same program.

| Missed | What it would have done to a user | Answer |
| --- | --- | --- |
| Six in `Trace::path`, the hash that names a path | The schedule `fast` counts by it, so a seed would give another campaign, and nobody would know that it changed | `the_names_of_some_paths_are_known` has three names, computed apart from the code |
| Two in `Trace::recycle`: the buffer is thrown away | An allocation of the size of the map in each execution. The test looked at the address of the buffer, and the allocator gave the same one again | The test takes the memory that was given back |
| `mark_unstable` and `observe` of the configured scheduler do nothing | A campaign talks to this one. Unstable positions would keep their favored entries, and `fast` would not know a rare path from a common one. The tests used the scheduler behind it | `a_configured_scheduler_is_told_all_that_the_one_behind_it_needs` |
| The quarter of the energy for an entry that is very slow | It would get the least energy instead. The queue of the test had four entries, and with four none can be four times slower than the average | `the_energy_changes_exactly_at_the_limits_of_its_table` |
| Entries that reach nothing count as better than the average | Every entry of a campaign without coverage would get the double | The same test |
| Three in the limit of the entry that catches up, when a checkpoint is read | A false checkpoint would name an entry that does not exist, and the campaign would end with an error later | `a_place_in_the_cycle_that_is_not_in_the_queue_is_refused` |
| A table of addresses that ends after its header | The error would give the wrong number of bytes that are missing | The test of each length compares the whole error |
| The finding that describes a group is the last one of the worst class, and not the first | The page of a group would show another input than the one that the document promises | `a_group_is_as_bad_as_its_worst_finding` has a second one of that class |
| An exhausted stack that UndefinedBehaviorSanitizer reports | One recursion of two functions would be two groups, by where the stack ended | The test of the recursion does it with both sanitizers |
| A name that ends after the limit with an escape | It would say that 0 bytes are missing | `hostile_names_are_escaped_and_cut` |
| Five in the names of functions: a suffix that is no number, a `)` inside of angles, an operator that converts to a reference, and types with `operator` in their name | Two functions would have one name, or one function two | More rows in the tables of `name/tests.rs` |
| Two in the frames that are left out: the vDSO, and names that only look like those of glibc | The kernel would be part of a signature, or a function of the program would be left out | `frames_that_are_not_of_the_program_are_left_out` |
| A checkpoint cannot name a crash that was not reproduced | A campaign that saved one could not go on. No test had resumed such a campaign | `a_campaign_goes_on_while_an_input_that_is_new_and_stable_enters`, and `a_head_that_contradicts_itself_is_refused` |
| A checkpoint cannot say that the input that enters reached a new position | A campaign that was cut while such an input was calibrated or trimmed could not go on | The first of the two |
| An entry whose trimming was cut is always called unstable | The log of a resumed campaign would say another thing than the one of a campaign that was not cut. The target of the tests has positions that change, so there it was always true | The same test, with a target that has none |
| Two in `Memento::resumes` | The program would say a wrong number of resumes | `a_campaign_that_is_cut_again_and_again_is_still_the_same` compares it |
| Three in the head of a checkpoint: no seeds, more seeds than entries, and a kind of finding that is there twice | A false checkpoint would be accepted. The campaign would look for a seed that is not there, or count findings wrong | `a_head_that_contradicts_itself_is_refused` |
| Three in the place of a campaign: a seed after the last one or in a turn, an entry with the number after the last one, and an input that enters a blind campaign | A false checkpoint would be accepted, and the campaign could end with an error later | `a_place_that_a_campaign_cannot_be_at_is_refused` |
| More saved findings of a kind than the limit, if the checkpoint has the same number | It would be accepted, with more findings in memory than the campaign keeps | `it_goes_on_with_the_findings_that_were_saved_and_with_no_others` |
| Two in the place of a trimming: the size of a block that is no power of two or an end after the input, and the place of an input that is too short to have blocks | A false checkpoint would be accepted, or a right place refused. No campaign writes the last one down, because nothing is run there | `it_goes_on_from_every_place_and_from_no_other` |
| A step of a map that adds nothing | It would be read. Each step takes two bytes, so the reading would still end | `a_length_is_compared_with_what_is_left` has one before a right step |

The 7 that are the same program are excluded in the configuration, with the reason next to each pattern:

| Excluded | Reason |
| --- | --- |
| `\|` into `^` in `Positions::count_with` | A mark is 0 or 255, and a classified position has at most one bit. The two are never equal unless both are zero, and only "zero or not" is counted |
| `Scheduler::state` returns `CycleState::default()` | That is what the function says |
| `\|` into `^`, five times, in the constants of `layout.rs` that join flags | No two flags have a bit in common |

Only the last ones are in code that decides about what a target writes. They are constants, which the compiler computes, and not a step of a decoder.

## What the numbers do not say

- **A caught mutant says that a test fails, and not that the test is right.** A test that expects the wrong result catches mutants too.
- **The tool knows a few changes**: it replaces what a function returns, operators, and arms of a `match`. A check that is not there has no mutant, so a number that is read without a limit does not show. There was one: the reader of a checkpoint took a deadline from it without a limit. It was found by reading that code for its mutants, and not by one of them, and is [corrected](../CHANGELOG.md). It does not swap two arguments or change a constant such as the number of a bucket's limit.
- **The rest of the code was not examined.** Not how the stages of the mutators read their part of a checkpoint, nothing with `unsafe`, nothing of the sandbox or of the executors, not the mutators, and not the parsers of the reports of the sanitizers. Fuzzing covers [some of it](../CONTRIBUTING.md#fuzzing) in another way.
- **The examples in the documentation do not count here.** nextest does not run them. Some mutants would fail one.
- **An exclusion names a function and not a line**, so that it survives other changes. A new mutant of the same form in the same function would be excluded too.
