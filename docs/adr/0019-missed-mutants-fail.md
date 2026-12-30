---
status: accepted
date: 2026-12-30
---

# Fail a change when no test notices a mutant of it

## Context and Problem Statement

The CI requires that the tests execute 95 % of the lines. A line that is executed is not a line that is tested: if the fuzzer compared a trace with the wrong map, it would still run to the end, print a summary and find less. cargo-mutants changes the code, one place at a time, and runs the tests. A change that no test notices is a **missed mutant**.

What happens when there is one, and in which code are they looked for?

## Decision Drivers

* A missed mutant that nobody has to answer is a number in a log. The next one is not seen.
* Some mutants are the same program written in another way. No test can fail for them.
* A contributor waits for the checks of a pull request.
* A mutant of the code that starts processes costs about a minute of four processors, most of it to build what depends on it. `splicefuzz-os` alone has more than 1,300.

## Considered Options

1. Examine the code that decides without a crash, and fail for every missed mutant
2. Examine it and publish a score, with a threshold
3. Examine the whole workspace once in a while, by hand

## Decision Outcome

Chosen option: "Examine the code that decides without a crash, and fail for every missed mutant".

* **Six areas**: what is new, the buckets of the counts, the energy and the favored set, the protocol of the target, the signature of a crash with its groups, and what is read back from a checkpoint. `.cargo/mutants.toml` has the files.
* **A pull request runs the mutants of the lines that it changes**, and only if it changes one of those files. All of them run once a week and on request.
* **A missed mutant has one of three answers:** a test that states what the program promises, an exclusion because the program is the same, or a correction because the code is wrong.
* **An exclusion is for one mutant and has its reason next to it**, in the configuration, where a review sees it. One for a whole file or function is only right if one reason is true for every mutant in it.
* **A timeout fails too.** It can be a loop that does not end, which a user would notice, or only slow tests. Somebody has to say which.

### Consequences

* Good, because the result is zero or a list of names, and there is no score to argue about.
* Good, because a wrong exclusion is a line in a diff.
* Bad, because a pull request in these files can need a test for something that its author did not think of. The names in the summary of the job say what.
* Bad, because an exclusion names a function and not a line, so that it survives other changes. It can hide a new mutant of the same form in the same function.
* Bad, because the rest of the code is not examined: nothing with `unsafe`, nothing of the sandbox, and not the parsers of the reports.

### Confirmation

`cargo xtask mutants` first runs all these tests without a mutant, because one that always fails would make every mutant look caught. It fails if they do, if a mutant was missed or timed out, and if one of the six areas has no mutants in a whole run. `.github/workflows/mutants.yml` runs it. The results are in [`docs/mutation-testing.md`](../mutation-testing.md).

## Pros and Cons of the Options

### A score with a threshold

* Good, because it never stops a change for one mutant.
* Bad, because the score hides which mutants are missed, and an equivalent one lowers it for ever.

### The whole workspace by hand

* Good, because nothing is left out.
* Bad, because it takes many hours, most of them in tests that start processes, and nobody has to do it.
