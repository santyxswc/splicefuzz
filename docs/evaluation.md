# Evaluation

How far splicefuzz 0.8.0 is from AFL++ and libFuzzer, on real libraries, with the same time on the same machine. **Nothing here has been measured yet.** The protocol came first: this page and [`bench/eval/protocol.toml`](../bench/eval/protocol.toml) were written before the first run, and the history of the repository shows it. The places for the results are empty, and a script fills them.

## What is asked

- **How much of the coverage of AFL++ does splicefuzz reach**, in the same hours, on libraries that others use to compare fuzzers? On which ones is it further behind?
- **Does it find known bugs, and how long does it take**, next to the other two?
- Does the answer change with a day in place of 6 hours, with a seed that says nothing, with `--cmp`, or if the fuzzers write on a disk?

What is not asked is whether splicefuzz is the best fuzzer. AFL++ is the reference because it is what a user would take today.

Two of the four goals of the project are answered here, with the words that [`README.md`](../README.md#how-it-differs-from-other-fuzzers) had before anything was measured:

> **O2.** After 6 hours, with 10 repetitions on five targets from FuzzBench: a median of at least 85 % of the coverage of AFL++ in four of the five, measured on a neutral binary

> **O3.** At least three out of four known CVEs in pinned versions, each found in more than half of 10 one-hour repetitions, with the time of AFL++ next to it. Every planted bug found in 10 of 10, within its budget

Both answers are published, met or not. The second sentence of O3 is about the planted programs of this repository, and is not measured again here. **It is not met as it is written**, and this is known today: two of those programs are found by [no configuration](roadblocks.md). What AFL++ and libFuzzer do with the same programs, where AFL++ finds one of the two, is [measured there](roadblocks.md#next-to-afl-and-libfuzzer).

## Results

### O2, coverage

<!-- eval: claim.coverage -->
*Not measured yet.*
<!-- end -->

The ratio is the median of splicefuzz divided by the one of AFL++. What the seeds reach is in both, so it looks better than what the fuzzers added. The ratio of what each one added is in the table for that reason. The goal is about the first one, because that is what its words say.

<!-- eval: main.figure -->
*Not measured yet.*
<!-- end -->

The line is the median of the repetitions and the band is around it, as [below](#statistics). The first point is what the seeds reach.

<!-- eval: main.coverage -->
*Not measured yet.*
<!-- end -->

<!-- eval: main.comparisons -->
*Not measured yet.*
<!-- end -->

#### Without the noisy groups

<!-- eval: main.quiet -->
*Not measured yet.*
<!-- end -->

#### Without the split groups

<!-- eval: main.split -->
*Not measured yet.*
<!-- end -->

### O3, known bugs

<!-- eval: claim.bugs -->
*Not measured yet.*
<!-- end -->

<!-- eval: bugs.figure -->
*Not measured yet.*
<!-- end -->

<!-- eval: bugs.found -->
*Not measured yet.*
<!-- end -->

<!-- eval: bugs.comparisons -->
*Not measured yet.*
<!-- end -->

#### Without the noisy groups

<!-- eval: bugs.quiet -->
*Not measured yet.*
<!-- end -->

### A day

<!-- eval: day.figure -->
*Not measured yet.*
<!-- end -->

<!-- eval: day.hours -->
*Not measured yet.*
<!-- end -->

<!-- eval: day.coverage -->
*Not measured yet.*
<!-- end -->

<!-- eval: day.comparisons -->
*Not measured yet.*
<!-- end -->

<!-- eval: day.quiet -->
*Not measured yet.*
<!-- end -->

### From a seed that says nothing

<!-- eval: uninformed.figure -->
*Not measured yet.*
<!-- end -->

<!-- eval: uninformed.coverage -->
*Not measured yet.*
<!-- end -->

<!-- eval: uninformed.comparisons -->
*Not measured yet.*
<!-- end -->

<!-- eval: uninformed.quiet -->
*Not measured yet.*
<!-- end -->

### With the comparisons of the target

<!-- eval: cmp.figure -->
*Not measured yet.*
<!-- end -->

<!-- eval: cmp.coverage -->
*Not measured yet.*
<!-- end -->

<!-- eval: cmp.comparisons -->
*Not measured yet.*
<!-- end -->

<!-- eval: cmp.quiet -->
*Not measured yet.*
<!-- end -->

### On a disk

What this shows is how far splicefuzz is from AFL++ if both write on a disk, on libxml2. The ratio of the two is compared with the one of the same target [in memory](#o2-coverage). It does not show how fast another disk would be, or this one alone: other programs and the runs next to it use it too. That is against splicefuzz. It waits until each input is on the disk, and at each checkpoint until everything on that file system is, also what the other runs and the harness wrote. AFL++ does not wait. How much of the difference comes from this is not measured.

<!-- eval: disk.figure -->
*Not measured yet.*
<!-- end -->

<!-- eval: disk.coverage -->
*Not measured yet.*
<!-- end -->

<!-- eval: disk.comparisons -->
*Not measured yet.*
<!-- end -->

<!-- eval: disk.quiet -->
*Not measured yet.*
<!-- end -->

### How the runs went

A rate is what each fuzzer says about itself. They count different things as an execution, so the rates are here to see that a run worked, and not to compare.

<!-- eval: main.runs -->
*Not measured yet.*
<!-- end -->

<!-- eval: bugs.runs -->
*Not measured yet.*
<!-- end -->

<!-- eval: day.runs -->
*Not measured yet.*
<!-- end -->

<!-- eval: uninformed.runs -->
*Not measured yet.*
<!-- end -->

<!-- eval: cmp.runs -->
*Not measured yet.*
<!-- end -->

<!-- eval: disk.runs -->
*Not measured yet.*
<!-- end -->

## The protocol

The file has every number, version, hash and command line. This is what it says in words.

### Levels

| Level | Order | What | Runs | Hours of a core |
| --- | --- | --- | --- | --- |
| `main` | 1 | Five libraries, four fuzzers, 10 repetitions of 6 hours | 200 | 1200 |
| `bugs` | 1 | Seven targets with nine known CVEs, three fuzzers, 10 repetitions of 1 hour at most | 210 | at most 210 |
| `day` | 2 | libxml2 and libpng, splicefuzz and AFL++, 24 hours | 40 | 960 |
| `uninformed` | 3 | The same two libraries and fuzzers, 6 hours, from one seed of two letters | 40 | 240 |
| `cmp` | 4 | The same two libraries, splicefuzz with `--cmp` and without | 40 | 240 |
| `disk` | 5 | libxml2, splicefuzz and AFL++, 6 hours, writing on a disk | 20 | 120 |

The first two levels are 1410 hours of a core, which take 10 days on six cores. The others are 1560 more, and are run in that order as far as the machine goes. What was not run stays marked as not measured.

### Fuzzers

| Name | What it is |
| --- | --- |
| `splicefuzz` | The archive of the release 0.8.0, checked against its hash, with its defaults |
| `aflpp` | AFL++ 5.05c with its defaults: persistent mode with the input in shared memory, PCGUARD |
| `aflpp-cmplog` | The same with a second program for CmpLog, as its documentation says |
| `libfuzzer` | The libFuzzer of clang 23.1.9 in its fork mode, with one job at a time |
| `splicefuzz-cmp` | splicefuzz with `--cmp`, only in the level `cmp`: [the ablation](ablation.md) left it off by default |

- splicefuzz and AFL++ run as their own documentation runs them on one core. libFuzzer does not, because with its defaults it ends at the first crash. No option was chosen for a target.
- A target that has a dictionary in FuzzBench gives it to every fuzzer. Only libjpeg-turbo has none.
- **libFuzzer runs as FuzzBench runs it**, with every flag of its [`fuzzer.py`](https://github.com/google/fuzzbench/blob/1e6f3398cb31b0dfb423c9c76ad086fea95e843d/fuzzers/libfuzzer/fuzzer.py) and in its order. That is the fork mode, in which one process hands out jobs and goes on after an input that crashes, hangs or takes too much memory. Parent and jobs are on the one CPU of the run, one at a time. It gets no random seed: every job would begin with the same number, and re2, lcms and most targets of the bugs start from one file.
- What still differs from FuzzBench for libFuzzer:
  - `-timeout=25`. With the default, which FuzzBench leaves, one input that hangs would cost 20 minutes. It favours libFuzzer.
  - The libFuzzer of clang 23.1.9. FuzzBench builds one from a commit of LLVM that it names.
  - What the job that runs has found is looked at too when a state is taken. FuzzBench looks at the corpus alone, which gets it when the job ends, after 5 minutes at most. It favours libFuzzer: at the end of a job only the inputs with something new are kept, so some of what is read here would have been thrown away.
  - The options of AddressSanitizer are the defaults without the symbolizer. FuzzBench sets more of them in its benchmarks of bugs.
- What differs from FuzzBench for AFL++, which runs with its own defaults:
  - `aflpp` has no CmpLog. FuzzBench always uses it, which is `aflpp-cmplog` here.
  - No dictionary made by the compiler (`AFL_LLVM_DICT2FILE`). FuzzBench gives one to it.
  - It trims, calibrates each entry in full and keeps the order of the seeds. FuzzBench sets `AFL_DISABLE_TRIM`, `AFL_FAST_CAL`, `AFL_SHUFFLE_QUEUE`, and `AFL_CMPLOG_ONLY_NEW`.
  - The limit of time is the one that AFL++ finds from the seeds. FuzzBench gives `-t 1000+`. It also gives `-m none` and `-d`, a cache of 2 MB for the inputs, and the largest number of rounds for the persistent loop.
  - FuzzBench asks for another instrumentation, with `AFL_LLVM_USE_TRACE_PC` or, for bugs, `AFL_LLVM_INSTRUMENT=LLVMNATIVE`. Here it is the PCGUARD that is the default.
  - The version is the release 5.05c. FuzzBench has a commit of its development branch.
- In the level of the bugs, splicefuzz has `--max-findings 1000`. It saves 8 inputs for each signal by default, and with AddressSanitizer all crashes have the same signal, so the second bug of a target could be found and not saved. The record says if a run reached 1000.
- The other two have no such option. libFuzzer saves every crash that has another content. **AFL++ saves a crash only if its trace is new among the crashes**, by the edges that it has or lacks and without their counts. So it can find a second bug and not save it. This goes against AFL++ on MD4C, which has three of the six CVEs that count.

### Targets

Five benchmarks of [FuzzBench](https://github.com/google/fuzzbench), with the commits, the harnesses, the seeds and the dictionaries that it names: `libpng_libpng_read_fuzzer`, `libxml2_xml`, `lcms_cms_transform_fuzzer`, `libjpeg-turbo_libjpeg_turbo_fuzzer` and `re2_fuzzer`. They were chosen before any of them was run. None is patched. What differs from FuzzBench is the compiler, the C++ library, which is the one of GCC, and that lcms is built as C++14, because its header does not compile as C++17.

The fuzzers get the seeds without the empty ones and the ones above 1 MiB, each content once. How many there are and the hash of the set are in the protocol. re2 has no seed in FuzzBench, so it gets the two letters that FuzzBench writes for the fuzzers that need one.

The bugs are the ones of [`bench/cves`](../bench/cves/README.md). Six of the nine count for O3. The other three are found at once by everything, which a pilot had shown for AFL++ and libFuzzer. They are run and printed.

### Order and cores

- Each run has one physical core. The other thread of that core is left idle by the harness, and measured.
- At most six of the eight cores are used, CPU 2 to 7. The harness works on the other two, and its container may use ten CPUs at once.
- A group is one repetition of one target with every fuzzer. The runs start in waves, one on each core. The order comes from a hash with a seed that is in the file.
- **splicefuzz and AFL++ of a group start at the same time, on two cores.** So what happens to the machine reaches both, and the comparison of O2 is between neighbours. The one exception is a stop of the harness when one of the two has ended and the other has not: the one that ended is kept, the other one is done again alone, and the group counts as split. The other two comparisons of the level `main` are not: six cores have no room for two groups of four, and in 17 of the 50 groups libFuzzer and AFL++ with CmpLog run in the next wave, 6 hours later. The comparisons [without those groups](#without-the-split-groups) are printed too.
- A run that was cut is done again from its start, together with what was cut of its group, and its record says so and why. It is never continued and never left out. A fuzzer that dies is a result.
- Each record has two clocks, at the start and at the end: the one of the day, and the one that nobody can set. If they disagree by more than 5 seconds, the tables name the run. It counts all the same, in the tables and in the answer.
- The fuzzers write to a file system in memory, except in the level `disk`. If it is almost full, every run of that moment is cut.

### Coverage

Every 5 seconds the harness lists the directory where the fuzzer saves its inputs, from another core and without a word to the fuzzer. Each new file gets a second name in another directory, so its content stays when the fuzzer removes it. AFL++ does that when it trims one. splicefuzz and the fork mode of libFuzzer remove nothing. Every 15 minutes the new contents are stored, each one once. **A file of AFL++ that was there for less than 5 seconds can be missed.** Of libFuzzer other files can be: a job has its own directory until it ends, and that is looked at every 15 minutes and at the end. What a job found and its end did not keep is not seen in between. Of splicefuzz nothing is missed.

Afterwards those inputs run on **a neutral program**: the same library built by clang with its source-based coverage, without a sanitizer and without anything of a fuzzer. What counts is **the branches** that `llvm-cov` reports for the files of the library. Each outcome of a condition is one. The harness, the C++ library and the headers of the system are left out. Regions and lines are in the records too, and decide nothing.

Inputs that crash or hang are in the corpus of none of the fuzzers, and do not count. In the levels of coverage they are counted and kept, up to 16 MiB for each run, and nobody looks at what they are.

### Statistics

- **Each comparison is splicefuzz against one other on one target**, by the two-sided test of Mann and Whitney. The p-value is exact, also with ties, and corrected by the method of Holm over all the comparisons that are planned, also while some runs are missing.
- **The size of the difference is Â12**, the probability that a run of splicefuzz reaches more than one of the other, where a tie counts half.
- "Better" and "worse" need both: a corrected p below 0.05, and an Â12 of at least 0.71 or at most 0.29. Anything else is "no difference shown", which does not mean that they are equal. This rule is about coverage. For the bugs, "faster" and "slower" need only the test.
- A fuzzer that died keeps the coverage that it had. The tables have how many died.
- The band around a median is made of two of the runs, the second and the ninth of ten. It has the median with at least 95 % confidence for any distribution.
- The interval of a ratio of medians is a bootstrap with 10 000 resamples and a fixed seed.
- **Bugs are times that can be censored.** A repetition that did not find the bug counts as "not within the hour", also if its fuzzer died before. The curves are the estimate of Kaplan and Meier, the summary is the mean time restricted to the hour, and the test is the log-rank test with an exact p-value, corrected by Holm. The median is never alone.
- An input is a bug only if the build with AddressSanitizer reports the error and the function that the CVE has. Crashes are never counted.

### Noise

The machine is not only for this. Every 15 minutes the harness writes down how long the CPU of the run worked for other programs, how long the other thread of the core worked, and [the pressure](https://docs.kernel.org/accounting/psi.html) of CPU, memory and IO. Those 15 minutes are **disturbed** if other programs had more than 5 % of the CPU, or the other thread worked for more than 25 % of the time, or everything waited for memory for more than 1 %, or the container was held back for more than 1 % because it had used up its CPU. A group is **noisy** if one of its runs was disturbed for more than a quarter of its time.

**Nothing is dropped, and nothing is run again because of noise.** The main table has all the runs. A second one leaves out the noisy groups, whole. The answer about a goal begins with the weakest of these that is true:

- **not decided**: runs are missing, or the two tables disagree. Runs are missing until every target, or every CVE that counts, has all its repetitions of splicefuzz and of AFL++. It does not matter that the ones that are there would be enough. What they say follows.
- **not confirmed**: so many groups are noisy that the second table cannot say it. What all the runs say follows, and how many groups were noisy.
- **met** or **not met**: both tables say so.

### What was known before

One run of AFL++ and of libFuzzer on each target of the bugs, campaigns of splicefuzz alone on the same libraries, and the tables of [speed](performance.md) were seen. In those tables AFL++ is faster for each execution, on libxml2 more than twice. So was a trial of these scripts of a few minutes, with other seeds. The protocol lists them, and says what the trial changed.

One run of 25 minutes and two of 3 minutes on libxml2, with the seeds of this evaluation, seemed to say the contrary about the speed: splicefuzz ran several times more inputs per second than AFL++. Both are true. On the same inputs the program of AFL++ is the faster one. In a campaign each fuzzer chooses its inputs, 15 of the 307 seeds take from 1 ms to most of a second, and AFL++ spent more of its time on them. In the last of the three runs those seeds were left out, and the two were close.

No run of 6 hours was seen.

## The list of the SoK

Schloegel and others read 150 papers about fuzzers and wrote down what a good evaluation does: [SoK: Prudent Evaluation Practices for Fuzzing](https://arxiv.org/abs/2405.10220), IEEE S&P 2024. Their list has [its own repository](https://github.com/fuzz-evaluator/guidelines). This is version 1.0.3, commit `29a8f5c`, point by point. The other paper behind the protocol is [Evaluating Fuzz Testing](https://arxiv.org/abs/1808.09700) by Klees and others, CCS 2018.

**A. Preparation**

| Point | Here |
| --- | --- |
| 1.1 State of the art from academia and industry | **In part.** AFL++ and libFuzzer are what is used. No prototype of a paper is here |
| 1.2 The fuzzer that it is based on | There is none. splicefuzz is written from scratch, with [AFL++ as a reference of design](adr/0003-aflpp-as-design-reference.md) |
| 1.3 Recent versions | Yes. AFL++ 5.05c is the newest release, of 2026-12-27, and clang is 23.1.9. Both are pinned |
| 1.4 A baseline of its own without its contributions | In [the ablation](ablation.md), and not here |
| 1.5 Not `afl-gcc` | `afl-clang-fast`. **Not `afl-clang-lto`**, which the documentation of AFL++ prefers: the image does not have it |
| 2.1 A benchmark | The libraries of FuzzBench, without its infrastructure. So the numbers are not the ones of its reports |
| 2.2 A representative set | **In part.** Five libraries in C and C++ that read files or text. No network, no program of a command line |
| 2.3 Targets of related work | Yes |
| 2.4 No choice after a result | Yes. The commit of the protocol is older than the runs. For the bugs, a pilot of the other two fuzzers was seen |
| 2.5 No two targets with the same code | Yes in each table. libxml2 is in both, in versions that are years apart |
| 2.6 No artificial programs or bugs | Yes. The planted ones have [their own page](roadblocks.md) |
| 3.1.1 New bugs | Not looked for |
| 3.1.2 Known bugs | They are the truth. Each one is told by its error and its function. The three of MD4C are counted alone |
| 3.1.3 No count of crashes | Yes |
| 3.2 Coverage over time, of the source, on a neutral program | Yes. Nothing is translated |
| 3.3 Aspects of the domain | None is claimed |
| 3.4 Ablation, 3.5 Parameters | In [the ablation](ablation.md) |
| 3.6 Metrics of one's own, survivors of the queue | No metric is ours. **The survivors matter all the same**: only what a fuzzer saved is measured, and each one saves by its own map. What one ran and did not save is seen for none of them |

**B. Documentation**

| Point | Here |
| --- | --- |
| 1.1 Hardware | A Ryzen 7 5700G with 8 cores and 16 threads, and 40 GB of memory. Each record has the kernel, the governor of its core and the load when it started |
| 1.2 Cores | One for each run, by affinity |
| 1.3 Technologies | One Docker container for all of them, without network and without capabilities, on Linux |
| 2.1 At least 24 hours | **Not in the main table, which has 6.** The goal was published with 6 hours, and 24 would cost 4800 hours of a core. The level `day` has 24 on two targets, to see whether the order turns over |
| 2.2 At least 10 repetitions | 10 |
| 2.3 The same resources | The same core time by the same clock, which starts with the process. What a fuzzer does before it begins is in its time. The builds are not, for any |
| 2.4.1 Uninformed seeds | **Not in the main table**, which has the seeds of FuzzBench. In the level `uninformed`, on two targets |
| 2.4.2 Coverage of the seeds | A column of the table, and the first point of each curve |
| 2.4.3 The same seeds for all | Yes, the same files |
| 2.4.4 Publish the seeds | **By hash, not as files.** They come from the archives of the projects, and the build makes the same set or fails |
| 2.5.1 Recent versions of the targets | **No.** The commits are the ones of FuzzBench, so that others can compare, and the bugs are in old versions by definition |
| 2.5.2 Modifications | No target is patched |
| 2.6 Other tools | As in A.1.3. None is modified |

**C. After the runs**

| Point | Here |
| --- | --- |
| 1.1 A robust test, 1.2 the size of the effect | Yes, both, and both are needed to say "better". The paper also describes a bootstrap for several fuzzers at once. Here each one is compared with splicefuzz alone, with the correction of Holm |
| 2.1 Absolute values, 2.2 uncertainty | Yes. The numbers of branches, with a band in each figure and table |
| 3.1 Triage | **In the level of the bugs.** Each saved crash is run again on the build of libFuzzer, and on the one of AFL++ if the first reports nothing, and is told by its report. That ends when every CVE of the target was seen. **In the levels of coverage crashes are counted and kept, and not triaged** |
| 3.2 New bugs, 3.3 CVEs | None is looked for, and the crashes of the levels of coverage are not looked at. The libraries are old commits |

**D. Artifacts**

| Point | Here |
| --- | --- |
| 1.1 A platform that lasts | GitHub. No archive with a DOI |
| 1.2 Changes to other tools | There are none. How they are built and called is in the repository |
| 1.3 The data | The records of every run are published. **The inputs that the fuzzers saved are not**, because of their size |
| 2.1 to 2.5 Documentation | [`README.md`](../README.md), [`cli.md`](cli.md) and [`bench/README.md`](../bench/README.md#evaluation), which has the commands to do all of this again |
| 3.1 Versions, 3.4 pins | Every version has a hash |
| 3.2 A container | Yes. The image is built from a file, and is not published |
| 3.3 No downloads that can disappear | **Not met.** The sources come from GitHub by https. The hashes say if one changed, and not where to find it if it is gone |
| 3.5 History of other tools | Nothing is copied |
| 3.6 Complete and reusable | All of it was tried from the download to the figures, in short. Nobody else has done it |

## What can be wrong with it

- **It is one machine, with other work on it.** The waves and the rule about noise are made for that. They tell a disturbed run from a quiet one, and cannot say what it would have been. A cache and a memory bus are shared by all the cores, and nothing here measures that.
- **Six hours are not a day.** A fuzzer that starts fast looks better in 6 hours. The level `day` looks at it on two targets only.
- **The seeds of libjpeg-turbo leave little to find.** In the trial they reached almost all that any fuzzer did, so the ratio of O2 can hardly be missed there. One of the four targets that the goal needs is close to given. The ratio of what was added to the seeds shows it.
- **Who runs it wrote one of the fuzzers.** The commands of the others follow their documentation, and are in the protocol for anybody to object. Knowing one fuzzer better than the others is an advantage that no rule removes.
- **AFL++ could be faster or stronger than here.** It has no LTO build, no other instances next to it and no options that its users add from experience. FuzzBench runs it with [other options](#fuzzers), and it could be better with them.
- **A crash costs libFuzzer more than the others.** Each one ends a job, and the next job is a new process that reads a part of the corpus first. The time that is not for new inputs is larger where crashes are frequent: in a short trial it was about a third on MD4C, and less than a tenth on libpng and libxml2. O3 does not depend on it, because its reference is AFL++.
- **The file system in memory is in favour of splicefuzz.** splicefuzz waits for the disk at each input that it saves, and the others do not. The trial tried both for a minute each. On the disk splicefuzz ran fewer inputs per second on libpng and several times fewer on libxml2, where the first minute saves thousands, and no such loss was seen for AFL++ and libFuzzer. **On a disk the results of splicefuzz would be worse than the ones here**, most of all at the start. The level `disk` says how much is left of that after 6 hours.
- **The sandbox of splicefuzz is Landlock alone here**, because the container denies namespaces. On a normal system it has more layers, which cost more at each start of the target. The trial saw no difference in the rate between Landlock and `--sandbox off` on libpng, where a process runs many inputs. The other two have no sandbox.
- **The bugs are shallow.** Most of them fall in seconds, and three harnesses were written with their bug in mind. They show that a fuzzer finds real bugs. They [do not separate good fuzzers much](../bench/cves/README.md#what-this-does-and-does-not-show).
- **splicefuzz had been seen to find these bugs** in longer campaigns, before O3 was put into numbers here.
- **The pinned versions age.** This says something about 0.8.0 and 5.05c, and nothing about the next ones.
- **Branches are not bugs.** Klees and others write that the two go together, and that the relation can be weak.
- **Ten runs see only large differences.** "No difference shown" can be a difference that is too small for them.
