# Bug bench

Known bugs in pinned versions of real libraries. This page has the pilot: each candidate was tried with AFL++ and with libFuzzer, to decide which ones the evaluation of splicefuzz will use. It was done before splicefuzz ran on any of them, so the choice cannot follow its results.

How to fetch, build and run them is in [`bench/README.md`](../README.md#bugs).

## The pilot

One run of each fuzzer on each candidate, with a limit of 30 minutes, on one CPU for each run. Every build has AddressSanitizer. A bug counts as found only if the report has its kind of error and its functions, with the first of them on top; the `cve.toml` of each target has them. The times and the executions are those of the first report that does.

| Target | Bug | libFuzzer | AFL++ |
| --- | --- | --- | --- |
| c-ares, commit `51fbb479f794` | CVE-2016-5180, write of one byte | 0.1 s, 202 executions | 0.1 s, 8 348 |
| cJSON 1.7.10 | CVE-2019-11835, read | 0.1 s, 1 544 | 0.01 s, 729 |
| libplist 1.12 | CVE-2017-5209, read | 0.3 s, 220 | 0.5 s, 3 324 |
| Oniguruma 6.2.0 | CVE-2017-9226, read before a write | 1.4 s, 79 350 | 1.0 s, 66 967 |
| OpenSSL 1.0.1f | CVE-2014-0160 (Heartbleed), read | 2.6 s, 30 959 | 6.5 s, 107 659 |
| libxml2 2.9.2 | CVE-2015-8317, read | **not found**, 5.5 million | 143 s, 2.5 million |
| MD4C 0.2.5 | CVE-2018-11545, write | **not found**, 19.3 million | 41 s, 936 309 |
| MD4C 0.2.5 | CVE-2018-11546, read | 1.9 s, 64 593 | 1.1 s, 56 241 |
| MD4C 0.2.5 | CVE-2018-11547, read | 21 s, 264 089 | **not found**, 17.8 million |

The machine is a Ryzen 7 5700G with 8 cores and 16 threads, and it was also busy with other work: its load average was between 8 and 21 when the runs started. The times are therefore longer than on an idle machine, and by an amount that is not known. The executions do not have that problem. The compiler is clang 23.1.9 and AFL++ is 5.03c. The complete record, with the load, the CPU and the other bugs of each run, is in [`results/2026-12-27-pilot.json`](results/2026-12-27-pilot.json).

**Seeds and dictionaries.** libplist has the property lists of its own tests and its own dictionary, which is what the project gives to this harness. libxml2 has the dictionary that google/fuzzer-test-suite uses with its harness, and `<a/>` as the seed. The others have no dictionary and one small valid input, written in their `cve.toml`: a name, `{}`, a regular expression with a class of one letter, one letter of Markdown, and the first message of a TLS handshake.

**The engines.** AFL++ runs in persistent mode with the input in shared memory, its default power schedule and no CMPLOG. libFuzzer has its default options, which include the comparisons that it traces. libFuzzer ends at each crash, so it was started again with the corpus it had, until it found every bug of the target or the time ended.

### What the runs that did not find a bug say

- **libxml2 with libFuzzer.** The bug needs an XML declaration that the input leaves open at its end. By default libFuzzer allows inputs of up to 4 096 bytes, and its corpus had 5 841 of them, up to 2.6 KB, after 20 minutes. The test script of google/fuzzer-test-suite sets a limit of 64 bytes. With it (`--max-len 64`), a second run found the bug after 232 s and 3.2 million executions. That is one run each, so it suggests the reason and does not prove it.
- **MD4C.** Each fuzzer found two of the three bugs, and not the same two. This version has other memory errors that are easier to reach: AFL++ stopped at 9 more places and libFuzzer at 4. Each crash ends the process and, with libFuzzer, the whole run, so they take time from the search. CVE-2018-11545 and CVE-2018-11547 are both in how the label of a link is read.

### Other bugs that were seen

They are not counted above.

- MD4C: `md_analyze_line`, `md_is_inline_link_spec_helper`, `md_is_html_block_end_condition`, `md_analyze_permissive_url_autolink`, `md_ascii_case_eq`, `md_process_line`, `md_start_new_block`, `md_process_inlines` and `md_is_entity_str`. They were grouped by the function on top only. Some can be one bug seen in several places. All of them are in a version of 2018, and none was tried on the current one.
- Oniguruma: a crash in `bbuf_free`, before the first report that counts. It is most likely the same bug. With an octal number just above 0xff, the bit that is set falls inside the same structure, on a pointer, where AddressSanitizer sees nothing, and the program fails when it uses that pointer.

## What the evaluation will use

| Target | Proposal | Reason |
| --- | --- | --- |
| c-ares | Keep, as the smoke test | Both find it at once. It shows that everything is connected, and nothing else |
| cJSON | Keep, as the smoke test | The same, and it builds in a second. The smoke test of the image uses it |
| libplist | Keep, outside of the comparison | Both find it within a few hundred or thousand executions, because the seeds already have encoded data. The XML is parsed by the libxml2 of Debian, which has no instrumentation |
| Oniguruma | Keep | About 70 000 executions for both: short, and not immediate |
| OpenSSL | Keep | The best known bug of the set, with a real protocol in front. Seconds |
| libxml2 | Keep | The one that takes minutes, with a difference between the two fuzzers. It needs several runs, and both lengths of input |
| MD4C | Keep, with each bug counted alone | Three bugs with different difficulty in one target, and the only one where each fuzzer missed something |

None is dropped. The candidate with the most doubts was libplist, because no input that showed the bug was public. Both fuzzers found it in half a second.

## What this does and does not show

- These are old bugs, not deep, in projects that OSS-Fuzz covers today. They show that a fuzzer finds real bugs in real code, and how long it takes. They do not separate good fuzzers much: five of the seven targets fall in seconds.
- **One run is not a measurement.** The time until a crash changes several times over between runs with different random decisions. This pilot decides which targets are worth using. A comparison needs many runs of each, and that is planned for a later version.
- "Not found" means not found in one run of 30 minutes, on a loaded machine.
- The harnesses of cJSON, MD4C and Oniguruma were written for this bench with the bug in mind. The one of cJSON calls the function with the bug and nothing else. The one of Oniguruma takes one of two encodings, because the bug is only there with an encoding of one byte. A harness that knew nothing would need longer.
- The frames that identify CVE-2018-11547 were corrected during the pilot. The report of the project names the function `md_is_link_reference_definition_helper` at line 1931 of `md4c.c`. That line is in `md_is_link_label`, which the compiler had put inside of the other. The first runs of MD4C were stopped and started again with the right names.

splicefuzz has no column here. Since 0.5.0 it has run on c-ares, MD4C, Oniguruma and libxml2, against itself and with budgets in executions, for the [ablation](../../docs/ablation.md). Those campaigns were not made to be compared with this table: they count any crash, and not only the bugs that are named here. The comparison is a level of [the evaluation](../../docs/evaluation.md), whose protocol is written and which has not been run yet.
