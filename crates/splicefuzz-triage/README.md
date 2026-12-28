# splicefuzz-triage

What can be said about a crash without executing anything. It reads the reports of AddressSanitizer and UndefinedBehaviorSanitizer, says what ended a run, which crashes are probably the same bug and which ones to read first, and writes that as a page. It can be used without the rest of [splicefuzz](https://github.com/santyxswc/splicefuzz).

A report is text that the crashed program wrote, so the parsers treat it as hostile: it limits everything that it reads and keeps, and a name or a path from a report can only be displayed escaped. They read the last report of a text, because what a program prints before it crashes can look like one.

```rust
use splicefuzz_triage::{ErrorKind, Limits, ParseError, parse_asan};

fn main() -> Result<(), ParseError> {
    let text = b"\
==7==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000 \
(pc 0x55d0 bp 0x7ff0 sp 0x7fe0 T0)
==7==The signal is caused by a WRITE memory access.
==7==HINT: address points to the zero page.
    #0 0x55d0 in main /src/a.c:4:8

SUMMARY: AddressSanitizer: SEGV /src/a.c:4:8 in main
";
    let report = parse_asan(text, &Limits::default())?;
    assert_eq!(report.kind, ErrorKind::Segv);
    assert_eq!((report.pid, report.reports_seen), (7, 1));
    assert!(report.hints.address_in_zero_page);
    Ok(())
}
```

From a report to a page:

```rust
use splicefuzz_core::{Signal, Verdict};
use splicefuzz_triage::{
    Class, Full, Limits, SignaturePolicy, TriageLimits, TriageReport, diagnose, markdown,
};

fn main() -> Result<(), Full> {
    let text = b"/src/a.c:2:34: runtime error: division by zero
    #0 0x55b8c87fc7d9 in ratio /src/a.c:2:34
";
    // SIGABRT, with which a sanitizer ends a program. Another signal has another reason.
    let verdict = Verdict::Crashed { signal: Signal::new(6).unwrap() };
    let policy = SignaturePolicy::default();
    let mut report = TriageReport::new(b"parser", policy, TriageLimits::default());
    report.add(b"crash-1", &diagnose(verdict, text, &Limits::default()))?;

    let group = report.groups()[0];
    assert_eq!(group.signature.kind(), "divide-by-zero");
    assert_eq!(group.signature.frames(), ["ratio"]);
    assert_eq!(group.class(), Class::Stop);
    assert!(markdown(&report).starts_with("# Triage of `parser`"));
    Ok(())
}
```

- `parse_asan`, `parse_ubsan` and `parse_symbols` read the text of a sanitizer or of `llvm-symbolizer`.
- `diagnose` joins the verdict and the text. A report only counts as the cause if the process ended as a sanitizer ends it.
- `SignaturePolicy` makes the signature: the kind of error and the first functions of the program. It can be wrong in both ways.
- `assess` gives a class and the CWE. The class is a heuristic. It does not say whether a bug can be exploited.
- `TriageReport` and `markdown` put the findings in groups, with limits. [`splicefuzz-monitor`](https://github.com/santyxswc/splicefuzz/tree/main/crates/splicefuzz-monitor) writes the same as JSON and SARIF.

The rules are in [`docs/triage.md`](https://github.com/santyxswc/splicefuzz/blob/main/docs/triage.md), with a section about what none of this tells.

`parse_symbols` is given the addresses that were asked for, and refuses an answer that is not about them. The names in it come from the debug information of the program, so they are hostile too.

A program that knows how a report is read can forge one. Only the operating system can say how the program ended.

The crate is `no_std` with `alloc`, has no third-party dependencies, and everything that reads a report is fuzzed. Its lints deny panics, unchecked indexing and unchecked arithmetic. The threats that the project considers are in [the threat model](https://github.com/santyxswc/splicefuzz/blob/main/docs/threat-model.md).
