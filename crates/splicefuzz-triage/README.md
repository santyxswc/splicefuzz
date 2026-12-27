# splicefuzz-triage

What can be said about a crash without executing anything. It has a parser of AddressSanitizer reports, `parse_asan`, and one of the answers of `llvm-symbolizer`, `parse_symbols`. It can be used without the rest of [splicefuzz](https://github.com/santyxswc/splicefuzz).

A report is text that the crashed program wrote, so the parser treats it as hostile: it limits everything that it reads and keeps, and a name or a path from a report can only be displayed escaped. It reads the last report of a text, because what a program prints before it crashes can look like one.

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

`parse_symbols` is given the addresses that were asked for, and refuses an answer that is not about them. The names in it come from the debug information of the program, so they are hostile too.

A program that knows how a report is read can forge one. Only the operating system can say how the program ended.

The crate is `no_std` with `alloc`, has no third-party dependencies, and both parsers are fuzzed. Its lints deny panics, unchecked indexing and unchecked arithmetic. The threats that the project considers are in [the threat model](https://github.com/santyxswc/splicefuzz/blob/main/docs/threat-model.md).
