# splicefuzz-monitor

What the [splicefuzz](https://github.com/santyxswc/splicefuzz) fuzzer reports to other programs. A campaign writes its events while it runs, as [JSON Lines](https://jsonlines.org): one event on each line, each line an object with the name and version of its schema. Linux only.

A line is given to the writer whole, in one call. A fuzzer that is killed leaves at most one line that is cut, and it is the last one: a reader ignores a last line without a line feed. If a line cannot be written, the campaign goes on, nothing more is written, and the first error is kept for the end.

```rust
use splicefuzz_engine::{Event, EventSink as _};
use splicefuzz_monitor::JsonLines;

fn main() -> std::io::Result<()> {
    let mut lines = JsonLines::new(Vec::new());
    lines.emit(&Event::ReproducibilityLost { execution: 7 });
    let written = lines.finish()?;
    assert_eq!(
        String::from_utf8_lossy(&written),
        "{\"schema\":\"splicefuzz.event/1\",\"event\":\"reproducibility_lost\",\"execution\":7}\n"
    );
    Ok(())
}
```

Every string is printable ASCII, also after a JSON reader has undone its own escapes. The log says which executor ran and with which deadline. A campaign with coverage also has events for the entries that it adds and for their calibration. The events are described in [`docs/output-directory.md`](https://github.com/santyxswc/splicefuzz/blob/main/docs/output-directory.md#the-log).

`triage::write` and `sarif::write` take a `TriageReport` of [`splicefuzz-triage`](https://github.com/santyxswc/splicefuzz/tree/main/crates/splicefuzz-triage), the crashes of a target in groups, and write it as JSON and as SARIF 2.1.0. A result of SARIF only names files inside the source root that the caller gives, because the paths come from the target. Both forms are described in [`docs/triage.md`](https://github.com/santyxswc/splicefuzz/blob/main/docs/triage.md#the-three-forms).
