/*
 * @file failures.rs
 * @brief How the lines are given to the writer, and what happens when it fails.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief How the lines are given to the writer, and what happens when it fails.

use std::io::{self, ErrorKind, Write};

use splicefuzz_engine::{Budget, CampaignConfig, Event, EventSink as _, Ports, campaign};
use splicefuzz_monitor::JsonLines;
use splicefuzz_mutators::{Havoc, HavocConfig};
use splicefuzz_synthetic::{SyntheticTarget, ports};

/// @brief Remembers each call, and has room for a number of bytes.
#[derive(Debug)]
struct Disk {
    /// @brief What each call wrote.
    calls: Vec<Vec<u8>>,
    /// @brief Bytes that still fit.
    room: usize,
}

impl Disk {
    /// @brief Creates an empty disk.
    ///
    /// @param room Bytes that fit.
    ///
    /// @return The disk.
    fn new(room: usize) -> Self {
        Self {
            calls: Vec::new(),
            room,
        }
    }
}

impl Write for Disk {
    /// @brief Writes what fits, as a file on a disk that gets full.
    ///
    /// @param bytes What to write.
    ///
    /// @return How many bytes fitted.
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.room == 0 {
            return Err(ErrorKind::StorageFull.into());
        }
        let count = bytes.len().min(self.room);
        self.room -= count;
        self.calls.push(bytes[..count].to_vec());
        Ok(count)
    }

    /// @brief Does nothing.
    ///
    /// @return Success.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn each_line_is_one_call() {
    let mut lines = JsonLines::new(Disk::new(usize::MAX));
    for execution in 0..3 {
        lines.emit(&Event::ReproducibilityLost { execution });
        lines.seed_skipped(b"name", &"reason");
    }
    let calls = lines.finish().unwrap().calls;
    assert_eq!(calls.len(), 6);
    for call in calls {
        assert!(call.starts_with(b"{") && call.ends_with(b"}\n"));
        let first = call.iter().position(|byte| *byte == b'\n');
        assert_eq!(first, Some(call.len() - 1));
    }
}

#[test]
fn a_line_that_is_cut_is_not_counted() {
    let mut lines = JsonLines::new(Disk::new(usize::MAX));
    lines.emit(&Event::ReproducibilityLost { execution: 1 });
    let one = lines.position().unwrap();
    let room = usize::try_from(one).unwrap() + 5;
    let mut lines = JsonLines::new(Disk::new(room));
    for execution in 1..4 {
        lines.emit(&Event::ReproducibilityLost { execution });
    }
    assert_eq!(lines.position(), Some(one));
    assert!(lines.finish().is_err());
}

/// @brief Runs a campaign that writes its events.
///
/// @param writer Where they go.
///
/// @return The kind of the first error, if there was one.
fn run(writer: impl Write) -> Option<ErrorKind> {
    let target = SyntheticTarget::new().crashes(11, |input| input.len() > 8);
    let ports = ports(target, ["seed"], Havoc::new(HavocConfig::default()));
    let mut ports = Ports {
        executor: ports.executor,
        corpus: ports.corpus,
        findings: ports.findings,
        feedback: ports.feedback,
        scheduler: ports.scheduler,
        stages: ports.stages,
        events: JsonLines::new(writer),
        clock: ports.clock,
        stop: ports.stop,
    };
    let config = CampaignConfig::new(1, Budget::Executions(3000));
    let summary = campaign(&mut ports, &config).unwrap();
    assert_eq!(summary.executions, 3000);
    let error = ports.events.error().map(io::Error::kind);
    assert_eq!(
        ports.events.finish().map_err(|error| error.kind()).err(),
        error
    );
    error
}

#[test]
fn a_full_disk_cuts_the_last_line_and_the_campaign_goes_on() {
    let mut large = Disk::new(usize::MAX);
    assert_eq!(run(&mut large), None);
    let mut small = Disk::new(500);
    assert_eq!(run(&mut small), Some(ErrorKind::StorageFull));
    assert_eq!(small.calls.concat(), large.calls.concat()[..500]);
}

/// @brief Fails once and then works.
struct Once {
    /// @brief What was written.
    written: Vec<u8>,
    /// @brief Whether it has failed.
    failed: bool,
}

impl Write for Once {
    /// @brief Fails the first time.
    ///
    /// @param bytes What to write.
    ///
    /// @return How many bytes were written: all.
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if !self.failed {
            self.failed = true;
            return Err(ErrorKind::StorageFull.into());
        }
        self.written.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    /// @brief Does nothing.
    ///
    /// @return Success.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn nothing_is_written_after_an_error() {
    let mut writer = Once {
        written: Vec::new(),
        failed: false,
    };
    let mut lines = JsonLines::new(&mut writer);
    lines.seed_skipped(b"a", &"b");
    lines.emit(&Event::ReproducibilityLost { execution: 2 });
    assert_eq!(lines.error().unwrap().kind(), ErrorKind::StorageFull);
    // There was room for the second one, and a reader would not know that one
    // is missing before it.
    assert_eq!(writer.written, b"");
}
