/*
 * @file comparison_log.rs
 * @brief The memory in which a target records what it compares.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.6.0
 * @copyright Apache-2.0
 */

//! @brief The memory in which a target records what it compares.
//!
//! `docs/protocol.md` describes it. It is read as the map of the coverage is: when
//! the execution has ended, one copy is taken out, and only the copy is judged
//! (ADR 0009 and 0013). What a target writes when nobody asked for it is never
//! read, and it is gone before the next execution that is asked.

use std::io;

use splicefuzz_engine::ComparisonLog;
use splicefuzz_os::shared::SharedRegion;
use splicefuzz_proto::decode_log;
use splicefuzz_proto::layout::{LOG_ARMED_AT, LOG_LEN};

/// @brief The region of the comparison log of a target.
#[derive(Debug)]
pub(crate) struct LogRegion {
    /// @brief The region.
    region: SharedRegion,
    /// @brief Whether a process that has the region may still be alive.
    shared: bool,
    /// @brief Whether the last execution was asked to record.
    armed: bool,
    /// @brief The copy that is judged. It is kept for its memory.
    copy: Vec<u8>,
}

impl LogRegion {
    /// @brief Creates a region that asks for nothing.
    ///
    /// @return The region, full of zeros. Its pages are only used once somebody
    /// writes in them.
    ///
    /// @retval `Err(_)` There is no memory for it.
    pub(crate) fn new() -> io::Result<Self> {
        Ok(Self {
            region: SharedRegion::new(LOG_LEN)?,
            shared: false,
            armed: false,
            copy: Vec::new(),
        })
    }

    /// @brief Leaves the region as an execution has to find it. Nobody may be
    /// running an input.
    ///
    /// If the target has to record, all of the region is cleared first, also what a
    /// hostile target wrote behind the records that it announced. If a process of
    /// an earlier execution may be alive, it keeps the old region.
    ///
    /// @param armed Whether the target records.
    ///
    /// @return The region.
    ///
    /// @retval `Err(_)` There is no memory for a new one.
    pub(crate) fn prepare(&mut self, armed: bool) -> io::Result<&SharedRegion> {
        if self.shared {
            self.region = SharedRegion::new(LOG_LEN)?;
            self.shared = false;
        }
        if armed {
            self.region.clear(0, LOG_LEN).map_err(io::Error::other)?;
        }
        if armed || self.armed {
            let word = u32::from(armed).to_ne_bytes();
            self.region.write(LOG_ARMED_AT, &word)?;
        }
        self.armed = armed;
        Ok(&self.region)
    }

    /// @brief Reads what an execution left in the region.
    ///
    /// @param quiet Whether every process that had the region has ended, or waits
    /// for the next input.
    ///
    /// @return What it says, or why it says nothing.
    ///
    /// @retval `Err(_)` Never: the range is the whole region.
    pub(crate) fn collect(&mut self, quiet: bool) -> io::Result<ComparisonLog> {
        self.shared = !quiet;
        if !self.armed {
            return Ok(ComparisonLog::NotAsked);
        }
        self.copy.resize(LOG_LEN, 0);
        self.region
            .copy(0, &mut self.copy)
            .map_err(io::Error::other)?;
        Ok(decode_log(&self.copy).map_or_else(ComparisonLog::Refused, ComparisonLog::Read))
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::unix::fs::FileExt as _;

    use splicefuzz_core::comparison::{Comparisons, LogError};
    use splicefuzz_proto::layout::{LOG_HEADER_LEN, LOG_MAGIC, VERSION};

    use super::*;

    /// @brief Gives the region to somebody who writes in it.
    fn file(region: &SharedRegion) -> File {
        File::from(region.descriptor().unwrap())
    }

    /// @brief Writes the start of a log without records.
    fn announce(file: &File) {
        file.write_all_at(&LOG_MAGIC.to_ne_bytes(), 0).unwrap();
        file.write_all_at(&VERSION.to_ne_bytes(), 8).unwrap();
    }

    /// @brief Reads the field that the fuzzer writes.
    fn armed(file: &File) -> u32 {
        let mut word = [0; 4];
        file.read_exact_at(&mut word, LOG_ARMED_AT as u64).unwrap();
        u32::from_ne_bytes(word)
    }

    #[test]
    fn a_log_is_only_read_if_it_was_asked_for() {
        let mut log = LogRegion::new().unwrap();
        let target = file(log.prepare(false).unwrap());
        assert_eq!(armed(&target), 0);
        announce(&target);
        assert_eq!(log.collect(true).unwrap(), ComparisonLog::NotAsked);
        // It is the same memory, and what was written unasked is gone.
        log.prepare(true).unwrap();
        assert_eq!(armed(&target), 1);
        let nothing = ComparisonLog::Refused(LogError::NotWritten);
        assert_eq!(log.collect(true).unwrap(), nothing);
        announce(&target);
        let empty = ComparisonLog::Read(Comparisons::default());
        assert_eq!(log.collect(true).unwrap(), empty);
        log.prepare(false).unwrap();
        assert_eq!(armed(&target), 0);
    }

    #[test]
    fn nothing_that_a_target_wrote_is_left_for_the_next_execution() {
        let mut log = LogRegion::new().unwrap();
        let target = file(log.prepare(true).unwrap());
        target.write_all_at(&vec![0xff; LOG_LEN], 0).unwrap();
        let refused = ComparisonLog::Refused(LogError::Magic);
        assert_eq!(log.collect(true).unwrap(), refused);
        log.prepare(true).unwrap();
        let mut bytes = vec![0; LOG_LEN];
        target.read_exact_at(&mut bytes, 0).unwrap();
        bytes[LOG_ARMED_AT..][..4].fill(0);
        assert!(bytes.iter().all(|byte| *byte == 0));
        assert!(bytes.len() > LOG_HEADER_LEN);
    }

    #[test]
    fn a_process_that_was_not_ended_keeps_the_old_region() {
        let mut log = LogRegion::new().unwrap();
        let old = file(log.prepare(true).unwrap());
        log.collect(false).unwrap();
        log.prepare(true).unwrap();
        announce(&old);
        let nothing = ComparisonLog::Refused(LogError::NotWritten);
        assert_eq!(log.collect(true).unwrap(), nothing);
    }
}
