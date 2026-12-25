/*
 * @file limits.rs
 * @brief How much of a report is read and kept.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief How much of a report is read and kept.

/// @brief How much of a report is read and kept.
///
/// The program under test decides how long its report is. These limits bound
/// the memory that parsing takes. Where a report goes over one of them, the
/// result either is an error or says what is missing, as described for each.
///
/// @note The whole text is searched for the beginning of a report, in one pass
/// that keeps nothing. Whoever captures the output of the target bounds that.
///
/// @example
///
/// ```
/// use splicefuzz_triage::Limits;
///
/// let limits = Limits { max_frames: 32, ..Limits::default() };
/// assert_eq!(limits.max_stacks, 16);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// @brief Bytes that are read from the line with the header on. 1 MiB by
    /// default.
    ///
    /// A longer report is read up to its last complete line inside the limit,
    /// and [`AsanReport::truncated`](crate::AsanReport::truncated) is set. If
    /// not even the header fits, it is an error.
    pub max_report_len: usize,
    /// @brief Bytes of a line, without its end. 64 KiB by default.
    ///
    /// A longer line is an error if it is the header or a frame of the error
    /// stack. Any other is skipped and counted.
    pub max_line_len: usize,
    /// @brief Frames of each stack. 512 by default.
    ///
    /// AddressSanitizer records at most 255 return addresses, and inlined
    /// functions add frames to them. The frames beyond the limit are counted
    /// in [`Stack::omitted`](crate::Stack::omitted) and not read.
    pub max_frames: usize,
    /// @brief Stacks of a report. 16 by default.
    ///
    /// The ones beyond the limit are counted in
    /// [`AsanReport::omitted_stacks`](crate::AsanReport::omitted_stacks) and
    /// not read.
    pub max_stacks: usize,
    /// @brief Bytes of each name, path or summary. 4096 by default.
    ///
    /// A longer one is cut, and [`Text::omitted`](crate::Text::omitted) says by
    /// how much. It is not an error because names of C++ templates can be this
    /// long.
    pub max_name_len: usize,
}

impl Default for Limits {
    /// @brief Limits that no report seen so far reaches.
    ///
    /// @return The values given for each field.
    fn default() -> Self {
        Self {
            max_report_len: 1 << 20,
            max_line_len: 1 << 16,
            max_frames: 512,
            max_stacks: 16,
            max_name_len: 4096,
        }
    }
}
