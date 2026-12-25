/*
 * @file frame.rs
 * @brief The frames of a stack.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief The frames of a stack.
//!
//! These are the forms:
//!
//! ```text
//!     #0 0x55d0  (/build/a+0x4d0) (BuildId: 49892b70)
//!     #0 0x55d0 in free (/build/a+0x4d0) (BuildId: 49892b70)
//!     #0 0x55d0 in main /src/a.c:4:8
//!     #0 0x55d0 in main /src/a.c:4
//!     #0 0x55d0 in start(void*) start.cpp.o
//!     #0 0x55d0  (<unknown module>)
//! ```
//!
//! Functions and paths can contain spaces and parentheses and nothing quotes
//! them, so where one ends is decided by what follows. The rules are right for
//! absolute paths. For a relative path with spaces, the function gets part of
//! it.

use super::{Frame, SourceLocation};
use crate::Text;
use crate::scan::{contains, hex_digits, rsplit_once, split_once, take_decimal, take_hex};

/// @brief Recognizes a line that is a frame, valid or not.
///
/// The runtime always indents them, which tells them from a line of the target
/// that starts with a number sign.
///
/// @param line The line.
///
/// @return The line from the number of the frame on, or `None` if it is another
/// line.
pub fn body(line: &[u8]) -> Option<&[u8]> {
    let body = line.trim_ascii_start();
    if body.len() == line.len() {
        return None;
    }
    body.strip_prefix(b"#")
        .filter(|body| body.first().is_some_and(u8::is_ascii_digit))
}

/// @brief Reads a frame.
///
/// @param body The line from the number of the frame on.
///
/// @param max_name_len How many bytes of each name are kept.
///
/// @return The frame, or `None` if it is malformed.
pub fn parse(body: &[u8], max_name_len: usize) -> Option<Frame> {
    let text = |bytes| Text::new(bytes, max_name_len);
    let (index, rest) = take_decimal(body)?;
    let (pc, rest) = take_hex(rest.strip_prefix(b" ")?)?;
    let rest = rest.trim_ascii_end();
    let mut frame = Frame {
        index: u32::try_from(index).ok()?,
        pc,
        function: None,
        module: None,
        module_offset: None,
        build_id: None,
        source: None,
    };
    if rest.is_empty() {
        return Some(frame);
    }

    let (rest, build_id) = match rsplit_once(rest, b" (BuildId: ") {
        Some((before, id)) => (before, Some(id.strip_suffix(b")")?)),
        None => (rest, None),
    };
    frame.build_id = build_id.map(text);

    if let Some((before, module)) = split_module(rest) {
        let (path, offset) = split_offset(module)?;
        frame.module = Some(text(path));
        frame.module_offset = offset;
        let before = before.trim_ascii_end();
        if !before.is_empty() {
            let name = before.strip_prefix(b" in ")?;
            let (name, _) = split_offset(name)?;
            frame.function = Some(text(name));
        }
        return Some(frame);
    }

    let (function, source) = if let Some(rest) = rest.strip_prefix(b" in ") {
        let place = Place::parse(rest)?;
        match place.split() {
            Some((function, file)) => (Some(function), Some((file, place))),
            None => (Some(rest), None),
        }
    } else {
        let place = Place::parse(rest.trim_ascii_start())?;
        // Without a function, only an absolute path is told from noise.
        if !(rest.starts_with(b" ") && place.path.starts_with(b"/")) {
            return None;
        }
        (None, Some((place.path, place)))
    };
    frame.function = function.map(text);
    frame.source = source.map(|(file, place)| SourceLocation {
        file: text(file),
        line: place.line.unwrap_or(0),
        column: place.column,
    });
    Some(frame)
}

/// @brief Separates the module at the end of a frame, `(/build/a+0x4d0)`.
///
/// @param text The frame after the program counter, without build identifier.
///
/// @return What is before the module, and the module without its parentheses,
/// or `None` if there is none.
fn split_module(text: &[u8]) -> Option<(&[u8], &[u8])> {
    let text = text.strip_suffix(b")")?;
    // The path can contain " (" too. An absolute one starts at the first " (/",
    // which no function has.
    split_once(text, b" (/")
        .and_then(|(before, _)| Some((before, text.strip_prefix(before)?.strip_prefix(b" (")?)))
        .or_else(|| {
            rsplit_once(text, b" (").filter(|(_, module)| {
                module.starts_with(b"<") || module.starts_with(b"[") || contains(module, b"+0x")
            })
        })
}

/// @brief Separates the offset at the end of a module or of a function.
///
/// @param text The name with its offset, `/build/a+0x4d0`.
///
/// @return The name and the offset, or the whole text if it has none. `None` if
/// the offset has more than 16 digits.
fn split_offset(text: &[u8]) -> Option<(&[u8], Option<u64>)> {
    match rsplit_once(text, b"+0x") {
        Some((name, digits)) if !digits.is_empty() && digits.iter().all(u8::is_ascii_hexdigit) => {
            Some((name, Some(hex_digits(digits)?)))
        }
        _ => Some((text, None)),
    }
}

/// @brief A function and a path that are not separated yet, and the numbers
/// after them.
#[derive(Debug, Clone, Copy)]
struct Place<'a> {
    /// @brief Everything before the numbers.
    path: &'a [u8],
    /// @brief Line.
    line: Option<u32>,
    /// @brief Column.
    column: Option<u32>,
}

impl<'a> Place<'a> {
    /// @brief Takes the line and the column from the end.
    ///
    /// @param text `/src/a.c:4:8`, `/src/a.c:4` or `/src/a.c`, with or without
    /// a function before it.
    ///
    /// @return The parts, or `None` if a number has more than 32 bits.
    fn parse(text: &'a [u8]) -> Option<Self> {
        let (path, last) = split_number(text)?;
        let (path, first) = split_number(path)?;
        let (line, column) = if first.is_some() {
            (first, last)
        } else {
            (last, None)
        };
        Some(Self { path, line, column })
    }

    /// @brief Separates the function from the path.
    ///
    /// @return Both, or `None` if there is no path.
    fn split(&self) -> Option<(&'a [u8], &'a [u8])> {
        if let Some((function, _)) = split_once(self.path, b" /") {
            let file = self.path.strip_prefix(function)?.strip_prefix(b" ")?;
            return Some((function, file));
        }
        rsplit_once(self.path, b" ").filter(|(_, file)| {
            // The end of a function with spaces, such as `f(int, char)`, is not
            // a file.
            self.line.is_some()
                || (!file.ends_with(b")") && file.iter().any(|byte| matches!(byte, b'.' | b'/')))
        })
    }
}

/// @brief Takes a number after a colon from the end.
///
/// @param text The text.
///
/// @return What is before the colon and the number, or the whole text if it
/// does not end that way. `None` if the number has more than 32 bits.
fn split_number(text: &[u8]) -> Option<(&[u8], Option<u32>)> {
    match rsplit_once(text, b":") {
        Some((before, digits)) if !digits.is_empty() && digits.iter().all(u8::is_ascii_digit) => {
            let (number, _) = take_decimal(digits)?;
            Some((before, Some(u32::try_from(number).ok()?)))
        }
        _ => Some((text, None)),
    }
}
