/*
 * @file output.rs
 * @brief Writes the output and the errors of the program.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Writes the output and the errors of the program.
//!
//! Nothing here escapes. Whoever builds a text escapes what it does not own, and
//! the only control sequences are the ones of [`Style`].

use std::env;
use std::error::Error;
use std::fmt::Display;
use std::io::{self, ErrorKind, IsTerminal as _, Write as _};

use crate::exit::Exit;

/// @brief Whether the output has colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Style {
    /// @brief Whether it has.
    coloured: bool,
}

/// @brief What a colour means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// @brief Nothing to look at.
    Good,
    /// @brief Something to look at.
    Attention,
    /// @brief A finding, or something that is missing.
    Bad,
}

impl Style {
    /// @brief Output without colour.
    #[cfg(test)]
    pub const PLAIN: Self = Self { coloured: false };

    /// @brief Output with colour.
    #[cfg(test)]
    pub const COLOURED: Self = Self { coloured: true };

    /// @brief Decides for the standard output.
    ///
    /// @return With colour if it is a terminal and `NO_COLOR` is not set. As
    /// <https://no-color.org> says, an empty variable counts as not set.
    pub fn detect() -> Self {
        let refused = env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty());
        Self {
            coloured: !refused && io::stdout().is_terminal(),
        }
    }

    /// @brief Gives a text its colour.
    ///
    /// @param tone What it means.
    ///
    /// @param text The text.
    ///
    /// @return The text, between control sequences if there is colour.
    pub fn paint(self, tone: Tone, text: impl Display) -> String {
        if !self.coloured {
            return text.to_string();
        }
        let code = match tone {
            Tone::Good => 32,
            Tone::Attention => 33,
            Tone::Bad => 31,
        };
        format!("\x1b[{code}m{text}\x1b[0m")
    }
}

/// @brief Writes text to the standard output.
///
/// A reader that closes the pipe, such as `head -1`, has what it wanted, so that
/// is not an error.
///
/// @param text The text, with its final line feed.
///
/// @return Nothing.
///
/// @retval `Err(io::Error)` The output cannot be written.
pub fn print(text: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(error) if error.kind() == ErrorKind::BrokenPipe => Ok(()),
        result => result,
    }
}

/// @brief Writes a result as one indented JSON object and a line feed.
///
/// @param json The serialized object, or why it could not be serialized.
///
/// @return Nothing.
///
/// @retval `Err(io::Error)` It cannot be serialized or written.
pub fn print_json(json: serde_json::Result<String>) -> io::Result<()> {
    let mut json = json?;
    json.push('\n');
    print(&json)
}

/// @brief Writes text to the standard error.
///
/// @param text The text, with its final line feed.
pub fn print_error(text: &str) {
    // There is nowhere left to report a failure of the standard error.
    let _ = io::stderr().lock().write_all(text.as_bytes());
}

/// @brief Reports a problem in one line of the standard error.
///
/// @param message What happened, in one line.
pub fn complain(message: &str) {
    print_error(&format!("splicefuzz: {message}\n"));
}

/// @brief Joins an error and its causes in one line.
///
/// @param error The error.
///
/// @return The messages, from the outermost to the first cause.
pub fn chain(error: &dyn Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        text = format!("{text}: {error}");
        cause = error.source();
    }
    text
}

/// @brief Decides the exit code after writing the output.
///
/// @param written Result of writing.
///
/// @param exit Exit code if it was written.
///
/// @return `exit`, or [`Exit::Infrastructure`] after reporting the error.
pub fn finish(written: io::Result<()>, exit: Exit) -> Exit {
    match written {
        Ok(()) => exit,
        Err(error) => {
            complain(&format!("cannot write the output: {error}"));
            Exit::Infrastructure
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colour_is_added_only_when_it_is_wanted() {
        assert_eq!(Style::PLAIN.paint(Tone::Bad, "text"), "text");
        for (tone, code) in [(Tone::Good, 32), (Tone::Attention, 33), (Tone::Bad, 31)] {
            assert_eq!(
                Style::COLOURED.paint(tone, "text"),
                format!("\x1b[{code}mtext\x1b[0m")
            );
        }
    }
}
