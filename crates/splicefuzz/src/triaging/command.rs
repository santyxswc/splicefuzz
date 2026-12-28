/*
 * @file command.rs
 * @brief Writes the command that runs a target again, for a shell.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief Writes the command that runs a target again, for a shell.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::time::Duration;

use splicefuzz_exec::CoreDumps;

use crate::ReproOptions;

/// @brief Writes the `splicefuzz repro` of the file `input` in the current directory.
///
/// @param run How the target was run.
///
/// @param target Its absolute path.
///
/// @param timeout How long it could run.
///
/// @return One line of printable ASCII. Only the options that are not the default ones
/// are in it, apart from the deadline.
pub(super) fn repro(run: &ReproOptions, target: &Path, timeout: Duration) -> String {
    let default = ReproOptions::new("", "");
    // Rounded up, so that the run has at least the same time.
    let milliseconds = timeout.as_micros().div_ceil(1000);
    let mut line = format!("splicefuzz repro --timeout {milliseconds}ms");
    // Writing to a `String` does not fail.
    if run.max_len != default.max_len {
        let _ = write!(line, " --max-len {}", run.max_len);
    }
    for (name, value) in &run.env {
        let variable = [name.as_bytes(), b"=", value.as_bytes()].concat();
        let _ = write!(line, " --env {}", quoted(OsStr::from_bytes(&variable)));
    }
    if !run.symbolize {
        line.push_str(" --no-symbolize");
    }
    if run.core_dumps == CoreDumps::Suppress {
        line.push_str(" --no-core");
    }
    line.push_str(&run.limits.arguments());
    line.push_str(&run.sandbox.arguments());
    let _ = write!(line, " input -- {}", quoted(target.as_os_str()));
    for word in &run.args {
        let _ = write!(line, " {}", quoted(word));
    }
    line
}

/// @brief Quotes a word for a shell.
///
/// @param word The word.
///
/// @return The word as it is if no shell sees anything in it. In single quotes if it is
/// printable ASCII, and otherwise in the form `$'...'`, which `bash`, `zsh` and `ksh`
/// understand.
pub(crate) fn quoted(word: &OsStr) -> String {
    let bytes = word.as_bytes();
    let is_plain = |byte: &u8| byte.is_ascii_alphanumeric() || b"/._-+,:=@%".contains(byte);
    if !bytes.is_empty() && bytes.iter().all(is_plain) {
        return bytes.iter().copied().map(char::from).collect();
    }
    let is_printable = |byte: &u8| (b' '..=b'~').contains(byte);
    let mut text = String::new();
    if bytes.iter().all(is_printable) {
        text.push('\'');
        for byte in bytes {
            match byte {
                b'\'' => text.push_str("'\\''"),
                byte => text.push(char::from(*byte)),
            }
        }
    } else {
        text.push_str("$'");
        for byte in bytes {
            match byte {
                b'\'' | b'\\' => {
                    text.push('\\');
                    text.push(char::from(*byte));
                }
                byte if is_printable(byte) => text.push(char::from(*byte)),
                // Three digits always, so that a digit after it is not part of it.
                byte => {
                    let _ = write!(text, "\\{byte:03o}");
                }
            }
        }
    }
    text.push('\'');
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_word_means_itself_for_a_shell() {
        for (word, expected) in [
            (&b"/opt/a-b_1.0"[..], "/opt/a-b_1.0"),
            (b"@@", "@@"),
            (b"", "''"),
            (b"a b", "'a b'"),
            (b"$(id)`id`;", "'$(id)`id`;'"),
            (b"it's", r"'it'\''s'"),
            (b"a\nb", r"$'a\012b'"),
            (b"\x1b1'\\\xff", r"$'\0331\'\\\377'"),
            (b"~", "'~'"),
        ] {
            assert_eq!(quoted(OsStr::from_bytes(word)), expected);
        }
    }

    #[test]
    fn only_what_is_not_the_default_is_an_option() {
        let mut run = ReproOptions::new("out", "parser");
        let line = |run: &ReproOptions| repro(run, Path::new("/parser"), run.timeout);
        assert_eq!(
            line(&run),
            "splicefuzz repro --timeout 5000ms input -- /parser"
        );
        run.timeout = Duration::from_micros(1500);
        run.max_len = 7;
        run.env = vec![("A".into(), "b c".into())];
        run.symbolize = false;
        run.core_dumps = CoreDumps::Suppress;
        run.limits.file_size = None;
        run.limits.memory = Some(3 << 19);
        run.limits.oom_is_bug = true;
        run.args = vec!["-f".into(), "@@".into()];
        assert_eq!(
            line(&run),
            "splicefuzz repro --timeout 2ms --max-len 7 --env 'A=b c' --no-symbolize --no-core \
             --file-size-limit none --memory-limit 1536KiB --oom-is-bug input -- /parser -f @@"
        );
    }
}
