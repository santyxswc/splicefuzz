/*
 * @file target.rs
 * @brief From the words of a command line to the program that is executed.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief From the words of a command line to the program that is executed.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{self, Path, PathBuf};

use splicefuzz_exec::Arg;
use splicefuzz_monitor::json::escaped;
use splicefuzz_os::file::find_program;

use crate::Error;

/// @brief The argument that stands for the path of the input.
const PLACEHOLDER: &[u8] = b"@@";

/// @brief Finds the program of a target.
///
/// @param name As it was typed. A name without a slash is looked up in `PATH`,
/// and anything else is a path.
///
/// @return An absolute path. Its links are not resolved, because programs such
/// as BusyBox look at the name they were started with.
///
/// @retval `Err(Error::TargetNotFound(_))` The name is empty or not in `PATH`. A
/// path is not checked here: the kernel says what is wrong with it.
pub(crate) fn resolve(name: &OsStr) -> Result<PathBuf, Error> {
    let found = if name.as_bytes().contains(&b'/') {
        path::absolute(name).ok()
    } else if name.is_empty() {
        None
    } else {
        find_program(name)
    };
    found.ok_or_else(|| Error::TargetNotFound(name.to_owned()))
}

/// @brief Interprets the arguments of a target.
///
/// @param words As they were typed.
///
/// @return The arguments. `@@` is the path of the input.
///
/// @retval `Err(Error::Placeholder(_))` One of them has `@@` and something else.
pub(crate) fn arguments(words: &[OsString]) -> Result<Vec<Arg>, Error> {
    let argument = |word: &OsString| match word.as_bytes() {
        PLACEHOLDER => Ok(Arg::InputPath),
        bytes
            if bytes
                .windows(PLACEHOLDER.len())
                .any(|two| two == PLACEHOLDER) =>
        {
            Err(Error::Placeholder(word.clone()))
        }
        _ => Ok(Arg::Literal(word.clone())),
    };
    words.iter().map(argument).collect()
}

/// @brief Escapes a path for a JSON output.
///
/// @param path The path.
///
/// @return Printable ASCII.
pub(crate) fn escaped_path(path: &Path) -> String {
    escaped(path.as_os_str().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_looked_up_and_a_path_is_not() {
        let shell = resolve("sh".as_ref()).unwrap();
        assert!(shell.is_absolute() && shell.ends_with("sh"));
        assert_eq!(
            resolve("/no/such".as_ref()).unwrap(),
            PathBuf::from("/no/such")
        );
        let here = std::env::current_dir().unwrap();
        assert_eq!(resolve("./sh".as_ref()).unwrap(), here.join("sh"));
        for name in ["", "no-such-program"] {
            let error = resolve(name.as_ref()).unwrap_err();
            assert!(matches!(error, Error::TargetNotFound(found) if found == name));
        }
    }

    #[test]
    fn only_a_whole_argument_is_the_input() {
        let words = ["-f", "@@", "@", ""].map(OsString::from);
        let literal = |text: &str| Arg::Literal(text.into());
        assert_eq!(
            arguments(&words).unwrap(),
            [literal("-f"), Arg::InputPath, literal("@"), literal("")]
        );
        for word in ["--file=@@", "@@@", "@@.png"] {
            let error = arguments(&[word.into()]).unwrap_err();
            assert!(matches!(error, Error::Placeholder(found) if found == word));
        }
    }
}
