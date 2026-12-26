/*
 * @file scratch.rs
 * @brief A private directory that is removed when it is no longer needed.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief A private directory that is removed when it is no longer needed.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{self, Path, PathBuf};

use splicefuzz_os::random;

use crate::Error;

/// @brief A directory of this process alone.
///
/// Dropping it removes it with everything inside.
///
/// @invariant This process created it with the mode 0700, so no other user can
/// put anything in it.
#[derive(Debug)]
pub struct Scratch {
    /// @brief Its absolute path.
    path: PathBuf,
}

impl Scratch {
    /// @brief Creates one where temporary files go.
    ///
    /// @return The directory. Its name cannot be guessed.
    ///
    /// @retval `Err(Error::Scratch { .. })` It cannot be created.
    ///
    /// @retval `Err(Error::Random(_))` The system gave no random name.
    pub fn new() -> Result<Self, Error> {
        Self::inside(&std::env::temp_dir())
    }

    /// @brief Creates one in a directory.
    ///
    /// @param parent The directory. It can be one where everybody writes.
    ///
    /// @return The new directory.
    ///
    /// @retval `Err(Error::Scratch { .. })` It cannot be created, also because
    /// something has its name.
    ///
    /// @retval `Err(Error::Random(_))` The system gave no random name.
    fn inside(parent: &Path) -> Result<Self, Error> {
        let name = format!("splicefuzz-cc-{:016x}", random::number()?);
        let path = parent.join(name);
        let failed = |source: io::Error| Error::Scratch {
            path: path.clone(),
            source,
        };
        // The compiler can be told to work in another directory.
        let absolute = path::absolute(&path).map_err(failed)?;
        // It fails if the name exists, also as a link.
        DirBuilder::new()
            .mode(0o700)
            .create(&absolute)
            .map_err(failed)?;
        Ok(Self { path: absolute })
    }

    /// @brief Gives the path of a file inside.
    ///
    /// @param name Its name.
    ///
    /// @return The path. Nothing is created.
    pub fn path(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    /// @brief Creates a file inside.
    ///
    /// @param name Its name.
    ///
    /// @param text Its contents.
    ///
    /// @return Its path.
    ///
    /// @retval `Err(Error::Scratch { .. })` It exists or cannot be written.
    pub fn write(&self, name: &str, text: &str) -> Result<PathBuf, Error> {
        let path = self.path(name);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .and_then(|mut file| file.write_all(text.as_bytes()))
            .map_err(|source| Error::Scratch {
                path: path.clone(),
                source,
            })?;
        Ok(path)
    }
}

impl Drop for Scratch {
    /// @brief Removes the directory.
    fn drop(&mut self) {
        // What the compiler did is not undone because of this.
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[test]
    fn it_is_private_and_leaves_nothing_behind() {
        let scratch = Scratch::new().unwrap();
        let file = scratch.write("a", "text").unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "text");
        let mode = |path: &Path| path.metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&scratch.path), mode(&file)), (0o700, 0o600));
        assert!(matches!(
            scratch.write("a", "again"),
            Err(Error::Scratch { .. })
        ));

        let other = Scratch::new().unwrap();
        assert_ne!(scratch.path, other.path);
        let path = scratch.path.clone();
        drop(scratch);
        assert!(!path.exists());
    }

    #[test]
    fn a_place_that_does_not_exist_is_an_error() {
        let error = Scratch::inside(Path::new("/nonexistent")).unwrap_err();
        assert!(matches!(error, Error::Scratch { .. }));
        assert!(
            error
                .to_string()
                .starts_with("cannot write /nonexistent/splicefuzz-cc-"),
            "{error}"
        );
    }
}
