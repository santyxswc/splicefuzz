/*
 * @file random.rs
 * @brief A random number from the kernel.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief A random number from the kernel.
//!
//! It is for the seed of a campaign, when the user gives none. Everything after
//! it comes from a generator that repeats, so this is asked once.

use std::error::Error;
use std::{fmt, io};

use rustix::io::Errno;
use rustix::rand::GetRandomFlags;

/// @brief The kernel gave no random bytes.
#[derive(Debug)]
pub struct RandomError {
    /// @brief The reason.
    source: io::Error,
}

impl fmt::Display for RandomError {
    /// @brief Writes what failed. The error of the system is the source.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the system gave no random number")
    }
}

impl Error for RandomError {
    /// @brief Gives the error of the system.
    ///
    /// @return The error.
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.source)
    }
}

/// @brief Asks the kernel for a random number of 64 bits.
///
/// @return The number. Every value is possible.
///
/// @retval `Err(RandomError)` The kernel has no `getrandom`, or gave fewer bytes
/// than were asked for.
///
/// @note Right after the machine has started it can wait until the kernel has
/// gathered enough randomness.
///
/// @example
///
/// ```
/// let numbers = [splicefuzz_os::random::number()?, splicefuzz_os::random::number()?];
/// assert_ne!(numbers[0], numbers[1]);
/// # Ok::<(), splicefuzz_os::random::RandomError>(())
/// ```
pub fn number() -> Result<u64, RandomError> {
    filled(|bytes| rustix::rand::getrandom(bytes, GetRandomFlags::empty()))
}

/// @brief Reads a number from a source of random bytes.
///
/// @param source Fills a buffer and says how many bytes it wrote.
///
/// @return The number.
///
/// @retval `Err(RandomError)` The source failed or did not fill the buffer.
fn filled(mut source: impl FnMut(&mut [u8]) -> Result<usize, Errno>) -> Result<u64, RandomError> {
    let mut bytes = [0; 8];
    loop {
        match source(&mut bytes) {
            Ok(count) if count == bytes.len() => return Ok(u64::from_le_bytes(bytes)),
            // A signal can arrive while it waits for the first randomness.
            Err(Errno::INTR) => {}
            // The kernel promises this many bytes at once. A part of them
            // would be a seed with fewer possible values, and nobody would see.
            Ok(_) => {
                return Err(RandomError {
                    source: io::ErrorKind::UnexpectedEof.into(),
                });
            }
            Err(error) => {
                return Err(RandomError {
                    source: error.into(),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_takes_all_of_its_bytes() {
        let mut interruptions = 2;
        let number = filled(|bytes| {
            if interruptions > 0 {
                interruptions -= 1;
                return Err(Errno::INTR);
            }
            bytes.copy_from_slice(&[1, 0, 0, 0, 0, 0, 0, 2]);
            Ok(8)
        });
        assert_eq!(number.unwrap(), 0x0200_0000_0000_0001);
    }

    #[test]
    fn a_source_that_fails_is_an_error() {
        let cause = |error: RandomError| {
            assert_eq!(error.to_string(), "the system gave no random number");
            let source = error.source().unwrap().downcast_ref::<io::Error>();
            source.unwrap().kind()
        };
        assert_eq!(
            cause(filled(|_| Err(Errno::NOSYS)).unwrap_err()),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            cause(filled(|_| Ok(7)).unwrap_err()),
            io::ErrorKind::UnexpectedEof
        );
    }
}
