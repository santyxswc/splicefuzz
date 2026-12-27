/*
 * @file dictionary.rs
 * @brief Words of a file format, read from a file in the form of AFL.
 * @author Santiago Caicedo
 * @date 2026-12-27
 * @since 0.5.0
 * @copyright Apache-2.0
 */

//! @brief Words of a file format, read from a file in the form of AFL.
//!
//! A program that compares its input with a word is seldom satisfied by random
//! changes. A dictionary gives the words, one for each line of a text:
//!
//! ```text
//! # A comment.
//! header="\x89PNG\x0d\x0a\x1a\x0a"
//! keyword_end@1 = "IEND"
//! "a word without a name"
//! ```
//!
//! The form was introduced by AFL. This parser was written from the description
//! in the public documentation of AFL++ (`dictionaries/README.md`), so existing
//! dictionaries can be used. What that text leaves open is decided here:
//!
//! ```text
//! file    = *( line LF ) [ line ]
//! line    = blanks ( [ comment ] / entry ) blanks [ CR ]
//! comment = "#" *any
//! entry   = [ [ name [ "@" level ] ] blanks "=" blanks ] value
//! name    = 1*( %x21 / %x23-3C / %x3E-3F / %x41-7E ) ; no `"`, `=` or `@`
//! level   = 1*DIGIT                          ; at most 4294967295
//! value   = DQUOTE 1*( char / escape ) DQUOTE
//! char    = %x20-21 / %x23-5B / %x5D-7E      ; printable ASCII, no `"` or `\`
//! escape  = "\\" / "\" DQUOTE / "\x" 2HEXDIG
//! blanks  = *( SP / HTAB )
//! ```
//!
//! * A name says nothing to the fuzzer, and is only checked for its form.
//! * An entry with a level is for whoever asks for that level or a higher one.
//!   Without one its level is 0. Those above are checked and left out, and
//!   [`Dictionary::above_level`] counts them.
//! * An error in any line is an error of the file: a word that is silently
//!   missing would look like a word that does not help.
//!
//! **The text is hostile input.** Dictionaries are downloaded with a corpus.
//! [`DictionaryLimits`] bounds what is read and kept, and nothing of the text is
//! in an error.
//!
//! @example
//!
//! ```
//! use splicefuzz_core::dictionary::{DictionaryLimits, parse};
//!
//! let text = br#"
//! ## Chunks of PNG
//! header="\x89PNG"
//! end@1="IEND"
//! "IHDR"
//! "#;
//! let dictionary = parse(text, 0, &DictionaryLimits::default())?;
//! let words: Vec<_> = dictionary.tokens().iter().map(|token| token.as_slice()).collect();
//! assert_eq!(words, [b"IHDR", b"\x89PNG"]);
//! assert_eq!(dictionary.above_level(), 1);
//! # Ok::<(), splicefuzz_core::dictionary::DictionaryError>(())
//! ```

mod error;
mod parse;

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::mutation::CarriedBytes;

pub use error::{DictionaryError, EntryError};
pub use parse::parse;

/// @brief How much of a dictionary is read and kept.
///
/// @example
///
/// ```
/// use splicefuzz_core::dictionary::DictionaryLimits;
///
/// let limits = DictionaryLimits { max_tokens: 100, ..DictionaryLimits::default() };
/// assert_eq!(limits.max_token_len, 128);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DictionaryLimits {
    /// @brief Bytes of the text. 1 MiB by default.
    pub max_text_len: usize,
    /// @brief Entries, also if two are equal or their level is not asked for.
    /// 16384 by default.
    pub max_tokens: usize,
    /// @brief Bytes of a token, once its escapes are read. 128 by default. A word
    /// that a program compares is much shorter.
    pub max_token_len: usize,
}

impl Default for DictionaryLimits {
    /// @brief Limits far above what a person writes.
    ///
    /// @return The values given for each field.
    fn default() -> Self {
        Self {
            max_text_len: 1 << 20,
            max_tokens: 1 << 14,
            max_token_len: 128,
        }
    }
}

/// @brief The tokens of a dictionary.
///
/// They are in an order of their own, from the shortest to the longest and then
/// by their bytes, and each one is there once. So what a mutator does with a seed
/// depends on the words and not on how the file lists them.
///
/// A clone shares the tokens and copies nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dictionary {
    /// @brief The tokens, in their order.
    tokens: Arc<[CarriedBytes]>,
    /// @brief How many entries were equal to another one.
    repeated: usize,
    /// @brief How many entries have a level that was not asked for.
    above_level: usize,
}

impl Dictionary {
    /// @brief Collects tokens that did not come from a text.
    ///
    /// @param tokens The tokens, in any order.
    ///
    /// @return The dictionary.
    ///
    /// @example
    ///
    /// ```
    /// use splicefuzz_core::dictionary::Dictionary;
    /// use splicefuzz_core::mutation::CarriedBytes;
    ///
    /// let words = [&b"GET"[..], b"PUT", b"GET"];
    /// let words = words.into_iter().filter_map(CarriedBytes::new);
    /// let dictionary = Dictionary::new(words.collect());
    /// assert_eq!((dictionary.tokens().len(), dictionary.repeated()), (2, 1));
    /// ```
    #[must_use]
    pub fn new(mut tokens: Vec<CarriedBytes>) -> Self {
        let given = tokens.len();
        tokens.sort_unstable_by(|one, other| {
            let by_length = one.len().cmp(&other.len());
            by_length.then_with(|| one.as_slice().cmp(other.as_slice()))
        });
        tokens.dedup();
        Self {
            repeated: given.saturating_sub(tokens.len()),
            tokens: tokens.into(),
            above_level: 0,
        }
    }

    /// @brief Gives the tokens.
    ///
    /// @return All of them, the shortest first. There can be none.
    #[must_use]
    pub fn tokens(&self) -> &[CarriedBytes] {
        &self.tokens
    }

    /// @brief Gives the tokens that fit somewhere.
    ///
    /// @param len How many bytes there are for one.
    ///
    /// @return The ones that are not longer, which are the first ones.
    #[must_use]
    pub fn fitting(&self, len: u32) -> &[CarriedBytes] {
        let count = self
            .tokens
            .partition_point(|token| token.len().get() <= len);
        self.tokens.get(..count).unwrap_or_default()
    }

    /// @brief Counts the entries that were equal to another one.
    ///
    /// @return How many were left out because of it.
    #[must_use]
    pub const fn repeated(&self) -> usize {
        self.repeated
    }

    /// @brief Counts the entries whose level is above the one that was asked for.
    ///
    /// @return How many were left out because of it.
    #[must_use]
    pub const fn above_level(&self) -> usize {
        self.above_level
    }
}
