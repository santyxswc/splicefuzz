/*
 * @file comments.rs
 * @brief Finds the comment that justifies a piece of unsafe code.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Finds the comment that justifies a piece of unsafe code.
//!
//! The syntax tree has no comments, so they are looked up in the lines above.
//! The tokens tell which lines are code, and whether a line ends a statement.

use std::collections::BTreeMap;

use proc_macro2::{Delimiter, LineColumn, TokenStream, TokenTree};

/// @brief The lines of a file, with what the tokens say about them.
pub struct Lines<'a> {
    /// @brief The text of each line.
    text: Vec<&'a str>,
    /// @brief Whether each line that has code ends a statement, an item or an
    /// element of a list. Lines are counted from 1.
    ends: BTreeMap<usize, bool>,
    /// @brief Where the keyword `unsafe` is.
    keywords: Vec<LineColumn>,
}

/// @brief A comment that starts with `SAFETY:`.
#[derive(Debug, PartialEq, Eq)]
pub struct Safety {
    /// @brief Line where it starts, counted from 1.
    pub line: usize,
    /// @brief What follows the colon, in one line.
    pub text: String,
}

impl<'a> Lines<'a> {
    /// @brief Classifies the lines of a file.
    ///
    /// @param source Contents of the file.
    ///
    /// @param tokens The same contents, as tokens.
    ///
    /// @return The lines.
    pub fn new(source: &'a str, tokens: TokenStream) -> Self {
        let mut lines = Self {
            text: source.lines().collect(),
            ends: BTreeMap::new(),
            keywords: Vec::new(),
        };
        lines.add(tokens);
        lines
    }

    /// @brief Gives every appearance of the keyword, also inside macros.
    ///
    /// @return The positions, in the order of the file.
    pub fn keywords(&self) -> &[LineColumn] {
        &self.keywords
    }

    /// @brief Records the lines of some tokens.
    ///
    /// @param tokens The tokens, in the order of the file.
    fn add(&mut self, tokens: TokenStream) {
        for token in tokens {
            match token {
                TokenTree::Group(group) => {
                    let brace = group.delimiter() == Delimiter::Brace;
                    self.ends.insert(group.span_open().start().line, brace);
                    self.add(group.stream());
                    self.ends.insert(group.span_close().end().line, brace);
                }
                TokenTree::Punct(punct) => {
                    let ends = [';', ','].contains(&punct.as_char());
                    self.ends.insert(punct.span().start().line, ends);
                }
                TokenTree::Ident(ident) => {
                    let start = ident.span().start();
                    if ident == "unsafe" {
                        self.keywords.push(start);
                    }
                    self.ends.insert(start.line, false);
                }
                TokenTree::Literal(literal) => {
                    let span = literal.span();
                    for line in span.start().line..=span.end().line {
                        self.ends.insert(line, false);
                    }
                }
            }
        }
    }

    /// @brief Finds the comment above a line.
    ///
    /// It can be directly above, or above the start of the statement or item
    /// that the line continues, attributes included. A blank line, the end of
    /// another statement or any other comment in between separates them.
    ///
    /// @param line Line of the keyword `unsafe`, counted from 1.
    ///
    /// @return The comment, or `None` if there is none.
    pub fn safety(&self, line: usize) -> Option<Safety> {
        let mut line = line.checked_sub(1)?;
        while let Some(ends) = self.ends.get(&line) {
            if *ends {
                return None;
            }
            line = line.checked_sub(1)?;
        }
        let mut block = Vec::new();
        while let Some(text) = self.comment(line) {
            block.push(text);
            if let Some(first) = text.strip_prefix("SAFETY:") {
                block.pop();
                block.push(first.trim());
                block.reverse();
                block.retain(|text| !text.is_empty());
                return Some(Safety {
                    line,
                    text: block.join(" "),
                });
            }
            line = line.checked_sub(1)?;
        }
        None
    }

    /// @brief Reads a line that is only a `//` comment.
    ///
    /// @param line The line, counted from 1.
    ///
    /// @return Its text without the slashes, or `None` if it is anything else.
    fn comment(&self, line: usize) -> Option<&'a str> {
        if self.ends.contains_key(&line) {
            return None;
        }
        let text = self.text.get(line.checked_sub(1)?)?;
        text.trim().strip_prefix("//").map(str::trim)
    }
}
