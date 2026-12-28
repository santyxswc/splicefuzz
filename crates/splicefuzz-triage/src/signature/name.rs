/*
 * @file name.rs
 * @brief The name of a function without what changes from one copy to another.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief The name of a function without what changes from one copy to another.

use alloc::vec::Vec;

use crate::scan::{rsplit_once, split_once};

/// @brief How the name of a part starts that the compiler took out of a function, or
/// of a copy that it made. A number can follow after a dot.
const CLONES: [&[u8]; 10] = [
    // GCC. Clang has `cold` and `llvm` too.
    b"cold",
    b"part",
    b"isra",
    b"constprop",
    b"llvm",
    b"lto_priv",
    // Clang.
    b"specialized",
    b"argprom",
    b"argelim",
    b"retelim",
];

/// @brief The operators whose symbol has a parenthesis or an angle, the longest first.
const OPERATORS: [&[u8]; 14] = [
    b"<=>", b"->*", b"<<=", b">>=", b"()", b"->", b"<<", b">>", b"<=", b">=", b"<", b">", b"[]",
    b"\"\"",
];

/// @brief What an anonymous namespace is called.
const ANONYMOUS: &[u8] = b"(anonymous namespace)";

/// @brief What can follow the parameters of a member function.
const QUALIFIERS: [&[u8]; 4] = [b" const", b" volatile", b" &", b"&"];

/// @brief Normalizes the name of a function.
///
/// The arguments of templates become `<>`, and the parameters, the qualifiers after
/// them, the type that is returned and the suffixes of [`CLONES`] are left out. Whatever
/// cannot be understood stays as it is.
///
/// @param name The name, as the symbolizer writes it.
///
/// @return The normalized name. It is empty only if the name is.
pub fn normalize(name: &[u8]) -> Vec<u8> {
    if !name.iter().any(|byte| matches!(byte, b'(' | b'<')) {
        // A name of C has no spaces. In a static program, the symbolizer writes the
        // object file behind it.
        let name = split_once(name, b" ").map_or(name, |(name, _)| name);
        return without_clones(name).to_vec();
    }
    let name = without_clones(name);
    match demangled(name) {
        Some(short) if !short.is_empty() => without_clones(&short).to_vec(),
        _ => name.to_vec(),
    }
}

/// @brief Takes the suffixes of the compiler off.
///
/// @param name The name: `f.part.0.cold`, `f(int) (.cold)` or `f(int) [clone .cold]`.
///
/// @return The name without them.
fn without_clones(mut name: &[u8]) -> &[u8] {
    while let Some(shorter) = without_clone(name).filter(|shorter| !shorter.is_empty()) {
        name = shorter;
    }
    name
}

/// @brief Takes one suffix off.
///
/// @param name The name.
///
/// @return The rest, or `None` if there is no suffix.
fn without_clone(name: &[u8]) -> Option<&[u8]> {
    for (open, close) in [(&b" (."[..], &b")"[..]), (b" [clone .", b"]")] {
        if let Some((before, inside)) = name
            .strip_suffix(close)
            .and_then(|text| rsplit_once(text, open))
            && is_clone(inside)
        {
            return Some(before);
        }
    }
    let (before, last) = rsplit_once(name, b".")?;
    if is_clone(last) {
        return Some(before);
    }
    // The number of a suffix, such as the one of `.part.0`.
    if last.is_empty() || !last.iter().all(u8::is_ascii_digit) {
        return None;
    }
    rsplit_once(before, b".")
        .filter(|(_, word)| is_clone(word))
        .map(|(before, _)| before)
}

/// @brief Tells whether a text names a copy of a function.
///
/// @param text The suffix without its first dot.
///
/// @return Whether it is one of [`CLONES`], alone or before a dot.
fn is_clone(text: &[u8]) -> bool {
    CLONES.iter().any(|clone| {
        text.strip_prefix(*clone)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(b"."))
    })
}

/// @brief Shortens the name of a C++ function.
///
/// @param name The name, with its parameters.
///
/// @return The short name, or `None` if the brackets do not match.
fn demangled(name: &[u8]) -> Option<Vec<u8>> {
    let mut short = Vec::new();
    // Where the name starts: after the type that is returned.
    let mut start = 0_usize;
    let mut open = Vec::new();
    let mut rest = name;
    // In the name of an operator, such as `operator unsigned long`, a space does not
    // end a type.
    let mut in_operator = false;
    while let Some((&byte, after)) = rest.split_first() {
        if !open.is_empty() {
            match (byte, open.last()) {
                (b'<' | b'(', _) => open.push(byte),
                (b')', Some(b'(')) | (b'>', Some(b'<')) => {
                    open.pop();
                }
                // An angle inside parentheses is an operator or an arrow.
                (b')', _) => return None,
                _ => {}
            }
            rest = after;
            if open.is_empty() && byte == b')' {
                while let Some(shorter) = QUALIFIERS.iter().find_map(|it| rest.strip_prefix(*it)) {
                    rest = shorter;
                }
            }
            continue;
        }
        if let Some(after) = rest.strip_prefix(ANONYMOUS) {
            short.extend_from_slice(ANONYMOUS);
            rest = after;
        } else if let Some(after) = rest.strip_prefix(b"operator")
            && !short.last().is_some_and(|byte| is_word(*byte))
            && !after.first().is_some_and(|byte| is_word(*byte))
        {
            short.extend_from_slice(b"operator");
            let symbol = OPERATORS.iter().find(|symbol| after.starts_with(symbol));
            let symbol = symbol.copied().unwrap_or_default();
            short.extend_from_slice(symbol);
            in_operator = true;
            rest = after.strip_prefix(symbol)?;
        } else {
            match byte {
                b'<' => {
                    short.extend_from_slice(b"<>");
                    open.push(byte);
                }
                b'(' => {
                    in_operator = false;
                    open.push(byte);
                }
                _ => {
                    short.push(byte);
                    if byte == b' ' && !in_operator {
                        start = short.len();
                    }
                }
            }
            rest = after;
        }
    }
    if !open.is_empty() {
        return None;
    }
    short.get(start..).map(<[u8]>::to_vec)
}

/// @brief Tells whether a byte can be part of an identifier.
///
/// @param byte The byte.
///
/// @return Whether it is a letter, a digit or an underscore.
fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

#[cfg(test)]
mod tests;
