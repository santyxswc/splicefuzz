/*
 * @file tests.rs
 * @brief Tests of the ledger of unsafe code.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the ledger of unsafe code.

use super::collect::collect;
use super::{Crate, cell, render};

/// @brief A justification that is long enough.
const WHY: &str = "The pointer is valid here.";

/// @brief Collects a source where everything is justified, and formats it.
fn entries(source: &str) -> Vec<String> {
    let (entries, problems) = collect(source);
    assert_eq!(problems, []);
    entries
        .iter()
        .map(|entry| {
            format!(
                "{} {} {}: {}",
                entry.line, entry.kind, entry.item, entry.justification
            )
        })
        .collect()
}

/// @brief Collects a source and formats the problems.
fn problems(source: &str) -> Vec<String> {
    collect(source)
        .1
        .iter()
        .map(|problem| format!("{}: {}", problem.line, problem.message))
        .collect()
}

#[test]
fn every_kind_is_listed() {
    let source = "
mod inner {
    impl Map {
        fn get(&self) -> u8 {
            // SAFETY: The pointer is valid
            // here.
            unsafe { *self.0 }
        }
        /// @brief Text.
        ///
        /// @pre The pointer is valid
        /// here.
        ///
        /// @pre Another condition.
        pub unsafe fn set(&self) {}
    }
}
/// Text.
///
/// # Safety
///
/// The pointer is valid here.
///
/// # Other
///
/// Text.
unsafe fn free() {}
// SAFETY: The pointer is valid here.
unsafe impl Send for inner::Map {}
/// @brief Text.
///
/// @pre The pointer is valid here.
unsafe trait Documented { /** # Safety
    The pointer is valid here. */ unsafe fn method(); }
// SAFETY: The pointer is valid here.
unsafe trait Commented {}
// SAFETY: The pointer is valid here.
unsafe extern \"C\" {
    /// @pre The pointer is valid here.
    unsafe fn foreign();
    unsafe static COVERED: u8;
}
// SAFETY: The pointer is valid here.
#[unsafe(no_mangle)]
static EXPORTED: u8 = 1;
";
    assert_eq!(
        entries(source),
        [
            format!("7 unsafe block inner::Map::get: {WHY}"),
            format!("15 unsafe fn inner::Map::set: {WHY} Another condition."),
            format!("27 unsafe fn free: {WHY}"),
            format!("29 unsafe impl Send for Map: {WHY}"),
            format!("33 unsafe trait Documented: {WHY}"),
            format!("34 unsafe fn Documented::method: {WHY}"),
            format!("36 unsafe trait Commented: {WHY}"),
            format!("38 unsafe extern (file): {WHY}"),
            format!("40 unsafe fn foreign: {WHY}"),
            format!("44 unsafe attribute EXPORTED: {WHY}"),
        ]
    );
}

#[test]
fn every_kind_needs_a_justification() {
    let source = "
fn a() { unsafe {} }
unsafe fn b() {}
unsafe impl Send for C {}
unsafe trait D {}
unsafe extern {}
#[unsafe(no_mangle)]
fn e() {}
struct F;
impl F { /// @brief Text.
    unsafe fn g() {} }
";
    let comment = "has no `// SAFETY:` comment above it";
    let contract = "has no `@pre` or `# Safety` in its doc comment";
    assert_eq!(
        problems(source),
        [
            format!("2: unsafe block in `a` {comment}"),
            format!("3: unsafe fn in `b` {contract}"),
            format!("4: unsafe impl in `Send for C` {comment}"),
            format!("5: unsafe trait in `D` {comment}"),
            format!("6: unsafe extern in `(file)` {comment}"),
            format!("7: unsafe attribute in `e` {comment}"),
            format!("11: unsafe fn in `F::g` {contract}"),
        ]
    );
    assert_eq!(collect(source).0, []);
}

#[test]
fn a_justification_says_something() {
    for (text, short) in [
        ("", true),
        ("ok", true),
        ("nineteen characters", true),
        ("twenty characters ok", false),
    ] {
        for source in [
            format!("fn a() {{\n// SAFETY: {text}\nunsafe {{}}\n}}"),
            format!("/// @brief Text.\n///\n/// @pre {text}\nunsafe fn a() {{}}"),
            format!("/// # Safety\n/// {text}\nunsafe trait a {{}}"),
        ] {
            let found = problems(&source);
            assert_eq!(!found.is_empty(), short, "{source}");
            assert!(
                found
                    .iter()
                    .all(|problem| problem.ends_with("less than 20 characters")),
                "{found:?}"
            );
        }
    }
}

#[test]
fn the_comment_can_be_above_the_statement() {
    for source in [
        "let x = unsafe { f() };",
        "let x =\n    unsafe { f() };",
        "let x = g(\n    unsafe { f() },\n);",
        "#[cfg(unix)]\nlet x = unsafe { f() };",
        "let x = \"a; {\n b;\".len() // text;\n    + unsafe { f() };",
    ] {
        let source = format!("fn a() {{\n// SAFETY: {WHY}\n{source}\n}}");
        assert_eq!(collect(&source).0.len(), 1, "{source}");
        assert_eq!(problems(&source), [""; 0], "{source}");
    }
}

#[test]
fn a_comment_of_something_else_does_not_count() {
    let comment = format!("// SAFETY: {WHY}");
    for source in [
        // A blank line, another statement and another comment are in between.
        format!("{comment}\n\nunsafe {{}}"),
        format!("{comment}\ng();\nunsafe {{}}"),
        format!("{comment}\ng(\"http://a\"); // text\nunsafe {{}}"),
        format!("{comment}\nif b {{\nunsafe {{}}\n}}"),
        format!("{comment}\ng(1,\nunsafe {{}})"),
        // The comment is after the keyword, or shares a line with code.
        format!("unsafe {{\n{comment}\n}}"),
        format!("g(); {comment}\nunsafe {{}}"),
        // It is text, documentation, or does not start as it should.
        format!("let x = \"\n{comment}\n\"; unsafe {{}}"),
        format!("// Note. SAFETY: {WHY}\nunsafe {{}}"),
        format!("// {WHY}\nunsafe {{}}"),
    ] {
        let source = format!("fn a() {{\n{source}\n}}");
        let found = problems(&source);
        assert_eq!(found.len(), 1, "{source}");
        assert!(found[0].ends_with("above it"), "{found:?}");
    }
}

#[test]
fn a_comment_justifies_one_place() {
    let source =
        format!("fn a() {{\n// SAFETY: {WHY}\nlet x = (unsafe {{ f() }}, unsafe {{ g() }});\n}}");
    assert_eq!(
        problems(&source),
        ["3: unsafe block in `a` shares its `// SAFETY:` comment with line 3"]
    );
}

#[test]
fn an_unsafe_that_cannot_be_listed_is_reported() {
    let message = "`unsafe` where it cannot be listed, such as inside a macro, move it out";
    for source in [
        format!("fn a() {{\n// SAFETY: {WHY}\nassert!(unsafe {{ f() }});\n}}"),
        "macro_rules! a {\n() => {\nunsafe { f() } }\n}".to_owned(),
        "\n\n#[cfg_attr(unix, unsafe(no_mangle))]\nfn a() {}".to_owned(),
    ] {
        assert_eq!(problems(&source), [format!("3: {message}")], "{source}");
    }
    // A type is not unsafe code, and neither is a word in a text.
    assert_eq!(
        entries("type A = unsafe fn(); // unsafe {}\nconst B: &str = \"unsafe {}\";"),
        [""; 0]
    );
}

#[test]
fn a_file_that_does_not_parse_is_a_problem() {
    let found = problems("fn a() {}\nfn (");
    assert_eq!(found.len(), 1);
    assert!(found[0].starts_with("2: cannot be parsed: "), "{found:?}");
}

#[test]
fn the_ledger_has_a_table_for_each_file() {
    let files = [("a.rs", "unsafe {}"), ("b.rs", "unsafe { x }")]
        .map(|(path, block)| {
            let source = format!("fn f() {{\n// SAFETY: a|b, `c<d>` and <e> are fine\n{block}\n}}");
            (path.to_owned(), collect(&source).0)
        })
        .into();
    let text = render(Some(&Crate {
        name: "sys".to_owned(),
        files,
    }));
    assert!(text.contains("**Total: 2**, in 2 files of `sys`"), "{text}");
    let table = "| Line | Kind | Item | Justification |\n| ---: | --- | --- | --- |\n\
                 | 3 | unsafe block | `f` | a\\|b, `c<d>` and \\<e> are fine |\n";
    assert!(
        text.ends_with(&format!("\n## `a.rs`\n\n{table}\n## `b.rs`\n\n{table}")),
        "{text}"
    );
}

#[test]
fn the_ledger_says_when_there_is_nothing() {
    assert!(render(None).contains("There is no `unsafe` code yet"));
    let text = render(Some(&Crate {
        name: "sys".to_owned(),
        files: Vec::new(),
    }));
    assert!(text.contains("**Total: 0**"), "{text}");
}

#[test]
fn cells_do_not_break_the_table() {
    assert_eq!(cell("a|`b|<c>`<d>"), "a\\|`b\\|<c>`\\<d>");
}
