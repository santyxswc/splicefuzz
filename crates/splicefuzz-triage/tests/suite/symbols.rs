/*
 * @file symbols.rs
 * @brief The answers of the symbolizer are read, or refused.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief The answers of the symbolizer are read, or refused.

use splicefuzz_triage::{Limits, Symbol, SymbolsError, parse_symbols};

/// @brief What `llvm-symbolizer` 23 wrote for a function that calls two inlined
/// ones, for an address before the program and for one without a line.
const ANSWER: &[u8] = b"\
0x1144
getchar
/usr/include/bits/stdio.h:49:16
in
/tmp/a.c:2:72
main
/tmp/a.c:3:24

0x1
??
??:0:0

0x2000
_end
??:0:0

";

/// @brief The addresses of [`ANSWER`].
const ADDRESSES: [u64; 3] = [0x1144, 1, 0x2000];

/// @brief Reads an answer with the default limits.
///
/// @param answer The answer.
///
/// @param addresses What was asked for.
///
/// @return The symbols.
///
/// @retval `Err(_)` The answer does not match the addresses.
fn parse(answer: &[u8], addresses: &[u64]) -> Result<Vec<Symbol>, SymbolsError> {
    parse_symbols(answer, addresses, &Limits::default())
}

/// @brief Writes a symbol in one line.
///
/// @param symbol The symbol.
///
/// @return The line.
fn shown(symbol: &Symbol) -> String {
    let function = symbol.function.as_ref();
    let function = function.map_or("-".to_owned(), ToString::to_string);
    match &symbol.source {
        None => function,
        Some(source) => format!(
            "{function} {} {} {:?}",
            source.file, source.line, source.column
        ),
    }
}

#[test]
fn the_inner_function_is_the_one_of_the_address() {
    let symbols = parse(ANSWER, &ADDRESSES).unwrap();
    let shown: Vec<String> = symbols.iter().map(shown).collect();
    assert_eq!(
        shown,
        ["getchar /usr/include/bits/stdio.h 49 Some(16)", "-", "_end"]
    );
    assert_eq!(parse(b"", &[]), Ok(Vec::new()));
}

#[test]
fn an_answer_for_other_addresses_is_refused() {
    let address = |index| Err(SymbolsError::Address { index });
    assert_eq!(parse(ANSWER, &[0x1144, 2, 0x2000]), address(1));
    assert_eq!(parse(ANSWER, &[1, 1, 1]), address(0));
    assert_eq!(parse(ANSWER, &ADDRESSES[..2]), Err(SymbolsError::Trailing));
    assert_eq!(parse(ANSWER, &[0x1144, 1, 0x2000, 7]), address(3));
    assert_eq!(parse(b"", &[1]), address(0));
    assert_eq!(parse(b"0x1 \n??\n??:0:0\n\n", &[1]), address(0));
}

#[test]
fn an_answer_that_is_cut_is_never_read_as_complete() {
    for len in 0..ANSWER.len() {
        let result = parse(&ANSWER[..len], &ADDRESSES);
        // Without its last line feed the last empty line is still there.
        assert_eq!(result.is_ok(), len == ANSWER.len() - 1, "{len}");
    }
}

#[test]
fn what_is_not_a_name_and_a_line_is_refused() {
    for frame in [
        "",
        "f",
        "\na.c:1:1\n",
        "f\na.c\n",
        "f\na.c:1\n",
        "f\na.c:1:\n",
        "f\na.c:x:1\n",
        "f\na.c:1:1x\n",
        "f\na.c:4294967296:1\n",
        "f\na.c:1:1\ng\n",
        "f\na.c:1:1\ng\nb.c\n",
    ] {
        let answer = format!("0x1\n{frame}\n");
        assert_eq!(
            parse(answer.as_bytes(), &[1]),
            Err(SymbolsError::Frame { index: 0 }),
            "{frame:?}"
        );
    }
}

#[test]
fn a_name_with_a_line_feed_does_not_answer_for_another_address() {
    // The first function is called "f\na.c:1:1\n\n0x2\nevil".
    let answer = b"0x1\nf\na.c:1:1\n\n0x2\nevil\nb.c:2:2\n\n0x2\ng\nc.c:3:3\n\n";
    assert_eq!(parse(answer, &[1, 2]), Err(SymbolsError::Trailing));
}

#[test]
fn names_are_cut_and_escaped() {
    let limits = Limits {
        max_name_len: 5,
        ..Limits::default()
    };
    let answer = b"0x1\n\x1b[31mred\nC:\\dir\\a b.c:7:0\n\n";
    let symbols = parse_symbols(answer, &[1], &limits).unwrap();
    assert_eq!(
        shown(&symbols[0]),
        r"\x1b[31m\[3 bytes omitted] C:\\di\[7 bytes omitted] 7 None"
    );
}

#[test]
fn the_errors_say_which_answer() {
    let texts = [
        SymbolsError::Address { index: 3 },
        SymbolsError::Frame { index: 4 },
        SymbolsError::Trailing,
    ]
    .map(|error| error.to_string());
    assert!(
        texts[0].contains('3') && texts[1].contains('4'),
        "{texts:?}"
    );
    assert!(texts[2].contains("more answers"));
}
