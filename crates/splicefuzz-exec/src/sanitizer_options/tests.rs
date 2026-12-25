/*
 * @file tests.rs
 * @brief Tests of the options against the syntax that the sanitizers read.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the options against the syntax that the sanitizers read.

use super::*;

const REQUIRED_ASAN: &str =
    "abort_on_error=1:halt_on_error=1:detect_leaks=0:allocator_may_return_null=1:symbolize=0";

/// @brief Builds the options of AddressSanitizer without a symbolizer.
fn asan_off(user: &str) -> Result<String, OptionsError> {
    asan(user.as_ref(), &Symbolize::Off).map(|options| options.into_string().unwrap())
}

#[test]
fn without_options_of_the_user_only_the_required_ones_are_set() {
    assert_eq!(asan_off("").unwrap(), REQUIRED_ASAN);
    assert_eq!(
        ubsan("".as_ref(), &Symbolize::Off).unwrap(),
        "abort_on_error=1:halt_on_error=1:print_stacktrace=1:symbolize=0"
    );
}

#[test]
fn the_options_of_the_user_come_first_and_as_they_were_written() {
    let user = "a=1,b='x:y z' c=\"it's\"\tinclude=/etc/asan\n";
    assert_eq!(asan_off(user).unwrap(), format!("{user}:{REQUIRED_ASAN}"));
}

#[test]
fn an_option_that_agrees_is_accepted_in_every_spelling() {
    for user in [
        "abort_on_error=1",
        "abort_on_error=yes",
        "abort_on_error='true'",
        "detect_leaks=false:detect_leaks=no",
        " , :\r\n",
    ] {
        assert!(asan_off(user).is_ok(), "{user:?}");
    }
}

#[test]
fn an_option_that_contradicts_names_the_key_and_both_values() {
    for (user, key, given, required) in [
        ("abort_on_error=0", "abort_on_error", "0", "1"),
        ("halt_on_error=0", "halt_on_error", "0", "1"),
        ("x=1 detect_leaks=\"1\"", "detect_leaks", "1", "0"),
        ("symbolize=1:symbolize=0", "symbolize", "1", "0"),
        ("symbolize=0:symbolize=1", "symbolize", "1", "0"),
        (
            "allocator_may_return_null=",
            "allocator_may_return_null",
            "",
            "1",
        ),
    ] {
        let error = asan_off(user).unwrap_err();
        let expected = OptionsError::Conflict {
            variable: ASAN_OPTIONS,
            key,
            given: given.into(),
            required: required.into(),
        };
        assert_eq!(error, expected, "{user:?}");
        assert_eq!(
            error.to_string(),
            format!("ASAN_OPTIONS sets {key}={given}, and the fuzzer needs {key}={required}")
        );
    }
    let error = ubsan("halt_on_error=0".as_ref(), &Symbolize::Off).unwrap_err();
    assert!(matches!(
        error,
        OptionsError::Conflict {
            variable: UBSAN_OPTIONS,
            key: "halt_on_error",
            ..
        }
    ));
}

#[test]
fn a_text_that_the_sanitizer_would_reject_is_an_error() {
    for (user, rest) in [
        ("abort_on_error", "abort_on_error"),
        ("a=1:b:c=2", "b:c=2"),
        ("a=1:=2", "=2"),
        ("a='b", "a='b"),
        ("a=\"b'", "a=\"b'"),
    ] {
        let error = asan_off(user).unwrap_err();
        let expected = OptionsError::Malformed {
            variable: ASAN_OPTIONS,
            rest: rest.into(),
        };
        assert_eq!(error, expected, "{user:?}");
    }
    let error = asan_off("\x1b[31m").unwrap_err();
    assert_eq!(
        error.to_string(),
        r"ASAN_OPTIONS is not a list of key=value at `\x1b[31m`"
    );
}

#[test]
fn a_symbolizer_is_named_by_its_path() {
    let options = |user: &str, path: &str| {
        asan(user.as_ref(), &Symbolize::External(path.into()))
            .map(|options| options.into_string().unwrap())
    };
    let end = |options: String| options.split_once(":symbolize=").unwrap().1.to_owned();
    assert_eq!(
        end(options("", "/bin/sym").unwrap()),
        "1:external_symbolizer_path=/bin/sym"
    );
    assert_eq!(
        end(options("", "/a b/it's").unwrap()),
        "1:external_symbolizer_path=\"/a b/it's\""
    );
    assert_eq!(
        end(options("", "/a:\"b\"").unwrap()),
        "1:external_symbolizer_path='/a:\"b\"'"
    );
    assert_eq!(options("", "/\"'"), Err(OptionsError::SymbolizerPath));
    assert!(OptionsError::SymbolizerPath.to_string().contains("quotes"));

    assert!(options("external_symbolizer_path=/bin/sym", "/bin/sym").is_ok());
    assert!(matches!(
        options("external_symbolizer_path=/other", "/bin/sym"),
        Err(OptionsError::Conflict {
            key: "external_symbolizer_path",
            ..
        })
    ));
    assert!(matches!(
        options("symbolize=0", "/bin/sym"),
        Err(OptionsError::Conflict {
            key: "symbolize",
            ..
        })
    ));
}

#[test]
fn what_is_built_can_be_parsed_again() {
    let path = Symbolize::External("/a b/it's:x".into());
    let built = asan("a='1 2'".as_ref(), &path).unwrap();
    let options = parse(ASAN_OPTIONS, built.as_bytes()).unwrap();
    assert_eq!(options.first(), Some(&(&b"a"[..], &b"1 2"[..])));
    assert_eq!(
        options.last(),
        Some(&(&b"external_symbolizer_path"[..], &b"/a b/it's:x"[..]))
    );
}
