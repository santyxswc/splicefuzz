/*
 * @file tests.rs
 * @brief Tests of the normalization of names.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

use alloc::string::String;

use super::normalize;

/// @brief Checks a table of names.
///
/// @param table Pairs of a name and its short form.
#[track_caller]
fn check(table: &[(&str, &str)]) {
    for (name, short) in table {
        let found = normalize(name.as_bytes());
        assert_eq!(String::from_utf8_lossy(&found), *short, "{name}");
    }
}

#[test]
fn the_names_of_c_stay() {
    check(&[
        ("main", "main"),
        ("parse_header", "parse_header"),
        ("f.1", "f.1"),
        ("f.isra", "f"),
        ("", ""),
        (".cold", ".cold"),
        ("a.b.c", "a.b.c"),
        (
            "__libc_start_call_main libc-start.o",
            "__libc_start_call_main",
        ),
        ("f.cold f.o", "f"),
    ]);
}

#[test]
fn the_copies_of_the_compiler_are_the_function() {
    check(&[
        ("f.cold", "f"),
        ("f.part.0", "f"),
        ("f.isra.12", "f"),
        ("f.constprop.0", "f"),
        ("f.constprop.0.isra.1.cold", "f"),
        ("f.llvm.1234567890", "f"),
        ("f.lto_priv.0", "f"),
        ("f.specialized.2.llvm.77", "f"),
        ("f(int) (.cold)", "f"),
        ("f(int) (.part.3)", "f"),
        ("f(int) [clone .isra.0] [clone .cold]", "f"),
        ("f.coldest", "f.coldest"),
        ("f.party.0", "f.party.0"),
        // What follows is not the number of a copy.
        ("f.part.x", "f.part.x"),
        ("f.part.", "f.part."),
    ]);
}

#[test]
fn templates_parameters_and_results_are_left_out() {
    check(&[
        ("a::b(int, char*)", "a::b"),
        (
            "(anonymous namespace)::Box<int>::get(unsigned long) const",
            "(anonymous namespace)::Box<>::get",
        ),
        (
            "int twice<int>((anonymous namespace)::Box<int> const&, unsigned long)",
            "twice<>",
        ),
        (
            "std::vector<std::pair<int, int>, std::allocator<int> >::at(unsigned long)",
            "std::vector<>::at",
        ),
        ("void f<(Color)1>(int)", "f<>"),
        ("f(void (*)(int))", "f"),
        ("a::f() volatile &", "a::f"),
    ]);
}

#[test]
fn a_lambda_keeps_its_number_and_the_function_around_it() {
    check(&[
        (
            "main::$_0::operator()(unsigned long) const",
            "main::$_0::operator()",
        ),
        (
            "run(int)::{lambda(int)#2}::operator()(int) const",
            "run::{lambda#2}::operator()",
        ),
    ]);
}

#[test]
fn operators_are_not_taken_for_brackets() {
    check(&[
        ("operator new(unsigned long)", "operator new"),
        ("operator delete[](void*)", "operator delete[]"),
        ("A::operator<(A const&) const", "A::operator<"),
        (
            "std::ostream& operator<< <char>(std::ostream&, char)",
            "operator<< <>",
        ),
        ("A::operator->() const", "A::operator->"),
        (
            "A::operator unsigned long() const",
            "A::operator unsigned long",
        ),
        ("A::operator[](int)", "A::operator[]"),
        (
            "A::operator Box<int> const&() const",
            "A::operator Box<> const&",
        ),
        ("my_operator(int)", "my_operator"),
        ("operators::f(int)", "operators::f"),
        // Types with the word in their name, before the function that returns them.
        ("my_operator<int> f<char>(int)", "f<>"),
        ("operators<int> f<char>(int)", "f<>"),
        ("operator_t<int> f<char>(int)", "f<>"),
    ]);
}

#[test]
fn what_cannot_be_understood_stays() {
    check(&[
        ("f(", "f("),
        ("f<int", "f<int"),
        ("f(<)", "f(<)"),
        ("f<)>(int)", "f<)>(int)"),
        ("(int)", "(int)"),
        ("a< b> ", "a< b> "),
    ]);
}

#[test]
fn a_very_deep_name_does_not_use_the_stack() {
    let name = "<".repeat(1 << 20);
    assert_eq!(normalize(name.as_bytes()), name.as_bytes());
}
