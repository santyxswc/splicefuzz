/*
 * @file tests.rs
 * @brief Tests of what is added to the arguments of a compiler, without one.
 * @author Santiago Caicedo
 * @date 2026-12-26
 * @since 0.3.0
 * @copyright Apache-2.0
 */

//! @brief Tests of what is added to the arguments of a compiler, without one.

use super::*;
use crate::cc::Language;

/// @brief Splits a command line at its spaces.
fn options(line: &str) -> CcOptions {
    let args = line.split_whitespace().map(OsString::from).collect();
    CcOptions::new(Language::C, args)
}

/// @brief Joins arguments with spaces.
fn joined<T: AsRef<OsStr>>(words: &[T]) -> String {
    let words: Vec<&str> = words
        .iter()
        .map(|word| word.as_ref().to_str().unwrap())
        .collect();
    words.join(" ")
}

/// @brief Gives the options of the machine that the runtime gets, or `None` if
/// it is not needed.
fn machine(line: &str) -> Option<String> {
    Plan::new(&options(line)).runtime().map(joined)
}

#[test]
fn a_command_that_links_a_program_needs_the_runtime() {
    for line in [
        "a.c",
        "a.c -o a",
        "a.o b.o -lm -o a",
        "-O2 -MD -MF a.d a.c",
        "-x c -",
        "-x c /dev/null",
        "@files.rsp",
        "-o -c a.c",
        "-Xclang -c a.c",
        "-I -shared a.c",
        "-- a.c",
        "-- -c",
        "a.h a.c",
        "-x c-header a.x -x none a.c",
        "-static-pie a.c",
        "-Wl,-z,relro,-soname,x a.c",
        "-z now a.o",
        "-xc a.h",
    ] {
        assert_eq!(machine(line).as_deref(), Some(""), "{line}");
    }
}

#[test]
fn a_command_that_links_no_program_does_not() {
    for line in [
        "",
        "-c a.c",
        "a.c -c",
        "-S a.c",
        "-E a.c",
        "-M a.c",
        "-MM a.c",
        "-fsyntax-only a.c",
        "--compile a.c",
        "--analyze a.c",
        "-shared a.o -o a.so",
        "--shared a.o",
        "-r a.o b.o -o c.o",
        "-Wl,-shared a.o",
        "-Wl,-x,-r a.o",
        "-Xlinker -r a.o",
        "-Xlinker --relocatable a.o",
        "--for-linker -shared a.o",
        "-v",
        "--version",
        "-dumpmachine",
        "-print-prog-name=ld a.c",
        "--print-search-dirs",
        // The value of an option is not an input.
        "-o a.out",
        "-I include -D NAME -target x86_64-linux-gnu -v",
        "-Xlinker",
        "a.h",
        "-x c++-header a.x",
        "-xc-header a.c",
        "-cc1 a.c",
        "-cc1as a.s",
    ] {
        assert_eq!(machine(line), None, "{line}");
    }
}

#[test]
fn the_runtime_is_for_the_same_machine() {
    for (line, expected) in [
        ("-m32 a.c -O2", "-m32"),
        (
            "-O2 --target=aarch64-linux-gnu a.c",
            "--target=aarch64-linux-gnu",
        ),
        ("-target aarch64-linux-gnu a.c", "-target aarch64-linux-gnu"),
        ("--sysroot /s a.c --sysroot=/t", "--sysroot /s --sysroot=/t"),
        ("-isysroot /s -B /b -B/c a.c", "-isysroot /s -B /b -B/c"),
        (
            "-march=native -mllvm -x -mllvm=-y -MD -mthread-model single a.c",
            "-march=native -mthread-model single",
        ),
        (
            "--gcc-toolchain=/g --config f --config=g --no-default-config a.c",
            "--gcc-toolchain=/g --config f --config=g --no-default-config",
        ),
        (
            "-resource-dir /r -resource-dir=/q -fcf-protection=full a.c",
            "-resource-dir /r -resource-dir=/q -fcf-protection=full",
        ),
        ("-DX -std=c99 -fsanitize=thread -flto -I m a.c", ""),
        // After it there are only inputs, and this one has a strange name.
        ("-- -m32", ""),
    ] {
        assert_eq!(machine(line).as_deref(), Some(expected), "{line}");
    }
    for (cmp, option) in [(false, ""), (true, " -DSPLICEFUZZ_WITH_LOG")] {
        let arguments = runtime_arguments(
            &[OsStr::new("-m32")],
            cmp,
            Path::new("/t/runtime.c"),
            Path::new("/t/runtime.o"),
        );
        assert_eq!(
            joined(&arguments),
            format!(
                "-m32 -x c -std=c11 -O2 -fPIC{option} -fno-sanitize=all -c -o /t/runtime.o \
                 /t/runtime.c"
            )
        );
    }
}

#[test]
fn the_comparison_log_adds_its_options_and_changes_no_other() {
    let log = "-fno-builtin-memcmp -fno-builtin-bcmp -fno-builtin-strcmp \
               -fno-builtin-strncmp -fno-builtin-strcasecmp -fno-builtin-strncasecmp \
               -Wl,--wrap=memcmp -Wl,--wrap=bcmp -Wl,--wrap=strcmp -Wl,--wrap=strncmp \
               -Wl,--wrap=strcasecmp -Wl,--wrap=strncasecmp";
    let instrumented = "-fsanitize-coverage=trace-cmp";
    let exported = "-Wl,--export-dynamic-symbol=__wrap_*";
    for (line, links) in [
        ("a.c -o a", true),
        ("-g -c a.c", false),
        ("-shared a.o -o a.so", false),
        ("-g -O2 -fsanitize=fuzzer a.c", true),
    ] {
        for (asan, ubsan) in [(false, false), (true, false), (false, true), (true, true)] {
            let without = CcOptions {
                asan,
                ubsan,
                ..options(line)
            };
            let with = CcOptions {
                cmp: true,
                ..without.clone()
            };
            let [without, with] = [without, with].map(|options| {
                let arguments = Plan::new(&options).arguments(&["/t/a.o".into()]);
                joined(&arguments)
            });
            assert!(!without.contains("cmp"), "{without}");
            assert!(with.contains(log), "{with}");
            assert_eq!(with.contains(exported), links, "{with}");
            let mut rest = with;
            for added in [log, instrumented, exported] {
                rest = rest.replacen(&format!("{added} "), "", 1);
            }
            assert_eq!(rest, without);
        }
    }
    // The compiler calls itself with it, and everything is already there.
    let internal = CcOptions {
        cmp: true,
        ..options("-cc1 -emit-obj a.c")
    };
    assert_eq!(
        joined(&Plan::new(&internal).arguments(&[])),
        "-cc1 -emit-obj a.c"
    );
}

#[test]
fn options_come_first_the_runtime_last_and_the_rest_is_untouched() {
    let plain = options("-x c a.c -o a");
    assert_eq!(
        joined(&Plan::new(&plain).arguments(&["/t/a.o".into(), "/t/b.o".into()])),
        "--start-no-unused-arguments -fsanitize-coverage=trace-pc-guard,pc-table \
         -fno-omit-frame-pointer -gline-tables-only \
         -Wl,--export-dynamic-symbol=__sanitizer_cov_* -fno-sanitize-link-runtime \
         --end-no-unused-arguments -x c a.c -o a \
         --start-no-unused-arguments -Xlinker /t/a.o -Xlinker /t/b.o \
         --end-no-unused-arguments"
    );
    // After a `--` there can be no option.
    let inputs = joined(&Plan::new(&options("-O1 -- a.c")).arguments(&["/t/a.o".into()]));
    assert!(
        inputs.ends_with(
            "-O1 --start-no-unused-arguments -Xlinker /t/a.o --end-no-unused-arguments -- a.c"
        ),
        "{inputs}"
    );
    let both = CcOptions {
        asan: true,
        ubsan: true,
        ..options("-g -c a.c")
    };
    assert_eq!(
        joined(&Plan::new(&both).arguments(&[])),
        "--start-no-unused-arguments -fsanitize-coverage=trace-pc-guard,pc-table \
         -fno-omit-frame-pointer -fsanitize=address -fsanitize=undefined \
         -fno-sanitize-recover=all --end-no-unused-arguments -g -c a.c"
    );
    let internal = options("-cc1 -emit-obj a.c");
    assert_eq!(
        joined(&Plan::new(&internal).arguments(&[])),
        "-cc1 -emit-obj a.c"
    );
}

#[test]
fn a_debug_level_of_the_user_is_the_only_one() {
    let adds = |line: &str| {
        let options = options(line);
        joined(&Plan::new(&options).arguments(&[])).contains("-gline-tables-only")
    };
    for line in [
        "-g a.c",
        "-g0 a.c",
        "-g3 a.c",
        "-ggdb a.c",
        "-ggdb3 a.c",
        "-gdwarf-4 a.c",
        "-gline-directives-only a.c",
    ] {
        assert!(!adds(line), "{line}");
    }
    for line in [
        "a.c",
        "-gsplit-dwarf a.c",
        "-gz a.c",
        "-gno-column-info a.c",
        "-D -g a.c",
    ] {
        assert!(adds(line), "{line}");
    }
}

#[test]
fn the_runtime_of_a_sanitizer_is_linked_only_with_one() {
    let leaves_out = |options: &CcOptions| {
        joined(&Plan::new(options).arguments(&[])).contains("-fno-sanitize-link-runtime")
    };
    assert!(leaves_out(&options("a.c")));
    assert!(leaves_out(&options("-fno-sanitize=all a.o")));
    // Nothing is linked.
    assert!(!leaves_out(&options("-c a.c")));
    assert!(!leaves_out(&options("a.o -fsanitize=memory")));
    let asan = CcOptions {
        asan: true,
        ..options("a.c")
    };
    let ubsan = CcOptions {
        ubsan: true,
        ..options("a.c")
    };
    assert!(!leaves_out(&asan) && !leaves_out(&ubsan));
}

#[test]
fn libfuzzer_is_replaced_and_the_other_sanitizers_stay() {
    for (line, driver, passed) in [
        ("-fsanitize=fuzzer a.c", true, "a.c"),
        (
            "-fsanitize=fuzzer,address a.c",
            true,
            "-fsanitize=address a.c",
        ),
        (
            "-fsanitize=address,fuzzer,undefined a.c -o a",
            true,
            "-fsanitize=address,undefined a.c -o a",
        ),
        ("-fsanitize=fuzzer-no-link a.c", false, "a.c"),
        (
            "-fsanitize=fuzzer-no-link,memory a.c",
            false,
            "-fsanitize=memory a.c",
        ),
        // The last word counts, as for clang.
        (
            "-fsanitize=fuzzer -fno-sanitize=fuzzer a.c",
            false,
            "-fno-sanitize=fuzzer a.c",
        ),
        (
            "-fsanitize=fuzzer -fno-sanitize=all a.c",
            false,
            "-fno-sanitize=all a.c",
        ),
        (
            "-fno-sanitize=all -fsanitize=fuzzer a.c",
            true,
            "-fno-sanitize=all a.c",
        ),
        (
            "-fsanitize=fuzzer -fno-sanitize=address a.c",
            true,
            "-fno-sanitize=address a.c",
        ),
        // It is only an option where an option can be.
        (
            "-o -fsanitize=fuzzer a.c",
            false,
            "-o -fsanitize=fuzzer a.c",
        ),
        (
            "-Xclang -fsanitize=fuzzer a.c",
            false,
            "-Xclang -fsanitize=fuzzer a.c",
        ),
        ("-- -fsanitize=fuzzer", false, "-- -fsanitize=fuzzer"),
        // Nothing is linked, or no program is.
        ("-fsanitize=fuzzer -c a.c", false, "-c a.c"),
        ("-fsanitize=fuzzer -shared a.c", false, "-shared a.c"),
        // An error of the user stays one.
        ("-fsanitize= a.c", false, "-fsanitize= a.c"),
        ("a.c", false, "a.c"),
    ] {
        let options = options(line);
        let plan = Plan::new(&options);
        assert_eq!(plan.driver(), driver, "{line}");
        let arguments = joined(&plan.arguments(&[]));
        let (_, rest) = arguments.split_once("--end-no-unused-arguments ").unwrap();
        assert_eq!(rest, passed, "{line}");
    }
    // Alone it needs no runtime of a sanitizer.
    let alone = options("-fsanitize=fuzzer a.o");
    let arguments = joined(&Plan::new(&alone).arguments(&[]));
    assert!(arguments.contains("-fno-sanitize-link-runtime"));
}

#[test]
fn the_driver_can_be_asked_for_with_an_option() {
    let asks = |line: &str| {
        let options = CcOptions {
            driver: true,
            ..options(line)
        };
        Plan::new(&options).driver()
    };
    assert!(asks("a.o -o a"));
    assert!(asks("-fno-sanitize=fuzzer a.o"));
    for line in ["-c a.c", "-shared a.o", "--version", "-cc1 a.c"] {
        assert!(!asks(line), "{line}");
    }
}
