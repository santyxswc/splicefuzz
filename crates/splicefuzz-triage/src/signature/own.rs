/*
 * @file own.rs
 * @brief Which frames of a stack are of the program.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.7.0
 * @copyright Apache-2.0
 */

//! @brief Which frames of a stack are of the program.
//!
//! A frame is not of the program if its module is the C library or the runtime of a
//! sanitizer, or if its function has a name of theirs. The second rule is for a static
//! program and for a runtime that is linked into it, which is what clang does.

use crate::Frame;

/// @brief How the file names of the libraries start that are left out.
const MODULES: [&[u8]; 17] = [
    b"libc.so",
    b"libc-",
    b"libc.musl",
    b"libm.so",
    b"libm-",
    b"libmvec",
    b"libpthread",
    b"libdl.so",
    b"libdl-",
    b"librt.so",
    b"librt-",
    b"ld-linux",
    b"ld-musl",
    b"ld-2.",
    b"libclang_rt.",
    b"libasan.so",
    b"libubsan.so",
];

/// @brief How the names of functions start that are left out.
const PREFIXES: [&[u8]; 28] = [
    // The runtimes of the sanitizers.
    b"__asan_",
    b"__asan::",
    b"__ubsan_",
    b"__ubsan::",
    b"__sanitizer_",
    b"__sanitizer::",
    b"__interceptor_",
    b"___interceptor_",
    b"__interception::",
    b"__lsan_",
    b"__lsan::",
    b"__msan_",
    b"__msan::",
    // The runtime of splicefuzz.
    b"splicefuzz_",
    // The C library.
    b"__libc_",
    b"__GI_",
    b"__pthread_",
    b"__assert_",
    b"__fortify_",
    b"__stack_chk_",
    b"_IO_",
    b"_int_",
    b"malloc_printerr",
    // How a C++ program ends.
    b"__cxxabiv1::",
    b"__cxa_",
    b"__gnu_cxx::__verbose_terminate_handler",
    b"std::terminate",
    b"std::__terminate",
];

/// @brief Names that are left out: how a program starts and ends, and the functions of
/// the C library that the sanitizers replace or that call them. Sorted.
const NAMES: [&[u8]; 145] = [
    b"MemcmpInterceptorCommon",
    b"StrstrCheck",
    b"StrtolFixAndCheck",
    b"_Exit",
    b"_exit",
    b"_start",
    b"abort",
    b"aligned_alloc",
    b"asprintf",
    b"atoi",
    b"atol",
    b"atoll",
    b"bcmp",
    b"bcopy",
    b"bzero",
    b"calloc",
    b"cfree",
    b"clone",
    b"clone3",
    b"exit",
    b"fgets",
    b"fprintf",
    b"fputs",
    b"fread",
    b"free",
    b"fscanf",
    b"fwrite",
    b"gets",
    b"gsignal",
    b"malloc",
    b"malloc_usable_size",
    b"memalign",
    b"memccpy",
    b"memchr",
    b"memcmp",
    b"memcpy",
    b"memmem",
    b"memmove",
    b"mempcpy",
    b"memrchr",
    b"memset",
    b"operator delete",
    b"operator delete[]",
    b"operator new",
    b"operator new[]",
    b"posix_memalign",
    b"pread",
    b"pread64",
    b"printf",
    b"printf_common",
    b"pthread_create",
    b"pthread_kill",
    b"puts",
    b"pvalloc",
    b"pwrite",
    b"pwrite64",
    b"qsort",
    b"qsort_r",
    b"raise",
    b"rawmemchr",
    b"read",
    b"readv",
    b"realloc",
    b"reallocarray",
    b"recv",
    b"recvfrom",
    b"recvmsg",
    b"scanf",
    b"scanf_common",
    b"send",
    b"sendmsg",
    b"sendto",
    b"snprintf",
    b"sprintf",
    b"sscanf",
    b"start_thread",
    b"stpcpy",
    b"stpncpy",
    b"strcasecmp",
    b"strcasestr",
    b"strcat",
    b"strchr",
    b"strchrnul",
    b"strcmp",
    b"strcpy",
    b"strcspn",
    b"strdup",
    b"strerror",
    b"strftime",
    b"strlcat",
    b"strlcpy",
    b"strlen",
    b"strncasecmp",
    b"strncat",
    b"strncmp",
    b"strncpy",
    b"strndup",
    b"strnlen",
    b"strpbrk",
    b"strptime",
    b"strrchr",
    b"strsep",
    b"strspn",
    b"strstr",
    b"strtod",
    b"strtof",
    b"strtoimax",
    b"strtok",
    b"strtok_r",
    b"strtol",
    b"strtold",
    b"strtoll",
    b"strtoul",
    b"strtoull",
    b"strtoumax",
    b"swprintf",
    b"tgkill",
    b"valloc",
    b"vasprintf",
    b"vfprintf",
    b"vfscanf",
    b"vprintf",
    b"vscanf",
    b"vsnprintf",
    b"vsprintf",
    b"vsscanf",
    b"vswprintf",
    b"wcscasecmp",
    b"wcscat",
    b"wcschr",
    b"wcscmp",
    b"wcscpy",
    b"wcsdup",
    b"wcslen",
    b"wcsncat",
    b"wcsncpy",
    b"wcsnlen",
    b"wcsrtombs",
    b"wcstombs",
    b"wmemcmp",
    b"wmemcpy",
    b"wmemmove",
    b"wmemset",
    b"write",
    b"writev",
];

/// @brief The function of a harness of libFuzzer. What called it is the driver, which
/// is another one in each executor.
pub const HARNESS: &[u8] = b"LLVMFuzzerTestOneInput";

/// @brief Tells whether a frame is of the program.
///
/// @param frame The frame.
///
/// @param name The normalized name of its function, if it has one.
///
/// @return `false` for the C library, the runtimes of the sanitizers and the one of
/// splicefuzz.
pub fn is_own(frame: &Frame, name: Option<&[u8]>) -> bool {
    let foreign_module = frame.module.as_ref().is_some_and(|module| {
        let file = base(module.as_bytes());
        file == b"[vdso]" || file.starts_with(b"linux-vdso") || starts_with_any(file, &MODULES)
    });
    !foreign_module && !name.is_some_and(is_foreign_name)
}

/// @brief Tells whether the C library or a runtime has a function with this name.
///
/// @param name The normalized name.
///
/// @return Whether it does, by the lists of this file.
fn is_foreign_name(name: &[u8]) -> bool {
    // The function of the runtime that logs a comparison and calls the original.
    let bare = name.strip_prefix(b"__wrap_").unwrap_or(name);
    // The checked version of a function, such as `__memcpy_chk`.
    let bare = bare
        .strip_prefix(b"__")
        .map_or(bare, |inner| inner.strip_suffix(b"_chk").unwrap_or(bare));
    NAMES.binary_search(&bare).is_ok()
        || starts_with_any(name, &PREFIXES)
        || is_for_one_processor(name)
}

/// @brief Tells whether a name is of a version of a function for some processors, such
/// as `__memmove_avx_unaligned_erms`.
///
/// @param name The name.
///
/// @return Whether it looks like one of glibc.
fn is_for_one_processor(name: &[u8]) -> bool {
    const STARTS: [&[u8]; 4] = [b"__mem", b"__str", b"__wmem", b"__wcs"];
    const PROCESSORS: [&[u8]; 5] = [b"_avx", b"_sse", b"_ssse3", b"_evex", b"_erms"];
    starts_with_any(name, &STARTS)
        && PROCESSORS
            .iter()
            .any(|word| crate::scan::contains(name, word))
}

/// @brief Tells whether a text starts with one of several.
///
/// @param text The text.
///
/// @param starts The starts.
///
/// @return Whether it does.
fn starts_with_any(text: &[u8], starts: &[&[u8]]) -> bool {
    starts.iter().any(|start| text.starts_with(start))
}

/// @brief Takes the last part of a path.
///
/// @param path The path.
///
/// @return What follows the last slash.
pub fn base(path: &[u8]) -> &[u8] {
    crate::scan::rsplit_once(path, b"/").map_or(path, |(_, file)| file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_names_are_sorted_so_that_they_can_be_searched() {
        assert!(NAMES.is_sorted());
    }
}
