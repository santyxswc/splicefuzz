/*
 * @file kind.rs
 * @brief The kinds of error that AddressSanitizer reports.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief The kinds of error that AddressSanitizer reports.

use core::fmt;

use crate::Text;

/// @brief Kind of error of a report.
///
/// `Display` writes the name that the summary of a report uses, such as
/// `heap-use-after-free` or `SEGV`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorKind {
    /// @brief Access past the end, or before the start, of a heap block.
    HeapBufferOverflow,
    /// @brief Access past the end of a local variable.
    StackBufferOverflow,
    /// @brief Access before the start of a local variable.
    StackBufferUnderflow,
    /// @brief Access outside a variable-length array or an `alloca` block.
    DynamicStackBufferOverflow,
    /// @brief Access outside a global variable.
    GlobalBufferOverflow,
    /// @brief Access to memory that a container reserved and does not use.
    ContainerOverflow,
    /// @brief Access past a field, inside the same object.
    IntraObjectOverflow,
    /// @brief Access to a freed block.
    HeapUseAfterFree,
    /// @brief Access to a local variable of a function that returned.
    StackUseAfterReturn,
    /// @brief Access to a local variable outside its scope.
    StackUseAfterScope,
    /// @brief Access to memory that the program had poisoned.
    UseAfterPoison,
    /// @brief Access to poisoned memory of a type the runtime does not know.
    UnknownCrash,
    /// @brief Free of a block that was free already.
    DoubleFree,
    /// @brief Free of an address that is not the start of a block.
    BadFree,
    /// @brief Free with a function that does not match the allocation, such as `free` after `new`.
    AllocDeallocMismatch,
    /// @brief `delete` of a type with another size than the one allocated.
    NewDeleteTypeMismatch,
    /// @brief Request for more memory than the allocator supports.
    AllocationSizeTooBig,
    /// @brief `calloc` whose total size does not fit in `size_t`.
    CallocOverflow,
    /// @brief The allocator got no memory from the system.
    OutOfMemory,
    /// @brief Negative size given to a function such as `memmove`.
    NegativeSizeParam,
    /// @brief `memcpy` between blocks that overlap.
    MemcpyParamOverlap,
    /// @brief Comparison or subtraction of pointers to different objects.
    InvalidPointerPair,
    /// @brief Use of a global that is not initialized yet.
    InitializationOrderFiasco,
    /// @brief Two different globals with the same name.
    OdrViolation,
    /// @brief The stack is exhausted, typically by recursion.
    StackOverflow,
    /// @brief Signal SIGSEGV: access to memory that is not mapped or not permitted.
    Segv,
    /// @brief Signal SIGBUS.
    Bus,
    /// @brief Signal SIGFPE, typically an integer division by zero.
    Fpe,
    /// @brief Signal SIGILL, typically a trap that the compiler placed.
    Ill,
    /// @brief Signal SIGABRT, typically a failed assertion.
    Abrt,
    /// @brief Signal SIGTRAP.
    Trap,
    /// @brief A kind that this version does not know, with the words of the
    /// header.
    Other(Text),
}

impl ErrorKind {
    /// @brief Recognizes the words with which a header names the error.
    ///
    /// They are not always the name of the kind: the header of a
    /// [`ErrorKind::BadFree`] says `attempting free`.
    ///
    /// @param phrase The words.
    ///
    /// @param max_name_len How many bytes of an unknown one are kept.
    ///
    /// @return The kind.
    pub(super) fn from_phrase(phrase: &[u8], max_name_len: usize) -> Self {
        match phrase {
            b"heap-buffer-overflow" => Self::HeapBufferOverflow,
            b"stack-buffer-overflow" => Self::StackBufferOverflow,
            b"stack-buffer-underflow" => Self::StackBufferUnderflow,
            b"dynamic-stack-buffer-overflow" => Self::DynamicStackBufferOverflow,
            b"global-buffer-overflow" => Self::GlobalBufferOverflow,
            b"container-overflow" => Self::ContainerOverflow,
            b"intra-object-overflow" => Self::IntraObjectOverflow,
            b"heap-use-after-free" => Self::HeapUseAfterFree,
            b"stack-use-after-return" => Self::StackUseAfterReturn,
            b"stack-use-after-scope" => Self::StackUseAfterScope,
            b"use-after-poison" => Self::UseAfterPoison,
            b"unknown-crash" => Self::UnknownCrash,
            b"attempting double-free" => Self::DoubleFree,
            b"attempting free" => Self::BadFree,
            b"alloc-dealloc-mismatch" => Self::AllocDeallocMismatch,
            b"new-delete-type-mismatch" => Self::NewDeleteTypeMismatch,
            b"requested allocation size" => Self::AllocationSizeTooBig,
            b"calloc parameters overflow" => Self::CallocOverflow,
            b"out of memory" | b"allocator is out of memory trying to allocate" => {
                Self::OutOfMemory
            }
            b"negative-size-param" => Self::NegativeSizeParam,
            b"memcpy-param-overlap" => Self::MemcpyParamOverlap,
            b"invalid-pointer-pair" => Self::InvalidPointerPair,
            b"initialization-order-fiasco" => Self::InitializationOrderFiasco,
            b"odr-violation" => Self::OdrViolation,
            b"stack-overflow" => Self::StackOverflow,
            b"SEGV" => Self::Segv,
            b"BUS" => Self::Bus,
            b"FPE" => Self::Fpe,
            b"ILL" => Self::Ill,
            b"ABRT" => Self::Abrt,
            b"TRAP" => Self::Trap,
            _ => Self::Other(Text::new(phrase, max_name_len)),
        }
    }
}

impl ErrorKind {
    /// @brief Gives the name of the kind.
    ///
    /// @return The name that the summary of a report uses, or `None` for
    /// [`ErrorKind::Other`], whose words come from the target.
    #[must_use]
    pub const fn name(&self) -> Option<&'static str> {
        Some(match self {
            Self::HeapBufferOverflow => "heap-buffer-overflow",
            Self::StackBufferOverflow => "stack-buffer-overflow",
            Self::StackBufferUnderflow => "stack-buffer-underflow",
            Self::DynamicStackBufferOverflow => "dynamic-stack-buffer-overflow",
            Self::GlobalBufferOverflow => "global-buffer-overflow",
            Self::ContainerOverflow => "container-overflow",
            Self::IntraObjectOverflow => "intra-object-overflow",
            Self::HeapUseAfterFree => "heap-use-after-free",
            Self::StackUseAfterReturn => "stack-use-after-return",
            Self::StackUseAfterScope => "stack-use-after-scope",
            Self::UseAfterPoison => "use-after-poison",
            Self::UnknownCrash => "unknown-crash",
            Self::DoubleFree => "double-free",
            Self::BadFree => "bad-free",
            Self::AllocDeallocMismatch => "alloc-dealloc-mismatch",
            Self::NewDeleteTypeMismatch => "new-delete-type-mismatch",
            Self::AllocationSizeTooBig => "allocation-size-too-big",
            Self::CallocOverflow => "calloc-overflow",
            Self::OutOfMemory => "out-of-memory",
            Self::NegativeSizeParam => "negative-size-param",
            Self::MemcpyParamOverlap => "memcpy-param-overlap",
            Self::InvalidPointerPair => "invalid-pointer-pair",
            Self::InitializationOrderFiasco => "initialization-order-fiasco",
            Self::OdrViolation => "odr-violation",
            Self::StackOverflow => "stack-overflow",
            Self::Segv => "SEGV",
            Self::Bus => "BUS",
            Self::Fpe => "FPE",
            Self::Ill => "ILL",
            Self::Abrt => "ABRT",
            Self::Trap => "TRAP",
            Self::Other(_) => return None,
        })
    }
}

impl fmt::Display for ErrorKind {
    /// @brief Writes the name of the kind. An unknown one is escaped.
    ///
    /// @param f Destination.
    ///
    /// @return The result of writing.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self, self.name()) {
            (Self::Other(text), _) => write!(f, "{text}"),
            (_, name) => f.write_str(name.unwrap_or_default()),
        }
    }
}
