/*
 * @file order.rs
 * @brief What the launcher is told to do, as bytes.
 * @author Santiago Caicedo
 * @date 2026-12-28
 * @since 0.8.0
 * @copyright Apache-2.0
 */

//! @brief What the launcher is told to do, as bytes.
//!
//! It travels in a sealed memory file and not in the arguments, which every program
//! of the machine can read and which have a limit on their size. The launcher does
//! not trust it: every length is checked, and an order with one byte too many or too
//! few is refused as a whole.
//!
//! An order is the same for each start of the same target. What is new each time are the
//! descriptors and the temporary directory of the host, and these are in the arguments.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::PathBuf;

use super::{Landlock, Layers, Sandbox};
use crate::spawn::{CoreDumps, Limits};

/// @brief The start of every order. The launcher can be another program than the
/// fuzzer, so the version has to be the same.
const START: &[u8] = concat!("splicefuzz launcher ", env!("CARGO_PKG_VERSION"), "\n").as_bytes();

/// @brief The number of the first descriptor that a target inherits in a sandbox. The
/// others follow it, so that what a target is told is the same each time.
pub(crate) const FIRST_INHERITED: i32 = 3;

/// @brief Everything that the launcher has to know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Order {
    /// @brief The sandbox. The path of the launcher is not part of the order.
    pub(crate) sandbox: Sandbox,
    /// @brief The only temporary directory of the target, if nothing is mounted. It is
    /// not part of the order: the launcher puts it here.
    pub(crate) scratch: Option<PathBuf>,
    /// @brief The working directory of the target, if it has a path.
    pub(crate) directory: Option<PathBuf>,
    /// @brief The program, as the target is told.
    pub(crate) program: PathBuf,
    /// @brief The same program, absolute and without links.
    pub(crate) resolved: PathBuf,
    /// @brief The arguments, without the name of the program.
    pub(crate) args: Vec<OsString>,
    /// @brief The environment.
    pub(crate) env: Vec<(OsString, OsString)>,
    /// @brief How many descriptors the target inherits. Their numbers are the ones from
    /// [`FIRST_INHERITED`] on.
    pub(crate) inherit: usize,
    /// @brief Whether the target may leave a core dump.
    pub(crate) core_dumps: CoreDumps,
    /// @brief What the target may use. The launcher itself has no such limits.
    pub(crate) limits: Limits,
}

impl Order {
    /// @brief Writes the order.
    ///
    /// @return Its bytes.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut writer = Writer(START.to_vec());
        let sandbox = &self.sandbox;
        writer.0.push(sandbox.layers.0);
        writer.number(sandbox.temporary_size);
        writer.optional(sandbox.processes);
        writer.number(sandbox.landlock.map_or(0, Landlock::version).into());
        for paths in [
            &sandbox.temporary,
            &sandbox.hidden,
            &sandbox.shown,
            &sandbox.writable,
        ] {
            writer.list(paths.iter().map(|path| path.as_os_str()));
        }
        writer.list(self.directory.as_ref().map(|path| path.as_os_str()));
        writer.text(self.program.as_os_str());
        writer.text(self.resolved.as_os_str());
        writer.list(self.args.iter().map(OsString::as_os_str));
        writer.list(self.env.iter().map(|(name, _)| name.as_os_str()));
        writer.list(self.env.iter().map(|(_, value)| value.as_os_str()));
        writer.number(self.inherit as u64);
        writer.0.push(u8::from(self.core_dumps == CoreDumps::Allow));
        writer.optional(self.limits.file_size);
        writer.optional(self.limits.address_space);
        writer.0
    }

    /// @brief Reads an order.
    ///
    /// @param bytes The bytes.
    ///
    /// @return The order, or `None` if it is not exactly one of this version.
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let mut reader = Reader(bytes.strip_prefix(START)?);
        let layers = Layers::from_bits(reader.byte()?)?;
        let temporary_size = reader.number()?;
        let processes = reader.optional()?;
        let landlock = match u32::try_from(reader.number()?).ok()? {
            0 => None,
            version => Some(Landlock::new(version)?),
        };
        let mut paths = || -> Option<Vec<PathBuf>> {
            let list: Vec<PathBuf> = reader.list()?.into_iter().map(PathBuf::from).collect();
            list.iter().all(|path| path.is_absolute()).then_some(list)
        };
        let sandbox = Sandbox {
            launcher: PathBuf::new(),
            layers,
            temporary: paths()?,
            temporary_size,
            hidden: paths()?,
            shown: paths()?,
            writable: paths()?,
            landlock,
            processes,
            auxiliary: None,
        };
        let mut directory = paths()?;
        if directory.len() > 1 {
            return None;
        }
        let directory = directory.pop();
        let program = PathBuf::from(reader.text()?);
        let resolved = PathBuf::from(reader.text()?);
        let args = reader.list()?;
        let names = reader.list()?;
        let values = reader.list()?;
        let inherit = usize::try_from(reader.number()?).ok()?;
        let core_dumps = match reader.byte()? {
            0 => CoreDumps::Suppress,
            1 => CoreDumps::Allow,
            _ => return None,
        };
        let limits = Limits {
            file_size: reader.optional()?,
            address_space: reader.optional()?,
        };
        let valid = reader.0.is_empty() && names.len() == values.len() && resolved.is_absolute();
        valid.then(|| Self {
            sandbox,
            scratch: None,
            directory,
            program,
            resolved,
            args,
            env: names.into_iter().zip(values).collect(),
            inherit,
            core_dumps,
            limits,
        })
    }
}

/// @brief Appends values to some bytes.
struct Writer(Vec<u8>);

impl Writer {
    /// @brief Writes a number.
    ///
    /// @param number The number.
    fn number(&mut self, number: u64) {
        self.0.extend_from_slice(&number.to_le_bytes());
    }

    /// @brief Writes a number that can be missing.
    ///
    /// @param number The number.
    fn optional(&mut self, number: Option<u64>) {
        self.0.push(u8::from(number.is_some()));
        self.number(number.unwrap_or(0));
    }

    /// @brief Writes a text and its length.
    ///
    /// @param text The text.
    fn text(&mut self, text: &OsStr) {
        self.number(text.len() as u64);
        self.0.extend_from_slice(text.as_bytes());
    }

    /// @brief Writes several texts and how many there are.
    ///
    /// @param texts The texts.
    fn list<'text>(&mut self, texts: impl IntoIterator<Item = &'text OsStr>) {
        let texts: Vec<&OsStr> = texts.into_iter().collect();
        self.number(texts.len() as u64);
        for text in texts {
            self.text(text);
        }
    }
}

/// @brief Takes values from some bytes. Every function gives `None` if they are not
/// there.
struct Reader<'bytes>(&'bytes [u8]);

impl Reader<'_> {
    /// @brief Takes one byte.
    ///
    /// @return The byte.
    fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }

    /// @brief Takes a number.
    ///
    /// @return The number.
    fn number(&mut self) -> Option<u64> {
        let (first, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(u64::from_le_bytes(*first))
    }

    /// @brief Takes a number that can be missing.
    ///
    /// @return The number, or nothing in its place.
    #[allow(clippy::option_option)]
    fn optional(&mut self) -> Option<Option<u64>> {
        match (self.byte()?, self.number()?) {
            (0, 0) => Some(None),
            (1, number) => Some(Some(number)),
            _ => None,
        }
    }

    /// @brief Takes a text. It has no zero byte, because the kernel would cut it
    /// there.
    ///
    /// @return The text.
    fn text(&mut self) -> Option<OsString> {
        let len = usize::try_from(self.number()?).ok()?;
        let (text, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        (!text.contains(&0)).then(|| OsString::from_vec(text.to_vec()))
    }

    /// @brief Takes several texts.
    ///
    /// @return The texts.
    fn list(&mut self) -> Option<Vec<OsString>> {
        // Each one takes bytes, so a count that lies ends the loop early.
        let count = self.number()?;
        let mut texts = Vec::new();
        for _ in 0..count {
            texts.push(self.text()?);
        }
        Some(texts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::Layer;

    /// @brief An order with something in every field.
    fn order() -> Order {
        Order {
            sandbox: Sandbox {
                launcher: PathBuf::new(),
                layers: Layer::ALL.into_iter().fold(Layers::default(), Layers::with),
                temporary: vec!["/tmp".into()],
                temporary_size: 1 << 26,
                hidden: vec!["/a".into(), "/b".into()],
                shown: vec!["/a/c".into()],
                writable: vec!["/b/w".into(), "/w".into()],
                landlock: Landlock::new(8),
                processes: Some(256),
                auxiliary: None,
            },
            scratch: None,
            directory: Some("/work".into()),
            program: "./program".into(),
            resolved: "/work/program".into(),
            args: vec!["".into(), "two words".into(), OsString::from_vec(vec![255])],
            env: vec![("A".into(), "b=c".into()), ("B".into(), "".into())],
            inherit: 2,
            core_dumps: CoreDumps::Allow,
            limits: Limits {
                file_size: Some(u64::MAX),
                address_space: None,
            },
        }
    }

    #[test]
    fn an_order_survives_the_trip() {
        let mut order = order();
        assert_eq!(Order::decode(&order.encode()), Some(order.clone()));
        order.directory = None;
        order.sandbox.landlock = None;
        order.core_dumps = CoreDumps::Suppress;
        order.env.clear();
        assert_eq!(Order::decode(&order.encode()), Some(order));
    }

    #[test]
    fn an_order_that_was_cut_or_changed_is_refused_or_is_another_one() {
        let order = order();
        let bytes = order.encode();
        for len in 0..bytes.len() {
            assert_eq!(Order::decode(&bytes[..len]), None, "{len}");
        }
        assert_eq!(Order::decode(&[&bytes[..], &[0]].concat()), None);
        for place in 0..bytes.len() {
            for bit in 0..8 {
                let mut changed = bytes.clone();
                changed[place] ^= 1 << bit;
                // It never panics and never asks for the memory that a length says.
                assert_ne!(Order::decode(&changed), Some(order.clone()), "{place}");
            }
        }
    }

    #[test]
    fn an_order_of_another_version_or_with_a_relative_path_is_refused() {
        let bytes = order().encode();
        let other = [b"splicefuzz launcher 0.0.0\n", &bytes[START.len()..]].concat();
        assert_eq!(Order::decode(&other), None);
        let change = |change: fn(&mut Order)| {
            let mut order = order();
            change(&mut order);
            Order::decode(&order.encode())
        };
        assert_eq!(change(|order| order.sandbox.hidden.push("x".into())), None);
        assert_eq!(
            change(|order| order.sandbox.writable.push("x".into())),
            None
        );
        assert_eq!(change(|order| order.resolved = "program".into()), None);
        assert_eq!(change(|order| order.directory = Some("x".into())), None);
        assert_eq!(change(|order| order.args.push("a\0b".into())), None);
    }
}
