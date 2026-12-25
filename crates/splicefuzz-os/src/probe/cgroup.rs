/*
 * @file cgroup.rs
 * @brief Whether this process may limit memory with a control group.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Whether this process may limit memory with a control group.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Component, Path, PathBuf};
use std::{fs, io};

use rustix::fs::Access;

/// @brief What control groups offer to limit the memory of a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryControl {
    /// @brief Version 2 is not mounted, or not where this process can see its
    /// own group.
    NoCgroup2,
    /// @brief Version 2 is mounted, and this process cannot limit memory below
    /// its own group: the controller is not enabled there, or the group belongs
    /// to somebody else.
    NotDelegated,
    /// @brief This process can create groups below its own and limit their
    /// memory.
    Delegated,
}

/// @brief Tells whether this process may limit memory with a control group.
///
/// @return What is offered. Nothing is created to find out.
///
/// @retval `Err(_)` `/proc` is not mounted, or a file of the group cannot be
/// read.
pub fn memory_control() -> io::Result<MemoryControl> {
    let mounts = fs::read("/proc/self/mountinfo")?;
    let groups = fs::read("/proc/self/cgroup")?;
    match own_group(&mounts, &groups) {
        Some(directory) => inspect(&directory),
        None => Ok(MemoryControl::NoCgroup2),
    }
}

/// @brief Looks at the group of this process.
///
/// @param directory Its directory.
///
/// @return Whether memory is delegated.
///
/// @retval `Err(_)` The list of controllers cannot be read.
fn inspect(directory: &Path) -> io::Result<MemoryControl> {
    let controllers = fs::read_to_string(directory.join("cgroup.controllers"))?;
    let enabled = controllers
        .split_ascii_whitespace()
        .any(|controller| controller == "memory");
    // To use a group below, a process creates a directory, enables the
    // controller for it, and moves processes out of the current group.
    let writable = [".", "cgroup.subtree_control", "cgroup.procs"]
        .iter()
        .all(|name| rustix::fs::access(directory.join(name), Access::WRITE_OK).is_ok());
    Ok(if enabled && writable {
        MemoryControl::Delegated
    } else {
        MemoryControl::NotDelegated
    })
}

/// @brief Finds the directory of the group of this process.
///
/// @param mounts Contents of `/proc/self/mountinfo`.
///
/// @param groups Contents of `/proc/self/cgroup`.
///
/// @return The directory, or `None` if version 2 is not mounted or the mount
/// does not show the group.
fn own_group(mounts: &[u8], groups: &[u8]) -> Option<PathBuf> {
    // Version 2 is the hierarchy with number 0 and no list of controllers.
    let group = lines(groups).find_map(|line| line.strip_prefix(b"0::"))?;
    let group = Path::new(OsStr::from_bytes(group));
    lines(mounts).find_map(|line| {
        // The fields are: identifier, parent, device, root, mount point,
        // options, any number of optional fields, a hyphen, and the type.
        let mut fields = line.split(|byte| *byte == b' ');
        let root = unescape(fields.nth(3)?);
        let point = unescape(fields.next()?);
        fields.find(|field| *field == b"-")?;
        if fields.next()? != b"cgroup2" {
            return None;
        }
        let below = group.strip_prefix(root).ok()?;
        // A group outside the cgroup namespace is shown as `/..`.
        below
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
            .then(|| Path::new(&point).join(below))
    })
}

/// @brief Splits a file of `/proc` into lines.
///
/// @param bytes Its contents.
///
/// @return The lines.
fn lines(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    bytes.split(|byte| *byte == b'\n')
}

/// @brief Undoes the escapes of `mountinfo`, which writes a space, a tab, a
/// line feed and a backslash as three octal digits.
///
/// @param field The field.
///
/// @return The path.
fn unescape(field: &[u8]) -> OsString {
    let mut path = Vec::with_capacity(field.len());
    let mut rest = field;
    while let [first, tail @ ..] = rest {
        if let (
            b'\\',
            [
                a @ b'0'..=b'3',
                b @ b'0'..=b'7',
                c @ b'0'..=b'7',
                after @ ..,
            ],
        ) = (first, tail)
        {
            path.push((a - b'0') << 6 | (b - b'0') << 3 | (c - b'0'));
            rest = after;
        } else {
            path.push(*first);
            rest = tail;
        }
    }
    OsString::from_vec(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MOUNTS: &[u8] = b"22 1 8:1 / / rw - ext4 /dev/sda1 rw\n\
        30 22 0:26 / /sys/fs/cgroup rw,nosuid shared:9 - cgroup2 cgroup2 rw\n";

    #[test]
    fn the_group_is_found_below_the_mount() {
        let groups = b"1:name=systemd:/x\n0::/user.slice/app.scope\n";
        assert_eq!(
            own_group(MOUNTS, groups),
            Some("/sys/fs/cgroup/user.slice/app.scope".into())
        );
        assert_eq!(own_group(MOUNTS, b"0::/\n"), Some("/sys/fs/cgroup/".into()));
    }

    #[test]
    fn a_mount_of_a_part_of_the_hierarchy_is_followed() {
        let mounts = b"30 22 0:26 /a\\040b /mnt/c\\134d ro - cgroup2 none rw\n";
        assert_eq!(
            own_group(mounts, b"0::/a b/c\n"),
            Some("/mnt/c\\d/c".into())
        );
        assert_eq!(own_group(mounts, b"0::/other\n"), None);
    }

    #[test]
    fn a_group_that_cannot_be_seen_is_not_guessed() {
        assert_eq!(own_group(MOUNTS, b"0::/../../x\n"), None);
        assert_eq!(own_group(MOUNTS, b"4:memory:/x\n"), None);
        assert_eq!(own_group(b"22 1 8:1 / / rw - ext4 a rw\n", b"0::/\n"), None);
        assert_eq!(own_group(b"broken\n\n", b"0::/\n"), None);
    }

    #[test]
    fn delegation_needs_the_controller_and_the_right_to_write() {
        let directory = std::env::temp_dir().join(format!("cgroup-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        assert!(inspect(&directory).is_err());
        fs::write(directory.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
        assert_eq!(inspect(&directory).unwrap(), MemoryControl::NotDelegated);
        fs::write(directory.join("cgroup.subtree_control"), "").unwrap();
        fs::write(directory.join("cgroup.procs"), "").unwrap();
        assert_eq!(inspect(&directory).unwrap(), MemoryControl::Delegated);
        fs::write(directory.join("cgroup.controllers"), "cpu memory_x\n").unwrap();
        assert_eq!(inspect(&directory).unwrap(), MemoryControl::NotDelegated);
        fs::remove_dir_all(&directory).unwrap();
    }
}
