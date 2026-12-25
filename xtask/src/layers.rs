/*
 * @file layers.rs
 * @brief Checks the dependency rule between the crates of the workspace.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Checks the dependency rule between the crates of the workspace.
//!
//! The rule is data in the root `Cargo.toml`, under
//! `[workspace.metadata.layers.<crate>]`. The reasons are in ADR 0007 and
//! ADR 0010.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Map, Value};

use crate::workspace;

/// @brief What a crate may do, which decides what it may depend on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layer {
    /// @brief Domain and logic, without operating system or I/O.
    Pure,
    /// @brief The only crate where unsafe code is allowed.
    System,
    /// @brief Implements ports on top of the system crate and std.
    Adapter,
    /// @brief The facade and the command line.
    App,
    /// @brief Not shipped.
    Tool,
}

impl Layer {
    /// @brief Every layer, from the inside to the outside.
    const ALL: [Self; 5] = [
        Self::Pure,
        Self::System,
        Self::Adapter,
        Self::App,
        Self::Tool,
    ];

    /// @brief Gives the name that the manifest and the command line use.
    ///
    /// @return The name.
    fn name(self) -> &'static str {
        match self {
            Self::Pure => "pure",
            Self::System => "system",
            Self::Adapter => "adapter",
            Self::App => "app",
            Self::Tool => "tool",
        }
    }

    /// @brief Looks a layer up by its name.
    ///
    /// @param name The name.
    ///
    /// @return The layer, or `None` if there is no such layer.
    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|layer| layer.name() == name)
    }
}

/// @brief Lints that the system crate sets on top of those of the workspace.
/// They make each unsafe operation stand alone, with its own justification.
const SYSTEM_LINTS: [&str; 3] = [
    "rust.unsafe_op_in_unsafe_fn",
    "clippy.undocumented_unsafe_blocks",
    "clippy.multiple_unsafe_ops_per_block",
];

/// @brief The lint that the system crate sets as it needs.
const UNSAFE_CODE: &str = "rust.unsafe_code";

/// @brief Lints of a manifest: name with its group, and value as written,
/// without spaces.
type Lints = BTreeMap<String, String>;

/// @brief What the rule says about one crate.
#[derive(Debug)]
struct Entry {
    /// @brief What it may do.
    layer: Layer,
    /// @brief Members it may depend on.
    depends_on: BTreeSet<String>,
    /// @brief Third-party crates it may depend on.
    external: BTreeSet<String>,
}

/// @brief One dependency declared in a manifest.
#[derive(Debug)]
struct Dependency {
    /// @brief Name of the package, whatever name the manifest gives it.
    name: String,
    /// @brief Whether it is a member of the workspace.
    member: bool,
    /// @brief Whether only tests, examples and benchmarks use it.
    dev: bool,
}

/// @brief What the check needs to know about one member of the workspace.
#[derive(Debug)]
struct Member {
    /// @brief Name of the package.
    name: String,
    /// @brief Directory of its manifest.
    directory: PathBuf,
    /// @brief Dependencies of every kind and for every target.
    dependencies: Vec<Dependency>,
    /// @brief Whether it has a build script.
    build_script: bool,
    /// @brief Whether the root of its library has `#![no_std]`.
    no_std: bool,
    /// @brief The lints that its own manifest sets. Inheriting those of the
    /// workspace is the setting `workspace`.
    lints: Lints,
    /// @brief Whether it can be published to a registry.
    publishable: bool,
}

/// @brief The workspace, as cargo and the manifests describe it.
#[derive(Debug)]
struct Workspace {
    /// @brief The members.
    members: Vec<Member>,
    /// @brief The table `workspace.metadata.layers`.
    layers: Map<String, Value>,
    /// @brief The lints that the members can inherit.
    lints: Lints,
}

/// @brief Runs `cargo xtask layers`.
///
/// @param args Arguments after the subcommand: none to check the rule, or
/// `--list` and the name of a layer to print the members of that layer.
///
/// @return Nothing. The violations or the names are printed.
///
/// @retval `Err(_)` The rule is violated, the arguments are wrong, or the
/// workspace cannot be read.
pub fn run(args: &[String]) -> Result<(), String> {
    match args {
        [] => check(),
        [option, name] if option == "--list" => {
            let layer = Layer::from_name(name)
                .ok_or_else(|| format!("layers: there is no layer `{name}`"))?;
            for member in load(&workspace::root()?)?.in_layer(layer)? {
                println!("{}", member.name);
            }
            Ok(())
        }
        _ => Err("usage: cargo xtask layers [--list LAYER]".to_owned()),
    }
}

/// @brief Finds the crate where unsafe code is allowed.
///
/// @param root Root of the workspace.
///
/// @return Its name and its directory, or `None` if the workspace has none.
///
/// @retval `Err(_)` The workspace cannot be read, a member has no valid entry,
/// or several crates have the layer.
pub fn system_crate(root: &Path) -> Result<Option<(String, PathBuf)>, String> {
    let workspace = load(root)?;
    match workspace.in_layer(Layer::System)?[..] {
        [] => Ok(None),
        [member] => Ok(Some((member.name.clone(), member.directory.clone()))),
        _ => Err("more than one crate has the layer \"system\", see cargo xtask layers".to_owned()),
    }
}

/// @brief Checks the rule and prints the violations.
///
/// @return Nothing.
///
/// @retval `Err(_)` The rule is violated, or the workspace cannot be read.
fn check() -> Result<(), String> {
    let workspace = load(&workspace::root()?)?;
    let violations = violations(&workspace);
    for violation in &violations {
        eprintln!("{violation}");
    }
    if violations.is_empty() {
        println!("layers: {} crates checked", workspace.members.len());
        Ok(())
    } else {
        Err(format!("layers: {} violations", violations.len()))
    }
}

/// @brief Reads the workspace from the disk.
///
/// @param root Root of the workspace.
///
/// @return The facts that the rule is about.
///
/// @retval `Err(_)` Cargo fails, or a file cannot be read.
fn load(root: &Path) -> Result<Workspace, String> {
    Workspace::new(&cargo_metadata(root)?, |path| {
        std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))
    })
}

/// @brief Asks cargo for the description of the workspace.
///
/// @param root Root of the workspace.
///
/// @return The parsed output of `cargo metadata`.
///
/// @retval `Err(_)` Cargo cannot be run, fails, or prints something else.
fn cargo_metadata(root: &Path) -> Result<Value, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--locked", "--offline"])
        .arg("--manifest-path")
        .arg(root.join("Cargo.toml"))
        .output()
        .map_err(|error| format!("cannot run cargo metadata: {error}"))?;
    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr);
        return Err(format!("cargo metadata failed: {}", message.trim_end()));
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("cannot parse the output of cargo metadata: {error}"))
}

impl Workspace {
    /// @brief Collects the facts that the rule is about.
    ///
    /// @param metadata Output of `cargo metadata`.
    ///
    /// @param read Reads a text file. `cargo metadata` says nothing about lints
    /// and attributes, so they are looked up in the files.
    ///
    /// @return The facts.
    ///
    /// @retval `Err(_)` A field is missing, or a file cannot be read.
    fn new(
        metadata: &Value,
        read: impl Fn(&Path) -> Result<String, String>,
    ) -> Result<Self, String> {
        let ids = array(metadata, "workspace_members")?;
        let mut packages = Vec::new();
        for package in array(metadata, "packages")? {
            if ids.contains(&package["id"]) {
                let manifest = PathBuf::from(string(package, "manifest_path")?);
                packages.push((string(package, "name")?, manifest, package));
            }
        }
        let directories: BTreeSet<&Path> = packages
            .iter()
            .filter_map(|(_, manifest, _)| manifest.parent())
            .collect();

        let mut members = Vec::new();
        for (name, manifest, package) in &packages {
            let mut dependencies = Vec::new();
            for dependency in array(package, "dependencies")? {
                dependencies.push(Dependency {
                    name: string(dependency, "name")?.to_owned(),
                    member: dependency["path"]
                        .as_str()
                        .is_some_and(|path| directories.contains(Path::new(path))),
                    dev: dependency["kind"] == "dev",
                });
            }
            let mut build_script = false;
            let mut no_std = false;
            for target in array(package, "targets")? {
                let kinds = array(target, "kind")?;
                build_script |= kinds.iter().any(|kind| kind == "custom-build");
                if kinds.iter().any(|kind| kind == "lib" || kind == "rlib") {
                    no_std = has_no_std(&read(Path::new(string(target, "src_path")?))?);
                }
            }
            let directory = manifest.parent().unwrap_or(manifest).to_path_buf();
            let manifest = read(manifest)?;
            members.push(Member {
                name: (*name).to_owned(),
                directory,
                dependencies,
                build_script,
                no_std,
                lints: lints(&manifest, "lints"),
                // Cargo describes `publish = false` as an empty list of
                // registries, and a missing setting as null.
                publishable: package["publish"]
                    .as_array()
                    .is_none_or(|registries| !registries.is_empty()),
            });
        }

        let root = read(&Path::new(string(metadata, "workspace_root")?).join("Cargo.toml"))?;
        Ok(Self {
            members,
            layers: metadata["metadata"]["layers"]
                .as_object()
                .cloned()
                .unwrap_or_default(),
            lints: lints(&root, "workspace.lints"),
        })
    }

    /// @brief Lists the members of a layer.
    ///
    /// @param layer The layer.
    ///
    /// @return The members, which can be none.
    ///
    /// @retval `Err(_)` A member has no valid entry. Leaving it out without a
    /// word would exempt it from whatever the list is used for.
    fn in_layer(&self, layer: Layer) -> Result<Vec<&Member>, String> {
        let mut found = Vec::new();
        for member in &self.members {
            let name = &member.name;
            let entry = self
                .layers
                .get(name)
                .ok_or_else(|| format!("{name}: has no entry in workspace.metadata.layers"))?;
            let entry = parse_entry(entry).map_err(|message| format!("{name}: {message}"))?;
            if entry.layer == layer {
                found.push(member);
            }
        }
        Ok(found)
    }
}

/// @brief Reads a field that must be an array.
///
/// @param value Object that has the field.
///
/// @param key Name of the field.
///
/// @return The elements.
///
/// @retval `Err(_)` It is missing or something else.
fn array<'a>(value: &'a Value, key: &str) -> Result<&'a [Value], String> {
    value[key]
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| format!("cargo metadata has no array `{key}` where it is expected"))
}

/// @brief Reads a field that must be a string.
///
/// @param value Object that has the field.
///
/// @param key Name of the field.
///
/// @return The string.
///
/// @retval `Err(_)` It is missing or something else.
fn string<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value[key]
        .as_str()
        .ok_or_else(|| format!("cargo metadata has no string `{key}` where it is expected"))
}

/// @brief Collects the lints that a manifest sets, without a TOML parser.
///
/// Names are joined with their tables, so that every spelling of the same
/// setting gives the same name. A spelling that this does not understand, such
/// as a whole group in one inline table, gives a name that is not a lint, and
/// the comparison then fails.
///
/// @param manifest Contents of the manifest.
///
/// @param table Table that has the groups of lints.
///
/// @return The lints.
fn lints(manifest: &str, table: &str) -> Lints {
    let mut current = String::new();
    let mut found = Lints::new();
    for line in manifest.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if let Some(header) = line.strip_prefix('[') {
            current = path(header.strip_suffix(']').unwrap_or(header)) + ".";
        } else if let Some((name, value)) = line.split_once('=') {
            let name = current.clone() + &path(name);
            if let Some(name) = name.strip_prefix(table)
                && (name.is_empty() || name.starts_with('.'))
            {
                let value = value.split_whitespace().collect();
                found.insert(name.trim_start_matches('.').to_owned(), value);
            }
        }
    }
    found
}

/// @brief Writes a TOML key in its shortest form.
///
/// @param key The key, with dots, quotes and spaces as in the file.
///
/// @return The key without quotes and spaces.
fn path(key: &str) -> String {
    key.chars()
        .filter(|character| !character.is_whitespace() && !['"', '\''].contains(character))
        .collect()
}

/// @brief Tells whether a crate root has `#![no_std]`.
///
/// @param source Contents of the crate root.
///
/// @return `false` also if the attribute is conditional or the file does not
/// parse.
fn has_no_std(source: &str) -> bool {
    syn::parse_file(source).is_ok_and(|file| {
        file.attrs.iter().any(
            |attribute| matches!(&attribute.meta, syn::Meta::Path(path) if path.is_ident("no_std")),
        )
    })
}

/// @brief Parses the entry of one crate.
///
/// @param value The table of the entry.
///
/// @return The entry.
///
/// @retval `Err(_)` A field is missing, unknown or malformed.
fn parse_entry(value: &Value) -> Result<Entry, String> {
    let table = value.as_object().ok_or("its entry is not a table")?;
    if let Some(key) = table
        .keys()
        .find(|key| !["layer", "depends-on", "external"].contains(&key.as_str()))
    {
        return Err(format!("its entry has an unknown field `{key}`"));
    }
    let layer = value["layer"]
        .as_str()
        .and_then(Layer::from_name)
        .ok_or_else(|| {
            let names = Layer::ALL.map(Layer::name).join(", ");
            format!("its `layer` is not one of {names}")
        })?;
    let names = |key: &str| -> Result<BTreeSet<String>, String> {
        value[key]
            .as_array()
            .and_then(|names| {
                names
                    .iter()
                    .map(|name| name.as_str().map(str::to_owned))
                    .collect()
            })
            .ok_or_else(|| format!("its `{key}` is not an array of names"))
    };
    Ok(Entry {
        layer,
        depends_on: names("depends-on")?,
        external: names("external")?,
    })
}

/// @brief Applies the rule.
///
/// @param workspace The facts.
///
/// @return One sentence for each violation.
fn violations(workspace: &Workspace) -> Vec<String> {
    let mut found = Vec::new();
    for name in workspace.layers.keys() {
        if !workspace.members.iter().any(|member| member.name == *name) {
            found.push(format!(
                "{name}: has an entry in workspace.metadata.layers and is not a member"
            ));
        }
    }

    let mut entries = BTreeMap::new();
    for Member { name, .. } in &workspace.members {
        match workspace.layers.get(name).map(parse_entry) {
            None => found.push(format!("{name}: has no entry in workspace.metadata.layers")),
            Some(Err(message)) => found.push(format!("{name}: {message}")),
            Some(Ok(entry)) => {
                entries.insert(name.as_str(), entry);
            }
        }
    }

    let system: Vec<&str> = entries
        .iter()
        .filter(|(_, entry)| entry.layer == Layer::System)
        .map(|(name, _)| *name)
        .collect();
    if system.len() > 1 {
        found.push(format!(
            "{}: only one crate may have the layer \"system\"",
            system.join(", ")
        ));
    }

    for member in &workspace.members {
        if let Some(entry) = entries.get(member.name.as_str()) {
            check_dependencies(member, entry, &entries, &mut found);
            check_contents(member, entry.layer, &workspace.lints, &mut found);
        }
    }
    found
}

/// @brief Applies the part of the rule about the edges of the graph.
///
/// @param member The crate whose dependencies are checked.
///
/// @param entry Its entry.
///
/// @param entries The entries of all members.
///
/// @param found Receives the violations.
fn check_dependencies(
    member: &Member,
    entry: &Entry,
    entries: &BTreeMap<&str, Entry>,
    found: &mut Vec<String>,
) {
    let name = &member.name;
    for dependency in &member.dependencies {
        let target = &dependency.name;
        let (allowed, list) = if dependency.member {
            (&entry.depends_on, "depends-on")
        } else {
            (&entry.external, "external")
        };
        if !dependency.dev && !allowed.contains(target) {
            found.push(format!(
                "{name}: depends on {target}, which is not in its `{list}`"
            ));
        }
        let Some(target_layer) = entries
            .get(target.as_str())
            .filter(|_| dependency.member)
            .map(|target| target.layer)
        else {
            continue;
        };
        let reason = match (entry.layer, target_layer) {
            (Layer::Pure, Layer::Pure) | (Layer::Adapter | Layer::App, _) => continue,
            (Layer::Pure, _) => "which is not",
            (_, Layer::System) => "which only adapter and app crates may use",
            _ => continue,
        };
        let kind = if dependency.dev {
            "dev-dependency"
        } else {
            "dependency"
        };
        found.push(format!(
            "{name}: is a {} crate and has a {kind} on {target}, {reason}",
            entry.layer.name()
        ));
    }
}

/// @brief Applies the part of the rule about what a crate contains.
///
/// @param member The crate.
///
/// @param layer Its layer.
///
/// @param workspace Lints of the workspace.
///
/// @param found Receives the violations.
fn check_contents(member: &Member, layer: Layer, workspace: &Lints, found: &mut Vec<String>) {
    let name = &member.name;
    match layer {
        Layer::Tool => {
            if member.publishable {
                found.push(format!(
                    "{name}: is a tool crate and does not set `publish = false`"
                ));
            }
            return;
        }
        Layer::System => {
            check_system_lints(member, workspace, found);
            return;
        }
        Layer::Pure | Layer::Adapter | Layer::App => {}
    }
    if member.lints.get("workspace").map(String::as_str) != Some("true") {
        found.push(format!(
            "{name}: does not set `lints.workspace = true`, so unsafe code is not forbidden"
        ));
    } else if workspace.get(UNSAFE_CODE).map(String::as_str) != Some("\"forbid\"") {
        found.push(format!(
            "{name}: `unsafe_code = \"forbid\"` is missing in [workspace.lints.rust]"
        ));
    }
    if layer == Layer::Pure {
        if member.build_script {
            found.push(format!("{name}: is a pure crate and has a build script"));
        }
        if !member.no_std {
            found.push(format!(
                "{name}: is a pure crate and its library does not have `#![no_std]`"
            ));
        }
    }
}

/// @brief Compares the lints of the system crate with those of the workspace.
///
/// Cargo does not let a crate inherit the lints and change one of them, so the
/// system crate has a copy, and nothing else would notice when it goes stale.
///
/// @param member The crate.
///
/// @param workspace Lints of the workspace.
///
/// @param found Receives the violations.
fn check_system_lints(member: &Member, workspace: &Lints, found: &mut Vec<String>) {
    let name = &member.name;
    let mut expected = workspace.clone();
    expected.extend(SYSTEM_LINTS.map(|lint| (lint.to_owned(), "\"deny\"".to_owned())));
    expected.remove(UNSAFE_CODE);
    for (lint, value) in &expected {
        match member.lints.get(lint) {
            None => found.push(format!("{name}: its lints lack `{lint} = {value}`")),
            Some(actual) if actual != value => found.push(format!(
                "{name}: its lints have `{lint} = {actual}` instead of `{value}`"
            )),
            Some(_) => {}
        }
    }
    for (lint, value) in &member.lints {
        if lint != UNSAFE_CODE && !expected.contains_key(lint) {
            found.push(format!(
                "{name}: its lints have `{lint} = {value}`, which the workspace does not"
            ));
        }
    }
}

#[cfg(test)]
mod tests;
