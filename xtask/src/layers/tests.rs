/*
 * @file tests.rs
 * @brief Tests of the dependency rule.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Tests of the dependency rule.

use std::path::Path;

use serde_json::{Value, json};

use super::{Layer, Workspace, has_no_std, lints, violations};

/// @brief Manifest of a crate that inherits the lints.
const INHERITS: &str = "[package]\nname = \"x\"\n\n[lints]\nworkspace = true\n";
/// @brief Root manifest that forbids unsafe code.
const FORBIDS: &str = "[workspace.lints.rust]\nunsafe_code = \"forbid\"\n";

/// @brief Describes a package as cargo does.
fn package(name: &str, dependencies: &[Value]) -> Value {
    json!({
        "id": format!("path+file:///w/{name}#0.1.0"),
        "name": name,
        "manifest_path": format!("/w/{name}/Cargo.toml"),
        "dependencies": dependencies,
        "targets": [
            {"kind": ["lib"], "src_path": format!("/w/{name}/src/lib.rs")},
            {"kind": ["test"], "src_path": format!("/w/{name}/tests/t.rs")},
        ],
    })
}

/// @brief Describes a package with `publish = false`.
fn unpublished(name: &str, dependencies: &[Value]) -> Value {
    let mut package = package(name, dependencies);
    package["publish"] = json!([]);
    package
}

/// @brief A dependency on a member.
fn member(name: &str, kind: &Value) -> Value {
    json!({"name": name, "kind": kind, "path": format!("/w/{name}")})
}

/// @brief A dependency on a crate of the registry.
fn registry(name: &str, kind: &Value) -> Value {
    json!({"name": name, "kind": kind})
}

/// @brief An entry of the rule.
fn entry(layer: &str, depends_on: &[&str], external: &[&str]) -> Value {
    json!({"layer": layer, "depends-on": depends_on, "external": external})
}

/// @brief Joins packages and entries. A package that is not a member is added.
fn metadata(packages: &[Value], layers: &Value) -> Value {
    let ids: Vec<&Value> = packages.iter().map(|package| &package["id"]).collect();
    let mut all = packages.to_vec();
    all.push(json!({"id": "registry+x#syn@3.0.0", "name": "syn"}));
    json!({
        "packages": all,
        "workspace_members": ids,
        "workspace_root": "/w",
        "metadata": {"layers": layers},
    })
}

/// @brief Reads the files of a workspace where everything is right.
fn good(path: &Path) -> String {
    if path == Path::new("/w/Cargo.toml") {
        FORBIDS
    } else if path.ends_with("Cargo.toml") {
        INHERITS
    } else {
        "#![no_std]"
    }
    .to_owned()
}

/// @brief Applies the rule with the files of `good`.
fn check(packages: &[Value], layers: &Value) -> Vec<String> {
    violations(&Workspace::new(&metadata(packages, layers), |path| Ok(good(path))).unwrap())
}

#[test]
fn a_workspace_that_follows_the_rule_has_no_violations() {
    let packages = [
        package("core", &[registry("bits", &Value::Null)]),
        package(
            "elf",
            &[
                member("core", &Value::Null),
                registry("proptest", &json!("dev")),
            ],
        ),
        package(
            "cli",
            &[
                member("elf", &Value::Null),
                member("task", &json!("dev")),
                registry("cc", &json!("build")),
            ],
        ),
        unpublished("task", &[]),
    ];
    let layers = json!({
        "core": entry("pure", &[], &["bits"]),
        "elf": entry("pure", &["core"], &[]),
        "cli": entry("app", &["elf"], &["cc"]),
        "task": entry("tool", &[], &[]),
    });
    assert_eq!(check(&packages, &layers), [""; 0]);
}

#[test]
fn members_and_entries_must_match() {
    assert_eq!(
        check(
            &[package("elf", &[])],
            &json!({"gone": entry("app", &[], &[])})
        ),
        [
            "gone: has an entry in workspace.metadata.layers and is not a member",
            "elf: has no entry in workspace.metadata.layers",
        ]
    );
    // The whole table can be missing.
    assert_eq!(
        check(&[package("elf", &[])], &Value::Null),
        ["elf: has no entry in workspace.metadata.layers"]
    );
}

#[test]
fn malformed_entries() {
    for (entry, message) in [
        (json!(1), "its entry is not a table"),
        (
            json!({"layer": "pur", "depends-on": [], "external": []}),
            "its `layer` is not one of pure, system, adapter, app, tool",
        ),
        (
            json!({"layer": "app", "external": []}),
            "its `depends-on` is not an array of names",
        ),
        (
            json!({"layer": "app", "depends-on": [], "external": [1]}),
            "its `external` is not an array of names",
        ),
        (
            json!({"layer": "app", "depends_on": []}),
            "its entry has an unknown field `depends_on`",
        ),
    ] {
        assert_eq!(
            check(&[package("elf", &[])], &json!({"elf": entry})),
            [format!("elf: {message}")]
        );
    }
}

#[test]
fn dependencies_must_be_listed() {
    for kind in [Value::Null, json!("build")] {
        let packages = [
            package("cli", &[member("elf", &kind), registry("clap", &kind)]),
            package("elf", &[]),
        ];
        let layers = json!({
            // Each name is in the wrong list.
            "cli": entry("app", &["clap"], &["elf"]),
            "elf": entry("pure", &[], &[]),
        });
        assert_eq!(
            check(&packages, &layers),
            [
                "cli: depends on elf, which is not in its `depends-on`",
                "cli: depends on clap, which is not in its `external`",
            ]
        );
    }
}

#[test]
fn a_crate_with_the_name_of_a_member_is_external() {
    let packages = [
        package("cli", &[registry("elf", &Value::Null)]),
        package("elf", &[]),
    ];
    let layers = json!({
        "cli": entry("app", &["elf"], &[]),
        "elf": entry("pure", &[], &[]),
    });
    assert_eq!(
        check(&packages, &layers),
        ["cli: depends on elf, which is not in its `external`"]
    );
}

#[test]
fn a_pure_crate_only_depends_on_pure_crates() {
    let packages = [
        package(
            "elf",
            &[member("cli", &Value::Null), member("task", &json!("dev"))],
        ),
        package("cli", &[]),
        unpublished("task", &[]),
    ];
    let layers = json!({
        "elf": entry("pure", &["cli"], &[]),
        "cli": entry("app", &[], &[]),
        "task": entry("tool", &[], &[]),
    });
    assert_eq!(
        check(&packages, &layers),
        [
            "elf: is a pure crate and has a dependency on cli, which is not",
            "elf: is a pure crate and has a dev-dependency on task, which is not",
        ]
    );
}

#[test]
fn contents_of_a_pure_crate() {
    let mut elf = package("elf", &[]);
    elf["targets"]
        .as_array_mut()
        .unwrap()
        .push(json!({"kind": ["custom-build"], "src_path": "/w/elf/build.rs"}));
    let layers = json!({"elf": entry("pure", &[], &[])});
    let workspace = Workspace::new(&metadata(&[elf], &layers), |path| {
        Ok(good(path).replace("#![no_std]", "#![cfg_attr(not(test), no_std)]"))
    });
    assert_eq!(
        violations(&workspace.unwrap()),
        [
            "elf: is a pure crate and has a build script",
            "elf: is a pure crate and its library does not have `#![no_std]`",
        ]
    );
}

#[test]
fn unsafe_code_is_forbidden_in_what_is_shipped() {
    let packages = [
        package("elf", &[]),
        package("cli", &[]),
        unpublished("task", &[]),
    ];
    let layers = json!({
        "elf": entry("pure", &[], &[]),
        "cli": entry("app", &[], &[]),
        "task": entry("tool", &[], &[]),
    });
    let metadata = metadata(&packages, &layers);
    let with = |from: &str, to: &str| {
        let workspace = Workspace::new(&metadata, |path| Ok(good(path).replace(from, to)));
        violations(&workspace.unwrap())
    };
    assert_eq!(
        with("workspace = true", "workspace = false"),
        [
            "elf: does not set `lints.workspace = true`, so unsafe code is not forbidden",
            "cli: does not set `lints.workspace = true`, so unsafe code is not forbidden",
        ]
    );
    assert_eq!(
        with("forbid", "deny"),
        [
            "elf: `unsafe_code = \"forbid\"` is missing in [workspace.lints.rust]",
            "cli: `unsafe_code = \"forbid\"` is missing in [workspace.lints.rust]",
        ]
    );
}

#[test]
fn unexpected_metadata_is_an_error() {
    let error = |metadata: &Value| Workspace::new(metadata, |path| Ok(good(path))).unwrap_err();
    assert_eq!(
        error(&json!({})),
        "cargo metadata has no array `workspace_members` where it is expected"
    );
    let mut value = metadata(&[package("elf", &[])], &Value::Null);
    value["workspace_root"] = json!(1);
    assert_eq!(
        error(&value),
        "cargo metadata has no string `workspace_root` where it is expected"
    );
    let value = metadata(&[package("elf", &[])], &Value::Null);
    assert_eq!(
        Workspace::new(&value, |_| Err("unreadable".to_owned())).unwrap_err(),
        "unreadable"
    );
}

#[test]
fn no_std_is_an_attribute_of_the_crate() {
    assert!(has_no_std("//! x\n#![no_std]\n"));
    assert!(!has_no_std("// #![no_std]\n"));
    assert!(!has_no_std("#![no_std"));
}

/// @brief Lints of the workspace in the tests about the system crate.
const WORKSPACE_LINTS: &str = "[workspace.lints.rust]
unsafe_code = \"forbid\"
missing_docs = \"deny\"

[workspace.lints.clippy]
pedantic = { level = \"warn\", priority = -1 }
";

/// @brief Manifest of a system crate that follows the rule.
const SYSTEM: &str = "[package]
name = \"sys\"

[lints.rust]
unsafe_code = \"allow\"
missing_docs = \"deny\"
unsafe_op_in_unsafe_fn = \"deny\" # why

[lints.clippy]
pedantic = {level = \"warn\", priority = -1}
undocumented_unsafe_blocks = \"deny\"
multiple_unsafe_ops_per_block = \"deny\"
";

/// @brief Applies the rule to one system crate with a manifest.
fn system(manifest: &str) -> Vec<String> {
    let layers = json!({"sys": entry("system", &[], &[])});
    let workspace = Workspace::new(&metadata(&[package("sys", &[])], &layers), |path| {
        Ok(match path.to_str() {
            Some("/w/Cargo.toml") => WORKSPACE_LINTS,
            Some("/w/sys/Cargo.toml") => manifest,
            _ => "",
        }
        .to_owned())
    });
    violations(&workspace.unwrap())
}

#[test]
fn the_system_crate_copies_the_lints_of_the_workspace() {
    let none: [&str; 0] = [];
    assert_eq!(system(SYSTEM), none);
    // The same settings in another spelling.
    let dotted = "lints.rust.missing_docs = \"deny\"\n[lints]\n\
                  rust.\"unsafe_op_in_unsafe_fn\" = \"deny\"\n[ lints . clippy ]\n\
                  pedantic = { level = \"warn\", priority = -1 }\n\
                  undocumented_unsafe_blocks = \"deny\"\n\
                  multiple_unsafe_ops_per_block = \"deny\"\n";
    assert_eq!(system(dotted), none);

    for lint in [
        "unsafe_op_in_unsafe_fn",
        "undocumented_unsafe_blocks",
        "multiple_unsafe_ops_per_block",
        "missing_docs",
    ] {
        let line = format!("{lint} = \"deny\"");
        let group = if lint == "missing_docs" || lint == "unsafe_op_in_unsafe_fn" {
            "rust"
        } else {
            "clippy"
        };
        assert_eq!(
            system(&SYSTEM.replace(&line, "")),
            [format!("sys: its lints lack `{group}.{line}`")]
        );
        assert_eq!(
            system(&SYSTEM.replace(&line, &format!("{lint} = \"warn\""))),
            [format!(
                "sys: its lints have `{group}.{lint} = \"warn\"` instead of `\"deny\"`"
            )]
        );
    }
}

#[test]
fn the_system_crate_adds_no_other_lint() {
    assert_eq!(
        system(&format!("{SYSTEM}undocumented = \"allow\"\n")),
        ["sys: its lints have `clippy.undocumented = \"allow\"`, which the workspace does not"]
    );
    // A spelling that is not understood is not accepted.
    assert_eq!(
        system(&format!("lints.rustdoc = {{ all = \"allow\" }}\n{SYSTEM}")),
        ["sys: its lints have `rustdoc = {all=\"allow\"}`, which the workspace does not"]
    );
    assert_eq!(
        system(INHERITS).last().unwrap(),
        "sys: its lints have `workspace = true`, which the workspace does not"
    );
}

#[test]
fn only_one_crate_is_the_system_crate() {
    let layers = json!({
        "one": entry("system", &[], &[]),
        "two": entry("system", &[], &[]),
    });
    assert_eq!(
        check(&[package("one", &[]), package("two", &[])], &layers)[0],
        "one, two: only one crate may have the layer \"system\""
    );
}

#[test]
fn only_adapters_and_apps_depend_on_the_system_crate() {
    let user = |name: &str| unpublished(name, &[member("sys", &Value::Null)]);
    let layers = json!({
        "sys": entry("system", &[], &[]),
        "pure": entry("pure", &["sys"], &[]),
        "adapter": entry("adapter", &["sys"], &[]),
        "app": entry("app", &["sys"], &[]),
        "tool": entry("tool", &["sys"], &[]),
        "test": entry("tool", &[], &[]),
    });
    let packages = [
        package("sys", &[]),
        user("pure"),
        user("adapter"),
        user("app"),
        user("tool"),
        unpublished("test", &[member("sys", &json!("dev"))]),
    ];
    let found: Vec<String> = check(&packages, &layers)
        .into_iter()
        .filter(|violation| !violation.starts_with("sys: "))
        .collect();
    assert_eq!(
        found,
        [
            "pure: is a pure crate and has a dependency on sys, which is not",
            "tool: is a tool crate and has a dependency on sys, \
             which only adapter and app crates may use",
            "test: is a tool crate and has a dev-dependency on sys, \
             which only adapter and app crates may use",
        ]
    );
}

#[test]
fn a_tool_is_not_published() {
    let layers = json!({"task": entry("tool", &[], &[])});
    for (publish, allowed) in [
        (json!([]), true),
        (Value::Null, false),
        (json!(["crates-io"]), false),
    ] {
        let mut task = package("task", &[]);
        task["publish"] = publish;
        let expected: &[&str] = if allowed {
            &[]
        } else {
            &["task: is a tool crate and does not set `publish = false`"]
        };
        assert_eq!(check(&[task], &layers), expected);
    }
}

#[test]
fn members_are_listed_by_layer() {
    let packages = ["a", "b", "c"].map(|name| package(name, &[]));
    let list = |layers: &Value, layer: Layer| {
        Workspace::new(&metadata(&packages, layers), |path| Ok(good(path)))
            .unwrap()
            .in_layer(layer)
            .map(|members| {
                members
                    .iter()
                    .map(|member| member.name.clone())
                    .collect::<Vec<_>>()
            })
    };
    let mut layers = json!({
        "a": entry("pure", &[], &[]),
        "b": entry("app", &[], &[]),
        "c": entry("pure", &[], &[]),
    });
    assert_eq!(list(&layers, Layer::Pure).unwrap(), ["a", "c"]);
    assert_eq!(list(&layers, Layer::System).unwrap(), [""; 0]);
    layers["b"] = json!(1);
    assert_eq!(
        list(&layers, Layer::Pure).unwrap_err(),
        "b: its entry is not a table"
    );
    layers.as_object_mut().unwrap().remove("b");
    assert_eq!(
        list(&layers, Layer::Pure).unwrap_err(),
        "b: has no entry in workspace.metadata.layers"
    );
}

#[test]
fn lints_are_collected_from_their_table_only() {
    let manifest = "[lints.rust]\na = 1\n[lintsx.rust]\nb = 2\n[package]\nlints = 3\n";
    let found: Vec<(String, String)> = lints(manifest, "lints").into_iter().collect();
    assert_eq!(found, [("rust.a".to_owned(), "1".to_owned())]);
    for manifest in [
        "lints.workspace = true # x\n[a]\nb = 1",
        "[lints]\nworkspace=true",
    ] {
        assert_eq!(lints(manifest, "lints")["workspace"], "true");
    }
    assert!(lints("[lints]\n#workspace = true", "lints").is_empty());
}
