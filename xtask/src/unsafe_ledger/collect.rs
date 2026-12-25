/*
 * @file collect.rs
 * @brief Collects the unsafe code of a source file.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.1.0
 * @copyright Apache-2.0
 */

//! @brief Collects the unsafe code of a source file.

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::{LineColumn, Span, TokenStream};
use syn::visit::{self, Visit};
use syn::{
    Attribute, ExprUnsafe, ForeignItem, ForeignItemStatic, ImplItem, Item, Safety, Signature,
    TraitItem, Type, TypeFnPtr,
};

use super::comments::Lines;
use crate::doc_style::Problem;
use crate::doc_style::comment::Comment;

/// @brief Fewest characters that count as a justification. It is enough to
/// refuse `ok`, `see above` and `checked`, and short enough for any sentence
/// that names an invariant. Whether the sentence is true is for the review.
const SHORTEST: usize = 20;

/// @brief One piece of unsafe code.
#[derive(Debug, PartialEq, Eq)]
pub struct Entry {
    /// @brief Line of the keyword, counted from 1.
    pub line: usize,
    /// @brief What the keyword is on.
    pub kind: &'static str,
    /// @brief The item, or the one that contains it.
    pub item: String,
    /// @brief Why it is correct, in one line.
    pub justification: String,
}

/// @brief Collects the unsafe code of a file.
///
/// @param source Contents of the file.
///
/// @return The entries in the order of the file, and what is wrong: an entry
/// without justification, or an `unsafe` that cannot be listed.
pub fn collect(source: &str) -> (Vec<Entry>, Vec<Problem>) {
    let parsed = syn::parse_file(source).and_then(|file| {
        Ok((
            file,
            source.parse::<TokenStream>().map_err(syn::Error::from)?,
        ))
    });
    let (file, tokens) = match parsed {
        Ok(parsed) => parsed,
        Err(error) => {
            let line = error.span().start().line.max(1);
            let message = format!("cannot be parsed: {error}");
            return (Vec::new(), vec![Problem::new(line, message)]);
        }
    };
    let mut collector = Collector {
        lines: Lines::new(source, tokens),
        path: Vec::new(),
        known: BTreeSet::new(),
        used: BTreeMap::new(),
        entries: Vec::new(),
        problems: Vec::new(),
    };
    collector.visit_file(&file);

    // The parser does not look inside macros. Every keyword of the file has to
    // be accounted for, or the ledger would be incomplete and look complete.
    for keyword in collector.lines.keywords() {
        if !collector.known.contains(keyword) {
            collector.problems.push(Problem::new(
                keyword.line,
                "`unsafe` where it cannot be listed, such as inside a macro, move it out",
            ));
        }
    }
    collector.entries.sort_by_key(|entry| entry.line);
    collector.problems.sort_by_key(|problem| problem.line);
    (collector.entries, collector.problems)
}

/// @brief Walks a file and collects its unsafe code.
struct Collector<'a> {
    /// @brief The lines of the file.
    lines: Lines<'a>,
    /// @brief Names of the items around the current place.
    path: Vec<String>,
    /// @brief The keywords that the walk has seen.
    known: BTreeSet<LineColumn>,
    /// @brief Line of each comment that is taken, and of the code that took it.
    used: BTreeMap<usize, usize>,
    /// @brief The entries found so far.
    entries: Vec<Entry>,
    /// @brief The problems found so far.
    problems: Vec<Problem>,
}

impl Collector<'_> {
    /// @brief Visits something inside a named item.
    ///
    /// @param name Name of the item, or `None` if it has none.
    ///
    /// @param visit Visits it.
    fn within(&mut self, name: Option<String>, visit: impl FnOnce(&mut Self)) {
        let length = self.path.len();
        self.path.extend(name);
        visit(self);
        self.path.truncate(length);
    }

    /// @brief Gives the path of the current item.
    ///
    /// @return The names joined with `::`.
    fn item(&self) -> String {
        if self.path.is_empty() {
            "(file)".to_owned()
        } else {
            self.path.join("::")
        }
    }

    /// @brief Adds an entry that a comment justifies.
    ///
    /// @param keyword Span of the keyword.
    ///
    /// @param kind What the keyword is on.
    ///
    /// @param item The item.
    fn with_comment(&mut self, keyword: Span, kind: &'static str, item: String) {
        let line = keyword.start().line;
        let Some(safety) = self.lines.safety(line) else {
            self.missing(keyword, kind, &item, "has no `// SAFETY:` comment above it");
            return;
        };
        // One sentence for two places usually describes only the first.
        if let Some(other) = self.used.insert(safety.line, line) {
            let message = format!("shares its `// SAFETY:` comment with line {other}");
            self.missing(keyword, kind, &item, &message);
            return;
        }
        self.add(keyword, kind, item, safety.text);
    }

    /// @brief Adds an entry, if its justification says something.
    ///
    /// @param keyword Span of the keyword.
    ///
    /// @param kind What the keyword is on.
    ///
    /// @param item The item.
    ///
    /// @param justification Its justification.
    fn add(&mut self, keyword: Span, kind: &'static str, item: String, justification: String) {
        if justification.chars().count() < SHORTEST {
            let message = format!("has a justification of less than {SHORTEST} characters");
            self.missing(keyword, kind, &item, &message);
            return;
        }
        self.known.insert(keyword.start());
        self.entries.push(Entry {
            line: keyword.start().line,
            kind,
            item,
            justification,
        });
    }

    /// @brief Reports unsafe code without a justification.
    ///
    /// @param keyword Span of the keyword.
    ///
    /// @param kind What the keyword is on.
    ///
    /// @param item The item.
    ///
    /// @param message What is wrong.
    fn missing(&mut self, keyword: Span, kind: &str, item: &str, message: &str) {
        self.known.insert(keyword.start());
        self.problems.push(Problem::new(
            keyword.start().line,
            format!("{kind} in `{item}` {message}"),
        ));
    }

    /// @brief Adds a function if it is unsafe.
    ///
    /// @param signature Its signature.
    ///
    /// @param attributes Its attributes.
    fn function(&mut self, signature: &Signature, attributes: &[Attribute]) {
        if let Safety::Unsafe(keyword) = &signature.safety {
            let item = self.item();
            if let Some(text) = contract(attributes) {
                self.add(keyword.span, "unsafe fn", item, text);
            } else {
                let message = "has no `@pre` or `# Safety` in its doc comment";
                self.missing(keyword.span, "unsafe fn", &item, message);
            }
        }
    }
}

/// @brief Reads what an item asks of whoever uses it.
///
/// @param attributes Attributes of the item.
///
/// @return The section `# Safety` of its doc comment, or else its `@pre` tags,
/// in one line. `None` if it has neither.
fn contract(attributes: &[Attribute]) -> Option<String> {
    let comment = Comment::new(attributes)?;
    comment.section("Safety").or_else(|| {
        let conditions: Vec<String> = comment
            .tags()
            .into_iter()
            .filter(|tag| tag.name == "pre")
            .map(|tag| tag.text)
            .collect();
        (!conditions.is_empty()).then(|| conditions.join(" "))
    })
}

/// @brief Gives the name of an item.
///
/// @param item The item.
///
/// @return `None` if it has none, as a `use`.
fn name(item: &Item) -> Option<String> {
    let ident = match item {
        Item::Const(item) => &item.ident,
        Item::Enum(item) => &item.ident,
        Item::Fn(item) => &item.sig.ident,
        Item::Mod(item) => &item.ident,
        Item::Static(item) => &item.ident,
        Item::Struct(item) => &item.ident,
        Item::Trait(item) => &item.ident,
        Item::Type(item) => &item.ident,
        Item::Union(item) => &item.ident,
        Item::Impl(item) => return Some(type_name(&item.self_ty)),
        _ => return None,
    };
    Some(ident.to_string())
}

/// @brief Gives a short name to a type.
///
/// @param ty The type.
///
/// @return The last name of its path, or `_` for a type without one.
fn type_name(ty: &Type) -> String {
    match ty {
        Type::Path(path) => path
            .path
            .segments
            .last()
            .map_or_else(|| "_".to_owned(), |segment| segment.ident.to_string()),
        Type::Reference(reference) => type_name(&reference.elem),
        _ => "_".to_owned(),
    }
}

impl<'ast> Visit<'ast> for Collector<'_> {
    /// @brief Adds an item if it is unsafe, and visits what it contains.
    ///
    /// @param item The item.
    fn visit_item(&mut self, item: &'ast Item) {
        self.within(name(item), |collector| {
            match item {
                Item::Fn(item) => collector.function(&item.sig, &item.attrs),
                Item::ForeignMod(item) => {
                    if let Some(keyword) = &item.unsafety {
                        let place = collector.item();
                        collector.with_comment(keyword.span, "unsafe extern", place);
                    }
                }
                Item::Impl(item) => {
                    if let Some(keyword) = &item.unsafety {
                        let mut place = collector.item();
                        if let Some(name) = item
                            .trait_
                            .as_ref()
                            .and_then(|implemented| implemented.0.segments.last())
                        {
                            place = format!("{} for {place}", name.ident);
                        }
                        collector.with_comment(keyword.span, "unsafe impl", place);
                    }
                }
                Item::Trait(item) => {
                    if let Some(keyword) = &item.unsafety {
                        let place = collector.item();
                        // Its contract is for whoever implements it, so it
                        // can also be in the documentation.
                        match contract(&item.attrs) {
                            Some(text) => collector.add(keyword.span, "unsafe trait", place, text),
                            None => collector.with_comment(keyword.span, "unsafe trait", place),
                        }
                    }
                }
                _ => {}
            }
            visit::visit_item(collector, item);
        });
    }

    /// @brief Adds a method if it is unsafe, and visits its body.
    ///
    /// @param item The item of the `impl` block.
    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        let name = match item {
            ImplItem::Const(item) => Some(item.ident.to_string()),
            ImplItem::Fn(item) => Some(item.sig.ident.to_string()),
            _ => None,
        };
        self.within(name, |collector| {
            if let ImplItem::Fn(item) = item {
                collector.function(&item.sig, &item.attrs);
            }
            visit::visit_impl_item(collector, item);
        });
    }

    /// @brief Adds a method of a trait if it is unsafe, and visits its body.
    ///
    /// @param item The item of the trait.
    fn visit_trait_item(&mut self, item: &'ast TraitItem) {
        let name = match item {
            TraitItem::Const(item) => Some(item.ident.to_string()),
            TraitItem::Fn(item) => Some(item.sig.ident.to_string()),
            _ => None,
        };
        self.within(name, |collector| {
            if let TraitItem::Fn(item) = item {
                collector.function(&item.sig, &item.attrs);
            }
            visit::visit_trait_item(collector, item);
        });
    }

    /// @brief Adds a foreign function that is marked as unsafe.
    ///
    /// @param item The item of the `extern` block.
    fn visit_foreign_item(&mut self, item: &'ast ForeignItem) {
        let name = match item {
            ForeignItem::Fn(item) => Some(item.sig.ident.to_string()),
            _ => None,
        };
        self.within(name, |collector| {
            if let ForeignItem::Fn(item) = item {
                collector.function(&item.sig, &item.attrs);
            }
            visit::visit_foreign_item(collector, item);
        });
    }

    /// @brief Accounts for the keyword on a foreign static. The entry of the
    /// `extern` block covers it, and using it needs an unsafe block.
    ///
    /// @param item The static.
    fn visit_foreign_item_static(&mut self, item: &'ast ForeignItemStatic) {
        if let Safety::Unsafe(keyword) = &item.safety {
            self.known.insert(keyword.span.start());
        }
        visit::visit_foreign_item_static(self, item);
    }

    /// @brief Accounts for the keyword in a function pointer type, which does
    /// nothing unsafe until it is called.
    ///
    /// @param ty The type.
    fn visit_type_fn_ptr(&mut self, ty: &'ast TypeFnPtr) {
        if let Some(keyword) = &ty.unsafety {
            self.known.insert(keyword.span.start());
        }
        visit::visit_type_fn_ptr(self, ty);
    }

    /// @brief Adds an unsafe block.
    ///
    /// @param block The block.
    fn visit_expr_unsafe(&mut self, block: &'ast ExprUnsafe) {
        let item = self.item();
        self.with_comment(block.unsafe_token.span, "unsafe block", item);
        visit::visit_expr_unsafe(self, block);
    }

    /// @brief Adds an attribute such as `#[unsafe(no_mangle)]`.
    ///
    /// @param attribute The attribute.
    fn visit_attribute(&mut self, attribute: &'ast Attribute) {
        if let Some(segment) = attribute.path().segments.first()
            && segment.ident == "unsafe"
        {
            let item = self.item();
            self.with_comment(segment.ident.span(), "unsafe attribute", item);
        }
    }
}
