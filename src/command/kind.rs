//! Placeholder types (`{{name}}`, `{{port}}`, ...) and how each one recognizes input.
//!
//! Built-in types are plain functions, not regexes. Only admin-supplied types
//! (`path` whitelists and custom types) use the `regex` crate, because the
//! config format defines them as regexes.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::{Regex, RegexSet};
use regex_automata::nfa::thompson::{NFA, State};
use regex_automata::util::look::Look;
use regex_automata::util::primitives::StateID;
use regex_syntax::hir::{Class, Hir, HirKind};

use super::RegistryError;

const BUILTIN: &[&str] = &[
    "text", "path", "any", "anypath", "ipv4", "name", "alpha", "digit", "port", "number",
    "datetime",
];

/// Admin-defined types: path whitelists and custom regex types.
#[derive(Debug, Clone)]
pub struct Registry {
    paths: Paths,
    custom: HashMap<String, Custom>,
}

/// The admin's `paths` for a set: what a whole `{{path}}` word must match,
/// and the same patterns as one automaton, for whether a directory is on
/// the way to a match ([`Kind::leads_to`]).
#[derive(Clone)]
pub struct Paths {
    allowed: RegexSet,
    /// `None` when the automaton could not be built from a pattern the
    /// `RegexSet` took: then nothing is on the way, and whole matches alone
    /// are offered.
    way: Option<NFA>,
}

impl std::fmt::Debug for Paths {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Paths")
            .field("allowed", &self.allowed)
            .field("way", &self.way.is_some())
            .finish()
    }
}

impl Paths {
    /// Every pattern anchored on both ends.
    fn new<'a>(paths: impl IntoIterator<Item = &'a str>) -> Result<Self, regex::Error> {
        let anchored: Vec<String> = paths.into_iter().map(|p| format!("^(?:{p})$")).collect();
        let allowed = RegexSet::new(&anchored)?;
        let way = NFA::new_many(&anchored).ok();
        Ok(Self { allowed, way })
    }

    fn is_match(&self, text: &str) -> bool {
        self.allowed.is_match(text)
    }
}

#[derive(Debug, Clone)]
pub struct Custom {
    name: String,
    /// `^(?:re)`, used when the placeholder sits inside a larger word.
    prefix: Regex,
    /// `^(?:re)$`, used when the placeholder is the whole word.
    full: Regex,
    /// What Tab may offer for it with no `complete`: the literals of an
    /// alternation of literals (`a|b|c`), else nothing.
    words: Vec<String>,
}

/// The words a regex is: one literal, a small class, or an alternation of
/// those (`a|b|c`); anything with a repeat or a group has none to list.
fn literal_alternation(pattern: &str) -> Vec<String> {
    let hir = match regex_syntax::parse(pattern) {
        Ok(hir) => hir,
        Err(_) => return Vec::new(),
    };
    words_of(&hir).unwrap_or_default()
}

/// The most a class may enumerate to, `a|b|c` being the class `a..c` once
/// parsed; `[a-z]` is not listed.
const MAX_CLASS_WORDS: usize = 16;

/// The words an HIR node is: a literal, a small class (one word a character),
/// or an alternation of those; `None` for anything with a repeat or a group.
fn words_of(hir: &Hir) -> Option<Vec<String>> {
    match hir.kind() {
        HirKind::Literal(lit) => vec![String::from_utf8(lit.0.to_vec()).ok()?].into(),
        HirKind::Class(Class::Unicode(class)) => {
            let chars: Vec<char> = class
                .ranges()
                .iter()
                .flat_map(|r| r.start()..=r.end())
                .collect();
            (chars.len() <= MAX_CLASS_WORDS).then(|| chars.iter().map(|c| c.to_string()).collect())
        }
        HirKind::Alternation(arms) => arms
            .iter()
            .map(words_of)
            .collect::<Option<Vec<_>>>()
            .map(|arms| arms.concat()),
        // `ab[123]`: each part's words, one after the other — their product.
        HirKind::Concat(parts) => parts
            .iter()
            .map(words_of)
            .collect::<Option<Vec<_>>>()?
            .into_iter()
            .try_fold(vec![String::new()], |so_far, part| {
                let next: Vec<String> = so_far
                    .iter()
                    .flat_map(|word| part.iter().map(move |p| format!("{word}{p}")))
                    .collect();
                (next.len() <= MAX_CLASS_WORDS).then_some(next)
            }),
        _ => None,
    }
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            paths: Paths {
                allowed: RegexSet::empty(),
                way: None,
            },
            custom: HashMap::new(),
        }
    }
}

impl Registry {
    /// `paths` are the regexes `{{path}}` accepts; `custom` maps a type name to its regex.
    /// Every regex is anchored on both ends.
    pub fn new<'a>(
        paths: impl IntoIterator<Item = &'a str>,
        custom: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, RegistryError> {
        let paths = Paths::new(paths).map_err(RegistryError::PathRegex)?;
        let mut types = HashMap::new();
        for (name, pattern) in custom {
            let well_formed = !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_-".contains(c));
            if !well_formed {
                return Err(RegistryError::InvalidName(name.to_owned()));
            }
            if BUILTIN.contains(&name) {
                return Err(RegistryError::ShadowsBuiltin(name.to_owned()));
            }
            let compile = |re: String| {
                Regex::new(&re).map_err(|source| RegistryError::CustomRegex {
                    name: name.to_owned(),
                    source,
                })
            };
            let custom = Custom {
                name: name.to_owned(),
                prefix: compile(format!("^(?:{pattern})"))?,
                full: compile(format!("^(?:{pattern})$"))?,
                words: literal_alternation(pattern),
            };
            types.insert(name.to_owned(), custom);
        }
        Ok(Self {
            paths,
            custom: types,
        })
    }
}

#[derive(Debug, Clone)]
pub enum Kind {
    Ipv4,
    Port,
    Name,
    Alpha,
    Digit,
    Number,
    Datetime,
    /// A single- or double-quoted string.
    Text,
    Any,
    /// A path matching one of the admin's path regexes.
    Path(Paths),
    /// Any well-formed absolute path.
    AnyPath,
    Custom(Custom),
}

/// Longest value an inline placeholder may take inside a larger word.
const MAX_INLINE_LEN: usize = 255;

type CharClass = fn(char) -> bool;
type Validator = fn(&str) -> bool;

impl Kind {
    pub fn resolve(name: &str, registry: &Registry) -> Option<Self> {
        Some(match name {
            "ipv4" => Self::Ipv4,
            "port" => Self::Port,
            "name" => Self::Name,
            "alpha" => Self::Alpha,
            "digit" => Self::Digit,
            "number" => Self::Number,
            "datetime" => Self::Datetime,
            "text" => Self::Text,
            "any" => Self::Any,
            "path" => Self::Path(registry.paths.clone()),
            "anypath" => Self::AnyPath,
            other => Self::Custom(registry.custom.get(other)?.clone()),
        })
    }

    /// Inline types may share a word with literals, like `/opt/{{name}}/data`.
    /// The others must be the whole word.
    pub fn is_inline(&self) -> bool {
        matches!(self, Self::Any | Self::Path(_) | Self::AnyPath)
    }

    pub fn name(&self) -> &str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Port => "port",
            Self::Name => "name",
            Self::Alpha => "alpha",
            Self::Digit => "digit",
            Self::Number => "number",
            Self::Datetime => "datetime",
            Self::Text => "text",
            Self::Any => "any",
            Self::Path(_) => "path",
            Self::AnyPath => "anypath",
            Self::Custom(c) => &c.name,
        }
    }

    /// What Tab may offer for a custom type with no `complete`: the
    /// literals of an alternation of literals (`a|b|c`); empty for the rest.
    pub fn words(&self) -> &[String] {
        match self {
            Self::Custom(c) => &c.words,
            _ => &[],
        }
    }

    /// Does the whole word belong to this type?
    pub fn matches(&self, word: &str, pwd: &str) -> bool {
        match self {
            Self::Text => is_text(word),
            Self::Any => is_any(word),
            // The admin regex alone can't be trusted to exclude shell syntax, and the
            // raw word (not the normalized path) is what reaches the command.
            Self::Path(allowed) => {
                !word.starts_with('-')
                    && is_shell_safe(word)
                    && allowed.is_match(&normalize(pwd, word))
            }
            Self::AnyPath => is_any_path(&normalize(pwd, word)),
            Self::Custom(c) => is_shell_safe(word) && c.full.is_match(word),
            _ => self.lexical().is_some_and(|(_, valid)| valid(word)),
        }
    }

    /// For `{{path}}`: is `path` (normalized) on the way to something the
    /// admin allows — can some word beginning with it match? `/etc/` for
    /// `/etc/passwd`, `/var/lo` for `/var/log/.*`, `/home/` for
    /// `/[a-z0-9]+/a.out`. Tab completion offers such a name so the user
    /// can reach what matches; what matches is still `matches`' word. The
    /// patterns' automaton answers ([`on_the_way`]), not a reading of their
    /// text, so any regex is covered. A name spelled past what every
    /// pattern can take is not on the way: `/etc/passwd-` for `/etc/passwd`.
    pub fn leads_to(&self, path: &str) -> bool {
        let Self::Path(paths) = self else {
            return false;
        };
        !path.is_empty() && paths.way.as_ref().is_some_and(|nfa| on_the_way(nfa, path))
    }

    pub fn prefix_len(&self, s: &str) -> Option<usize> {
        if let Self::Custom(c) = self {
            return c
                .prefix
                .find(s)
                .map(|m| m.end())
                .filter(|&n| n > 0 && is_shell_safe(&s[..n]));
        }
        if let Self::Text = self {
            // One quoted string. Glued to other text it names part of a path
            // (`/etc/'a b'`), so it must stay within one path component.
            let quote = s.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
            let end = s[1..].find(quote)? + 2;
            let inner = &s[1..end - 1];
            let component = !inner.contains('/') && inner != "." && inner != "..";
            return (component && is_text(&s[..end])).then_some(end);
        }
        let (class, valid) = self.lexical()?;
        let mut run = &s[..s.find(|c| !class(c)).unwrap_or(s.len())];
        // Bound the run so the longest-first scan stays cheap on hostile input.
        // All classes are ASCII, so any byte index is a char boundary.
        run = &run[..run.len().min(MAX_INLINE_LEN)];
        run.char_indices()
            .map(|(i, c)| i + c.len_utf8())
            .rev()
            .find(|&end| valid(&run[..end]))
    }

    /// Character class bounding a match, and the full validator.
    fn lexical(&self) -> Option<(CharClass, Validator)> {
        Some(match self {
            Self::Ipv4 => (|c| c.is_ascii_digit() || c == '.', is_ipv4),
            Self::Port => (|c| c.is_ascii_digit(), is_port),
            Self::Name => (is_name_char, is_name),
            Self::Alpha => (|c| c.is_ascii_alphabetic(), is_alpha),
            Self::Digit => (|c| c.is_ascii_digit(), is_digits),
            Self::Number => (|c| c.is_ascii_digit() || "+-.".contains(c), is_number),
            Self::Datetime => (is_datetime_char, is_datetime),
            _ => return None,
        })
    }
}

/// Characters an unquoted shell word can carry without any expansion or
/// special meaning: no `;|&<>()$\`'"*?[]{}~!#` and no whitespace.
fn is_shell_safe(s: &str) -> bool {
    s.chars()
        .all(|c| is_word_char(c) || "._/+=:,@%-".contains(c))
}

/// An ASCII letter or digit, or a letter or digit of any other script (`报表`).
///
/// Non-ASCII is safe for the shell: every UTF-8 byte of a non-ASCII char is at
/// least 0x80, so it can never be read as a metacharacter. `is_alphanumeric`
/// excludes invisible format chars (U+200B, U+202E) and symbols like the
/// full-width slash `／`, so a word can't look different from what it is.
fn is_word_char(c: char) -> bool {
    c.is_alphanumeric()
}

/// Invisible or direction-changing characters that would make a logged command
/// read differently from what runs: format chars (U+200B zero-width space,
/// U+202E right-to-left override, U+FEFF), private use, unassigned, and the
/// Unicode line and paragraph separators.
static INVISIBLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\p{Cf}\p{Co}\p{Cn}\p{Zl}\p{Zp}]").unwrap());

fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_alpha(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphabetic())
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "._=+-".contains(c)
}

/// At least two characters, starting with a letter or digit.
fn is_name(s: &str) -> bool {
    let mut chars = s.chars();
    s.len() >= 2
        && chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(is_name_char)
}

/// `[+-]digits[.digits]`
fn is_number(s: &str) -> bool {
    let s = s.strip_prefix(['+', '-']).unwrap_or(s);
    match s.split_once('.') {
        Some((int, frac)) => is_digits(int) && is_digits(frac),
        None => is_digits(s),
    }
}

fn is_datetime_char(c: char) -> bool {
    c.is_ascii_digit() || ":/-".contains(c)
}

/// Loose date/time shape like `2021-01-03` or `18:00:00`.
fn is_datetime(s: &str) -> bool {
    (6..=10).contains(&s.len()) && s.chars().all(is_datetime_char)
}

/// 1..=65535 without leading zeros.
fn is_port(s: &str) -> bool {
    is_digits(s)
        && !s.starts_with('0')
        && s.len() <= 5
        && s.parse::<u32>().is_ok_and(|p| p <= 65535)
}

/// Dotted quad without leading zeros: many tools read `010` as octal 8.
fn is_ipv4(s: &str) -> bool {
    s.len() <= 15
        && s.split('.').count() == 4
        && s.split('.').all(|o| {
            is_digits(o)
                && o.len() <= 3
                && (o == "0" || !o.starts_with('0'))
                && o.parse::<u16>().is_ok_and(|n| n <= 255)
        })
}

/// One quoted string with nothing glued to it, safe to hand to a shell.
///
/// Inside double quotes the shell still expands `$` and `` ` `` and honours `\`
/// (`"a\"` would leave the string open), so all three are rejected there.
/// A leading `-` is rejected because the target command would read it as an
/// option once the shell strips the quotes (`tar '--checkpoint-action=exec=sh'`).
fn is_text(s: &str) -> bool {
    let Some(quote) = s.chars().next().filter(|c| matches!(c, '\'' | '"')) else {
        return false;
    };
    if s.len() < 3 || !s.ends_with(quote) {
        return false;
    }
    let inner = &s[1..s.len() - 1];
    if inner.contains(quote)
        || inner.starts_with('-')
        || inner.contains("$(")
        || inner.contains('`')
        || inner.chars().any(char::is_control)
        || INVISIBLE.is_match(inner)
    {
        return false;
    }
    quote == '\'' || !inner.contains(['$', '\\'])
}

fn is_any(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || ".:_/-".contains(c))
}

/// Every segment of a normalized absolute path is `[W._][W.:_-]*`, where `W` is a
/// letter or digit of any script (see [`is_word_char`]).
fn is_any_path(path: &str) -> bool {
    path == "/"
        || path[1..].split('/').all(|seg| {
            let mut chars = seg.chars();
            chars
                .next()
                .is_some_and(|c| is_word_char(c) || "._".contains(c))
                && chars.all(|c| is_word_char(c) || ".:_-".contains(c))
        })
}

/// Resolves `word` against `pwd` and removes `.`, `..` and empty segments, so a
/// whitelist like `/etc/fstab` can't be bypassed with `/etc/fstab/../shadow`.
pub fn normalize(pwd: &str, word: &str) -> String {
    let joined = if word.starts_with('/') {
        word.to_owned()
    } else {
        format!("{pwd}/{word}")
    };
    let mut parts = Vec::new();
    for seg in joined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            seg => parts.push(seg),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Whether some word beginning with `path` matches: the automaton is run
/// over `path`'s bytes — a `^` satisfied at its start alone, a `$` not
/// yet — and from the states it reaches, a match must be reachable: over
/// the transitions that take no byte, a `$` satisfied now that the word
/// could end, or any byte a range takes, as the rest of the word is ours
/// to choose. A word-boundary assertion is taken as satisfiable, since
/// the byte after it is chosen too.
fn on_the_way(nfa: &NFA, path: &str) -> bool {
    let bytes = path.as_bytes();
    let mut at = 0;
    let mut current = vec![nfa.start_anchored()];
    close(nfa, &mut current, bytes, at);
    for &byte in bytes {
        let mut next = Vec::new();
        for id in &current {
            match nfa.state(*id) {
                State::ByteRange { trans } if trans.start <= byte && byte <= trans.end => {
                    push(&mut next, trans.next);
                }
                State::Sparse(sparse) => next.extend(
                    sparse
                        .transitions
                        .iter()
                        .filter(|t| t.start <= byte && byte <= t.end)
                        .map(|t| t.next),
                ),
                State::Dense(dense) => {
                    // By byte, `ZERO` for none.
                    let target = dense.transitions[byte as usize];
                    if target != StateID::ZERO {
                        push(&mut next, target);
                    }
                }
                _ => {}
            }
        }
        if next.is_empty() {
            return false;
        }
        at += 1;
        close(nfa, &mut next, bytes, at);
        current = next;
    }
    reachable(nfa, current, bytes)
}

/// The states one step from `current` that take no byte: unions, captures
/// and the assertions that hold at `at` — `^` at the word's start, `$`
/// once it ends. Word boundaries are taken as holding: what follows is
/// chosen.
fn close(nfa: &NFA, current: &mut Vec<StateID>, path: &[u8], at: usize) {
    let mut i = 0;
    while i < current.len() {
        let id = current[i];
        i += 1;
        match nfa.state(id) {
            State::Union { alternates } => alternates.iter().for_each(|a| push(current, *a)),
            State::BinaryUnion { alt1, alt2 } => {
                push(current, *alt1);
                push(current, *alt2);
            }
            State::Capture { next, .. } => push(current, *next),
            State::Look { look, next } if holds(*look, path, at) => {
                push(current, *next);
            }
            _ => {}
        }
    }
}

/// Does the assertion hold at `at` of `path`?
fn holds(look: Look, path: &[u8], at: usize) -> bool {
    match look {
        Look::Start => at == 0,
        Look::End => at == path.len(),
        Look::StartLF => at == 0 || path[at - 1] == b'\n',
        Look::EndLF => at == path.len() || path[at] == b'\n',
        Look::StartCRLF => at == 0 || path[at - 1] == b'\n' || path[at - 1] == b'\r',
        Look::EndCRLF => at == path.len() || matches!(path[at], b'\n' | b'\r'),
        // The byte on either side is ours to choose.
        _ => true,
    }
}

/// Is a match reachable from `current` — now that the word may end — over
/// transitions taking no byte, or any byte a range takes?
fn reachable(nfa: &NFA, current: Vec<StateID>, path: &[u8]) -> bool {
    let mut seen: Vec<StateID> = current.clone();
    let mut stack = current;
    while let Some(id) = stack.pop() {
        let mut visit = |next: StateID| {
            if !seen.contains(&next) {
                seen.push(next);
                stack.push(next);
            }
        };
        match nfa.state(id) {
            State::Match { .. } => return true,
            State::Fail => {}
            State::ByteRange { trans } => visit(trans.next),
            State::Sparse(sparse) => sparse.transitions.iter().for_each(|t| visit(t.next)),
            State::Dense(dense) => dense
                .transitions
                .iter()
                .filter(|n| **n != StateID::ZERO)
                .for_each(|n| visit(*n)),
            State::Union { alternates } => alternates.iter().for_each(|a| visit(*a)),
            State::BinaryUnion { alt1, alt2 } => {
                visit(*alt1);
                visit(*alt2);
            }
            State::Capture { next, .. } => visit(*next),
            State::Look { look, next } => {
                if holds(*look, path, path.len()) {
                    visit(*next);
                }
            }
        }
    }
    false
}

/// A state once, at most.
fn push(states: &mut Vec<StateID>, next: StateID) {
    if !states.contains(&next) {
        states.push(next);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A custom type that is an alternation of literals — `a|b|c` — has
    /// those for Tab's candidates; anything with a class or a repeat has none.
    #[test]
    fn a_custom_type_of_literals_offers_them() {
        let registry = Registry::new(
            [],
            [
                ("ops", "a|b|c"),
                ("one", "x"),
                ("three", "ab[123]"),
                ("rthree", "[123]ab"),
                ("ten", "ab[0-9]"),
                ("wide", "ab[a-z]"),
                ("class", "[ab]"),
                ("repeat", "ab*"),
                ("mixed", "a|[bc]"),
                ("big", "[a-z]"),
                ("group", "(ab)+"),
            ],
        )
        .unwrap();
        let words = |t: &str| Kind::resolve(t, &registry).unwrap().words().to_vec();
        assert_eq!(words("ops"), ["a", "b", "c"]);
        assert_eq!(words("one"), ["x"]);
        assert_eq!(words("class"), ["a", "b"]);
        assert_eq!(words("three"), ["ab1", "ab2", "ab3"]);
        assert_eq!(words("rthree"), ["1ab", "2ab", "3ab"]);
        assert_eq!(
            words("ten"),
            [
                "ab0", "ab1", "ab2", "ab3", "ab4", "ab5", "ab6", "ab7", "ab8", "ab9"
            ]
        );
        assert_eq!(words("wide"), Vec::<String>::new());
        assert_eq!(words("mixed"), ["a", "b", "c"]);
        assert_eq!(words("big"), Vec::<String>::new());
        assert_eq!(words("repeat"), Vec::<String>::new());
        assert_eq!(words("group"), Vec::<String>::new());
        assert_eq!(Kind::Name.words(), Vec::<String>::new());
    }

    #[test]
    fn prefix_is_longest_valid() {
        assert_eq!(Kind::Ipv4.prefix_len("192.168.255.455:3333"), Some(14));
        assert_eq!(Kind::Port.prefix_len("83333"), Some(4));
        assert_eq!(Kind::Name.prefix_len("etc/fstab"), Some(3));
        assert_eq!(Kind::Number.prefix_len("1.5.3"), Some(3));
        assert_eq!(Kind::Name.prefix_len("1/foo"), None);
    }

    #[test]
    fn normalizes_paths() {
        assert_eq!(normalize("/etc", "fstab"), "/etc/fstab");
        assert_eq!(normalize("/etc", "/etc/fstab/../shadow"), "/etc/shadow");
        assert_eq!(normalize("/etc", "../../.."), "/");
    }

    #[test]
    fn a_path_kind_offers_the_directories_on_the_way() {
        let k = Kind::resolve(
            "path",
            &Registry::new(["/etc/passwd", "/var/log/.*"], []).unwrap(),
        )
        .unwrap();
        assert!(k.leads_to("/etc/"));
        assert!(k.leads_to("/var/lo"));
        assert!(k.leads_to("/var/log"));
        assert!(k.leads_to("/etc/passwd"));
        // Spelled past the literal: a match's business, not the way's.
        assert!(!k.leads_to("/etc/passwd-"));
        assert!(!k.leads_to("/home/"));
        assert!(!k.leads_to(""));
        // A group of alternatives spells each one's beginning out.
        let either = Kind::resolve(
            "path",
            &Registry::new(["(/etc/group|/opt/group)"], []).unwrap(),
        )
        .unwrap();
        assert!(either.leads_to("/etc/"));
        assert!(either.leads_to("/opt/gr"));
        assert!(either.leads_to("/etc/group"));
        assert!(!either.leads_to("/home/"));
        assert!(!either.leads_to("/root/x"));
        // The automaton, not the pattern's text: a class spells nothing out
        // to a reader, yet `/home/` can lead to `/home/u/a.out`.
        let classes =
            Kind::resolve("path", &Registry::new(["/[a-z0-9]+/a.out"], []).unwrap()).unwrap();
        assert!(classes.leads_to("/"));
        assert!(classes.leads_to("/home/"));
        assert!(
            classes.leads_to("/a/"),
            "one component, still to spell `a.out`"
        );
        assert!(!classes.leads_to("/Home/"), "the class has no `H`");
        assert!(!classes.leads_to("/etc/passwd"), "two components");
        assert!(classes.leads_to("/home/a.ou"), "still to type");
        assert!(!classes.leads_to("/home/a.out/x"), "past the match");
        assert!(classes.leads_to("/etc/a.out"));
        // Any word beginning with the path: a file may be on the way too.
        let any = Kind::resolve("path", &Registry::new(["([^ ]+)/x"], []).unwrap()).unwrap();
        assert!(any.leads_to("/home/"));
        assert!(any.leads_to("/home/.bash_history"));
        // Still on the way: `/x` completes it, `[^ ]+` taking `/y` too.
        assert!(any.leads_to("/home/.bash_history/y"));
        let all = Kind::resolve("path", &Registry::new([".*"], []).unwrap()).unwrap();
        assert!(all.leads_to("/home/.bash_history"));
        assert!(!all.leads_to(""));
        // Not a `{{path}}`: nothing is on the way.
        assert!(!Kind::AnyPath.leads_to("/etc/"));
    }

    #[test]
    fn text_is_shell_safe() {
        assert!(is_text("'$HOME \\ ok'"));
        assert!(is_text(r#""plain words""#));
        for bad in [
            r#""$HOME""#,
            r#""${x}""#,
            r#""a\""#,
            "'$(id)'",
            "'`id`'",
            "''",
            "'a\nb'",
            "'\x1b[2J'",
            "'-rf'",
            "'--checkpoint-action=exec=sh'",
        ] {
            assert!(!is_text(bad), "{bad}");
        }
    }

    #[test]
    fn loose_admin_regexes_stay_shell_safe() {
        let reg = Registry::new(["/var/log/.+"], [("host", ".+")]).unwrap();
        let path = Kind::resolve("path", &reg).unwrap();
        let host = Kind::resolve("host", &reg).unwrap();
        assert!(path.matches("/var/log/messages", "/"));
        for bad in [
            "/var/log/x;id",
            "/var/log/$(id)",
            "/var/log/`id`",
            "/var/log/*",
        ] {
            assert!(!path.matches(bad, "/"), "{bad}");
        }
        // Relative words are checked as /var/log/<word>, but reach the command raw.
        assert!(!path.matches("-rf", "/var/log"));
        assert!(!path.matches("~root", "/var/log"));
        assert!(!host.matches("a;id", "/"));
        assert_eq!(host.prefix_len("a|b"), None);
    }

    #[test]
    fn ipv4_rejects_octal_looking_octets() {
        assert!(is_ipv4("10.0.0.1"));
        assert!(!is_ipv4("010.0.0.1"));
        assert!(!is_ipv4("10.00.0.1"));
    }

    #[test]
    fn unicode_paths() {
        assert!(Kind::AnyPath.matches("/data/报表/2026年.csv", "/"));
        assert!(Kind::AnyPath.matches("文档", "/home/张三"));
        assert!(Kind::AnyPath.matches("/srv/café", "/"));
        for bad in [
            "/data/\u{202E}vsc.exe", // right-to-left override
            "/data/a\u{200B}b",      // zero-width space
            "/data/\u{FEFF}x",       // BOM
            "/data/a／..／b",        // full-width slash is a symbol, not a separator
            "/data/a\u{3000}b",      // ideographic space
            "/data/\u{E000}",        // private use
        ] {
            assert!(!Kind::AnyPath.matches(bad, "/"), "{bad:?}");
        }

        let reg = Registry::new(["/data/.+"], []).unwrap();
        let path = Kind::resolve("path", &reg).unwrap();
        assert!(path.matches("/data/报表.csv", "/"));
        assert!(!path.matches("/data/报表\u{202E}.csv", "/"));
    }

    #[test]
    fn text_rejects_invisible_chars() {
        assert!(is_text("'中文 文件'"));
        assert!(is_text("'全角　空格'")); // U+3000 is visible spacing inside quotes
        for bad in ["'a\u{202E}b'", "'a\u{200B}b'", "'\u{2028}'", "'\u{FEFF}x'"] {
            assert!(!is_text(bad), "{bad:?}");
        }
    }

    #[test]
    fn path_whitelist_is_anchored() {
        let reg = Registry::new(["/etc/(fstab|passwd)"], []).unwrap();
        let path = Kind::resolve("path", &reg).unwrap();
        assert!(path.matches("fstab", "/etc"));
        assert!(!path.matches("/etc/fstab/../shadow", "/"));
        assert!(!path.matches("/x/etc/fstab", "/"));
        assert!(!path.matches("/etc/passwdX", "/"));
    }
}
