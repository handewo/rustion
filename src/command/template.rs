//! Parsing and matching of argument templates.
//!
//! Template grammar:
//!
//! ```text
//! template    := word (SPACE word)*
//! word        := (literal | hidden | placeholder)+
//! hidden      := "{{{" text "}}}"          emitted to the command, never typed by the user
//! placeholder := "{{" type [":" description [":" mode [":" id]]] "}}"
//! mode        := "o" | "m" | "om" | "mo"   optional / repeated
//! ```
//!
//! Spaces inside a quoted literal (`'+%Y%m%d %H:%M:%S'`) don't split words, which
//! mirrors how the user's line is split.

use std::borrow::Cow;

use logos::{Lexer, Logos};

use super::{
    TemplateError, TemplateErrorKind,
    kind::{Kind, Registry},
};

#[derive(Logos, Debug)]
enum Piece<'s> {
    #[token("{{{", |lex| closed_by(lex, "}}}"))]
    Hidden(&'s str),
    #[token("{{", |lex| closed_by(lex, "}}"))]
    Placeholder(&'s str),
    #[regex(r"[ \t]+", |lex| lex.slice())]
    Space(&'s str),
    #[regex(r"[^{ \t]+", |lex| lex.slice())]
    #[token("{", |lex| lex.slice())]
    Text(&'s str),
}

/// Consumes up to and including `delim`, returning the text in between.
fn closed_by<'s>(lex: &mut Lexer<'s, Piece<'s>>, delim: &str) -> Option<&'s str> {
    let rest = lex.remainder();
    let end = rest.find(delim)?;
    lex.bump(end + delim.len());
    Some(&rest[..end])
}

#[derive(Debug, Clone)]
pub(crate) struct Slot {
    kind: Kind,
    optional: bool,
    repeated: bool,
    /// What help shows for it: the description, or the type name in capitals.
    label: String,
    /// The admin's name for it, the fourth field: what a command's `complete`
    /// keys on. Empty when none was given.
    id: String,
}

impl Slot {
    /// `NAME`, `[NAME]`, `NAME...` or `[NAME...]`.
    fn usage(&self) -> String {
        let repeated = if self.repeated { "..." } else { "" };
        if self.optional {
            format!("[{}{repeated}]", self.label)
        } else {
            format!("{}{repeated}", self.label)
        }
    }

    pub(crate) fn kind(&self) -> &Kind {
        &self.kind
    }

    pub(crate) fn id(&self) -> &str {
        &self.id
    }
}

#[derive(Debug, Clone)]
pub(crate) enum Segment {
    Literal(String),
    Hidden(String),
    Slot(Slot),
}

#[derive(Debug, Clone)]
pub(crate) enum Word {
    /// Only hidden text: consumes no input.
    Hidden(String),
    /// Literals, hidden text and plain inline placeholders sharing one input word.
    Mixed(Vec<Segment>),
    /// A lone placeholder; the only place `o`/`m` modes are allowed.
    Slot(Slot),
}

#[cfg(test)]
impl Word {
    /// The placeholder, for a word that is one.
    pub(crate) fn slot(&self) -> Option<&Slot> {
        match self {
            Self::Slot(slot) => Some(slot),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Template {
    source: String,
    words: Vec<Word>,
}

impl Template {
    pub fn parse(source: &str, registry: &Registry) -> Result<Self, TemplateError> {
        Self::parse_words(source, registry)
            .map(|words| Self {
                source: source.to_owned(),
                words,
            })
            .map_err(|kind| TemplateError {
                template: source.to_owned(),
                kind,
            })
    }

    fn parse_words(source: &str, registry: &Registry) -> Result<Vec<Word>, TemplateErrorKind> {
        let mut words = Vec::new();
        let mut segments = Vec::new();
        let mut quote = None;
        let mut lexer = Piece::lexer(source);
        while let Some(piece) = lexer.next() {
            let piece =
                piece.map_err(|()| TemplateErrorKind::UnclosedBrace(lexer.slice().to_owned()))?;
            match piece {
                Piece::Space(_) if quote.is_none() => {
                    push_word(&mut words, std::mem::take(&mut segments))?;
                }
                Piece::Space(s) => push_literal(&mut segments, s),
                Piece::Text(s) => {
                    for c in s.chars() {
                        quote = match quote {
                            Some(q) if q == c => None,
                            None if c == '\'' || c == '"' => Some(c),
                            q => q,
                        };
                    }
                    push_literal(&mut segments, s);
                }
                Piece::Hidden(s) => segments.push(Segment::Hidden(s.to_owned())),
                Piece::Placeholder(spec) => {
                    segments.push(Segment::Slot(parse_slot(spec, registry)?));
                }
            }
        }
        if let Some(q) = quote {
            return Err(TemplateErrorKind::UnclosedQuote(q));
        }
        push_word(&mut words, segments)?;
        Ok(words)
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    /// The template as help shows it: literals as written, each placeholder by
    /// its label, hidden text left out.
    pub fn usage(&self) -> String {
        let words: Vec<String> = self
            .words
            .iter()
            .filter_map(|word| match word {
                Word::Hidden(_) => None,
                Word::Slot(slot) => Some(slot.usage()),
                Word::Mixed(segments) => Some(
                    segments
                        .iter()
                        .map(|seg| match seg {
                            Segment::Literal(lit) => lit.clone(),
                            Segment::Hidden(_) => String::new(),
                            Segment::Slot(slot) => slot.usage(),
                        })
                        .collect(),
                ),
            })
            .filter(|w: &String| !w.is_empty())
            .collect();
        words.join(" ")
    }

    /// What the word after `typed` may be, for tab completion: `None` when
    /// the typed words match nothing here. The walk is [`Self::match_words`]
    /// stopped one word early, greedy and possessive the same way, so what it
    /// offers is exactly what would be accepted. With the input spent, every
    /// word reachable without more of it is offered.
    pub(crate) fn next_words(
        &self,
        typed: &[&str],
        partial: &str,
        options: &[String],
        pwd: &str,
    ) -> Option<Vec<Next>> {
        let mut rest = typed;
        let mut used = Vec::new();
        for (at, word) in self.words.iter().enumerate() {
            if rest.is_empty() {
                return Some(self.reachable_with(word, at, partial));
            }
            match word {
                Word::Hidden(_) => {}
                Word::Mixed(segments) => {
                    take_options(&mut rest, options, &mut used, &mut Vec::new())?;
                    if rest.is_empty() {
                        return Some(self.reachable_with(word, at, partial));
                    }
                    let (first, tail) = rest.split_first()?;
                    match_mixed(segments, first)?;
                    rest = tail;
                }
                Word::Slot(slot) => {
                    take_options(&mut rest, options, &mut used, &mut Vec::new())?;
                    if rest.is_empty() {
                        return Some(self.reachable(at));
                    }
                    let mut taken = 0;
                    while (taken == 0 || slot.repeated)
                        && let [first, tail @ ..] = rest
                        && slot.kind.matches(first, pwd)
                    {
                        rest = tail;
                        taken += 1;
                    }
                    if rest.is_empty() {
                        // A slot that took its word is done, unless it takes
                        // more; one left out, or a required one still empty,
                        // is still ahead.
                        let ahead = if taken > 0 && !slot.repeated {
                            at + 1
                        } else {
                            at
                        };
                        return Some(self.reachable(ahead));
                    }
                    if taken == 0 && !slot.optional {
                        return None;
                    }
                }
            }
        }
        rest.is_empty().then(Vec::new)
    }

    /// The ids of its placeholders, empty ones included.
    pub(crate) fn ids(&self) -> impl Iterator<Item = String> + '_ {
        self.words.iter().flat_map(|word| {
            // Every slot of a mixed word, not the first alone.
            match word {
                Word::Slot(slot) => Box::new(std::iter::once(slot.id.clone()))
                    as Box<dyn Iterator<Item = String> + '_>,
                Word::Mixed(segments) => Box::new(segments.iter().filter_map(|seg| match seg {
                    Segment::Slot(slot) => Some(slot.id.clone()),
                    _ => None,
                })),
                Word::Hidden(_) => Box::new(std::iter::empty()),
            }
        })
    }

    /// [`Self::reachable`] with a mixed word half typed — `127.0.0.1:` for
    /// `{{ipv4}}:{{port}}` — offering the slot it is waiting for too. Typed
    /// whole, the word is done with: what follows it is next, [`Next::After`].
    fn reachable_with(&self, word: &Word, at: usize, partial: &str) -> Vec<Next> {
        let mut next = self.reachable(at);
        if let Word::Mixed(segments) = word
            && let Some(half) = partial_mixed(segments, partial)
        {
            if matches!(&half, Next::Literal(whole) if whole == partial) {
                return self
                    .reachable(at + 1)
                    .into_iter()
                    .map(|next| Next::After(Box::new(next)))
                    .collect();
            }
            if !next.iter().any(|n| n.key() == half.key()) {
                next.push(half);
            }
        }
        next
    }

    /// Every word ahead of `at` the user may type next.
    fn reachable(&self, at: usize) -> Vec<Next> {
        let mut out = Vec::new();
        for word in &self.words[at..] {
            match word {
                Word::Hidden(_) => {}
                Word::Mixed(segments) => {
                    out.push(
                        match segments.iter().position(|s| matches!(s, Segment::Slot(_))) {
                            Some(at) => Next::Inline {
                                before: literals(&segments[..at]),
                                after: literals(&segments[at + 1..]),
                                slot: match &segments[at] {
                                    Segment::Slot(slot) => slot.clone(),
                                    _ => unreachable!(),
                                },
                                more: has_slot(&segments[at + 1..]),
                            },
                            None => Next::Literal(literals(segments)),
                        },
                    );
                    return out;
                }
                Word::Slot(slot) => {
                    out.push(Next::Slot(slot.clone()));
                    // A repeated slot takes another word, an optional one may
                    // be left out: what follows is reachable too.
                    if !slot.optional && !slot.repeated {
                        return out;
                    }
                }
            }
        }
        out
    }

    /// Matches the user's words, returning the arguments to execute.
    ///
    /// Options may appear before any input-consuming word and at the end, each at
    /// most once. Every placeholder is greedy and possessive: once it takes a word
    /// it keeps it.
    pub(crate) fn match_words<'a>(
        &'a self,
        input: &[&'a str],
        options: &[String],
        pwd: &str,
    ) -> Option<String> {
        let mut out: Vec<Cow<'a, str>> = Vec::new();
        let mut used = Vec::new();
        let mut rest = input;
        for word in &self.words {
            match word {
                Word::Hidden(text) => out.push(Cow::Borrowed(text)),
                Word::Mixed(segments) => {
                    take_options(&mut rest, options, &mut used, &mut out)?;
                    let (first, tail) = rest.split_first()?;
                    out.push(Cow::Owned(match_mixed(segments, first)?));
                    rest = tail;
                }
                Word::Slot(slot) => {
                    take_options(&mut rest, options, &mut used, &mut out)?;
                    let mut taken = 0;
                    while (taken == 0 || slot.repeated)
                        && let [first, tail @ ..] = rest
                        && slot.kind.matches(first, pwd)
                    {
                        out.push(Cow::Borrowed(first));
                        rest = tail;
                        taken += 1;
                    }
                    if taken == 0 && !slot.optional {
                        return None;
                    }
                }
            }
        }
        take_options(&mut rest, options, &mut used, &mut out)?;
        rest.is_empty().then(|| out.join(" "))
    }
}

/// The text the user types of a `Mixed` word's segments: its literals.
/// A mixed word being typed, `partial`, against its segments: what of the
/// word is typed before the first slot that is still empty — `127.0.0.1:`
/// before `{{port}}` — with that slot; or, the word typed into a slot, the
/// literals before that slot with what was typed of it as the slot's own
/// prefix (`x/etc/as` for `{{name}}/etc/{{name}}/sys` offers `x/etc/` and
/// `asdf/etc/`). A literal the word stops inside is taken as typed —
/// `x/etc/dd/` for `{{name}}/etc/{{name}}/sys` has `/sys` — and when that
/// makes the word whole, the word is offered (`Next::Literal`). `None` when
/// the partial matches nothing of the word or has the word whole already.
fn partial_mixed(segments: &[Segment], partial: &str) -> Option<Next> {
    let mut rest = partial;
    let mut before = String::new();
    for (at, segment) in segments.iter().enumerate() {
        match segment {
            Segment::Literal(lit) => match rest.strip_prefix(lit.as_str()) {
                Some(left) => {
                    before.push_str(lit);
                    rest = left;
                }
                // Stopped inside the literal, with something typed of it.
                None if !rest.is_empty() && lit.starts_with(rest) => {
                    before.push_str(lit);
                    rest = "";
                }
                None => return None,
            },
            // Hidden text is never typed, so it is none of what was.
            Segment::Hidden(_) => {}
            Segment::Slot(slot) => {
                // Nothing typed of this slot: it is the one to come, once
                // something of the word is.
                if rest.is_empty() {
                    return (at > 0).then_some(Next::Inline {
                        before,
                        after: literals(&segments[at + 1..]),
                        slot: slot.clone(),
                        more: has_slot(&segments[at + 1..]),
                    });
                }
                let n = slot.kind.prefix_len(rest).filter(|n| *n > 0)?;
                // The word ends inside this slot: it is the one to come,
                // with what was typed of it left to its candidates.
                if rest.len() == n {
                    return Some(Next::Inline {
                        before,
                        after: literals(&segments[at + 1..]),
                        slot: slot.clone(),
                        more: has_slot(&segments[at + 1..]),
                    });
                }
                before.push_str(&rest[..n]);
                rest = &rest[n..];
            }
        }
    }
    // A literal stopped inside is offered whole; so is a word typed whole,
    // which `reachable_with` tells by its being the word itself.
    (rest.is_empty()).then_some(Next::Literal(before))
}

/// Whether a slot is still to come in `segments`.
fn has_slot(segments: &[Segment]) -> bool {
    segments.iter().any(|seg| matches!(seg, Segment::Slot(_)))
}

/// The literal text of `segments` up to the next slot: what a candidate for
/// the slot before them is glued to, with the rest of the word still to type
/// (`{{name}}/etc/{{name}}/sys` offers `x/etc/`, never `x/etc//sys`).
fn literals(segments: &[Segment]) -> String {
    segments
        .iter()
        .take_while(|seg| !matches!(seg, Segment::Slot(_)))
        .filter_map(|seg| match seg {
            Segment::Literal(lit) => Some(lit.as_str()),
            _ => None,
        })
        .collect()
}

/// A word tab completion may offer next: typed as is, or a placeholder,
/// alone or between the literals glued to it (`--user={{name}}`).
#[derive(Debug, Clone)]
pub(crate) enum Next {
    Literal(String),
    Slot(Slot),
    Inline {
        before: String,
        after: String,
        slot: Slot,
        /// A slot follows in the word: a candidate for this one is not a
        /// whole word (`127.0.0.1:` for `{{ipv4}}:{{port}}`).
        more: bool,
    },
    /// The word being typed is whole (`show`, `user-1001.slice`): what
    /// follows it is offered with nothing of it typed, so it shares nothing
    /// with the partial and is placed after the word, not over it.
    After(Box<Next>),
}

impl Next {
    /// What tells two of these apart: a literal by its text, a placeholder
    /// by its id or type, an inline one by all three.
    pub(crate) fn key(&self) -> String {
        match self {
            Next::Literal(s) => format!("l:{s}"),
            Next::Slot(slot) => format!("s:{}", slot.id()),
            Next::Inline {
                before,
                after,
                slot,
                ..
            } => format!("i:{before}{}{after}", slot.id()),
            Next::After(next) => format!("a:{}", next.key()),
        }
    }
}

#[cfg(test)]
impl Next {
    /// `lit:text`, `slot:` or `inline:before|after`, for the tests.
    pub(crate) fn show(&self) -> String {
        match self {
            Next::Literal(s) => format!("lit:{s}"),
            Next::Slot(_) => "slot:".to_owned(),
            Next::Inline { before, after, .. } => format!("inline:{before}|{after}"),
            Next::After(next) => format!("after:{}", next.show()),
        }
    }
}

fn push_literal(segments: &mut Vec<Segment>, s: &str) {
    match segments.last_mut() {
        Some(Segment::Literal(lit)) => lit.push_str(s),
        _ => segments.push(Segment::Literal(s.to_owned())),
    }
}

fn push_word(words: &mut Vec<Word>, mut segments: Vec<Segment>) -> Result<(), TemplateErrorKind> {
    let word = match segments.as_slice() {
        [] => return Ok(()),
        [Segment::Slot(_)] => match segments.pop() {
            Some(Segment::Slot(slot)) => Word::Slot(slot),
            _ => unreachable!(),
        },
        segs if segs.iter().all(|s| matches!(s, Segment::Hidden(_))) => Word::Hidden(
            segs.iter()
                .filter_map(|s| match s {
                    Segment::Hidden(h) => Some(h.as_str()),
                    _ => None,
                })
                .collect(),
        ),
        segs => {
            for seg in segs {
                if let Segment::Slot(slot) = seg {
                    let name = || slot.kind.name().to_owned();
                    if slot.kind.is_inline() {
                        return Err(TemplateErrorKind::NotInline(name()));
                    }
                    if slot.optional || slot.repeated {
                        return Err(TemplateErrorKind::ModeNotInline(name()));
                    }
                }
            }
            Word::Mixed(segments)
        }
    };
    words.push(word);
    Ok(())
}

/// Parses `type[:description[:mode[:id]]]`. The description is a tip for humans,
/// may contain spaces, and is only used by help. The id names the placeholder
/// for a command's `complete`; it is an identifier, so it may not contain
/// spaces, and help never shows it.
fn parse_slot(spec: &str, registry: &Registry) -> Result<Slot, TemplateErrorKind> {
    let mut parts = spec.split(':');
    let type_name = parts.next().unwrap_or_default();
    let description = parts.next().unwrap_or_default();
    let mode = parts.next().unwrap_or_default();
    let id = parts.next().unwrap_or_default();
    if parts.next().is_some() {
        return Err(TemplateErrorKind::TooManyFields(spec.to_owned()));
    }
    if type_name.is_empty() {
        return Err(TemplateErrorKind::EmptyType(spec.to_owned()));
    }
    if type_name.contains(char::is_whitespace)
        || mode.contains(char::is_whitespace)
        || id.contains(char::is_whitespace)
    {
        return Err(TemplateErrorKind::Whitespace(spec.to_owned()));
    }
    let (optional, repeated) = match mode {
        "" => (false, false),
        "o" => (true, false),
        "m" => (false, true),
        "om" | "mo" => (true, true),
        other => {
            return Err(TemplateErrorKind::UnknownMode {
                spec: spec.to_owned(),
                mode: other.to_owned(),
            });
        }
    };
    let kind = Kind::resolve(type_name, registry)
        .ok_or_else(|| TemplateErrorKind::UnknownType(type_name.to_owned()))?;
    let label = if description.is_empty() {
        type_name.to_uppercase()
    } else {
        description.to_owned()
    };
    Ok(Slot {
        kind,
        optional,
        repeated,
        label,
        id: id.to_owned(),
    })
}

/// Consumes leading option words. Fails if an option repeats one already used.
fn take_options<'a>(
    rest: &mut &[&'a str],
    options: &[String],
    used: &mut Vec<&'a str>,
    out: &mut Vec<Cow<'a, str>>,
) -> Option<()> {
    while let [first, tail @ ..] = *rest
        && options.iter().any(|o| o == first)
    {
        if used.contains(first) {
            return None;
        }
        used.push(first);
        out.push(Cow::Borrowed(first));
        *rest = tail;
    }
    Some(())
}

fn match_mixed(segments: &[Segment], word: &str) -> Option<String> {
    let mut rest = word;
    let mut out = String::new();
    for segment in segments {
        match segment {
            Segment::Literal(lit) => {
                rest = rest.strip_prefix(lit.as_str())?;
                out.push_str(lit);
            }
            Segment::Hidden(text) => out.push_str(text),
            Segment::Slot(slot) => {
                let n = slot.kind.prefix_len(rest)?;
                out.push_str(&rest[..n]);
                rest = &rest[n..];
            }
        }
    }
    rest.is_empty().then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(src: &str) -> Result<Template, TemplateError> {
        Template::parse(src, &Registry::default())
    }

    #[test]
    fn rejects_bad_templates() {
        use TemplateErrorKind as K;
        let s = String::from;
        let cases = [
            ("{{na me}}", K::Whitespace(s("na me"))),
            ("{{name:tip:o m}}", K::Whitespace(s("name:tip:o m"))),
            ("{{name:a:o:x:y}}", K::TooManyFields(s("name:a:o:x:y"))),
            ("foo{{anypath}}", K::NotInline(s("anypath"))),
            ("{{any}}x", K::NotInline(s("any"))),
            ("/etc/{{text::o}}", K::ModeNotInline(s("text"))),
            ("{{{x}}}{{port::om}}", K::ModeNotInline(s("port"))),
            ("{{datetime::o}}-00:00", K::ModeNotInline(s("datetime"))),
            ("{{nope}}", K::UnknownType(s("nope"))),
            ("{{:A:}}", K::EmptyType(s(":A:"))),
            ("{{}}", K::EmptyType(s(""))),
            (
                "{{name::x}}",
                K::UnknownMode {
                    spec: s("name::x"),
                    mode: s("x"),
                },
            ),
            ("{{name", K::UnclosedBrace(s("{{"))),
            ("'unclosed", K::UnclosedQuote('\'')),
        ];
        for (src, kind) in cases {
            let err = parse(src).unwrap_err();
            assert_eq!(err.kind, kind, "{src}");
            assert_eq!(err.template, src);
        }
    }

    #[test]
    fn text_inside_a_path() {
        let t = parse("/etc/{{text:MSG}}.conf").unwrap();
        let check = |word: &str| t.match_words(&[word], &[], "/");
        assert_eq!(
            check("/etc/'a b c'.conf").as_deref(),
            Some("/etc/'a b c'.conf")
        );
        assert_eq!(
            check(r#"/etc/"my file".conf"#).as_deref(),
            Some(r#"/etc/"my file".conf"#)
        );
        for bad in [
            "/etc/'../root/.ssh/id_rsa'.conf", // traversal
            "/etc/'..'.conf",
            "/etc/'.'.conf",
            "/etc/'a/b'.conf",
            "/etc/'-rf'.conf",      // option-looking content
            r#"/etc/"$HOME".conf"#, // expansion
            "/etc/'$(id)'.conf",
            "/etc/''.conf",     // empty
            "/etc/'a''b'.conf", // second string glued on
            "/etc/'a b'",       // missing `.conf`
            "/etc/a b.conf",    // unquoted
        ] {
            assert_eq!(check(bad), None, "{bad}");
        }
        // `..` as a substring of a name is fine, only a whole `..` component escapes.
        assert!(check("/etc/'a..b'.conf").is_some());
    }

    #[test]
    fn description_may_contain_spaces() {
        let t = parse("-s {{name:login name of the user:o}} -k").unwrap();
        assert_eq!(t.words.len(), 3);
        assert!(matches!(&t.words[1], Word::Slot(s) if s.optional));
    }

    #[test]
    fn quoted_literal_is_one_word() {
        let t = parse("'+%Y%m%d %H:%M:%S'").unwrap();
        assert_eq!(t.words.len(), 1);
    }

    #[test]
    fn a_fourth_field_is_the_id() {
        let t = parse("show {{name:unit::unit}}").unwrap();
        assert_eq!(t.words[1].slot().unwrap().id(), "unit");
        // Help shows the description, never the id.
        assert_eq!(t.usage(), "show unit");
        // No id, no description, both: whatever was typed before still parses.
        for (src, id) in [
            ("{{name}}", ""),
            ("{{name::m}}", ""),
            ("{{name:unit:o:u}}", "u"),
        ] {
            let word = &parse(src).unwrap().words[0];
            assert_eq!(word.slot().unwrap().id(), id, "{src}");
        }
        assert_eq!(
            parse("{{name:u:o:x:y}}").unwrap_err().kind,
            TemplateErrorKind::TooManyFields(String::from("name:u:o:x:y"))
        );
        assert_eq!(
            parse("{{name:::a b}}").unwrap_err().kind,
            TemplateErrorKind::Whitespace(String::from("name:::a b"))
        );
    }

    /// What the words after `typed` may be, by kind and text.
    fn next(template: &str, typed: &[&str]) -> Option<Vec<String>> {
        next_typed(template, typed, "")
    }

    /// [`next`] with the word being typed, when one is.
    fn next_typed(template: &str, typed: &[&str], partial: &str) -> Option<Vec<String>> {
        parse(template)
            .unwrap()
            .next_words(typed, partial, &[], "/")
            .map(|next| next.into_iter().map(|n| n.show()).collect())
    }

    #[test]
    fn next_words_split_a_half_typed_inline_word() {
        let t = "{{ipv4:IP::host}}:{{port:PORT::port}}";
        // `127.0.0.1:` has its host and is waiting for the port; the host
        // is still offered too, for a user who means to change it.
        assert_eq!(
            next_typed(t, &[], "127.0.0.1:"),
            Some(vec!["inline:|:".into(), "inline:127.0.0.1:|".into()])
        );
        // Hidden text is not typed: the slot is what is typed, offered plain.
        assert_eq!(
            next_typed("{{{http://}}}{{port:PORT::p}}", &[], "12"),
            Some(vec!["inline:|".into()])
        );
        // Stopped inside a literal: the first slot alone, whose answers
        // the typed text then lets none of through.
        assert_eq!(
            next_typed(t, &[], "127.0.0."),
            Some(vec!["inline:|:".into()])
        );
        // Typed into the port, that is the slot offered, `80` the prefix
        // of its candidates — as a lone `{{port}}` would be.
        assert_eq!(
            next_typed(t, &[], "127.0.0.1:80"),
            Some(vec!["inline:|:".into(), "inline:127.0.0.1:|".into()])
        );
        assert_eq!(next_typed(t, &[], "abc:"), Some(vec!["inline:|:".into()]));
        // Past the mixed word, the partial is the next literal's; typed
        // whole, it is done with — nothing follows here.
        assert_eq!(
            next_typed("--user={{name}} x", &["--user=ab"], ""),
            Some(vec!["lit:x".into()])
        );
        assert_eq!(
            next_typed("--user={{name}} x", &["--user=ab"], "x"),
            Some(vec![])
        );
    }

    #[test]
    fn next_words_stop_an_inline_word_at_its_next_slot() {
        let t = "{{name:NAME::p}}/etc/{{name:conf}}/sys";
        // The first slot's candidate is glued to the literal up to the
        // second, which is still to type: not a word with a hole in it.
        assert_eq!(next(t, &[]), Some(vec!["inline:|/etc/".into()]));
        // Once typed that far, the second slot is the one to come — the
        // first is still offered, for a user who means to change it.
        assert_eq!(
            next_typed(t, &[], "asdf/etc/"),
            Some(vec!["inline:|/etc/".into(), "inline:asdf/etc/|/sys".into()])
        );
        // Typed into the second slot: still that slot, its typed part
        // becoming the prefix of its candidates, not the first slot's.
        assert_eq!(
            next_typed(t, &[], "asdf/etc/as"),
            Some(vec!["inline:|/etc/".into(), "inline:asdf/etc/|/sys".into()])
        );
        // Stopped inside `/sys`: the literal is taken as typed, and the
        // word, now whole, is what is offered.
        assert_eq!(
            next_typed(t, &[], "asdf/etc/dd/"),
            Some(vec!["inline:|/etc/".into(), "lit:asdf/etc/dd/sys".into()])
        );
        assert_eq!(
            next_typed(t, &[], "asdf/etc/dd/s"),
            Some(vec!["inline:|/etc/".into(), "lit:asdf/etc/dd/sys".into()])
        );
        // Typed whole: the word is done with, nothing of it is offered again;
        // what follows it is next, and here nothing does.
        assert_eq!(next_typed(t, &[], "asdf/etc/dd/sys"), Some(vec![]));
        // A literal word typed whole too: what follows is next, after it.
        let t = "set-property user-{{digit:UID::uid}}.slice";
        assert_eq!(
            next_typed(t, &[], "set-property"),
            Some(vec!["after:inline:user-|.slice".into()])
        );
        // A slot after that literal: the word is not whole, the slot is next.
        let t = "{{name:NAME::p}}/etc/{{name:conf::conf}}/sys/{{name:x::x}}";
        assert_eq!(
            next_typed(t, &[], "asdf/etc/dd/"),
            Some(vec![
                "inline:|/etc/".into(),
                "inline:asdf/etc/dd/sys/|".into()
            ])
        );
    }

    #[test]
    fn next_words_follow_the_typed_words() {
        let t = "show {{name}}";
        assert_eq!(next(t, &[]), Some(vec!["lit:show".into()]));
        assert_eq!(next(t, &["show"]), Some(vec!["slot:".into()]));
        // The slot took `sshd`: nothing follows it.
        assert_eq!(next(t, &["show", "sshd"]), Some(vec![]));
        // A word the slot refuses matches nothing.
        assert_eq!(next(t, &["show", "-x"]), None);
        // More typed than the template holds.
        assert_eq!(next(t, &["show", "a", "b"]), None);
    }

    #[test]
    fn next_words_offer_what_is_reachable() {
        // An optional slot offers itself and what follows it.
        assert_eq!(
            next("status {{name:unit:o}} --full", &["status"]),
            Some(vec!["slot:".into(), "lit:--full".into()])
        );
        // A repeated slot offers itself again and what follows it.
        assert_eq!(
            next("sort {{name::m}} -r", &["sort", "ab"]),
            Some(vec!["slot:".into(), "lit:-r".into()])
        );
        assert_eq!(
            next("sort {{name::m}} -r", &["sort", "ab", "-r"]),
            Some(vec![])
        );
        // A literal after a taken slot.
        assert_eq!(
            next("{{name}} restart", &["ab"]),
            Some(vec!["lit:restart".into()])
        );
        // Hidden words are stepped over.
        assert_eq!(
            next("{{name}} {{{-h}}} status", &["ab"]),
            Some(vec!["lit:status".into()])
        );
        // An option typed where one may stand is consumed as one.
        assert_eq!(
            parse("sort {{name}}")
                .unwrap()
                .next_words(&["-r"], "", &["-r".into()], "/")
                .map(|n| n.len()),
            Some(1)
        );
        // An optional slot left out: what follows is reachable, and so is it.
        assert_eq!(next("{{name:unit:o}}", &[]), Some(vec!["slot:".into()]));
    }

    #[test]
    fn next_words_split_an_inline_word() {
        assert_eq!(
            next("--user={{name}}", &[]),
            Some(vec!["inline:--user=|".into()])
        );
        assert_eq!(
            next("/opt/{{name}}/data", &[]),
            Some(vec!["inline:/opt/|/data".into()])
        );
        // Literal and hidden text alone: one literal word.
        assert_eq!(
            next("{{{--}}}verbose", &[]),
            Some(vec!["lit:verbose".into()])
        );
        // The inline word taken, what follows.
        assert_eq!(
            next("--user={{name}} x", &["--user=ab"]),
            Some(vec!["lit:x".into()])
        );
        assert_eq!(next("--user={{name}} x", &["ab"]), None);
    }
}
