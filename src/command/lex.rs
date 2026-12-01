//! Splits a user's input line into words, and at `|`, `&&` and `||`.

use std::fmt;

use logos::Logos;

use super::LexError;

#[derive(Logos, Debug, PartialEq)]
#[logos(skip r"[ \t\r\n]+")]
enum Raw {
    /// Unquoted runs and quoted strings glued together, like a shell word:
    /// `foo`, `'a b'`, `/etc/'x y'`. Quotes are kept so `{{text}}` can see them.
    #[regex(r#"([^ \t\r\n'"]|'[^']*'|"[^"]*")+"#)]
    Word,
}

/// Splits `line` on whitespace, keeping quoted strings (and their quotes) intact.
pub fn split_words(line: &str) -> Result<Vec<&str>, LexError> {
    let mut lexer = Raw::lexer(line);
    let mut words = Vec::new();
    while let Some(token) = lexer.next() {
        match token {
            Ok(Raw::Word) => words.push(lexer.slice()),
            Err(()) => {
                return Err(LexError {
                    offset: lexer.span().start,
                });
            }
        }
    }
    Ok(words)
}

/// What joins two commands of a line, as the shell reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Pipe,
    And,
    Or,
}

impl Op {
    pub fn as_str(self) -> &'static str {
        match self {
            Op::Pipe => "|",
            Op::And => "&&",
            Op::Or => "||",
        }
    }
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The line at its top level: the text between operators, or an operator.
/// A quoted operator is part of the text, as `Raw::Word` reads it. `&` alone
/// is no operator either: it is a token so the lexer does not fail on it,
/// and the split leaves it in the text for the sets to refuse.
#[derive(Logos, Debug, PartialEq)]
enum Piece {
    #[regex(r#"([^|&'"]|'[^']*'|"[^"]*")+"#)]
    Text,
    #[token("&")]
    Amp,
    #[token("&&")]
    And,
    #[token("||")]
    Or,
    #[token("|")]
    Pipe,
}

/// Splits line at every |, && and || outside quotes, as a shell reads a
/// chain of commands; each command keeps its whitespace and comes with the
/// operator before it, `None` for the first. A quote that never closes is
/// the error `split_words` gives.
pub fn split_chain(line: &str) -> Result<Vec<(Option<Op>, &str)>, LexError> {
    let mut lexer = Piece::lexer(line);
    let mut commands = Vec::new();
    // Where the command being read starts, and the operator before it.
    let (mut start, mut before) = (0, None);
    while let Some(token) = lexer.next() {
        let op = match token {
            Ok(Piece::Text | Piece::Amp) => continue,
            Ok(Piece::Pipe) => Op::Pipe,
            Ok(Piece::And) => Op::And,
            Ok(Piece::Or) => Op::Or,
            Err(()) => {
                return Err(LexError {
                    offset: lexer.span().start,
                });
            }
        };
        commands.push((before, &line[start..lexer.span().start]));
        start = lexer.span().end;
        before = Some(op);
    }
    commands.push((before, &line[start..]));
    Ok(commands)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_quoted_spaces() {
        assert_eq!(
            split_words(r#"  grep   "default 0 0"  /etc/'a b'c "#).unwrap(),
            [r#"grep"#, r#""default 0 0""#, "/etc/'a b'c"]
        );
    }

    #[test]
    fn rejects_unbalanced_quotes() {
        assert!(split_words(r#"echo hello world!""#).is_err());
        assert!(split_words("echo 'hello world!").is_err());
    }

    #[test]
    fn splits_a_chain_at_each_operator_outside_quotes() {
        assert_eq!(
            split_chain("df -h | grep home && sort || wc").unwrap(),
            [
                (None, "df -h "),
                (Some(Op::Pipe), " grep home "),
                (Some(Op::And), " sort "),
                (Some(Op::Or), " wc"),
            ]
        );
        // No operator: the whole line, as one command.
        assert_eq!(split_chain("df -h").unwrap(), [(None, "df -h")]);
        // A quoted operator is a literal; glued operators still split, and
        // `||` is read before `|`, as a shell reads them.
        assert_eq!(
            split_chain("grep 'a|b' | sort").unwrap(),
            [(None, "grep 'a|b' "), (Some(Op::Pipe), " sort")]
        );
        assert_eq!(
            split_chain(r#"grep "a && b" && sort"#).unwrap(),
            [(None, r#"grep "a && b" "#), (Some(Op::And), " sort")]
        );
        assert_eq!(
            split_chain("df|grep x").unwrap(),
            [(None, "df"), (Some(Op::Pipe), "grep x")]
        );
        assert_eq!(
            split_chain("df&&grep x").unwrap(),
            [(None, "df"), (Some(Op::And), "grep x")]
        );
        assert_eq!(
            split_chain("df||grep x").unwrap(),
            [(None, "df"), (Some(Op::Or), "grep x")]
        );
        // An operator with nothing on one side leaves an empty command.
        assert_eq!(
            split_chain("df |").unwrap(),
            [(None, "df "), (Some(Op::Pipe), "")]
        );
        assert_eq!(
            split_chain("| df").unwrap(),
            [(None, ""), (Some(Op::Pipe), " df")]
        );
    }

    #[test]
    fn an_ampersand_alone_is_no_operator() {
        // `&` stays in the text: the sets refuse it as the word it is.
        assert_eq!(split_chain("df & grep x").unwrap(), [(None, "df & grep x")]);
        assert_eq!(split_chain("df &").unwrap(), [(None, "df &")]);
        // `|&` is a pipe, then a word starting with `&`.
        assert_eq!(
            split_chain("cat |& grep x").unwrap(),
            [(None, "cat "), (Some(Op::Pipe), "& grep x")]
        );
        assert_eq!(
            split_chain("df &&& grep x").unwrap(),
            [(None, "df "), (Some(Op::And), "& grep x")]
        );
    }

    #[test]
    fn an_unclosed_quote_is_an_error() {
        assert_eq!(
            split_chain("grep 'a | b").unwrap_err(),
            LexError { offset: 5 }
        );
        assert_eq!(
            split_chain("df | grep 'x").unwrap_err(),
            LexError { offset: 10 }
        );
    }
}
