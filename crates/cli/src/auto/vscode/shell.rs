// SPDX-License-Identifier: Apache-2.0

//! How the shell a task runs in splits its command line into commands and
//! words. Nothing is run: a word that holds the output of another command has
//! no value here.

/// A shell VS Code runs tasks in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Shell {
    /// `sh`, `bash` and `zsh`.
    Posix,
    Cmd,
    /// PowerShell.
    Pwsh,
}

/// A piece of a command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Token {
    Word(String),
    /// A word with a part that has no value here: the output of a command, or
    /// an unset variable, which the text names.
    Unknown(String),
    /// The end of a command (`&&`, `;`, `|`).
    End,
}

impl Token {
    pub(super) fn word(&self) -> Option<String> {
        match self {
            Self::Word(word) => Some(word.clone()),
            _ => None,
        }
    }

    pub(super) fn unknown(&self) -> Option<String> {
        match self {
            Self::Unknown(part) => Some(part.clone()),
            _ => None,
        }
    }

    pub(super) fn len(&self) -> usize {
        match self {
            Self::Word(text) | Self::Unknown(text) => text.len(),
            Self::End => 0,
        }
    }
}

impl Shell {
    /// `value` as one word of a command line.
    pub(super) fn quote(self, value: &str) -> String {
        match self {
            Shell::Posix => format!("'{}'", value.replace('\'', r"'\''")),
            Shell::Pwsh => format!("'{}'", value.replace('\'', "''")),
            Shell::Cmd => {
                let mut quoted = String::from("\"");
                // A backslash escapes the quote after it, so one that is text
                // is doubled there.
                let mut slashes = 0;
                for ch in value.chars() {
                    if ch == '"' {
                        quoted.push_str(&"\\".repeat(slashes + 1));
                    }
                    slashes = if ch == '\\' { slashes + 1 } else { 0 };
                    quoted.push(ch);
                }
                quoted + &"\\".repeat(slashes) + "\""
            }
        }
    }

    /// Whether VS Code quotes `value` as one word: it has a blank that is in no
    /// quotes of its own.
    pub(super) fn is_quoted_whole(self, value: &str) -> bool {
        let is_quote = |ch: char| ch == '"' || (ch == '\'' && self != Shell::Cmd);
        let first = value.chars().next().filter(|ch| is_quote(*ch));
        if value.len() > 1 && first.is_some_and(|quote| value.ends_with(quote)) {
            return false;
        }
        let mut quote = None;
        value.chars().any(|ch| {
            if quote == Some(ch) {
                quote = None;
            } else if quote.is_none() && is_quote(ch) {
                quote = Some(ch);
            }
            quote.is_none() && ch == ' '
        })
    }

    /// The tokens of `text`, with the variables in `env` replaced.
    pub(super) fn split(self, text: &str, env: &dyn Fn(&str) -> Option<String>) -> Vec<Token> {
        let mut splitter = Splitter {
            shell: self,
            env,
            tokens: Vec::new(),
            word: None,
            unknown: None,
            quote: None,
            is_redirected: false,
        };
        let mut rest = text;
        while let Some(ch) = rest.chars().next() {
            rest = splitter.step(ch, &rest[ch.len_utf8()..]);
        }
        splitter.finish_word();
        splitter.tokens
    }
}

struct Splitter<'e> {
    shell: Shell,
    env: &'e dyn Fn(&str) -> Option<String>,
    tokens: Vec<Token>,
    /// The word being read, once it has begun.
    word: Option<String>,
    /// The part of the word that has no value.
    unknown: Option<String>,
    /// The open quote.
    quote: Option<char>,
    /// Whether the next word is the file of a redirection.
    is_redirected: bool,
}

impl Splitter<'_> {
    /// Take in `ch`, which `after` follows, and return what is left.
    fn step<'t>(&mut self, ch: char, after: &'t str) -> &'t str {
        if self.quote == Some(ch) {
            // A doubled quote stands for itself, except in a POSIX shell.
            if self.shell != Shell::Posix && after.starts_with(ch) {
                self.push(&after[..1]);
                return &after[1..];
            }
            self.quote = None;
            return after;
        }
        if self.quote != Some('\'') {
            if let Some(after) = self.escape(ch, after) {
                return after;
            }
            if let Some(after) = self.reference(ch, after) {
                return after;
            }
        }
        match ch {
            _ if self.quote.is_some() => self.push(ch.encode_utf8(&mut [0; 4])),
            '"' => self.open(ch),
            '\'' if self.shell != Shell::Cmd => self.open(ch),
            '\n' | '&' | '|' => self.finish_command(),
            ';' if self.shell != Shell::Cmd => self.finish_command(),
            '(' | ')' if self.shell == Shell::Posix => self.finish_command(),
            '<' | '>' => {
                self.redirect();
                return after.trim_start_matches(['<', '>', '&']);
            }
            _ if ch.is_whitespace() => self.finish_word(),
            _ => self.push(ch.encode_utf8(&mut [0; 4])),
        }
        after
    }

    /// Take in an escape sequence: the shell's own, or a backslash before a
    /// double quote, which the programs of Windows read.
    fn escape<'t>(&mut self, ch: char, after: &'t str) -> Option<&'t str> {
        let next = after.chars().next()?;
        let is_quoted = self.quote.is_some();
        let escapes_next = match (self.shell, ch) {
            (Shell::Posix, '\\') => !is_quoted || matches!(next, '$' | '`' | '"' | '\\' | '\n'),
            (Shell::Cmd, '^') => !is_quoted,
            (Shell::Pwsh, '`') => true,
            _ => false,
        };
        if escapes_next {
            let (escaped, after) = after.split_at(next.len_utf8());
            // An escaped line end joins two lines.
            if next != '\n' {
                self.push(escaped);
            }
            return Some(after);
        }
        if ch != '\\' || self.shell == Shell::Posix {
            return None;
        }
        let rest = after.trim_start_matches('\\');
        let slashes = 1 + after.len() - rest.len();
        let Some(after_quote) = rest.strip_prefix('"') else {
            self.push(&"\\".repeat(slashes));
            return Some(rest);
        };
        self.push(&"\\".repeat(slashes / 2));
        if slashes.is_multiple_of(2) {
            return Some(rest);
        }
        self.push("\"");
        Some(after_quote)
    }

    /// Take in the value of a variable or, in its place, note the output of a
    /// command.
    fn reference<'t>(&mut self, ch: char, after: &'t str) -> Option<&'t str> {
        let is_name = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
        let name_length = |text: &str| text.find(|ch| !is_name(ch)).unwrap_or(text.len());
        let length = match (self.shell, ch) {
            (Shell::Posix, '`') => after.find('`').map_or(after.len(), |end| end + 1),
            // The editor replaces what it knows of these.
            (_, '$') if after.starts_with('{') => {
                after.find('}').map_or(after.len(), |end| end + 1)
            }
            (Shell::Posix | Shell::Pwsh, '$') if after.starts_with('(') => parenthesized(after),
            (Shell::Posix, '$') => name_length(after),
            (Shell::Pwsh, '$') if environment_name(after).is_some() => 4 + name_length(&after[4..]),
            (Shell::Pwsh, '$') => name_length(after),
            (Shell::Cmd, '%') => {
                let end = name_length(after);
                (end > 0 && after[end..].starts_with('%')).then_some(end + 1)?
            }
            _ => return None,
        };
        if length == 0 {
            return None;
        }
        let (text, after) = after.split_at(length);
        let name = text.trim_start_matches('{').trim_end_matches(['}', '%']);
        let name = match self.shell {
            Shell::Pwsh => environment_name(name),
            _ => Some(name),
        };
        match name.and_then(self.env) {
            // A POSIX shell makes several words of a value with blanks.
            Some(value) if self.shell == Shell::Posix && self.quote.is_none() => {
                for (index, part) in value.split_whitespace().enumerate() {
                    if index > 0 {
                        self.finish_word();
                    }
                    self.push(part);
                }
            }
            Some(value) => self.push(&value),
            None => {
                self.unknown.get_or_insert_with(|| format!("{ch}{text}"));
            }
        }
        Some(after)
    }

    fn push(&mut self, text: &str) {
        self.word.get_or_insert_default().push_str(text);
    }

    fn open(&mut self, quote: char) {
        self.quote = Some(quote);
        self.push("");
    }

    /// The next word is a file, and a number before the operator (`2>`) none
    /// of the command's words.
    fn redirect(&mut self) {
        let is_number = |word: &String| word.bytes().all(|byte| byte.is_ascii_digit());
        if self.word.as_ref().is_some_and(is_number) {
            self.word = None;
        }
        self.finish_word();
        self.is_redirected = true;
    }

    fn finish_command(&mut self) {
        self.finish_word();
        self.is_redirected = false;
        self.tokens.push(Token::End);
    }

    fn finish_word(&mut self) {
        let word = self.word.take().map(Token::Word);
        let Some(token) = self.unknown.take().map(Token::Unknown).or(word) else {
            return;
        };
        if !std::mem::take(&mut self.is_redirected) {
            self.tokens.push(token);
        }
    }
}

/// What follows the `env:` a reference to the environment starts with in
/// PowerShell.
fn environment_name(text: &str) -> Option<&str> {
    let (prefix, name) = text.split_at_checked(4)?;
    prefix.eq_ignore_ascii_case("env:").then_some(name)
}

/// The length of the text in parentheses `text` starts with, or of all of it
/// when they do not close.
fn parenthesized(text: &str) -> usize {
    let mut depth = 0;
    for (at, ch) in text.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return at + 1;
        }
    }
    text.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(name: &str) -> Option<String> {
        match name {
            "SDK" => Some("/opt/my sdk".to_owned()),
            "FLAGS" => Some("-DA  -DB".to_owned()),
            _ => None,
        }
    }

    /// The commands of `text`, a line each, with their words in brackets.
    fn split(shell: Shell, text: &str) -> String {
        let tokens = shell.split(text, &env);
        let shown = tokens.iter().map(|token| match token {
            Token::Word(word) => format!("[{word}]"),
            Token::Unknown(part) => format!("?{part}?"),
            Token::End => "\n".to_owned(),
        });
        let text: String = shown.collect();
        let commands: Vec<&str> = text.split('\n').filter(|line| !line.is_empty()).collect();
        commands.join("\n")
    }

    #[test]
    fn a_posix_shell_splits_its_command_line() {
        for (text, expected) in [
            ("gcc -c  a.c\t-o x", "[gcc][-c][a.c][-o][x]"),
            (
                r#"gcc "a b.c" 'c d.c' e\ f.c"#,
                "[gcc][a b.c][c d.c][e f.c]",
            ),
            // What reaches the compiler of a macro that is a string.
            (
                r#"-DV=\"1\" '-DW="2"' "-DX=\"3\"""#,
                r#"[-DV="1"][-DW="2"][-DX="3"]"#,
            ),
            (r#"'a\b' "a\b" "a\\b" a\b"#, r"[a\b][a\b][a\b][ab]"),
            ("'' x", "[][x]"),
            (
                "a && b || c; d | e & f\ng",
                "[a]\n[b]\n[c]\n[d]\n[e]\n[f]\n[g]",
            ),
            ("(cd x && gcc y.c)", "[cd][x]\n[gcc][y.c]"),
            ("gcc a.c 2>&1 >log.c b.c </dev/null", "[gcc][a.c][b.c]"),
            ("a \\\n  b", "[a][b]"),
            (
                r#"-I$SDK "-I$SDK/x" '$SDK' \$SDK"#,
                "[-I/opt/my][sdk][-I/opt/my sdk/x][$SDK][$SDK]",
            ),
            ("cc $FLAGS a.c 5$", "[cc][-DA][-DB][a.c][5$]"),
            (
                "a `x -y` $(p (q) r)z $NO/i b",
                "[a]?`x -y`??$(p (q) r)??$NO?[b]",
            ),
            ("a \"$(p 'q' r)/x\" b", "[a]?$(p 'q' r)?[b]"),
            ("'never closed; x", "[never closed; x]"),
            ("a `never closed; x", "[a]?`never closed; x?"),
            ("a ${never closed; x", "[a]?${never closed; x?"),
        ] {
            assert_eq!(split(Shell::Posix, text), expected, "{text}");
        }
    }

    #[test]
    fn a_quoted_word_is_that_word() {
        for shell in [Shell::Posix, Shell::Cmd, Shell::Pwsh] {
            for word in [
                r#"it's "a \" \\"#,
                r"C:\my dir\",
                "a && b > c; `d` ^e",
                "",
                "$SDK",
                "''",
            ] {
                let quoted = shell.quote(word);
                assert_eq!(split(shell, &quoted), format!("[{word}]"), "{shell:?}");
            }
        }
        for (shell, text, expected) in [
            (Shell::Posix, "a b", true),
            (Shell::Posix, "-DX='a b'", false),
            (Shell::Cmd, "-DX='a b'", true),
            (Shell::Posix, "'a' 'b'", false),
            (Shell::Pwsh, "\"a b\"c d", true),
            (Shell::Posix, "ab", false),
        ] {
            assert_eq!(shell.is_quoted_whole(text), expected, "{text}");
        }
    }

    #[test]
    fn a_windows_shell_splits_its_command_line() {
        for (shell, text, expected) in [
            (Shell::Cmd, r"cl /IC:\x\y a.c", r"[cl][/IC:\x\y][a.c]"),
            (
                Shell::Cmd,
                r#"cl "/IC:\a b\\" "c"".c""#,
                r#"[cl][/IC:\a b\][c".c]"#,
            ),
            (
                Shell::Cmd,
                r#"/DV=\"1\" "/DW=\"2 3\"""#,
                r#"[/DV="1"][/DW="2 3"]"#,
            ),
            (
                Shell::Cmd,
                "a && b & c | d;e it's",
                "[a]\n[b]\n[c]\n[d;e][it's]",
            ),
            (
                Shell::Cmd,
                "/DX=a^&b %SDK%/x 5% %NO%/y %a b%",
                "[/DX=a&b][/opt/my sdk/x][5%]?%NO%?[%a][b%]",
            ),
            (
                Shell::Pwsh,
                r"& 'C:\a b\cl.exe' /c x.c; y",
                "[C:\\a b\\cl.exe][/c][x.c]\n[y]",
            ),
            (Shell::Pwsh, "-DV='\"it''s\"' a`&b", "[-DV=\"it's\"][a&b]"),
            (
                Shell::Pwsh,
                "$Env:SDK/x \"$env:NO\" $x.y (1)",
                "[/opt/my sdk/x]?$env:NO??$x?[(1)]",
            ),
        ] {
            assert_eq!(split(shell, text), expected, "{text}");
        }
    }
}
