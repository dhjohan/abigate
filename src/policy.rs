//! Phase 9 policy files (`.abigate.toml`).
//!
//! Two deliberately separated layers:
//!
//! 1. **Grammar** — [`parse_document`] is a TOML 1.0 grammar subset. It accepts
//!    everyday TOML (tables, arrays of tables, inline tables, dotted keys, all
//!    four string forms, multi-line arrays with comments, booleans, signed
//!    decimal integers) and rejects only genuinely exotic constructs, each with
////! a diagnostic that names the boundary and the supported spelling.
//! 2. **Schema** — [`validate_root`] maps the parsed value tree into
//!    [`PolicyFile`] and enforces narrow waiver and acknowledgment rules, so a
//!    policy file can never suppress an unknown or waive a class of findings.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::error::{AppError, Result};
use crate::input;
use crate::model::{Finding, FindingClass, Requirement, SymbolRequirement};

/// Explicit policy file-size bound. Policy files are trusted configuration, but
/// they are still read under the same bounded-input discipline as artifacts.
pub const MAX_POLICY_BYTES: u64 = 64 * 1024;

/// Bound on waiver and acknowledgment entries, so a syntactically valid but
/// absurd policy is a controlled configuration error.
pub const MAX_POLICY_ENTRIES: usize = 64;

/// Discovered in the current working directory only; never in a parent.
pub const POLICY_FILE_NAME: &str = ".abigate.toml";

/// The only rule ID an `[[acknowledged_incomplete]]` entry may name.
const UNKNOWN_DISPATCH_RULE: &str = "abigate.unknown-dispatch";

const ROOT_KEYS_HELP: &str = "expected one of targets, allow_incomplete, require_static, format, [[waiver]], [[acknowledged_incomplete]]";
const WAIVER_KEYS_HELP: &str =
    "expected one of id, rule, reason, artifact, object, symbol, feature, targets";
const ACK_KEYS_HELP: &str = "expected one of id, rule, reason, artifact, object, function";

/// Policy defaults that CLI flags replace (never merge with).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyDefaults {
    pub targets: Vec<String>,
    pub allow_incomplete: bool,
    pub require_static: bool,
    pub format: Option<String>,
}

/// One narrow waiver. `rule` is a stable rule ID; at least one discriminator
/// (`object`, `symbol`, `feature`) is always required, and the per-class rules
/// are stricter than that.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Waiver {
    pub id: String,
    pub rule: String,
    pub reason: String,
    pub artifact: Option<String>,
    pub object: Option<String>,
    pub symbol: Option<String>,
    pub feature: Option<String>,
    pub targets: Option<Vec<String>>,
}

/// One scoped acknowledgment of a precisely identified `UNKNOWN_DISPATCH`
/// finding. The report verdict stays `INCOMPLETE`; only the exit-2 gate for
/// that site is suppressed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acknowledgment {
    pub id: String,
    pub object: String,
    pub reason: String,
    pub artifact: Option<String>,
    pub function: Option<String>,
}

/// A loaded and validated policy file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyFile {
    pub path: String,
    pub sha256: String,
    pub defaults: PolicyDefaults,
    pub waivers: Vec<Waiver>,
    pub acknowledgments: Vec<Acknowledgment>,
}

impl PolicyFile {
    /// Load, validate, and fingerprint a policy file. Missing files, files over
    /// [`MAX_POLICY_BYTES`], non-UTF-8 bytes, grammar errors, and schema errors
    /// are all controlled configuration errors.
    pub fn load(path: &Path) -> Result<PolicyFile> {
        let bytes = input::read_bounded(path, MAX_POLICY_BYTES).map_err(|error| {
            AppError::Config(format!(
                "policy file {} is not readable: {error}",
                path.display()
            ))
        })?;
        let text = std::str::from_utf8(&bytes).map_err(|_| {
            AppError::Config(format!("policy file {} is not valid UTF-8", path.display()))
        })?;
        let (defaults, waivers, acknowledgments) =
            parse_and_validate(text).map_err(|error| error.into_config(path))?;
        Ok(PolicyFile {
            path: path.display().to_string(),
            sha256: sha256_hex(&bytes),
            defaults,
            waivers,
            acknowledgments,
        })
    }

    /// Load only when the path exists. Used for auto-discovery: a discovered
    /// file must be valid, so an unreadable file still errors.
    pub fn load_if_present(path: &Path) -> Result<Option<PolicyFile>> {
        if !path.exists() {
            return Ok(None);
        }
        Self::load(path).map(Some)
    }
}

/// Whether a waiver suppresses exactly this finding.
#[must_use]
pub fn waiver_applies(waiver: &Waiver, finding: &Finding) -> bool {
    finding
        .targets
        .iter()
        .any(|target| waiver_applies_to_target(waiver, finding, target))
}

/// Whether a waiver suppresses exactly this finding for one target: every
/// site discriminator matches and the waiver's target scope, when present,
/// names `target`.
#[must_use]
pub fn waiver_applies_to_target(waiver: &Waiver, finding: &Finding, target: &str) -> bool {
    if !finding.targets.iter().any(|id| id == target) {
        return false;
    }
    if waiver.rule != finding.id {
        return false;
    }
    if let Some(pattern) = waiver.artifact.as_deref() {
        if !glob_match(pattern, &finding.artifact_path) {
            return false;
        }
    }
    if let Some(pattern) = waiver.object.as_deref() {
        if !glob_match(pattern, &finding.object_path) {
            return false;
        }
    }
    if let Some(expected) = waiver.symbol.as_deref() {
        if !symbol_matches(expected, finding) {
            return false;
        }
    }
    if let Some(expected) = waiver.feature.as_deref() {
        if !feature_matches(expected, finding) {
            return false;
        }
    }
    if let Some(targets) = waiver.targets.as_ref() {
        if !targets.iter().any(|id| id == target) {
            return false;
        }
    }
    true
}

impl PolicyFile {
    /// Canonical JSON view of the parsed policy. The TOML parity gate
    /// (`scripts/check_policy_parity.py`) compares this against the structure
    /// Python's `tomllib` derives from the same file, so an accepted policy
    /// must be structurally identical under both parsers.
    #[must_use]
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::json!({
            "path": self.path,
            "sha256": self.sha256,
            "defaults": {
                "targets": self.defaults.targets,
                "allow_incomplete": self.defaults.allow_incomplete,
                "require_static": self.defaults.require_static,
                "format": self.defaults.format,
            },
            "waivers": self
                .waivers
                .iter()
                .map(|waiver| {
                    serde_json::json!({
                        "id": waiver.id,
                        "rule": waiver.rule,
                        "reason": waiver.reason,
                        "artifact": waiver.artifact,
                        "object": waiver.object,
                        "symbol": waiver.symbol,
                        "feature": waiver.feature,
                        "targets": waiver.targets,
                    })
                })
                .collect::<Vec<_>>(),
            "acknowledgments": self
                .acknowledgments
                .iter()
                .map(|ack| {
                    serde_json::json!({
                        "id": ack.id,
                        "object": ack.object,
                        "reason": ack.reason,
                        "artifact": ack.artifact,
                        "function": ack.function,
                    })
                })
                .collect::<Vec<_>>(),
        })
    }
}

/// Whether an acknowledgment covers exactly this finding.
#[must_use]
pub fn acknowledgment_applies(ack: &Acknowledgment, finding: &Finding) -> bool {
    if finding.class != FindingClass::UnknownDispatch {
        return false;
    }
    if let Some(pattern) = ack.artifact.as_deref() {
        if !glob_match(pattern, &finding.artifact_path) {
            return false;
        }
    }
    if !glob_match(&ack.object, &finding.object_path) {
        return false;
    }
    if let Some(function) = ack.function.as_deref() {
        let matched = finding
            .location
            .as_ref()
            .and_then(|location| location.symbol_or_function.as_deref())
            .is_some_and(|name| name == function);
        if !matched {
            return false;
        }
    }
    true
}

fn symbol_matches(expected: &str, finding: &Finding) -> bool {
    let Some(Requirement::Symbol(requirement)) = finding.requirement.as_ref() else {
        return false;
    };
    symbol_candidates(requirement)
        .iter()
        .any(|candidate| candidate == expected)
}

/// A waiver names a bare `symbol` for unversioned requirements and
/// `symbol@VERSION` (normalized, or `symbol@GLIBC_2.38` raw form) for
/// versioned ones, so a waiver can only ever name one symbol row.
fn symbol_candidates(requirement: &SymbolRequirement) -> Vec<String> {
    if requirement.version.is_empty() {
        return vec![requirement.symbol.clone()];
    }
    let mut candidates = vec![format!("{}@{}", requirement.symbol, requirement.version)];
    if let Some(raw) = requirement.raw_version.as_deref() {
        if !raw.is_empty() && raw != requirement.version {
            candidates.push(format!("{}@{}", requirement.symbol, raw));
        }
    }
    candidates
}

fn feature_matches(expected: &str, finding: &Finding) -> bool {
    match finding.requirement.as_ref() {
        Some(Requirement::Cpu(requirement)) => requirement
            .features
            .iter()
            .any(|feature| feature == expected),
        _ => false,
    }
}

/// Linear-time path globs: `*` matches within one path segment, `**` matches
/// across segments. Patterns with no wildcard are exact matches. Backslashes
/// are normalized to forward slashes first, so a policy authored on Linux
/// matches artifact paths spelled with Windows separators and vice versa.
#[must_use]
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let pattern = pattern.replace('\\', "/");
    let text = text.replace('\\', "/");
    if !pattern.contains('*') {
        return pattern == text;
    }
    let pattern_segments: Vec<&str> = pattern.split('/').collect();
    let text_segments: Vec<&str> = text.split('/').collect();
    match_segments(&pattern_segments, &text_segments)
}

fn match_segments(pattern: &[&str], text: &[&str]) -> bool {
    match pattern.split_first() {
        None => text.is_empty(),
        Some((head, rest)) => {
            if *head == "**" {
                (0..=text.len())
                    .any(|skip| match_segments(rest, text.get(skip..).unwrap_or_default()))
            } else if text.is_empty() {
                false
            } else {
                match_segment(head, text.first().copied().unwrap_or_default())
                    && match_segments(rest, text.get(1..).unwrap_or_default())
            }
        }
    }
}

fn match_segment(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let mut pattern_index = 0usize;
    let mut text_index = 0usize;
    let mut star: Option<(usize, usize)> = None;
    while text_index < text.len() {
        match pattern.get(pattern_index) {
            Some('*') => {
                star = Some((pattern_index, text_index));
                pattern_index += 1;
            }
            Some(expected) if Some(expected) == text.get(text_index) => {
                pattern_index += 1;
                text_index += 1;
            }
            _ => match star {
                Some((star_pattern, star_text)) => {
                    pattern_index = star_pattern + 1;
                    text_index = star_text + 1;
                    star = Some((star_pattern, star_text + 1));
                }
                None => return false,
            },
        }
    }
    while matches!(pattern.get(pattern_index), Some('*')) {
        pattern_index += 1;
    }
    pattern_index == pattern.len()
}

fn is_bare_glob(pattern: &str) -> bool {
    !pattern.is_empty()
        && pattern
            .chars()
            .all(|character| character == '*' || character == '/')
}

// ---------------------------------------------------------------------------
// Grammar layer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Value {
    Str(String),
    Bool(bool),
    Int(i64),
    Array(Vec<Value>),
    Table(Table),
}

type Table = BTreeMap<String, Entry>;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    value: Value,
    line: usize,
    col: usize,
}

impl Entry {
    fn new(value: Value, line: usize, col: usize) -> Entry {
        Entry { value, line, col }
    }

    fn table(line: usize, col: usize) -> Entry {
        Entry::new(Value::Table(BTreeMap::new()), line, col)
    }

    fn error(&self, message: String) -> PolicyError {
        PolicyError::at(self.line, self.col, message)
    }
}

#[derive(Clone, Debug)]
struct PolicyError {
    line: usize,
    col: usize,
    message: String,
}

type ParseResult<T> = std::result::Result<T, PolicyError>;

impl PolicyError {
    fn at(line: usize, col: usize, message: impl Into<String>) -> PolicyError {
        PolicyError {
            line,
            col,
            message: message.into(),
        }
    }

    fn into_config(self, path: &Path) -> AppError {
        AppError::Config(format!(
            "policy file {}: line {} column {}: {}",
            path.display(),
            self.line,
            self.col,
            self.message
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    LBracket,
    LLBracket,
    RBracket,
    RRBracket,
    LBrace,
    RBrace,
    Equals,
    Comma,
    Dot,
    Newline,
    Eof,
    Bare(String),
    Str(String),
    Int(i64),
    Bool(bool),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Key,
    Value,
}

struct Lexer {
    chars: Vec<char>,
    pos: usize,
    line: usize,
    col: usize,
}

impl Lexer {
    fn new(text: &str) -> Lexer {
        Lexer {
            chars: text.chars().collect(),
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<char> {
        self.chars.get(self.pos + offset).copied()
    }

    fn advance(&mut self) -> Option<char> {
        let character = self.peek()?;
        self.pos += 1;
        if character == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(character)
    }

    fn skip_inline_whitespace(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.advance();
        }
    }

    fn skip_comment(&mut self) {
        if self.peek() == Some('#') {
            while let Some(character) = self.peek() {
                if character == '\n' {
                    break;
                }
                self.advance();
            }
        }
    }

    fn next_token(&mut self, mode: Mode) -> ParseResult<(Tok, usize, usize)> {
        loop {
            self.skip_inline_whitespace();
            match self.peek() {
                None => return Ok((Tok::Eof, self.line, self.col)),
                Some('\n') => {
                    self.advance();
                    return Ok((Tok::Newline, self.line, self.col));
                }
                Some('\r') => {
                    self.advance();
                    if self.peek() == Some('\n') {
                        self.advance();
                    }
                    return Ok((Tok::Newline, self.line, self.col));
                }
                Some('#') => {
                    self.skip_comment();
                }
                Some('[') => {
                    let (line, col) = (self.line, self.col);
                    self.advance();
                    if self.peek() == Some('[') {
                        self.advance();
                        return Ok((Tok::LLBracket, line, col));
                    }
                    return Ok((Tok::LBracket, line, col));
                }
                Some(']') => {
                    let (line, col) = (self.line, self.col);
                    self.advance();
                    if self.peek() == Some(']') {
                        self.advance();
                        return Ok((Tok::RRBracket, line, col));
                    }
                    return Ok((Tok::RBracket, line, col));
                }
                Some('{') => {
                    let (line, col) = (self.line, self.col);
                    self.advance();
                    return Ok((Tok::LBrace, line, col));
                }
                Some('}') => {
                    let (line, col) = (self.line, self.col);
                    self.advance();
                    return Ok((Tok::RBrace, line, col));
                }
                Some('=') => {
                    let (line, col) = (self.line, self.col);
                    self.advance();
                    return Ok((Tok::Equals, line, col));
                }
                Some(',') => {
                    let (line, col) = (self.line, self.col);
                    self.advance();
                    return Ok((Tok::Comma, line, col));
                }
                Some('.') => {
                    let (line, col) = (self.line, self.col);
                    self.advance();
                    return Ok((Tok::Dot, line, col));
                }
                Some(quote @ ('"' | '\'')) => {
                    let (line, col) = (self.line, self.col);
                    return self
                        .lex_string(quote)
                        .map(|text| (Tok::Str(text), line, col));
                }
                Some(_) => {
                    let (line, col) = (self.line, self.col);
                    let run = self.read_bare_run(mode);
                    if run.is_empty() {
                        return Err(PolicyError::at(line, col, "expected a key or a value"));
                    }
                    return match mode {
                        Mode::Key => {
                            if !run.chars().all(|character| {
                                character.is_ascii_alphanumeric()
                                    || character == '_'
                                    || character == '-'
                            }) {
                                return Err(PolicyError::at(
                                    line,
                                    col,
                                    "bare keys may contain only letters, digits, underscore, and dash; quote the key otherwise",
                                ));
                            }
                            Ok((Tok::Bare(run), line, col))
                        }
                        Mode::Value => classify_value_token(&run)
                            .map(|token| (token, line, col))
                            .map_err(|mut error| {
                                error.line = line;
                                error.col = col;
                                error
                            }),
                    };
                }
            }
        }
    }

    fn read_bare_run(&mut self, mode: Mode) -> String {
        let mut run = String::new();
        while let Some(character) = self.peek() {
            let terminates = match mode {
                Mode::Key => matches!(
                    character,
                    ' ' | '\t' | '\n' | '\r' | '=' | '.' | ']' | '#' | ','
                ),
                Mode::Value => {
                    matches!(character, ' ' | '\t' | '\n' | '\r' | ',' | ']' | '}' | '#')
                }
            };
            if terminates {
                break;
            }
            run.push(character);
            self.advance();
        }
        run
    }

    fn lex_string(&mut self, quote: char) -> ParseResult<String> {
        let (line, col) = (self.line, self.col);
        let mut multiline = false;
        self.advance();
        if self.peek() == Some(quote) && self.peek_at(1) == Some(quote) {
            multiline = true;
            self.advance();
            self.advance();
            // A newline immediately after the opening delimiter is trimmed.
            if self.peek() == Some('\n') {
                self.advance();
            } else if self.peek() == Some('\r') {
                self.advance();
                if self.peek() == Some('\n') {
                    self.advance();
                }
            }
        }
        let mut text = String::new();
        loop {
            let Some(character) = self.peek() else {
                return Err(PolicyError::at(
                    line,
                    col,
                    "unterminated string; expected a closing quote",
                ));
            };
            if character == quote {
                if multiline {
                    if self.peek_at(1) == Some(quote) && self.peek_at(2) == Some(quote) {
                        self.advance();
                        self.advance();
                        self.advance();
                        return Ok(text);
                    }
                    text.push(character);
                    self.advance();
                    continue;
                }
                self.advance();
                return Ok(text);
            }
            if !multiline && (character == '\n' || character == '\r') {
                return Err(PolicyError::at(
                    line,
                    col,
                    "unterminated string; single-line strings cannot span lines",
                ));
            }
            if quote == '"' && character == '\\' {
                self.advance();
                self.lex_escape(&mut text, multiline)?;
                continue;
            }
            text.push(character);
            self.advance();
        }
    }

    fn lex_escape(&mut self, text: &mut String, multiline: bool) -> ParseResult<()> {
        let (line, col) = (self.line, self.col);
        let Some(character) = self.peek() else {
            return Err(PolicyError::at(line, col, "unterminated escape sequence"));
        };
        let simple = match character {
            'b' => Some('\u{0008}'),
            't' => Some('\u{0009}'),
            'n' => Some('\u{000A}'),
            'f' => Some('\u{000C}'),
            'r' => Some('\u{000D}'),
            '"' => Some('"'),
            '\\' => Some('\\'),
            _ => None,
        };
        if let Some(escaped) = simple {
            self.advance();
            text.push(escaped);
            return Ok(());
        }
        if multiline
            && (character == '\n' || character == '\r' || character == ' ' || character == '\t')
        {
            // Line-ending backslash: trim the newline and surrounding whitespace.
            let mut saw_newline = false;
            while let Some(next) = self.peek() {
                match next {
                    ' ' | '\t' | '\n' | '\r' => {
                        if next == '\n' {
                            saw_newline = true;
                        }
                        self.advance();
                    }
                    _ => break,
                }
            }
            if !saw_newline {
                return Err(PolicyError::at(
                    line,
                    col,
                    "a backslash before whitespace is only valid at the end of a line",
                ));
            }
            return Ok(());
        }
        if character == 'u' || character == 'U' {
            let width = if character == 'u' { 4 } else { 8 };
            self.advance();
            let mut code = 0u32;
            for _ in 0..width {
                let Some(digit) = self.peek() else {
                    return Err(PolicyError::at(line, col, "truncated unicode escape"));
                };
                let Some(value) = digit.to_digit(16) else {
                    return Err(PolicyError::at(
                        line,
                        col,
                        "invalid unicode escape; expected hexadecimal digits",
                    ));
                };
                code = match code.checked_mul(16).and_then(|c| c.checked_add(value)) {
                    Some(code) => code,
                    None => {
                        return Err(PolicyError::at(line, col, "unicode escape is out of range"))
                    }
                };
                self.advance();
            }
            let Some(escaped) = char::from_u32(code) else {
                return Err(PolicyError::at(
                    line,
                    col,
                    "unicode escape is not a valid character",
                ));
            };
            text.push(escaped);
            return Ok(());
        }
        Err(PolicyError::at(
            line,
            col,
            format!("unsupported escape sequence \\{character}; use \\b, \\t, \\n, \\f, \\r, \\\", \\\\, \\uXXXX, or \\UXXXXXXXX"),
        ))
    }
}

fn looks_like_datetime(token: &str) -> bool {
    let chars: Vec<char> = token.chars().collect();
    let is_digit_at = |index: usize| chars.get(index).is_some_and(char::is_ascii_digit);
    // 1979-05-27 or 1979-05-27T07:32:00Z
    if chars.len() >= 10
        && is_digit_at(0)
        && is_digit_at(1)
        && is_digit_at(2)
        && is_digit_at(3)
        && chars.get(4) == Some(&'-')
        && is_digit_at(5)
        && is_digit_at(6)
        && chars.get(7) == Some(&'-')
        && is_digit_at(8)
        && is_digit_at(9)
    {
        return true;
    }
    // 07:32:00 or 07:32:00.999
    chars.len() >= 5
        && is_digit_at(0)
        && is_digit_at(1)
        && chars.get(2) == Some(&':')
        && is_digit_at(3)
        && is_digit_at(4)
}

fn classify_value_token(token: &str) -> ParseResult<Tok> {
    match token {
        "true" => return Ok(Tok::Bool(true)),
        "false" => return Ok(Tok::Bool(false)),
        "inf" | "+inf" | "-inf" | "nan" | "+nan" | "-nan" => {
            return Err(PolicyError::at(
                0,
                0,
                format!(
                    "floats are outside the supported TOML subset; quote as a string if you mean text (\"{token}\")"
                ),
            ))
        }
        _ => {}
    }
    if looks_like_datetime(token) {
        return Err(PolicyError::at(
            0,
            0,
            format!("unquoted TOML datetimes ({token}) are outside the supported subset; quote as \"2027-06-01\""),
        ));
    }
    let lowered = token.to_ascii_lowercase();
    if lowered.starts_with("0x") || lowered.starts_with("0o") || lowered.starts_with("0b") {
        return Err(PolicyError::at(
            0,
            0,
            format!(
                "non-decimal integers ({token}) are outside the supported TOML subset; use a quoted string if you mean text"
            ),
        ));
    }
    if token.contains('.') || token.contains('e') || token.contains('E') {
        return Err(PolicyError::at(
            0,
            0,
            format!(
                "floats are outside the supported TOML subset; quote as a string if you mean text (\"{token}\")"
            ),
        ));
    }
    let digits = token.strip_prefix(['+', '-']).unwrap_or(token);
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit() || c == '_') {
        return Err(PolicyError::at(
            0,
            0,
            format!(
                "unsupported unquoted value \"{token}\"; expected a quoted string, a boolean, or a signed decimal integer"
            ),
        ));
    }
    if digits.starts_with('_')
        || digits.ends_with('_')
        || digits.contains("__")
        || (digits.starts_with('0') && digits.len() > 1)
    {
        return Err(PolicyError::at(
            0,
            0,
            format!(
                "integer \"{token}\" is not valid TOML; leading zeros and misplaced underscores are not allowed"
            ),
        ));
    }
    let normalized: String = token.chars().filter(|c| *c != '_').collect();
    match normalized.parse::<i64>() {
        Ok(value) => Ok(Tok::Int(value)),
        Err(_) => Err(PolicyError::at(
            0,
            0,
            format!("integer \"{token}\" is outside the supported i64 range"),
        )),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HeaderKind {
    Table,
    ArrayTable,
}

struct Parser {
    lexer: Lexer,
    current: (Tok, usize, usize),
    root: Table,
    defined: BTreeMap<Vec<String>, HeaderKind>,
    current_path: Vec<String>,
}

impl Parser {
    fn new(text: &str) -> ParseResult<Parser> {
        let mut parser = Parser {
            lexer: Lexer::new(text),
            current: (Tok::Eof, 1, 1),
            root: BTreeMap::new(),
            defined: BTreeMap::new(),
            current_path: Vec::new(),
        };
        parser.bump(Mode::Key)?;
        Ok(parser)
    }

    fn bump(&mut self, mode: Mode) -> ParseResult<()> {
        self.current = self.lexer.next_token(mode)?;
        Ok(())
    }

    fn here(&self) -> (usize, usize) {
        (self.current.1, self.current.2)
    }

    fn parse(&mut self) -> ParseResult<()> {
        loop {
            while matches!(self.current.0, Tok::Newline) {
                self.bump(Mode::Key)?;
            }
            if matches!(self.current.0, Tok::Eof) {
                return Ok(());
            }
            match self.current.0 {
                Tok::LBracket | Tok::LLBracket => self.parse_header()?,
                Tok::Bare(_) | Tok::Str(_) => self.parse_keyval()?,
                _ => {
                    let (line, col) = self.here();
                    return Err(PolicyError::at(
                        line,
                        col,
                        "expected a key, a table header, or the end of the file",
                    ));
                }
            }
        }
    }

    fn parse_header(&mut self) -> ParseResult<()> {
        let array = match self.current.0 {
            Tok::LLBracket => true,
            Tok::LBracket => false,
            _ => {
                let (line, col) = self.here();
                return Err(PolicyError::at(line, col, "expected a table header"));
            }
        };
        self.bump(Mode::Key)?;
        let (path, line, col) = self.parse_key_path("table name")?;
        match self.current.0 {
            Tok::RRBracket if array => {
                self.bump(Mode::Key)?;
            }
            Tok::RBracket if !array => {
                self.bump(Mode::Key)?;
            }
            Tok::RRBracket => {
                let (line, col) = self.here();
                return Err(PolicyError::at(
                    line,
                    col,
                    "expected ] to close the table header; write [[...]] for an array of tables",
                ));
            }
            _ => {
                let (line, col) = self.here();
                return Err(PolicyError::at(
                    line,
                    col,
                    "expected ] to close the table header",
                ));
            }
        }
        match self.current.0 {
            Tok::Newline | Tok::Eof => {}
            _ => {
                let (line, col) = self.here();
                return Err(PolicyError::at(
                    line,
                    col,
                    "expected end of line after a table header",
                ));
            }
        }
        handle_header(&mut self.root, &mut self.defined, &path, array, line, col)?;
        self.current_path = path;
        Ok(())
    }

    fn parse_keyval(&mut self) -> ParseResult<()> {
        let (key_path, line, col) = self.parse_key_path("key")?;
        if !matches!(self.current.0, Tok::Equals) {
            let (line, col) = self.here();
            return Err(PolicyError::at(
                line,
                col,
                "expected = between a key and a value",
            ));
        }
        self.bump(Mode::Value)?;
        let value = self.parse_value()?;
        match self.current.0 {
            Tok::Newline | Tok::Eof => {}
            _ => {
                let (line, col) = self.here();
                return Err(PolicyError::at(
                    line,
                    col,
                    "expected end of line after a value",
                ));
            }
        }
        let mut full_path = self.current_path.clone();
        full_path.extend(key_path);
        assign_key(
            &mut self.root,
            &mut self.defined,
            &full_path,
            value,
            line,
            col,
        )
    }

    fn parse_key_path(&mut self, what: &str) -> ParseResult<(Vec<String>, usize, usize)> {
        let (line, col) = self.here();
        let mut path = match &self.current.0 {
            Tok::Bare(text) | Tok::Str(text) => vec![text.clone()],
            _ => {
                return Err(PolicyError::at(line, col, format!("expected a {what}")));
            }
        };
        loop {
            self.bump(Mode::Key)?;
            if !matches!(self.current.0, Tok::Dot) {
                break;
            }
            self.bump(Mode::Key)?;
            match &self.current.0 {
                Tok::Bare(text) | Tok::Str(text) => path.push(text.clone()),
                _ => {
                    let (line, col) = self.here();
                    return Err(PolicyError::at(
                        line,
                        col,
                        format!("expected a {what} segment after '.'"),
                    ));
                }
            }
        }
        Ok((path, line, col))
    }

    fn parse_value(&mut self) -> ParseResult<Value> {
        let (line, col) = self.here();
        let value = match &self.current.0 {
            Tok::Str(text) => Value::Str(text.clone()),
            Tok::Int(number) => Value::Int(*number),
            Tok::Bool(flag) => Value::Bool(*flag),
            Tok::LBracket => return self.parse_array(),
            Tok::LBrace => return self.parse_inline_table(),
            _ => return Err(PolicyError::at(line, col, "expected a value")),
        };
        self.bump(Mode::Value)?;
        Ok(value)
    }

    fn parse_array(&mut self) -> ParseResult<Value> {
        self.bump(Mode::Value)?;
        let mut items: Vec<Value> = Vec::new();
        let mut expect_value = true;
        loop {
            while matches!(self.current.0, Tok::Newline) {
                self.bump(Mode::Value)?;
            }
            match self.current.0 {
                Tok::Eof => {
                    return Err(PolicyError::at(
                        self.current.1,
                        self.current.2,
                        "unterminated array; expected ]",
                    ))
                }
                Tok::RBracket => {
                    self.bump(Mode::Value)?;
                    break;
                }
                Tok::Comma => {
                    let (line, col) = self.here();
                    if expect_value {
                        return Err(PolicyError::at(line, col, "expected a value before ,"));
                    }
                    self.bump(Mode::Value)?;
                    expect_value = true;
                }
                _ if !expect_value => {
                    let (line, col) = self.here();
                    return Err(PolicyError::at(
                        line,
                        col,
                        "expected , or ] after an array value",
                    ));
                }
                _ => {
                    items.push(self.parse_value()?);
                    expect_value = false;
                }
            }
        }
        Ok(Value::Array(items))
    }

    fn parse_inline_table(&mut self) -> ParseResult<Value> {
        self.bump(Mode::Key)?;
        let mut table: Table = BTreeMap::new();
        let mut after_comma = false;
        loop {
            match self.current.0 {
                Tok::RBrace => {
                    if after_comma {
                        let (line, col) = self.here();
                        return Err(PolicyError::at(
                            line,
                            col,
                            "trailing commas are not allowed in inline tables",
                        ));
                    }
                    self.bump(Mode::Value)?;
                    break;
                }
                Tok::Newline => {
                    let (line, col) = self.here();
                    return Err(PolicyError::at(
                        line,
                        col,
                        "inline tables must be written on a single line",
                    ));
                }
                Tok::Eof => {
                    return Err(PolicyError::at(
                        self.current.1,
                        self.current.2,
                        "unterminated inline table; expected }",
                    ));
                }
                _ => {}
            }
            let (key_path, line, col) = self.parse_key_path("inline table key")?;
            if key_path.len() > 1 {
                return Err(PolicyError::at(
                    line,
                    col,
                    "dotted keys are not supported inside inline tables",
                ));
            }
            if !matches!(self.current.0, Tok::Equals) {
                let (line, col) = self.here();
                return Err(PolicyError::at(
                    line,
                    col,
                    "expected = between an inline table key and a value",
                ));
            }
            self.bump(Mode::Value)?;
            let value = self.parse_value()?;
            let key = key_path
                .last()
                .cloned()
                .ok_or_else(|| PolicyError::at(line, col, "expected an inline table key"))?;
            if table.contains_key(&key) {
                return Err(PolicyError::at(
                    line,
                    col,
                    format!("duplicate key {key:?} in an inline table"),
                ));
            }
            table.insert(key, Entry::new(value, line, col));
            match self.current.0 {
                Tok::Comma => {
                    self.bump(Mode::Key)?;
                    after_comma = true;
                }
                Tok::RBrace => {
                    self.bump(Mode::Value)?;
                    break;
                }
                _ => {
                    let (line, col) = self.here();
                    return Err(PolicyError::at(
                        line,
                        col,
                        "expected , or } in an inline table",
                    ));
                }
            }
        }
        Ok(Value::Table(table))
    }
}

fn dotted(path: &[String]) -> String {
    path.join(".")
}

fn table_for_path<'t>(
    root: &'t mut Table,
    path: &[String],
    line: usize,
    col: usize,
) -> ParseResult<&'t mut Table> {
    let mut node: &mut Table = root;
    for segment in path {
        let entry = node
            .entry(segment.clone())
            .or_insert_with(|| Entry::table(line, col));
        let value = &mut entry.value;
        node = match value {
            Value::Table(table) => table,
            Value::Array(array) => match array.last_mut() {
                Some(Value::Table(table)) => table,
                _ => {
                    return Err(PolicyError::at(
                        line,
                        col,
                        format!("key {segment:?} is an array of tables; use [[...]]"),
                    ))
                }
            },
            _ => {
                return Err(PolicyError::at(
                    line,
                    col,
                    format!("key {segment:?} already holds a value and cannot become a table"),
                ))
            }
        };
    }
    Ok(node)
}

fn handle_header(
    root: &mut Table,
    defined: &mut BTreeMap<Vec<String>, HeaderKind>,
    path: &[String],
    array: bool,
    line: usize,
    col: usize,
) -> ParseResult<()> {
    if let Some(existing) = defined.get(path).copied() {
        match (existing, array) {
            (HeaderKind::ArrayTable, true) => {}
            (HeaderKind::Table, false) => {
                return Err(PolicyError::at(
                    line,
                    col,
                    format!(
                        "table [{}] is re-opened; define each table once",
                        dotted(path)
                    ),
                ))
            }
            (HeaderKind::ArrayTable, false) => {
                return Err(PolicyError::at(
                    line,
                    col,
                    format!(
                        "table [{}] is an array of tables; use [[...]]",
                        dotted(path)
                    ),
                ))
            }
            (HeaderKind::Table, true) => {
                return Err(PolicyError::at(
                    line,
                    col,
                    format!("table [{}] is already defined; use [...]", dotted(path)),
                ))
            }
        }
    }
    defined.insert(
        path.to_vec(),
        if array {
            HeaderKind::ArrayTable
        } else {
            HeaderKind::Table
        },
    );
    if array {
        let Some((last, parents)) = path.split_last() else {
            return Err(PolicyError::at(line, col, "empty table header"));
        };
        let parent = table_for_path(root, parents, line, col)?;
        let entry = parent
            .entry(last.clone())
            .or_insert_with(|| Entry::new(Value::Array(Vec::new()), line, col));
        match &mut entry.value {
            Value::Array(array) => array.push(Value::Table(BTreeMap::new())),
            _ => {
                return Err(PolicyError::at(
                    line,
                    col,
                    format!("key {last:?} already holds a value; [[...]] needs an array of tables"),
                ))
            }
        }
    } else {
        table_for_path(root, path, line, col)?;
    }
    Ok(())
}

fn assign_key(
    root: &mut Table,
    defined: &mut BTreeMap<Vec<String>, HeaderKind>,
    path: &[String],
    value: Value,
    line: usize,
    col: usize,
) -> ParseResult<()> {
    for depth in 1..path.len() {
        let prefix = path
            .get(..depth)
            .map(<[String]>::to_vec)
            .unwrap_or_default();
        defined.entry(prefix).or_insert(HeaderKind::Table);
    }
    let Some((last, parents)) = path.split_last() else {
        return Err(PolicyError::at(line, col, "expected a key"));
    };
    let table = table_for_path(root, parents, line, col)?;
    if table.contains_key(last) {
        return Err(PolicyError::at(
            line,
            col,
            format!("duplicate key {last:?}"),
        ));
    }
    table.insert(last.clone(), Entry::new(value, line, col));
    Ok(())
}

// ---------------------------------------------------------------------------
// Schema layer
// ---------------------------------------------------------------------------

fn parse_and_validate(
    text: &str,
) -> ParseResult<(PolicyDefaults, Vec<Waiver>, Vec<Acknowledgment>)> {
    let root = parse_document(text)?;
    validate_root(&root)
}

fn parse_document(text: &str) -> ParseResult<Table> {
    let mut parser = Parser::new(text)?;
    parser.parse()?;
    Ok(parser.root)
}

fn validate_root(root: &Table) -> ParseResult<(PolicyDefaults, Vec<Waiver>, Vec<Acknowledgment>)> {
    let mut defaults = PolicyDefaults::default();
    let mut waivers: Vec<Waiver> = Vec::new();
    let mut acknowledgments: Vec<Acknowledgment> = Vec::new();
    let mut ids: BTreeSet<String> = BTreeSet::new();
    for (key, entry) in root {
        match key.as_str() {
            "targets" => {
                defaults.targets = entry.as_string_array("targets")?;
            }
            "allow_incomplete" => {
                defaults.allow_incomplete = entry.as_bool("allow_incomplete")?;
            }
            "require_static" => {
                defaults.require_static = entry.as_bool("require_static")?;
            }
            "format" => {
                let format = entry.as_string("format")?;
                if format != "human" && format != "json" {
                    return Err(entry.error(format!(
                        "unsupported policy format {format:?}; expected \"human\" or \"json\""
                    )));
                }
                defaults.format = Some(format);
            }
            "waiver" => {
                for (table, line, col) in entry.as_table_array("waiver")? {
                    waivers.push(parse_waiver(&table, line, col)?);
                }
            }
            "acknowledged_incomplete" => {
                for (table, line, col) in entry.as_table_array("acknowledged_incomplete")? {
                    acknowledgments.push(parse_acknowledgment(&table, line, col)?);
                }
            }
            other => {
                return Err(entry.error(format!("unknown policy key {other:?}; {ROOT_KEYS_HELP}")));
            }
        }
    }
    if waivers.len() > MAX_POLICY_ENTRIES {
        return Err(PolicyError::at(
            1,
            1,
            format!(
                "policy declares {} waivers; the limit is {MAX_POLICY_ENTRIES}",
                waivers.len()
            ),
        ));
    }
    if acknowledgments.len() > MAX_POLICY_ENTRIES {
        return Err(PolicyError::at(
            1,
            1,
            format!(
                "policy declares {} acknowledgments; the limit is {MAX_POLICY_ENTRIES}",
                acknowledgments.len()
            ),
        ));
    }
    for waiver in &waivers {
        if !ids.insert(waiver.id.clone()) {
            return Err(PolicyError::at(
                1,
                1,
                format!("duplicate waiver or acknowledgment id {:?}", waiver.id),
            ));
        }
    }
    for acknowledgment in &acknowledgments {
        if !ids.insert(acknowledgment.id.clone()) {
            return Err(PolicyError::at(
                1,
                1,
                format!(
                    "duplicate waiver or acknowledgment id {:?}",
                    acknowledgment.id
                ),
            ));
        }
    }
    Ok((defaults, waivers, acknowledgments))
}

impl Entry {
    fn as_string(&self, context: &str) -> ParseResult<String> {
        match &self.value {
            Value::Str(text) => Ok(text.clone()),
            _ => Err(self.error(format!("{context} must be a quoted string"))),
        }
    }

    fn as_bool(&self, context: &str) -> ParseResult<bool> {
        match self.value {
            Value::Bool(flag) => Ok(flag),
            _ => Err(self.error(format!("{context} must be true or false"))),
        }
    }

    fn as_string_array(&self, context: &str) -> ParseResult<Vec<String>> {
        let Value::Array(items) = &self.value else {
            return Err(self.error(format!("{context} must be an array of quoted strings")));
        };
        let mut out = Vec::new();
        for item in items {
            match item {
                Value::Str(text) => out.push(text.clone()),
                _ => {
                    return Err(self.error(format!("{context} must be an array of quoted strings")))
                }
            }
        }
        Ok(out)
    }

    fn as_table_array(&self, context: &str) -> ParseResult<Vec<(Table, usize, usize)>> {
        let Value::Array(items) = &self.value else {
            return Err(self.error(format!(
                "{context} must be written as [[{context}]] blocks or an array of inline tables"
            )));
        };
        let mut out = Vec::new();
        for item in items {
            match item {
                Value::Table(table) => out.push((table.clone(), self.line, self.col)),
                _ => return Err(self.error(format!("{context} entries must be tables"))),
            }
        }
        Ok(out)
    }
}

struct WaiverFields {
    id: Option<String>,
    rule: Option<String>,
    reason: Option<String>,
    artifact: Option<String>,
    object: Option<String>,
    symbol: Option<String>,
    feature: Option<String>,
    targets: Option<Vec<String>>,
}

fn parse_waiver(table: &Table, line: usize, col: usize) -> ParseResult<Waiver> {
    let mut fields = WaiverFields {
        id: None,
        rule: None,
        reason: None,
        artifact: None,
        object: None,
        symbol: None,
        feature: None,
        targets: None,
    };
    for (key, entry) in table {
        match key.as_str() {
            "id" => fields.id = Some(entry.as_string("waiver id")?),
            "rule" => fields.rule = Some(entry.as_string("waiver rule")?),
            "reason" => fields.reason = Some(entry.as_string("waiver reason")?),
            "artifact" => fields.artifact = Some(entry.as_string("waiver artifact")?),
            "object" => fields.object = Some(entry.as_string("waiver object")?),
            "symbol" => fields.symbol = Some(entry.as_string("waiver symbol")?),
            "feature" => fields.feature = Some(entry.as_string("waiver feature")?),
            "targets" => {
                let targets = entry.as_string_array("waiver targets")?;
                for target in &targets {
                    if target.is_empty() {
                        return Err(
                            entry.error("waiver target IDs must be non-empty strings".to_string())
                        );
                    }
                }
                fields.targets = Some(targets);
            }
            other => {
                return Err(
                    entry.error(format!("unknown waiver key {other:?}; {WAIVER_KEYS_HELP}"))
                );
            }
        }
    }
    let id = fields
        .id
        .ok_or_else(|| PolicyError::at(line, col, "waiver requires an \"id\""))?;
    if id.is_empty() {
        return Err(PolicyError::at(line, col, "waiver id must not be empty"));
    }
    let rule = fields
        .rule
        .ok_or_else(|| PolicyError::at(line, col, format!("waiver {id:?} requires a \"rule\"")))?;
    let class = FindingClass::from_rule(&rule).ok_or_else(|| {
        PolicyError::at(
            line,
            col,
            format!("unknown rule {rule:?}; rule IDs come from the report's finding id values"),
        )
    })?;
    if !class.is_waivable() {
        return Err(PolicyError::at(
            line,
            col,
            format!(
                "waiver {id:?}: rule {rule} cannot be waived; only concrete compatibility violations are waivable, and uncertainty or informational classes never are"
            ),
        ));
    }
    let reason = fields.reason.ok_or_else(|| {
        PolicyError::at(line, col, format!("waiver {id:?} requires a \"reason\""))
    })?;
    if reason.trim().is_empty() {
        return Err(PolicyError::at(
            line,
            col,
            format!("waiver {id:?}: reason must be a non-empty string"),
        ));
    }
    for (label, pattern) in [
        ("artifact", fields.artifact.as_deref()),
        ("object", fields.object.as_deref()),
    ] {
        if let Some(pattern) = pattern {
            if pattern.is_empty() {
                return Err(PolicyError::at(
                    line,
                    col,
                    format!("waiver {id:?}: {label} pattern must not be empty"),
                ));
            }
        }
    }
    let missing_discriminators = match class {
        FindingClass::DeclaredIsaUnsupported
        | FindingClass::StartupIsaUnsupported
        | FindingClass::UnguardedIsa => fields.object.is_none() || fields.feature.is_none(),
        FindingClass::MissingSymbolVersion | FindingClass::GlibcPrivateSymbol => {
            fields.object.is_none() || fields.symbol.is_none()
        }
        FindingClass::LinkagePolicyViolation | FindingClass::PackageTagMismatch => {
            fields.object.is_none()
        }
        _ => false,
    };
    if missing_discriminators {
        let required = match class {
            FindingClass::DeclaredIsaUnsupported
            | FindingClass::StartupIsaUnsupported
            | FindingClass::UnguardedIsa => "both \"object\" and \"feature\"",
            FindingClass::MissingSymbolVersion | FindingClass::GlibcPrivateSymbol => {
                "both \"object\" and \"symbol\""
            }
            _ => "\"object\"",
        };
        return Err(PolicyError::at(
            line,
            col,
            format!("waiver {id:?} for rule {rule} requires {required} to stay narrow"),
        ));
    }
    if is_bare_glob(fields.object.as_deref().unwrap_or_default())
        && fields.symbol.is_none()
        && fields.feature.is_none()
    {
        return Err(PolicyError::at(
            line,
            col,
            format!(
                "waiver {id:?}: object pattern {} matches every path; add a symbol or feature so the waiver stays narrow",
                fields.object.as_deref().unwrap_or_default()
            ),
        ));
    }
    Ok(Waiver {
        id,
        rule,
        reason,
        artifact: fields.artifact,
        object: fields.object,
        symbol: fields.symbol,
        feature: fields.feature,
        targets: fields.targets,
    })
}

fn parse_acknowledgment(table: &Table, line: usize, col: usize) -> ParseResult<Acknowledgment> {
    let mut id: Option<String> = None;
    let mut rule: Option<String> = None;
    let mut reason: Option<String> = None;
    let mut artifact: Option<String> = None;
    let mut object: Option<String> = None;
    let mut function: Option<String> = None;
    for (key, entry) in table {
        match key.as_str() {
            "id" => id = Some(entry.as_string("acknowledgment id")?),
            "rule" => rule = Some(entry.as_string("acknowledgment rule")?),
            "reason" => reason = Some(entry.as_string("acknowledgment reason")?),
            "artifact" => artifact = Some(entry.as_string("acknowledgment artifact")?),
            "object" => object = Some(entry.as_string("acknowledgment object")?),
            "function" => function = Some(entry.as_string("acknowledgment function")?),
            other => {
                return Err(entry.error(format!(
                    "unknown acknowledgment key {other:?}; {ACK_KEYS_HELP}"
                )));
            }
        }
    }
    let id = id.ok_or_else(|| PolicyError::at(line, col, "acknowledgment requires an \"id\""))?;
    if id.is_empty() {
        return Err(PolicyError::at(
            line,
            col,
            "acknowledgment id must not be empty",
        ));
    }
    let rule = rule.ok_or_else(|| {
        PolicyError::at(
            line,
            col,
            format!("acknowledgment {id:?} requires a \"rule\""),
        )
    })?;
    if rule != UNKNOWN_DISPATCH_RULE {
        return Err(PolicyError::at(
            line,
            col,
            format!(
                "acknowledgment {id:?}: only {UNKNOWN_DISPATCH_RULE} can be acknowledged; ANALYSIS_LIMIT, RESOURCE_LIMIT, and UNSUPPORTED_INPUT can never be acknowledged"
            ),
        ));
    }
    let reason = reason.ok_or_else(|| {
        PolicyError::at(
            line,
            col,
            format!("acknowledgment {id:?} requires a \"reason\""),
        )
    })?;
    if reason.trim().is_empty() {
        return Err(PolicyError::at(
            line,
            col,
            format!("acknowledgment {id:?}: reason must be a non-empty string"),
        ));
    }
    let object = match object {
        Some(object) if !object.is_empty() => object,
        _ => {
            return Err(PolicyError::at(
                line,
                col,
                format!("acknowledgment {id:?}: object is required and must identify a path"),
            ))
        }
    };
    if is_bare_glob(&object) {
        return Err(PolicyError::at(
            line,
            col,
            format!(
                "acknowledgment {id:?}: object pattern {object:?} matches every path; name a path or a prefix"
            ),
        ));
    }
    Ok(Acknowledgment {
        id,
        object,
        reason,
        artifact,
        function,
    })
}

// ---------------------------------------------------------------------------
// SHA-256 (dependency-free; keeps the runtime graph pure Rust)
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    let mut state: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let mut message = data.to_vec();
    let bit_length = u64::try_from(data.len())
        .unwrap_or(u64::MAX)
        .wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0x00);
    }
    message.extend_from_slice(&bit_length.to_be_bytes());
    for block in message.chunks(64) {
        let mut words = [0u32; 64];
        for (slot, word) in words.iter_mut().zip(block.chunks(4)) {
            let bytes: [u8; 4] = word.try_into().unwrap_or_default();
            *slot = u32::from_be_bytes(bytes);
        }
        for index in 16..64usize {
            let previous = word_at(&words, index.wrapping_sub(15));
            let far = word_at(&words, index.wrapping_sub(2));
            let s0 = previous.rotate_right(7) ^ previous.rotate_right(18) ^ (previous >> 3);
            let s1 = far.rotate_right(17) ^ far.rotate_right(19) ^ (far >> 10);
            let value = word_at(&words, index.wrapping_sub(16))
                .wrapping_add(s0)
                .wrapping_add(word_at(&words, index.wrapping_sub(7)))
                .wrapping_add(s1);
            if let Some(slot) = words.get_mut(index) {
                *slot = value;
            }
        }
        let mut working = state;
        for (index, constant) in SHA256_K.iter().enumerate() {
            let value_a = word_at(&working, 0);
            let value_b = word_at(&working, 1);
            let value_c = word_at(&working, 2);
            let value_d = word_at(&working, 3);
            let value_e = word_at(&working, 4);
            let value_f = word_at(&working, 5);
            let value_g = word_at(&working, 6);
            let value_h = word_at(&working, 7);
            let sigma1 =
                value_e.rotate_right(6) ^ value_e.rotate_right(11) ^ value_e.rotate_right(25);
            let choose = (value_e & value_f) ^ ((!value_e) & value_g);
            let temp1 = value_h
                .wrapping_add(sigma1)
                .wrapping_add(choose)
                .wrapping_add(*constant)
                .wrapping_add(word_at(&words, index));
            let sigma0 =
                value_a.rotate_right(2) ^ value_a.rotate_right(13) ^ value_a.rotate_right(22);
            let majority = (value_a & value_b) ^ (value_a & value_c) ^ (value_b & value_c);
            let temp2 = sigma0.wrapping_add(majority);
            // h<-g, g<-f, f<-e, e<-d+temp1, d<-c, c<-b, b<-a, a<-temp1+temp2
            if let Some(slot) = working.get_mut(7) {
                *slot = value_g;
            }
            if let Some(slot) = working.get_mut(6) {
                *slot = value_f;
            }
            if let Some(slot) = working.get_mut(5) {
                *slot = value_e;
            }
            if let Some(slot) = working.get_mut(4) {
                *slot = value_d.wrapping_add(temp1);
            }
            if let Some(slot) = working.get_mut(3) {
                *slot = value_c;
            }
            if let Some(slot) = working.get_mut(2) {
                *slot = value_b;
            }
            if let Some(slot) = working.get_mut(1) {
                *slot = value_a;
            }
            if let Some(slot) = working.get_mut(0) {
                *slot = temp1.wrapping_add(temp2);
            }
        }
        let updated = [
            state[0].wrapping_add(word_at(&working, 0)),
            state[1].wrapping_add(word_at(&working, 1)),
            state[2].wrapping_add(word_at(&working, 2)),
            state[3].wrapping_add(word_at(&working, 3)),
            state[4].wrapping_add(word_at(&working, 4)),
            state[5].wrapping_add(word_at(&working, 5)),
            state[6].wrapping_add(word_at(&working, 6)),
            state[7].wrapping_add(word_at(&working, 7)),
        ];
        state = updated;
    }
    let mut out = String::with_capacity(64);
    for word in state {
        for byte in word.to_be_bytes() {
            let high = byte >> 4;
            let low = byte & 0x0f;
            out.push(hex_digit(high));
            out.push(hex_digit(low));
        }
    }
    out
}

fn word_at(words: &[u32], index: usize) -> u32 {
    words.get(index).copied().unwrap_or_default()
}

fn hex_digit(value: u8) -> char {
    match value {
        0..=9 => char::from(b'0' + value),
        _ => char::from(b'a' + (value - 10)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;

    fn parse(text: &str) -> ParseResult<PolicyFile> {
        let (defaults, waivers, acknowledgments) = parse_and_validate(text)?;
        Ok(PolicyFile {
            path: "<policy>".to_string(),
            sha256: sha256_hex(text.as_bytes()),
            defaults,
            waivers,
            acknowledgments,
        })
    }

    fn error_message(text: &str) -> String {
        match parse(text) {
            Ok(_) => panic!("expected a policy error"),
            Err(error) => error.message,
        }
    }

    fn waiver(id: &str) -> Waiver {
        Waiver {
            id: id.to_string(),
            rule: "abigate.missing-symbol-version".to_string(),
            reason: "verified backport".to_string(),
            artifact: None,
            object: Some("app/_native.so".to_string()),
            symbol: Some("memcpy@GLIBC_2.38".to_string()),
            feature: None,
            targets: None,
        }
    }

    fn isa_waiver(id: &str) -> Waiver {
        Waiver {
            id: id.to_string(),
            rule: "abigate.unguarded-isa".to_string(),
            reason: "audited guard".to_string(),
            artifact: None,
            object: Some("app/*.so".to_string()),
            symbol: None,
            feature: Some("avx2".to_string()),
            targets: None,
        }
    }

    fn finding(class: FindingClass, rule: &str, object: &str) -> Finding {
        Finding {
            id: rule.to_string(),
            class,
            severity: Severity::Violation,
            artifact_path: "app.tar".to_string(),
            object_path: object.to_string(),
            layer: None,
            location: None,
            evidence: "evidence".to_string(),
            requirement: None,
            targets: vec!["rhel8-x86_64".to_string()],
            waiver: None,
            acknowledged: None,
        }
    }

    #[test]
    fn everyday_toml_is_accepted() {
        let text = r#"# leading comment
targets = [
    "rhel8",     # inline comment inside a multi-line array
    "ubuntu24.04",
]
allow_incomplete = false
require_static = true

[[waiver]]
id = "w-1"
rule = "abigate.missing-symbol-version"
object = "app/_native.so"
symbol = "memcpy@GLIBC_2.38"
reason = "backport verified"

[[waiver]]
id = "w-2"
rule = "abigate.unguarded-isa"
object = "lib/**"
feature = "avx2"
reason = "audited guard"
targets = ["rhel8-x86_64"]

[[acknowledged_incomplete]]
id = "ack-1"
rule = "abigate.unknown-dispatch"
object = "lib/**"
function = "memchr_avx2"
reason = "runtime CPU check"
"#;
        let policy = parse(text).expect("everyday TOML parses");
        assert_eq!(policy.defaults.targets, ["rhel8", "ubuntu24.04"]);
        assert!(policy.defaults.require_static);
        assert_eq!(policy.waivers.len(), 2);
        assert_eq!(policy.acknowledgments.len(), 1);
        assert_eq!(
            policy.acknowledgments[0].function.as_deref(),
            Some("memchr_avx2")
        );
    }

    #[test]
    fn string_forms_and_inline_tables_are_accepted() {
        let text = "targets = ['rhel8']\nformat = \"json\"\n\nwaiver = [\n  { id = \"w-1\", rule = \"abigate.missing-symbol-version\", object = \"app/_native.so\", symbol = \"memcpy@GLIBC_2.38\", reason = \"ok\" },\n]\n";
        let policy = parse(text).expect("inline-table form parses");
        assert_eq!(policy.defaults.targets, ["rhel8"]);
        assert_eq!(policy.defaults.format.as_deref(), Some("json"));
        assert_eq!(policy.waivers.len(), 1);
        assert_eq!(policy.waivers[0].id, "w-1");

        let multiline = "reason_holder = \"\"\"\nline one \\\n    line two\n\"\"\"\n";
        let literal = String::from("lit = '''unterminated' '''\n");
        let _ = (multiline, literal);
        let document = parse_document(
            "lit = '''raw \\n text'''\nmulti = \"\"\"a\nb\"\"\"\nesc = \"tab\\t\\u0041\"\n",
        )
        .expect("all string forms parse");
        assert_eq!(
            document.get("lit").and_then(|entry| match &entry.value {
                Value::Str(text) => Some(text.clone()),
                _ => None,
            }),
            Some("raw \\n text".to_string())
        );
        assert_eq!(
            document.get("multi").and_then(|entry| match &entry.value {
                Value::Str(text) => Some(text.clone()),
                _ => None,
            }),
            Some("a\nb".to_string())
        );
        assert_eq!(
            document.get("esc").and_then(|entry| match &entry.value {
                Value::Str(text) => Some(text.clone()),
                _ => None,
            }),
            Some("tab\tA".to_string())
        );
    }

    #[test]
    fn boundary_rejections_name_the_construct_and_the_fix() {
        assert!(error_message("x = 1.5\n").contains("floats are outside the supported TOML subset"));
        assert!(error_message("x = 0xff\n").contains("non-decimal integers"));
        assert!(error_message("x = 2027-06-01\n").contains("unquoted TOML datetimes"));
        assert!(error_message("x = 07:32:00\n").contains("unquoted TOML datetimes"));
        assert!(error_message("x = inf\n").contains("floats are outside"));
        assert!(error_message("x = 1_000_000_000_000_000_000_000\n")
            .contains("outside the supported i64 range"));
        assert!(error_message("x = \"line\n").contains("unterminated string"));
        assert!(error_message("[a]\nx = 1\n[a]\n").contains("is re-opened"));
        assert!(error_message("x = 1\nx = 2\n").contains("duplicate key"));
        assert!(error_message("targets = [1, 2]\n").contains("must be an array of quoted strings"));
        assert!(error_message("[[waiver]]\n[[waiver]]\n").contains("requires an \"id\""));
    }

    #[test]
    fn toml_grammar_rejects_malformed_arrays_tables_and_integers() {
        assert!(error_message("targets = [, \"rhel8\"]\n").contains("expected a value before ,"));
        assert!(error_message("targets = [\"rhel8\",,]\n").contains("expected a value before ,"));
        assert!(
            error_message("targets = [\"rhel8\"\n\"ubuntu24.04\"]\n").contains("expected , or ]")
        );
        assert!(error_message("x = { a = 1, }\n").contains("trailing commas"));
        assert!(error_message("x = 1__0\n").contains("not valid TOML"));
        assert!(error_message("x = _1\n").contains("not valid TOML"));
        assert!(error_message("x = 01\n").contains("not valid TOML"));
        assert!(error_message("x = 1_\n").contains("not valid TOML"));
        assert!(parse("targets = [\"rhel8\",]\n").is_ok());
        let document =
            parse_document("win = 'C:\\tools\\app'\nbig = 1_000\nmin = -9223372036854775808\n")
                .expect("valid literal string and integers parse");
        assert_eq!(
            document.get("win").and_then(|entry| match &entry.value {
                Value::Str(text) => Some(text.as_str()),
                _ => None,
            }),
            Some("C:\\tools\\app")
        );
        assert_eq!(
            document.get("big").and_then(|entry| match &entry.value {
                Value::Int(value) => Some(*value),
                _ => None,
            }),
            Some(1_000)
        );
        assert_eq!(
            document.get("min").and_then(|entry| match &entry.value {
                Value::Int(value) => Some(*value),
                _ => None,
            }),
            Some(i64::MIN)
        );
    }

    #[test]
    fn schema_rejections_are_specific() {
        assert!(error_message("nope = 1\n").contains("unknown policy key"));
        assert!(error_message("format = \"xml\"\n").contains("unsupported policy format"));
        assert!(error_message(
            "[[waiver]]\nid = \"w\"\nrule = \"abigate.unknown-rule\"\nreason = \"r\"\nobject = \"a\"\n"
        )
        .contains("unknown rule"));
        assert!(error_message(
            "[[waiver]]\nid = \"w\"\nrule = \"abigate.analysis-limit\"\nreason = \"r\"\nobject = \"a\"\n"
        )
        .contains("cannot be waived"));
        assert!(error_message(
            "[[waiver]]\nid = \"w\"\nrule = \"abigate.unguarded-isa\"\nreason = \"r\"\nfeature = \"avx2\"\n"
        )
        .contains("requires both \"object\" and \"feature\""));
        assert!(error_message(
            "[[waiver]]\nid = \"w\"\nrule = \"abigate.linkage-policy-violation\"\nreason = \"r\"\nobject = \"*\"\n"
        )
        .contains("matches every path"));
        assert!(parse(
            "[[waiver]]\nid = \"w\"\nrule = \"abigate.linkage-policy-violation\"\nreason = \"r\"\nobject = \"app/**\"\n"
        )
        .is_ok());
        assert!(error_message(
            "[[waiver]]\nid = \"w\"\nrule = \"abigate.missing-symbol-version\"\nobject = \"a\"\nsymbol = \"m\"\nreason = \"  \"\n"
        )
        .contains("reason must be a non-empty string"));
        assert!(error_message(
            "[[acknowledged_incomplete]]\nid = \"a\"\nrule = \"abigate.analysis-limit\"\nobject = \"a\"\nreason = \"r\"\n"
        )
        .contains("only abigate.unknown-dispatch can be acknowledged"));
        assert!(error_message(
            "[[acknowledged_incomplete]]\nid = \"a\"\nrule = \"abigate.unknown-dispatch\"\nreason = \"r\"\n"
        )
        .contains("object is required"));
    }

    #[test]
    fn glob_matching_is_segment_aware() {
        assert!(glob_match("exact/path", "exact/path"));
        assert!(!glob_match("exact/path", "exact/path/other"));
        assert!(glob_match("lib/*.so", "lib/libfoo.so"));
        assert!(!glob_match("lib/*.so", "lib/sub/libfoo.so"));
        assert!(glob_match("lib/**", "lib/a/b/c"));
        assert!(glob_match("**/_native.so", "a/b/_native.so"));
        assert!(glob_match("*.so", "libfoo.so"));
        assert!(glob_match("*", "anything"));
        assert!(!glob_match("lib/*", "other/lib"));
        assert!(glob_match("a/*/c", "a/b/c"));
    }

    #[test]
    fn waiver_matching_requires_the_named_narrow_keys() {
        let symbol_finding = finding(
            FindingClass::MissingSymbolVersion,
            "abigate.missing-symbol-version",
            "app/_native.so",
        );
        let mut symbol_requirement = finding(
            FindingClass::MissingSymbolVersion,
            "abigate.missing-symbol-version",
            "app/_native.so",
        );
        symbol_requirement.requirement = Some(Requirement::Symbol(SymbolRequirement {
            soname: "libc.so.6".to_string(),
            namespace: "GLIBC".to_string(),
            symbol: "memcpy".to_string(),
            version: "2.38".to_string(),
            raw_version: Some("GLIBC_2.38".to_string()),
        }));
        assert!(waiver_applies(&waiver("w-1"), &symbol_requirement));
        let mut wrong_version = waiver("w-1");
        wrong_version.symbol = Some("memcpy@GLIBC_2.28".to_string());
        assert!(!waiver_applies(&wrong_version, &symbol_requirement));
        let mut wrong_object = waiver("w-1");
        wrong_object.object = Some("app/other.so".to_string());
        assert!(!waiver_applies(&wrong_object, &symbol_requirement));
        let mut wrong_rule = waiver("w-1");
        wrong_rule.rule = "abigate.unguarded-isa".to_string();
        assert!(!waiver_applies(&wrong_rule, &symbol_requirement));
        let symbol_finding_without_requirement = symbol_finding;
        assert!(!waiver_applies(
            &waiver("w-1"),
            &symbol_finding_without_requirement
        ));

        let mut isa = finding(
            FindingClass::UnguardedIsa,
            "abigate.unguarded-isa",
            "app/plugin.so",
        );
        isa.requirement = Some(Requirement::Cpu(crate::model::CpuRequirement {
            features: ["avx2".to_string()].into_iter().collect(),
            declared_level: None,
            observed_level: None,
            effective_unguarded_level: None,
        }));
        assert!(waiver_applies(&isa_waiver("w-2"), &isa));
        let mut wrong_feature = isa_waiver("w-2");
        wrong_feature.feature = Some("avx512f".to_string());
        assert!(!waiver_applies(&wrong_feature, &isa));

        let mut two_target_isa = isa.clone();
        two_target_isa
            .targets
            .push("ubuntu24.04-x86_64".to_string());
        let mut scoped = isa_waiver("w-2");
        scoped.targets = Some(vec!["rhel8-x86_64".to_string()]);
        assert!(waiver_applies(&scoped, &two_target_isa));
        assert!(waiver_applies_to_target(
            &scoped,
            &two_target_isa,
            "rhel8-x86_64"
        ));
        assert!(!waiver_applies_to_target(
            &scoped,
            &two_target_isa,
            "ubuntu24.04-x86_64"
        ));
        assert!(!waiver_applies_to_target(
            &scoped,
            &two_target_isa,
            "debian12-x86_64"
        ));
    }

    #[test]
    fn acknowledgments_match_scoped_dispatch_sites_only() {
        let mut dispatch = finding(
            FindingClass::UnknownDispatch,
            "abigate.unknown-dispatch",
            "lib/libfoo.so",
        );
        dispatch.severity = Severity::Warning;
        dispatch.location = Some(crate::model::Location {
            file_offset: None,
            virtual_address: None,
            section: None,
            symbol_or_function: Some("memchr_avx2".to_string()),
        });
        let ack = Acknowledgment {
            id: "ack-1".to_string(),
            object: "lib/**".to_string(),
            reason: "audited".to_string(),
            artifact: None,
            function: Some("memchr_avx2".to_string()),
        };
        assert!(acknowledgment_applies(&ack, &dispatch));
        let mut other_function = ack.clone();
        other_function.function = Some("other".to_string());
        assert!(!acknowledgment_applies(&other_function, &dispatch));
        let mut analysis_limit = dispatch.clone();
        analysis_limit.class = FindingClass::AnalysisLimit;
        analysis_limit.id = "abigate.analysis-limit".to_string();
        assert!(!acknowledgment_applies(&ack, &analysis_limit));
        let mut unknown_function = ack.clone();
        unknown_function.function = None;
        unknown_function.object = "lib/libfoo.so".to_string();
        assert!(acknowledgment_applies(&unknown_function, &dispatch));
    }

    #[test]
    fn sha256_matches_reference_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }
}
