//! Pure-Rust linear-time nginx configuration lexer, parser, and converter to
//! FerrumGate listeners & sites (WP-30).
//!
//! This module performs **zero filesystem or network I/O**: `include`
//! directives, `auth_basic_user_file`, and `ssl_certificate` paths are never
//! opened; they are collected into structured warnings and report fields so
//! the administrator can review them before applying.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::web::domains::normalize_pattern;
use crate::web::model::{ForwardAuthSite, Listener, RewriteSite, Site};
use crate::web::proxy::headers::parse_edit;
use crate::web::proxy::rewrite::Rewrite;
use crate::web::upstream::{display_url, parse_target};

/// Maximum accepted nginx / NPM import payload size (4 MiB, WP-30 §3.4).
pub const MAX_IMPORT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum HTTP / directory bundle import payload size (1 MiB).
pub const MAX_HTTP_IMPORT_BYTES: usize = 1024 * 1024;
/// Maximum number of `include` files expanded in a confined bundle/directory import.
pub const MAX_INCLUDE_FILES: usize = 64;
/// Maximum `include` recursion depth allowed in a confined bundle/directory import.
pub const MAX_INCLUDE_DEPTH: usize = 8;
/// Maximum brace nesting depth allowed by the parser.
pub const MAX_NESTING_DEPTH: usize = 32;
/// Maximum token count accepted from a single input (guards against
/// adversarial inputs with millions of tiny tokens).
pub const MAX_TOKENS: usize = 300_000;
/// Maximum number of directives accepted from a single input.
pub const MAX_DIRECTIVES: usize = 60_000;
const MAX_PROXY_URL_BYTES: usize = 8 * 1024;
const MAX_CONVERSION_BYTES: usize = 16 * 1024 * 1024;

/// Error returned when parsing nginx configuration text fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub file: String,
    pub line: usize,
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.file.is_empty() {
            write!(f, "line {}: {}", self.line, self.message)
        } else {
            write!(f, "{}:{}: {}", self.file, self.line, self.message)
        }
    }
}

impl std::error::Error for ParseError {}

/// Top-level error for nginx / NPM import operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportError {
    TooLarge { size: usize, limit: usize },
    Parse(ParseError),
    InvalidInput(String),
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { size, limit } => {
                write!(
                    f,
                    "import payload too large ({size} bytes; maximum is {limit} bytes)"
                )
            }
            Self::Parse(err) => write!(f, "nginx parse error: {err}"),
            Self::InvalidInput(msg) => write!(f, "invalid import input: {msg}"),
        }
    }
}

impl std::error::Error for ImportError {}

impl From<ParseError> for ImportError {
    fn from(err: ParseError) -> Self {
        Self::Parse(err)
    }
}

// ---------------------------------------------------------------------------
// Lexer (single-pass, O(n), zero backtracking)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum TokenKind {
    Word(String),
    Quoted(String),
    LBrace,
    RBrace,
    Semicolon,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Token {
    kind: TokenKind,
    file: Arc<str>,
    line: usize,
}

/// Checks if a `#` comment body is an `nginx -T` multi-file header:
/// `# configuration file /etc/nginx/conf.d/app.conf:`
fn parse_nginx_t_file_marker(comment: &str) -> Option<String> {
    let trimmed = comment.trim();
    let rest = trimmed.strip_prefix("configuration file ")?;
    let path = rest.strip_suffix(':')?.trim();
    if path.is_empty() {
        None
    } else {
        Some(path.to_owned())
    }
}

fn lex(input: &str) -> Result<(Vec<Token>, Vec<String>), ParseError> {
    lex_with_default_file(input, "nginx.conf")
}

fn lex_with_default_file(
    input: &str,
    default_file: &str,
) -> Result<(Vec<Token>, Vec<String>), ParseError> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut current_file = Arc::<str>::from(default_file);
    let mut files = Vec::new();
    let mut seen_files = HashSet::new();
    let mut tokens = Vec::new();

    while i < len {
        let b = bytes[i];
        // Whitespace
        if b.is_ascii_whitespace() {
            if b == b'\n' {
                line += 1;
            }
            i += 1;
            continue;
        }
        // Comment to end of line
        if b == b'#' {
            let start = i + 1;
            i += 1;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            let comment = &input[start..i];
            if let Some(marker_path) = parse_nginx_t_file_marker(comment) {
                current_file = Arc::from(marker_path.as_str());
                if seen_files.insert(marker_path.clone()) {
                    files.push(marker_path);
                }
                // Next line starts at line 1 of this file.
                line = 0;
            }
            if i < len && bytes[i] == b'\n' {
                line += 1;
                i += 1;
            }
            continue;
        }

        if tokens.len() >= MAX_TOKENS {
            return Err(ParseError {
                file: current_file.to_string(),
                line,
                message: format!("configuration exceeds maximum token limit ({MAX_TOKENS})"),
            });
        }

        match b {
            b'{' => {
                tokens.push(Token {
                    kind: TokenKind::LBrace,
                    file: current_file.clone(),
                    line,
                });
                i += 1;
            }
            b'}' => {
                tokens.push(Token {
                    kind: TokenKind::RBrace,
                    file: current_file.clone(),
                    line,
                });
                i += 1;
            }
            b';' => {
                tokens.push(Token {
                    kind: TokenKind::Semicolon,
                    file: current_file.clone(),
                    line,
                });
                i += 1;
            }
            b'"' | b'\'' => {
                let quote = b;
                let start_line = line;
                i += 1;
                let mut val = String::new();
                let mut closed = false;
                while i < len {
                    let Some(ch) = input[i..].chars().next() else {
                        break;
                    };
                    let ch_len = ch.len_utf8();
                    if ch as u32 == u32::from(quote) {
                        i += ch_len;
                        closed = true;
                        break;
                    }
                    if ch == '\\' && i + 1 < len {
                        i += 1;
                        let Some(next) = input[i..].chars().next() else {
                            break;
                        };
                        i += next.len_utf8();
                        if next == '\n' {
                            line += 1;
                        }
                        if quote == b'"' {
                            match next {
                                'n' => val.push('\n'),
                                'r' => val.push('\r'),
                                't' => val.push('\t'),
                                '"' => val.push('"'),
                                '\\' => val.push('\\'),
                                other => {
                                    val.push('\\');
                                    val.push(other);
                                }
                            }
                        } else {
                            match next {
                                '\'' => val.push('\''),
                                '\\' => val.push('\\'),
                                other => {
                                    val.push('\\');
                                    val.push(other);
                                }
                            }
                        }
                        continue;
                    }
                    if ch == '\n' {
                        line += 1;
                    }
                    val.push(ch);
                    i += ch_len;
                }
                if !closed {
                    return Err(ParseError {
                        file: current_file.to_string(),
                        line: start_line,
                        message: "unterminated quoted string".to_owned(),
                    });
                }
                tokens.push(Token {
                    kind: TokenKind::Quoted(val),
                    file: current_file.clone(),
                    line: start_line,
                });
            }
            _ => {
                let start_line = line;
                let mut word = String::new();
                let mut in_var_brace = false;
                while i < len {
                    let Some(ch) = input[i..].chars().next() else {
                        break;
                    };
                    let ch_len = ch.len_utf8();
                    if ch == '\\' && i + 1 < len {
                        i += 1;
                        let Some(next) = input[i..].chars().next() else {
                            break;
                        };
                        i += next.len_utf8();
                        if next == '\n' {
                            line += 1;
                        }
                        word.push(next);
                        continue;
                    }
                    // Keep `${var}` as part of a single word token so `{` and
                    // `}` inside variable interpolation do not start/end blocks.
                    if ch == '$' && i + 1 < len && bytes[i + 1] == b'{' {
                        in_var_brace = true;
                        word.push('$');
                        word.push('{');
                        i += 2;
                        continue;
                    }
                    if in_var_brace {
                        if ch == '\n' {
                            line += 1;
                        }
                        word.push(ch);
                        i += ch_len;
                        if ch == '}' {
                            in_var_brace = false;
                        }
                        continue;
                    }
                    if ch.is_ascii_whitespace() || matches!(ch, '{' | '}' | ';' | '#') {
                        break;
                    }
                    word.push(ch);
                    i += ch_len;
                }
                tokens.push(Token {
                    kind: TokenKind::Word(word),
                    file: current_file.clone(),
                    line: start_line,
                });
            }
        }
    }

    if files.is_empty() {
        files.push(default_file.to_owned());
    }
    Ok((tokens, files))
}

// ---------------------------------------------------------------------------
// AST & Linear-Time Iterative/Bounded Parser
// ---------------------------------------------------------------------------

/// A single nginx directive (either `;`-terminated or `{ ... }` block).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Directive {
    pub name: String,
    pub args: Vec<String>,
    pub block: Option<Vec<Directive>>,
    pub file: Arc<str>,
    pub line: usize,
}

/// Parsed `listen` directive inside a `server` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listen {
    pub addr: Option<IpAddr>,
    pub port: u16,
    pub default_server: bool,
    pub ssl: bool,
    pub http2: Option<bool>,
    pub http3: Option<bool>,
    pub proxy_protocol: bool,
    pub ipv6: bool,
    pub raw: String,
}

/// Location match modifier (`=`, `^~`, `~`, `~*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LocationModifier {
    Exact,
    PrefixKeepSlash,
    Regex,
    RegexCaseInsensitive,
}

/// Parsed `location` block inside a `server` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocationBlock {
    pub modifier: Option<LocationModifier>,
    pub path: String,
    pub directives: Vec<Directive>,
    pub file: Arc<str>,
    pub line: usize,
}

/// One `server` entry inside an `upstream` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamServer {
    pub address: String,
    pub weight: Option<u32>,
    pub backup: bool,
    pub down: bool,
}

/// Parsed `upstream <name> { ... }` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamBlock {
    pub name: String,
    pub servers: Vec<UpstreamServer>,
    /// `""` | `"ip_hash"` | `"least_conn"` | `"random"`.
    pub lb_policy: String,
    pub warnings: Vec<String>,
    pub file: Arc<str>,
    pub line: usize,
}

/// Parsed `server { ... }` block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerBlock {
    pub listens: Vec<Listen>,
    pub server_names: Vec<String>,
    pub directives: Vec<Directive>,
    pub locations: Vec<LocationBlock>,
    pub source_file: Arc<str>,
    pub line: usize,
    pub warnings: Vec<String>,
}

/// Parsed nginx configuration tree.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NginxConfig {
    pub servers: Vec<ServerBlock>,
    pub upstreams: Vec<UpstreamBlock>,
    pub stream_blocks: Vec<Directive>,
    pub top: Vec<Directive>,
    pub includes: Vec<(String, Arc<str>, usize)>,
    pub files: Vec<String>,
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    directive_count: usize,
}

impl Parser {
    fn parse_block(
        &mut self,
        depth: usize,
        expect_rbrace: bool,
    ) -> Result<Vec<Directive>, ParseError> {
        if depth > MAX_NESTING_DEPTH {
            let tok = self.tokens.get(self.pos).or_else(|| self.tokens.last());
            let (file, line) = tok
                .map(|t| (t.file.to_string(), t.line))
                .unwrap_or_else(|| ("nginx.conf".to_owned(), 1));
            return Err(ParseError {
                file,
                line,
                message: format!("block nesting exceeds maximum depth ({MAX_NESTING_DEPTH})"),
            });
        }

        let mut directives = Vec::new();
        while self.pos < self.tokens.len() {
            match &self.tokens[self.pos].kind {
                TokenKind::RBrace => {
                    if expect_rbrace {
                        self.pos += 1;
                        return Ok(directives);
                    }
                    let tok = &self.tokens[self.pos];
                    return Err(ParseError {
                        file: tok.file.to_string(),
                        line: tok.line,
                        message: "unexpected '}'".to_owned(),
                    });
                }
                TokenKind::Semicolon => {
                    // Empty statement `;` is ignored by nginx.
                    self.pos += 1;
                }
                TokenKind::LBrace => {
                    let tok = &self.tokens[self.pos];
                    return Err(ParseError {
                        file: tok.file.to_string(),
                        line: tok.line,
                        message: "unexpected '{' without directive name".to_owned(),
                    });
                }
                TokenKind::Word(_) | TokenKind::Quoted(_) => {
                    let first = self.tokens[self.pos].clone();
                    self.pos += 1;
                    let name = match first.kind {
                        TokenKind::Word(w) | TokenKind::Quoted(w) => w,
                        _ => unreachable!(),
                    };
                    let mut args = Vec::new();
                    let mut block = None;
                    let mut terminated = false;

                    while self.pos < self.tokens.len() {
                        match &self.tokens[self.pos].kind {
                            TokenKind::Word(w) | TokenKind::Quoted(w) => {
                                args.push(w.clone());
                                self.pos += 1;
                            }
                            TokenKind::Semicolon => {
                                self.pos += 1;
                                terminated = true;
                                break;
                            }
                            TokenKind::LBrace => {
                                self.pos += 1;
                                let inner = self.parse_block(depth + 1, true)?;
                                block = Some(inner);
                                terminated = true;
                                break;
                            }
                            TokenKind::RBrace => {
                                let tok = &self.tokens[self.pos];
                                return Err(ParseError {
                                    file: tok.file.to_string(),
                                    line: tok.line,
                                    message: format!(
                                        "missing ';' before '}}' in directive '{name}'"
                                    ),
                                });
                            }
                        }
                    }

                    if !terminated {
                        return Err(ParseError {
                            file: first.file.to_string(),
                            line: first.line,
                            message: format!("unexpected end of file in directive '{name}'"),
                        });
                    }

                    self.directive_count += 1;
                    if self.directive_count > MAX_DIRECTIVES {
                        return Err(ParseError {
                            file: first.file.to_string(),
                            line: first.line,
                            message: format!(
                                "configuration exceeds maximum directive count ({MAX_DIRECTIVES})"
                            ),
                        });
                    }

                    directives.push(Directive {
                        name,
                        args,
                        block,
                        file: first.file,
                        line: first.line,
                    });
                }
            }
        }

        if expect_rbrace {
            let (file, line) = self
                .tokens
                .last()
                .map(|t| (t.file.to_string(), t.line))
                .unwrap_or_else(|| ("nginx.conf".to_owned(), 1));
            return Err(ParseError {
                file,
                line,
                message: "unclosed '{' block before end of file".to_owned(),
            });
        }
        Ok(directives)
    }
}

/// Parses raw nginx directives (e.g., from an NPM `advanced_config` snippet).
pub fn parse_directives(text: &str) -> Result<Vec<Directive>, ImportError> {
    if text.len() > MAX_IMPORT_BYTES {
        return Err(ImportError::TooLarge {
            size: text.len(),
            limit: MAX_IMPORT_BYTES,
        });
    }
    let (tokens, _) = lex(text)?;
    let mut parser = Parser {
        tokens,
        pos: 0,
        directive_count: 0,
    };
    Ok(parser.parse_block(0, false)?)
}

/// Parses an nginx configuration (single file or `nginx -T` multi-file dump)
/// into a structured [`NginxConfig`].
pub fn parse_nginx(text: &str) -> Result<NginxConfig, ImportError> {
    if text.len() > MAX_IMPORT_BYTES {
        return Err(ImportError::TooLarge {
            size: text.len(),
            limit: MAX_IMPORT_BYTES,
        });
    }
    let (tokens, files) = lex(text)?;
    let mut parser = Parser {
        tokens,
        pos: 0,
        directive_count: 0,
    };
    let root = parser.parse_block(0, false)?;
    Ok(build_nginx_config(root, files))
}

fn build_nginx_config(root: Vec<Directive>, files: Vec<String>) -> NginxConfig {
    let mut cfg = NginxConfig {
        files,
        ..NginxConfig::default()
    };

    for dir in root {
        match dir.name.as_str() {
            "http" => {
                if let Some(children) = dir.block {
                    collect_http_children(children, &mut cfg);
                }
            }
            "server" => {
                cfg.servers.push(parse_server_block(dir, &mut cfg.includes));
            }
            "upstream" => {
                if let Some(up) = parse_upstream_block(&dir) {
                    cfg.upstreams.push(up);
                }
            }
            "stream" => {
                cfg.stream_blocks.push(dir);
            }
            "include" => {
                if let Some(target) = dir.args.first() {
                    cfg.includes
                        .push((target.clone(), dir.file.clone(), dir.line));
                }
                cfg.top.push(dir);
            }
            _ => {
                cfg.top.push(dir);
            }
        }
    }

    cfg
}

/// Validates that no `include` directive in `cfg` contains `..` path traversal
/// segments (`../` or `/..`).
pub fn validate_no_include_traversal(cfg: &NginxConfig) -> Result<(), ImportError> {
    for (pattern, file, line) in &cfg.includes {
        if pattern.contains('\0') || pattern.split(['/', '\\']).any(|segment| segment == "..") {
            return Err(ImportError::InvalidInput(format!(
                "{file}:{line}: include path '{pattern}' contains forbidden '..' path traversal"
            )));
        }
    }
    Ok(())
}

/// Resolves an `include` target relative to `current_rel`'s directory within a
/// confined root, rejecting absolute paths, NUL bytes, Windows drive prefixes,
/// and any `..` segment that escapes the confined root.
pub fn resolve_confined_include_path(
    current_rel: &str,
    include_target: &str,
) -> Result<String, ImportError> {
    let target = include_target.trim();
    if target.is_empty() || target.contains('\0') {
        return Err(ImportError::InvalidInput(
            "empty or invalid include path".to_owned(),
        ));
    }
    if target.starts_with('/') || target.starts_with('\\') || target.contains(':') {
        return Err(ImportError::InvalidInput(format!(
            "include path '{target}' escapes confined root (absolute paths are forbidden)"
        )));
    }

    let mut stack: Vec<&str> = current_rel
        .split(['/', '\\'])
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect();
    // Pop the filename of `current_rel` to obtain its parent directory.
    let _ = stack.pop();

    for seg in target.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if stack.pop().is_none() {
                return Err(ImportError::InvalidInput(format!(
                    "include path '{target}' escapes confined root directory"
                )));
            }
        } else {
            stack.push(seg);
        }
    }

    if stack.is_empty() {
        return Err(ImportError::InvalidInput(format!(
            "include path '{target}' resolves to empty path"
        )));
    }

    Ok(stack.join("/"))
}

fn normalize_virtual_key(raw: &str) -> Result<String, ImportError> {
    let trimmed = raw.trim().trim_start_matches("./");
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains(':')
    {
        return Err(ImportError::InvalidInput(format!(
            "bundle file path '{raw}' must be a relative path inside the confined root"
        )));
    }
    let mut stack = Vec::new();
    for seg in trimmed.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(ImportError::InvalidInput(format!(
                "bundle file path '{raw}' cannot contain '..'"
            )));
        }
        stack.push(seg);
    }
    if stack.is_empty() {
        return Err(ImportError::InvalidInput(format!(
            "bundle file path '{raw}' is empty"
        )));
    }
    Ok(stack.join("/"))
}

fn glob_segment_matches(pattern: &str, candidate: &str) -> bool {
    if !pattern.contains('*') {
        return pattern == candidate;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 2 {
        let (prefix, suffix) = (parts[0], parts[1]);
        return candidate.len() >= prefix.len() + suffix.len()
            && candidate.starts_with(prefix)
            && candidate.ends_with(suffix);
    }
    // General linear wildcard match across `*` segments.
    let mut rest = candidate;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            let Some(after) = rest.strip_prefix(part) else {
                return false;
            };
            rest = after;
        } else if idx + 1 == parts.len() {
            return rest.ends_with(part);
        } else {
            let Some(pos) = rest.find(part) else {
                return false;
            };
            rest = &rest[pos + part.len()..];
        }
    }
    true
}

trait ConfinedIncludeLoader {
    fn resolve_matches(&mut self, resolved_pattern: &str) -> Result<Vec<String>, ImportError>;
    fn read_file(&mut self, rel_path: &str) -> Result<String, ImportError>;
}

struct VirtualIncludeLoader {
    files: BTreeMap<String, String>,
}

impl ConfinedIncludeLoader for VirtualIncludeLoader {
    fn resolve_matches(&mut self, resolved_pattern: &str) -> Result<Vec<String>, ImportError> {
        if !resolved_pattern.contains('*') {
            return if self.files.contains_key(resolved_pattern) {
                Ok(vec![resolved_pattern.to_owned()])
            } else {
                Err(ImportError::InvalidInput(format!(
                    "included file '{resolved_pattern}' not found in bundle"
                )))
            };
        }
        let (dir_prefix, file_pat) = match resolved_pattern.rsplit_once('/') {
            Some((d, f)) => (Some(d), f),
            None => (None, resolved_pattern),
        };
        if dir_prefix.is_some_and(|d| d.contains('*')) {
            return Err(ImportError::InvalidInput(format!(
                "wildcard in directory component is not supported: '{resolved_pattern}'"
            )));
        }
        let mut matched = Vec::new();
        for key in self.files.keys() {
            let (cand_dir, cand_file) = match key.rsplit_once('/') {
                Some((d, f)) => (Some(d), f),
                None => (None, key.as_str()),
            };
            if cand_dir == dir_prefix && glob_segment_matches(file_pat, cand_file) {
                matched.push(key.clone());
            }
        }
        Ok(matched)
    }

    fn read_file(&mut self, rel_path: &str) -> Result<String, ImportError> {
        self.files.get(rel_path).cloned().ok_or_else(|| {
            ImportError::InvalidInput(format!("included file '{rel_path}' not found in bundle"))
        })
    }
}

struct DirIncludeLoader<'a> {
    root: &'a Path,
}

impl ConfinedIncludeLoader for DirIncludeLoader<'_> {
    fn resolve_matches(&mut self, resolved_pattern: &str) -> Result<Vec<String>, ImportError> {
        if !resolved_pattern.contains('*') {
            self.verify_no_symlinks(resolved_pattern)?;
            let full = self.root.join(resolved_pattern);
            if !full.is_file() {
                return Err(ImportError::InvalidInput(format!(
                    "included file '{resolved_pattern}' not found under confined root"
                )));
            }
            return Ok(vec![resolved_pattern.to_owned()]);
        }

        let (dir_prefix, file_pat) = match resolved_pattern.rsplit_once('/') {
            Some((d, f)) => (Some(d), f),
            None => (None, resolved_pattern),
        };
        if dir_prefix.is_some_and(|d| d.contains('*')) {
            return Err(ImportError::InvalidInput(format!(
                "wildcard in directory component is not supported: '{resolved_pattern}'"
            )));
        }
        let target_dir = match dir_prefix {
            Some(dir_rel) => {
                self.verify_no_symlinks(dir_rel)?;
                self.root.join(dir_rel)
            }
            None => self.root.to_path_buf(),
        };
        if !target_dir.exists() {
            return Ok(Vec::new());
        }
        let entries = std::fs::read_dir(&target_dir).map_err(|err| {
            ImportError::InvalidInput(format!("failed to read include directory: {err}"))
        })?;
        let mut matched = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|err| {
                ImportError::InvalidInput(format!("failed to read directory entry: {err}"))
            })?;
            let ft = entry.file_type().map_err(|err| {
                ImportError::InvalidInput(format!("failed to inspect entry type: {err}"))
            })?;
            if ft.is_symlink() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if glob_segment_matches(file_pat, &name) {
                    return Err(ImportError::InvalidInput(format!(
                        "symlink '{name}' inside confined include directory is forbidden"
                    )));
                }
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if glob_segment_matches(file_pat, &name) {
                let rel = match dir_prefix {
                    Some(d) => format!("{d}/{name}"),
                    None => name,
                };
                matched.push(rel);
            }
        }
        matched.sort();
        Ok(matched)
    }

    fn read_file(&mut self, rel_path: &str) -> Result<String, ImportError> {
        self.verify_no_symlinks(rel_path)?;
        let full = self.root.join(rel_path);
        let meta = std::fs::symlink_metadata(&full)
            .map_err(|err| ImportError::InvalidInput(format!("cannot stat '{rel_path}': {err}")))?;
        if meta.file_type().is_symlink() {
            return Err(ImportError::InvalidInput(format!(
                "symlink '{rel_path}' is forbidden in confined nginx import"
            )));
        }
        let len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
        if len > MAX_HTTP_IMPORT_BYTES {
            return Err(ImportError::TooLarge {
                size: len,
                limit: MAX_HTTP_IMPORT_BYTES,
            });
        }
        std::fs::read_to_string(&full)
            .map_err(|err| ImportError::InvalidInput(format!("cannot read '{rel_path}': {err}")))
    }
}

impl DirIncludeLoader<'_> {
    fn verify_no_symlinks(&self, rel_path: &str) -> Result<(), ImportError> {
        let mut cursor = self.root.to_path_buf();
        for seg in rel_path.split('/') {
            if seg.is_empty() {
                continue;
            }
            cursor.push(seg);
            if let Ok(meta) = std::fs::symlink_metadata(&cursor)
                && meta.file_type().is_symlink()
            {
                return Err(ImportError::InvalidInput(format!(
                    "symlink component in '{rel_path}' escapes confined root"
                )));
            }
        }
        Ok(())
    }
}

struct IncludeExpandState {
    max_bytes: usize,
    total_bytes: usize,
    included_files: usize,
    total_directives: usize,
    stack: Vec<String>,
    files_seen: Vec<String>,
    seen_set: HashSet<String>,
}

impl IncludeExpandState {
    fn parse_and_expand(
        &mut self,
        loader: &mut dyn ConfinedIncludeLoader,
        rel_path: &str,
        depth: usize,
    ) -> Result<Vec<Directive>, ImportError> {
        if depth > MAX_INCLUDE_DEPTH {
            return Err(ImportError::InvalidInput(format!(
                "include depth exceeds maximum ({MAX_INCLUDE_DEPTH}) at '{rel_path}'"
            )));
        }
        if self.stack.iter().any(|item| item == rel_path) {
            let mut chain = self.stack.clone();
            chain.push(rel_path.to_owned());
            return Err(ImportError::InvalidInput(format!(
                "cyclic nginx include detected: {}",
                chain.join(" -> ")
            )));
        }

        let content = loader.read_file(rel_path)?;
        self.total_bytes = self.total_bytes.saturating_add(content.len());
        if self.total_bytes > self.max_bytes {
            return Err(ImportError::TooLarge {
                size: self.total_bytes,
                limit: self.max_bytes,
            });
        }

        if self.seen_set.insert(rel_path.to_owned()) {
            self.files_seen.push(rel_path.to_owned());
        }

        let (tokens, _) = lex_with_default_file(&content, rel_path)?;
        let mut parser = Parser {
            tokens,
            pos: 0,
            directive_count: self.total_directives,
        };
        let raw_directives = parser.parse_block(0, false)?;
        self.total_directives = parser.directive_count;

        self.stack.push(rel_path.to_owned());
        let expanded = self.expand_directive_list(loader, rel_path, depth, raw_directives);
        let _ = self.stack.pop();
        expanded
    }

    fn expand_directive_list(
        &mut self,
        loader: &mut dyn ConfinedIncludeLoader,
        current_file: &str,
        depth: usize,
        directives: Vec<Directive>,
    ) -> Result<Vec<Directive>, ImportError> {
        let mut out = Vec::with_capacity(directives.len());
        for mut dir in directives {
            if dir.name == "include" && dir.block.is_none() {
                let Some(pattern) = dir.args.first() else {
                    return Err(ImportError::InvalidInput(format!(
                        "{}:{}: empty include directive",
                        dir.file, dir.line
                    )));
                };
                if is_npm_silent_include(pattern) {
                    out.push(dir);
                    continue;
                }
                let resolved_pat = resolve_confined_include_path(current_file, pattern)?;
                if depth + 1 > MAX_INCLUDE_DEPTH {
                    return Err(ImportError::InvalidInput(format!(
                        "include depth exceeds maximum ({MAX_INCLUDE_DEPTH}) at '{resolved_pat}'"
                    )));
                }
                let matches = loader.resolve_matches(&resolved_pat)?;
                for child_rel in matches {
                    self.included_files += 1;
                    if self.included_files > MAX_INCLUDE_FILES {
                        return Err(ImportError::InvalidInput(format!(
                            "included file count exceeds maximum ({MAX_INCLUDE_FILES})"
                        )));
                    }
                    let spliced = self.parse_and_expand(loader, &child_rel, depth + 1)?;
                    out.extend(spliced);
                }
            } else {
                if let Some(children) = dir.block.take() {
                    dir.block =
                        Some(self.expand_directive_list(loader, current_file, depth, children)?);
                }
                out.push(dir);
            }
        }
        Ok(out)
    }
}

/// Parses an in-memory multi-file nginx bundle, expanding `include` directives
/// strictly confined within `files` with cycle detection, `MAX_INCLUDE_DEPTH` (8),
/// `MAX_INCLUDE_FILES` (64), and `max_bytes` total size cap.
pub fn parse_nginx_bundle(
    entry_rel: &str,
    files: &BTreeMap<String, String>,
    max_bytes: usize,
) -> Result<NginxConfig, ImportError> {
    if files.len() > MAX_INCLUDE_FILES + 1 {
        return Err(ImportError::InvalidInput(format!(
            "bundle file count exceeds maximum ({})",
            MAX_INCLUDE_FILES + 1
        )));
    }
    let supplied_bytes = files
        .iter()
        .fold(entry_rel.len(), |size, (path, contents)| {
            size.saturating_add(path.len())
                .saturating_add(contents.len())
        });
    if supplied_bytes > max_bytes {
        return Err(ImportError::TooLarge {
            size: supplied_bytes,
            limit: max_bytes,
        });
    }
    let entry = normalize_virtual_key(entry_rel)?;
    let mut normalized_files = BTreeMap::new();
    for (path, contents) in files {
        let key = normalize_virtual_key(path)?;
        if normalized_files.insert(key, contents.clone()).is_some() {
            return Err(ImportError::InvalidInput(
                "bundle contains duplicate normalized file paths".to_owned(),
            ));
        }
    }
    let mut loader = VirtualIncludeLoader {
        files: normalized_files,
    };
    let mut state = IncludeExpandState {
        max_bytes,
        total_bytes: 0,
        included_files: 0,
        total_directives: 0,
        stack: Vec::new(),
        files_seen: Vec::new(),
        seen_set: HashSet::new(),
    };
    let root = state.parse_and_expand(&mut loader, &entry, 0)?;
    Ok(build_nginx_config(root, state.files_seen))
}

/// Parses an nginx configuration rooted in `root_dir`, expanding `include`
/// directives strictly confined to `root_dir` (rejecting `..` escapes, absolute
/// paths, symlinks, cycles, depth > `MAX_INCLUDE_DEPTH`, files > `MAX_INCLUDE_FILES`,
/// and total bytes > `MAX_HTTP_IMPORT_BYTES`).
pub fn parse_nginx_dir(root_dir: &Path, entry_rel: &str) -> Result<NginxConfig, ImportError> {
    let entry = normalize_virtual_key(entry_rel)?;
    let mut loader = DirIncludeLoader { root: root_dir };
    let mut state = IncludeExpandState {
        max_bytes: MAX_HTTP_IMPORT_BYTES,
        total_bytes: 0,
        included_files: 0,
        total_directives: 0,
        stack: Vec::new(),
        files_seen: Vec::new(),
        seen_set: HashSet::new(),
    };
    let root = state.parse_and_expand(&mut loader, &entry, 0)?;
    Ok(build_nginx_config(root, state.files_seen))
}

fn collect_http_children(children: Vec<Directive>, cfg: &mut NginxConfig) {
    for dir in children {
        match dir.name.as_str() {
            "server" => {
                cfg.servers.push(parse_server_block(dir, &mut cfg.includes));
            }
            "upstream" => {
                if let Some(up) = parse_upstream_block(&dir) {
                    cfg.upstreams.push(up);
                }
            }
            "stream" => {
                cfg.stream_blocks.push(dir);
            }
            "include" => {
                if let Some(target) = dir.args.first() {
                    cfg.includes
                        .push((target.clone(), dir.file.clone(), dir.line));
                }
                cfg.top.push(dir);
            }
            _ => {
                cfg.top.push(dir);
            }
        }
    }
}

fn parse_upstream_block(dir: &Directive) -> Option<UpstreamBlock> {
    let name = dir.args.first()?.clone();
    let children = dir.block.as_ref()?;
    let mut servers = Vec::new();
    let mut lb_policy = String::new();
    let mut warnings = Vec::new();

    for child in children {
        match child.name.as_str() {
            "server" => {
                if let Some(addr) = child.args.first() {
                    let mut weight = None;
                    let mut backup = false;
                    let mut down = false;
                    for param in child.args.iter().skip(1) {
                        if param == "backup" {
                            backup = true;
                        } else if param == "down" {
                            down = true;
                        } else if let Some(val) = param.strip_prefix("weight=") {
                            match val.parse::<u32>() {
                                Ok(w) if (1..=100).contains(&w) => weight = Some(w),
                                Ok(w) if w > 100 => {
                                    warnings.push(format!(
                                        "upstream '{name}': server '{addr}' weight={w} clamped to 100"
                                    ));
                                    weight = Some(100);
                                }
                                _ => {
                                    warnings.push(format!(
                                        "upstream '{name}': server '{addr}' invalid weight '{val}' ignored"
                                    ));
                                }
                            }
                        } else if param.starts_with("max_fails=")
                            || param.starts_with("fail_timeout=")
                            || param.starts_with("max_conns=")
                            || param == "resolve"
                        {
                            // Common nginx passive check / conn params; silently accepted.
                        } else {
                            warnings.push(format!(
                                "upstream '{name}': unsupported server parameter '{param}'"
                            ));
                        }
                    }
                    servers.push(UpstreamServer {
                        address: addr.clone(),
                        weight,
                        backup,
                        down,
                    });
                }
            }
            "ip_hash" => lb_policy = "ip_hash".to_owned(),
            "least_conn" => lb_policy = "least_conn".to_owned(),
            "random" => lb_policy = "random".to_owned(),
            "keepalive" | "keepalive_requests" | "keepalive_timeout" | "zone" => {}
            other => {
                warnings.push(format!(
                    "upstream '{name}': unsupported directive '{other}'"
                ));
            }
        }
    }

    Some(UpstreamBlock {
        name,
        servers,
        lb_policy,
        warnings,
        file: dir.file.clone(),
        line: dir.line,
    })
}

fn parse_server_block(
    dir: Directive,
    includes: &mut Vec<(String, Arc<str>, usize)>,
) -> ServerBlock {
    let mut server = ServerBlock {
        listens: Vec::new(),
        server_names: Vec::new(),
        directives: Vec::new(),
        locations: Vec::new(),
        source_file: dir.file,
        line: dir.line,
        warnings: Vec::new(),
    };

    let Some(children) = dir.block else {
        return server;
    };

    let mut server_http2: Option<bool> = None;
    let mut server_http3: Option<bool> = None;

    for child in children {
        match child.name.as_str() {
            "listen" => match parse_listen(&child.args) {
                Ok(listen) => server.listens.push(listen),
                Err(msg) => server.warnings.push(msg),
            },
            "server_name" => {
                server.server_names.extend(child.args);
            }
            "http2" => {
                if let Some(val) = child.args.first() {
                    server_http2 = Some(val.eq_ignore_ascii_case("on"));
                }
            }
            "http3" => {
                if let Some(val) = child.args.first() {
                    server_http3 = Some(val.eq_ignore_ascii_case("on"));
                }
            }
            "location" => {
                if let Some(loc) = parse_location_block(child, includes) {
                    server.locations.push(loc);
                }
            }
            "include" => {
                if let Some(target) = child.args.first() {
                    includes.push((target.clone(), child.file.clone(), child.line));
                }
                server.directives.push(child);
            }
            _ => {
                server.directives.push(child);
            }
        }
    }

    // Apply nginx 1.25+ server-level `http2 on;` / `http3 on;` flags to listens.
    for listen in &mut server.listens {
        if listen.http2.is_none() && server_http2.is_some() {
            listen.http2 = server_http2;
        }
        if listen.http3.is_none() && server_http3.is_some() {
            listen.http3 = server_http3;
        }
    }

    server
}

fn parse_location_block(
    dir: Directive,
    includes: &mut Vec<(String, Arc<str>, usize)>,
) -> Option<LocationBlock> {
    let (modifier, path) = match dir.args.as_slice() {
        [path] => (None, path.clone()),
        [m, path, ..] => {
            let modifier = match m.as_str() {
                "=" => Some(LocationModifier::Exact),
                "^~" => Some(LocationModifier::PrefixKeepSlash),
                "~" => Some(LocationModifier::Regex),
                "~*" => Some(LocationModifier::RegexCaseInsensitive),
                _ => return None,
            };
            (modifier, path.clone())
        }
        [] => return None,
    };

    let directives = dir.block.unwrap_or_default();
    for child in &directives {
        if child.name == "include"
            && let Some(target) = child.args.first()
        {
            includes.push((target.clone(), child.file.clone(), child.line));
        }
    }

    Some(LocationBlock {
        modifier,
        path,
        directives,
        file: dir.file,
        line: dir.line,
    })
}

fn parse_listen(args: &[String]) -> Result<Listen, String> {
    let raw = args.join(" ");
    let Some(first) = args.first() else {
        return Err("empty listen directive".to_owned());
    };
    if first.starts_with("unix:") {
        return Err(format!(
            "unsupported unix socket listen directive '{first}' skipped"
        ));
    }

    let (addr, port, ipv6) = parse_listen_address(first)?;
    let mut listen = Listen {
        addr,
        port,
        default_server: false,
        ssl: false,
        http2: None,
        http3: None,
        proxy_protocol: false,
        ipv6,
        raw,
    };

    for flag in args.iter().skip(1) {
        match flag.as_str() {
            "default_server" | "default" => listen.default_server = true,
            "ssl" => listen.ssl = true,
            "http2" => listen.http2 = Some(true),
            "http3" | "quic" => {
                listen.http3 = Some(true);
                listen.ssl = true;
            }
            "proxy_protocol" => listen.proxy_protocol = true,
            _ => {}
        }
    }

    Ok(listen)
}

fn parse_listen_address(spec: &str) -> Result<(Option<IpAddr>, u16, bool), String> {
    // Pure port: `80`, `443`
    if let Ok(port) = spec.parse::<u16>() {
        if port == 0 {
            return Err("listen port cannot be 0".to_owned());
        }
        return Ok((None, port, false));
    }
    // Wildcard port: `*:80`
    if let Some(rest) = spec.strip_prefix("*:") {
        let port: u16 = rest
            .parse()
            .map_err(|_| format!("invalid listen port in '{spec}'"))?;
        if port == 0 {
            return Err("listen port cannot be 0".to_owned());
        }
        return Ok((None, port, false));
    }
    // Bracketed IPv6: `[::]:443` or `[::1]:8080` or `[::]`
    if let Some(rest) = spec.strip_prefix('[') {
        let Some((ip_str, tail)) = rest.split_once(']') else {
            return Err(format!("invalid IPv6 listen address '{spec}'"));
        };
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| format!("invalid IPv6 listen address '{spec}'"))?;
        let port = if tail.is_empty() {
            80
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| format!("invalid listen port in '{spec}'"))?
        } else {
            return Err(format!("invalid IPv6 listen address '{spec}'"));
        };
        if port == 0 {
            return Err("listen port cannot be 0".to_owned());
        }
        let addr = if ip.is_unspecified() { None } else { Some(ip) };
        return Ok((addr, port, true));
    }
    // IPv4 + port: `127.0.0.1:8080` or `0.0.0.0:80`
    if let Some((host, port_str)) = spec.rsplit_once(':') {
        let port: u16 = port_str
            .parse()
            .map_err(|_| format!("invalid listen port in '{spec}'"))?;
        if port == 0 {
            return Err("listen port cannot be 0".to_owned());
        }
        if host == "*" {
            return Ok((None, port, false));
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            let addr = if ip.is_unspecified() { None } else { Some(ip) };
            return Ok((addr, port, ip.is_ipv6()));
        }
        return Err(format!("unsupported non-IP listen address '{spec}'"));
    }
    // Bare IPv4 without port -> defaults to port 80
    if let Ok(ip) = spec.parse::<IpAddr>() {
        let addr = if ip.is_unspecified() { None } else { Some(ip) };
        return Ok((addr, 80, ip.is_ipv6()));
    }
    Err(format!("unrecognized listen address '{spec}'"))
}

// ---------------------------------------------------------------------------
// Time & size helpers (WP-30 §3.3 & §3.4)
// ---------------------------------------------------------------------------

/// Parses an nginx time value (`60`, `30s`, `5m`, `1h`, `1m30s`, `500ms`) into
/// seconds. Any non-zero sub-second remainder is rounded UP (`ceil`), and any
/// positive duration yields at least 1 second. Unrecognized or zero values
/// return `0`.
pub fn parse_nginx_seconds(raw: &str) -> u32 {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return 0;
    }

    let bytes = trimmed.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut total_ms: u64 = 0;
    let mut parsed_any = false;

    while i < len {
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            break;
        }
        let num_start = i;
        while i < len && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start {
            return 0;
        }
        let Ok(num) = trimmed[num_start..i].parse::<u64>() else {
            return 0;
        };
        let unit_start = i;
        while i < len && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let unit = &trimmed[unit_start..i];
        let mult_ms: u64 = match unit {
            "ms" => 1,
            "" | "s" => 1_000,
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            "w" => 604_800_000,
            "M" => 2_592_000_000,
            "y" => 31_536_000_000,
            _ => return 0,
        };
        total_ms = total_ms.saturating_add(num.saturating_mul(mult_ms));
        parsed_any = true;
    }

    if !parsed_any || total_ms == 0 {
        return 0;
    }
    let secs = total_ms.div_ceil(1_000).max(1);
    u32::try_from(secs).unwrap_or(u32::MAX)
}

/// Parses an nginx byte size (`10m`, `512k`, `1G`, `0` = unlimited).
pub fn parse_nginx_size(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (digits, suffix) = match trimmed.bytes().last() {
        Some(b'k' | b'K') => (&trimmed[..trimmed.len() - 1], 1024u64),
        Some(b'm' | b'M') => (&trimmed[..trimmed.len() - 1], 1024 * 1024),
        Some(b'g' | b'G') => (&trimmed[..trimmed.len() - 1], 1024 * 1024 * 1024),
        _ => (trimmed, 1u64),
    };
    let n: u64 = digits.parse().ok()?;
    n.checked_mul(suffix)
}

// ---------------------------------------------------------------------------
// Conversion model, plan, and report (WP-30 §3.2)
// ---------------------------------------------------------------------------

/// High-level site kind reported in import plans.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SiteKind {
    Proxy,
    Redirect,
    Static,
    Text,
    Close,
}

impl SiteKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Redirect => "redirect",
            Self::Static => "static",
            Self::Text => "text",
            Self::Close => "close",
        }
    }
}

/// One imported path-prefix location rule (`location /api/ { ... }`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ImportedLocation {
    pub prefix: String,
    pub strip_prefix: bool,
    pub targets: Vec<String>,
    pub lb_policy: String,
    pub request_headers: Vec<String>,
    pub response_headers: Vec<String>,
    pub use_target_host: bool,
    pub insecure_skip_verify: bool,
}

/// Companion site options not stored directly on `web::model::Site` (e.g.
/// WP-27 error pages / compression, WP-28 access log, WP-55 WAF, path
/// locations, static autoindex).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ImportedSiteExtras {
    pub locations: Vec<ImportedLocation>,
    pub autoindex: bool,
    pub client_max_body_size: Option<u64>,
}

/// Request payload for `POST /api/webservice/import/nginx`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct NginxImportRequest {
    pub config: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle: Option<NginxImportBundle>,
    pub apply: bool,
    pub enable: bool,
}

/// An uploaded configuration tree. Keys and entry are virtual file paths.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NginxImportBundle {
    pub entry: String,
    pub files: BTreeMap<String, String>,
}

/// Options controlling conversion (pure function input).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConvertOptions {
    pub enable: bool,
}

/// Per-site summary in an import report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SitePlan {
    pub name: String,
    pub domains: Vec<String>,
    pub kind: SiteKind,
    pub summary: String,
    pub source: String,
    pub default: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
    pub warnings: Vec<String>,
    pub ignored: Vec<String>,
    pub cert_missing: Vec<String>,
    pub cert_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<ImportedLocation>,
}

/// Per-listener summary in an import report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListenerPlan {
    pub port: u16,
    pub tls: bool,
    pub listen_ip: String,
    pub plain_http: bool,
    pub http2: bool,
    pub http3: bool,
    pub proxy_protocol: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_key: Option<String>,
    pub sites: Vec<SitePlan>,
}

/// User-facing report returned by preview & apply endpoints.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NginxImportReport {
    pub listeners: Vec<ListenerPlan>,
    pub warnings: Vec<String>,
    pub sites: usize,
    pub skipped: usize,
    pub applied: bool,
}

/// A ready-to-apply site draft coupled with its companion extras.
#[derive(Clone, Debug, PartialEq)]
pub struct SiteDraft {
    pub site: Site,
    pub extras: ImportedSiteExtras,
    pub is_default: bool,
}

/// Full conversion result containing both the user-facing report and the
/// materialized listener/site drafts to apply.
#[derive(Clone, Debug, PartialEq)]
pub struct ImportPlan {
    pub report: NginxImportReport,
    pub drafts: Vec<(usize, SiteDraft)>,
}

/// Checks whether a set of known certificate domain patterns (exact or
/// `*.example.com`) covers a given domain.
pub fn cert_domains_cover(known_certs: &[String], domain: &str) -> bool {
    if domain == "*" {
        return true;
    }
    let host = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    for raw in known_certs {
        let pat = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if pat == host {
            return true;
        }
        if let Some(suffix) = pat.strip_prefix("*.") {
            // Standard TLS wildcard matches a single subdomain label.
            if let Some(rest) = host.strip_suffix(&format!(".{suffix}"))
                && !rest.is_empty()
                && !rest.contains('.')
            {
                return true;
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Conversion: NginxConfig -> ImportPlan (pure function)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ListenerGroupKey {
    port: u16,
    tls: bool,
    listen_ip: String,
    http3: bool,
    proxy_protocol: bool,
}

/// Converts a parsed [`NginxConfig`] into an [`ImportPlan`] against `existing`
/// listeners and optional `known_certs` (certificate SANs/patterns).
pub fn convert_nginx(
    cfg: &NginxConfig,
    existing: &[Listener],
    known_certs: &[String],
    opts: &ConvertOptions,
) -> Result<ImportPlan, ImportError> {
    check_conversion_budget(cfg)?;
    let mut global_warnings = Vec::new();

    if !cfg.stream_blocks.is_empty() {
        global_warnings.push(format!(
            "found {} stream {{}} block(s): L4 stream forwarding cannot be imported as Web services; use port forwarding or protocol routing instead",
            cfg.stream_blocks.len()
        ));
    }

    // Warn on include directives (never read from filesystem).
    let mut seen_includes = HashSet::new();
    for (pattern, file, line) in &cfg.includes {
        if is_npm_silent_include(pattern) {
            continue;
        }
        let key = format!("{file}:{line}:{pattern}");
        if seen_includes.insert(key) {
            global_warnings.push(format!(
                "{file}:{line}: include '{pattern}' was not read from disk; paste `nginx -T` output for full configuration"
            ));
        }
    }

    let upstream_map: HashMap<&str, &UpstreamBlock> =
        cfg.upstreams.iter().map(|u| (u.name.as_str(), u)).collect();

    for up in &cfg.upstreams {
        global_warnings.extend(up.warnings.iter().cloned());
    }

    let mut listener_plans: Vec<ListenerPlan> = Vec::new();
    let mut listener_index_by_key: HashMap<ListenerGroupKey, usize> = HashMap::new();
    let mut drafts: Vec<(usize, SiteDraft)> = Vec::new();
    let mut total_sites = 0usize;
    let mut total_skipped = 0usize;

    for server in &cfg.servers {
        let listens = effective_listens(server);
        // Deduplicate IPv4+IPv6 wildcard listens on the same port/flags so a
        // server block with `listen 443 ssl; listen [::]:443 ssl;` is not
        // imported twice.
        let mut server_group_keys = Vec::new();
        let mut seen_groups = HashSet::new();
        for listen in &listens {
            let listen_ip = listen
                .addr
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "0.0.0.0".to_owned());
            let gkey = ListenerGroupKey {
                port: listen.port,
                tls: listen.ssl,
                listen_ip,
                http3: listen.http3.unwrap_or(false),
                proxy_protocol: listen.proxy_protocol,
            };
            if seen_groups.insert(gkey.clone()) {
                server_group_keys.push((gkey, listen.clone()));
            }
        }

        let any_default_listen = listens.iter().any(|l| l.default_server);
        let has_497_redirect = server.directives.iter().any(is_error_page_497);

        for (gkey, listen) in server_group_keys {
            let l_idx = match listener_index_by_key.get(&gkey).copied() {
                Some(idx) => idx,
                None => {
                    let matched_existing = find_existing_listener(existing, &gkey);
                    let idx = listener_plans.len();
                    listener_plans.push(ListenerPlan {
                        port: gkey.port,
                        tls: gkey.tls,
                        listen_ip: gkey.listen_ip.clone(),
                        plain_http: false,
                        http2: listen.http2.unwrap_or(gkey.tls),
                        http3: gkey.http3,
                        proxy_protocol: gkey.proxy_protocol,
                        existing: matched_existing.map(|l| l.name.clone()),
                        existing_key: matched_existing.map(|l| l.key.clone()),
                        sites: Vec::new(),
                    });
                    listener_index_by_key.insert(gkey.clone(), idx);
                    idx
                }
            };

            if gkey.tls && has_497_redirect {
                listener_plans[l_idx].plain_http = true;
            }
            if listen.http2 == Some(true) {
                listener_plans[l_idx].http2 = true;
            }

            let (site, draft) = convert_server(
                server,
                gkey.tls,
                any_default_listen,
                &upstream_map,
                known_certs,
                opts,
            );

            listener_plans[l_idx].sites.push(site);
            if let Some(draft) = draft {
                total_sites += 1;
                drafts.push((l_idx, draft));
            } else {
                total_skipped += 1;
            }
        }
    }

    Ok(ImportPlan {
        report: NginxImportReport {
            listeners: listener_plans,
            warnings: global_warnings,
            sites: total_sites,
            skipped: total_skipped,
            applied: false,
        },
        drafts,
    })
}

// A short upstream name can expand into an entire pool for every proxy
// location, and one server can become a site on multiple listeners. Bound
// the estimated expansion before materializing any of those drafts.
fn check_conversion_budget(config: &NginxConfig) -> Result<(), ImportError> {
    fn directive_cost(directive: &Directive, upstream_cost: usize) -> usize {
        32 + directive.name.len()
            + directive.args.iter().map(String::len).sum::<usize>()
            + directive
                .block
                .iter()
                .flatten()
                .map(|child| directive_cost(child, upstream_cost))
                .sum::<usize>()
            + if directive.name == "proxy_pass" {
                upstream_cost
            } else {
                0
            }
    }

    let upstream_cost = config
        .upstreams
        .iter()
        .map(|upstream| {
            upstream
                .servers
                .iter()
                .map(|server| 32 + server.address.len())
                .sum()
        })
        .max()
        .unwrap_or(0);
    let mut bytes = config
        .includes
        .iter()
        .map(|(pattern, file, _)| 32 + pattern.len() + file.len())
        .sum::<usize>();
    for server in &config.servers {
        let directives = server.directives.iter().chain(
            server
                .locations
                .iter()
                .flat_map(|location| &location.directives),
        );
        let cost = 256
            + server.source_file.len()
            + server.server_names.iter().map(String::len).sum::<usize>()
            + server
                .locations
                .iter()
                .map(|location| 32 + location.path.len())
                .sum::<usize>()
            + directives
                .map(|directive| directive_cost(directive, upstream_cost))
                .sum::<usize>();
        bytes = bytes.saturating_add(cost.saturating_mul(server.listens.len().max(1)));
        if bytes > MAX_CONVERSION_BYTES {
            break;
        }
    }
    if bytes > MAX_CONVERSION_BYTES {
        return Err(ImportError::InvalidInput(
            "expanded nginx import exceeds its limit; import fewer related servers at a time"
                .to_owned(),
        ));
    }
    Ok(())
}

fn effective_listens(server: &ServerBlock) -> Vec<Listen> {
    if !server.listens.is_empty() {
        return server.listens.clone();
    }
    vec![Listen {
        addr: None,
        port: 80,
        default_server: false,
        ssl: false,
        http2: None,
        http3: None,
        proxy_protocol: false,
        ipv6: false,
        raw: "80".to_owned(),
    }]
}

fn find_existing_listener<'a>(
    existing: &'a [Listener],
    gkey: &ListenerGroupKey,
) -> Option<&'a Listener> {
    existing
        .iter()
        .find(|l| same_listener_socket(l, &gkey.listen_ip, gkey.port, gkey.tls))
}

/// Whether a saved listener already serves the given address, port and
/// TLS mode — the socket an imported listener would merge into.
pub(super) fn same_listener_socket(
    candidate: &Listener,
    listen_ip: &str,
    port: u16,
    tls: bool,
) -> bool {
    let candidate_ip = if candidate.listen_ip.trim().is_empty() {
        "0.0.0.0"
    } else {
        candidate.listen_ip.trim()
    };
    candidate.port == port && candidate.tls == tls && candidate_ip == listen_ip
}

fn is_error_page_497(dir: &Directive) -> bool {
    dir.name == "error_page" && dir.args.iter().any(|a| a == "497")
}

fn is_npm_silent_include(pattern: &str) -> bool {
    matches!(
        pattern,
        "conf.d/include/proxy.conf"
            | "conf.d/include/force-ssl.conf"
            | "conf.d/include/letsencrypt-acme-challenge.conf"
            | "conf.d/include/ssl-ciphers.conf"
            | "conf.d/include/assets.conf"
            | "conf.d/include/block-exploits.conf"
            | "conf.d/include/ip_ranges.conf"
    )
}

fn convert_server(
    server: &ServerBlock,
    is_tls: bool,
    default_listen: bool,
    upstreams: &HashMap<&str, &UpstreamBlock>,
    known_certs: &[String],
    opts: &ConvertOptions,
) -> (SitePlan, Option<SiteDraft>) {
    let mut warnings = server.warnings.clone();
    let mut ignored: Vec<String> = Vec::new();
    let mut cert_files: Vec<String> = Vec::new();

    // 1. Collect `set $var val;` mappings for variable substitution (used by
    //    both generic nginx and NPM-generated configs).
    let mut vars: HashMap<String, String> = HashMap::new();
    for dir in &server.directives {
        if dir.name == "set"
            && let [var, val, ..] = dir.args.as_slice()
            && let Some(key) = var.strip_prefix('$')
        {
            vars.insert(key.to_owned(), val.clone());
        }
    }

    // Detect NPM-specific includes & switches on this server block.
    for dir in &server.directives {
        if dir.name == "include"
            && let Some(inc) = dir.args.first()
        {
            if inc.contains("block-exploits") {
                warnings.push(
                    "NPM 'Block Common Exploits' detected: configure FerrumGate WAF for equivalent protection"
                        .to_owned(),
                );
            } else if inc.contains("assets.conf") {
                warnings.push(
                    "NPM 'Cache Assets' detected: configure FerrumGate response caching if needed"
                        .to_owned(),
                );
            }
        }
    }

    // 2. Domains & default-server handling.
    let mut is_default = default_listen;
    let mut domains = Vec::new();
    let mut seen_domains = HashSet::new();
    let mut had_only_regex_domains = false;

    for raw in &server.server_names {
        let name = raw.trim();
        if name.is_empty() || name == "_" || name == "\"\"" {
            is_default = true;
            continue;
        }
        if name.starts_with('~') {
            warnings.push(format!(
                "regex server_name '{name}' is not supported and was skipped"
            ));
            had_only_regex_domains = true;
            continue;
        }
        // Nginx leading dot shorthand `.example.com` matches both apex and subdomains.
        let expanded: Vec<String> = if let Some(apex) = name.strip_prefix('.') {
            vec![apex.to_owned(), format!("*.{apex}")]
        } else {
            vec![name.to_owned()]
        };
        for cand in expanded {
            let norm = cand.trim().trim_end_matches('.').to_ascii_lowercase();
            if norm.is_empty() {
                continue;
            }
            match normalize_pattern(&norm) {
                Ok(_) => {
                    if seen_domains.insert(norm.clone()) {
                        domains.push(norm);
                    }
                }
                Err(err) => {
                    warnings.push(format!("server_name '{cand}' skipped: {err}"));
                }
            }
        }
    }

    if domains.is_empty() {
        if is_default || !had_only_regex_domains {
            is_default = true;
            domains.push("*".to_owned());
        } else {
            return (
                SitePlan {
                    name: "(unnamed)".to_owned(),
                    domains: Vec::new(),
                    kind: SiteKind::Proxy,
                    summary: String::new(),
                    source: server.source_file.to_string(),
                    default: false,
                    skipped: Some("no valid non-regex server_name found".to_owned()),
                    warnings,
                    ignored,
                    cert_missing: Vec::new(),
                    cert_files,
                    locations: Vec::new(),
                },
                None,
            );
        }
    }

    let site_name = if domains[0] == "*" {
        "default".to_owned()
    } else {
        domains[0].clone()
    };

    // 3. Identify internal `auth_request` and `error_page 401` locations so
    //    they map onto ForwardAuth instead of becoming public path locations.
    let mut auth_request_path: Option<String> = None;
    let mut error_401_target: Option<String> = None;
    let mut auth_copy_headers: Vec<String> = Vec::new();
    let mut auth_set_vars: HashMap<String, String> = HashMap::new();

    for dir in &server.directives {
        collect_auth_request_hints(
            dir,
            &mut auth_request_path,
            &mut error_401_target,
            &mut auth_set_vars,
        );
    }
    for loc in &server.locations {
        if loc.path == "/" && loc.modifier.is_none() {
            for dir in &loc.directives {
                collect_auth_request_hints(
                    dir,
                    &mut auth_request_path,
                    &mut error_401_target,
                    &mut auth_set_vars,
                );
            }
        }
    }

    let mut internal_loc_indices: HashSet<usize> = HashSet::new();
    let mut forward_auth: Option<ForwardAuthSite> = None;

    if let Some(ref auth_path) = auth_request_path {
        let mut resolved_url = String::new();
        for (idx, loc) in server.locations.iter().enumerate() {
            if loc.path == *auth_path {
                internal_loc_indices.insert(idx);
                if let Some(pp) = loc.directives.iter().find(|d| d.name == "proxy_pass")
                    && let Some(raw_target) = pp.args.first()
                {
                    let Some(expanded) = substitute_vars(raw_target, &vars) else {
                        warnings.push("expanded auth_request target is too large".to_owned());
                        continue;
                    };
                    resolved_url = expanded;
                }
            }
        }
        let mut login_url = String::new();
        let mut login_from_location = false;
        if let Some(ref target_401) = error_401_target {
            if target_401.starts_with("http://") || target_401.starts_with("https://") {
                login_url = convert_redirect_vars(target_401);
            } else {
                // Look for named location `@error401` or path location `/login`.
                for (idx, loc) in server.locations.iter().enumerate() {
                    if loc.path == *target_401 {
                        internal_loc_indices.insert(idx);
                        for d in &loc.directives {
                            if d.name == "return"
                                && let Some(url) = d.args.get(1)
                            {
                                login_url = convert_redirect_vars(url);
                            }
                        }
                    }
                }
                if login_url.is_empty() && target_401.starts_with('/') {
                    login_url = target_401.clone();
                }
            }
        } else {
            login_from_location = true;
        }

        if resolved_url.is_empty() {
            warnings
                .push("auth_request has no matching internal location with proxy_pass".to_owned());
        } else {
            forward_auth = Some(ForwardAuthSite {
                url: resolved_url,
                login_url,
                login_from_location,
                copy_headers: Vec::new(),
            });
        }
    }

    // 4. Process server-level directives + root `location /` directives.
    let mut site = Site {
        name: site_name.clone(),
        enable: opts.enable,
        domains: domains.clone(),
        forwarded_headers: true,
        ..Site::default()
    };
    let mut extras = ImportedSiteExtras::default();
    let mut detected_kind: Option<SiteKind> = None;
    let mut root_loc_idx: Option<usize> = None;
    let mut saw_deny_all = false;

    for (idx, loc) in server.locations.iter().enumerate() {
        if loc.path == "/"
            && matches!(loc.modifier, None | Some(LocationModifier::PrefixKeepSlash))
            && !internal_loc_indices.contains(&idx)
        {
            root_loc_idx = Some(idx);
            break;
        }
    }

    let mut primary_directives: Vec<&Directive> = server.directives.iter().collect();
    if let Some(idx) = root_loc_idx {
        // Merge root-location `set` vars too.
        for dir in &server.locations[idx].directives {
            if dir.name == "set"
                && let [var, val, ..] = dir.args.as_slice()
                && let Some(key) = var.strip_prefix('$')
            {
                vars.insert(key.to_owned(), val.clone());
            }
        }
        primary_directives.extend(server.locations[idx].directives.iter());
    }

    let mut default_type = String::new();
    let mut saw_ssl_server_name = false;
    let mut saw_ssl_name_host = false;

    for dir in &primary_directives {
        match dir.name.as_str() {
            "ssl_certificate" => {
                if let Some(path) = dir.args.first()
                    && !cert_files.contains(path)
                {
                    cert_files.push(path.clone());
                }
            }
            "default_type" => {
                if let Some(ct) = dir.args.first() {
                    default_type = ct.clone();
                }
            }
            "proxy_pass" => {
                if let Some(raw_target) = dir.args.first() {
                    let Some(expanded) = substitute_vars(raw_target, &vars) else {
                        warnings.push("expanded proxy_pass target is too large".to_owned());
                        continue;
                    };
                    let resolved = resolve_proxy_target(&expanded, upstreams, &mut warnings);
                    if !resolved.targets.is_empty() {
                        site.targets = resolved.targets;
                        if !resolved.lb_policy.is_empty() {
                            site.lb_policy = resolved.lb_policy;
                        }
                        detected_kind = Some(SiteKind::Proxy);
                    }
                    if let Some(ref extra_path) = resolved.uri_path
                        && extra_path != "/"
                    {
                        warnings.push(
                            "root proxy_pass has a non-root path; verify path rewrite rules"
                                .to_owned(),
                        );
                    }
                }
            }
            "root" | "alias" => {
                if let Some(path) = dir.args.first() {
                    site.root = path.clone();
                    if detected_kind.is_none() {
                        detected_kind = Some(SiteKind::Static);
                    }
                }
            }
            "autoindex" => {
                if let Some(val) = dir.args.first() {
                    extras.autoindex = val.eq_ignore_ascii_case("on");
                }
            }
            "return" => {
                apply_return_directive(
                    &dir.args,
                    &default_type,
                    &mut site,
                    &mut detected_kind,
                    &mut warnings,
                );
            }
            "proxy_set_header" => {
                if let [header_name, header_val, ..] = dir.args.as_slice() {
                    apply_proxy_set_header(
                        header_name,
                        header_val,
                        &auth_set_vars,
                        &mut site,
                        &mut auth_copy_headers,
                        &mut warnings,
                    );
                }
            }
            "add_header" => {
                if let [header_name, header_val, ..] = dir.args.as_slice() {
                    let line = format!("{header_name}: {header_val}");
                    if parse_edit(&line).is_ok() {
                        site.response_headers.push(line);
                    } else {
                        warnings.push(format!("skipped invalid add_header '{header_name}'"));
                    }
                }
            }
            "proxy_ssl_verify" => {
                if let Some(v) = dir.args.first()
                    && v.eq_ignore_ascii_case("off")
                {
                    site.insecure_skip_verify = true;
                }
            }
            "proxy_ssl_server_name" => {
                if let Some(v) = dir.args.first()
                    && v.eq_ignore_ascii_case("on")
                {
                    saw_ssl_server_name = true;
                }
            }
            "proxy_ssl_name" => {
                if let Some(v) = dir.args.first()
                    && (v == "$host" || v == "$http_host" || v == "$ssl_server_name")
                {
                    saw_ssl_name_host = true;
                }
            }
            "proxy_connect_timeout" => {
                if let Some(v) = dir.args.first() {
                    let secs = parse_nginx_seconds(v);
                    if secs > 300 {
                        warnings.push(format!("proxy_connect_timeout {secs}s clamped to 300s"));
                        site.timeouts_connect_secs = 300;
                    } else {
                        site.timeouts_connect_secs = secs;
                    }
                }
            }
            "proxy_read_timeout" => {
                if let Some(v) = dir.args.first() {
                    let secs = parse_nginx_seconds(v);
                    if secs > 86_400 {
                        warnings.push(format!("proxy_read_timeout {secs}s clamped to 86400s"));
                        site.timeouts_response_secs = 86_400;
                    } else {
                        site.timeouts_response_secs = secs;
                    }
                }
            }
            "proxy_send_timeout" => {
                // WP-30 §3.3: reference value only; does not directly overwrite
                // visitor write timeout.
            }
            "rewrite" => {
                apply_rewrite_directive(&dir.args, &mut site, &mut warnings);
            }
            "client_max_body_size" => {
                if let Some(raw) = dir.args.first() {
                    match parse_nginx_size(raw) {
                        Some(sz) => {
                            extras.client_max_body_size = Some(sz);
                            if sz > 0 {
                                warnings.push(format!(
                                    "client_max_body_size '{raw}' ({sz} bytes) noted; verify body limit settings"
                                ));
                            }
                        }
                        None => {
                            warnings.push(format!("unrecognized client_max_body_size '{raw}'"));
                        }
                    }
                }
            }
            "allow" => {
                if let Some(net) = dir.args.first()
                    && !net.eq_ignore_ascii_case("all")
                {
                    site.access_allow.push(net.clone());
                }
            }
            "deny" => {
                if let Some(net) = dir.args.first() {
                    if net.eq_ignore_ascii_case("all") {
                        saw_deny_all = true;
                    } else {
                        site.access_deny.push(net.clone());
                    }
                }
            }
            "auth_basic" => {
                if let Some(realm) = dir.args.first()
                    && !realm.eq_ignore_ascii_case("off")
                {
                    site.basic_auth = true;
                }
            }
            "auth_basic_user_file" => {
                if let Some(path) = dir.args.first() {
                    warnings.push(format!(
                        "auth_basic_user_file '{path}' cannot be read from disk; add basic auth users manually"
                    ));
                }
            }
            "satisfy" => {
                if let Some(mode) = dir.args.first()
                    && mode.eq_ignore_ascii_case("any")
                {
                    warnings.push(
                        "satisfy any is not directly supported; review access control and authentication rules"
                            .to_owned(),
                    );
                }
            }
            "auth_request" | "auth_request_set" | "error_page" => {}
            "if" => {
                let cond = dir.args.join(" ");
                if cond.contains("$geoip") {
                    warnings.push(format!(
                        "GeoIP conditional 'if {cond}' needs manual GeoIP source-rule configuration"
                    ));
                } else {
                    push_unique(&mut ignored, format!("if {cond}"));
                }
            }
            other => {
                if !is_silent_directive(other) {
                    push_unique(&mut ignored, other.to_owned());
                }
            }
        }
    }

    if saw_ssl_server_name && saw_ssl_name_host {
        site.upstream_sni_from_host = true;
    }

    if saw_deny_all && site.access_allow.is_empty() {
        warnings.push("deny all without allow entries: review site access rules".to_owned());
    }

    if let Some(mut fa) = forward_auth {
        fa.copy_headers = auth_copy_headers;
        if site.basic_auth {
            warnings.push(
                "forward_auth and auth_basic are mutually exclusive; keeping forward_auth"
                    .to_owned(),
            );
            site.basic_auth = false;
        }
        site.forward_auth = Some(fa);
    }

    // 5. Process non-root `location` blocks -> `extras.locations`.
    for (idx, loc) in server.locations.iter().enumerate() {
        if Some(idx) == root_loc_idx || internal_loc_indices.contains(&idx) {
            continue;
        }
        if matches!(
            loc.modifier,
            Some(LocationModifier::Regex | LocationModifier::RegexCaseInsensitive)
        ) {
            warnings.push(format!(
                "regex location '{}' cannot be mapped automatically and was skipped",
                loc.path
            ));
            continue;
        }
        if let Some(imp_loc) = convert_location(loc, &vars, upstreams, &mut warnings, &mut ignored)
        {
            if detected_kind.is_none() {
                // Server only had path locations, no root proxy_pass: make it a proxy site.
                detected_kind = Some(SiteKind::Proxy);
                if site.targets.is_empty() && !imp_loc.targets.is_empty() {
                    site.targets = imp_loc.targets.clone();
                }
            }
            extras.locations.push(imp_loc);
        }
    }

    let Some(kind) = detected_kind else {
        return (
            SitePlan {
                name: site_name,
                domains,
                kind: SiteKind::Proxy,
                summary: String::new(),
                source: server.source_file.to_string(),
                default: is_default,
                skipped: Some("no proxy_pass, root/alias, or return directive found".to_owned()),
                warnings,
                ignored,
                cert_missing: Vec::new(),
                cert_files,
                locations: report_locations(&extras.locations),
            },
            None,
        );
    };

    site.site_type = kind.as_str().to_owned();

    // Validate TLS certificate coverage for HTTPS listeners.
    let mut cert_missing = Vec::new();
    if is_tls {
        for domain in &domains {
            if !cert_domains_cover(known_certs, domain) {
                cert_missing.push(domain.clone());
            }
        }
    }

    let summary = build_site_summary(kind, &site, &extras);
    let mut returns = server
        .directives
        .iter()
        .filter(|directive| directive.name == "return");
    let server_returns_close = returns.clone().any(|directive| {
        directive
            .args
            .first()
            .is_some_and(|code| code.parse::<u16>() == Ok(444))
    });
    let skipped = if server_returns_close || kind == SiteKind::Close {
        let exact_return = returns
            .next()
            .is_some_and(|directive| matches!(directive.args.as_slice(), [code] if code == "444"));
        let has_other_flow = server
            .directives
            .iter()
            .any(|directive| matches!(directive.name.as_str(), "if" | "rewrite" | "break"));
        (kind != SiteKind::Close
            || !exact_return
            || returns.next().is_some()
            || has_other_flow
            || !server.locations.is_empty())
        .then(|| "close requires a standalone server-level return 444".to_owned())
    } else {
        None
    };
    let accepted = skipped.is_none();
    let plan = SitePlan {
        name: site_name,
        domains,
        kind,
        summary,
        source: server.source_file.to_string(),
        default: is_default,
        skipped,
        warnings,
        ignored,
        cert_missing,
        cert_files,
        locations: report_locations(&extras.locations),
    };

    (
        plan,
        accepted.then_some(SiteDraft {
            site,
            extras,
            is_default,
        }),
    )
}

fn collect_auth_request_hints(
    dir: &Directive,
    auth_request_path: &mut Option<String>,
    error_401_target: &mut Option<String>,
    auth_set_vars: &mut HashMap<String, String>,
) {
    match dir.name.as_str() {
        "auth_request" => {
            if let Some(p) = dir.args.first()
                && !p.eq_ignore_ascii_case("off")
            {
                *auth_request_path = Some(p.clone());
            }
        }
        "error_page" => {
            if dir.args.iter().any(|a| a == "401")
                && let Some(last) = dir.args.last()
            {
                let target = last
                    .strip_prefix("=302")
                    .or_else(|| last.strip_prefix('='))
                    .unwrap_or(last)
                    .trim();
                if !target.is_empty() && target != "401" {
                    *error_401_target = Some(target.to_owned());
                }
            }
        }
        "auth_request_set" => {
            if let [var, source, ..] = dir.args.as_slice()
                && let Some(raw_hdr) = source.strip_prefix("$upstream_http_")
            {
                let header_name = raw_hdr.replace('_', "-");
                auth_set_vars.insert(var.clone(), header_name);
            }
        }
        _ => {}
    }
}

struct ResolvedProxyTarget {
    targets: Vec<String>,
    lb_policy: String,
    uri_path: Option<String>,
}

fn resolve_proxy_target(
    raw: &str,
    upstreams: &HashMap<&str, &UpstreamBlock>,
    warnings: &mut Vec<String>,
) -> ResolvedProxyTarget {
    let trimmed = raw.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else {
        warnings
            .push("unsupported proxy_pass target scheme; expected http:// or https://".to_owned());
        return ResolvedProxyTarget {
            targets: Vec::new(),
            lb_policy: String::new(),
            uri_path: None,
        };
    };

    let (authority, uri_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], Some(rest[idx..].to_owned())),
        None => (rest, None),
    };

    if authority.is_empty() || authority.contains('$') {
        warnings.push(
            "dynamic or unresolved proxy_pass target cannot be imported automatically".to_owned(),
        );
        return ResolvedProxyTarget {
            targets: Vec::new(),
            lb_policy: String::new(),
            uri_path,
        };
    }

    // Check if authority matches a defined `upstream <name>` block.
    if let Some(upstream) = upstreams.get(authority) {
        let mut targets = Vec::new();
        for srv in &upstream.servers {
            if srv.down {
                continue;
            }
            let addr = if srv.address.starts_with("http://") || srv.address.starts_with("https://")
            {
                srv.address.clone()
            } else {
                format!("{scheme}://{}", srv.address)
            };
            let mut line = addr;
            if let Some(w) = srv.weight
                && w != 1
            {
                line.push_str(&format!(" weight={w}"));
            }
            if srv.backup {
                line.push_str(" backup");
            }
            targets.push(line);
        }
        return ResolvedProxyTarget {
            targets,
            lb_policy: upstream.lb_policy.clone(),
            uri_path,
        };
    }

    ResolvedProxyTarget {
        targets: vec![format!("{scheme}://{authority}")],
        lb_policy: String::new(),
        uri_path,
    }
}

fn convert_location(
    loc: &LocationBlock,
    server_vars: &HashMap<String, String>,
    upstreams: &HashMap<&str, &UpstreamBlock>,
    warnings: &mut Vec<String>,
    ignored: &mut Vec<String>,
) -> Option<ImportedLocation> {
    let mut vars = server_vars.clone();
    for dir in &loc.directives {
        if dir.name == "set"
            && let [var, val, ..] = dir.args.as_slice()
            && let Some(key) = var.strip_prefix('$')
        {
            vars.insert(key.to_owned(), val.clone());
        }
    }

    let mut imp = ImportedLocation {
        prefix: loc.path.clone(),
        ..ImportedLocation::default()
    };
    let mut has_proxy_pass = false;

    for dir in &loc.directives {
        match dir.name.as_str() {
            "proxy_pass" => {
                if let Some(raw_target) = dir.args.first() {
                    let Some(expanded) = substitute_vars(raw_target, &vars) else {
                        warnings
                            .push("expanded location proxy_pass target is too large".to_owned());
                        continue;
                    };
                    let resolved = resolve_proxy_target(&expanded, upstreams, warnings);
                    if !resolved.targets.is_empty() {
                        has_proxy_pass = true;
                        imp.targets = resolved.targets;
                        imp.lb_policy = resolved.lb_policy;
                        // WP-30 §3.3 & §8: proxy_pass with URI vs without URI.
                        if let Some(ref uri_path) = resolved.uri_path {
                            let norm_loc = loc.path.trim_end_matches('/');
                            let norm_uri = uri_path.trim_end_matches('/');
                            if norm_uri.is_empty() {
                                // `location /api/ { proxy_pass http://b/; }` -> stripPrefix = true
                                imp.strip_prefix = true;
                            } else if norm_uri == norm_loc {
                                // `location /api/ { proxy_pass http://b/api/; }` -> keep prefix
                                imp.strip_prefix = false;
                            } else {
                                imp.strip_prefix = true;
                                warnings.push(format!(
                                    "location '{}' proxy_pass has a custom upstream path; enabled stripPrefix — verify rewrite",
                                    loc.path
                                ));
                            }
                        }
                    }
                }
            }
            "proxy_set_header" => {
                if let [k, v, ..] = dir.args.as_slice() {
                    if k.eq_ignore_ascii_case("host") {
                        if v == "$proxy_host" {
                            imp.use_target_host = true;
                        }
                    } else if is_builtin_proxy_header(k, v) {
                        // Built-in WebSocket / forwarded headers.
                    } else {
                        let line = if v.is_empty() {
                            format!("{k}:")
                        } else {
                            format!("{k}: {v}")
                        };
                        if parse_edit(&line).is_ok() {
                            imp.request_headers.push(line);
                        }
                    }
                }
            }
            "add_header" => {
                if let [k, v, ..] = dir.args.as_slice() {
                    let line = format!("{k}: {v}");
                    if parse_edit(&line).is_ok() {
                        imp.response_headers.push(line);
                    }
                }
            }
            "proxy_ssl_verify" => {
                if let Some(v) = dir.args.first()
                    && v.eq_ignore_ascii_case("off")
                {
                    imp.insecure_skip_verify = true;
                }
            }
            other => {
                if !is_silent_directive(other) {
                    push_unique(ignored, other.to_owned());
                }
            }
        }
    }

    has_proxy_pass.then_some(imp)
}

fn apply_return_directive(
    args: &[String],
    default_type: &str,
    site: &mut Site,
    detected_kind: &mut Option<SiteKind>,
    warnings: &mut Vec<String>,
) {
    let Some(code_str) = args.first() else {
        return;
    };
    let Ok(code) = code_str.parse::<u16>() else {
        warnings.push(format!("unrecognized return directive '{code_str}'"));
        return;
    };

    if code == 444 {
        *detected_kind = Some(SiteKind::Close);
        return;
    }

    if matches!(code, 301 | 302 | 307 | 308)
        && let Some(target) = args.get(1)
    {
        site.redirect_code = code;
        site.redirect_to = convert_redirect_vars(target);
        *detected_kind = Some(SiteKind::Redirect);
        return;
    }

    let body = args.get(1).cloned().unwrap_or_default();
    site.text_status_code = code;
    site.text_body = if body.is_empty() {
        format!("{code}")
    } else {
        body
    };
    if !default_type.is_empty() {
        site.text_content_type = default_type.to_owned();
    }
    *detected_kind = Some(SiteKind::Text);
}

fn apply_proxy_set_header(
    header_name: &str,
    header_val: &str,
    auth_set_vars: &HashMap<String, String>,
    site: &mut Site,
    auth_copy_headers: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    if header_name.eq_ignore_ascii_case("host") {
        if header_val == "$proxy_host" {
            site.use_target_host = true;
        }
        return;
    }
    if is_builtin_proxy_header(header_name, header_val) {
        return;
    }
    // Check if this header copies a variable set by `auth_request_set`.
    if let Some(upstream_hdr) = auth_set_vars.get(header_val) {
        push_unique(auth_copy_headers, upstream_hdr.clone());
        return;
    }
    let line = if header_val.is_empty() {
        format!("{header_name}:")
    } else {
        format!("{header_name}: {header_val}")
    };
    if parse_edit(&line).is_ok() {
        site.request_headers.push(line);
    } else {
        warnings.push(format!("skipped invalid proxy_set_header '{header_name}'"));
    }
}

fn apply_rewrite_directive(args: &[String], site: &mut Site, warnings: &mut Vec<String>) {
    let [pattern, replacement, rest @ ..] = args else {
        warnings.push("malformed rewrite directive".to_owned());
        return;
    };
    let flag = rest.first().map(String::as_str).unwrap_or("");
    let (redirect, code) = match flag {
        "permanent" => (true, 301u16),
        "redirect" => (true, 302u16),
        "" | "last" | "break" => (false, 0u16),
        other => {
            warnings.push(format!("unsupported rewrite flag '{other}'"));
            (false, 0u16)
        }
    };
    let to = if redirect {
        convert_redirect_vars(replacement)
    } else {
        replacement.clone()
    };
    let check_code = redirect.then_some(if code == 0 { 302 } else { code });
    if let Err(err) = Rewrite::compile(pattern, &to, check_code) {
        warnings.push(format!("rewrite skipped: {err}"));
        return;
    }
    site.rewrites.push(RewriteSite {
        pattern: pattern.clone(),
        to,
        redirect,
        code,
    });
}

fn is_builtin_proxy_header(name: &str, val: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    match lower.as_str() {
        "upgrade" | "connection" => {
            val.contains("$http_upgrade")
                || val.contains("$connection_upgrade")
                || val.eq_ignore_ascii_case("upgrade")
                || val.is_empty()
        }
        "x-real-ip" | "x-forwarded-for" | "x-forwarded-proto" | "x-forwarded-host"
        | "x-forwarded-port" | "x-forwarded-scheme" => true,
        _ => false,
    }
}

fn is_silent_directive(name: &str) -> bool {
    matches!(
        name,
        "set"
            | "include"
            | "listen"
            | "server_name"
            | "gzip"
            | "gzip_types"
            | "gzip_comp_level"
            | "gzip_min_length"
            | "gzip_vary"
            | "gzip_proxied"
            | "gzip_buffers"
            | "gzip_http_version"
            | "gzip_disable"
            | "sendfile"
            | "tcp_nopush"
            | "tcp_nodelay"
            | "keepalive_timeout"
            | "keepalive_requests"
            | "types_hash_max_size"
            | "server_tokens"
            | "log_format"
            | "access_log"
            | "error_log"
            | "proxy_buffering"
            | "proxy_request_buffering"
            | "proxy_buffers"
            | "proxy_buffer_size"
            | "proxy_busy_buffers_size"
            | "proxy_temp_file_write_size"
            | "proxy_max_temp_file_size"
            | "proxy_redirect"
            | "proxy_cache_bypass"
            | "proxy_http_version"
            | "proxy_headers_hash_max_size"
            | "proxy_headers_hash_bucket_size"
            | "proxy_ignore_client_abort"
            | "proxy_next_upstream"
            | "proxy_next_upstream_tries"
            | "ssl_protocols"
            | "ssl_ciphers"
            | "ssl_prefer_server_ciphers"
            | "ssl_session_cache"
            | "ssl_session_timeout"
            | "ssl_session_tickets"
            | "ssl_stapling"
            | "ssl_stapling_verify"
            | "ssl_dhparam"
            | "ssl_ecdh_curve"
            | "ssl_certificate_key"
            | "ssl_trusted_certificate"
            | "resolver"
            | "resolver_timeout"
            | "charset"
            | "index"
            | "types"
            | "default_type"
            | "http2"
            | "http3"
            | "quic_retry"
            | "internal"
            | "expires"
            | "etag"
            | "client_body_buffer_size"
            | "client_header_buffer_size"
            | "large_client_header_buffers"
            | "send_timeout"
            | "client_body_timeout"
            | "client_header_timeout"
    )
}

/// Substitutes `$var` and `${var}` placeholders from `vars` without looping
/// or expanding runtime nginx variables absent from `vars`.
fn substitute_vars(input: &str, vars: &HashMap<String, String>) -> Option<String> {
    if input.len() > MAX_PROXY_URL_BYTES {
        return None;
    }
    if vars.is_empty() || !input.contains('$') {
        return Some(input.to_owned());
    }
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut out = String::with_capacity(len);

    while i < len && out.len() <= MAX_PROXY_URL_BYTES {
        if bytes[i] == b'$' {
            if i + 1 < len && bytes[i + 1] == b'{' {
                if let Some(close) = input[i + 2..].find('}') {
                    let key = &input[i + 2..i + 2 + close];
                    if let Some(val) = vars.get(key) {
                        if val.len() > MAX_PROXY_URL_BYTES - out.len() {
                            return None;
                        }
                        out.push_str(val);
                    } else {
                        out.push_str(&input[i..i + 2 + close + 1]);
                    }
                    i += 2 + close + 1;
                    continue;
                }
            } else {
                let start = i + 1;
                let mut end = start;
                while end < len && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                    end += 1;
                }
                if end > start {
                    let key = &input[start..end];
                    if let Some(val) = vars.get(key) {
                        if val.len() > MAX_PROXY_URL_BYTES - out.len() {
                            return None;
                        }
                        out.push_str(val);
                    } else {
                        out.push_str(&input[i..end]);
                    }
                    i = end;
                    continue;
                }
            }
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }

    (out.len() <= MAX_PROXY_URL_BYTES).then_some(out)
}

/// Converts common nginx redirect variables (`$host`, `$server_name`,
/// `$request_uri`, `$uri`, `$is_args$args`, `$scheme`) to FerrumGate's
/// `web::site::redirect` template placeholder syntax (`{host}`, `{PATH}`,
/// `{Args}`).
fn convert_redirect_vars(target: &str) -> String {
    let mut out = target.trim().to_owned();
    if let Some(rest) = out
        .strip_prefix("${scheme}://")
        .or_else(|| out.strip_prefix("$scheme://"))
    {
        out = format!("https://{rest}");
    }
    out.replace("${host}", "{host}")
        .replace("$host", "{host}")
        .replace("$http_host", "{host}")
        .replace("$server_name", "{host}")
        .replace("${request_uri}", "{PATH}{Args}")
        .replace("$request_uri", "{PATH}{Args}")
        .replace("${is_args}${args}", "{Args}")
        .replace("$is_args$args", "{Args}")
        .replace("${uri}", "{PATH}")
        .replace("$uri", "{PATH}")
        .replace("${args}", "{args}")
        .replace("$args", "{args}")
}

pub(super) fn build_site_summary(
    kind: SiteKind,
    site: &Site,
    extras: &ImportedSiteExtras,
) -> String {
    match kind {
        SiteKind::Proxy => {
            let target = site
                .targets
                .first()
                .map_or_else(|| "(none)".to_owned(), |target| report_target(target));
            if extras.locations.is_empty() {
                format!("proxy -> {target}")
            } else {
                format!(
                    "proxy -> {target} (+{} location(s))",
                    extras.locations.len()
                )
            }
        }
        SiteKind::Redirect => {
            let code = if site.redirect_code == 0 {
                302
            } else {
                site.redirect_code
            };
            format!("redirect {code}")
        }
        SiteKind::Static => {
            if extras.autoindex {
                format!("static {} (autoindex)", site.root)
            } else {
                format!("static {}", site.root)
            }
        }
        SiteKind::Text => {
            let code = if site.text_status_code == 0 {
                200
            } else {
                site.text_status_code
            };
            format!("text {code}")
        }
        SiteKind::Close => "close (444)".to_owned(),
    }
}

pub(crate) fn report_locations(locations: &[ImportedLocation]) -> Vec<ImportedLocation> {
    locations
        .iter()
        .cloned()
        .map(|mut location| {
            for target in &mut location.targets {
                *target = report_target(target);
            }
            for edit in location
                .request_headers
                .iter_mut()
                .chain(&mut location.response_headers)
            {
                edit.truncate(edit.find(':').unwrap_or(edit.len()));
            }
            location
        })
        .collect()
}

fn report_target(target: &str) -> String {
    let Ok(target) = parse_target(target) else {
        return "(invalid target)".to_owned();
    };
    let mut visible = display_url(&target);
    if target.weight != 1 {
        visible.push_str(&format!(" weight={}", target.weight));
    }
    if target.backup {
        visible.push_str(" backup");
    }
    visible
}

fn push_unique(list: &mut Vec<String>, item: String) {
    if !list.contains(&item) {
        list.push(item);
    }
}

/// Helper used by NPM importer to apply an `advanced_config` nginx snippet
/// directly onto an existing [`Site`] and [`ImportedSiteExtras`].
pub(crate) fn merge_advanced_directives(
    snippet: &str,
    site: &mut Site,
    extras: &mut ImportedSiteExtras,
    warnings: &mut Vec<String>,
    ignored: &mut Vec<String>,
) -> Result<(), ImportError> {
    if snippet.trim().is_empty() {
        return Ok(());
    }
    let directives = parse_directives(snippet)?;
    let mut vars: HashMap<String, String> = HashMap::new();
    let empty_upstreams: HashMap<&str, &UpstreamBlock> = HashMap::new();
    let mut auth_set_vars: HashMap<String, String> = HashMap::new();
    let mut auth_copy_headers: Vec<String> = Vec::new();
    let mut saw_ssl_server_name = false;
    let mut saw_ssl_name_host = false;

    for dir in &directives {
        if dir.name == "set"
            && let [var, val, ..] = dir.args.as_slice()
            && let Some(key) = var.strip_prefix('$')
        {
            vars.insert(key.to_owned(), val.clone());
        }
        if dir.name == "auth_request_set"
            && let [var, source, ..] = dir.args.as_slice()
            && let Some(raw_hdr) = source.strip_prefix("$upstream_http_")
        {
            auth_set_vars.insert(var.clone(), raw_hdr.replace('_', "-"));
        }
    }

    for dir in directives {
        match dir.name.as_str() {
            "proxy_set_header" => {
                if let [k, v, ..] = dir.args.as_slice() {
                    apply_proxy_set_header(
                        k,
                        v,
                        &auth_set_vars,
                        site,
                        &mut auth_copy_headers,
                        warnings,
                    );
                }
            }
            "add_header" => {
                if let [k, v, ..] = dir.args.as_slice() {
                    let line = format!("{k}: {v}");
                    if parse_edit(&line).is_ok() {
                        site.response_headers.push(line);
                    } else {
                        warnings.push(format!("skipped invalid add_header '{k}: {v}'"));
                    }
                }
            }
            "rewrite" => apply_rewrite_directive(&dir.args, site, warnings),
            "proxy_read_timeout" => {
                if let Some(v) = dir.args.first() {
                    site.timeouts_response_secs = parse_nginx_seconds(v).min(86_400);
                }
            }
            "proxy_connect_timeout" => {
                if let Some(v) = dir.args.first() {
                    site.timeouts_connect_secs = parse_nginx_seconds(v).min(300);
                }
            }
            "proxy_ssl_verify" => {
                if let Some(v) = dir.args.first()
                    && v.eq_ignore_ascii_case("off")
                {
                    site.insecure_skip_verify = true;
                }
            }
            "proxy_ssl_server_name" => {
                if let Some(v) = dir.args.first()
                    && v.eq_ignore_ascii_case("on")
                {
                    saw_ssl_server_name = true;
                }
            }
            "proxy_ssl_name" => {
                if let Some(v) = dir.args.first()
                    && (v == "$host" || v == "$http_host")
                {
                    saw_ssl_name_host = true;
                }
            }
            "client_max_body_size" => {
                if let Some(raw) = dir.args.first()
                    && let Some(sz) = parse_nginx_size(raw)
                {
                    extras.client_max_body_size = Some(sz);
                }
            }
            "allow" => {
                if let Some(net) = dir.args.first()
                    && !net.eq_ignore_ascii_case("all")
                {
                    site.access_allow.push(net.clone());
                }
            }
            "deny" => {
                if let Some(net) = dir.args.first()
                    && !net.eq_ignore_ascii_case("all")
                {
                    site.access_deny.push(net.clone());
                }
            }
            "auth_basic" => {
                if let Some(realm) = dir.args.first()
                    && !realm.eq_ignore_ascii_case("off")
                {
                    site.basic_auth = true;
                }
            }
            "location" => {
                let mut dummy_inc = Vec::new();
                if let Some(loc) = parse_location_block(dir, &mut dummy_inc)
                    && let Some(imp_loc) =
                        convert_location(&loc, &vars, &empty_upstreams, warnings, ignored)
                {
                    extras.locations.push(imp_loc);
                }
            }
            other => {
                if !is_silent_directive(other) {
                    push_unique(ignored, other.to_owned());
                }
            }
        }
    }

    if saw_ssl_server_name && saw_ssl_name_host {
        site.upstream_sni_from_host = true;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nginx_bundle_rejects_duplicate_normalized_names_and_oversized_input() {
        let files = BTreeMap::from([
            ("nginx.conf".to_owned(), "server { return 200; }".to_owned()),
            (
                "./nginx.conf".to_owned(),
                "server { return 302; }".to_owned(),
            ),
        ]);
        assert!(matches!(
            parse_nginx_bundle("nginx.conf", &files, MAX_HTTP_IMPORT_BYTES),
            Err(ImportError::InvalidInput(reason)) if reason.contains("duplicate normalized")
        ));
        assert!(matches!(
            parse_nginx_bundle("nginx.conf", &files, 32),
            Err(ImportError::TooLarge { limit: 32, .. })
        ));

        let too_many_files = (0..MAX_INCLUDE_FILES + 2)
            .map(|i| (format!("{i}.conf"), String::new()))
            .collect();
        assert!(matches!(
            parse_nginx_bundle("0.conf", &too_many_files, MAX_HTTP_IMPORT_BYTES),
            Err(ImportError::InvalidInput(reason)) if reason.contains("file count")
        ));
    }

    #[test]
    fn lexer_handles_comments_quotes_and_vars() {
        let cfg = r#"
            # leading comment
            server {
                listen 80;
                server_name example.com "quoted.test" 'single.test';
                set $backend "10.0.0.1";
                proxy_pass http://${backend}:8080;
                return 200 "hello \"world\""; # trailing comment
            }
        "#;
        let parsed = parse_nginx(cfg).expect("parse");
        assert_eq!(parsed.servers.len(), 1);
        let srv = &parsed.servers[0];
        assert_eq!(
            srv.server_names,
            vec!["example.com", "quoted.test", "single.test"]
        );
        let pp = srv
            .directives
            .iter()
            .find(|d| d.name == "proxy_pass")
            .expect("proxy_pass");
        assert_eq!(pp.args, vec!["http://${backend}:8080"]);
        let ret = srv
            .directives
            .iter()
            .find(|d| d.name == "return")
            .expect("return");
        assert_eq!(ret.args, vec!["200", "hello \"world\""]);
    }

    #[test]
    fn parser_reports_file_and_line_on_error() {
        let cfg = "# configuration file /etc/nginx/conf.d/bad.conf:\nserver {\n    listen 80\n}\n";
        let err = parse_nginx(cfg).expect_err("must fail");
        match err {
            ImportError::Parse(pe) => {
                assert_eq!(pe.file, "/etc/nginx/conf.d/bad.conf");
                assert_eq!(pe.line, 3);
            }
            other => panic!("expected ParseError, got {other:?}"),
        }
    }

    #[test]
    fn parser_rejects_excessive_nesting_and_stays_linear() {
        // Adversarial deep nesting > MAX_NESTING_DEPTH
        let mut deep = String::new();
        for _ in 0..64 {
            deep.push_str("a { ");
        }
        for _ in 0..64 {
            deep.push_str("} ");
        }
        let err = parse_nginx(&deep).expect_err("must reject deep nesting");
        assert!(err.to_string().contains("depth"), "{err}");

        // Large linear input finishes quickly without backtracking.
        let mut big = String::with_capacity(200_000);
        big.push_str("http {\n");
        for i in 0..1000 {
            big.push_str(&format!(
                "server {{ listen 80; server_name s{i}.example.com; proxy_pass http://127.0.0.1:8080; }}\n"
            ));
        }
        big.push_str("}\n");
        let parsed = parse_nginx(&big).expect("linear parse");
        assert_eq!(parsed.servers.len(), 1000);
    }

    #[test]
    fn time_values_round_up_to_seconds() {
        assert_eq!(parse_nginx_seconds("500ms"), 1);
        assert_eq!(parse_nginx_seconds("1ms"), 1);
        assert_eq!(parse_nginx_seconds("1000ms"), 1);
        assert_eq!(parse_nginx_seconds("1500ms"), 2);
        assert_eq!(parse_nginx_seconds("60"), 60);
        assert_eq!(parse_nginx_seconds("30s"), 30);
        assert_eq!(parse_nginx_seconds("5m"), 300);
        assert_eq!(parse_nginx_seconds("1h"), 3600);
        assert_eq!(parse_nginx_seconds("1m30s"), 90);
        assert_eq!(parse_nginx_seconds("1m 30s"), 90);
        assert_eq!(parse_nginx_seconds("0"), 0);
        assert_eq!(parse_nginx_seconds("0s"), 0);
        assert_eq!(parse_nginx_seconds("bogus"), 0);
    }

    #[test]
    fn import_over_4mib_rejected() {
        let huge = " ".repeat(MAX_IMPORT_BYTES + 1);
        let err = parse_nginx(&huge).expect_err("must reject >4MiB");
        assert!(matches!(err, ImportError::TooLarge { .. }));
    }

    #[test]
    fn proxy_variable_substitution_stays_bounded() {
        let authority = "a".repeat(MAX_PROXY_URL_BYTES / 2);
        let vars = HashMap::from([("backend".to_owned(), authority)]);
        assert!(substitute_vars("http://$backend$backend", &vars).is_none());
        assert!(substitute_vars("http://${backend}", &vars).is_some());
    }

    #[test]
    fn conversion_rejects_oversized_expansion() {
        let config = format!(
            "upstream pool {{ {} }} {}",
            "server backend.test:8080;".repeat(1000),
            "server { proxy_pass http://pool; }".repeat(500)
        );
        let parsed = parse_nginx(&config).unwrap();
        let result = convert_nginx(&parsed, &[], &[], &ConvertOptions::default());
        assert!(matches!(result, Err(ImportError::InvalidInput(_))));
    }

    #[test]
    fn report_locations_omit_credentials_and_header_values() {
        let location = ImportedLocation {
            prefix: "/api".to_owned(),
            targets: vec![
                "http://fixture:placeholder@backend.test:8080 weight=2 backup".to_owned(),
            ],
            request_headers: vec!["Authorization: Bearer placeholder".to_owned()],
            ..ImportedLocation::default()
        };
        let report = report_locations(&[location]);
        assert_eq!(
            report[0].targets,
            ["http://backend.test:8080 weight=2 backup"]
        );
        assert_eq!(report[0].request_headers, ["Authorization"]);
    }
}
