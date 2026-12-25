use crate::error::BaoError;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

/// Parses a `.env` or `.env.example` file into an ordered map of key -> zeroized value.
/// Comments, blank lines, and optional `export ` prefixes are handled cleanly.
pub fn parse_dotenv_file(path: &Path) -> Result<BTreeMap<String, Zeroizing<String>>, BaoError> {
    let raw = Zeroizing::new(
        fs::read_to_string(path).map_err(|source| BaoError::EnvFileRead {
            path: path.to_path_buf(),
            source,
        })?,
    );
    Ok(parse_dotenv_str(&raw))
}

pub fn parse_dotenv_str(raw: &str) -> BTreeMap<String, Zeroizing<String>> {
    let mut out = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(trimmed);
        let Some((key_raw, val_raw)) = body.split_once('=') else {
            continue;
        };
        let key = key_raw.trim();
        if key.is_empty() {
            continue;
        }
        let val = parse_env_value(val_raw.trim());
        out.insert(key.to_string(), val);
    }
    out
}

pub fn parse_env_value(s: &str) -> Zeroizing<String> {
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return Zeroizing::new(s[1..s.len() - 1].to_string());
    }
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        return Zeroizing::new(out);
    }
    Zeroizing::new(s.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecretDiff {
    /// Keys present in the local file but missing in OpenBao.
    pub added: Vec<String>,
    /// Keys present in OpenBao but absent from the local file.
    pub removed: Vec<String>,
    /// Keys present in both whose values differ (empty when `keys_only` is true).
    pub changed: Vec<String>,
    /// Keys present in both that match (or simply exist when `keys_only` is true).
    pub unchanged: Vec<String>,
}

impl SecretDiff {
    pub fn has_missing_in_remote(&self) -> bool {
        !self.added.is_empty()
    }

    pub fn has_drift(&self) -> bool {
        !self.added.is_empty() || !self.changed.is_empty()
    }

    pub fn has_any_change(&self, prune: bool) -> bool {
        !self.added.is_empty() || !self.changed.is_empty() || (prune && !self.removed.is_empty())
    }
}

/// Computes a key-only diff between a local dotenv map and remote OpenBao map.
/// Never stores or exposes secret values.
pub fn compute_diff(
    local: &BTreeMap<String, Zeroizing<String>>,
    remote: &BTreeMap<String, Zeroizing<String>>,
    skip: &BTreeSet<String>,
    keys_only: bool,
) -> SecretDiff {
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    let mut unchanged = Vec::new();

    for (k, lv) in local {
        if skip.contains(k) {
            continue;
        }
        match remote.get(k) {
            None => added.push(k.clone()),
            Some(rv) => {
                if keys_only || lv.as_str() == rv.as_str() {
                    unchanged.push(k.clone());
                } else {
                    changed.push(k.clone());
                }
            }
        }
    }

    for k in remote.keys() {
        if skip.contains(k) {
            continue;
        }
        if !local.contains_key(k) {
            removed.push(k.clone());
        }
    }

    SecretDiff {
        added,
        removed,
        changed,
        unchanged,
    }
}

pub fn parse_skip_list(raw: &[String]) -> BTreeSet<String> {
    raw.iter()
        .flat_map(|item| item.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dotenv_comments_exports_and_quotes() {
        let content = "\
# comment
BLANK=
export FOO=\"bar\\nbaz\"
SINGLE='a$b=c'
PLAIN=hello
";
        let map = parse_dotenv_str(content);
        assert_eq!(map.len(), 4);
        assert_eq!(map["BLANK"].as_str(), "");
        assert_eq!(map["FOO"].as_str(), "bar\nbaz");
        assert_eq!(map["SINGLE"].as_str(), "a$b=c");
        assert_eq!(map["PLAIN"].as_str(), "hello");
    }

    #[test]
    fn computes_diff_with_skip_and_keys_only() {
        let local = parse_dotenv_str("A=1\nB=2\nC=new\nSKIP_ME=x\n");
        let remote = parse_dotenv_str("A=1\nC=old\nD=4\nSKIP_ME=y\n");
        let skip = parse_skip_list(&["SKIP_ME".to_string()]);

        let full = compute_diff(&local, &remote, &skip, false);
        assert_eq!(full.added, vec!["B"]);
        assert_eq!(full.changed, vec!["C"]);
        assert_eq!(full.removed, vec!["D"]);
        assert_eq!(full.unchanged, vec!["A"]);
        assert!(full.has_drift());

        let ko = compute_diff(&local, &remote, &skip, true);
        assert_eq!(ko.added, vec!["B"]);
        assert!(ko.changed.is_empty());
        assert_eq!(ko.removed, vec!["D"]);
        assert_eq!(ko.unchanged, vec!["A", "C"]);
    }
}
