//! The route selector of the client (`routeselector.RouteSelector`).
//!
//! NetBird distinguishes the routes that are *available* from the ones the
//! user *selected*: every route is selected by default, and only an explicit
//! deselection blocks it. This is the state that backs
//! `thinnetbird networks list|select|deselect`, and it is persisted in a file
//! of its own so the command (another process) and the client agree on it.
//!
//! The semantics mirror the official `client/internal/routeselector` exactly:
//! a replace selection wipes the previous one and marks every other route as
//! deselected, an empty request fails before mutating, `all` clears
//! everything, the exit nodes are mutually exclusive, and a v4/v6 exit pair
//! is a single toggle (`SyncPairedSelection`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The state of the route selector.
///
/// `selected` and `deselected` are the explicit choices of the user;
/// `deselect_all` is the global switch of `deselect all`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RouteSelector {
    selected: BTreeSet<String>,
    deselected: BTreeSet<String>,
    deselect_all: bool,
}

/// Path of the file where the selector is persisted, next to the state file.
pub fn path(state_path: &Path) -> PathBuf {
    let dir = state_path.parent().unwrap_or(Path::new("."));
    dir.join("routeselector.state.json")
}

impl RouteSelector {
    /// An empty selector: every route is selected by default.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the user asked for every route to be off.
    pub fn is_deselect_all(&self) -> bool {
        self.deselect_all
    }

    /// Whether a route is selected (`isSelectedLocked` of the official).
    pub fn is_selected(&self, id: &str) -> bool {
        !self.deselect_all && !self.deselected.contains(id)
    }

    /// Whether a route is deselected (`isDeselectedLocked`).
    pub fn is_deselected(&self, id: &str) -> bool {
        self.deselect_all || self.deselected.contains(id)
    }

    /// Whether the user made an explicit choice for a route.
    pub fn has_user_selection(&self, id: &str) -> bool {
        self.selected.contains(id) || self.deselected.contains(id)
    }

    /// Selects the routes, replacing the previous selection unless `append`.
    ///
    /// Returns the identifiers that are not available. Like the official, a
    /// replace selection of only unavailable routes is refused before it
    /// mutates anything; a partial failure still applies the valid part.
    pub fn select_routes(&mut self, ids: &[String], append: bool, all: &[String]) -> Vec<String> {
        let mut unavailable: Vec<String> = Vec::new();
        let mut available: Vec<String> = Vec::new();
        for r in ids {
            if !all.iter().any(|a| a == r) {
                unavailable.push(r.clone());
            } else {
                available.push(r.clone());
            }
        }
        if available.is_empty() && !unavailable.is_empty() {
            return unavailable;
        }

        if !append || self.deselect_all {
            self.deselected.clear();
            self.selected.clear();
            for r in all {
                self.deselected.insert(r.clone());
            }
        }
        for r in &available {
            self.deselected.remove(r);
            self.selected.insert(r.clone());
        }
        self.deselect_all = false;
        unavailable
    }

    /// Selects every route and clears the explicit choices.
    pub fn select_all(&mut self) {
        self.deselect_all = false;
        self.selected.clear();
        self.deselected.clear();
    }

    /// Deselects the given routes.
    pub fn deselect_routes(&mut self, ids: &[String], all: &[String]) -> Vec<String> {
        if self.deselect_all {
            return Vec::new();
        }
        let mut unavailable: Vec<String> = Vec::new();
        for r in ids {
            if !all.iter().any(|a| a == r) {
                unavailable.push(r.clone());
                continue;
            }
            self.deselected.insert(r.clone());
            self.selected.remove(r);
        }
        unavailable
    }

    /// Deselects every route.
    pub fn deselect_all_routes(&mut self) {
        self.deselect_all = true;
        self.selected.clear();
        self.deselected.clear();
    }

    /// Makes `preferred` the only selected exit node
    /// (`SetExclusiveExitNode`). A global deselect-all is left untouched.
    pub fn set_exclusive_exit_node(&mut self, preferred: &str, exit_ids: &[String]) {
        if self.deselect_all {
            return;
        }
        for id in exit_ids {
            if id == preferred {
                continue;
            }
            self.deselected.insert(id.clone());
            self.selected.remove(id);
        }
        if !preferred.is_empty() {
            self.deselected.remove(preferred);
            self.selected.insert(preferred.to_string());
        }
    }

    /// Forces the paired v6 entry's selection to match its v4 base
    /// (`SyncPairedSelection`): the pair is a single toggle.
    pub fn sync_paired_selection(&mut self, base: &str, paired: &str) {
        if self.deselect_all {
            return;
        }
        let base_selected = self.selected.contains(base);
        let base_deselected = self.deselected.contains(base);
        self.selected.remove(paired);
        self.deselected.remove(paired);
        if base_selected {
            self.selected.insert(paired.to_string());
        } else if base_deselected {
            self.deselected.insert(paired.to_string());
        }
    }

    /// Reads the selector from a file. A missing or corrupt file is an empty
    /// selector.
    pub fn load(path: &Path) -> Self {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::from_json(&text),
            Err(_) => Self::new(),
        }
    }

    /// Writes the selector to a file, creating the directory if needed.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, self.to_json())
    }

    /// The JSON of the official `RouteSelector.MarshalJSON`.
    pub fn to_json(&self) -> String {
        let mut out = String::from("{\"selected_routes\":{");
        join_keys(&mut out, &self.selected);
        out.push_str("},\"deselected_routes\":{");
        join_keys(&mut out, &self.deselected);
        out.push_str("},\"deselect_all\":");
        out.push_str(if self.deselect_all { "true" } else { "false" });
        out.push('}');
        out
    }

    /// Parses the JSON written by `to_json` (and, best effort, the official
    /// format). Unknown fields are skipped, a null or empty document is an
    /// empty selector.
    pub fn from_json(text: &str) -> Self {
        let b = text.as_bytes();
        let mut i = 0usize;
        let mut rs = Self::new();
        while i < b.len() && b[i] != b'{' {
            i += 1;
        }
        if i >= b.len() {
            return rs;
        }
        i += 1;
        loop {
            skip_ws(b, &mut i);
            if i >= b.len() || b[i] == b'}' {
                break;
            }
            if b[i] == b',' {
                i += 1;
                continue;
            }
            let key = match read_string(b, &mut i) {
                Some(k) => k,
                None => break,
            };
            skip_ws(b, &mut i);
            if i >= b.len() || b[i] != b':' {
                break;
            }
            i += 1;
            skip_ws(b, &mut i);
            match key.as_str() {
                "deselect_all" => rs.deselect_all = read_bool(b, &mut i).unwrap_or(false),
                "selected_routes" => rs.selected = read_string_set(b, &mut i),
                "deselected_routes" => rs.deselected = read_string_set(b, &mut i),
                _ => skip_value(b, &mut i),
            }
        }
        rs
    }
}

fn join_keys(out: &mut String, set: &BTreeSet<String>) {
    let mut first = true;
    for k in set {
        if !first {
            out.push(',');
        }
        first = false;
        out.push('"');
        for c in k.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                _ => out.push(c),
            }
        }
        out.push_str("\":{}");
    }
}

fn skip_ws(b: &[u8], i: &mut usize) {
    while *i < b.len() && b[*i].is_ascii_whitespace() {
        *i += 1;
    }
}

fn read_bool(b: &[u8], i: &mut usize) -> Option<bool> {
    skip_ws(b, i);
    if b.get(*i..).map(|r| r.starts_with(b"true")).unwrap_or(false) {
        *i += 4;
        Some(true)
    } else if b.get(*i..).map(|r| r.starts_with(b"false")).unwrap_or(false) {
        *i += 5;
        Some(false)
    } else {
        None
    }
}

fn read_string(b: &[u8], i: &mut usize) -> Option<String> {
    skip_ws(b, i);
    if *i >= b.len() || b[*i] != b'"' {
        return None;
    }
    *i += 1;
    let mut out = String::new();
    while *i < b.len() {
        match b[*i] {
            b'"' => {
                *i += 1;
                return Some(out);
            }
            b'\\' => {
                *i += 1;
                if *i >= b.len() {
                    break;
                }
                let e = b[*i];
                *i += 1;
                match e {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b't' => out.push('\t'),
                    b'r' => out.push('\r'),
                    b'u' => {
                        let mut v = 0u32;
                        for _ in 0..4 {
                            if *i >= b.len() {
                                break;
                            }
                            v = v * 16 + (b[*i] as char).to_digit(16).unwrap_or(0);
                            *i += 1;
                        }
                        out.push(char::from_u32(v).unwrap_or('\u{fffd}'));
                    }
                    other => out.push(other as char),
                }
            }
            c => {
                out.push(c as char);
                *i += 1;
            }
        }
    }
    Some(out)
}

fn read_string_set(b: &[u8], i: &mut usize) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    skip_ws(b, i);
    if *i >= b.len() || b[*i] != b'{' {
        skip_value(b, i);
        return set;
    }
    *i += 1;
    loop {
        skip_ws(b, i);
        if *i >= b.len() || b[*i] == b'}' {
            if *i < b.len() {
                *i += 1;
            }
            break;
        }
        if b[*i] == b',' {
            *i += 1;
            continue;
        }
        match read_string(b, i) {
            Some(k) => {
                set.insert(k);
                skip_ws(b, i);
                if *i < b.len() && b[*i] == b':' {
                    *i += 1;
                }
                skip_value(b, i);
            }
            None => break,
        }
    }
    set
}

fn skip_value(b: &[u8], i: &mut usize) {
    skip_ws(b, i);
    if *i >= b.len() {
        return;
    }
    match b[*i] {
        b'"' => {
            let _ = read_string(b, i);
        }
        open @ (b'{' | b'[') => {
            let close = if open == b'{' { b'}' } else { b']' };
            let mut depth = 0i32;
            while *i < b.len() {
                match b[*i] {
                    b'"' => {
                        let _ = read_string(b, i);
                    }
                    x if x == open => {
                        depth += 1;
                        *i += 1;
                    }
                    x if x == close => {
                        depth -= 1;
                        *i += 1;
                        if depth == 0 {
                            return;
                        }
                    }
                    _ => *i += 1,
                }
            }
        }
        _ => {
            while *i < b.len() && b[*i] != b',' && b[*i] != b'}' && b[*i] != b']' {
                *i += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn json_round_trip() {
        let mut s = RouteSelector::new();
        s.select_routes(&ids(&["a", "b"]), false, &ids(&["a", "b", "c"]));
        s.sync_paired_selection("a", "a-v6");
        let text = s.to_json();
        let back = RouteSelector::from_json(&text);
        assert_eq!(s, back);
        assert!(back.is_selected("a"));
        assert!(back.is_selected("a-v6"));
        assert!(!back.is_selected("c"));
        // The official shape.
        assert!(text.contains("\"selected_routes\":{\"a\":{},\"a-v6\":{},\"b\":{}}"));
        assert!(text.contains("\"deselected_routes\":{\"c\":{}}"));
        assert!(text.contains("\"deselect_all\":false"));
    }

    #[test]
    fn empty_and_null_are_empty() {
        assert_eq!(RouteSelector::from_json(""), RouteSelector::new());
        assert_eq!(RouteSelector::from_json("null"), RouteSelector::new());
        assert_eq!(RouteSelector::from_json("{}"), RouteSelector::new());
    }

    #[test]
    fn replace_only_unavailable_is_refused() {
        let mut s = RouteSelector::new();
        s.select_routes(&ids(&["a"]), true, &ids(&["a", "b"]));
        let bad = s.select_routes(&ids(&["zz"]), false, &ids(&["a", "b"]));
        assert_eq!(bad, ids(&["zz"]));
        // Nothing was wiped.
        assert_eq!(s.selected, ["a".to_string()].into_iter().collect());
        assert!(s.deselected.is_empty());
    }

    #[test]
    fn replace_wipes_and_selects() {
        let mut s = RouteSelector::new();
        s.select_routes(&ids(&["a"]), true, &ids(&["a", "b", "c"]));
        s.select_routes(&ids(&["b"]), false, &ids(&["a", "b", "c"]));
        assert!(s.is_selected("b"));
        assert!(s.is_deselected("a"));
        assert!(s.is_deselected("c"));
    }

    #[test]
    fn deselect_all_blocks_everything() {
        let mut s = RouteSelector::new();
        s.deselect_all_routes();
        assert!(s.is_deselect_all());
        assert!(s.is_deselected("anything"));
        assert!(!s.is_selected("anything"));
        // A deselect request while deselect-all is a no-op.
        s.deselect_routes(&ids(&["a"]), &ids(&["a"]));
        assert!(s.selected.is_empty());
    }

    #[test]
    fn exclusive_exit_node_keeps_one() {
        let mut s = RouteSelector::new();
        s.set_exclusive_exit_node("exitB", &ids(&["exitA", "exitB", "exitC"]));
        assert!(s.is_selected("exitB"));
        assert!(s.is_deselected("exitA"));
        assert!(s.is_deselected("exitC"));
        // A user (non-exit) selection survives.
        let mut s = RouteSelector::new();
        s.select_routes(&ids(&["lan"]), true, &ids(&["lan", "exitA", "exitB"]));
        s.set_exclusive_exit_node("exitB", &ids(&["exitA", "exitB"]));
        assert!(s.is_selected("lan"));
        assert!(s.is_selected("exitB"));
        assert!(s.is_deselected("exitA"));
    }

    #[test]
    fn paired_selection_follows_base() {
        let mut s = RouteSelector::new();
        s.select_routes(&ids(&["exit1"]), false, &ids(&["exit1", "exit1-v6", "lan"]));
        s.sync_paired_selection("exit1", "exit1-v6");
        assert!(s.is_selected("exit1-v6"));
        // Deselecting the base follows too.
        s.deselect_routes(&ids(&["exit1"]), &ids(&["exit1", "exit1-v6", "lan"]));
        s.sync_paired_selection("exit1", "exit1-v6");
        assert!(s.is_deselected("exit1-v6"));
        // No base state: the pair is cleared, back to default-on.
        let mut fresh = RouteSelector::new();
        fresh.sync_paired_selection("lan", "lan-v6");
        assert!(!fresh.has_user_selection("lan-v6"));
    }

    #[test]
    fn sync_does_nothing_under_deselect_all() {
        let mut s = RouteSelector::new();
        s.deselect_all_routes();
        s.sync_paired_selection("exit1", "exit1-v6");
        assert!(s.selected.is_empty());
        assert!(s.deselected.is_empty());
    }
}
