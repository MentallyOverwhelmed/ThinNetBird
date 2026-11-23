//! Opt-in diagnostics selected by the environment.
//!
//! The categories are named `TNB_DEBUG_<CATEGORY>` (`TNB_DEBUG_ICE`,
//! `TNB_DEBUG_STUN`, ...). The environment is read **once**, the first time a
//! category is asked for, and kept in a set: a check on the data path (per
//! tick, or per forwarded packet) is then a hash lookup that neither allocates
//! nor scans the process environment again.

use std::collections::HashSet;
use std::sync::OnceLock;

/// The categories that were requested in the environment, read once.
static REQUESTED: OnceLock<HashSet<String>> = OnceLock::new();

/// Whether the diagnostics of `category` are on.
///
/// `on("ICE")` is on when the process was started with `TNB_DEBUG_ICE` set to
/// any value.
pub fn on(category: &str) -> bool {
    REQUESTED
        .get_or_init(|| {
            std::env::vars_os()
                .filter_map(|(name, _)| {
                    name.to_str()
                        .and_then(|name| name.strip_prefix("TNB_DEBUG_"))
                        .map(str::to_string)
                })
                .collect()
        })
        .contains(category)
}
