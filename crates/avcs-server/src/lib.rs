//! A self-hostable, multi-repo server for the avcs protocol.
//!
//! Objects, logs and signatures are the business of `avcs-store`; this crate adds repositories,
//! who may do what, limits, and HTTP.
//!
//! - [`config`]: settings from the environment
//! - [`auth`]: the `AVCS-Sig` credential of a request
//! - [`members`]: who is a member, by memberships that a configured root key signed
//! - [`repo`]: one repository, as plain functions from request to [`Answer`](answer::Answer)
//! - `errors`: what the log says of errors that come up again and again
//! - `fold`: the state of a view, and what is kept of it
//! - `finalize`, `integrate`: what becomes the protected head of a view
//! - [`repos`]: all repositories under the data directory, and how they are opened
//! - [`upkeep`]: packing, and what a revocation leaves behind
//! - `usage`: how much each member takes up
//! - `refs`: for which names there is a ref
//! - [`places`], [`weight`], [`connection`]: what keeps one client from using up the server
//! - [`http`]: the axum binding

pub mod answer;
pub mod auth;
pub mod config;
pub mod connection;
mod errors;
mod finalize;
mod fold;
pub mod http;
mod integrate;
pub mod limits;
pub mod line;
pub mod members;
pub mod places;
mod refs;
pub mod repo;
pub mod repos;
pub mod upkeep;
mod usage;
pub mod weight;

/// The bytes that a character takes in a text in JSON.
pub(crate) fn json_bytes(c: char) -> usize {
    match c {
        '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
        '\0'..' ' => 6,
        c => c.len_utf8(),
    }
}

/// The name of an actor for the log, with escapes, so that it cannot pass for another one or for a
/// line of the log. Of a long one the start.
pub(crate) fn shown(actor: &str) -> String {
    let start: String = actor.chars().take(limits::ACTOR_ID_BYTES).collect();
    let more = if start.len() < actor.len() { "…" } else { "" };
    format!("{start:?}{more}")
}

/// Write the first few of `lines` to the log, and how many more there are: others may have sent
/// what they are about, and as much of it as they like.
pub(crate) fn log_first(
    level: &str,
    name: &dyn std::fmt::Display,
    lines: impl Iterator<Item = String>,
) {
    for line in first(lines) {
        log(level, format_args!("{name}: {line}"));
    }
}

/// The first few of `lines`, and how many more there are.
pub(crate) fn first(mut lines: impl Iterator<Item = String>) -> Vec<String> {
    let mut few: Vec<_> = lines.by_ref().take(20).collect();
    let more = lines.count();
    if more > 0 {
        few.push(format!("and {more} more like this"));
    }
    few
}

/// Write a line to the log, which is standard error.
pub(crate) fn log(level: &str, message: std::fmt::Arguments<'_>) {
    // One event is one line, whatever a name in it contains.
    let message = message.to_string().replace(char::is_control, " ");
    eprintln!("avcs-server {level}: {message}");
}
