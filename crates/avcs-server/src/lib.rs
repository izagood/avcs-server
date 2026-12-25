//! A self-hostable, multi-repo server for the avcs protocol.
//!
//! Objects, logs and signatures are the business of `avcs-store`; this crate adds repositories,
//! who may do what, limits, and HTTP.
//!
//! - [`config`]: settings from the environment
//! - [`auth`]: the `AVCS-Sig` credential of a request
//! - [`members`]: who is a member, by memberships that a configured root key signed
//! - [`repo`]: one repository, as plain functions from request to [`Answer`](answer::Answer)
//! - `fold`: the state of a view, and what is kept of it
//! - [`repos`]: all repositories under the data directory, and how they are opened
//! - [`upkeep`]: packing, and what a revocation leaves behind
//! - [`places`], [`weight`], [`connection`]: what keeps one client from using up the server
//! - [`http`]: the axum binding

pub mod answer;
pub mod auth;
pub mod config;
pub mod connection;
mod fold;
pub mod http;
pub mod limits;
pub mod members;
pub mod places;
pub mod repo;
pub mod repos;
pub mod upkeep;
pub mod weight;

/// Write the first few of `lines` to the log, and how many more there are: others may have sent
/// what they are about, and as much of it as they like.
pub(crate) fn log_first(
    level: &str,
    name: &dyn std::fmt::Display,
    mut lines: impl Iterator<Item = String>,
) {
    for line in lines.by_ref().take(20) {
        log(level, format_args!("{name}: {line}"));
    }
    match lines.count() {
        0 => {}
        more => log(level, format_args!("{name}: and {more} more like this")),
    }
}

/// Write a line to the log, which is standard error.
pub(crate) fn log(level: &str, message: std::fmt::Arguments<'_>) {
    // One event is one line, whatever a name in it contains.
    let message = message.to_string().replace(char::is_control, " ");
    eprintln!("avcs-server {level}: {message}");
}
