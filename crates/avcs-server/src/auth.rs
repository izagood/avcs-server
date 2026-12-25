//! The `AVCS-Sig` credential (avcs docs/26 §7): a request signed with the key of a member.

use std::collections::{BTreeSet, HashMap, HashSet};

use avcs_core::identity::PublicKey;
use avcs_core::sha256_hex;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// How far the time in a credential may be from the clock, either way.
pub const WINDOW_MS: i64 = 300_000;
/// Longer nonces are refused, as they are kept in memory.
const NONCE_BYTES: usize = 128;
/// How many nonces are kept for one key: 33 requests a second, for the five minutes that a
/// credential of now is fresh.
const NONCES_PER_KEY: usize = 10_000;
/// How many nonces are kept in all. About 100 bytes each.
const NONCES: usize = 1_000_000;

/// The fields of an `Authorization: AVCS-Sig …` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    /// The actor who says to have signed.
    pub key_id: String,
    ts: String,
    nonce: String,
    sig: String,
    scope: String,
    bsig: String,
    /// `ts` in milliseconds.
    at: i64,
}

/// What a signature covers.
#[derive(Debug, Clone, Copy)]
pub struct Signed<'a> {
    /// The HTTP method.
    pub method: &'a str,
    /// The path below the repository, as sent.
    pub path: &'a str,
    /// The body.
    pub body: &'a [u8],
}

fn field<'h>(header: &'h str, name: &str) -> Option<&'h str> {
    let mut rest = header;
    let mut found = None;
    while let Some((before, after)) = rest.split_once("=\"") {
        let key = before.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
        let (value, tail) = after.split_once('"')?;
        if key.into_iter().next() == Some(name) {
            found = Some(value);
        }
        rest = tail;
    }
    found.filter(|v| !v.is_empty())
}

impl Credential {
    /// Read a header, and check all that needs neither the body nor a key: the time, and that the
    /// credential is for the repository `scope`.
    pub fn read(header: Option<&str>, scope: &str, now: i64) -> Result<Self, String> {
        const MALFORMED: &str = "missing or malformed AVCS-Sig Authorization header";
        let fields = header
            .and_then(|h| h.trim().strip_prefix("AVCS-Sig "))
            .ok_or(MALFORMED)?;
        let need = |name| field(fields, name).map(str::to_owned).ok_or(MALFORMED);
        let (key_id, ts, nonce, sig) = (need("keyId")?, need("ts")?, need("nonce")?, need("sig")?);
        if nonce.len() > NONCE_BYTES {
            return Err(MALFORMED.into());
        }
        let at = OffsetDateTime::parse(&ts, &Rfc3339).map_err(|_| "invalid timestamp")?;
        let at = i64::try_from(at.unix_timestamp_nanos() / 1_000_000)
            .map_err(|_| "invalid timestamp")?;
        if (now - at).abs() > WINDOW_MS {
            return Err("request timestamp outside freshness window".into());
        }
        let (Some(claimed), Some(bsig)) = (field(fields, "scope"), field(fields, "bsig")) else {
            return Err(format!(
                "credential carries no scope; this hub requires scope {scope:?}"
            ));
        };
        if claimed != scope {
            return Err(format!(
                "credential scope {claimed:?} does not match {scope:?}"
            ));
        }
        Ok(Self {
            key_id,
            ts,
            nonce,
            sig,
            scope: claimed.to_owned(),
            bsig: bsig.to_owned(),
            at,
        })
    }

    /// Whether `key` signed this request, and that it is for this repository.
    pub fn is_signed_by(&self, key: &PublicKey, request: Signed<'_>) -> bool {
        let Signed { method, path, body } = request;
        let hash = sha256_hex(body);
        let message = format!("{method}\n{path}\n{}\n{}\n{hash}", self.ts, self.nonce);
        key.verify(&message, &self.sig)
            && key.verify(&format!("{message}\n{}", self.scope), &self.bsig)
    }
}

/// Why a credential that verifies is still not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spent {
    /// It is not fresh any more: the body took too long.
    Late,
    /// It was used before.
    Used,
    /// Its key used too many lately.
    TooMany,
    /// There is no room to remember it, and accepting it would allow using it twice.
    Full,
}

/// The credentials used lately. Only one that verifies gets here, so that nobody without a key
/// can fill it, and each key has a share of its own.
#[derive(Debug, Default)]
pub struct Nonces {
    keys: HashMap<PublicKey, Share>,
    /// How many there are in all shares.
    total: usize,
}

/// The nonces used with one key, by a hash of the scope and the nonce.
#[derive(Debug, Default)]
struct Share {
    seen: HashSet<u128>,
    /// When each may be forgotten.
    expiry: BTreeSet<(i64, u128)>,
}

impl Share {
    /// Forget what is not fresh any more. Returns how many that were.
    fn forget(&mut self, now: i64) -> usize {
        let before = self.seen.len();
        while self.expiry.first().is_some_and(|(at, _)| *at < now) {
            if let Some((_, old)) = self.expiry.pop_first() {
                self.seen.remove(&old);
            }
        }
        before - self.seen.len()
    }
}

impl Nonces {
    /// Take note of a credential, once. `key` is the one that verified it. `now` is the time
    /// at which it is used.
    pub fn spend(&mut self, c: &Credential, key: &PublicKey, now: i64) -> Result<(), Spent> {
        if (now - c.at).abs() > WINDOW_MS {
            return Err(Spent::Late);
        }
        if self.total >= NONCES {
            for share in self.keys.values_mut() {
                self.total -= share.forget(now);
            }
            self.keys.retain(|_, share| !share.seen.is_empty());
        }
        let share = self.keys.entry(*key).or_default();
        self.total -= share.forget(now);
        let hash = sha256_hex(format!("{}\n{}", c.scope, c.nonce));
        let id = hash.bytes().take(32).fold(0, |id, digit| {
            id << 4 | u128::from(char::from(digit).to_digit(16).unwrap_or_default())
        });
        if share.seen.contains(&id) {
            return Err(Spent::Used);
        }
        if share.seen.len() >= NONCES_PER_KEY {
            return Err(Spent::TooMany);
        }
        if self.total >= NONCES {
            return Err(Spent::Full);
        }
        share.seen.insert(id);
        // It passes the check of its time until then.
        share.expiry.insert((c.at + WINDOW_MS, id));
        self.total += 1;
        Ok(())
    }
}

/// The clock, in milliseconds.
pub fn now() -> i64 {
    i64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use avcs_core::identity::generate_keypair;

    fn key() -> PublicKey {
        PublicKey::from_pem(&generate_keypair().unwrap().public_key).unwrap()
    }

    fn header(ts: &str, scope: &str) -> String {
        format!(
            r#"AVCS-Sig keyId="human:a", ts="{ts}", nonce="n", scope="{scope}", sig="s", bsig="b""#
        )
    }

    #[test]
    fn a_credential_is_for_one_repository_and_for_now() {
        let now = 1_766_646_000_000;
        let read = |ts: &str, scope: &str| Credential::read(Some(&header(ts, scope)), "/a/b", now);
        let c = read("2025-12-25T07:00:00.000Z", "/a/b").unwrap();
        assert_eq!(
            (c.key_id.as_str(), c.sig.as_str(), c.bsig.as_str(), c.at),
            ("human:a", "s", "b", now)
        );
        assert!(read("2025-12-25T07:04:59Z", "/a/b").is_ok());
        for (ts, scope) in [
            ("2025-12-25T07:05:01Z", "/a/b"),
            ("2025-12-25T06:54:59Z", "/a/b"),
            ("yesterday", "/a/b"),
            ("2025-12-25T07:00:00Z", "/a/c"),
            ("2025-12-25T07:00:00Z", ""),
        ] {
            assert!(read(ts, scope).is_err(), "{ts} {scope}");
        }
        for bad in [None, Some(""), Some("Bearer x"), Some("AVCS-Sig keyId=\"a")] {
            assert!(Credential::read(bad, "/a/b", now).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_credential_is_used_once_for_as_long_as_it_is_fresh() {
        let now = 1_766_646_000_000;
        // Four minutes ahead of the clock, so it is fresh for nine.
        let h = header("2025-12-25T07:04:00Z", "/a/b");
        let c = Credential::read(Some(&h), "/a/b", now).unwrap();
        let key = key();
        let mut nonces = Nonces::default();
        assert_eq!(nonces.spend(&c, &key, now), Ok(()));
        assert_eq!(nonces.spend(&c, &key, now), Err(Spent::Used));
        assert_eq!(nonces.spend(&c, &key, now + 8 * 60_000), Err(Spent::Used));
        // Nor when it is forgotten.
        for late in [9 * 60_000 + 1, 10 * 60_000] {
            assert_eq!(nonces.spend(&c, &key, now + late), Err(Spent::Late));
        }
        assert_eq!(nonces.total, 1);
    }

    #[test]
    fn a_nonce_belongs_to_a_key_and_not_to_a_name() {
        let now = 1_766_646_000_000;
        let h = header("2025-12-25T07:00:00Z", "/a/b");
        let read = |h: &str| Credential::read(Some(h), "/a/b", now).unwrap();
        let (c, renamed) = (read(&h), read(&h.replace("human:a", "human:b")));
        let (a, b) = (key(), key());
        let mut nonces = Nonces::default();
        assert_eq!(nonces.spend(&c, &a, now), Ok(()));
        assert_eq!(nonces.spend(&renamed, &a, now), Err(Spent::Used));
        assert_eq!(nonces.spend(&c, &b, now), Ok(()));
    }

    #[test]
    fn a_key_uses_up_only_its_own_share() {
        let now = 1_766_646_000_000;
        let h = header("2025-12-25T07:00:00Z", "/a/b");
        let mut c = Credential::read(Some(&h), "/a/b", now).unwrap();
        let mut nonces = Nonces::default();
        let mut fill = |key: &PublicKey, now: i64, n: usize| {
            c.at = now;
            (0..n).try_for_each(|i| {
                c.nonce = format!("{now} {i}");
                nonces.spend(&c, key, now)
            })
        };
        let (a, b) = (key(), key());
        assert_eq!(fill(&a, now, NONCES_PER_KEY), Ok(()));
        assert_eq!(fill(&a, now + 1, 1), Err(Spent::TooMany));
        assert_eq!(fill(&b, now + 1, 1), Ok(()));
        // There is room again when the first ones are not fresh any more.
        assert_eq!(fill(&a, now + WINDOW_MS + 1, NONCES_PER_KEY), Ok(()));
        // All shares together have a limit, too, and what is old does not count.
        let later = now + 3 * WINDOW_MS;
        for _ in 0..NONCES / NONCES_PER_KEY {
            assert_eq!(fill(&key(), later, NONCES_PER_KEY), Ok(()));
        }
        assert_eq!(fill(&b, later, 1), Err(Spent::Full));
        assert_eq!(fill(&b, later + WINDOW_MS + 1, 1), Ok(()));
        assert_eq!((nonces.total, nonces.keys.len()), (1, 1));
    }
}
