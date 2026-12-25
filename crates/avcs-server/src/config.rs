//! Settings, all from the environment.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use avcs_core::identity::PublicKey;

use crate::connection::Network;

/// Who may read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadAccess {
    /// Everybody.
    Public,
    /// Members, by the same credential that writes need.
    Members,
}

/// The settings of a server.
#[derive(Debug, Clone)]
pub struct Config {
    /// Holds `<org>/<repo>`.
    pub data: PathBuf,
    /// Where to listen.
    pub listen: SocketAddr,
    /// The keys whose signature makes a membership count. There is at least one.
    pub roots: Vec<PublicKey>,
    /// Who may read.
    pub read: ReadAccess,
    /// The proxies in front, which tell who the client is.
    pub proxies: Vec<Network>,
    /// Pack a repository that has this many loose objects. `None`: never.
    pub pack_after: Option<usize>,
}

impl Config {
    /// Read the settings from `var`, usually the environment.
    pub fn read(var: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let var = |name| var(name).filter(|v| !v.is_empty());
        let host: IpAddr = match var("HOST") {
            None => Ipv4Addr::LOCALHOST.into(),
            Some(h) => h
                .parse()
                .map_err(|_| format!("HOST is not an IP address: {h}"))?,
        };
        let port = match var("PORT") {
            None => 8420,
            Some(p) => p.parse().map_err(|_| format!("PORT is not a port: {p}"))?,
        };
        if let Some(v) = var("AVCS_SERVER_GATED").filter(|v| v != "1" && v != "true") {
            return Err(format!(
                "AVCS_SERVER_GATED={v}: this server always requires a login for writes"
            ));
        }
        let read = match var("AVCS_SERVER_READ").as_deref() {
            None | Some("public") => ReadAccess::Public,
            Some("members") => ReadAccess::Members,
            Some(v) => return Err(format!("AVCS_SERVER_READ is public or members, not {v}")),
        };
        let proxies = var("AVCS_SERVER_PROXIES").unwrap_or_default();
        let proxies = proxies.split(',').filter(|p| !p.trim().is_empty());
        let proxies = proxies
            .map(|p| p.trim().parse())
            .collect::<Result<_, String>>()
            .map_err(|e| format!("AVCS_SERVER_PROXIES: {e}"))?;
        let pack_after = match var("AVCS_SERVER_PACK_AFTER") {
            None => 1000,
            Some(n) => n
                .parse()
                .map_err(|_| format!("AVCS_SERVER_PACK_AFTER is not a number: {n}"))?,
        };
        let file = var("AVCS_SERVER_ROOT_KEYS").ok_or(
            "AVCS_SERVER_ROOT_KEYS is required: a file with the public key (PEM) of the root, \
             whose signature makes a membership count",
        )?;
        let pem = fs::read_to_string(&file).map_err(|e| format!("{file}: {e}"))?;
        Ok(Self {
            data: var("AVCS_SERVER_DATA").unwrap_or("./data".into()).into(),
            listen: SocketAddr::new(host, port),
            roots: root_keys(&pem).map_err(|e| format!("{file}: {e}"))?,
            read,
            proxies,
            pack_after: Some(pack_after).filter(|n| *n > 0),
        })
    }
}

/// The keys in a file of one or more PEM blocks.
pub fn root_keys(pem: &str) -> Result<Vec<PublicKey>, String> {
    const BEGIN: &str = "-----BEGIN ";
    if pem.contains("PRIVATE KEY") {
        return Err("it holds a private key; a server needs only the public one".into());
    }
    let keys: Vec<_> = pem
        .split(BEGIN)
        .skip(1)
        .map(|block| PublicKey::from_pem(&format!("{BEGIN}{block}")).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    match keys.is_empty() {
        true => Err("it holds no public key".into()),
        false => Ok(keys),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use avcs_core::identity::generate_keypair;

    #[test]
    fn the_defaults_are_local_and_a_root_key_is_required() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("root.pem");
        let (a, b) = (generate_keypair().unwrap(), generate_keypair().unwrap());
        fs::write(&file, format!("{}\n{}", a.public_key, b.public_key)).unwrap();
        let path = file.to_str().unwrap().to_owned();
        let read = |extra: &[(&str, &str)]| {
            Config::read(|name| {
                let found = extra.iter().find(|(k, _)| *k == name);
                let set = found.map(|(_, v)| (*v).to_owned());
                set.or_else(|| (name == "AVCS_SERVER_ROOT_KEYS").then(|| path.clone()))
            })
        };
        let c = read(&[]).unwrap();
        assert!(c.listen.ip().is_loopback());
        assert_eq!(
            (c.listen.port(), c.roots.len(), c.read, c.pack_after),
            (8420, 2, ReadAccess::Public, Some(1000))
        );
        assert!(c.proxies.is_empty());
        let two = read(&[("AVCS_SERVER_PROXIES", "127.0.0.1, 10.0.0.0/8")]).unwrap();
        assert_eq!(two.proxies.len(), 2);
        let never = read(&[("AVCS_SERVER_PACK_AFTER", "0")]).unwrap();
        assert_eq!(never.pack_after, None);
        assert!(read(&[("AVCS_SERVER_GATED", "1")]).is_ok());
        for bad in [
            ("AVCS_SERVER_ROOT_KEYS", ""),
            ("AVCS_SERVER_ROOT_KEYS", "/nowhere"),
            ("AVCS_SERVER_GATED", "0"),
            ("AVCS_SERVER_READ", "all"),
            ("AVCS_SERVER_PACK_AFTER", "x"),
            ("AVCS_SERVER_PROXIES", "127.0.0.1, proxy"),
            ("HOST", "x"),
            ("PORT", "x"),
        ] {
            assert!(read(&[bad]).is_err(), "{bad:?}");
        }
        assert!(root_keys(&a.private_key).is_err());
        assert!(root_keys("").is_err());
    }
}
