//! The server over HTTP, on a new data directory each time.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use avcs_core::identity::{Keypair, PublicKey, generate_keypair, sign_message};
use avcs_core::{Value, compute_oid, sha256_hex};
use avcs_server::config::ReadAccess;
use avcs_server::limits::{
    ASKING, BODY_MEMORY, BODY_TIME, FETCH_OIDS, MEMBERSHIPS, PACK, PLACE_TIME, READING, SENDING,
    SIG_ALG_BYTES, SIG_BYTES, SIG_KEY_ID_BYTES, STOP_TIME, STORING, UNPROVEN, WAITING, WRITING,
};
use avcs_server::repos::{Decisions, MARK, Repos};
use avcs_store::ObjectStore;
use serde_json::{Value as Json, json};
use tempfile::TempDir;
use tokio::sync::oneshot;

const REPO: &str = "/acme/web";

struct Server {
    address: SocketAddr,
    root: Keypair,
    repos: Option<Arc<Repos>>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        drop(self.stop.take());
        drop(self.repos.take());
        if let Some(t) = self.thread.take() {
            _ = t.join();
        }
    }
}

struct Reply {
    status: u16,
    head: String,
    body: Json,
}

fn start_as(data: &Path, root: Keypair, read: ReadAccess) -> Server {
    let roots = [PublicKey::from_pem(&root.public_key).unwrap()];
    let repos = Arc::new(once_free(|| Repos::open(data, &roots)).unwrap());
    let served = repos.clone();
    let proxies = vec!["127.0.0.1".parse().unwrap()];
    let (stop, stopped) = oneshot::channel::<()>();
    let (tell, told) = std::sync::mpsc::channel();
    let thread = thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tell.send(listener.local_addr().unwrap()).unwrap();
            let stop = async { _ = stopped.await };
            avcs_server::http::serve(listener, served, read, proxies, stop)
                .await
                .unwrap();
        });
    });
    Server {
        address: told.recv().unwrap(),
        root,
        repos: Some(repos),
        stop: Some(stop),
        thread: Some(thread),
    }
}

/// Call `take`, and again for up to a second while the data directory is in use. Where another test
/// starts a process, that has the locks of this one for a moment, also those given back meanwhile.
fn once_free<T>(take: impl Fn() -> Result<T, String>) -> Result<T, String> {
    let start = Instant::now();
    loop {
        match take() {
            Err(e) if e.contains("another server") && start.elapsed() < Duration::from_secs(1) => {
                thread::sleep(Duration::from_millis(20));
            }
            result => return result,
        }
    }
}

fn start(data: &TempDir) -> Server {
    start_as(data.path(), generate_keypair().unwrap(), ReadAccess::Public)
}

/// The header that the reference client sends.
fn credential(
    who: &str,
    key: &Keypair,
    method: &str,
    scope: &str,
    path: &str,
    body: &str,
) -> String {
    static NONCE: AtomicU64 = AtomicU64::new(0);
    let nonce = NONCE.fetch_add(1, Ordering::Relaxed);
    let ts = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    let message = format!("{method}\n{path}\n{ts}\n{nonce}\n{}", sha256_hex(body));
    let sign = |m: &str| sign_message(&key.private_key, m).unwrap();
    let (sig, bsig) = (sign(&message), sign(&format!("{message}\n{scope}")));
    format!(
        r#"AVCS-Sig keyId="{who}", ts="{ts}", nonce="{nonce}", scope="{scope}", sig="{sig}", bsig="{bsig}""#
    )
}

impl Server {
    /// `None` if the server does not answer.
    fn try_send(&self, method: &str, path: &str, auth: Option<&str>, body: &str) -> Option<Reply> {
        let mut s = TcpStream::connect(self.address).ok()?;
        // A write of many objects waits for the disk once for each.
        s.set_read_timeout(Some(Duration::from_secs(120))).ok()?;
        let auth = auth
            .map(|a| format!("authorization: {a}\r\n"))
            .unwrap_or_default();
        let length = body.len();
        let head = format!(
            "{method} {path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n{auth}content-length: {length}\r\n\r\n"
        );
        s.write_all(head.as_bytes()).ok()?;
        // The server may answer without reading a body that it refuses.
        _ = s.write_all(body.as_bytes());
        let mut raw = Vec::new();
        _ = s.read_to_end(&mut raw);
        let raw = String::from_utf8(raw).ok()?;
        let (head, body) = raw.split_once("\r\n\r\n")?;
        Some(Reply {
            status: head.split(' ').nth(1)?.parse().ok()?,
            head: head.to_lowercase(),
            body: serde_json::from_str(body).ok()?,
        })
    }

    fn send(&self, method: &str, path: &str, auth: Option<&str>, body: &str) -> Reply {
        self.try_send(method, path, auth, body).unwrap()
    }

    fn get(&self, path: &str) -> Reply {
        self.send("GET", &format!("{REPO}{path}"), None, "")
    }

    fn post(&self, who: &str, key: &Keypair, path: &str, body: &Json) -> Reply {
        let body = body.to_string();
        let auth = credential(who, key, "POST", REPO, path, &body);
        self.send("POST", &format!("{REPO}{path}"), Some(&auth), &body)
    }

    /// `/unconfirmed` as a member sees it.
    fn unconfirmed(&self, who: &str, key: &Keypair) -> Json {
        let auth = credential(who, key, "GET", REPO, "/unconfirmed", "");
        let r = self.send("GET", &format!("{REPO}/unconfirmed"), Some(&auth), "");
        assert_eq!(r.status, 200, "{}", r.body);
        r.body
    }

    /// `/version` as a member sees it.
    fn state(&self, who: &str, key: &Keypair) -> Json {
        let auth = credential(who, key, "GET", REPO, "/version", "");
        let r = self.send("GET", &format!("{REPO}/version"), Some(&auth), "");
        assert_eq!(r.status, 200, "{}", r.body);
        r.body
    }

    fn enlist(&self, who: &str, role: &str) -> Keypair {
        let key = generate_keypair().unwrap();
        let m = membership(who, &key, role, &self.root);
        let r = self.post("root", &self.root, "/objects", &m);
        assert_eq!(r.status, 200, "{}", r.body);
        key
    }
}

fn oid(o: &Json) -> String {
    let kind = o["type"].as_str().unwrap();
    compute_oid(kind, Value::from(o.clone()).as_obj().unwrap()).unwrap()
}

fn signed(mut o: Json, who: &str, key: &Keypair) -> Json {
    let sig = sign_message(&key.private_key, &oid(&o)).unwrap();
    o["sig"] = json!({ "keyId": who, "alg": "ed25519", "sig": sig });
    o
}

fn membership(who: &str, key: &Keypair, role: &str, root: &Keypair) -> Json {
    let m = json!({
        "type": "membership", "actorId": who, "publicKey": key.public_key, "role": role,
        "issuedBy": "root", "createdAt": "2026-01-01T00:00:00.000Z",
    });
    signed(m, "root", root)
}

fn revocation(who: &str, key: &Keypair, role: &str, root: &Keypair) -> Json {
    let mut m = membership(who, key, role, root);
    m["revokedAt"] = "2026-01-02T00:00:00.000Z".into();
    signed(m, "root", root)
}

fn intent(title: &str) -> Json {
    json!({ "type": "intent", "title": title, "owner": "human:a", "status": "open" })
}

fn operation(who: &str, n: u32) -> Json {
    json!({ "type": "operation", "sessionOid": "s", "intentOid": "i", "actor": { "id": who, "kind": "human" },
        "target": { "entityKind": "file", "entityId": "a.txt" }, "body": { "kind": "note" }, "causalDeps": [],
        "declaredPurpose": "p", "lamport": n, "createdAt": "t" })
}

fn evidence(who: &str) -> Json {
    json!({ "type": "evidence", "forOps": [], "kind": "lint", "result": "pass",
        "producedBy": { "id": who, "kind": "human" }, "createdAt": "t" })
}

fn decision(who: &str) -> Json {
    json!({ "type": "decision", "conflictId": "c", "chosenOps": [], "rejectedOps": [], "reason": "r",
        "decidedBy": { "id": who, "kind": "human" }, "createdAt": "t" })
}

fn promotion(who: &str) -> Json {
    json!({ "type": "promotion", "ops": [], "by": who, "createdAt": "t" })
}

#[test]
fn a_member_stores_and_everybody_reads() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let one = intent("one");
    for _ in 0..2 {
        let r = s.post("human:a", &a, "/objects", &one);
        assert_eq!((r.status, &r.body), (200, &json!({ "oid": oid(&one) })));
    }
    let r = s.get(&format!("/objects/{}", oid(&one)));
    assert_eq!((r.status, &r.body["title"]), (200, &json!("one")));
    assert_eq!(r.body["oid"], oid(&one));

    let batch = json!({ "version": 1, "objects": [intent("two"), 7, signed(operation("human:a", 1), "human:a", &a), { "type": "X" }, intent("two")] });
    let r = s.post("human:a", &a, "/objects/batch", &batch);
    let status = |i: usize| r.body["results"][i]["status"].as_str().unwrap().to_owned();
    assert_eq!(
        (0..5).map(status).collect::<Vec<_>>(),
        ["stored", "rejected", "stored", "rejected", "rejected"]
    );
    let have = s.get("/have").body;
    assert_eq!(have.as_array().unwrap().len(), 4);

    let ask = json!({ "oids": [oid(&one), "intent_00000000000000000000000000000000", "x", 3, null, true, -1.5, [[]], { "a": 1 }] });
    let r = s.send("POST", "/acme/web/objects/fetch", None, &ask.to_string());
    assert_eq!(r.body["objects"].as_array().unwrap().len(), 1);
    assert_eq!(r.body["truncated"], false);
    for bad in [
        r#"{"nope":1}"#,
        r#"{"oids":"x"}"#,
        r#"[["x"]]"#,
        r#"{"oids":["#,
        "",
    ] {
        let r = s.send("POST", "/acme/web/objects/fetch", None, bad);
        assert_eq!(r.status, 400, "{bad}");
    }

    let v = s.get("/version").body;
    assert_eq!(
        (&v["gated"], &v["auth"]),
        (&json!(true), &json!("required"))
    );
    assert!(v.get("unverifiedMemberships").is_none());
    assert_eq!(v["batchMaxBytes"], 256 * 1024);
    assert_eq!(
        s.send("GET", "/healthz", None, "").body,
        json!({ "ok": true })
    );
}

#[test]
fn a_claimed_oid_is_ignored() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let victim = oid(&intent("one"));
    let mut forged = intent("other");
    forged["oid"] = victim.clone().into();
    let r = s.post("human:a", &a, "/objects", &forged);
    assert_eq!(r.body["oid"], oid(&intent("other")));
    let mut blob = json!({ "type": "blob", "data": "eA==", "encoding": "base64" });
    let real = oid(&blob);
    blob["oid"] = "blob_00000000000000000000000000000000".into();
    assert_eq!(s.post("human:a", &a, "/objects", &blob).body["oid"], real);
    assert_eq!(s.get(&format!("/objects/{victim}")).status, 404);
}

#[test]
fn writes_need_a_member_who_may_write() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let reader = s.enlist("human:r", "reader");
    let gone = s.enlist("human:g", "admin");
    let r = s.post(
        "root",
        &s.root,
        "/objects",
        &revocation("human:g", &gone, "admin", &s.root),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    let before = s.get("/have").body;

    let stranger = generate_keypair().unwrap();
    let body = intent("x");
    for path in ["/objects", "/objects/batch", "/landed"] {
        let to = format!("{REPO}{path}");
        assert_eq!(s.send("POST", &to, None, &body.to_string()).status, 401);
        assert_eq!(s.post("human:a", &stranger, path, &body).status, 401);
        assert_eq!(s.post("human:x", &stranger, path, &body).status, 401);
        assert_eq!(s.post("human:g", &gone, path, &body).status, 401);
        assert_eq!(s.post("human:r", &a, path, &body).status, 401);
    }
    assert_eq!(s.post("human:r", &reader, "/objects", &body).status, 403);
    let heavy = json!({ "objects": vec![json!({}); 100_000] });
    for body in [json!({ "objects": [body] }), heavy] {
        let r = s.post("human:r", &reader, "/objects/batch", &body);
        assert_eq!(r.status, 403);
    }
    let r = s.post(
        "human:r",
        &reader,
        "/landed",
        &json!({ "workspaces": ["w"] }),
    );
    assert_eq!(r.status, 403);
    assert_eq!(s.get("/have").body, before);
}

#[test]
fn a_credential_works_once_for_one_request_in_one_repository() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let body = intent("x").to_string();
    let send = |to: &str, auth: &str, body: &str| s.send("POST", to, Some(auth), body).status;
    let auth = credential("human:a", &a, "POST", REPO, "/objects", &body);
    assert_eq!(send("/acme/web/objects", &auth, "{}"), 401);
    assert_eq!(send("/acme/web/objects/batch", &auth, &body), 401);
    assert_eq!(send("/acme/other/objects", &auth, &body), 401);
    assert_eq!(
        send(
            "/acme/other/objects",
            &auth.replace("/acme/web", "/acme/other"),
            &body
        ),
        401
    );
    // A root key is good for every repository, its credential is not.
    let of_root = credential("root", &s.root, "POST", REPO, "/objects", &body);
    assert_eq!(send("/acme/other/objects", &of_root, &body), 401);
    assert_eq!(send("/acme/web/objects", &auth, &body), 200);
    assert_eq!(send("/acme/web/objects", &auth, &body), 401);
}

#[test]
fn a_credential_works_once_whatever_name_it_gives() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    // The same key under a second name.
    let m = membership("human:b", &a, "proposer", &s.root);
    assert_eq!(s.post("root", &s.root, "/objects", &m).status, 200);
    let body = intent("x").to_string();
    for (who, other, key) in [("root", "toor", &s.root), ("human:a", "human:b", &a)] {
        let send = |auth: &str| {
            s.send("POST", "/acme/web/objects", Some(auth), &body)
                .status
        };
        let auth = credential(who, key, "POST", REPO, "/objects", &body);
        assert_eq!(send(&auth), 200, "{who}");
        assert_eq!(send(&auth.replace(who, other)), 401, "{who}");
        let auth = credential(other, key, "POST", REPO, "/objects", &body);
        assert_eq!(send(&auth), 200, "{other}");
    }
}

impl Server {
    /// Send only a part of a request, as a client with this address behind the proxy.
    fn begin(&self, address: &str, request: &str) -> TcpStream {
        let mut s = TcpStream::connect(self.address).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let (line, rest) = request.split_once("\r\n").unwrap();
        write!(
            s,
            "{line}\r\nhost: x\r\nx-forwarded-for: {address}\r\n{rest}"
        )
        .unwrap();
        s
    }

    /// A write by the root to `repo`, as a client with this address.
    fn write_from(&self, address: &str, repo: &str, body: &Json) -> String {
        let body = body.to_string();
        let auth = credential("root", &self.root, "POST", repo, "/objects", &body);
        self.status_from(address, &write(repo, &auth, "", &body))
    }

    /// The same with the hash of the body before it.
    fn write_with_hash(&self, address: &str, repo: &str, body: &Json) -> String {
        let body = body.to_string();
        let auth = credential("root", &self.root, "POST", repo, "/objects", &body);
        let hash = hash_header(&sha256_hex(&body));
        self.status_from(address, &write(repo, &auth, &hash, &body))
    }

    fn status_from(&self, address: &str, request: &str) -> String {
        let mut s = self.begin(address, request);
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            s.read_exact(&mut byte).unwrap();
            head.extend(byte);
        }
        let head = String::from_utf8(head).unwrap().to_lowercase();
        let status = head[9..12].to_owned();
        assert!(status != "503" || head.contains("retry-after: "));
        status
    }
}

/// A request to write `body`, with more headers.
fn write(repo: &str, auth: &str, more: &str, body: &str) -> String {
    let length = body.len();
    format!(
        "POST {repo}/objects HTTP/1.1\r\nauthorization: {auth}\r\n{more}content-length: {length}\r\n\r\n{body}"
    )
}

fn hash_header(hash: &str) -> String {
    format!("avcs-content-sha256: {hash}\r\n")
}

/// A request without its body.
fn head(request: &str) -> &str {
    &request[..request.find("\r\n\r\n").unwrap() + 4]
}

#[test]
fn a_write_may_tell_the_hash_of_its_body_first() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let reader = s.enlist("human:r", "reader");
    let body = intent("x").to_string();
    let hash = hash_header(&sha256_hex(&body));
    let auth = |who, key: &Keypair| credential(who, key, "POST", REPO, "/objects", &body);
    let begin = Instant::now();
    // Who may write is known before the body, and a credential is good for one request.
    let whole = write(REPO, &auth("human:a", &a), &hash, &body);
    assert_eq!(s.status_from("1.1.1.1", &whole), "200");
    assert_eq!(s.status_from("1.1.1.1", head(&whole)), "401");
    let other = write(REPO, &auth("human:a", &reader), &hash, &body);
    assert_eq!(s.status_from("1.1.1.1", head(&other)), "401");
    let reads = write(REPO, &auth("human:r", &reader), &hash, &body);
    assert_eq!(s.status_from("1.1.1.1", head(&reads)), "403");
    // Nor does it help to leave the hash out after that, or to add it later.
    let unsaid = whole.replace(&hash, "");
    assert_eq!(s.status_from("1.1.1.1", &unsaid), "401");
    // The hash has to be the one that is signed, and that of the body.
    let wrong = hash_header(&sha256_hex("y"));
    let unsigned = write(REPO, &auth("human:a", &a), &wrong, &body);
    assert_eq!(s.status_from("1.1.1.1", head(&unsigned)), "401");
    let swapped = write(REPO, &auth("human:a", &a), &hash, &intent("y").to_string());
    assert_eq!(s.status_from("1.1.1.1", &swapped), "400");
    assert_eq!(
        s.get(&format!("/objects/{}", oid(&intent("y")))).status,
        404
    );
    for bad in [
        hash_header(""),
        hash_header(&sha256_hex(&body).to_uppercase()),
        hash.repeat(2),
    ] {
        let bad = write(REPO, &auth("human:a", &a), &bad, &body);
        assert_eq!(s.status_from("1.1.1.1", head(&bad)), "400");
    }
    assert!(begin.elapsed() < BODY_TIME);
}

#[test]
fn a_key_that_is_revoked_before_the_body_is_there_writes_nothing() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let body = intent("x").to_string();
    let auth = credential("human:a", &a, "POST", REPO, "/objects", &body);
    let whole = write(REPO, &auth, &hash_header(&sha256_hex(&body)), &body);
    let mut slow = s.begin("1.1.1.1", head(&whole));
    thread::sleep(Duration::from_millis(300));
    let r = revocation("human:a", &a, "proposer", &s.root);
    assert_eq!(s.write_with_hash("2.2.2.2", REPO, &r), "200");
    slow.write_all(body.as_bytes()).unwrap();
    let mut status = [0; 12];
    slow.read_exact(&mut status).unwrap();
    assert_eq!(&status, b"HTTP/1.1 403");
}

#[test]
fn writes_that_tell_the_hash_of_their_body_have_places_of_their_own() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let m = membership("human:a", &a, "proposer", &s.root);
    assert_eq!(s.write_with_hash("9.9.9.9", "/acme/other", &m), "200");
    let mut slow = Vec::new();
    for n in 0..UNPROVEN.total {
        let address = format!("1.1.1.{}", n / UNPROVEN.address);
        let repo = [REPO, "/acme/other"][n % 2];
        let auth = credential("human:a", &a, "POST", repo, "/objects", "{}");
        slow.push(s.begin(&address, head(&write(repo, &auth, "", "{}"))));
    }
    thread::sleep(Duration::from_millis(300));
    let begin = Instant::now();
    assert_eq!(s.write_with_hash("2.2.2.2", REPO, &intent("x")), "200");
    assert!(begin.elapsed() < PLACE_TIME);
    drop(slow);
    assert_eq!(s.write_from("2.2.2.2", REPO, &intent("y")), "200");
}

#[test]
fn the_longest_list_of_oids_fits_into_a_fetch() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    s.enlist("human:a", "proposer");
    let ask = |n| {
        let oids = vec![format!("integration_{}", "0".repeat(32)); n];
        let body = json!({ "oids": oids }).to_string();
        s.send("POST", "/acme/web/objects/fetch", None, &body)
    };
    assert_eq!(ask(FETCH_OIDS).status, 200);
    assert_eq!(ask(FETCH_OIDS + 1).body["limit"], "fetchOids");
}

const FETCH: &str = "POST /acme/web/objects/fetch HTTP/1.1\r\ncontent-length: 11\r\n\r\n";

#[test]
fn bodies_of_one_address_leave_places_for_the_others() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    s.enlist("human:a", "proposer");
    let slow: Vec<_> = (0..ASKING.address)
        .map(|_| s.begin("1.1.1.1", FETCH))
        .collect();
    thread::sleep(Duration::from_millis(300));
    let whole = format!("{FETCH}{{\"oids\":[]}}");
    assert_eq!(s.status_from("2.2.2.2", &whole), "200");
    assert_eq!(s.status_from("1.1.1.1", &whole), "503");
    // Reads without a body go on.
    let have = "GET /acme/web/have HTTP/1.1\r\n\r\n";
    assert_eq!(s.status_from("1.1.1.1", have), "200");
    drop(slow);
    assert_eq!(s.status_from("1.1.1.1", &whole), "200");
}

#[test]
fn bodies_that_need_no_login_leave_places_for_writes() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let m = membership("human:a", &a, "proposer", &s.root);
    assert_eq!(s.write_from("9.9.9.9", "/acme/other", &m), "200");
    let mut slow = Vec::new();
    for n in 0..UNPROVEN.total.max(ASKING.total) {
        let address = format!("1.1.1.{}", n / ASKING.address);
        // No repository has all the places either.
        let to = ["web", "other"][n % 2];
        slow.push(s.begin(&address, &FETCH.replace("web", to)));
    }
    thread::sleep(Duration::from_millis(300));
    let begin = Instant::now();
    assert_eq!(s.write_from("2.2.2.2", REPO, &intent("x")), "200");
    assert!(begin.elapsed() < PLACE_TIME);
}

#[test]
fn bodies_of_a_few_addresses_leave_places_in_their_repository() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    s.enlist("human:a", "proposer");
    let slow: Vec<_> = (0..8 * ASKING.address)
        .map(|n| s.begin(&format!("1.1.1.{}", n / ASKING.address), FETCH))
        .collect();
    thread::sleep(Duration::from_millis(300));
    let begin = Instant::now();
    let whole = format!("{FETCH}{{\"oids\":[]}}");
    assert_eq!(s.status_from("2.2.2.2", &whole), "200");
    assert!(begin.elapsed() < PLACE_TIME);
    drop(slow);
}

#[test]
fn a_fetch_from_no_repository_is_answered_before_its_body() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let begin = Instant::now();
    let fetch = FETCH.replace("web", "none");
    assert_eq!(s.status_from("1.1.1.1", &fetch), "200");
    assert!(begin.elapsed() < BODY_TIME / 2);
    let r = s.send("POST", "/acme/none/objects/fetch", None, r#"{"oids":[]}"#);
    assert_eq!(r.body, json!({ "objects": [], "truncated": false }));
    assert!(!data.path().join("acme/none").exists());
}

#[test]
fn a_request_waits_longer_while_its_body_is_not_read() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    s.enlist("human:a", "proposer");
    let slow: Vec<_> = (0..ASKING.address)
        .map(|_| s.begin("1.1.1.1", FETCH))
        .collect();
    thread::sleep(Duration::from_millis(300));
    thread::scope(|scope| {
        let whole = format!("{FETCH}{{\"oids\":[]}}");
        let s = &s;
        let waits = scope.spawn(move || s.status_from("1.1.1.1", &whole));
        thread::sleep(PLACE_TIME + Duration::from_secs(1));
        assert!(!waits.is_finished());
        drop(slow);
        assert_eq!(waits.join().unwrap(), "200");
    });
}

#[test]
fn writes_to_one_repository_leave_places_for_the_others() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let m = membership("human:a", &a, "proposer", &s.root);
    let other = || s.write_from("2.2.2.2", "/acme/other", &m);
    assert_eq!(other(), "200");
    let op = operation("human:a", 1);
    let store = ObjectStore::new(data.path().join("acme/web"));
    store.put(&op.clone().into()).unwrap();
    // Choosing between two copies waits for this lock.
    let lock = store.lock("pack", &Default::default()).unwrap();
    let op = signed(op, "human:a", &a);
    let write = |n| s.write_from(&format!("3.3.3.{n}"), REPO, &op);
    thread::scope(|scope| {
        let write = &write;
        let waiting: Vec<_> = (0..WRITING.repo + 4)
            .map(|n| scope.spawn(move || write(n)))
            .collect();
        thread::sleep(Duration::from_millis(500));
        assert_eq!(other(), "200");
        thread::sleep(PLACE_TIME);
        drop(lock);
        let got: Vec<_> = waiting.into_iter().map(|w| w.join().unwrap()).collect();
        let count = |status| got.iter().filter(|s| *s == status).count();
        assert_eq!((count("200"), count("503")), (WRITING.repo, 4));
        assert_eq!(write(0), "200");
    });
}

#[test]
fn writes_of_one_address_leave_places_for_the_others() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let m = membership("human:a", &a, "proposer", &s.root);
    let op = operation("human:a", 1);
    let better = signed(op.clone(), "human:a", &a);
    let repos = ["/acme/one", "/acme/two"];
    let stores = repos.map(|repo| {
        assert_eq!(s.write_from("1.1.1.1", repo, &m), "200");
        let store = ObjectStore::new(data.path().join(&repo[1..]));
        store.put(&op.clone().into()).unwrap();
        store
    });
    // Choosing between two copies waits for these locks.
    let locks = stores
        .each_ref()
        .map(|store| store.lock("pack", &Default::default()).unwrap());
    let write = |repo| s.write_from("1.1.1.1", repo, &better);
    thread::scope(|scope| {
        let write = &write;
        let waiting: Vec<_> = (0..2 * WRITING.repo)
            .map(|n| scope.spawn(move || write(repos[n % 2])))
            .collect();
        thread::sleep(Duration::from_secs(1));
        let begin = Instant::now();
        assert_eq!(s.write_from("2.2.2.2", REPO, &m), "200");
        assert!(begin.elapsed() < PLACE_TIME);
        drop(locks);
        for w in waiting {
            assert_eq!(w.join().unwrap(), "200");
        }
    });
}

#[test]
fn writes_of_one_address_to_many_repositories_leave_places_for_the_others() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let m = membership("human:a", &a, "proposer", &s.root);
    let op = operation("human:a", 1);
    let better = signed(op.clone(), "human:a", &a);
    let repos: Vec<_> = (0..STORING.total + 2)
        .map(|n| format!("/acme/r{n}"))
        .collect();
    let stores: Vec<_> = repos
        .iter()
        .map(|repo| {
            assert_eq!(s.write_from("1.1.1.1", repo, &m), "200");
            let store = ObjectStore::new(data.path().join(&repo[1..]));
            store.put(&op.clone().into()).unwrap();
            store
        })
        .collect();
    // Choosing between two copies waits for these locks.
    let locks: Vec<_> = stores
        .iter()
        .map(|store| store.lock("pack", &Default::default()).unwrap())
        .collect();
    let write = |repo: &str| s.write_from("1.1.1.1", repo, &better);
    thread::scope(|scope| {
        let write = &write;
        let mut waiting = Vec::new();
        for repo in &repos {
            waiting.push(scope.spawn(move || write(repo)));
            // One after the other, so that the last ones are those that wait for a place.
            thread::sleep(Duration::from_millis(100));
        }
        thread::sleep(Duration::from_millis(500));
        // To a new repository, and to one that the first address waits to write to.
        for repo in [REPO, &repos[STORING.total + 1]] {
            let begin = Instant::now();
            assert_eq!(s.write_from("2.2.2.2", repo, &intent("x")), "200", "{repo}");
            assert!(begin.elapsed() < PLACE_TIME, "{repo}");
        }
        drop(locks);
        for w in waiting {
            assert_eq!(w.join().unwrap(), "200");
        }
    });
}

#[test]
fn writes_that_wait_for_one_repository_leave_places_for_other_repositories() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let m = membership("human:a", &a, "proposer", &s.root);
    let op = operation("human:a", 1);
    let better = signed(op.clone(), "human:a", &a);
    let repos = [REPO, "/acme/two"];
    let stores = repos.map(|repo| {
        assert_eq!(s.write_from("1.1.1.1", repo, &m), "200");
        let store = ObjectStore::new(data.path().join(&repo[1..]));
        store.put(&op.clone().into()).unwrap();
        store
    });
    // Choosing between two copies waits for these locks.
    let locks = stores
        .each_ref()
        .map(|store| store.lock("pack", &Default::default()).unwrap());
    thread::scope(|scope| {
        let write = |address, repo| {
            let (s, better) = (&s, &better);
            let write = scope.spawn(move || s.write_from(address, repo, better));
            // One after the other, so that the first one has the turn.
            thread::sleep(Duration::from_millis(200));
            write
        };
        let mut waiting: Vec<_> = repos.map(|repo| write("1.1.1.1", repo)).into();
        for repo in repos {
            waiting.extend((0..STORING.address).map(|_| write("2.2.2.2", repo)));
        }
        for title in ["x", "y"] {
            let begin = Instant::now();
            let status = s.write_from("2.2.2.2", "/acme/other", &intent(title));
            assert_eq!(status, "200");
            assert!(begin.elapsed() < PLACE_TIME);
        }
        assert!(waiting.iter().all(|w| !w.is_finished()));
        drop(locks);
        for w in waiting {
            assert_eq!(w.join().unwrap(), "200");
        }
    });
}

#[test]
fn waiters_of_one_address_leave_places_for_the_others() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    s.enlist("human:a", "proposer");
    let wait = "GET /acme/web/events?since=1&timeoutMs=20000 HTTP/1.1\r\n\r\n";
    let _waiting: Vec<_> = (0..WAITING.address)
        .map(|_| s.begin("1.1.1.1", wait))
        .collect();
    thread::sleep(Duration::from_millis(500));
    let look = "GET /acme/web/events?since=1&timeoutMs=10 HTTP/1.1\r\n\r\n";
    assert_eq!(s.status_from("1.1.1.1", look), "503");
    assert_eq!(s.status_from("2.2.2.2", look), "200");
}

#[test]
fn a_large_answer_that_nobody_takes_uses_the_share_of_its_address() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let large = json!({ "type": "blob", "data": "eHh4".repeat(1_900_000), "encoding": "base64" });
    assert_eq!(s.post("human:a", &a, "/objects", &large).status, 200);
    let get = format!("GET /acme/web/objects/{} HTTP/1.1\r\n\r\n", oid(&large));
    let n = SENDING.address * 1024 / 7_600_000;
    let _held: Vec<_> = (0..n).map(|_| s.begin("1.1.1.1", &get)).collect();
    thread::sleep(Duration::from_secs(2));
    assert_eq!(s.status_from("1.1.1.1", &get), "503");
    assert_eq!(s.status_from("2.2.2.2", &get), "200");
    let small = "GET /acme/web/have HTTP/1.1\r\n\r\n";
    assert_eq!(s.status_from("1.1.1.1", small), "200");
    assert_eq!(
        s.get(&format!("/objects/{}", oid(&large))).body["data"],
        large["data"]
    );
}

#[test]
fn answers_that_nobody_takes_do_not_keep_others_from_reading() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let large = json!({ "type": "blob", "data": "eHh4".repeat(1_900_000), "encoding": "base64" });
    assert_eq!(s.post("human:a", &a, "/objects", &large).status, 200);
    let get = format!("GET /acme/web/objects/{} HTTP/1.1\r\n\r\n", oid(&large));
    let have = "GET /acme/web/have HTTP/1.1\r\n\r\n";
    // As many addresses as it takes to use all places for reading.
    let hoarders = ["1.1.1.1", "1.1.1.2"];
    assert!(hoarders.len() * READING.address >= READING.total);
    let n = SENDING.address * 1024 / 7_600_000;
    let begin_all = |n: usize| -> Vec<_> {
        let each = hoarders.iter().flat_map(|a| vec![*a; n]);
        each.map(|address| s.begin(address, &get)).collect()
    };
    let _held = begin_all(n);
    thread::sleep(Duration::from_secs(2));
    let _more = begin_all(READING.address);
    thread::sleep(Duration::from_secs(1));
    let begin = Instant::now();
    assert_eq!(s.status_from("2.2.2.2", &get), "200");
    // Nor do they keep the same address from what is small.
    assert_eq!(s.status_from("1.1.1.1", have), "200");
    assert!(begin.elapsed() < Duration::from_secs(2));
}

#[test]
fn a_read_waits_for_room_to_send_its_answer() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let large = json!({ "type": "blob", "data": "eHh4".repeat(1_900_000), "encoding": "base64" });
    assert_eq!(s.post("human:a", &a, "/objects", &large).status, 200);
    let get = format!("GET /acme/web/objects/{} HTTP/1.1\r\n\r\n", oid(&large));
    let n = SENDING.address * 1024 / 7_600_000;
    let held: Vec<_> = (0..n).map(|_| s.begin("1.1.1.1", &get)).collect();
    thread::sleep(Duration::from_secs(2));
    thread::scope(|scope| {
        let (s, get) = (&s, &get);
        let waits = scope.spawn(move || s.status_from("1.1.1.1", get));
        thread::sleep(Duration::from_secs(1));
        assert!(!waits.is_finished());
        drop(held);
        assert_eq!(waits.join().unwrap(), "200");
    });
}

#[test]
fn a_body_that_takes_too_long_is_not_waited_for() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    s.enlist("human:a", "proposer");
    let begin = Instant::now();
    assert_eq!(s.status_from("1.1.1.1", FETCH), "408");
    let took = begin.elapsed();
    assert!(took >= BODY_TIME && took < BODY_TIME + Duration::from_secs(5));
}

#[test]
fn only_members_learn_how_a_repository_is() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "reader");
    let public = s.get("/version").body;
    let counts = [
        "packFailed",
        "unappliedRedactions",
        "unconfirmedObjects",
        "unverifiedMemberships",
    ];
    for name in counts {
        assert!(public.get(name).is_none(), "{name}");
        assert!(s.state("human:a", &a).get(name).is_some(), "{name}");
    }
    // Whoever is none still learns what the server can do.
    let stranger = generate_keypair().unwrap();
    assert_eq!(s.state("human:a", &stranger), public);
    let r = s.send("GET", "/acme/web/version", Some("nonsense"), "");
    assert_eq!((r.status, r.body), (200, public.clone()));
    let r = s.send("GET", "/acme/none/version", None, "");
    assert_eq!((r.status, r.body), (200, public));
}

#[test]
fn only_members_learn_what_is_unconfirmed() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "reader");
    let ask = |repo: &str, auth: Option<(&str, &Keypair)>| {
        let auth = auth.map(|(who, key)| credential(who, key, "GET", repo, "/unconfirmed", ""));
        let to = format!("{repo}/unconfirmed");
        s.send("GET", &to, auth.as_deref(), "").status
    };
    let stranger = generate_keypair().unwrap();
    for repo in [REPO, "/acme/none"] {
        assert_eq!(ask(repo, None), 401, "{repo}");
        assert_eq!(ask(repo, Some(("human:a", &stranger))), 401, "{repo}");
        assert_eq!(ask(repo, Some(("root", &s.root))), 200, "{repo}");
    }
    assert_eq!(ask(REPO, Some(("human:a", &a))), 200);
}

#[test]
fn settings_of_a_proxy_that_do_not_fit_are_told_once() {
    let dir = TempDir::new().unwrap();
    let keys = dir.path().join("root.pem");
    fs::write(&keys, generate_keypair().unwrap().public_key).unwrap();
    let log_of = |proxies: &str, headers: &[&str]| {
        let mut server = Command::new(env!("CARGO_BIN_EXE_avcs-server"))
            .env("AVCS_SERVER_ROOT_KEYS", &keys)
            .env("AVCS_SERVER_DATA", dir.path().join("data"))
            .env("AVCS_SERVER_PROXIES", proxies)
            .env("PORT", "0")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        let mut out = BufReader::new(server.stdout.take().unwrap());
        out.read_line(&mut line).unwrap();
        let address = line.split_once("http://").unwrap().1;
        let address = address.split_whitespace().next().unwrap();
        for header in headers {
            let path = if *header == "health" {
                "/healthz"
            } else {
                "/a/b/have"
            };
            let header = header.strip_prefix("health").unwrap_or(header);
            let mut s = TcpStream::connect(address).unwrap();
            write!(
                s,
                "GET {path} HTTP/1.1\r\nconnection: close\r\nhost: x\r\n{header}\r\n"
            )
            .unwrap();
            s.read_to_end(&mut Vec::new()).unwrap();
        }
        server.kill().unwrap();
        let log = server.wait_with_output().unwrap().stderr;
        String::from_utf8(log).unwrap()
    };
    let (none, good) = ("", "X-Forwarded-For: 1.1.1.1\r\n");
    let (port, own) = (
        "X-Forwarded-For: 1.1.1.1:80\r\n",
        "X-Forwarded-For: 127.0.0.1\r\n",
    );
    for (proxies, header, says) in [
        ("", good, "says that it is a proxy"),
        ("10.0.0.1", good, "says that it is a proxy"),
        ("127.0.0.1", none, "sends no X-Forwarded-For"),
        ("127.0.0.1", port, "does not end with an address"),
        (
            "127.0.0.1",
            own,
            "names only addresses in AVCS_SERVER_PROXIES",
        ),
    ] {
        let log = log_of(proxies, &[header, header]);
        assert_eq!(log.matches("warning").count(), 1, "{log}");
        assert!(log.contains(says), "{log}");
    }
    assert_eq!(log_of("127.0.0.1", &[good, "health"]), "");
}

#[test]
fn a_shared_answer_goes_only_to_who_may_read() {
    let data = TempDir::new().unwrap();
    let s = start_as(
        data.path(),
        generate_keypair().unwrap(),
        ReadAccess::Members,
    );
    let a = s.enlist("human:a", "reader");
    let stranger = generate_keypair().unwrap();
    let ask = |key| {
        let auth = credential("human:a", key, "GET", REPO, "/sync", "");
        s.send("GET", "/acme/web/sync", Some(&auth), "").status
    };
    assert_eq!([ask(&a), ask(&stranger), ask(&a)], [200, 401, 200]);
    assert_eq!(s.get("/sync").status, 401);
}

#[test]
fn a_body_that_takes_much_memory_is_refused() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let heavy = json!({ "type": "x", "list": vec![json!({ "": 0 }); 60_000] });
    for (path, body) in [
        ("/objects", heavy.clone()),
        ("/objects/batch", json!({ "objects": [heavy] })),
    ] {
        let r = s.post("human:a", &a, path, &body);
        assert_eq!((r.status, &r.body["limit"]), (413, &json!("bodyMemory")));
    }
    // A list of as many oids as fit in a body.
    let list: Vec<_> = (0..180_000)
        .map(|n| format!("operation_{n:032x}"))
        .collect();
    let long = json!({ "type": "x", "list": list });
    assert_eq!(s.post("human:a", &a, "/objects", &long).status, 200);
    let got = s.get(&format!("/objects/{}", oid(&long))).body;
    assert_eq!(got["list"], long["list"]);
}

#[test]
fn the_server_ends_with_a_request_that_is_never_finished() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let _half = s.begin("1.1.1.1", "GET /acme/web/have HTTP/1.1\r\nx-more: ");
    thread::sleep(Duration::from_millis(200));
    let begin = Instant::now();
    drop(s);
    assert!(begin.elapsed() < STOP_TIME + Duration::from_secs(5));
}

#[test]
fn only_a_root_makes_a_repository_and_reading_makes_none() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    for (path, empty) in [
        ("/have", json!([])),
        ("/sync", json!({ "oids": [], "cursor": 0 })),
        ("/refs", json!({ "refs": {} })),
        ("/landed", json!({ "landed": [] })),
        (
            "/events?timeoutMs=10",
            json!({ "cursor": 0, "oids": [], "refs": {} }),
        ),
    ] {
        let r = s.get(path);
        assert_eq!((r.status, r.body), (200, empty), "{path}");
    }
    let key = generate_keypair().unwrap();
    assert_eq!(
        s.post("human:a", &key, "/objects", &intent("x")).status,
        401
    );
    assert!(!data.path().join("acme").exists());
    s.enlist("human:a", "proposer");
    assert!(data.path().join("acme/web/.avcs").is_dir());
}

#[test]
fn a_type_and_a_name_have_a_form() {
    let data = TempDir::new().unwrap();
    let inner = data.path().join("data");
    let s = start_as(&inner, generate_keypair().unwrap(), ReadAccess::Public);
    let a = s.enlist("human:a", "proposer");
    let files = || {
        let mut found = Vec::new();
        let mut dirs = vec![data.path().to_owned()];
        while let Some(d) = dirs.pop() {
            for e in fs::read_dir(d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    dirs.push(p)
                } else {
                    found.push(p)
                }
            }
        }
        found.sort();
        found
    };
    let before = files();
    let long = "a".repeat(65);
    for kind in ["", "A", "é", long.as_str()] {
        let r = s.post("human:a", &a, "/objects", &json!({ "type": kind }));
        assert_eq!(r.status, 400, "{kind:?}");
        let r = s.post(
            "human:a",
            &a,
            "/objects/batch",
            &json!({ "objects": [{ "type": kind }] }),
        );
        assert_eq!(r.body["results"][0]["status"], "rejected", "{kind:?}");
    }
    assert_eq!(files(), before);
    for path in ["/acme/.web/have", "/acme/w%65b/have", "/acme/a+b/have"] {
        assert!(
            matches!(s.send("GET", path, None, "").status, 400 | 404),
            "{path}"
        );
    }
    for oid in [
        "HEAD",
        "intent_x",
        "Intent_00000000000000000000000000000000",
    ] {
        assert_eq!(s.get(&format!("/objects/{oid}")).status, 404, "{oid}");
    }
}

#[test]
fn a_signature_has_a_form() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let with = |mut o: Json, sig: Json| {
        o["sig"] = sig;
        o
    };
    let sig = |id: usize, alg: usize, sig: usize| {
        let text = |n| "x".repeat(n);
        json!({ "keyId": text(id), "alg": text(alg), "sig": text(sig) })
    };
    let (id, alg, len) = (SIG_KEY_ID_BYTES, SIG_ALG_BYTES, SIG_BYTES);
    let mut more = sig(1, 1, 1);
    more["more"] = "x".into();
    let bad = [
        sig(id + 1, 1, 1),
        sig(1, alg + 1, 1),
        sig(1, 1, len + 1),
        more,
        json!({ "keyId": "x", "sig": "x" }),
        json!({ "keyId": "x", "alg": "x", "sig": ["x"] }),
        json!({ "keyId": "x", "alg": "x", "other": "x" }),
        json!({}),
        json!([]),
        json!("x"),
        json!(null),
    ];
    let before = s.get("/have").body;
    let bad = bad.map(|sig| with(intent("x"), sig));
    let of_blob = signed(blob("x"), "human:a", &a);
    for o in bad.into_iter().chain([of_blob]) {
        let one = s.post("human:a", &a, "/objects", &o);
        assert_eq!(one.status, 400, "{o}");
        let batch = json!({ "objects": [o] });
        let r = s.post("human:a", &a, "/objects/batch", &batch).body;
        let r = &r["results"][0];
        assert_eq!(r["status"], "rejected", "{batch}");
        assert_eq!(r["reason"], one.body["error"]);
    }
    assert_eq!(s.get("/have").body, before);
    let good = [
        with(intent("longest"), sig(id, alg, len)),
        signed(intent("signed"), "human:a", &a),
        intent("without"),
        blob("without"),
    ];
    let r = s.post("human:a", &a, "/objects/batch", &json!({ "objects": good }));
    for (r, o) in r.body["results"].as_array().unwrap().iter().zip(&good) {
        assert_eq!(
            (&r["status"], &r["oid"]),
            (&json!("stored"), &json!(oid(o)))
        );
        assert_eq!(s.post("human:a", &a, "/objects", o).status, 200, "{o}");
    }
}

#[test]
fn signed_objects_need_the_signature_and_the_role_of_who_they_name() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let b = s.enlist("human:b", "reviewer");
    let c = s.enlist("human:c", "admin");
    let put = |o: &Json| s.post("human:a", &a, "/objects", o).status;

    let op = operation("human:a", 1);
    assert_eq!(put(&op), 403);
    assert_eq!(put(&signed(op.clone(), "human:a", &b)), 403);
    assert_eq!(put(&signed(op, "human:a", &a)), 200);
    // One member may pass on what another one signed.
    assert_eq!(put(&signed(operation("human:b", 2), "human:b", &b)), 200);

    assert_eq!(put(&signed(decision("human:a"), "human:a", &a)), 403);
    assert_eq!(put(&signed(decision("human:b"), "human:b", &b)), 200);
    let by = |kind, who| json!({ "type": kind, "by": who });
    assert_eq!(put(&signed(by("approval", "human:a"), "human:a", &a)), 403);
    assert_eq!(put(&signed(by("approval", "human:b"), "human:b", &b)), 200);
    assert_eq!(put(&signed(by("override", "human:b"), "human:b", &b)), 403);
    assert_eq!(put(&signed(by("override", "human:c"), "human:c", &c)), 200);
    assert_eq!(put(&evidence("human:b")), 403);

    let release = |names: Vec<String>| json!({ "type": "release", "signedBy": names });
    let some = |n: usize| {
        (0..n)
            .map(|i| format!("human:{i}"))
            .chain(["human:b".into()])
            .collect()
    };
    assert_eq!(put(&signed(release(some(63)), "human:b", &b)), 200);
    assert_eq!(put(&signed(release(some(64)), "human:b", &b)), 413);
    for kind in ["integration", "protection", "policy"] {
        assert_eq!(
            put(&signed(by(kind, "human:a"), "human:a", &a)),
            403,
            "{kind}"
        );
    }
}

#[test]
fn memberships_come_from_a_root_by_way_of_an_admin() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let c = s.enlist("human:c", "admin");
    let key = generate_keypair().unwrap();
    let good = membership("human:n", &key, "proposer", &s.root);
    assert_eq!(s.post("human:a", &a, "/objects", &good).status, 403);
    let own = membership("human:a", &a, "admin", &a);
    assert_eq!(s.post("human:c", &c, "/objects", &own).status, 403);
    let mut unsigned = good.clone();
    unsigned.as_object_mut().unwrap().remove("sig");
    assert_eq!(s.post("human:c", &c, "/objects", &unsigned).status, 403);

    // A new member counts for the rest of the same request, whatever the order.
    let op = signed(operation("human:n", 1), "human:n", &key);
    let r = s.post(
        "human:c",
        &c,
        "/objects/batch",
        &json!({ "objects": [op, good] }),
    );
    assert_eq!(r.body["results"][0]["status"], "stored", "{}", r.body);
    assert_eq!(s.get("/refs").body["refs"]["member:human:n"], oid(&good));

    // So does a revocation. What the member did before stays.
    let ended = revocation("human:n", &key, "proposer", &s.root);
    let op = signed(operation("human:n", 2), "human:n", &key);
    let r = s.post(
        "human:c",
        &c,
        "/objects/batch",
        &json!({ "objects": [op, ended] }),
    );
    assert_eq!(r.body["results"][0]["status"], "rejected");
    assert_eq!(s.get("/refs").body["refs"]["member:human:n"], oid(&ended));
    // Storing the membership again does not bring the member back.
    assert_eq!(s.post("human:c", &c, "/objects", &good).status, 200);
    assert_eq!(s.get("/refs").body["refs"]["member:human:n"], oid(&ended));
    assert_eq!(
        s.post("human:n", &key, "/objects", &intent("x")).status,
        401
    );
}

#[test]
fn a_revocation_stored_by_another_process_counts_at_once() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    assert_eq!(s.post("human:a", &a, "/objects", &intent("x")).status, 200);
    let root = PublicKey::from_pem(&s.root.public_key).unwrap();
    let store = ObjectStore::new(data.path().join("acme/web")).with_roots([root]);
    store
        .put(&revocation("human:a", &a, "proposer", &s.root).into())
        .unwrap();
    assert_eq!(s.post("human:a", &a, "/objects", &intent("y")).status, 401);
}

/// Call `f` while nobody can write to the log of the repository. `None` for root, who always can.
fn with_the_log_shut<T>(data: &TempDir, f: impl FnOnce() -> T) -> Option<T> {
    let log = data.path().join("acme/web/.avcs/objlog");
    let allow = |mode| {
        let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
        fs::set_permissions(&log, mode).unwrap();
    };
    allow(0o400);
    let is_shut = fs::OpenOptions::new().append(true).open(&log).is_err();
    let done = is_shut.then(f);
    allow(0o600);
    done
}

/// Members, and more in the log after them than is read again.
fn with_a_longer_log(data: &TempDir) -> (Server, Keypair, Keypair) {
    let s = start(data);
    let [a, b] = ["human:a", "human:b"].map(|who| s.enlist(who, "proposer"));
    for n in 0..8 {
        let r = s.post("human:a", &a, "/objects", &intent(&format!("{n}")));
        assert_eq!(r.status, 200);
    }
    (s, a, b)
}

#[test]
fn the_members_are_up_to_date_after_a_write() {
    let data = TempDir::new().unwrap();
    let (s, a, b) = with_a_longer_log(&data);
    let write =
        |who, key: &Keypair, title: &str| s.post(who, key, "/objects", &intent(title)).status;
    let put = |m| s.post("root", &s.root, "/objects", m).status;

    let end = revocation("human:a", &a, "proposer", &s.root);
    let Some(status) = with_the_log_shut(&data, || put(&end)) else {
        return;
    };
    assert_eq!(status, 500);
    assert_eq!(write("human:a", &a, "first"), 401);
    s.look_after();
    assert_eq!(write("human:a", &a, "looked after"), 401);
    assert_eq!(put(&end), 200);
    assert_eq!(write("human:a", &a, "again"), 401);
    s.look_after();
    assert_eq!(write("human:a", &a, "looked after again"), 401);

    for n in 0..8 {
        assert_eq!(write("human:b", &b, &format!("more {n}")), 200);
    }
    let c = generate_keypair().unwrap();
    let new = membership("human:c", &c, "proposer", &s.root);
    assert_eq!(with_the_log_shut(&data, || put(&new)), Some(500));
    assert_eq!(put(&new), 200);
    assert_eq!(write("human:c", &c, "new"), 200);
}

#[test]
fn the_members_are_up_to_date_after_a_redaction() {
    let data = TempDir::new().unwrap();
    let (s, a, b) = with_a_longer_log(&data);
    let write =
        |who, key: &Keypair, title: &str| s.post(who, key, "/objects", &intent(title)).status;

    let end = revocation("human:a", &a, "proposer", &s.root);
    let root = PublicKey::from_pem(&s.root.public_key).unwrap();
    let store = ObjectStore::new(data.path().join("acme/web")).with_roots([root]);
    let Some(put) = with_the_log_shut(&data, || store.put(&Value::from(end.clone()))) else {
        return;
    };
    put.unwrap_err();
    assert_eq!(s.post("root", &s.root, "/objects", &end).status, 200);
    assert_eq!(write("human:a", &a, "again"), 401);
    s.look_after();
    assert_eq!(write("human:a", &a, "looked after"), 401);
    assert_eq!(write("human:b", &b, "other"), 200);
}

#[test]
fn the_members_are_up_to_date_after_a_look() {
    let data = TempDir::new().unwrap();
    let (s, a, b) = with_a_longer_log(&data);
    let write =
        |who, key: &Keypair, title: &str| s.post(who, key, "/objects", &intent(title)).status;
    let content = json!({ "type": "blob", "data": "eAo=", "encoding": "base64" });
    let op = write_file("human:a", &a, "a.txt", &oid(&content), &[]);
    for object in [&content, &op] {
        assert_eq!(s.post("human:a", &a, "/objects", object).status, 200);
    }
    s.look_after();
    let state = || {
        let r = s.get("/reduced");
        assert_eq!(r.status, 200, "{}", r.body);
        (r.body["statuses"][oid(&op)].clone(), etag(&r))
    };
    let (before, tag) = state();
    assert_eq!(before, "accepted");

    let end = revocation("human:a", &a, "proposer", &s.root);
    replace_copy(&data.path().join("acme/web"), &end);
    s.look_after();
    assert_eq!(write("human:a", &a, "looked after"), 401);
    let unconfirmed = s.unconfirmed("human:b", &b);
    let unconfirmed = unconfirmed["oids"].as_array().unwrap();
    assert!(unconfirmed.contains(&json!(oid(&op))), "{unconfirmed:?}");
    let (after, new) = state();
    assert_ne!(after, before);
    assert_ne!(new, tag);
    assert_eq!(write("human:b", &b, "other"), 200);
}

#[test]
fn a_key_that_ended_stays_so_after_each_look() {
    let data = TempDir::new().unwrap();
    let (s, a, b) = with_a_longer_log(&data);
    let write =
        |who, key: &Keypair, title: &str| s.post(who, key, "/objects", &intent(title)).status;
    let repo = data.path().join("acme/web");
    let end = unsigned(revocation("human:a", &a, "proposer", &s.root));
    let file = file_of(&repo, &oid(&end));
    replace_copy(&repo, &end);
    s.look_at_members();
    assert_eq!(write("human:a", &a, "one"), 401);
    let text = fs::read(&file).unwrap();
    fs::remove_file(&file).unwrap();
    s.look_at_members();
    assert_eq!(write("human:a", &a, "two"), 500);
    // Whatever else there is.
    let c = generate_keypair().unwrap();
    replace_copy(&repo, &membership("human:c", &c, "proposer", &s.root));
    s.look_at_members();
    assert_eq!(write("human:a", &a, "three"), 500);
    let d = generate_keypair().unwrap();
    let new = membership("human:d", &d, "proposer", &s.root);
    assert_eq!(s.post("root", &s.root, "/objects", &new).status, 500);
    assert_eq!(write("human:a", &a, "four"), 500);

    fs::write(&file, text).unwrap();
    assert_eq!(write("human:a", &a, "five"), 401);
    assert_eq!(write("human:b", &b, "five"), 200);
    assert_eq!(write("human:c", &c, "five"), 200);
    // Once a root says the same, that is enough.
    let mut signed_later = revocation("human:a", &a, "reader", &s.root);
    signed_later["createdAt"] = "2026-01-03T00:00:00.000Z".into();
    signed_later.as_object_mut().unwrap().remove("sig");
    let signed_later = signed(signed_later, "root", &s.root);
    assert_eq!(
        s.post("root", &s.root, "/objects", &signed_later).status,
        200
    );
    fs::remove_file(&file).unwrap();
    s.look_at_members();
    assert_eq!(write("human:a", &a, "six"), 401);
    assert_eq!(write("human:b", &b, "six"), 200);
}

#[test]
fn what_somebody_decided_to_ignore_is_not_missed() {
    let data = TempDir::new().unwrap();
    let root = generate_keypair().unwrap();
    let a = generate_keypair().unwrap();
    let member = membership("human:a", &a, "proposer", &root);
    let end = unsigned(revocation("human:a", &a, "proposer", &root));
    other_program(data.path(), &[end.clone(), member.clone()], false);
    let decisions = json!({ "ignore": [oid(&end)], "count": [oid(&member)] });
    adopt(&data, &root, "acme/web", decisions).unwrap();
    let s = start_as(data.path(), root.clone(), ReadAccess::Public);
    let write = |title: &str| s.post("human:a", &a, "/objects", &intent(title)).status;
    s.look_at_members();
    assert_eq!(write("one"), 200);
    fs::remove_file(file_of(&data.path().join("acme/web"), &oid(&end))).unwrap();
    s.look_at_members();
    assert_eq!(write("two"), 200);
}

#[test]
fn a_cursor_counts_lines_that_are_left_out() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    s.post("human:a", &a, "/objects", &intent("one"));
    let first = s.get("/sync").body;
    let cursor = first["cursor"].as_u64().unwrap();
    assert_eq!(first["oids"].as_array().unwrap().len(), 2);

    let missing = "intent_00000000000000000000000000000000";
    let log = data.path().join("acme/web/.avcs/objlog");
    let mut file = fs::OpenOptions::new().append(true).open(log).unwrap();
    let one = oid(&intent("one"));
    write!(file, "{missing}\n{one}\n{one}\nnot an oid\n{one}").unwrap();
    let r = s.get(&format!("/sync?since={cursor}")).body;
    assert_eq!(r, json!({ "oids": [one], "cursor": cursor + 4 }));
    writeln!(file).unwrap();
    let r = s.get(&format!("/sync?since={}", cursor + 4)).body;
    assert_eq!(r, json!({ "oids": [one], "cursor": cursor + 5 }));
    let r = s.get(&format!("/sync?since={}", cursor + 5)).body;
    assert_eq!(r, json!({ "oids": [], "cursor": cursor + 5 }));
    let all = s.get("/sync?since=999999").body;
    assert_eq!(all["oids"].as_array().unwrap().len(), 2);
}

#[test]
fn a_better_copy_is_told_again() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let op = operation("human:a", 1);
    // As if it had been stored before signatures were asked for.
    ObjectStore::new(data.path().join("acme/web"))
        .put(&op.clone().into())
        .unwrap();
    let cursor = s.get("/sync").body["cursor"].as_u64().unwrap();
    assert_eq!(
        s.post(
            "human:a",
            &a,
            "/objects",
            &signed(op.clone(), "human:a", &a)
        )
        .status,
        200
    );
    let r = s.get(&format!("/sync?since={cursor}")).body;
    assert_eq!(r["oids"], json!([oid(&op)]));
    assert!(s.get(&format!("/objects/{}", oid(&op))).body["sig"].is_object());
}

#[test]
fn other_copies_are_limited() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let store = ObjectStore::new(data.path().join("acme/web"));
    let ops: Vec<_> = (0..129).map(|n| operation("human:a", n)).collect();
    let plain: Vec<Value> = ops.iter().cloned().map(Into::into).collect();
    store.put_many(&plain).unwrap();
    let ops: Vec<_> = ops.into_iter().map(|o| signed(o, "human:a", &a)).collect();
    let r = s.post("human:a", &a, "/objects/batch", &json!({ "objects": ops }));
    assert_eq!((r.status, &r.body["limit"]), (413, &json!("otherCopies")));
    for op in &ops[..60] {
        assert_eq!(s.post("human:a", &a, "/objects", op).status, 200);
    }
    let r = s.post("human:a", &a, "/objects", &ops[60]);
    assert_eq!(r.status, 429);
    assert!(r.head.contains("retry-after: 60"));
    // The same copy again is no other copy.
    assert_eq!(s.post("human:a", &a, "/objects", &ops[0]).status, 200);
}

#[test]
fn a_request_over_a_limit_names_it() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let limit = |r: Reply| (r.status, r.body["limit"].as_str().unwrap().to_owned());
    let long = json!({ "type": "blob", "data": "x".repeat(8 << 20) });
    assert_eq!(
        limit(s.post("human:a", &a, "/objects", &long)),
        (413, "bodyBytes".into())
    );
    let many = json!({ "objects": vec![0; 501] });
    assert_eq!(
        limit(s.post("human:a", &a, "/objects/batch", &many)),
        (413, "batchObjects".into())
    );
    let ask = json!({ "oids": vec!["a"; 4097] }).to_string();
    let r = s.send("POST", "/acme/web/objects/fetch", None, &ask);
    assert_eq!(limit(r), (413, "fetchOids".into()));
    let names = json!({ "workspaces": vec!["a"; 4097] });
    assert_eq!(
        limit(s.post("human:a", &a, "/landed", &names)),
        (413, "landedNames".into())
    );
}

#[test]
fn a_batch_of_too_many_stores_none_of_them() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let blob = |n| json!({ "type": "blob", "data": format!("{n:04}"), "encoding": "base64" });
    let mut blobs: Vec<_> = (0..501).map(blob).collect();
    let have = || s.get("/have").body.as_array().unwrap().len();
    let before = have();
    let send = |objects: &[Json]| {
        let batch = json!({ "objects": objects });
        s.post("human:a", &a, "/objects/batch", &batch)
    };
    let r = send(&blobs);
    let said = (r.status, &r.body["limit"], &r.body["max"]);
    assert_eq!(said, (413, &json!("batchObjects"), &json!(500)));
    assert_eq!(have(), before);
    blobs.pop();
    // More bytes are taken than clients are asked to keep to.
    blobs[0]["data"] = json!("YWJj".repeat(100_000));
    let r = send(&blobs);
    assert_eq!(r.status, 200);
    let results = r.body["results"].as_array().unwrap();
    assert!(results.iter().all(|r| r["status"] == "stored"));
    assert_eq!((results.len(), have()), (500, before + 500));
}

#[test]
fn landed_names_are_all_kept() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    thread::scope(|scope| {
        for i in 0..8 {
            let (s, a) = (&s, &a);
            scope.spawn(move || {
                let r = s.post(
                    "human:a",
                    a,
                    "/landed",
                    &json!({ "workspaces": [format!("w{i}")] }),
                );
                assert_eq!(r.status, 200);
            });
        }
    });
    let landed = s.get("/landed").body;
    assert_eq!(landed["landed"].as_array().unwrap().len(), 8);
    assert_eq!(
        s.post("human:a", &a, "/landed", &json!({ "workspaces": [1] }))
            .status,
        400
    );
}

#[test]
fn a_waiting_client_hears_of_a_write_and_of_the_end() {
    let data = TempDir::new().unwrap();
    let mut s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let cursor = s.get("/sync").body["cursor"].as_u64().unwrap();
    let begin = Instant::now();
    let path = format!("/events?since={cursor}&timeoutMs=20000");
    let r = thread::scope(|scope| {
        let waiting = scope.spawn(|| s.get(&path));
        thread::sleep(Duration::from_millis(200));
        s.post("human:a", &a, "/objects", &intent("x"));
        waiting.join().unwrap()
    });
    assert_eq!(r.body["oids"], json!([oid(&intent("x"))]));
    assert!(r.body["refs"]["member:human:a"].is_string());
    let quiet = format!("/events?since={}&timeoutMs=20", cursor + 1);
    assert_eq!(s.get(&quiet).body["oids"], json!([]));

    let stop = s.stop.take();
    let path = format!("/events?since={}&timeoutMs=20000", cursor + 1);
    thread::scope(|scope| {
        let waiting = scope.spawn(|| s.get(&path));
        thread::sleep(Duration::from_millis(200));
        drop(stop);
        assert_eq!(waiting.join().unwrap().status, 200);
    });
    assert!(begin.elapsed() < Duration::from_secs(10));
}

#[test]
fn reads_can_be_for_members_only() {
    let data = TempDir::new().unwrap();
    let s = start_as(
        data.path(),
        generate_keypair().unwrap(),
        ReadAccess::Members,
    );
    let r = s.enlist("human:r", "reader");
    let paths = [
        "/have",
        "/sync",
        "/refs",
        "/landed",
        "/events?timeoutMs=10",
        "/objects/x",
    ];
    for path in paths {
        assert_eq!(s.get(path).status, 401, "{path}");
        let below = path.split('?').next().unwrap();
        let auth = credential("human:r", &r, "GET", REPO, below, "");
        let status = s
            .send("GET", &format!("{REPO}{path}"), Some(&auth), "")
            .status;
        assert_eq!(
            status,
            if path == "/objects/x" { 404 } else { 200 },
            "{path}"
        );
    }
    assert_eq!(
        s.send("POST", "/acme/web/objects/fetch", None, "{}").status,
        401
    );
    assert_eq!(s.get("/version").status, 200);
}

#[test]
fn a_restart_keeps_everything_and_finishes_what_was_cut_off() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    s.post("human:a", &a, "/objects", &intent("x"));
    let root = s.root.clone();
    drop(s);
    let avcs = data.path().join("acme/web/.avcs");
    // A server that was killed: a temporary file, an object in no log, and a missing ref.
    let left = avcs.join("objects/00/x.json.tmp-1-1");
    fs::create_dir_all(left.parent().unwrap()).unwrap();
    fs::write(&left, "x").unwrap();
    let log = fs::read_to_string(avcs.join("objlog")).unwrap();
    let lines: Vec<_> = log.lines().collect();
    fs::write(avcs.join("objlog"), format!("{}\n", lines[0])).unwrap();
    let packing = avcs.with_file_name(".avcs-server.packing");
    fs::write(&packing, "").unwrap();
    for r in fs::read_dir(avcs.join("refs")).unwrap() {
        fs::remove_file(r.unwrap().path()).unwrap();
    }
    let s = start_as(data.path(), root, ReadAccess::Public);
    assert!(!left.exists() && !packing.exists());
    assert_eq!(s.get("/sync").body["oids"].as_array().unwrap().len(), 2);
    assert!(s.get("/refs").body["refs"]["member:human:a"].is_string());
    assert_eq!(s.post("human:a", &a, "/objects", &intent("y")).status, 200);
}

#[test]
fn a_repository_that_is_damaged_or_not_ours_is_not_served() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    s.post("human:a", &a, "/objects", &intent("x"));
    let root = s.root.clone();
    drop(s);
    let other = ObjectStore::new(data.path().join("acme/old"));
    other.init().unwrap();
    other.put(&intent("x").into()).unwrap();
    assert_eq!(
        s_version(&start_as(data.path(), root.clone(), ReadAccess::Public)),
        true
    );
    damage(data.path(), &oid(&intent("x")));
    let s = start_as(data.path(), root, ReadAccess::Public);
    for repo in ["/acme/web", "/acme/old"] {
        assert_eq!(s.send("GET", &format!("{repo}/have"), None, "").status, 503);
        let body = intent("y").to_string();
        let auth = credential("root", &s.root, "POST", repo, "/objects", &body);
        let r = s.send("POST", &format!("{repo}/objects"), Some(&auth), &body);
        assert_eq!(r.status, 503);
        // Nobody learns which one it is from another.
        let r = s.send("GET", &format!("{repo}/version"), None, "");
        assert_eq!(r.body, s.send("GET", "/acme/none/version", None, "").body);
        assert_eq!(r.body["unservedRepositories"], true);
    }
    // Others are.
    let m = membership("human:a", &a, "proposer", &s.root).to_string();
    let auth = credential("root", &s.root, "POST", "/acme/new", "/objects", &m);
    assert_eq!(
        s.send("POST", "/acme/new/objects", Some(&auth), &m).status,
        200
    );
}

fn s_version(s: &Server) -> Json {
    s.get("/version").body["unservedRepositories"].clone()
}

/// Cut off the file of an object in the repository that the tests use.
fn damage(data: &Path, oid: &str) {
    let file = file_of(&data.join("acme/web"), oid);
    let bytes = fs::read(&file).unwrap();
    fs::write(&file, &bytes[..bytes.len() / 2]).unwrap();
}

fn file_of(repo: &Path, oid: &str) -> PathBuf {
    let shard = &oid.rsplit_once('_').unwrap().1[..2];
    repo.join(format!(".avcs/objects/{shard}/{oid}.json"))
}

/// Store an object in the older form, without waiting for the disk.
fn write_json(repo: &Path, oid: &str, text: &str) {
    let file = file_of(repo, oid);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(file, text).unwrap();
}

/// Put `object` in the place of the copy that a store has, which needs no reason for it.
fn replace_copy(repo: &Path, object: &Json) {
    let dir = TempDir::new().unwrap();
    let other = ObjectStore::new(dir.path());
    other.init().unwrap();
    other.put(&object.clone().into()).unwrap();
    let to = file_of(repo, &oid(object));
    fs::create_dir_all(to.parent().unwrap()).unwrap();
    fs::copy(file_of(dir.path(), &oid(object)), to).unwrap();
}

fn root_of(key: &Keypair) -> [PublicKey; 1] {
    [PublicKey::from_pem(&key.public_key).unwrap()]
}

/// A repository of another program, with what `objects` holds, packed if `pack`.
fn other_program(data: &Path, objects: &[Json], pack: bool) {
    let store = ObjectStore::new(data.join("acme/web"));
    store.init().unwrap();
    let objects: Vec<Value> = objects.iter().map(|o| o.clone().into()).collect();
    store.put_many(&objects).unwrap();
    for m in objects
        .iter()
        .filter(|o| o.str_field("type") == Some("membership"))
    {
        let actor = m.str_field("actorId").unwrap_or_default();
        let oid = compute_oid("membership", m.as_obj().unwrap()).unwrap();
        store.set_ref(&format!("member:{actor}"), &oid).unwrap();
    }
    if pack {
        store.pack().unwrap();
    }
}

fn adopt(data: &TempDir, root: &Keypair, name: &str, decisions: Json) -> Result<(), String> {
    let decisions = Decisions::parse(&decisions.to_string())?;
    let roots = root_of(root);
    once_free(|| avcs_server::repos::adopt(data.path(), &roots, name, &decisions))
}

fn unsigned(mut o: Json) -> Json {
    o.as_object_mut().unwrap().remove("sig");
    o
}

/// The refs and blobs of a repository.
fn refs_and_blobs(repo: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = files(&repo.join(".avcs"));
    files.retain(|path, _| {
        let path = path.to_string_lossy();
        path.contains("/refs/") || path.contains("/blob_")
    });
    files
}

fn files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        match path.is_dir() {
            true => found.extend(files(&path)),
            false => _ = found.insert(path.clone(), fs::read(path).unwrap()),
        }
    }
    found
}

#[test]
fn a_repository_that_was_taken_over_is_read_and_written() {
    for pack in [false, true] {
        let data = TempDir::new().unwrap();
        let root = generate_keypair().unwrap();
        let [a, c, gone] = [(); 3].map(|()| generate_keypair().unwrap());
        let (one, two) = (blob("one"), blob("two"));
        let old = operation("human:old", 1);
        let objects = [
            membership("human:a", &a, "proposer", &root),
            membership("human:c", &c, "admin", &root),
            membership("human:g", &gone, "admin", &root),
            revocation("human:g", &gone, "admin", &root),
            one.clone(),
            two.clone(),
            old.clone(),
            redaction(&oid(&one), "r", "human:c", &c),
            redaction(&oid(&two), "r", "human:g", &gone),
        ];
        other_program(data.path(), &objects, pack);
        // Not by itself.
        let s = start_as(data.path(), root.clone(), ReadAccess::Public);
        assert_eq!(s.get("/have").status, 503);
        let busy = adopt(&data, &root, "acme/web", json!({}));
        assert!(busy.unwrap_err().contains("another server"));
        drop(s);
        for _ in 0..2 {
            adopt(&data, &root, "acme/web", json!({})).unwrap();
        }
        let s = start_as(data.path(), root, ReadAccess::Public);
        assert_eq!(s_version(&s), false);
        let have: BTreeSet<String> = serde_json::from_value(s.get("/have").body).unwrap();
        assert_eq!(have, objects.iter().map(oid).collect());
        let get = |o: &Json| s.get(&format!("/objects/{}", oid(o))).body;
        assert_eq!(get(&one)["redacted"], true);
        assert_eq!(get(&two)["data"], two["data"]);
        assert_eq!(
            s.post("human:g", &gone, "/objects", &intent("x")).status,
            401
        );
        assert_eq!(s.state("human:a", &a)["unappliedRedactions"], 1);
        // What nobody signed stays. It is not taken from a request, and hinders nothing else in it.
        let batch = json!({ "objects": [old, intent("x")] });
        let r = s.post("human:a", &a, "/objects/batch", &batch).body;
        assert_eq!(r["results"][0]["status"], "rejected");
        assert_eq!(r["results"][1]["status"], "stored");
        assert_eq!(get(&old)["lamport"], 1);
        // Nor did it rest on a key that is revoked.
        s.look_after();
        assert_eq!(
            s.unconfirmed("human:a", &a)["oids"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
}

#[test]
fn unusual_names_are_told_when_a_repository_is_taken_over() {
    let data = TempDir::new().unwrap();
    let [root, a, b] = [(); 3].map(|()| generate_keypair().unwrap());
    fs::write(data.path().join("root.pem"), &root.public_key).unwrap();
    let (long, escape) = ("x".repeat(129), "human:\u{1b}[2J\nb");
    let author = "é".repeat(65);
    let objects = [
        membership(&"y".repeat(128), &a, "proposer", &root),
        membership(&long, &a, "proposer", &root),
        membership(escape, &b, "proposer", &root),
        operation(&author, 1),
        // Each name is told once.
        operation(&author, 2),
        operation(escape, 3),
    ];
    other_program(data.path(), &objects, false);
    let done = Command::new(env!("CARGO_BIN_EXE_avcs-server"))
        .args(["adopt", "acme/web"])
        .env("AVCS_SERVER_ROOT_KEYS", data.path().join("root.pem"))
        .env("AVCS_SERVER_DATA", data.path())
        .output()
        .unwrap();
    let told = String::from_utf8(done.stderr).unwrap();
    assert!(done.status.success(), "{told}");
    assert!(told.contains(": 3 names of members or authors"), "{told}");
    assert_eq!(told.matches("the name ").count(), 3, "{told}");
    assert!(told.contains(&format!(
        "\"{}\"… of 129 bytes is in {}",
        "x".repeat(128),
        oid(&objects[1])
    )));
    let shown = r#"the name "human:\u{1b}[2J\nb" of 12 bytes is in "#;
    assert!(told.contains(shown), "{told}");
    assert!(told.contains(&format!("the name \"{author}\" of 130 bytes")));
    assert!(!told.contains('\u{1b}'));

    // They stay.
    let s = start_as(data.path(), root.clone(), ReadAccess::Public);
    assert_eq!(s.post(&long, &a, "/objects", &intent("x")).status, 200);
    drop(s);

    // Nothing is told where there is none.
    let data = TempDir::new().unwrap();
    fs::write(data.path().join("root.pem"), &root.public_key).unwrap();
    other_program(data.path(), &objects[..1], false);
    let done = Command::new(env!("CARGO_BIN_EXE_avcs-server"))
        .args(["adopt", "acme/web"])
        .env("AVCS_SERVER_ROOT_KEYS", data.path().join("root.pem"))
        .env("AVCS_SERVER_DATA", data.path())
        .output()
        .unwrap();
    assert!(done.status.success() && done.stderr.is_empty());
}

#[test]
fn a_repository_that_does_not_pass_is_not_taken_over() {
    let data = TempDir::new().unwrap();
    let root = generate_keypair().unwrap();
    other_program(data.path(), &[intent("x")], false);
    let file = file_of(&data.path().join("acme/web"), &oid(&intent("x")));
    let good = fs::read(&file).unwrap();
    damage(data.path(), &oid(&intent("x")));
    let take = |name: &str| adopt(&data, &root, name, json!({}));
    assert!(take("acme/web").unwrap_err().contains("damaged"));
    for name in ["acme/none", "acme", "../acme/web", "acme/web/x", "acme/.."] {
        assert!(take(name).is_err(), "{name}");
    }
    std::os::unix::fs::symlink(data.path().join("acme/web"), data.path().join("acme/link"))
        .unwrap();
    assert!(take("acme/link").is_err());
    let s = start_as(data.path(), root.clone(), ReadAccess::Public);
    assert_eq!(s.get("/have").status, 503);
    drop(s);
    fs::write(&file, good).unwrap();
    take("acme/web").unwrap();
    let s = start_as(data.path(), root.clone(), ReadAccess::Public);
    assert_eq!(s.get("/have").body, json!([oid(&intent("x"))]));
}

#[test]
fn what_a_ref_does_not_name_is_settled_before_anything_changes() {
    for pack in [false, true] {
        let data = TempDir::new().unwrap();
        let root = generate_keypair().unwrap();
        let [old, new, lower, again, ended, fresh] = [(); 6].map(|()| generate_keypair().unwrap());
        let blobs = ["one", "two", "three", "four"].map(blob);
        let first = [
            membership("human:o", &old, "admin", &root),
            membership("human:l", &lower, "admin", &root),
            membership("human:e", &ended, "admin", &root),
        ];
        let mut objects = first.to_vec();
        objects.extend([
            membership("human:o", &new, "admin", &root),
            membership("human:l", &lower, "reader", &root),
            unsigned(revocation("human:e", &ended, "admin", &root)),
        ]);
        objects.extend(blobs.clone());
        objects.extend([
            redaction(&oid(&blobs[0]), "r", "human:o", &old),
            redaction(&oid(&blobs[1]), "r", "human:l", &lower),
            redaction(&oid(&blobs[2]), "r", "human:e", &ended),
            redaction(&oid(&blobs[3]), "r", "human:o", &new),
        ]);
        other_program(data.path(), &objects, pack);
        let repo = data.path().join("acme/web");
        let left = repo.join(".avcs/objects/00/x.json.tmp-1-1");
        fs::create_dir_all(left.parent().unwrap()).unwrap();
        fs::write(&left, "x").unwrap();
        let before = files(&repo);
        let why = adopt(&data, &root, "acme/web", json!({})).unwrap_err();
        for (object, open) in [
            (0, true),
            (1, true),
            (2, true),
            (3, false),
            (4, false),
            (5, true),
        ] {
            assert_eq!(
                why.contains(&oid(&objects[object])),
                open,
                "{object}: {why}"
            );
        }
        assert_eq!(files(&repo), before);

        let store = [
            revocation("human:o", &old, "admin", &root),
            revocation("human:l", &lower, "admin", &root),
            membership("human:l", &again, "reader", &root),
            revocation("human:e", &ended, "admin", &root),
        ];
        // One is missing.
        let some = json!({ "store": store[..3] });
        let why = adopt(&data, &root, "acme/web", some).unwrap_err();
        assert!(why.contains("about 2 memberships"), "{why}");
        assert_eq!(files(&repo), before);
        // Refs and blobs change only once the mark is there.
        let before = refs_and_blobs(&repo);
        let in_the_way = repo.join(format!(".avcs/{MARK}.new"));
        fs::create_dir(&in_the_way).unwrap();
        adopt(&data, &root, "acme/web", json!({ "store": store })).unwrap_err();
        assert_eq!(refs_and_blobs(&repo), before);
        fs::remove_dir(&in_the_way).unwrap();
        adopt(&data, &root, "acme/web", json!({ "store": store })).unwrap();
        for n in 0..2 {
            let s = start_as(data.path(), root.clone(), ReadAccess::Public);
            let put = |who, key| {
                s.post(who, key, "/objects", &intent(&format!("{n}")))
                    .status
            };
            assert_eq!(put("human:o", &old), 401);
            assert_eq!(put("human:o", &new), 200);
            assert_eq!(put("human:l", &lower), 401);
            assert_eq!(put("human:l", &again), 403);
            assert_eq!(put("human:e", &ended), 401);
            let redacted = blobs.each_ref().map(|b| {
                let stored = s.get(&format!("/objects/{}", oid(b))).body;
                stored["redacted"] == true
            });
            assert_eq!(redacted, [false, false, false, true]);
            // Now an actor may have several keys, and that is no question at the next start.
            let more = membership("human:o", &fresh, "proposer", &root);
            assert_eq!(s.post("root", &root, "/objects", &more).status, 200);
            assert_eq!(put("human:o", &fresh), 200);
        }
        adopt(&data, &root, "acme/web", json!({})).unwrap();
    }
}

#[test]
fn every_membership_is_decided_about_by_its_oid() {
    for pack in [false, true] {
        let data = TempDir::new().unwrap();
        let root = generate_keypair().unwrap();
        let names: Vec<_> = (0..26).map(|n| format!("human:{n}")).collect();
        let keys: Vec<_> = names.iter().map(|_| generate_keypair().unwrap()).collect();
        let mut objects = Vec::new();
        for (name, key) in names.iter().zip(&keys) {
            objects.push(membership(name, key, "proposer", &root));
        }
        let mut ended = Vec::new();
        for (name, key) in names.iter().zip(&keys) {
            ended.push(unsigned(revocation(name, key, "proposer", &root)));
        }
        objects.extend(ended.clone());
        other_program(data.path(), &objects, pack);
        let ended: Vec<_> = ended.iter().map(oid).collect();
        let why = adopt(&data, &root, "acme/web", json!({})).unwrap_err();
        assert!(ended.iter().all(|oid| why.contains(oid)), "{why}");
        let some = json!({ "ignore": ended[..20] });
        let why = adopt(&data, &root, "acme/web", some).unwrap_err();
        for (n, oid) in ended.iter().enumerate() {
            assert_eq!(why.contains(oid), n >= 20, "{why}");
        }
        let signed: Vec<_> = (20..26)
            .map(|n| revocation(&names[n], &keys[n], "proposer", &root))
            .collect();
        // The refs point at the revocations, so they tell nothing about the memberships.
        let counted: Vec<_> = objects[..20].iter().map(oid).collect();
        let why = adopt(
            &data,
            &root,
            "acme/web",
            json!({ "ignore": ended[..20], "store": signed }),
        );
        let why = why.unwrap_err();
        assert!(counted.iter().all(|oid| why.contains(oid)), "{why}");
        let all = json!({ "ignore": ended[..20], "count": counted, "store": signed });
        adopt(&data, &root, "acme/web", all).unwrap();
        for _ in 0..2 {
            let s = start_as(data.path(), root.clone(), ReadAccess::Public);
            for (n, (name, key)) in names.iter().zip(&keys).enumerate() {
                let status = s.post(name, key, "/objects", &intent(name)).status;
                assert_eq!(status, if n < 20 { 200 } else { 401 }, "{name}");
            }
        }
    }
}

#[test]
fn a_revocation_of_another_program_closes_a_repository_that_was_taken_over() {
    for pack in [false, true] {
        let data = TempDir::new().unwrap();
        let root = generate_keypair().unwrap();
        let [a, second] = [(); 2].map(|()| generate_keypair().unwrap());
        let member = membership("human:a", &a, "admin", &root);
        let one = blob("one");
        other_program(data.path(), &[member, one.clone()], pack);
        adopt(&data, &root, "acme/web", json!({})).unwrap();
        let s = start_as(data.path(), root.clone(), ReadAccess::Public);
        let other = membership("human:a", &second, "proposer", &root);
        assert_eq!(s.post("root", &root, "/objects", &other).status, 200);
        // While the server runs, the key does not count from then on.
        let ended = unsigned(revocation("human:a", &a, "admin", &root));
        let red = redaction(&oid(&one), "r", "human:a", &a);
        other_program(data.path(), &[ended.clone(), red], pack);
        assert_eq!(s.post("human:a", &a, "/objects", &intent("x")).status, 401);
        drop(s);
        let repo = data.path().join("acme/web");
        let before = refs_and_blobs(&repo);
        let s = start_as(data.path(), root.clone(), ReadAccess::Public);
        assert_eq!(s.get("/have").status, 503);
        drop(s);
        assert_eq!(refs_and_blobs(&repo), before);
        let why = adopt(&data, &root, "acme/web", json!({})).unwrap_err();
        // The other key of the actor is not what the ref names, either.
        assert!(
            why.contains(&oid(&ended)) && why.contains(&oid(&other)),
            "{why}"
        );
        let signed = revocation("human:a", &a, "admin", &root);
        let decisions = json!({ "store": [signed], "count": [oid(&other)] });
        adopt(&data, &root, "acme/web", decisions).unwrap();
        let s = start_as(data.path(), root.clone(), ReadAccess::Public);
        assert_eq!(s.post("human:a", &a, "/objects", &intent("x")).status, 401);
        assert_eq!(
            s.post("human:a", &second, "/objects", &intent("x")).status,
            200
        );
        let stored = s.get(&format!("/objects/{}", oid(&one))).body;
        assert_eq!(stored["data"], one["data"]);
    }
}

#[test]
fn members_without_a_ref_are_named_and_can_be_counted() {
    let data = TempDir::new().unwrap();
    let root = generate_keypair().unwrap();
    let [a, b, c, d] = [(); 4].map(|()| generate_keypair().unwrap());
    let members = [
        membership("human:a", &a, "proposer", &root),
        membership("human:b", &b, "proposer", &root),
        membership("human:c", &c, "proposer", &root),
        membership("human:d", &d, "proposer", &root),
    ];
    other_program(data.path(), &members, false);
    let store = ObjectStore::new(data.path().join("acme/web"));
    let refs = files(&store.root().join("refs"));
    let named = refs
        .iter()
        .find(|(_, text)| **text == oid(&members[0]).as_bytes());
    fs::remove_file(named.unwrap().0).unwrap();
    // One that names another object, and one that names a membership no root signed.
    store.set_ref("member:human:b", &oid(&members[2])).unwrap();
    let other = unsigned(membership("human:c", &a, "admin", &root));
    store.put(&other.clone().into()).unwrap();
    store.set_ref("member:human:c", &oid(&other)).unwrap();
    let why = adopt(&data, &root, "acme/web", json!({})).unwrap_err();
    let named = members.each_ref().map(|m| why.contains(&oid(m)));
    assert_eq!(named, [true, true, true, false], "{why}");
    let oids: Vec<_> = members[..3].iter().map(oid).collect();
    adopt(&data, &root, "acme/web", json!({ "count": oids })).unwrap();
    let s = start_as(data.path(), root.clone(), ReadAccess::Public);
    for (who, key) in [
        ("human:a", &a),
        ("human:b", &b),
        ("human:c", &c),
        ("human:d", &d),
    ] {
        assert_eq!(s.post(who, key, "/objects", &intent(who)).status, 200);
    }
}

#[test]
fn a_membership_that_is_read_only_after_a_repair_is_named_too() {
    let data = TempDir::new().unwrap();
    let [root, old, new] = [(); 3].map(|()| generate_keypair().unwrap());
    let first = membership("human:a", &old, "admin", &root);
    let one = blob("one");
    let objects = [
        first.clone(),
        membership("human:a", &new, "admin", &root),
        one.clone(),
        redaction(&oid(&one), "r", "human:a", &old),
    ];
    other_program(data.path(), &objects, true);
    // A copy that is cut off hides the good one in the pack.
    let repo = data.path().join("acme/web");
    replace_copy(&repo, &first);
    damage(data.path(), &oid(&first));
    let before = refs_and_blobs(&repo);
    let why = adopt(&data, &root, "acme/web", json!({})).unwrap_err();
    assert!(why.contains(&oid(&first)), "{why}");
    assert_eq!(refs_and_blobs(&repo), before);
}

/// Leave `object` where a process that is killed can leave it: next to its place.
fn leave_aside(repo: &Path, object: &Json) {
    let dir = TempDir::new().unwrap();
    replace_copy(dir.path(), object);
    let mut to = file_of(repo, &oid(object)).into_os_string();
    to.push(".tmp.old-7");
    let to = PathBuf::from(to);
    fs::create_dir_all(to.parent().unwrap()).unwrap();
    fs::copy(file_of(dir.path(), &oid(object)), to).unwrap();
}

#[test]
fn a_membership_that_is_seen_only_after_cleaning_up_is_named_too() {
    for (pack, count) in [(false, false), (false, true), (true, false), (true, true)] {
        let data = TempDir::new().unwrap();
        let [root, old, new, b] = [(); 4].map(|()| generate_keypair().unwrap());
        let first = membership("human:a", &old, "admin", &root);
        let one = blob("one");
        let objects = [
            membership("human:a", &new, "admin", &root),
            one.clone(),
            redaction(&oid(&one), "r", "human:a", &old),
        ];
        other_program(data.path(), &objects, pack);
        let repo = data.path().join("acme/web");
        leave_aside(&repo, &first);
        let before = refs_and_blobs(&repo);
        // Also while others are stored.
        let more = membership("human:b", &b, "proposer", &root);
        for decisions in [json!({ "store": [more] }), json!({})] {
            let why = adopt(&data, &root, "acme/web", decisions).unwrap_err();
            assert!(why.contains(&oid(&first)), "{why}");
            assert_eq!(refs_and_blobs(&repo), before);
            assert!(!repo.join(".avcs").join(MARK).exists());
            assert!(!file_of(&repo, &oid(&more)).exists());
            // For the second round as in the first one.
            fs::remove_file(file_of(&repo, &oid(&first))).unwrap();
            leave_aside(&repo, &first);
        }
        let decisions = match count {
            true => json!({ "count": [oid(&first)] }),
            false => json!({ "store": [revocation("human:a", &old, "admin", &root)] }),
        };
        adopt(&data, &root, "acme/web", decisions).unwrap();
        for _ in 0..2 {
            let s = start_as(data.path(), root.clone(), ReadAccess::Public);
            let put = |key| s.post("human:a", key, "/objects", &intent("x")).status;
            assert_eq!((put(&old), put(&new)), (if count { 200 } else { 401 }, 200));
            let stored = s.get(&format!("/objects/{}", oid(&one))).body;
            assert_eq!(stored["redacted"] == true, count);
        }
    }
}

#[test]
fn a_membership_that_the_server_was_storing_when_it_was_killed_counts() {
    let data = TempDir::new().unwrap();
    let [root, a] = [(); 2].map(|()| generate_keypair().unwrap());
    let member = membership("human:a", &a, "proposer", &root);
    other_program(data.path(), &[unsigned(member.clone())], false);
    adopt(&data, &root, "acme/web", json!({})).unwrap();
    // The copy with the signature was about to take the place of the other one.
    leave_aside(&data.path().join("acme/web"), &member);
    for _ in 0..2 {
        let s = start_as(data.path(), root.clone(), ReadAccess::Public);
        assert_eq!(s.post("human:a", &a, "/objects", &intent("x")).status, 200);
    }
}

#[test]
fn all_memberships_are_open_where_a_ref_points_at_an_unsigned_revocation() {
    // Also if it happens to a repository that was taken over.
    for (pack, late) in [(false, false), (false, true), (true, false), (true, true)] {
        let data = TempDir::new().unwrap();
        let [root, a, again] = [(); 3].map(|()| generate_keypair().unwrap());
        let high = membership("human:a", &a, "admin", &root);
        let low = membership("human:a", &a, "reader", &root);
        let ended = unsigned(revocation("human:a", &a, "admin", &root));
        let [one, two] = ["one", "two"].map(blob);
        let red = redaction(&oid(&one), "r", "human:a", &a);
        let objects = [high.clone(), two, low.clone(), ended.clone(), one, red];
        let (first, rest) = objects.split_at(if late { 2 } else { 0 });
        if late {
            other_program(data.path(), first, pack);
            adopt(&data, &root, "acme/web", json!({})).unwrap();
        }
        other_program(data.path(), rest, pack);
        let repo = data.path().join("acme/web");
        let before = refs_and_blobs(&repo);
        let ignored = [oid(&ended)];
        let refused = |decisions: Json| {
            let why = adopt(&data, &root, "acme/web", decisions).unwrap_err();
            assert_eq!(refs_and_blobs(&repo), before);
            [&high, &low, &ended].map(|m| why.contains(&oid(m)))
        };
        assert_eq!(refused(json!({})), [true, true, true]);
        let why = adopt(&data, &root, "acme/web", json!({})).unwrap_err();
        assert!(why.contains("names the role Admin, which is not signed"));
        assert_eq!(refused(json!({ "ignore": ignored })), [true, true, false]);
        let some = json!({ "ignore": ignored, "count": [oid(&low)] });
        assert_eq!(refused(some), [true, false, false]);
        let decisions = json!({ "store": [
            revocation("human:a", &a, "admin", &root),
            membership("human:a", &again, "reader", &root),
        ] });
        adopt(&data, &root, "acme/web", decisions).unwrap();
        for _ in 0..2 {
            let s = start_as(data.path(), root.clone(), ReadAccess::Public);
            let put = |key| s.post("human:a", key, "/objects", &intent("x")).status;
            assert_eq!((put(&a), put(&again)), (401, 403));
            let stored = s.get(&format!("/objects/{}", oid(&objects[4]))).body;
            assert_eq!(stored["redacted"], Json::Null);
        }
    }
}

/// Names of actors for which there is no ref.
fn names_without_a_ref() -> [String; 5] {
    [
        "/".repeat(128),
        "한".repeat(10) + &"/".repeat(98),
        "human:a.tmp-1-2".into(),
        "x".repeat(203),
        "x".repeat(1000),
    ]
}

/// Whether `key` counts for `who`. The name may be one that no header can have, so somebody else
/// passes on what it signed.
fn counts(s: &Server, by: (&str, &Keypair), who: &str, key: &Keypair) -> bool {
    static NUMBER: AtomicU64 = AtomicU64::new(0);
    let n = NUMBER.fetch_add(1, Ordering::Relaxed);
    let new = signed(operation(who, n.try_into().unwrap()), "key", key);
    s.post(by.0, by.1, "/objects", &new).status == 200
}

/// The members that have a ref.
fn members_with_a_ref(s: &Server) -> Vec<String> {
    let refs = s.get("/refs").body["refs"].as_object().unwrap().clone();
    let names = refs.keys().filter_map(|name| name.strip_prefix("member:"));
    names.map(str::to_owned).collect()
}

#[test]
fn members_and_revocations_count_whether_or_not_there_is_a_ref() {
    let data = TempDir::new().unwrap();
    let mut s = start(&data);
    let root = s.root.clone();
    let send = |s: &Server, m: &Json| {
        let r = s.post("root", &root, "/objects", m);
        assert_eq!(r.status, 200, "{}", r.body);
    };
    let b = s.enlist("human:b", "proposer");
    let counts = |s: &Server, who: &str, key: &Keypair| counts(s, ("human:b", &b), who, key);
    // The longest that has one.
    let longest = "/".repeat(67) + "x";
    let last = s.enlist(&longest, "proposer");
    let [slashes, wide, temporary, ..] = names_without_a_ref();
    let without = [slashes, wide, temporary].map(|who| {
        let [gone, key] = [(); 2].map(|()| s.enlist(&who, "proposer"));
        send(&s, &revocation(&who, &gone, "proposer", &root));
        (who, gone, key)
    });
    // By whatever name a key is revoked, it counts no more.
    let others = ["한".repeat(68), "x".repeat(1000), "a\0b".into()].map(|who| {
        let member = format!("human:{}", who.len());
        let key = s.enlist(&member, "proposer");
        assert!(counts(&s, &member, &key));
        send(&s, &revocation(&who, &key, "proposer", &root));
        (member, key)
    });
    let mut later = Vec::new();
    for round in 0..3 {
        assert!(counts(&s, "human:b", &b));
        assert!(counts(&s, &longest, &last));
        for (who, gone, key) in &without {
            assert!(!counts(&s, who, gone) && counts(&s, who, key), "{who}");
        }
        for (who, key) in others.iter().chain(&later) {
            assert!(!counts(&s, who, key), "{who}");
        }
        // Everybody else comes and goes as before.
        let who = format!("human:later-{round}");
        let key = s.enlist(&who, "proposer");
        assert!(counts(&s, &who, &key));
        send(&s, &revocation(&who, &key, "proposer", &root));
        assert!(!counts(&s, &who, &key));
        later.push((who, key));
        let mut with: Vec<_> = others.iter().chain(&later).map(|(who, _)| who).collect();
        let b = "human:b".to_owned();
        with.extend([&b, &longest]);
        with.sort();
        assert_eq!(members_with_a_ref(&s).iter().collect::<Vec<_>>(), with);
        drop(s);
        s = start_as(data.path(), root.clone(), ReadAccess::Public);
        assert_eq!(s_version(&s), false);
    }
    // A key that is the last one of such a member can be revoked, too.
    for (who, _, key) in &without {
        send(&s, &revocation(who, key, "proposer", &root));
    }
    for _ in 0..2 {
        for (who, _, key) in &without {
            assert!(!counts(&s, who, key));
        }
        drop(s);
        s = start_as(data.path(), root.clone(), ReadAccess::Public);
    }
}

#[test]
fn members_without_a_ref_are_taken_over() {
    for is_marked in [false, true] {
        let data = TempDir::new().unwrap();
        let [root, b] = [(); 2].map(|()| generate_keypair().unwrap());
        let member = membership("human:b", &b, "admin", &root);
        other_program(data.path(), &[member], false);
        if is_marked {
            adopt(&data, &root, "acme/web", json!({})).unwrap();
        }
        let store = ObjectStore::new(data.path().join("acme/web"));
        let members = names_without_a_ref().map(|who| {
            let [gone, key] = [(); 2].map(|()| generate_keypair().unwrap());
            let new = membership(&who, &key, "proposer", &root);
            for m in [
                membership(&who, &gone, "admin", &root),
                revocation(&who, &gone, "admin", &root),
                new.clone(),
            ] {
                store.put(&m.into()).unwrap();
            }
            (who, gone, key, oid(&new))
        });
        if !is_marked {
            let doubt = unsigned(revocation(&"z".repeat(1000), &b, "admin", &root));
            store.put(&doubt.clone().into()).unwrap();
            // As for any member whom no ref names.
            let why = adopt(&data, &root, "acme/web", json!({})).unwrap_err();
            assert!(members.iter().all(|m| why.contains(&m.3)), "{why}");
            assert!(why.contains(&oid(&doubt)), "{why}");
            assert!(!why.contains(&"x".repeat(129)) && !why.contains(&"z".repeat(129)));
            let oids: Vec<_> = members.iter().map(|m| &m.3).collect();
            adopt(
                &data,
                &root,
                "acme/web",
                json!({ "count": oids, "ignore": [oid(&doubt)] }),
            )
            .unwrap();
        }
        for _ in 0..2 {
            let s = start_as(data.path(), root.clone(), ReadAccess::Public);
            for (who, gone, key, _) in &members {
                let counts = |key| counts(&s, ("human:b", &b), who, key);
                assert!(!counts(gone) && counts(key), "{who}");
            }
            assert_eq!(members_with_a_ref(&s), ["human:b"]);
        }
    }
}

#[test]
fn a_ref_that_this_server_would_not_write_is_read_and_removed_once_it_is_wrong() {
    let data = TempDir::new().unwrap();
    let [root, a, other] = [(); 3].map(|()| generate_keypair().unwrap());
    // Its file has the longest name that there can be.
    let who = "x".repeat(248);
    let repo = data.path().join("acme/web");
    let file = repo.join(format!(".avcs/refs/member:{who}"));
    let store = ObjectStore::new(&repo);
    store.init().unwrap();
    let member = membership(&who, &a, "admin", &root);
    let put = |m: &Json| {
        store.put(&m.clone().into()).unwrap();
        fs::write(&file, oid(m)).unwrap();
    };
    put(&member);
    // It names the one that counts, so nothing is left to decide.
    adopt(&data, &root, "acme/web", json!({})).unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), oid(&member));

    // As with any ref, a revocation that no root signed opens the question again.
    let ended = unsigned(revocation(&who, &a, "admin", &root));
    put(&ended);
    let why = adopt(&data, &root, "acme/web", json!({})).unwrap_err();
    assert!(why.contains(&oid(&member)) && why.contains(&oid(&ended)));
    let store = [
        revocation(&who, &a, "admin", &root),
        membership(&who, &other, "proposer", &root),
    ];
    adopt(&data, &root, "acme/web", json!({ "store": store })).unwrap();
    assert!(!file.exists());
    let s = start_as(data.path(), root.clone(), ReadAccess::Public);
    let write = |key: &Keypair| s.post(&who, key, "/objects", &intent("x")).status;
    assert_eq!((write(&a), write(&other)), (401, 200));
}

#[test]
fn the_log_tells_whom_no_ref_is_kept_for_and_which_ref_is_missing() {
    let data = TempDir::new().unwrap();
    let root = generate_keypair().unwrap();
    let (s, mut child, log) = start_apart(data.path(), &root);
    let b = s.enlist("human:b", "proposer");
    s.enlist("human:c", "proposer");
    let long = "/".repeat(128);
    s.enlist(&long, "proposer");
    let ended = revocation(
        &format!("\u{1b}[2J\n{}", "y".repeat(1000)),
        &b,
        "proposer",
        &root,
    );
    for _ in 0..2 {
        assert_eq!(s.post("root", &root, "/objects", &ended).status, 200);
    }
    child.kill().unwrap();
    child.wait().unwrap();
    let lines = |log: &Path, what: &str| {
        let log = fs::read_to_string(log).unwrap();
        assert!(!log.contains('\u{1b}'), "{log}");
        assert!(log.lines().all(|l| l.len() < 1000), "{log}");
        log.matches(what).count()
    };
    let shown = [
        format!("no ref is kept for the name \"{long}\" of 128 bytes. membership_"),
        format!(
            "no ref is kept for the name \"\\u{{1b}}[2J\\n{}\"… of 1005 bytes. {}",
            "y".repeat(123),
            oid(&ended)
        ),
    ];
    // Once for each, though the second one was sent twice.
    assert_eq!(shown.each_ref().map(|line| lines(&log, line)), [1, 1]);
    assert_eq!(lines(&log, "warning"), 2);

    fs::remove_file(data.path().join("acme/web/.avcs/refs/member:human:c")).unwrap();
    for missing in [1, 0] {
        let (_s, mut child, log) = start_apart(data.path(), &root);
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(shown.each_ref().map(|line| lines(&log, line)), [1, 1]);
        let points = "the ref member:<actor> of \"human:c\" points at nothing";
        assert_eq!(lines(&log, points), missing);
        assert_eq!(lines(&log, "points at"), missing);
    }
}

#[test]
fn a_ref_that_another_program_changed_is_told_once() {
    let data = TempDir::new().unwrap();
    let [root, a] = [(); 2].map(|()| generate_keypair().unwrap());
    let high = membership("human:a", &a, "admin", &root);
    let low = membership("human:a", &a, "reader", &root);
    fs::write(data.path().join("root.pem"), &root.public_key).unwrap();
    let log = || {
        let mut server = Command::new(env!("CARGO_BIN_EXE_avcs-server"))
            .env("AVCS_SERVER_ROOT_KEYS", data.path().join("root.pem"))
            .env("AVCS_SERVER_DATA", data.path())
            .env("PORT", "0")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(server.stdout.take().unwrap());
        out.read_line(&mut String::new()).unwrap();
        server.kill().unwrap();
        String::from_utf8(server.wait_with_output().unwrap().stderr).unwrap()
    };
    other_program(data.path(), std::slice::from_ref(&high), false);
    adopt(&data, &root, "acme/web", json!({})).unwrap();
    assert_eq!(log(), "");
    other_program(data.path(), std::slice::from_ref(&low), false);
    let told = log();
    assert_eq!(told.matches("warning").count(), 1, "{told}");
    let says = format!("points at {}, and is set to {}", oid(&low), oid(&high));
    assert!(told.contains(&says), "{told}");
    assert_eq!(log(), "");
}

#[test]
fn a_repository_of_an_earlier_version_is_taken_over() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let one = s.enlist("human:a", "proposer");
    let b = s.enlist("human:b", "proposer");
    let two = s.enlist("human:a", "reviewer");
    let root = s.root.clone();
    drop(s);
    fs::remove_file(data.path().join("acme/web/.avcs").join(MARK)).unwrap();
    // The ref names the higher role; about the other key it tells nothing.
    let why = adopt(&data, &root, "acme/web", json!({})).unwrap_err();
    let other = oid(&membership("human:a", &one, "proposer", &root));
    assert!(
        why.contains("about 1 memberships") && why.contains(&other),
        "{why}"
    );
    adopt(&data, &root, "acme/web", json!({ "count": [other] })).unwrap();
    let s = start_as(data.path(), root, ReadAccess::Public);
    for (who, key) in [("human:a", &one), ("human:a", &two), ("human:b", &b)] {
        assert_eq!(s.post(who, key, "/objects", &intent("x")).status, 200);
    }
}

#[test]
fn decisions_that_do_not_fit_are_refused() {
    let data = TempDir::new().unwrap();
    let [root, a, b] = [(); 3].map(|()| generate_keypair().unwrap());
    let member = membership("human:a", &a, "admin", &root);
    let ended = revocation("human:b", &b, "admin", &root);
    other_program(data.path(), &[member.clone(), ended.clone()], false);
    let before = refs_and_blobs(&data.path().join("acme/web"));
    let none = oid(&membership("human:b", &b, "admin", &root));
    for decisions in [
        json!([]),
        json!({ "ignored": [] }),
        json!({ "ignore": "x" }),
        json!({ "count": [1] }),
        json!({ "ignore": [none] }),
        json!({ "ignore": [oid(&member)] }),
        json!({ "ignore": [oid(&ended)] }),
        json!({ "count": [none] }),
        json!({ "count": [oid(&ended)] }),
        json!({ "store": [intent("x")] }),
        json!({ "store": [unsigned(ended.clone())] }),
        json!({ "store": [revocation("human:b", &b, "admin", &a)] }),
    ] {
        let result = adopt(&data, &root, "acme/web", decisions.clone());
        assert!(result.is_err(), "{decisions}");
    }
    assert_eq!(refs_and_blobs(&data.path().join("acme/web")), before);
    adopt(&data, &root, "acme/web", json!({ "count": [oid(&member)] })).unwrap();
}

#[test]
fn a_mark_counts_only_in_the_store_it_was_made_for() {
    let data = TempDir::new().unwrap();
    let dir = data.path().join("acme/web");
    // What a server leaves that is killed while it makes a repository.
    fs::create_dir_all(dir.join(".avcs-server.new")).unwrap();
    fs::write(dir.join(".avcs-server.new").join(MARK), "{\"format\":1}\n").unwrap();
    let s = start(&data);
    assert_eq!(s.get("/have").body, json!([]));
    let root = s.root.clone();
    drop(s);
    fs::write(dir.join(MARK), "{\"format\":1}\n").unwrap();
    fs::write(dir.join(".avcs-server.json"), "{\"format\":1}\n").unwrap();
    other_program(data.path(), &[intent("x")], false);
    let s = start_as(data.path(), root.clone(), ReadAccess::Public);
    assert_eq!(s.get("/have").status, 503);
    drop(s);
    fs::remove_dir_all(dir.join(".avcs")).unwrap();
    let s = start_as(data.path(), root, ReadAccess::Public);
    s.enlist("human:a", "proposer");
    assert!(dir.join(".avcs").join(MARK).exists() && !dir.join(".avcs-server.new").exists());
}

#[test]
fn what_others_stored_does_not_keep_a_repository_closed() {
    let data = TempDir::new().unwrap();
    let root = generate_keypair().unwrap();
    let stranger = generate_keypair().unwrap();
    let mut forged = revocation("human:x", &stranger, "admin", &root);
    forged["sig"]["sig"] = "x".into();
    let red = redaction(&oid(&blob("one")), "r", "human:x", &stranger);
    other_program(data.path(), &[intent("x"), blob("one"), forged, red], false);
    let objects = data.path().join("acme/web/.avcs/objects");
    // Records that nest too deeply for this server, and other files.
    let deep = |kind: &str| {
        let (open, close) = ("[".repeat(300), "]".repeat(300));
        let text = format!(r#"{{"type":"{kind}","x":{open}{close}}}"#);
        let oid = avcs_core::Outline::of(kind, text.as_bytes()).unwrap().oid;
        let text = text.replacen('{', &format!(r#"{{"oid":"{oid}","#), 1);
        write_json(&data.path().join("acme/web"), &oid, &text);
        oid
    };
    let deep = ["membership", "redaction", "operation"].map(deep);
    fs::write(objects.join("stray.json"), "{}").unwrap();
    adopt(&data, &root, "acme/web", json!({})).unwrap();
    let s = start_as(data.path(), root.clone(), ReadAccess::Public);
    let a = s.enlist("human:a", "proposer");
    for oid in &deep {
        assert_eq!(s.get(&format!("/objects/{oid}")).status, 404);
    }
    let mut oids = deep.to_vec();
    oids.push(oid(&intent("x")));
    let ask = json!({ "oids": oids }).to_string();
    let r = s.send("POST", "/acme/web/objects/fetch", None, &ask);
    assert_eq!(
        (r.status, r.body["objects"].as_array().unwrap().len()),
        (200, 1)
    );
    let state = s.state("human:a", &a);
    assert_eq!(state["unappliedRedactions"], 2);
    assert_eq!(state["unverifiedMemberships"], 2);
    s.look_after();
}

#[test]
fn a_membership_has_the_better_copies_read() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    s.enlist("human:z", "proposer");
    let root = s.root.clone();
    drop(s);
    let [a, c, stranger] = [(); 3].map(|()| generate_keypair().unwrap());
    let one = blob("one");
    let op = signed(operation("human:a", 1), "human:a", &a);
    let red = redaction(&oid(&one), "r", "human:c", &c);
    other_program(data.path(), &[op.clone(), red.clone(), one.clone()], true);
    let repo = data.path().join("acme/web");
    let mut unsigned = red.clone();
    unsigned.as_object_mut().unwrap().remove("sig");
    replace_copy(
        &repo,
        &signed(operation("human:a", 1), "human:a", &stranger),
    );
    replace_copy(&repo, &signed(unsigned, "human:c", &stranger));
    let s = start_as(data.path(), root.clone(), ReadAccess::Public);
    let sig = || s.get(&format!("/objects/{}", oid(&op))).body["sig"].clone();
    assert_ne!(sig(), op["sig"]);
    let repos = s.repos.as_ref().unwrap();
    let batch = json!({ "objects": [
        membership("human:a", &a, "proposer", &root), membership("human:c", &c, "admin", &root),
    ] });
    let before = s.get("/sync").body["cursor"].as_u64().unwrap();
    assert_eq!(s.post("root", &root, "/objects/batch", &batch).status, 200);
    assert_eq!(s.state("human:a", &a)["unappliedRedactions"], 1);
    repos.compare_copies();
    assert_eq!(sig(), op["sig"]);
    assert_eq!(s.state("human:a", &a)["unappliedRedactions"], 0);
    assert_eq!(
        s.get(&format!("/objects/{}", oid(&one))).body["redacted"],
        true
    );
    let news = s.get(&format!("/sync?since={before}")).body["oids"].to_string();
    assert!(news.contains(&oid(&op)) && news.contains(&oid(&red)));
    // Only a membership is a reason to look again.
    replace_copy(
        &repo,
        &signed(operation("human:a", 1), "human:a", &stranger),
    );
    assert_eq!(s.post("human:a", &a, "/objects", &intent("x")).status, 200);
    assert_eq!(s.post("root", &root, "/objects/batch", &batch).status, 200);
    repos.compare_copies();
    assert_ne!(sig(), op["sig"]);
}

#[test]
fn a_full_list_of_members_still_takes_revocations() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "admin");
    let root = s.root.clone();
    drop(s);
    let numbered = |n: usize| {
        let mut m = membership("human:b", &a, "reader", &root);
        m["createdAt"] = n.to_string().into();
        signed(m, "root", &root)
    };
    for n in 1..MEMBERSHIPS {
        let m = numbered(n);
        write_json(&data.path().join("acme/web"), &oid(&m), &m.to_string());
    }
    let s = start_as(data.path(), root.clone(), ReadAccess::Public);
    let new = membership("human:new", &a, "reader", &root);
    let r = s.post("root", &root, "/objects", &new);
    assert_eq!((r.status, &r.body["limit"]), (413, &json!("memberships")));
    // One that is there already is no news.
    let known = numbered(1);
    assert_eq!(s.post("root", &root, "/objects", &known).status, 200);
    let ended = revocation("human:a", &a, "admin", &root);
    assert_eq!(s.post("root", &root, "/objects", &ended).status, 200);
    assert_eq!(s.post("human:a", &a, "/objects", &intent("x")).status, 401);
}

#[test]
fn whatever_the_server_takes_can_be_stored_and_read() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    // Lists of one item, which take more room than the item: just below the limit of the server,
    // just above it, and around that of the store.
    let most = (BODY_MEMORY - 4096) / 160;
    let store = avcs_core::MAX_WEIGHT / 160;
    for (n, status) in [
        (most, 200),
        (most + 60, 413),
        (store - 12, 413),
        (store - 6, 413),
        (store, 413),
        (store + 60, 413),
    ] {
        let body = format!(
            r#"{{"type":"note","n":{n},"x":[{}]}}"#,
            vec!["[0]"; n].join(",")
        );
        let auth = credential("human:a", &a, "POST", REPO, "/objects", &body);
        let r = s.send("POST", "/acme/web/objects", Some(&auth), &body);
        assert_eq!(r.status, status, "{n}: {}", r.body);
        if status == 200 {
            let oid = r.body["oid"].as_str().unwrap();
            assert_eq!(s.get(&format!("/objects/{oid}")).status, 200);
        }
    }
}

/// Kill the command at any moment, and see whether the next one finds everything.
/// `AVCS_TEST_KILLS` tells how often.
#[test]
fn a_repository_can_be_taken_over_after_a_kill() {
    let kills = std::env::var("AVCS_TEST_KILLS").map_or(6, |n| n.parse().unwrap());
    let data = TempDir::new().unwrap();
    let root = generate_keypair().unwrap();
    let [a, gone, stranger] = [(); 3].map(|()| generate_keypair().unwrap());
    let ops: Vec<_> = (0..25)
        .map(|n| signed(operation("human:a", n), "human:a", &a))
        .collect();
    let blobs: Vec<_> = (0..25).map(|n| blob(&format!("content {n}"))).collect();
    let [admin, before] = [(); 2].map(|()| generate_keypair().unwrap());
    let kept = blob("kept");
    let ended = revocation("human:g", &gone, "admin", &root);
    let mut objects = vec![
        membership("human:a", &a, "proposer", &root),
        membership("human:c", &before, "admin", &root),
        membership("human:c", &admin, "admin", &root),
        membership("human:g", &gone, "admin", &root),
        ended.clone(),
        kept.clone(),
        redaction(&oid(&kept), "r", "human:c", &before),
    ];
    objects.extend(
        blobs
            .iter()
            .map(|b| redaction(&oid(b), "r", "human:c", &admin)),
    );
    objects.extend([&ops[..], &blobs[..]].concat());
    other_program(data.path(), &objects, true);
    // Worse copies hide the ones in the pack, also of the revocation.
    let repo = data.path().join("acme/web");
    for n in 0..25 {
        replace_copy(
            &repo,
            &signed(operation("human:a", n), "human:a", &stranger),
        );
    }
    let mut forged = ended.clone();
    forged["sig"]["sig"] = "x".into();
    replace_copy(&repo, &forged);
    let decisions = json!({ "store": [revocation("human:c", &before, "admin", &root)] });
    fs::write(data.path().join("decisions.json"), decisions.to_string()).unwrap();
    let untouched = refs_and_blobs(&repo);
    fs::write(data.path().join("root.pem"), &root.public_key).unwrap();
    let command = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_avcs-server"));
        command
            .args(["adopt", "--decisions"])
            .arg(data.path().join("decisions.json"))
            .arg("acme/web")
            .env("AVCS_SERVER_DATA", data.path())
            .env("AVCS_SERVER_ROOT_KEYS", data.path().join("root.pem"))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command
    };
    let mark = repo.join(".avcs").join(MARK);
    for n in 0..kills {
        let mut child = command().spawn().unwrap();
        thread::sleep(Duration::from_millis(20 + n * 37 % 400));
        _ = child.kill();
        let done = child.wait().unwrap().success();
        assert!(done || !mark.exists() || is_whole(&mark));
        assert!(mark.exists() || refs_and_blobs(&repo) == untouched);
    }
    // Locks of the dead expire first.
    assert!(command().status().unwrap().success());
    let s = start_as(data.path(), root.clone(), ReadAccess::Public);
    let have: BTreeSet<String> = serde_json::from_value(s.get("/have").body).unwrap();
    objects.push(revocation("human:c", &before, "admin", &root));
    assert_eq!(have, objects.iter().map(oid).collect());
    let stored = s.get(&format!("/objects/{}", oid(&kept))).body;
    assert_eq!(stored["data"], kept["data"]);
    for op in &ops {
        let stored = s.get(&format!("/objects/{}", oid(op))).body;
        assert_eq!(stored["sig"], op["sig"]);
    }
    for blob in &blobs {
        let stored = s.get(&format!("/objects/{}", oid(blob))).body;
        assert_eq!(stored["redacted"], true);
    }
    assert_eq!(
        s.post("human:g", &gone, "/objects", &intent("x")).status,
        401
    );
    assert_eq!(s.post("human:a", &a, "/objects", &intent("x")).status, 200);
}

fn is_whole(mark: &Path) -> bool {
    fs::read_to_string(mark).unwrap().ends_with("}\n")
}

#[test]
fn a_change_of_root_keys_is_told() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    drop(s);
    let s = start(&data);
    assert_eq!(s.state("root", &s.root)["unverifiedMemberships"], 1);
    assert_eq!(s.post("human:a", &a, "/objects", &intent("x")).status, 401);
    let again = membership("human:a", &a, "proposer", &s.root);
    assert_eq!(s.post("root", &s.root, "/objects", &again).status, 200);
    assert_eq!(s.state("human:a", &a)["unverifiedMemberships"], 0);
    assert_eq!(s.post("human:a", &a, "/objects", &intent("x")).status, 200);
}

#[test]
fn one_server_has_the_data_directory() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let root = PublicKey::from_pem(&s.root.public_key).unwrap();
    assert!(
        Repos::open(data.path(), &[root])
            .unwrap_err()
            .contains("another server")
    );
}

fn blob(text: &str) -> Json {
    json!({ "type": "blob", "data": avcs_core::base64::encode(text.as_bytes()), "encoding": "base64" })
}

fn redaction(blob: &str, reason: &str, by: &str, key: &Keypair) -> Json {
    let r = json!({
        "type": "redaction", "blobOid": blob, "sha256": "", "length": 1, "reason": reason, "by": by,
        "createdAt": "2026-01-01T00:00:00.000Z",
    });
    signed(r, by, key)
}

#[test]
fn a_redaction_by_an_admin_evicts_the_blob_for_good() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let c = s.enlist("human:c", "admin");
    let (one, late) = (blob("one"), blob("late"));
    let at = |b: &Json| format!("/objects/{}", oid(b));
    assert_eq!(s.post("human:a", &a, "/objects", &one).status, 200);
    assert_eq!(s.get(&at(&one)).body["data"], one["data"]);

    // Only with the signature of an admin, and only for a blob.
    let put = |o: &Json| s.post("human:a", &a, "/objects", o).status;
    let good = redaction(&oid(&one), "r", "human:c", &c);
    let mut unsigned = good.clone();
    unsigned.as_object_mut().unwrap().remove("sig");
    assert_eq!(put(&unsigned), 403);
    assert_eq!(put(&redaction(&oid(&one), "r", "human:a", &a)), 403);
    assert_eq!(put(&redaction(&oid(&one), "r", "human:c", &a)), 403);
    assert_eq!(put(&redaction(&oid(&intent("x")), "r", "human:c", &c)), 400);
    assert_eq!(s.get(&at(&one)).body["data"], one["data"]);

    // Another member may pass it on, also ahead of the blob and in one request with it.
    let early = redaction(&oid(&late), "r", "human:c", &c);
    let batch = json!({ "objects": [good, early, late] });
    let r = s.post("human:a", &a, "/objects/batch", &batch);
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.get("unappliedRedactions").is_none());
    for (blob, by) in [(&one, &good), (&late, &early)] {
        let r = s.get(&at(blob)).body;
        assert_eq!(
            (&r["redacted"], &r["redactionOid"]),
            (&json!(true), &json!(oid(by)))
        );
        // Sending the original again does not bring it back.
        assert_eq!(put(blob), 200);
        assert_eq!(s.get(&at(blob)).body["redacted"], true);
    }
}

#[test]
fn a_redaction_that_was_not_applied_yet_is_at_the_start() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let c = s.enlist("human:c", "admin");
    let one = blob("one");
    assert_eq!(s.post("human:c", &c, "/objects", &one).status, 200);
    let root = s.root.clone();
    drop(s);
    // As a server that was killed in between leaves it.
    let store = ObjectStore::new(data.path().join("acme/web"))
        .with_roots([PublicKey::from_pem(&root.public_key).unwrap()]);
    let r = redaction(&oid(&one), "r", "human:c", &c);
    store.put(&r.into()).unwrap();
    let s = start_as(data.path(), root, ReadAccess::Public);
    assert_eq!(
        s.get(&format!("/objects/{}", oid(&one))).body["redacted"],
        true
    );
}

#[test]
fn a_redaction_without_effect_is_told() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let c = s.enlist("human:c", "admin");
    let d = s.enlist("human:d", "admin");
    let (one, two) = (blob("one"), blob("two"));
    let r = redaction(&oid(&one), "r", "human:c", &c);
    assert_eq!(
        s.post(
            "human:a",
            &a,
            "/objects/batch",
            &json!({ "objects": [one, two, r] })
        )
        .status,
        200
    );
    assert_eq!(s.state("human:a", &a)["unappliedRedactions"], 0);
    // Revoking the key in the same request as a redaction: the revocation comes first.
    let ended = revocation("human:c", &c, "admin", &s.root);
    let too_late = redaction(&oid(&two), "r", "human:c", &c);
    let batch = json!({ "objects": [too_late, ended] });
    let answer = s.post("human:d", &d, "/objects/batch", &batch);
    assert_eq!(
        answer.body["results"][0]["status"], "rejected",
        "{}",
        answer.body
    );
    assert_eq!(answer.body["unappliedRedactions"], json!([oid(&r)]));
    assert_eq!(s.state("human:a", &a)["unappliedRedactions"], 1);
    // What is gone stays gone, and what was not redacted is there.
    assert_eq!(
        s.get(&format!("/objects/{}", oid(&one))).body["redacted"],
        true
    );
    assert_eq!(
        s.get(&format!("/objects/{}", oid(&two))).body["data"],
        two["data"]
    );
}

#[test]
fn redactions_are_applied_only_when_all_is_stored() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let c = s.enlist("human:c", "admin");
    let one = blob("one");
    assert_eq!(s.post("human:c", &c, "/objects", &one).status, 200);
    let op = operation("human:c", 1);
    let store = ObjectStore::new(data.path().join("acme/web"));
    store.put(&op.clone().into()).unwrap();
    // Stored but not applied, as by a server that was killed in between.
    store
        .put(&redaction(&oid(&one), "r", "human:c", &c).into())
        .unwrap();
    let r = redaction(&oid(&one), "r", "human:c", &c);
    let batch = json!({ "objects": [r, signed(op, "human:c", &c)] });
    // Choosing between the two copies of the operation needs this lock.
    let lock = store.lock("pack", &Default::default()).unwrap();
    assert_eq!(s.post("human:c", &c, "/objects/batch", &batch).status, 503);
    assert_eq!(
        s.get(&format!("/objects/{}", oid(&one))).body["data"],
        one["data"]
    );
    drop(lock);
    // Sent again, it is.
    assert_eq!(s.post("human:c", &c, "/objects/batch", &batch).status, 200);
    assert_eq!(
        s.get(&format!("/objects/{}", oid(&one))).body["redacted"],
        true
    );
}

#[test]
fn redactions_in_a_request_are_limited_and_spare_the_landed_names() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let c = s.enlist("human:c", "admin");
    let many: Vec<_> = (0..129)
        .map(|n| redaction(&oid(&blob(&n.to_string())), "r", "human:c", &c))
        .collect();
    let before = s.get("/have").body;
    let r = s.post("human:c", &c, "/objects/batch", &json!({ "objects": many }));
    assert_eq!((r.status, &r.body["limit"]), (413, &json!("redactions")));
    assert_eq!(s.get("/have").body, before);
    let r = s.post(
        "human:c",
        &c,
        "/objects/batch",
        &json!({ "objects": many[1..] }),
    );
    assert_eq!(r.status, 200);

    assert_eq!(
        s.post("human:c", &c, "/landed", &json!({ "workspaces": ["w"] }))
            .status,
        200
    );
    let kept = s.get("/refs").body["refs"]["workspaces.landed"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        s.post(
            "human:c",
            &c,
            "/objects",
            &redaction(&kept, "r", "human:c", &c)
        )
        .status,
        409
    );
    assert_eq!(s.get("/landed").body, json!({ "landed": ["w"] }));
}

#[test]
fn a_better_copy_of_every_signed_kind_is_told_again() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let c = s.enlist("human:c", "admin");
    let kinds = [
        operation("human:c", 1),
        evidence("human:c"),
        decision("human:c"),
        json!({ "type": "approval", "by": "human:c" }),
        promotion("human:c"),
        json!({ "type": "override", "by": "human:c" }),
        json!({ "type": "release", "signedBy": ["human:x", "human:c"] }),
    ];
    let store = ObjectStore::new(data.path().join("acme/web"));
    let stranger = generate_keypair().unwrap();
    for (n, plain) in kinds.into_iter().enumerate() {
        // As if it had been stored before signatures were asked for: without one, or with another.
        let old = match n % 2 {
            0 => plain.clone(),
            _ => signed(plain.clone(), "human:c", &stranger),
        };
        store.put(&old.into()).unwrap();
        let cursor = s.get("/sync").body["cursor"].as_u64().unwrap();
        let since = format!("/sync?since={cursor}");
        let good = signed(plain.clone(), "human:c", &c);
        let get = || s.get(&format!("/objects/{}", oid(&plain))).body["sig"]["sig"].clone();
        assert_eq!(
            s.post("human:c", &c, "/objects", &good).status,
            200,
            "{plain}"
        );
        assert_eq!(s.get(&since).body["oids"], json!([oid(&plain)]));
        assert_eq!(get(), good["sig"]["sig"]);
        // A worse one is not taken, and changes nothing.
        let cursor = s.get("/sync").body["cursor"].clone();
        for bad in [plain.clone(), signed(plain.clone(), "human:c", &stranger)] {
            assert_eq!(s.post("human:c", &c, "/objects", &bad).status, 403);
        }
        assert_eq!(s.post("human:c", &c, "/objects", &good).status, 200);
        assert_eq!(s.get("/sync").body["cursor"], cursor);
        assert_eq!(get(), good["sig"]["sig"]);
    }
}

impl Server {
    fn look_at_members(&self) {
        self.repos.as_ref().unwrap().look_at_members();
    }

    fn look_after(&self) {
        self.look_at_members();
        self.repos.as_ref().unwrap().look_after(Some(1));
    }
}

fn loose(avcs: &Path) -> Vec<String> {
    let shards = fs::read_dir(avcs.join("objects")).unwrap();
    let files = shards.flat_map(|d| fs::read_dir(d.unwrap().path()).unwrap());
    let names = files.map(|f| f.unwrap().file_name().into_string().unwrap());
    names.collect()
}

#[test]
fn a_pack_takes_in_what_is_loose_and_a_better_copy_still_wins() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let (one, op) = (blob("one"), operation("human:a", 1));
    let avcs = data.path().join("acme/web/.avcs");
    let store = ObjectStore::new(data.path().join("acme/web"));
    store.put(&op.clone().into()).unwrap();
    assert_eq!(
        s.post(
            "human:a",
            &a,
            "/objects/batch",
            &json!({ "objects": [one, intent("x")] })
        )
        .status,
        200
    );
    let have = |s: &Server| {
        let mut have: Vec<String> = serde_json::from_value(s.get("/have").body).unwrap();
        have.sort();
        have
    };
    let before = have(&s);
    s.look_after();
    // Blobs stay loose.
    assert_eq!(loose(&avcs), [format!("{}.json", oid(&one))]);
    assert_eq!(have(&s), before);
    let better = signed(op.clone(), "human:a", &a);
    assert_eq!(s.post("human:a", &a, "/objects", &better).status, 200);
    // Without the root keys, the copy that is packed already would be the one that is read.
    s.look_after();
    let sig = |s: &Server| s.get(&format!("/objects/{}", oid(&op))).body["sig"]["sig"].clone();
    assert_eq!(
        (loose(&avcs).len(), sig(&s)),
        (1, better["sig"]["sig"].clone())
    );
    let root = s.root.clone();
    drop(s);
    let s = start_as(data.path(), root, ReadAccess::Public);
    assert_eq!((have(&s), sig(&s)), (before, better["sig"]["sig"].clone()));
    assert!(!avcs.with_file_name(".avcs-server.packing").exists());
}

#[test]
fn a_pack_that_fails_is_told() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let packs = data.path().join("acme/web/.avcs/packs");
    _ = fs::remove_dir_all(&packs);
    fs::write(&packs, "").unwrap();
    s.look_after();
    assert_eq!(s.state("human:a", &a)["packFailed"], true);
    fs::remove_file(&packs).unwrap();
    assert_eq!(s.post("human:a", &a, "/objects", &intent("x")).status, 200);
    let (name, repo) = s.repos.as_ref().unwrap().all_open().remove(0);
    assert_eq!(repo.pack(&name).unwrap(), 2);
    assert_eq!(s.state("human:a", &a)["packFailed"], false);
}

#[test]
fn a_repository_of_any_size_is_packed_in_parts() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let store = ObjectStore::new(data.path().join("acme/web"));
    // Two of the large ones do not fit into one pack.
    let large = PACK.bytes * 5 / 8;
    let large = (0..3).map(|n| intent(&format!("{n}{}", "x".repeat(large))));
    let small = (0..PACK.objects).map(|n| intent(&format!("small {n}")));
    let all: Vec<_> = large.chain(small).map(Value::from).collect();
    let puts = store.put_many(&all).unwrap();
    s.look_after();
    let avcs = data.path().join("acme/web/.avcs");
    let packs = files(&avcs.join("packs"));
    assert!(pack_numbers(packs.keys()).len() >= 3);
    for (path, bytes) in &packs {
        if path.extension().is_some_and(|e| e == "idx") {
            let lines = bytes.iter().filter(|b| **b == b'\n').count();
            assert!(lines <= PACK.objects);
        } else {
            assert!(bytes.len() <= PACK.bytes);
        }
    }
    let loose = files(&avcs.join("objects"));
    assert!(loose.keys().all(|p| p.to_string_lossy().contains("blob_")));
    let store = ObjectStore::new(data.path().join("acme/web"));
    for (put, object) in puts.iter().zip(&all) {
        let there = store.get(&put.oid).unwrap();
        assert_eq!(there.get("title"), object.get("title"));
    }
    assert_eq!(s.state("human:a", &a)["packFailed"], false);
}

#[test]
fn what_rested_on_a_revoked_key_can_be_sent_again() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let old = s.enlist("human:a", "proposer");
    let new = s.enlist("human:a", "proposer");
    let ops: Vec<_> = (0..3).map(|n| operation("human:a", n)).collect();
    let with = |key| -> Vec<_> {
        ops.iter()
            .map(|o| signed(o.clone(), "human:a", key))
            .collect()
    };
    let mut first = with(&old);
    first[2] = signed(ops[2].clone(), "human:a", &new);
    assert_eq!(
        s.post(
            "human:a",
            &old,
            "/objects/batch",
            &json!({ "objects": first })
        )
        .status,
        200
    );
    s.look_after();
    assert_eq!(s.unconfirmed("human:a", &new), json!({ "oids": [] }));
    let ended = revocation("human:a", &old, "proposer", &s.root);
    assert_eq!(s.post("root", &s.root, "/objects", &ended).status, 200);
    s.look_after();
    let mut lost = vec![oid(&ops[0]), oid(&ops[1])];
    lost.sort();
    assert_eq!(s.unconfirmed("human:a", &new), json!({ "oids": lost }));
    assert_eq!(s.state("human:a", &new)["unconfirmedObjects"], 2);
    // They stay, and a copy with a key that counts takes their place.
    let at = format!("/objects/{}", oid(&ops[0]));
    assert_eq!(s.get(&at).body["sig"], first[0]["sig"]);
    let again = json!({ "objects": with(&new) });
    let cursor = s.get("/sync").body["cursor"].clone();
    assert_eq!(
        s.post("human:a", &new, "/objects/batch", &again).status,
        200
    );
    let mut told: Vec<String> =
        serde_json::from_value(s.get(&format!("/sync?since={cursor}")).body["oids"].clone())
            .unwrap();
    told.sort();
    assert_eq!(told, lost);
    s.look_after();
    assert_eq!(s.get(&at).body["sig"], again["objects"][0]["sig"]);
    assert_eq!(s.unconfirmed("human:a", &new), json!({ "oids": [] }));
}

const CHILD: &str = "AVCS_TEST_CHILD";

/// Not a test: the server of the next one, which packs all the time.
#[test]
#[ignore = "run by another test, in a process of its own"]
fn child() {
    let Ok(dir) = std::env::var(CHILD) else {
        return;
    };
    let dir = Path::new(&dir);
    let public_key = fs::read_to_string(dir.join("root.pem")).unwrap();
    let root = Keypair {
        public_key,
        private_key: String::new(),
    };
    let s = start_as(&dir.join("data"), root, ReadAccess::Public);
    fs::write(dir.join("address.new"), s.address.to_string()).unwrap();
    fs::rename(dir.join("address.new"), dir.join("address")).unwrap();
    loop {
        s.look_after();
        thread::sleep(Duration::from_millis(5));
    }
}

/// Write while the server packs, kill it at any moment, and see whether all is there that it said
/// was stored. `AVCS_TEST_KILLS` tells how often.
#[test]
fn what_was_stored_while_packing_outlives_a_kill() {
    let kills = std::env::var("AVCS_TEST_KILLS").map_or(6, |n| n.parse().unwrap());
    let dir = TempDir::new().unwrap();
    let root = generate_keypair().unwrap();
    fs::write(dir.path().join("root.pem"), &root.public_key).unwrap();
    let begin = || {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "child"])
            .env(CHILD, dir.path())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let file = dir.path().join("address");
        let address = loop {
            if let Ok(a) = fs::read_to_string(&file) {
                break a.parse().unwrap();
            }
            thread::sleep(Duration::from_millis(5));
        };
        fs::remove_file(file).unwrap();
        let s = Server {
            address,
            root: root.clone(),
            repos: None,
            stop: None,
            thread: None,
        };
        (child, s)
    };
    let stored = std::sync::Mutex::new(Vec::<(String, Json)>::new());
    let ended = std::sync::Mutex::new(Vec::<(String, Keypair)>::new());
    let (busy, cut_off) = (AtomicU64::new(0), AtomicU64::new(0));
    let (mut child, mut s) = begin();
    let a = s.enlist("human:a", "proposer");
    for round in 0..kills {
        let killed = std::sync::atomic::AtomicBool::new(false);
        thread::scope(|scope| {
            for w in 0..4u32 {
                let (s, a, root, stored, ended, busy, killed) =
                    (&s, &a, &root, &stored, &ended, &busy, &killed);
                scope.spawn(move || {
                    for n in 0u32.. {
                        let who = format!("human:{round}-{w}-{n}");
                        let key = generate_keypair().unwrap();
                        let op = signed(
                            operation("human:a", (round * 4 + w) * 100_000 + n),
                            "human:a",
                            a,
                        );
                        let batches = [
                            json!([op, blob(&who), membership(&who, &key, "admin", root)]),
                            json!([revocation(&who, &key, "admin", root)]),
                        ];
                        for objects in batches {
                            let body = json!({ "objects": objects }).to_string();
                            let auth =
                                credential("root", root, "POST", REPO, "/objects/batch", &body);
                            let Some(r) =
                                s.try_send("POST", "/acme/web/objects/batch", Some(&auth), &body)
                            else {
                                assert!(
                                    killed.load(Ordering::SeqCst),
                                    "no answer from a server that runs"
                                );
                                return;
                            };
                            if r.status == 503 {
                                busy.fetch_add(1, Ordering::Relaxed);
                                break;
                            }
                            for (o, r) in objects
                                .as_array()
                                .unwrap()
                                .iter()
                                .zip(r.body["results"].as_array().unwrap())
                            {
                                assert_eq!(r["status"], "stored", "{r}");
                                stored.lock().unwrap().push((oid(o), o["sig"].clone()));
                                if !o["revokedAt"].is_null() {
                                    ended.lock().unwrap().push((who.clone(), key.clone()));
                                }
                            }
                        }
                    }
                });
            }
            // Different moments, without a random source.
            thread::sleep(Duration::from_millis(150 + u64::from(round) * 37 % 311));
            killed.store(true, Ordering::SeqCst);
            child.kill().unwrap();
        });
        child.wait().unwrap();
        let avcs = dir.path().join("data/acme/web/.avcs");
        cut_off.fetch_add(
            u64::from(avcs.with_file_name(".avcs-server.packing").exists()),
            Ordering::Relaxed,
        );
        // It would expire by itself, but that takes half a minute.
        _ = fs::remove_dir_all(avcs.join("locks"));
        (child, s) = begin();
        let have: std::collections::HashSet<String> =
            serde_json::from_value(s.get("/have").body).unwrap();
        let told: std::collections::HashSet<String> =
            serde_json::from_value(s.get("/sync").body["oids"].clone()).unwrap();
        let mut stored = stored.lock().unwrap();
        for (oid, sig) in stored.iter() {
            assert!(have.contains(oid) && told.contains(oid), "{oid} is gone");
            assert_eq!(s.get(&format!("/objects/{oid}")).body["sig"], *sig, "{oid}");
        }
        // The next round looks at its own ones, and at some of these.
        stored.truncate(200);
        for (who, key) in ended.lock().unwrap().drain(..).take(20) {
            assert_eq!(s.post(&who, &key, "/objects", &intent("x")).status, 401);
        }
        assert_eq!(s.state("root", &s.root)["packFailed"], false);
    }
    child.kill().unwrap();
    child.wait().unwrap();
    println!(
        "{kills} kills, {} in a pack, {} times busy, {} objects at the end",
        cut_off.into_inner(),
        busy.into_inner(),
        s_len(&dir)
    );
}

fn s_len(dir: &TempDir) -> usize {
    let store = ObjectStore::new(dir.path().join("data/acme/web"));
    store.list_oids(None).unwrap().len()
}

#[test]
fn a_repository_is_served_again_with_its_pack_from_a_backup() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    s.post("human:a", &a, "/objects", &intent("x"));
    s.look_after();
    let root = s.root.clone();
    drop(s);
    let packs = data.path().join("acme/web/.avcs/packs");
    for name in ["pack-0.pack", "pack-0.idx"] {
        let backup = fs::read(packs.join(name)).unwrap();
        fs::write(packs.join(name), &backup[..backup.len() / 2]).unwrap();
        let s = start_as(data.path(), root.clone(), ReadAccess::Public);
        assert_eq!(s.get("/have").status, 503, "{name}");
        drop(s);
        fs::write(packs.join(name), backup).unwrap();
        let s = start_as(data.path(), root.clone(), ReadAccess::Public);
        assert_eq!(s.get("/have").body.as_array().unwrap().len(), 2, "{name}");
        let r = s.post("human:a", &a, "/objects", &intent("x"));
        assert_eq!(r.status, 200, "{name}");
    }
}

/// A repository with two packs: one with the members `human:a` and `human:g`, both admins, and one
/// with a revocation of the latter.
fn two_packs(data: &TempDir) -> (Server, [Keypair; 2], Json) {
    let s = start(data);
    let keys = ["human:a", "human:g"].map(|who| s.enlist(who, "admin"));
    s.look_after();
    let end = revocation("human:g", &keys[1], "admin", &s.root);
    assert_eq!(s.post("root", &s.root, "/objects", &end).status, 200);
    s.look_after();
    (s, keys, end)
}

#[test]
fn revocations_hold_in_a_damaged_repository() {
    let cases = [(false, true), (true, true), (true, false), (false, false)];
    for lost in LOST {
        for (worse_copy, running) in cases {
            let case = format!("{lost:?}, worse copy: {worse_copy}, running: {running}");
            let data = TempDir::new().unwrap();
            let (s, [a, gone], end) = two_packs(&data);
            let (repo, root) = (data.path().join("acme/web"), s.root.clone());
            let lose = || {
                for kind in lost {
                    let file = repo.join(format!(".avcs/packs/pack-1.{kind}"));
                    fs::remove_file(file).unwrap();
                }
                if worse_copy {
                    replace_copy(&repo, &unsigned(end.clone()));
                }
            };
            let s = match running {
                true => {
                    lose();
                    s
                }
                false => {
                    drop(s);
                    lose();
                    start_as(data.path(), root, ReadAccess::Public)
                }
            };
            let put = |who: &str, key: &Keypair| s.post(who, key, "/objects", &intent("x")).status;
            assert_ne!(put("human:g", &gone), 200, "{case}");
            // After each of these, the memberships are read again.
            for who in ["human:b", "human:c"] {
                let m = membership(who, &generate_keypair().unwrap(), "proposer", &s.root);
                _ = s.post("root", &s.root, "/objects", &m);
                assert_ne!(put("human:g", &gone), 200, "{case}");
            }
            if !running {
                assert_eq!((put("human:a", &a), s_version(&s)), (503, json!(true)));
            }
        }
    }
}

#[test]
fn a_pack_without_an_index_closes_its_repository_only_if_something_is_nowhere_else() {
    let data = TempDir::new().unwrap();
    let (s, [a, gone], _) = two_packs(&data);
    let root = s.root.clone();
    let m = membership("human:a", &a, "proposer", &root).to_string();
    let auth = credential("root", &root, "POST", "/acme/api", "/objects", &m);
    let r = s.send("POST", "/acme/api/objects", Some(&auth), &m);
    assert_eq!(r.status, 200);
    let have = s.get("/have").body;
    drop(s);
    let packs = data.path().join("acme/web/.avcs/packs");
    // One that a killed server left repeats what is there.
    fs::copy(packs.join("pack-1.pack"), packs.join("pack-2.pack")).unwrap();
    let s = start_as(data.path(), root.clone(), ReadAccess::Public);
    assert_eq!((s_version(&s), s.get("/have").body), (json!(false), have));
    assert_eq!(s.post("human:a", &a, "/objects", &intent("x")).status, 200);
    let r = s.post("human:g", &gone, "/objects", &intent("x"));
    assert_eq!(r.status, 401);
    drop(s);

    let index = fs::read(packs.join("pack-1.idx")).unwrap();
    fs::remove_file(packs.join("pack-1.idx")).unwrap();
    let s = start_as(data.path(), root.clone(), ReadAccess::Public);
    assert_eq!((s_version(&s), s.get("/have").status), (json!(true), 503));
    assert_eq!(s.send("GET", "/acme/api/have", None, "").status, 200);
    drop(s);
    // This does the same check, and gives the reason.
    let why = adopt(&data, &root, "acme/web", json!({})).unwrap_err();
    assert!(why.contains("pack-1.pack: the pack has no index"), "{why}");
    fs::write(packs.join("pack-1.idx"), index).unwrap();
    let s = start_as(data.path(), root, ReadAccess::Public);
    let r = s.post("human:g", &gone, "/objects", &intent("x"));
    assert_eq!((s_version(&s), r.status), (json!(false), 401));
}

/// Files of the second pack in [`two_packs`].
const LOST: [&[&str]; 3] = [&["idx"], &["pack", "idx"], &["pack"]];

fn lose(repo: &Path, files: &[&str]) {
    for kind in files {
        fs::remove_file(repo.join(format!(".avcs/packs/pack-1.{kind}"))).unwrap();
    }
}

/// Store a blob, and a redaction of it by an admin whose key is revoked, which has no effect.
fn redacted_too_late(repo: &Path, root: &Keypair, who: &str, key: &Keypair) -> Json {
    let kept = blob("kept");
    let store = ObjectStore::new(repo).with_roots(root_of(root));
    let late = redaction(&oid(&kept), "r", who, key);
    store.put_many(&[kept.clone().into(), late.into()]).unwrap();
    kept
}

#[test]
fn redactions_are_applied_only_in_a_whole_repository() {
    for lost in LOST {
        for way in ["redaction", "again", "new", "compare"] {
            let case = format!("{lost:?}, {way}");
            let data = TempDir::new().unwrap();
            let (s, [a, gone], end) = two_packs(&data);
            let repo = data.path().join("acme/web");
            let kept = redacted_too_late(&repo, &s.root, "human:g", &gone);
            // For the comparison, an object with a better copy than the one that is read.
            let op = operation("human:n", 1);
            let [new, stranger] = [(); 2].map(|()| generate_keypair().unwrap());
            let store = ObjectStore::new(&repo).with_roots(root_of(&s.root));
            store
                .put(&signed(op.clone(), "human:n", &new).into())
                .unwrap();
            store.pack().unwrap();
            replace_copy(&repo, &signed(op, "human:n", &stranger));
            let member = membership("human:n", &new, "proposer", &s.root);
            let more = redaction(&oid(&blob("other")), "r", "human:a", &a);
            let send = |o: &Json| s.post("human:a", &a, "/objects", o).status;
            if way == "compare" {
                assert_eq!(send(&member), 200, "{case}");
            }
            // As it is without the loss.
            assert_eq!(send(&end), 200, "{case}");
            let before = refs_and_blobs(&repo);
            assert_eq!(s.state("human:a", &a)["unappliedRedactions"], 1);

            let packs = repo.join(".avcs/packs");
            let backup = files(&packs);
            lose(&repo, lost);
            match way {
                "redaction" => assert_eq!(send(&more), 500, "{case}"),
                "again" => {
                    let again = membership("human:a", &a, "admin", &s.root);
                    assert_eq!(send(&again), 500, "{case}");
                }
                "new" => assert_eq!(send(&member), 500, "{case}"),
                _ => s.repos.as_ref().unwrap().compare_copies(),
            }
            assert_eq!(refs_and_blobs(&repo), before, "{case}");
            s.repos.as_ref().unwrap().compare_copies();
            assert_eq!(refs_and_blobs(&repo), before, "{case}");

            // Once the pack is back, all goes on.
            let root = s.root.clone();
            drop(s);
            for (path, bytes) in backup {
                fs::write(path, bytes).unwrap();
            }
            let s = start_as(data.path(), root, ReadAccess::Public);
            assert_eq!(s.post("human:a", &a, "/objects", &more).status, 200);
            let r = s.post("human:g", &gone, "/objects", &intent("x"));
            assert_eq!(r.status, 401, "{case}");
            let stored = s.get(&format!("/objects/{}", oid(&kept))).body;
            assert_eq!(stored["data"], kept["data"], "{case}");
        }
    }
}

/// Write a file with the key of `human:g` in [`two_packs`], which was revoked before that.
fn written_too_late(s: &Server, repo: &Path, gone: &Keypair) -> Json {
    let content = json!({ "type": "blob", "data": "eAo=", "encoding": "base64" });
    let op = write_file("human:g", gone, "g.txt", &oid(&content), &[]);
    let store = ObjectStore::new(repo).with_roots(root_of(&s.root));
    let objects = [content.into(), op.clone().into()];
    store.put_many(&objects).unwrap();
    op
}

#[test]
fn a_view_is_reduced_only_with_all_revocations() {
    for lost in LOST {
        let data = TempDir::new().unwrap();
        let (s, [a, gone], _) = two_packs(&data);
        let repo = data.path().join("acme/web");
        let op = written_too_late(&s, &repo, &gone);
        let packs = repo.join(".avcs/packs");
        let backup = files(&packs);
        lose(&repo, lost);
        for _ in 0..2 {
            let r = s.get("/reduced");
            assert_eq!(r.status, 500, "{lost:?}: {}", r.body);
            assert!(!r.body.to_string().contains("membership_"), "{}", r.body);
        }
        // Nothing was kept of it.
        put_all(&backup);
        let r = s.get("/reduced");
        assert_eq!((r.status, &r.body["tree"]), (200, &json!({})), "{lost:?}");
        assert_ne!(r.body["statuses"][oid(&op)], "accepted", "{lost:?}");
        assert_eq!(s.post("human:a", &a, "/objects", &intent("x")).status, 200);
        assert_eq!(s.get("/reduced").status, 200);
    }
}

/// The server as a process of its own, on `data`, with its log in a file.
fn start_apart(data: &Path, root: &Keypair) -> (Server, std::process::Child, PathBuf) {
    let [keys, log] = ["root.pem", "log"].map(|name| data.join(name));
    fs::write(&keys, &root.public_key).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_avcs-server"))
        .env("AVCS_SERVER_ROOT_KEYS", keys)
        .env("AVCS_SERVER_DATA", data)
        .env("PORT", "0")
        .stdout(Stdio::piped())
        .stderr(fs::File::create(&log).unwrap())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    out.read_line(&mut line).unwrap();
    let address = line.split_once("http://").unwrap().1;
    let address = address.split_whitespace().next().unwrap();
    let server = Server {
        address: address.parse().unwrap(),
        root: root.clone(),
        repos: None,
        stop: None,
        thread: None,
    };
    (server, child, log)
}

#[test]
fn the_log_tells_of_an_error_once_and_not_for_each_request() {
    for (pack, names) in [(1, "membership_"), (0, "pack-0.")] {
        let data = TempDir::new().unwrap();
        let (s, [a, _], _) = two_packs(&data);
        let content = blob("content");
        let r = s.post("human:a", &a, "/objects", &content);
        assert_eq!(r.status, 200, "{}", r.body);
        let root = s.root.clone();
        drop(s);
        // Two with the same objects, so their errors are the same.
        let web = data.path().join("acme/web");
        for (path, bytes) in files(&web) {
            let to = data.path().join("acme/app");
            let to = to.join(path.strip_prefix(&web).unwrap());
            fs::create_dir_all(to.parent().unwrap()).unwrap();
            fs::write(to, bytes).unwrap();
        }
        let (s, mut child, log) = start_apart(data.path(), &root);
        for repo in ["web", "app"] {
            let repo = data.path().join("acme").join(repo);
            for kind in ["idx", "pack"] {
                fs::remove_file(repo.join(format!(".avcs/packs/pack-{pack}.{kind}"))).unwrap();
            }
            fs::write(file_of(&repo, &oid(&content)), "{").unwrap();
        }
        let ask = |repo: &str, path: &str, n: usize| {
            for _ in 0..n {
                let r = s.send("GET", &format!("/acme/{repo}{path}"), None, "");
                let says = json!({ "error": "the repository could not be read or written" });
                assert_eq!((r.status, r.body), (500, says), "{repo}{path}");
            }
        };
        let object = format!("/objects/{}", oid(&content));
        ask("web", "/reduced", 1000);
        // Neither another request nor another repository is kept from telling of its own.
        ask("web", &object, 100);
        ask("app", "/reduced", 1);
        ask("app", &object, 1);
        child.kill().unwrap();
        child.wait().unwrap();

        let log = fs::read_to_string(log).unwrap();
        let count = |repo: &str, what: &str| {
            let start = format!("avcs-server error: acme/{repo}: ");
            let lines = log.lines().filter(|l| l.starts_with(&start));
            lines.filter(|l| l.contains(what)).count()
        };
        // Twice if it took more than a minute, and once by what counts the objects after a start.
        for what in [names, &oid(&content)] {
            assert!((1..=3).contains(&count("web", what)), "{what}: {log}");
            assert!((1..=3).contains(&count("app", what)), "{what}: {log}");
        }
        assert!(log.lines().count() <= 10, "{log}");
    }
}

/// Whether the owner of `dir` may write in it and below.
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn set_writable(dir: &Path, writable: bool) {
    set_mode(dir, if writable { 0o755 } else { 0o555 });
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            set_writable(&path, writable);
        }
    }
}

#[test]
fn the_log_names_what_is_gone_whatever_else_it_tells() {
    let both: &[&str] = &["idx", "pack"];
    let cases = [
        ("reads", 1, both, "/reduced"),
        ("reads", 0, both, "/reduced"),
        ("reads", 1, both, "membership"),
        ("reads", 1, both, "redaction"),
        ("writes", 1, both, "/reduced"),
        ("writes", 0, both, "/reduced"),
        ("checks", 1, &["pack"], "/reduced"),
    ];
    for (others, pack, lost, request) in cases {
        let case = format!("{others}, pack-{pack}, {lost:?}, {request}");
        let data = TempDir::new().unwrap();
        let (s, [a, _], end) = two_packs(&data);
        let blobs = (0..25).map(|n| blob(&format!("content {n}")));
        let blobs: Vec<_> = blobs.collect();
        for blob in blobs.iter().filter(|_| others == "reads") {
            assert_eq!(s.post("human:a", &a, "/objects", blob).status, 200);
        }
        let mut checked = Vec::new();
        for n in (0..12).filter(|_| others == "checks") {
            let key = generate_keypair().unwrap();
            let end = revocation(&format!("human:{n}"), &key, "proposer", &s.root);
            assert_eq!(s.post("root", &s.root, "/objects", &end).status, 200);
            checked.push(oid(&end));
        }
        let root = s.root.clone();
        drop(s);
        let (s, mut child, log) = start_apart(data.path(), &root);
        let repo = data.path().join("acme/web");
        let objects = repo.join(".avcs/objects");
        if others == "writes" {
            set_writable(&objects, false);
        }
        for oid in &checked {
            let file = file_of(&repo, oid);
            set_mode(&file, 0o000);
            let r = s.get("/reduced");
            set_mode(&file, 0o644);
            assert_eq!(r.status, 500, "{case}: {}", r.body);
        }
        for blob in blobs.iter().filter(|_| others != "checks") {
            let r = match others {
                "reads" => {
                    fs::write(file_of(&repo, &oid(blob)), "{").unwrap();
                    s.get(&format!("/objects/{}", oid(blob)))
                }
                _ => s.post("human:a", &a, "/objects", blob),
            };
            assert_eq!(r.status, 500, "{case}: {}", r.body);
        }
        let read = || fs::read_to_string(&log).unwrap();
        assert!(
            read().contains("other errors, such as"),
            "{case}: {}",
            read()
        );

        for kind in lost {
            fs::remove_file(repo.join(format!(".avcs/packs/pack-{pack}.{kind}"))).unwrap();
        }
        let r = match request {
            "membership" => {
                let key = generate_keypair().unwrap();
                let member = membership("human:n", &key, "proposer", &root);
                s.post("root", &root, "/objects", &member)
            }
            "redaction" => {
                let redaction = redaction(&oid(&blob("other")), "r", "human:a", &a);
                s.post("human:a", &a, "/objects", &redaction)
            }
            path => s.get(path),
        };
        let says = json!({ "error": "the repository could not be read or written" });
        assert_eq!((r.status, r.body), (500, says), "{case}");
        child.kill().unwrap();
        child.wait().unwrap();
        set_writable(&objects, true);

        let name = match pack {
            1 if others == "checks" => "pack-1.pack".to_owned(),
            1 => oid(&end),
            _ => "pack-0.".to_owned(),
        };
        let is_it = |l: &&str| l.starts_with("avcs-server error: acme/web: ") && l.contains(&name);
        assert_eq!(
            read().lines().filter(is_it).count(),
            1,
            "{case}: {}",
            read()
        );
    }
}

#[test]
fn a_view_is_reduced_only_with_all_packs() {
    for last in ["decision", "reviewer", "proposer", "operation"] {
        for lost in LOST {
            let case = format!("{last}, {lost:?}");
            let data = TempDir::new().unwrap();
            let s = start(&data);
            let admin = s.enlist("human:a", "admin");
            let repo = data.path().join("acme/web");
            let store = ObjectStore::new(&repo).with_roots(root_of(&s.root));
            let [p, r] = [(); 2].map(|()| generate_keypair().unwrap());
            let content = json!({ "type": "blob", "data": "eAo=", "encoding": "base64" });
            let op = write_file("human:p", &p, "p.txt", &oid(&content), &[]);
            let mut no = decision("human:r");
            no["rejectedOps"] = json!([oid(&op)]);
            let mut objects = vec![
                ("decision", signed(no, "human:r", &r)),
                ("reviewer", membership("human:r", &r, "reviewer", &s.root)),
                ("proposer", membership("human:p", &p, "proposer", &s.root)),
                ("operation", op.clone()),
            ];
            let at = objects.iter().position(|(what, _)| *what == last).unwrap();
            let (_, object) = objects.remove(at);
            let others = objects.into_iter().map(|(_, o)| o.into());
            let others: Vec<_> = others.chain([content.into()]).collect();
            store.put_many(&others).unwrap();
            store.pack().unwrap();
            store.put(&object.into()).unwrap();
            store.pack().unwrap();
            // Then the end of the log does not have the memberships read again.
            let put = |title: &str| s.post("human:a", &admin, "/objects", &intent(title)).status;
            for title in ["1", "2", "3", "4"] {
                assert_eq!(put(title), 200, "{case}");
            }
            // Both are known from now on.
            s.look_after();
            let packs = repo.join(".avcs/packs");
            assert_eq!(pack_numbers(files(&packs).keys()), [0, 1, 2].into());

            let backup = files(&packs);
            lose(&repo, lost);
            for _ in 0..2 {
                let r = s.get("/reduced");
                assert_eq!(r.status, 500, "{case}: {}", r.body);
                assert!(!r.body.to_string().contains("pack-"), "{}", r.body);
            }
            // Nothing was kept of it.
            put_all(&backup);
            let s = match lost {
                // The store may remember that the index did not fit, until it is opened again.
                ["pack"] => {
                    let root = s.root.clone();
                    drop(s);
                    start_as(data.path(), root, ReadAccess::Public)
                }
                _ => s,
            };
            let r = s.get("/reduced");
            assert_eq!(r.status, 200, "{case}: {}", r.body);
            assert_eq!(
                r.body["statuses"],
                json!({ oid(&op): "rejected" }),
                "{case}"
            );
            assert_eq!(r.body["tree"], json!({}), "{case}");
        }
    }
}

#[test]
fn views_are_reduced_while_packs_are_made() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    s.look_after();
    let done = AtomicU64::new(0);
    let reduced = thread::scope(|scope| {
        let reads = scope.spawn(|| {
            let mut n = 0;
            while done.load(Ordering::Relaxed) == 0 {
                let r = s.get("/reduced");
                assert_eq!(r.status, 200, "{}", r.body);
                n += 1;
            }
            n
        });
        for n in 0..40 {
            let r = s.post("human:a", &a, "/objects", &intent(&n.to_string()));
            assert_eq!(r.status, 200, "{}", r.body);
            s.look_after();
        }
        done.store(1, Ordering::Relaxed);
        reads.join().unwrap()
    });
    assert!(reduced > 0);
    assert_eq!(s.state("human:a", &a)["packFailed"], false);
    let packs = files(&data.path().join("acme/web/.avcs/packs"));
    assert_eq!(pack_numbers(packs.keys()).len(), 41);
}

#[test]
fn a_revocation_counts_for_a_view_only_as_the_root_signed_it() {
    let data = TempDir::new().unwrap();
    let (s, [a, gone], end) = two_packs(&data);
    let repo = data.path().join("acme/web");
    written_too_late(&s, &repo, &gone);
    // Then the end of the log does not have the memberships read again.
    for title in ["1", "2", "3", "4"] {
        let r = s.post("human:a", &a, "/objects", &intent(title));
        assert_eq!(r.status, 200);
    }
    replace_copy(&repo, &unsigned(end.clone()));
    assert_eq!(s.get("/reduced").status, 500);
    fs::remove_file(file_of(&repo, &oid(&end))).unwrap();
    assert_eq!(s.get("/reduced").status, 200);
}

#[test]
fn a_view_is_reduced_where_nobody_was_revoked() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    s.look_after();
    let content = json!({ "type": "blob", "data": "eAo=", "encoding": "base64" });
    let op = write_file("human:a", &a, "a.txt", &oid(&content), &[]);
    let batch = json!({ "objects": [content, op] });
    assert_eq!(s.post("human:a", &a, "/objects/batch", &batch).status, 200);
    for _ in 0..2 {
        let r = s.get("/reduced");
        let status = &r.body["statuses"][oid(&op)];
        assert_eq!((r.status, status), (200, &json!("accepted")));
    }
}

/// `object` with another role in it.
fn spoilt(object: &[u8]) -> Vec<u8> {
    let at = object.windows(8).position(|w| w == b"proposer").unwrap();
    let mut spoilt = object.to_vec();
    spoilt[at] = b'P';
    spoilt
}

fn put_all(files: &BTreeMap<PathBuf, Vec<u8>>) {
    for (path, bytes) in files {
        fs::write(path, bytes).unwrap();
    }
}

#[test]
fn copies_stay_as_they_are_while_a_membership_is_missing() {
    // The last one is there, and cannot be read.
    for lost in LOST.into_iter().chain([&["changed"][..]]) {
        let data = TempDir::new().unwrap();
        let s = start(&data);
        let a = s.enlist("human:a", "proposer");
        s.look_after();
        let n = s.enlist("human:n", "proposer");
        s.look_after();
        let root = s.root.clone();
        drop(s);
        let repo = data.path().join("acme/web");
        // Of two copies, the one that a member signed waits next to its place.
        let op = signed(operation("human:n", 1), "human:n", &n);
        let stranger = generate_keypair().unwrap();
        replace_copy(
            &repo,
            &signed(operation("human:n", 1), "human:n", &stranger),
        );
        leave_aside(&repo, &op);
        let [objects, packs] = ["objects", "packs"].map(|d| repo.join(".avcs").join(d));
        let (before, backup) = (files(&objects), files(&packs));
        match lost {
            ["changed"] => {
                let pack = packs.join("pack-1.pack");
                fs::write(&pack, spoilt(&fs::read(&pack).unwrap())).unwrap();
            }
            _ => lose(&repo, lost),
        }
        let s = start_as(data.path(), root.clone(), ReadAccess::Public);
        assert_eq!(s.get("/have").status, 503, "{lost:?}");
        drop(s);
        // Only the name of the one that waits may be another one.
        let copies = |files: BTreeMap<_, Vec<u8>>| files.into_values().collect::<BTreeSet<_>>();
        assert!(copies(files(&objects)) == copies(before), "{lost:?}");
        put_all(&backup);
        let s = start_as(data.path(), root, ReadAccess::Public);
        let stored = s.get(&format!("/objects/{}", oid(&op))).body;
        assert_eq!(stored["sig"], op["sig"], "{lost:?}");
        assert_eq!(s.post("human:a", &a, "/objects", &intent("x")).status, 200);
    }
}

#[test]
fn a_membership_that_waits_next_to_its_place_is_not_missing() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let key = generate_keypair().unwrap();
    let member = membership("human:a", &key, "proposer", &s.root);
    assert_eq!(s.post("root", &s.root, "/objects", &member).status, 200);
    let root = s.root.clone();
    drop(s);
    let repo = data.path().join("acme/web");
    leave_aside(&repo, &member);
    fs::remove_file(file_of(&repo, &oid(&member))).unwrap();
    let s = start_as(data.path(), root, ReadAccess::Public);
    assert_eq!(
        s.post("human:a", &key, "/objects", &intent("x")).status,
        200
    );
}

/// The README, under "Repair a damaged pack": both files of a pack are damaged.
#[test]
fn a_damaged_pack_can_be_taken_out_once_its_copy_is_there() {
    let data = TempDir::new().unwrap();
    let (s, [a, gone], end) = two_packs(&data);
    let root = s.root.clone();
    drop(s);
    let packs = data.path().join("acme/web/.avcs/packs");
    let backup = files(&packs);
    for file in pack_files(&packs, 1) {
        fs::write(&file, &backup[&file][..backup[&file].len() / 2]).unwrap();
    }
    put_back(&backup, &packs);
    assert!(packs.join("pack-2.idx").exists());
    let s = start_as(data.path(), root.clone(), ReadAccess::Public);
    assert_eq!(s.get("/have").status, 503);
    drop(s);
    take_out(&packs, 1);
    let s = start_as(data.path(), root, ReadAccess::Public);
    let have = s.get("/have").body;
    assert!(have.as_array().unwrap().contains(&json!(oid(&end))));
    let put = |who: &str, key| s.post(who, key, "/objects", &intent("x")).status;
    assert_eq!((put("human:a", &a), put("human:g", &gone)), (200, 401));
}

#[test]
fn nothing_is_packed_while_a_pack_is_missing() {
    for restarted in [false, true] {
        for lost in LOST {
            let case = format!("{lost:?}, restarted: {restarted}");
            let data = TempDir::new().unwrap();
            let s = start(&data);
            let a = s.enlist("human:a", "proposer");
            s.look_after();
            // One that says nothing about members.
            let put = |s: &Server, title: &str| {
                let r = s.post("human:a", &a, "/objects", &intent(title));
                assert_eq!(r.status, 200, "{case}");
            };
            put(&s, "1");
            s.look_after();
            let s = match restarted {
                false => s,
                true => {
                    let root = s.root.clone();
                    drop(s);
                    start_as(data.path(), root, ReadAccess::Public)
                }
            };
            let repo = data.path().join("acme/web");
            let packs = repo.join(".avcs/packs");
            let backup = files(&packs);
            lose(&repo, lost);
            let left = files(&packs);
            put(&s, "2");
            s.look_after();
            assert_eq!(s.state("human:a", &a)["packFailed"], true, "{case}");
            assert_eq!(files(&packs), left, "{case}");
            assert!(!repo.join(".avcs-server.packing").exists());

            put_all(&backup);
            let (name, open) = s.repos.as_ref().unwrap().all_open().remove(0);
            assert_eq!(open.pack(&name).unwrap(), 1, "{case}");
            assert_eq!(s.state("human:a", &a)["packFailed"], false, "{case}");
            assert!(packs.join("pack-2.idx").exists(), "{case}");
            // The new one is known from now on.
            fs::remove_file(packs.join("pack-2.idx")).unwrap();
            put(&s, "3");
            open.pack(&name).unwrap_err();
        }
    }
}

#[test]
fn a_repository_without_a_membership_that_its_log_names_is_not_served() {
    for lost in LOST {
        let case = format!("{lost:?}");
        let data = TempDir::new().unwrap();
        let (s, [a, gone], end) = two_packs(&data);
        let repo = data.path().join("acme/web");
        redacted_too_late(&repo, &s.root, "human:g", &gone);
        let m = membership("human:a", &a, "proposer", &s.root).to_string();
        let auth = credential("root", &s.root, "POST", "/acme/api", "/objects", &m);
        let r = s.send("POST", "/acme/api/objects", Some(&auth), &m);
        assert_eq!(r.status, 200);
        let root = s.root.clone();
        drop(s);
        let packs = repo.join(".avcs/packs");
        let (before, backup) = (refs_and_blobs(&repo), files(&packs));
        lose(&repo, lost);
        for _ in 0..2 {
            let s = start_as(data.path(), root.clone(), ReadAccess::Public);
            assert_eq!(s.get("/have").status, 503, "{case}");
            assert_eq!(s.send("GET", "/acme/api/have", None, "").status, 200);
            for (who, key) in [("human:a", &a), ("human:g", &gone)] {
                let r = s.post(who, key, "/objects", &intent("x"));
                assert_eq!(r.status, 503, "{case}");
            }
            drop(s);
            assert_eq!(refs_and_blobs(&repo), before, "{case}");
        }
        // This does the same check, and gives the reason.
        let why = adopt(&data, &root, "acme/web", json!({})).unwrap_err();
        if lost.len() == 2 {
            assert!(why.contains(&oid(&end)), "{why}");
        }
        assert_eq!(refs_and_blobs(&repo), before, "{case}");
        for (path, bytes) in backup {
            fs::write(path, bytes).unwrap();
        }
        let s = start_as(data.path(), root, ReadAccess::Public);
        let put = |who: &str, key| s.post(who, key, "/objects", &intent("x")).status;
        assert_eq!((put("human:a", &a), put("human:g", &gone)), (200, 401));
    }
}

/// The README, under "Repair a damaged pack": somebody else has what is missing.
#[test]
fn missing_memberships_can_be_stored_again() {
    let data = TempDir::new().unwrap();
    let (s, [a, gone], end) = two_packs(&data);
    let other = revocation("human:x", &generate_keypair().unwrap(), "admin", &s.root);
    let root = s.root.clone();
    assert_eq!(s.post("root", &root, "/objects", &other).status, 200);
    drop(s);
    let repo = data.path().join("acme/web");
    lose(&repo, &["pack", "idx"]);
    fs::remove_file(file_of(&repo, &oid(&other))).unwrap();
    // One that is not signed by a root is no replacement, and one is not enough.
    let forged = json!({ "store": [unsigned(end.clone()), other] });
    adopt(&data, &root, "acme/web", forged).unwrap_err();
    let why = adopt(&data, &root, "acme/web", json!({ "store": [end] })).unwrap_err();
    assert!(why.contains(&oid(&other)), "{why}");
    let s = start_as(data.path(), root.clone(), ReadAccess::Public);
    assert_eq!(s.get("/have").status, 503);
    drop(s);
    adopt(&data, &root, "acme/web", json!({ "store": [end, other] })).unwrap();
    let s = start_as(data.path(), root, ReadAccess::Public);
    let put = |who: &str, key| s.post(who, key, "/objects", &intent("x")).status;
    assert_eq!((put("human:a", &a), put("human:g", &gone)), (200, 401));
}

/// The README, under "Take over a repository": the root sends all its revocations along.
#[test]
fn revocations_can_be_stored_with_a_takeover_whether_or_not_they_are_there() {
    let data = TempDir::new().unwrap();
    let [root, a, b] = [(); 3].map(|()| generate_keypair().unwrap());
    let ends = [("human:a", &a), ("human:b", &b)].map(|(w, k)| revocation(w, k, "admin", &root));
    let c = generate_keypair().unwrap();
    let objects = [
        membership("human:b", &b, "admin", &root),
        membership("human:c", &c, "admin", &root),
        membership("human:a", &a, "admin", &root),
        ends[0].clone(),
    ];
    other_program(data.path(), &objects, true);
    adopt(&data, &root, "acme/web", json!({ "store": ends })).unwrap();
    let s = start_as(data.path(), root, ReadAccess::Public);
    let put = |who: &str, key| s.post(who, key, "/objects", &intent("x")).status;
    let puts = [("human:a", &a), ("human:b", &b), ("human:c", &c)].map(|(w, k)| put(w, k));
    assert_eq!(puts, [401, 401, 200]);
}

#[test]
fn a_repository_with_nothing_missing_is_served() {
    let data = TempDir::new().unwrap();
    let (s, [a, gone], _) = two_packs(&data);
    let root = s.root.clone();
    let repo = data.path().join("acme/web");
    let store = ObjectStore::new(&repo).with_roots(root_of(&root));
    // Nobody signed this one.
    let key = generate_keypair().unwrap();
    let nobody = unsigned(membership("human:n", &key, "admin", &root));
    store.put(&nobody.into()).unwrap();
    drop(s);
    let log = repo.join(".avcs/objlog");
    let whole = fs::read_to_string(&log).unwrap();
    let first = whole.lines().next().unwrap();
    let cut = &first[..first.len() - 1];
    // Lines that were cut short, come twice, or name what was deleted.
    let deleted = format!("blob_{}", "0".repeat(32));
    for more in [
        String::new(),
        cut.to_owned(),
        format!("{cut}\n{first}\n{cut}{first}\n"),
        format!("{deleted}\n\n"),
    ] {
        fs::write(&log, format!("{whole}{more}")).unwrap();
        let s = start_as(data.path(), root.clone(), ReadAccess::Public);
        let put = |who: &str, key| s.post(who, key, "/objects", &intent("x")).status;
        let puts = (put("human:a", &a), put("human:g", &gone));
        assert_eq!((s_version(&s), puts), (json!(false), (200, 401)), "{more}");
    }
    // A log that is not there is written anew.
    fs::remove_file(&log).unwrap();
    let s = start_as(data.path(), root, ReadAccess::Public);
    assert_eq!(s.get("/sync").body["oids"].as_array().unwrap().len(), 5);
}

/// Put packs back as the README says, under "Repair a damaged pack".
fn put_back(backup: &BTreeMap<PathBuf, Vec<u8>>, packs: &Path) {
    let mut there = files(packs);
    // An empty pack only takes the name.
    there.retain(|_, bytes| !bytes.is_empty());
    let differs = |f: &PathBuf| there.get(f).is_some_and(|now| *now != backup[f]);
    let (new, own): (Vec<_>, Vec<_>) = pack_numbers(backup.keys())
        .into_iter()
        .partition(|&n| pack_files(packs, n).iter().any(differs));
    let copy = |from: u32, to: u32| {
        for (from, to) in pack_files(packs, from).iter().zip(pack_files(packs, to)) {
            fs::write(to, &backup[from]).unwrap();
        }
    };
    for n in own {
        copy(n, n);
    }
    for n in new {
        let is_free = |n: &u32| !pack_files(packs, *n).iter().any(|f| f.exists());
        copy(n, (0..).find(is_free).unwrap());
    }
    take_free_numbers(packs);
}

/// Move a damaged pack away once its copy is there, as the README says.
fn take_out(packs: &Path, n: u32) {
    for file in pack_files(packs, n) {
        fs::remove_file(file).unwrap();
    }
    take_free_numbers(packs);
}

fn take_free_numbers(packs: &Path) {
    let taken = pack_numbers(files(packs).keys());
    for n in 0..*taken.last().unwrap() {
        if !taken.contains(&n) {
            fs::write(&pack_files(packs, n)[0], "").unwrap();
        }
    }
}

fn pack_files(packs: &Path, n: u32) -> [PathBuf; 2] {
    ["pack", "idx"].map(|kind| packs.join(format!("pack-{n}.{kind}")))
}

fn pack_numbers<'a>(files: impl Iterator<Item = &'a PathBuf>) -> BTreeSet<u32> {
    let number = |f: &PathBuf| f.file_stem()?.to_str()?.strip_prefix("pack-")?.parse().ok();
    files.filter_map(number).collect()
}

#[test]
fn packs_are_put_back_without_leaving_a_number_out() {
    let data = TempDir::new().unwrap();
    let (s, [a, gone], end) = two_packs(&data);
    let root = s.root.clone();
    drop(s);
    let packs = data.path().join("acme/web/.avcs/packs");
    for (from, to) in pack_files(&packs, 1).iter().zip(pack_files(&packs, 5)) {
        fs::rename(from, to).unwrap();
    }
    let backup = files(&packs);
    let index = &pack_files(&packs, 5)[1];
    fs::write(index, &backup[index][..backup[index].len() / 2]).unwrap();
    put_back(&backup, &packs);
    let s = start_as(data.path(), root.clone(), ReadAccess::Public);
    assert_eq!(s.get("/have").status, 503);
    drop(s);
    take_out(&packs, 5);
    let copy = pack_files(&packs, 1).map(|f| fs::read(f).unwrap());
    assert_eq!(copy, pack_files(&packs, 5).map(|f| backup[&f].clone()));
    // Starting leaves the empty ones there, and packing goes on after them.
    for next in [5, 6] {
        let s = start_as(data.path(), root.clone(), ReadAccess::Public);
        let have = s.get("/have").body;
        assert!(have.as_array().unwrap().contains(&json!(oid(&end))));
        let title = next.to_string();
        let put = |who: &str, key| s.post(who, key, "/objects", &intent(&title)).status;
        assert_eq!((put("human:a", &a), put("human:g", &gone)), (200, 401));
        s.look_after();
        assert_eq!(s.state("human:a", &a)["packFailed"], false);
        let taken = pack_numbers(files(&packs).keys());
        assert!(taken.into_iter().eq(0..=next));
        assert!(pack_files(&packs, next)[1].exists());
    }
}

#[test]
fn all_revocations_hold_after_packs_are_put_back() {
    type Harm = fn(&Path);
    let cut: Harm = |f| {
        let bytes = fs::read(f).unwrap();
        fs::write(f, &bytes[..bytes.len() / 2]).unwrap();
    };
    let gone: Harm = |f| fs::remove_file(f).unwrap();
    for (files_lost, harm, is_damaged) in [
        (&["pack", "idx"][..], gone, false),
        (&["pack"], gone, false),
        (&["idx"], gone, false),
        (&["pack"], cut, true),
        (&["idx"], cut, true),
    ] {
        // Whether the server went on and packed what came in then.
        for goes_on in [true, false] {
            let case = format!("{files_lost:?}, damaged: {is_damaged}, goes on: {goes_on}");
            let data = TempDir::new().unwrap();
            let (s, [a, g], _) = two_packs(&data);
            let b = s.enlist("human:b", "admin");
            let root = s.root.clone();
            let packs = data.path().join("acme/web/.avcs/packs");
            let backup = files(&packs);
            let harm_all = || {
                for kind in files_lost {
                    harm(&packs.join(format!("pack-1.{kind}")));
                }
            };
            let end = revocation("human:b", &b, "admin", &root);
            if goes_on {
                harm_all();
                _ = s.post("root", &root, "/objects", &end);
                s.look_after();
                drop(s);
            } else {
                assert_eq!(s.post("root", &root, "/objects", &end).status, 200);
                drop(s);
                harm_all();
            }
            put_back(&backup, &packs);
            let mut s = start_as(data.path(), root.clone(), ReadAccess::Public);
            let is_closed = s.get("/have").status == 503;
            assert_eq!(is_closed, is_damaged, "{case}");
            if is_closed {
                drop(s);
                take_out(&packs, 1);
                s = start_as(data.path(), root, ReadAccess::Public);
            }
            let put = |who: &str, key| s.post(who, key, "/objects", &intent("x")).status;
            let puts = [("human:a", &a), ("human:g", &g), ("human:b", &b)].map(|(w, k)| put(w, k));
            assert_eq!(puts, [200, 401, 401], "{case}");
            // And packing goes on.
            s.look_after();
            assert_eq!(s.state("human:a", &a)["packFailed"], false, "{case}");
            assert_eq!(s.post("human:g", &g, "/objects", &intent("y")).status, 401);
        }
    }
}

/// The order in the README, under "Repair a damaged pack".
#[test]
fn a_repository_is_built_anew_from_the_objects_of_its_members() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let gone = s.enlist("human:g", "proposer");
    let admin = s.enlist("human:c", "admin");
    let stays = s.enlist("human:a", "proposer");
    // Of this one, the clones have the revocation only.
    let lost = s.enlist("human:l", "proposer");
    // And the old log does not name the revocation of this one.
    let unnamed = s.enlist("human:u", "proposer");
    let secret = blob("secret");
    let rest = [
        signed(operation("human:g", 1), "human:g", &gone),
        signed(operation("human:a", 2), "human:a", &stays),
        signed(operation("human:l", 3), "human:l", &lost),
        secret.clone(),
    ];
    let redactions = [redaction(&oid(&secret), "r", "human:c", &admin)];
    let revocations = [
        revocation("human:g", &gone, "proposer", &s.root),
        revocation("human:c", &admin, "admin", &s.root),
        revocation("human:l", &lost, "proposer", &s.root),
    ];
    let of_unnamed = revocation("human:u", &unnamed, "proposer", &s.root);
    let memberships = [
        membership("human:g", &gone, "proposer", &s.root),
        membership("human:c", &admin, "admin", &s.root),
        membership("human:a", &stays, "proposer", &s.root),
        membership("human:u", &unnamed, "proposer", &s.root),
    ];
    let send = |s: &Server, objects: &[Json]| {
        let batch = json!({ "objects": objects });
        let r = s.post("root", &s.root, "/objects/batch", &batch);
        assert_eq!(r.status, 200, "{}", r.body);
        let results = r.body["results"].as_array().unwrap();
        assert_eq!(results.len(), objects.len());
        for (result, object) in results.iter().zip(objects) {
            assert_eq!(result["status"], "stored", "{result} {object}");
            assert_eq!(result["oid"], oid(object));
        }
        r.body.get("unappliedRedactions").cloned()
    };
    for objects in [&memberships[..], &rest, &redactions, &revocations] {
        send(&s, objects);
    }
    let root = s.root.clone();
    drop(s);

    let old = data.path().join("acme/web");
    let mut named: BTreeSet<_> = ObjectStore::new(&old)
        .read_obj_log_lines()
        .unwrap()
        .into_iter()
        .collect();
    let of_lost = membership("human:l", &lost, "proposer", &root);
    assert!(named.remove(&oid(&of_lost)));
    let mut anew = of_lost.clone();
    anew["createdAt"] = "2026-02-01T00:00:00.000Z".into();
    let anew = signed(anew, "root", &root);
    let second = TempDir::new().unwrap();
    let s = start_as(second.path(), root.clone(), ReadAccess::Public);
    let first = [&memberships[..], std::slice::from_ref(&anew)].concat();
    send(&s, &first);
    send(&s, &rest);
    // One that no admin signed is refused, and is no reason to stop.
    let without_effect = redaction(&oid(&secret), "other", "human:a", &stays);
    let batch = json!({ "objects": [without_effect] });
    let r = s.post("root", &s.root, "/objects/batch", &batch).body;
    assert_eq!(r["results"][0]["status"], "rejected");
    assert_eq!(send(&s, &redactions), None);
    let last = [&revocations[..], std::slice::from_ref(&of_unnamed)].concat();
    send(&s, &last);
    drop(s);
    fs::rename(&old, data.path().join("damaged")).unwrap();
    fs::rename(second.path().join("acme/web"), &old).unwrap();

    let s = start_as(data.path(), root, ReadAccess::Public);
    let have: Vec<String> = serde_json::from_value(s.get("/have").body).unwrap();
    named.extend([oid(&anew), oid(&of_unnamed)]);
    assert_eq!(have.into_iter().collect::<BTreeSet<_>>(), named);
    let get = |o: &Json| s.get(&format!("/objects/{}", oid(o))).body;
    assert_eq!(get(&rest[0])["sig"], rest[0]["sig"]);
    assert_eq!(get(&rest[2])["sig"], rest[2]["sig"]);
    assert_eq!(get(&secret)["redacted"], true);
    let write = |who: &str, key: &Keypair| s.post(who, key, "/objects", &intent("x")).status;
    for (who, key) in [
        ("human:g", &gone),
        ("human:c", &admin),
        ("human:l", &lost),
        ("human:u", &unnamed),
    ] {
        assert_eq!(write(who, key), 401, "{who}");
    }
    assert_eq!(write("human:a", &stays), 200);
    // The original does not come back by being sent once more.
    assert_eq!(s.post("human:a", &stays, "/objects", &secret).status, 200);
    assert_eq!(get(&secret)["redacted"], true);
}

/// Why the README has clones start over with `/sync` after a repository was built anew.
#[test]
fn a_position_is_good_for_one_log_only() {
    let objects = ["one", "two", "three"].map(intent);
    let [data, second] = [(); 2].map(|()| TempDir::new().unwrap());
    let s = start(&data);
    assert_eq!(s.post("root", &s.root, "/objects", &objects[0]).status, 200);
    let cursor = s.get("/sync").body["cursor"].clone();
    let anew = start(&second);
    for o in objects.iter().rev() {
        assert_eq!(anew.post("root", &anew.root, "/objects", o).status, 200);
    }
    let told = |path: &str| -> BTreeSet<String> {
        serde_json::from_value(anew.get(path).body["oids"].clone()).unwrap()
    };
    let all: BTreeSet<_> = objects.iter().map(oid).collect();
    assert_ne!(told(&format!("/sync?since={cursor}")), all);
    assert_eq!(told("/sync?since=0"), all);
}

fn write_file(who: &str, key: &Keypair, path: &str, blob: &str, deps: &[&str]) -> Json {
    let op = json!({ "type": "operation", "sessionOid": "s", "intentOid": "i",
        "actor": { "kind": "human", "id": who },
        "target": { "entityKind": "file", "entityId": path },
        "body": { "kind": "put_file", "path": path, "blobOid": blob },
        "causalDeps": deps, "declaredPurpose": "p", "lamport": 1, "createdAt": "t" });
    signed(op, who, key)
}

impl Server {
    fn get_with(&self, path: &str, name: &str, value: &str) -> (u16, String) {
        let mut s = TcpStream::connect(self.address).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        write!(
            s,
            "GET {REPO}{path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n{name}: {value}\r\n\r\n"
        )
        .unwrap();
        let mut text = String::new();
        s.read_to_string(&mut text).unwrap();
        (text[9..12].parse().unwrap(), text)
    }
}

fn etag(r: &Reply) -> String {
    let line = r.head.lines().find_map(|l| l.strip_prefix("etag: "));
    line.unwrap().to_owned()
}

#[test]
fn everybody_reads_the_state_of_a_view() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    // As an empty repository, and reading does not make one.
    let r = s.get("/reduced");
    assert_eq!((r.status, &r.body["tree"]), (200, &json!({})));
    assert_eq!(s.get("/reduced?view=other").status, 404);
    assert!(!data.path().join("acme").exists());

    let a = s.enlist("human:a", "proposer");
    let blob = json!({ "type": "blob", "data": "eAo=", "encoding": "base64" });
    let op = write_file("human:a", &a, "a.txt", &oid(&blob), &[]);
    let batch = json!({ "objects": [blob, op] });
    assert_eq!(s.post("human:a", &a, "/objects/batch", &batch).status, 200);
    let r = s.get("/reduced?view=main");
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["tree"], json!({ "a.txt": oid(&blob) }));
    assert_eq!(r.body["statuses"], json!({ oid(&op): "accepted" }));
    assert_eq!(r.body["headOps"], json!([oid(&op)]));
    assert_eq!(r.body["cursor"], s.get("/sync").body["cursor"]);
    assert_eq!(r.body["treeOmitted"], false);

    // Whoever has it does not get it again, until something changes.
    let tag = etag(&r);
    let (status, text) = s.get_with("/reduced", "if-none-match", &tag);
    assert_eq!(status, 304);
    assert!(text.ends_with("\r\n\r\n") && text.contains(&tag));
    let to = format!("/reduced/blob/{}", oid(&blob));
    assert_eq!(s.get(&to).status, 404);
    assert_eq!(s.get_with(&to, "if-match", "\"x\"").0, 412);
    assert_eq!(s.get("/reduced?view=other").status, 404);
    assert_eq!(s.get("/reduced?view=%zz").status, 400);
    let op = write_file("human:a", &a, "b.txt", &oid(&blob), &[&oid(&op)]);
    assert_eq!(s.post("human:a", &a, "/objects", &op).status, 200);
    let (status, text) = s.get_with("/reduced", "if-none-match", &tag);
    assert!(status == 200 && text.contains("b.txt"));

    let v = s.get("/version").body;
    assert_eq!(
        (&v["reduced"], &v["reducedTreeMaxEntries"]),
        (&json!(true), &json!(50_000))
    );
}

#[test]
fn everybody_reads_the_contents_that_edits_left() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let blob = |bytes: &[u8]| {
        let data = avcs_core::base64::encode(bytes);
        json!({ "type": "blob", "data": data, "encoding": "base64" })
    };
    // Whether it is sent from a buffer or needs room of its own.
    for (path, size) in [("small", 10), ("large", 1 << 20)] {
        let (base, content) = (blob(b"1\n"), blob(&vec![b'x'; size]));
        let mut op = unsigned(write_file("human:a", &a, path, &oid(&content), &[]));
        op["body"]["kind"] = "edit_file".into();
        op["body"]["baseBlobOid"] = oid(&base).into();
        let batch = json!({ "objects": [base, content, signed(op, "human:a", &a)] });
        assert_eq!(s.post("human:a", &a, "/objects/batch", &batch).status, 200);
        let r = s.get("/reduced");
        let to = r.body["tree"][path].as_str().unwrap();
        assert_ne!(to, oid(&content));
        let blob = s.get(&format!("/reduced/blob/{to}"));
        assert_eq!((blob.status, etag(&blob)), (200, etag(&r)));
        assert_eq!(blob.body["oid"], to);
        assert_eq!(blob.body["data"], content["data"]);
    }
}

#[test]
fn the_state_of_a_view_is_for_members_where_reading_is() {
    let data = TempDir::new().unwrap();
    let s = start_as(
        data.path(),
        generate_keypair().unwrap(),
        ReadAccess::Members,
    );
    let a = s.enlist("human:a", "reader");
    let blob = "/reduced/blob/blob_00000000000000000000000000000000";
    for (path, status) in [("/reduced", 200), (blob, 404)] {
        assert_eq!(s.get(path).status, 401);
        let auth = credential("human:a", &a, "GET", REPO, path, "");
        let to = format!("{REPO}{path}");
        assert_eq!(s.send("GET", &to, Some(&auth), "").status, status);
    }
}

#[test]
fn an_operation_of_an_unknown_kind_is_not_stored() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let before = s.get("/have").body;
    for body in [
        json!({ "kind": "move_lines" }),
        json!({ "kind": 1 }),
        json!({}),
        json!("note"),
    ] {
        let mut op = operation("human:a", 1);
        op["body"] = body;
        let op = signed(op, "human:a", &a);
        let r = s.post("human:a", &a, "/objects", &op);
        assert_eq!(r.status, 400, "{op}");
        let r = s.post("human:a", &a, "/objects/batch", &json!({ "objects": [op] }));
        assert_eq!(r.body["results"][0]["status"], "rejected");
    }
    assert_eq!(s.get("/have").body, before);
    for (n, kind) in [
        "put_file",
        "edit_file",
        "delete_file",
        "rename_file",
        "note",
    ]
    .iter()
    .enumerate()
    {
        let mut op = operation("human:a", n as u32);
        op["body"]["kind"] = json!(kind);
        let r = s.post("human:a", &a, "/objects", &signed(op, "human:a", &a));
        assert_eq!(r.status, 200, "{kind}");
    }
}

#[test]
fn an_object_that_does_not_have_its_form_is_not_stored() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "maintainer");
    let before = s.get("/have").body;
    let id = |n: u32| format!("blob_{n:032}");
    let blob = |more: Json| {
        let mut blob = json!({ "type": "blob", "data": "", "encoding": "base64" });
        blob.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        blob
    };
    let content = |field: &str, oid: &str| {
        let mut op = operation("human:a", 1);
        op["body"] = json!({ "kind": "edit_file", "path": "a", field: oid });
        op
    };
    let mut bad = vec![
        json!({ "type": "blob", "data": "" }),
        blob(json!({ "data": 1 })),
        blob(json!({ "chunked": true, "chunks": [id(1), "x"] })),
        content("blobOid", "x"),
        content("baseBlobOid", &id(1).replace("blob", "operation")),
    ];
    let whole = [
        operation,
        |who: &str, _| evidence(who),
        |who: &str, _| decision(who),
        |who: &str, _| promotion(who),
    ];
    for make in whole {
        // Without any one of its fields, but for those that tell whose it is.
        let whole = make("human:a", 1);
        for field in whole.as_object().unwrap().keys() {
            if !["type", "actor", "producedBy", "decidedBy", "by"].contains(&field.as_str()) {
                let mut part = whole.clone();
                part.as_object_mut().unwrap().remove(field);
                bad.push(part);
            }
        }
    }
    let send = |o: Json| {
        let o = if o["type"] == "blob" {
            o
        } else {
            signed(o, "human:a", &a)
        };
        s.post("human:a", &a, "/objects", &o)
    };
    for o in bad {
        let r = send(o.clone());
        assert_eq!(r.status, 400, "{o}");
    }
    assert_eq!(s.get("/have").body, before);
    // A content may come later than what names it.
    let good = [
        blob(json!({ "chunked": true, "chunks": [id(1)] })),
        content("blobOid", &id(2)),
        content("baseBlobOid", ""),
        operation("human:a", 1),
        evidence("human:a"),
        decision("human:a"),
        promotion("human:a"),
        intent("x"),
    ];
    for o in good {
        assert_eq!(send(o.clone()).status, 200, "{o}");
    }
    let told = s.get("/reduced").body;
    assert_eq!(told["missingContents"]["count"], 1);
    assert_eq!(told["missingContents"]["first"][0]["oid"], id(2));
}

#[test]
fn a_path_stays_where_the_files_are() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let a = s.enlist("human:a", "proposer");
    let status = |body: Json, target: &str| {
        let mut op = operation("human:a", 1);
        op["body"] = body;
        op["target"]["entityId"] = target.into();
        s.post("human:a", &a, "/objects", &signed(op, "human:a", &a))
            .status
    };
    let bad = [
        "",
        "/",
        "/a",
        "a/",
        "a//b",
        ".",
        "..",
        "../a",
        "a/../b",
        "a/..",
        "./a",
        ".git",
        ".git/config",
        ".GIT/config",
        "a/.git/config",
        ".avcs/refs",
        "a/.Avcs",
        "a\0b",
    ];
    for path in bad {
        for kind in ["put_file", "edit_file", "delete_file"] {
            assert_eq!(
                status(json!({ "kind": kind, "path": path }), "a"),
                400,
                "{path:?}"
            );
            // It stands for the path if there is none.
            assert_eq!(status(json!({ "kind": kind }), path), 400, "{path:?}");
        }
        for (from, to) in [(path, "a"), ("a", path)] {
            let body = json!({ "kind": "rename_file", "fromPath": from, "path": to });
            assert_eq!(status(body, "a"), 400, "{path:?}");
        }
    }
    for path in [
        "a",
        ".gitignore",
        "a/.github/b",
        "a/...",
        "a b/\u{c548}",
        "a.git/b",
    ] {
        assert_eq!(
            status(json!({ "kind": "put_file", "path": path }), "/"),
            200,
            "{path:?}"
        );
        let body = json!({ "kind": "rename_file", "fromPath": "x", "path": path });
        assert_eq!(status(body, "/"), 200, "{path:?}");
    }
    // A note is about anything.
    assert_eq!(status(json!({ "kind": "note" }), "/"), 200);
}

/// An operation of `who` that writes a file.
fn file(who: &str, key: &Keypair, path: &str, blob: &Json, intent: &Json) -> Json {
    let op = json!({ "type": "operation", "sessionOid": "s", "intentOid": oid(intent),
        "actor": { "id": who, "kind": "human" },
        "target": { "entityKind": "file", "entityId": path },
        "body": { "kind": "put_file", "path": path, "blobOid": oid(blob) }, "causalDeps": [],
        "declaredPurpose": "p", "lamport": 1, "createdAt": "t" });
    signed(op, who, key)
}

/// An intent with all that its type asks for.
fn whole_intent(owner: &str) -> Json {
    json!({ "type": "intent", "title": "x", "owner": owner, "kind": "feature", "priority": "p",
        "constraints": [], "successCriteria": [], "allowedScopes": [], "createdAt": "t" })
}

/// Write a file, and make a checkpoint of `main` with it.
fn checkpoint_with(s: &Server, who: &str, key: &Keypair, path: &str) -> String {
    let blob = json!({ "type": "blob", "data": "eAo=", "encoding": "base64" });
    let intent = whole_intent(who);
    let op = file(who, key, path, &blob, &intent);
    let r = s.post(
        who,
        key,
        "/objects/batch",
        &json!({ "objects": [blob, intent, op] }),
    );
    assert!(!r.body.to_string().contains("rejected"), "{}", r.body);
    let state = s.get("/reduced").body;
    assert!(state["tree"][path].is_string());
    let cp = json!({ "type": "checkpoint", "viewOid": "v", "headOps": state["headOps"],
        "treeHash": state["treeHash"], "policyOid": "p", "materializerVersion": "m",
        "evidence": {}, "status": "verified", "summary": "", "createdAt": "t" });
    assert_eq!(s.post(who, key, "/objects", &cp).status, 200);
    oid(&cp)
}

/// The body that the reference client sends.
fn finalizing(who: &str, key: &Keypair, view: &str, cp: &str, parent: Option<&str>) -> Json {
    let message = format!("finalize:{view}:{cp}:{}", parent.unwrap_or(""));
    let sig = sign_message(&key.private_key, &message).unwrap();
    json!({ "view": view, "newCheckpoint": cp, "parentHead": parent, "by": who,
        "sig": { "keyId": who, "alg": "ed25519", "sig": sig } })
}

#[test]
fn a_maintainer_finalizes_and_whoever_waits_is_told() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let m = s.enlist("human:m", "maintainer");
    let a = s.enlist("human:a", "proposer");
    let one = checkpoint_with(&s, "human:a", &a, "a.txt");
    let post = |body: &Json| s.post("human:m", &m, "/finalize", body);
    let head = || s.get("/refs").body["refs"]["head:main"].clone();

    // A role that is too low, also when somebody else sends it.
    for who in [("human:a", &a), ("human:m", &a)] {
        let r = post(&finalizing(who.0, who.1, "main", &one, None));
        assert_eq!(
            (r.status, &r.body["code"]),
            (422, &json!("role")),
            "{}",
            r.body
        );
        assert_eq!(r.body["finalized"], false);
        assert!(r.body["reason"].is_string());
    }
    let mut unsigned = finalizing("human:m", &m, "main", &one, None);
    unsigned.as_object_mut().unwrap().remove("sig");
    assert_eq!(post(&unsigned).body["code"], "role");
    assert_eq!(head(), Json::Null);

    let cursor = s.get("/sync").body["cursor"].clone();
    let tag = s.get("/reduced").head;
    thread::scope(|scope| {
        let waits = scope.spawn(|| s.get(&format!("/events?since={cursor}&timeoutMs=20000")));
        thread::sleep(Duration::from_millis(300));
        let begin = Instant::now();
        // Sent by a proposer, with the signature of the maintainer.
        let r = s.post(
            "human:a",
            &a,
            "/finalize",
            &finalizing("human:m", &m, "main", &one, None),
        );
        assert_eq!(
            (r.status, r.body),
            (200, json!({ "finalized": true, "head": one }))
        );
        let told = waits.join().unwrap().body;
        assert_eq!(told["refs"]["head:main"], one);
        assert!(begin.elapsed() < Duration::from_secs(15));
    });
    assert_eq!(head(), one);
    let etag = |head: &str| {
        head.lines()
            .find(|l| l.starts_with("etag"))
            .unwrap()
            .to_owned()
    };
    assert_ne!(etag(&s.get("/reduced").head), etag(&tag));

    // Only by whoever knows the head.
    let two = checkpoint_with(&s, "human:a", &a, "b.txt");
    for parent in [None, Some(two.as_str())] {
        let r = post(&finalizing("human:m", &m, "main", &two, parent));
        assert_eq!((r.status, &r.body["code"]), (409, &json!("head_moved")));
        assert!(r.body["reason"].as_str().unwrap().contains("head moved"));
    }
    assert_eq!(head(), one);
    let r = post(&finalizing("human:m", &m, "main", &two, Some(&one)));
    assert_eq!((r.status, head()), (200, json!(two)));
    // One that lacks something of the head is no step ahead.
    let r = post(&finalizing("human:m", &m, "main", &one, Some(&two)));
    assert_eq!(
        (r.status, &r.body["code"]),
        (422, &json!("rollback")),
        "{}",
        r.body
    );
    assert_eq!(r.body["objects"]["count"], 1);
}

#[test]
fn only_what_is_there_is_finalized() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let m = s.enlist("human:m", "maintainer");
    let reader = s.enlist("human:r", "reader");
    let cp = checkpoint_with(&s, "human:m", &m, "a.txt");
    let names = |dir: &str| -> BTreeSet<String> {
        let dir = fs::read_dir(data.path().join("acme/web/.avcs").join(dir));
        let dir = dir.into_iter().flatten();
        dir.map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect()
    };
    let before = ["", "refs"].map(names);
    let post = |body: &Json| s.post("human:m", &m, "/finalize", body);
    for view in ["", "other", "a/../b", "main:x", "Main", "protection:main"] {
        let r = post(&finalizing("human:m", &m, view, &cp, None));
        assert_eq!(
            (r.status, &r.body["code"]),
            (422, &json!("no_such_view")),
            "{view}"
        );
    }
    let absent = format!("checkpoint_{}", "0".repeat(32));
    for cp in [&absent, "x", "../../x", ""] {
        let r = post(&finalizing("human:m", &m, "main", cp, None));
        assert_eq!(
            (r.status, &r.body["code"]),
            (422, &json!("missing_object")),
            "{cp}"
        );
    }
    let have = s.get("/have").body;
    let mut have = have.as_array().unwrap().iter().filter_map(Json::as_str);
    let other = have.find(|o| !o.starts_with("checkpoint")).unwrap();
    let r = post(&finalizing("human:m", &m, "main", other, None));
    assert_eq!((r.status, &r.body["code"]), (422, &json!("malformed")));

    for body in [
        json!({}),
        json!([]),
        json!({ "view": "main", "newCheckpoint": cp, "by": 1 }),
    ] {
        assert_eq!(post(&body).status, 400, "{body}");
    }
    let mut large = finalizing("human:m", &m, "main", &cp, None);
    large["x"] = "x".repeat(64 * 1024).into();
    assert_eq!(post(&large).status, 413);
    let good = finalizing("human:m", &m, "main", &cp, None);
    assert_eq!(s.post("human:r", &reader, "/finalize", &good).status, 403);
    let to = format!("{REPO}/finalize");
    assert_eq!(s.send("POST", &to, None, &good.to_string()).status, 401);
    assert_eq!(s.send("GET", &to, None, "").status, 404);
    // Nothing is made for a repository or a view that is not there.
    let auth = credential(
        "root",
        &s.root,
        "POST",
        "/acme/new",
        "/finalize",
        &good.to_string(),
    );
    let r = s.send("POST", "/acme/new/finalize", Some(&auth), &good.to_string());
    assert_eq!((r.status, &r.body["code"]), (422, &json!("missing_object")));
    assert!(!data.path().join("acme/new").exists());
    let after = ["", "refs"].map(names);
    assert_eq!(after[1], before[1]);
    assert_eq!(s.get("/refs").body["refs"].get("head:main"), None);
    assert_eq!(post(&good).status, 200);
}

/// Store an object that `m` may store.
fn stored(s: &Server, m: &Keypair, object: &Json) -> String {
    let r = s.post("human:m", m, "/objects", object);
    assert_eq!(r.status, 200, "{}", r.body);
    oid(object)
}

fn encoded(text: &str) -> Json {
    let data = avcs_core::base64::encode(text.as_bytes());
    json!({ "type": "blob", "data": data, "encoding": "base64" })
}

/// `a` writes a file, and edits it `count` times, each time in another place and on top of the
/// first operation. Returns the oids of the edits.
fn edits(s: &Server, m: &Keypair, a: &Keypair, intent: &Json, count: usize) -> Vec<String> {
    let text = |changed: Option<usize>| {
        let lines = (0..count * 6).map(|n| match Some(n) == changed {
            true => format!("new {n}\n"),
            false => format!("line {n}\n"),
        });
        encoded(&lines.collect::<String>())
    };
    let base = text(None);
    stored(s, m, intent);
    stored(s, m, &base);
    let first = stored(s, m, &file("human:a", a, "a.txt", &base, intent));
    let edit = |n: usize| {
        let blob = stored(s, m, &text(Some(n * 6)));
        let op = json!({ "type": "operation", "sessionOid": "s", "intentOid": oid(intent),
            "actor": { "id": "human:a", "kind": "human" },
            "target": { "entityKind": "file", "entityId": "a.txt" },
            "body": { "kind": "edit_file", "path": "a.txt", "blobOid": blob,
                "baseBlobOid": oid(&base) },
            "causalDeps": [first], "declaredPurpose": "p", "lamport": 2 + n,
            "createdAt": "t" });
        stored(s, m, &signed(op, "human:a", a))
    };
    (0..count).map(edit).collect()
}

fn checkpoint_of(heads: &[String], tree: &Json) -> Json {
    json!({ "type": "checkpoint", "viewOid": "v", "headOps": heads, "treeHash": tree,
        "policyOid": "p", "materializerVersion": "m", "evidence": {}, "status": "verified",
        "summary": "", "createdAt": "t" })
}

#[test]
fn a_checkpoint_without_all_of_its_edits_is_refused_until_somebody_decides() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let m = s.enlist("human:m", "maintainer");
    let a = s.enlist("human:a", "proposer");
    let edits = edits(&s, &m, &a, &whole_intent("human:a"), 9);
    let state = s.get("/reduced").body;
    assert_eq!(state["setAside"]["count"], 1, "{state}");
    let aside = &state["setAside"]["first"][0]["operation"];
    let cp = stored(&s, &m, &checkpoint_of(&edits, &state["treeHash"]));
    let finalize = || {
        let body = finalizing("human:m", &m, "main", &cp, None);
        s.post("human:m", &m, "/finalize", &body)
    };
    let head = || s.get("/refs").body["refs"]["head:main"].clone();
    let r = finalize();
    assert_eq!(
        (r.status, &r.body["finalized"], &r.body["code"]),
        (422, &json!(false), &json!("unmerged")),
        "{}",
        r.body
    );
    assert!(r.body["reason"].is_string());
    assert_eq!(r.body["objects"], json!({ "count": 1, "first": [aside] }));
    assert_eq!(r.body["files"], json!({ "count": 0, "first": [] }));
    assert_eq!(head(), Json::Null);

    let decision = json!({ "type": "decision", "conflictId": "c", "chosenOps": [],
        "rejectedOps": [aside], "decidedBy": { "kind": "human", "id": "human:m" }, "reason": "r",
        "createdAt": "t" });
    stored(&s, &m, &signed(decision, "human:m", &m));
    let r = finalize();
    assert_eq!((r.status, head()), (200, json!(cp)), "{}", r.body);
}

#[test]
fn a_checkpoint_is_judged_by_its_own_history() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let m = s.enlist("human:m", "maintainer");
    let a = s.enlist("human:a", "proposer");
    let intent = whole_intent("human:a");
    edits(&s, &m, &a, &intent, 60);
    // Two that nobody chose from yet, and one that was built on the first of them.
    let write = |path: &str, text: &str, deps: &[&str]| {
        let blob = encoded(text);
        stored(&s, &m, &blob);
        let mut op = file("human:a", &a, path, &blob, &intent);
        op.as_object_mut().unwrap().remove("sig");
        op["causalDeps"] = json!(deps);
        stored(&s, &m, &signed(op, "human:a", &a))
    };
    let [x, _] = ["1", "2"].map(|text| write("x.txt", text, &[]));
    write("c.txt", "3", &[&x]);

    let state = s.get("/reduced").body;
    assert_eq!(state["setAside"]["count"], 52, "{state}");
    assert_ne!(state["conflicts"], json!([]));
    let heads = state["headOps"].as_array().unwrap().iter();
    let mut heads: Vec<String> = heads.map(|o| o.as_str().unwrap().to_owned()).collect();
    let aside = state["setAside"]["first"][0]["operation"].as_str().unwrap();
    assert!(!heads.iter().any(|o| o == aside));
    let own = stored(&s, &m, &checkpoint_of(&heads, &state["treeHash"]));
    heads.push(aside.to_owned());
    let more = stored(&s, &m, &checkpoint_of(&heads, &state["treeHash"]));

    let finalize = |cp: &str| {
        let body = finalizing("human:m", &m, "main", cp, None);
        s.post("human:m", &m, "/finalize", &body)
    };
    let head = || s.get("/refs").body["refs"]["head:main"].clone();
    let r = finalize(&more);
    assert_eq!(
        (r.status, &r.body["code"]),
        (422, &json!("unmerged")),
        "{}",
        r.body
    );
    // Only what is in the history is named.
    assert_eq!(r.body["objects"], json!({ "count": 1, "first": [aside] }));
    assert_eq!(r.body["files"], json!({ "count": 0, "first": [] }));
    assert_eq!(head(), Json::Null);
    let r = finalize(&own);
    assert_eq!((r.status, head()), (200, json!(own)), "{}", r.body);
}

/// The body that the reference client sends.
fn integrating(who: &str, key: &Keypair, view: &str, cp: &str, ticket: Option<&str>) -> Json {
    let message = format!("integrate:{view}:{cp}:{}", ticket.unwrap_or(""));
    let sig = sign_message(&key.private_key, &message).unwrap();
    let mut body = json!({ "view": view, "checkpoint": cp, "by": who,
        "sig": { "keyId": who, "alg": "ed25519", "sig": sig } });
    if let Some(ticket) = ticket {
        body["ticketId"] = ticket.into();
    }
    body
}

/// Checkpoints that each write one of `paths` alone, though all of them are stored.
fn apart(s: &Server, m: &Keypair, paths: &[&str]) -> Vec<String> {
    let intent = whole_intent("human:m");
    let blob = encoded("x\n");
    // What such a checkpoint is like, from a repository that has nothing else.
    let tree = |path: &str| {
        let data = TempDir::new().unwrap();
        let alone = start(&data);
        let key = alone.enlist("human:m", "maintainer");
        for o in [&blob, &intent, &file("human:m", &key, path, &blob, &intent)] {
            stored(&alone, &key, o);
        }
        alone.get("/reduced").body["treeHash"].clone()
    };
    stored(s, m, &blob);
    stored(s, m, &intent);
    let one = |path: &&str| {
        let op = stored(s, m, &file("human:m", m, path, &blob, &intent));
        stored(s, m, &checkpoint_of(&[op], &tree(path)))
    };
    paths.iter().map(one).collect()
}

fn records(s: &Server) -> usize {
    let have = s.get("/have").body;
    let have = have.as_array().unwrap().iter().filter_map(Json::as_str);
    have.filter(|oid| oid.starts_with("integration_")).count()
}

#[test]
fn a_maintainer_integrates_beside_the_head() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let m = s.enlist("human:m", "maintainer");
    assert_eq!(s.get("/version").body["integrate"], true);
    let cps = apart(&s, &m, &["a.txt", "b.txt"]);
    let post = |body: &Json| s.post("human:m", &m, "/integrate", body);
    let head = || s.get("/refs").body["refs"]["head:main"].clone();

    let r = post(&integrating("human:m", &m, "main", &cps[0], None));
    assert_eq!((r.status, &r.body["verdict"]), (200, &json!("advanced")));
    assert_eq!((&r.body["head"], head()), (&json!(cps[0]), json!(cps[0])));
    let cursor = s.get("/sync").body["cursor"].clone();
    let r = thread::scope(|scope| {
        let waits = scope.spawn(|| s.get(&format!("/events?since={cursor}&timeoutMs=20000")));
        thread::sleep(Duration::from_millis(300));
        let begin = Instant::now();
        let r = post(&integrating("human:m", &m, "main", &cps[1], Some("t-1")));
        assert_ne!(waits.join().unwrap().body["oids"], json!([]));
        assert!(begin.elapsed() < Duration::from_secs(15));
        r
    });
    assert_eq!((r.status, &r.body["head"]), (200, &head()));
    assert_ne!(head(), json!(cps[1]));
    let made = head();
    let joined = s.get(&format!("/objects/{}", made.as_str().unwrap())).body;
    assert_eq!(joined["headOps"].as_array().unwrap().len(), 2);
    assert_eq!(s.get("/reduced").body["treeHash"], joined["treeHash"]);
    // Whoever waits is told of the head and of the record.
    let told = s.get(&format!("/events?since={cursor}&timeoutMs=10"));
    assert_eq!(told.body["refs"]["head:main"], made);
    assert!(
        told.body["oids"]
            .as_array()
            .unwrap()
            .contains(&r.body["integration"])
    );

    let ticket = s.get("/integrations/t-1?view=main").body;
    assert_eq!(ticket["oid"], r.body["integration"]);
    assert_eq!(
        (&ticket["verdict"], &ticket["resultCheckpoint"]),
        (&json!("advanced"), &made)
    );
    assert_eq!(ticket["submittedCheckpoint"], cps[1]);
    assert_eq!(s.get("/integrations/t%2D1").body, ticket);
    let absent = s.get("/integrations/t-1?view=other");
    assert_eq!(
        (absent.status, &absent.body["ticketId"]),
        (404, &json!("t-1"))
    );
    assert_eq!(s.get("/integrations/t-2").status, 404);
    assert_eq!(s.get("/integrations/").status, 404);

    // Again it is the same, and not for another checkpoint.
    let again = post(&integrating("human:m", &m, "main", &cps[1], Some("t-1")));
    assert_eq!((again.status, &again.body), (200, &r.body));
    let other = post(&integrating("human:m", &m, "main", &cps[0], Some("t-1")));
    assert_eq!(
        (other.status, &other.body["code"]),
        (422, &json!("ticket_used"))
    );
    assert_eq!(other.body["verdict"], "rejected");
    assert_eq!(other.body.get("head"), None);
    assert_eq!((head(), records(&s)), (made, 2));
}

#[test]
fn what_cannot_be_integrated_changes_nothing() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let m = s.enlist("human:m", "maintainer");
    let a = s.enlist("human:a", "reviewer");
    let reader = s.enlist("human:r", "reader");
    let cp = checkpoint_with(&s, "human:m", &m, "a.txt");
    let post = |body: &Json| s.post("human:m", &m, "/integrate", body);
    let good = integrating("human:m", &m, "main", &cp, None);
    let before = s.get("/refs").body;

    for name in ["dryRun", "dry_run"] {
        for value in [json!(true), json!("true"), json!(1)] {
            let mut dry = good.clone();
            dry[name] = value;
            let r = post(&dry);
            assert_eq!((r.status, &r.body["code"]), (422, &json!("dry_run")));
            assert_eq!(r.body["verdict"], "rejected");
        }
    }
    for who in [("human:a", &a), ("human:m", &a)] {
        let r = post(&integrating(who.0, who.1, "main", &cp, None));
        assert_eq!((r.status, &r.body["code"]), (422, &json!("role")));
    }
    let mut unsigned = good.clone();
    unsigned.as_object_mut().unwrap().remove("sig");
    assert_eq!(post(&unsigned).body["code"], "role");
    for view in ["", "other", "a/../b", "main:x"] {
        let r = post(&integrating("human:m", &m, view, &cp, None));
        assert_eq!((r.status, &r.body["code"]), (422, &json!("no_such_view")));
    }
    let absent = format!("checkpoint_{}", "0".repeat(32));
    for cp in [&absent, "x", "../../x", ""] {
        let r = post(&integrating("human:m", &m, "main", cp, None));
        assert_eq!((r.status, &r.body["code"]), (422, &json!("missing_object")));
    }
    for ticket in ["a:b", "a/b", "a b", &"x".repeat(129)] {
        let r = post(&integrating("human:m", &m, "main", &cp, Some(ticket)));
        assert_eq!(r.status, 400, "{ticket}");
    }
    for body in [
        json!({}),
        json!([]),
        json!({ "view": "main", "checkpoint": cp, "by": 1 }),
    ] {
        assert_eq!(post(&body).status, 400, "{body}");
    }
    assert_eq!(s.post("human:r", &reader, "/integrate", &good).status, 403);
    let to = format!("{REPO}/integrate");
    assert_eq!(s.send("POST", &to, None, &good.to_string()).status, 401);
    assert_eq!(s.send("GET", &to, None, "").status, 404);
    let body = good.to_string();
    let auth = credential("root", &s.root, "POST", "/acme/new", "/integrate", &body);
    let r = s.send("POST", "/acme/new/integrate", Some(&auth), &body);
    assert_eq!((r.status, &r.body["code"]), (422, &json!("missing_object")));
    assert!(!data.path().join("acme/new").exists());
    assert_eq!((s.get("/refs").body, records(&s)), (before, 0));
    let mut off = good.clone();
    off["dryRun"] = false.into();
    assert_eq!(post(&off).status, 200);
}

#[test]
fn a_ticket_is_for_those_who_may_read() {
    let data = TempDir::new().unwrap();
    let s = start_as(
        data.path(),
        generate_keypair().unwrap(),
        ReadAccess::Members,
    );
    let m = s.enlist("human:m", "maintainer");
    let r = s.enlist("human:r", "reader");
    let path = "/integrations/t-1";
    assert_eq!(s.get(path).status, 401);
    let as_member = |key: &Keypair| {
        let auth = credential("human:r", key, "GET", REPO, path, "");
        s.send("GET", &format!("{REPO}{path}"), Some(&auth), "")
            .status
    };
    assert_eq!(as_member(&m), 401);
    assert_eq!(as_member(&r), 404);
}

#[test]
fn many_at_once_lose_nothing() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let names: Vec<String> = (0..4).map(|n| format!("human:{n}")).collect();
    let keys: Vec<_> = names
        .iter()
        .map(|who| s.enlist(who, "maintainer"))
        .collect();
    let m = s.enlist("human:m", "maintainer");
    let cps = apart(&s, &m, &["0.txt", "1.txt", "2.txt", "3.txt"]);
    thread::scope(|scope| {
        for ((who, key), cp) in names.iter().zip(&keys).zip(&cps) {
            let s = &s;
            scope.spawn(move || {
                // The body is the same each time, as when a client tries again.
                let body = integrating(who, key, "main", cp, None);
                let start = Instant::now();
                loop {
                    let r = s.post(who, key, "/integrate", &body);
                    if r.status == 200 {
                        break;
                    }
                    assert_eq!((r.status, &r.body["code"]), (503, &json!("busy")));
                    assert!(start.elapsed() < Duration::from_secs(60));
                    thread::sleep(Duration::from_millis(50));
                }
            });
        }
        // Somebody finalizes meanwhile, and gets it or is told that the head moved.
        let (s, m, cps) = (&s, &m, &cps);
        scope.spawn(move || {
            for _ in 0..10 {
                let head = s.get("/refs").body["refs"]["head:main"].clone();
                let parent = head.as_str();
                let body = finalizing("human:m", m, "main", parent.unwrap_or(&cps[0]), parent);
                let r = s.post("human:m", m, "/finalize", &body);
                assert!([200, 409, 503].contains(&r.status), "{}", r.body);
            }
        });
    });
    let refs = s.get("/refs").body["refs"].clone();
    let head = refs["head:main"].as_str().unwrap();
    let head = s.get(&format!("/objects/{head}")).body;
    assert_eq!(head["headOps"].as_array().unwrap().len(), 4);
    let tree = s.get("/reduced").body;
    assert_eq!(tree["treeHash"], head["treeHash"]);
    assert_eq!(tree["tree"].as_object().unwrap().len(), 4);
    // Each has its record, and the last of them made the head.
    let results: Vec<_> = refs
        .as_object()
        .unwrap()
        .iter()
        .filter(|(name, _)| name.starts_with("integration:main:"))
        .map(|(_, oid)| s.get(&format!("/objects/{}", oid.as_str().unwrap())).body)
        .collect();
    assert_eq!((results.len(), records(&s)), (4, 4));
    assert!(results.iter().all(|r| r["verdict"] == "advanced"));
    let made = |r: &Json| {
        r.get("resultCheckpoint")
            .unwrap_or(&r["submittedCheckpoint"])
            .clone()
    };
    assert!(results.iter().any(|r| made(r) == refs["head:main"]));
}

/// A name whose file has as many bytes, mostly with `unit`, which takes `each` of them.
fn filled(bytes: usize, unit: &str, each: usize) -> String {
    unit.repeat(bytes / each) + &"v".repeat(bytes % each)
}

#[test]
fn a_view_and_a_ticket_have_names_that_a_ref_can_have() {
    let data = TempDir::new().unwrap();
    let s = start(&data);
    let m = s.enlist("human:m", "maintainer");
    let a = s.enlist("human:a", "proposer");
    let cp = checkpoint_with(&s, "human:m", &m, "a.txt");
    let store = ObjectStore::new(data.path().join("acme/web"));
    let head = |view: &str| store.get_ref(&format!("head:{view}")).unwrap();
    let object = json!({ "type": "view", "name": "v", "baseViewOid": null, "createdAt": "t",
        "query": { "includeStatuses": ["accepted"] } });
    let object = store.put(&object.into()).unwrap();
    // As another program may write it.
    let new = |view: &str| {
        let file = format!("view:{}", view.replace('%', "%25").replace('/', "%2F"));
        fs::write(store.root().join("refs").join(file), &object).unwrap();
    };
    let integrate = |view: &str, ticket: Option<&str>| {
        let body = integrating("human:m", &m, view, &cp, ticket);
        s.post("human:m", &m, "/integrate", &body)
    };
    let same = |act: &dyn Fn() -> Reply, case: &str| {
        let before = (store.list_refs().unwrap(), s.get("/have").body);
        for _ in 0..2 {
            let r = act();
            assert_eq!(r.status, 422, "{case}: {}", r.body);
            assert_eq!(r.body["code"], "unusable_name", "{case}");
        }
        let after = (store.list_refs().unwrap(), s.get("/have").body);
        assert_eq!(after, before, "{case}");
    };

    for (unit, each) in [("v", 1), ("/", 3), ("%", 3), ("한", 3)] {
        for ticket in [Some("t".repeat(128)), Some("t".into()), None] {
            // A request without a ticket has one of 64 bytes.
            let room = 196 - ticket.as_ref().map_or(64, String::len);
            let ticket = ticket.as_deref();
            let view = filled(room, unit, each);
            new(&view);
            let r = integrate(&view, ticket);
            assert_eq!(r.status, 200, "{view}: {}", r.body);
            assert_eq!(head(&view).as_ref(), Some(&cp));
            let again = integrate(&view, ticket);
            assert_eq!((again.status, again.body), (200, r.body));

            let view = filled(room + 1, unit, each);
            new(&view);
            same(&|| integrate(&view, ticket), &view);
            assert_eq!(head(&view), None);
        }

        let finalize = |view: &str, who: &str, key: &Keypair| {
            let body = finalizing(who, key, view, &cp, None);
            s.post(who, key, "/finalize", &body)
        };
        let view = filled(204, unit, each);
        new(&view);
        let r = finalize(&view, "human:m", &m);
        assert_eq!(r.status, 200, "{view}: {}", r.body);
        assert_eq!(head(&view).as_ref(), Some(&cp));
        for bytes in [205, 209, 250] {
            let view = filled(bytes, unit, each);
            new(&view);
            same(&|| finalize(&view, "human:m", &m), &view);
            let r = finalize(&view, "human:a", &a);
            assert_eq!((r.status, &r.body["code"]), (422, &json!("role")));
        }
    }

    for ticket in ["t.tmp-1-2", "t.tmp.new-0123456789abcdef-1"] {
        same(&|| integrate("main", Some(ticket)), ticket);
    }
    assert_eq!(head("main"), None);
    assert_eq!(integrate("main", Some(&"t".repeat(128))).status, 200);
    assert_eq!(head("main"), Some(cp.clone()));
}
