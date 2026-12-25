//! The axum binding: from HTTP to the functions of [`Repo`], and back.

use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use avcs_core::sha256_hex;
use axum::body::{Body, Bytes, HttpBody, to_bytes};
use axum::extract::Request;
use axum::http::{HeaderMap, Method, Response, header};
use hyper::body::{Frame, SizeHint};
use serde_json::{Value as Json, json};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::time::timeout;

use crate::answer::Answer;
use crate::auth::{Credential, Nonces, Signed, now};
use crate::config::ReadAccess;
use crate::connection::{self, Doubt, Network, client};
use crate::limits::{
    ASKING, BODY_BYTES, BODY_PLACE_TIME, BODY_RATE, BODY_TIME, FETCH_BODY_BYTES, PLACE_TIME,
    READING, RECEIVING, SENDING, SMALL_ANSWER, STORING, UNPROVEN, WAITING, WAKE_TIME, WRITING,
};
use crate::members::Members;
use crate::places::{Key, Place, Places, Turns};
use crate::repo::{Repo, Sender, asked, authenticate, lock};
use crate::repos::{Found, Repos, is_name};

/// The version of the protocol.
const PROTOCOL: u32 = 5;
/// The version of the merge that goes with the objects.
const MATERIALIZER: &str = "avcs-text3/0.4.0";
/// The SHA-256 of the body of a write, in lowercase hex, as the credential signs it. With it the
/// server knows who sends a body before the body is there.
const BODY_HASH: &str = "avcs-content-sha256";
/// How many peers the log names for each [`Doubt`], as anybody can cause some of them.
const TOLD: usize = 16;
/// Long enough for a place that is free, and too short to wait for one.
const NOW: Duration = Duration::from_millis(1);

struct Server {
    repos: Arc<Repos>,
    read: ReadAccess,
    proxies: Vec<Network>,
    nonces: Mutex<Nonces>,
    receiving: Places,
    unproven: Places,
    asking: Places,
    writing: Places,
    storing: Turns,
    reading: Places,
    sending: Places,
    waiting: Places,
    stopping: watch::Receiver<bool>,
    /// What was said already about the settings of proxies.
    told: Mutex<HashSet<(Doubt, IpAddr)>>,
}

/// A body, with its place among those that are received at once.
struct Received {
    bytes: Vec<u8>,
    place: Place,
}

/// Where a request comes from and goes to: the shares it uses.
#[derive(Clone)]
struct Way {
    address: Key,
    /// Only of a repository that is there, as anybody can make up names.
    repo: Option<Key>,
}

impl Way {
    fn keys(&self) -> Vec<Key> {
        let address = std::iter::once(self.address.clone());
        address.chain(self.repo.clone()).collect()
    }
}

/// Serve until `stop` resolves. Waiting `/events` are answered then.
pub async fn serve(
    listener: TcpListener,
    repos: Arc<Repos>,
    read: ReadAccess,
    proxies: Vec<Network>,
    stop: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let (tell, stopping) = watch::channel(false);
    let server = Arc::new(Server {
        repos,
        read,
        proxies,
        nonces: Mutex::default(),
        receiving: Places::new(RECEIVING),
        unproven: Places::new(UNPROVEN),
        asking: Places::new(ASKING),
        writing: Places::new(WRITING),
        storing: Turns::new(STORING),
        reading: Places::new(READING),
        sending: Places::new(SENDING),
        waiting: Places::new(WAITING),
        stopping: stopping.clone(),
        told: Mutex::default(),
    });
    tokio::spawn(async move {
        stop.await;
        _ = tell.send(true);
    });
    connection::accept(listener, stopping, move |peer, request| {
        handle(server.clone(), peer, request)
    })
    .await;
    Ok(())
}

async fn handle(server: Arc<Server>, peer: SocketAddr, request: Request) -> Response<Body> {
    let (address, doubt) = client(peer.ip(), request.headers(), &server.proxies);
    // Whoever looks whether the server is up may do so directly.
    if let Some(doubt) = doubt.filter(|_| !is_health(request.uri().path())) {
        server.tell(doubt, peer.ip());
    }
    let answer = server.clone().route(Key::Address(address), request).await;
    // Large answers are counted until they are sent.
    let (answer, place) = match answer {
        Ok((answer, Out { room: None, way })) if answer.body.len() > SMALL_ANSWER => {
            let keys = way.keys();
            match server.sending.take(&keys, kib(&answer), PLACE_TIME).await {
                Some(room) => (answer, Some(room)),
                None => (busy(), None),
            }
        }
        Ok((answer, out)) => (answer, out.room),
        Err(refusal) => (refusal, None),
    };
    let mut response = Response::builder()
        .status(answer.status)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(seconds) = answer.retry_after {
        response = response.header(header::RETRY_AFTER, seconds);
    }
    let body = match place {
        None => Body::from(answer.body),
        Some(place) => Body::new(Sending {
            rest: answer.body,
            _place: place,
        }),
    };
    response.body(body).unwrap_or_default()
}

/// A large answer in small pieces. The connection asks for the next one when it has sent most of
/// the last, so the place is taken until nearly all is sent.
struct Sending {
    rest: Bytes,
    _place: Place,
}

impl HttpBody for Sending {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let n = self.rest.len().min(SMALL_ANSWER);
        let piece = self.rest.split_to(n);
        Poll::Ready((n > 0).then(|| Ok(Frame::data(piece))))
    }

    fn is_end_stream(&self) -> bool {
        self.rest.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.rest.len() as u64)
    }
}

/// The way of an answer, and the room to send it if it has that already.
struct Out {
    way: Way,
    room: Option<Place>,
}

type Routed = Result<(Answer, Out), Answer>;

fn kib(answer: &Answer) -> usize {
    answer.body.len().div_ceil(1024)
}

fn busy() -> Answer {
    Answer::again(503, "too many requests at once", 1)
}

/// Run something that blocks.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, Answer> + Send + 'static,
) -> Result<T, Answer> {
    tokio::task::spawn_blocking(f).await.unwrap_or_else(|e| {
        crate::log("error", format_args!("a request failed: {e}"));
        Err(Answer::error(500, "internal error"))
    })
}

/// The value of `name` in a query string. The values used here need no decoding.
fn query<'q>(query: Option<&'q str>, name: &str) -> Option<&'q str> {
    let mut pairs = query?.split('&').filter_map(|p| p.split_once('='));
    pairs.find(|(k, _)| *k == name).map(|(_, v)| v)
}

/// A position in the log. Anything else means the beginning.
fn position(raw: Option<&str>) -> usize {
    raw.and_then(|s| s.parse().ok()).unwrap_or(0)
}

impl Server {
    async fn route(self: Arc<Self>, address: Key, request: Request) -> Routed {
        let (parts, body) = request.into_parts();
        let raw_path = parts.uri.path().to_owned();
        let get = parts.method == Method::GET;
        let mut way = Way {
            address,
            repo: None,
        };
        let small = |answer, way| {
            let room = None;
            Ok((answer, Out { way, room }))
        };
        if get && is_health(&raw_path) {
            return small(Answer::ok(json!({ "ok": true })), way);
        }
        let segments: Vec<_> = raw_path.split('/').filter(|s| !s.is_empty()).collect();
        let [org, repo, rest @ ..] = &segments[..] else {
            return Err(Answer::not_found());
        };
        if rest.is_empty() {
            return Err(Answer::not_found());
        }
        if !is_name(org) || !is_name(repo) {
            let reason = "org and repo must be single path segments";
            return Err(Answer::error(400, reason));
        }
        let name = format!("{org}/{repo}");
        let path = format!("/{}", rest.join("/"));
        let auth = parts.headers.get(header::AUTHORIZATION);
        let auth = auth.and_then(|h| h.to_str().ok()).map(str::to_owned);
        let found = self.repos.find(&name);
        if matches!(found, Found::Open(_)) {
            way.repo = Some(Key::Repo(name.clone()));
        }

        if get && path == "/version" {
            return small(self.version(found, auth, &name).await?, way);
        }
        if matches!(found, Found::Closed) {
            return Err(Answer::error(503, "this repository needs its operator"));
        }
        let post = parts.method == Method::POST;
        let writes = matches!(path.as_str(), "/objects" | "/objects/batch" | "/landed");
        if post && writes {
            let answer = self.write(&way, name, path, auth, &parts.headers, body, found);
            return small(answer.await?, way);
        }
        let fetches = post && path == "/objects/fetch";
        if !get && !fetches {
            return Err(Answer::not_found());
        }

        // What rests on keys that count no more is for those who can do something about it.
        let public = self.read == ReadAccess::Public && path != "/unconfirmed";
        let credential = match public {
            true => None,
            false => Some(credential(auth.as_deref(), &name)?),
        };
        if fetches && public && !matches!(found, Found::Open(_)) {
            // There is nothing to find, whatever the body asks for.
            return small(nothing_fetched(), way);
        }
        let body = match fetches {
            true => {
                let place = &self.asking;
                let body = receive(place, &way, &parts.headers, body, FETCH_BODY_BYTES);
                Some(body.await?)
            }
            false => None,
        };
        let repo = match found {
            Found::Open(repo) => Some(repo),
            _ => None,
        };
        // The place of the body is held until all is taken from it.
        let oids = {
            let (server, repo) = (self.clone(), repo.clone());
            let (method, path) = (parts.method, path.clone());
            let read = move || {
                let bytes = body.as_ref().map_or(&[][..], |b| &b.bytes);
                if let Some(credential) = credential {
                    let request = Signed {
                        method: method.as_str(),
                        path: &path,
                        hash: &sha256_hex(bytes),
                    };
                    server.sender(repo.as_deref(), &credential, request)?;
                }
                match &body {
                    Some(body) => asked(&body.bytes),
                    None => Ok(Vec::new()),
                }
            };
            blocking(read).await?
        };
        let since = position(query(parts.uri.query(), "since"));
        if path == "/events" {
            let wait = query(parts.uri.query(), "timeoutMs");
            let wait = wait.and_then(|s| s.parse().ok()).unwrap_or(30_000);
            return self.events(way, repo, since, wait).await;
        }
        let oid = path.strip_prefix("/objects/").map(str::to_owned);
        let Some(repo) = repo else {
            // As an empty repository would. Reading does not make one.
            let empty = match (path.as_str(), oid) {
                ("/have", _) => json!([]),
                ("/sync", _) => json!({ "oids": [], "cursor": 0 }),
                ("/refs", _) => json!({ "refs": {} }),
                ("/landed", _) => json!({ "landed": [] }),
                ("/unconfirmed", _) => json!({ "oids": [] }),
                ("/objects/fetch", _) if fetches => return small(nothing_fetched(), way),
                _ => return Err(Answer::not_found()),
            };
            return small(Answer::ok(empty), way);
        };
        let read = move || match (path.as_str(), &oid) {
            ("/have", _) => repo.have(),
            ("/sync", _) => repo.sync(since),
            ("/refs", _) => repo.refs(),
            ("/landed", _) => repo.landed(),
            ("/unconfirmed", _) => repo.unconfirmed_oids(),
            ("/objects/fetch", _) if fetches => repo.fetch(&oids),
            (_, Some(oid)) => repo.object(oid),
            _ => Err(Answer::not_found()),
        };
        let read = move || Ok((read()?, false));
        let ((answer, _), room) = self.look(&way, PLACE_TIME, read).await?;
        Ok((answer, Out { way, room }))
    }

    /// Read something from a repository, when there is a place, and take the room to send it if
    /// it is large. `read` also tells whether there is news.
    ///
    /// Who has to wait for room does so without a place among those who read, and without the
    /// answer: that is read again. So whoever leaves answers unsent stands in nobody's way here.
    async fn look(
        &self,
        way: &Way,
        wait: Duration,
        read: impl Fn() -> Result<(Answer, bool), Answer> + Send + Sync + 'static,
    ) -> Result<((Answer, bool), Option<Place>), Answer> {
        let keys = way.keys();
        let read = Arc::new(read);
        let mut kept: Option<(usize, Place)> = None;
        loop {
            let place = self.reading.take(&keys, 1, wait).await;
            let place = place.ok_or_else(busy)?;
            let read = read.clone();
            // Moved in and out again: it is taken until the work is done, also when the client
            // leaves.
            let (found, place) = blocking(move || Ok((read()?, place))).await?;
            if found.0.body.len() <= SMALL_ANSWER {
                return Ok((found, None));
            }
            let need = kib(&found.0);
            let again = kept.is_some();
            let room = match kept.take() {
                Some((n, room)) if n >= need => Some(room),
                smaller => {
                    drop(smaller);
                    self.sending.take(&keys, need, NOW).await
                }
            };
            if room.is_some() {
                return Ok((found, room));
            }
            if again {
                return Err(busy());
            }
            drop((found, place));
            // A little more, as it may have grown until it is read again.
            let n = need + need / 8;
            let room = self.sending.take(&keys, n, PLACE_TIME).await;
            kept = Some((n, room.ok_or_else(busy)?));
        }
    }

    /// `GET /version`. Everybody learns what the server can do, and only members how the
    /// repository is.
    async fn version(
        self: &Arc<Self>,
        found: Found,
        auth: Option<String>,
        name: &str,
    ) -> Result<Answer, Answer> {
        let mut body = json!({
            "name": "avcs-server",
            "protocol": PROTOCOL,
            "materializer": MATERIALIZER,
            "gated": true,
            "auth": "required",
            "integrate": false,
            "events": true,
            "batch": true,
            "batchMaxBytes": BODY_BYTES,
            "reduced": false,
            // No more than that: which ones is for the operator, who has the log.
            "unservedRepositories": self.repos.has_closed(),
        });
        // A credential that does not count is no error: a client asks this before all else.
        let credential = credential(auth.as_deref(), name).ok();
        if let (Found::Open(repo), Some(credential)) = (found, credential) {
            let server = self.clone();
            let state = blocking(move || {
                let request = Signed {
                    method: "GET",
                    path: "/version",
                    hash: &sha256_hex([]),
                };
                match server.sender(Some(&repo), &credential, request) {
                    Ok(_) => Ok(Some(repo.state()?)),
                    Err(e) if e.status == 500 => Err(e),
                    Err(_) => Ok(None),
                }
            });
            if let (Some(Json::Object(state)), Some(body)) = (state.await?, body.as_object_mut()) {
                body.extend(state);
            }
        }
        Ok(Answer::ok(body))
    }

    /// Tell the operator, once for each peer, what looks wrong with the settings of a proxy.
    fn tell(&self, doubt: Doubt, peer: IpAddr) {
        let mut told = lock(&self.told);
        let count = told.iter().filter(|(d, _)| *d == doubt).count();
        if count < TOLD && told.insert((doubt, peer)) {
            crate::log("warning", format_args!("{}", doubt.advice(peer)));
        }
    }

    /// Who sent a request to `repo`, or to one that is not there yet.
    fn sender(
        &self,
        repo: Option<&Repo>,
        credential: &Credential,
        request: Signed<'_>,
    ) -> Result<Sender, Answer> {
        let members = match repo {
            Some(repo) => repo.members()?,
            None => Arc::new(Members::default()),
        };
        let roots = self.repos.roots();
        authenticate(&members, roots, credential, request, &self.nonces, now())
    }

    /// The same for a write with a body of this hash. The sender may write, as far as is known
    /// without a repository.
    fn writer(
        &self,
        repo: Option<&Repo>,
        credential: &Credential,
        path: &str,
        hash: &str,
    ) -> Result<Sender, Answer> {
        let request = Signed {
            method: "POST",
            path,
            hash,
        };
        let sender = self.sender(repo, credential, request)?;
        if let Some(repo) = repo {
            sender.may_write(repo)?;
        }
        Ok(sender)
    }

    #[allow(clippy::too_many_arguments)]
    async fn write(
        self: &Arc<Self>,
        way: &Way,
        name: String,
        path: String,
        auth: Option<String>,
        headers: &HeaderMap,
        body: Body,
        found: Found,
    ) -> Result<Answer, Answer> {
        // Before the body is read, which costs memory.
        let credential = credential(auth.as_deref(), &name)?;
        let hash = body_hash(headers)?;
        let repo = match found {
            Found::Open(repo) => Some(repo),
            _ => None,
        };
        let known = match hash {
            Some(hash) => {
                let (server, repo) = (self.clone(), repo.clone());
                let (credential, path) = (credential.clone(), path.clone());
                let admit = move || {
                    let sender = server.writer(repo.as_deref(), &credential, &path, &hash)?;
                    Ok((sender, hash))
                };
                // This spends the credential, so it is good for one place only.
                Some(blocking(admit).await?)
            }
            None => None,
        };
        let places = match known {
            Some(_) => &self.receiving,
            None => &self.unproven,
        };
        let body = receive(places, way, headers, body, BODY_BYTES).await?;
        let server = self.clone();
        let key = Key::Repo(name.clone());
        let (sender, repo, path, body) = blocking(move || {
            let hash = sha256_hex(&body.bytes);
            let sender = match known {
                Some((sender, claimed)) if claimed == hash => sender,
                Some(_) => {
                    let reason = format!("the body is not the one that {BODY_HASH} tells");
                    return Err(Answer::error(400, reason));
                }
                None => server.writer(repo.as_deref(), &credential, &path, &hash)?,
            };
            // Without members, only a root gets here.
            let repo = match repo {
                Some(repo) => repo,
                None => server.create(&name)?,
            };
            // Also when that was so before the body, as the key may be revoked since.
            sender.may_write(&repo)?;
            Ok((sender, repo, path, body))
        })
        .await?;
        let keys = [way.address.clone(), key];
        let place = self.writing.take(&keys, 1, PLACE_TIME).await;
        let place = place.ok_or_else(busy)?;
        // It is received, so somebody else can send now.
        let Received {
            bytes,
            place: received,
        } = body;
        drop(received);
        // Whoever waits for this has no share of it yet, neither of the address nor of the
        // repository, so the others go on writing.
        let [address, repo_key] = keys;
        let turn = self.storing.take(address, repo_key).await;
        let turn = turn.ok_or_else(busy)?;
        blocking(move || {
            // Moved in here: the write goes on when the client leaves and this future is dropped.
            let _held = (place, turn);
            match path.as_str() {
                "/objects" => repo.put(&sender, &bytes),
                "/objects/batch" => repo.batch(&sender, &bytes),
                _ => repo.land(&sender, &bytes),
            }
        })
        .await
    }

    fn create(&self, name: &str) -> Result<Arc<Repo>, Answer> {
        match self.repos.find_or_create(name) {
            Ok(Found::Open(repo)) => Ok(repo),
            Ok(_) => Err(Answer::error(503, "this repository needs its operator")),
            Err(e) => {
                crate::log("error", format_args!("{name} cannot be made: {e}"));
                Err(Answer::error(503, "this repository needs its operator"))
            }
        }
    }

    /// `GET /events`: answer when there is news, or after `wait` milliseconds.
    async fn events(&self, way: Way, repo: Option<Arc<Repo>>, since: usize, wait: u64) -> Routed {
        let wait = Duration::from_millis(wait.clamp(10, 120_000));
        let place = self.waiting.take(&way.keys(), 1, NOW).await;
        let _place =
            place.ok_or_else(|| Answer::again(503, "too many parked /events waiters", 5))?;
        let mut stopping = self.stopping.clone();
        let stopped = stopping.wait_for(|stop| *stop);
        let Some(repo) = repo else {
            _ = timeout(wait, stopped).await;
            let empty = Answer::ok(json!({ "cursor": 0, "oids": [], "refs": {} }));
            return Ok((empty, Out { way, room: None }));
        };
        // Before looking, so that nothing is missed in between.
        let mut changes = repo.changes();
        let look = |wait| {
            let repo = repo.clone();
            self.look(&way, wait, move || repo.events(since))
        };
        let ((answer, news), room) = look(PLACE_TIME).await?;
        if news {
            return Ok((answer, Out { way, room }));
        }
        // Nobody waits for news with room that others could use.
        drop(room);
        let changed = async {
            tokio::select! {
                _ = changes.changed() => {}
                _ = stopped => {}
            }
        };
        match timeout(wait, changed).await {
            Err(_) => Ok((answer, Out { way, room: None })),
            Ok(()) => {
                // Many are woken at once. Most of them get what the first one finds.
                let ((answer, _), room) = look(WAKE_TIME).await?;
                Ok((answer, Out { way, room }))
            }
        }
    }
}

/// Read a body of up to `max` bytes, when there is one of `places` for it.
async fn receive(
    places: &Places,
    way: &Way,
    headers: &HeaderMap,
    body: Body,
    max: usize,
) -> Result<Received, Answer> {
    let length = headers.get(header::CONTENT_LENGTH);
    let length = length.and_then(|l| l.to_str().ok()?.parse::<usize>().ok());
    if length.is_some_and(|l| l > max) {
        return Err(Answer::too_large("bodyBytes", max));
    }
    // Nothing of the body is read before there is a place, so waiting costs little.
    let place = places.take(&way.keys(), 1, BODY_PLACE_TIME).await;
    let place = place.ok_or_else(busy)?;
    let size = length.unwrap_or(max);
    let time = BODY_TIME + Duration::from_secs((size / BODY_RATE) as u64);
    match timeout(time, to_bytes(body, max)).await {
        Err(_) => Err(Answer::error(408, "the body took too long")),
        Ok(Ok(bytes)) => Ok(Received {
            bytes: bytes.into(),
            place,
        }),
        // Either too long or cut off; whoever cut it off does not read this.
        Ok(Err(_)) => Err(Answer::too_large("bodyBytes", max)),
    }
}

/// What a client says that the hash of its body is.
fn body_hash(headers: &HeaderMap) -> Result<Option<String>, Answer> {
    let mut all = headers.get_all(BODY_HASH).iter();
    let Some(hash) = all.next() else {
        return Ok(None);
    };
    let is_hex = |b: &u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    let hash = hash.to_str().ok();
    let hash = hash.filter(|h| h.len() == 64 && h.as_bytes().iter().all(is_hex));
    match (hash, all.next()) {
        (Some(hash), None) => Ok(Some(hash.to_owned())),
        _ => {
            let reason = format!("{BODY_HASH} has to be one SHA-256 in lowercase hex");
            Err(Answer::error(400, reason))
        }
    }
}

fn nothing_fetched() -> Answer {
    Answer::ok(json!({ "objects": [], "truncated": false }))
}

fn is_health(path: &str) -> bool {
    matches!(path, "/healthz" | "/health")
}

fn credential(header: Option<&str>, name: &str) -> Result<Credential, Answer> {
    Credential::read(header, &format!("/{name}"), now()).map_err(|e| Answer::error(401, e))
}
