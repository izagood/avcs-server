//! The axum binding: from HTTP to the functions of [`Repo`], and back.

use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use avcs_core::sha256_hex;
use avcs_reducer::policy::MATERIALIZER_VERSION;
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
use crate::errors::{Errors, Kind};
use crate::finalize::{Act, Attempts};
use crate::fold::{Content, Folds, Reduced, not_modified, stopped};
use crate::integrate::Asked;
use crate::limits::{
    ASKING, BATCH_BYTES, BODY_BYTES, BODY_PLACE_TIME, BODY_RATE, BODY_TIME, FETCH_BODY_BYTES,
    FINALIZE_AGAIN, FINALIZE_BODY_BYTES, FINALIZE_GRACE, FINALIZE_TIME, FINALIZING, FOLD_AGAIN,
    FOLD_GRACE, FOLD_TIME, FOLD_WAIT, PLACE_TIME, READING, RECEIVING, REDUCED_TREE, SENDING,
    SMALL_ANSWER, STORING, UNPROVEN, WAITING, WAKE_TIME, WRITING,
};
use crate::members::Members;
use crate::places::{Key, Place, Places, Turns};
use crate::repo::{Repo, Sender, asked, authenticate, lock};
use crate::repos::{Found, Repos, is_name};

/// The version of the protocol.
const PROTOCOL: u32 = 5;
/// The SHA-256 of the body of a write, in lowercase hex, as the credential signs it. With it the
/// server knows who sends a body before the body is there.
const BODY_HASH: &str = "avcs-content-sha256";
/// How many peers the log names for each [`Doubt`], as anybody can cause some of them.
const TOLD: usize = 16;
/// Long enough for a place that is free, and too short to wait for one.
const NOW: Duration = Duration::from_millis(1);
/// All that a client learns of a repository that is not served.
const CLOSED: &str = "this repository needs its operator";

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
    folds: Arc<Folds>,
    finalizing: Places,
    attempts: Attempts,
    finalize_time: Duration,
    stopping: watch::Receiver<bool>,
    /// What was said already about the settings of proxies.
    told: Mutex<HashSet<(Doubt, IpAddr)>>,
    errors: Arc<Errors>,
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
        folds: Arc::default(),
        finalizing: Places::new(FINALIZING),
        attempts: Attempts::default(),
        finalize_time: FINALIZE_TIME,
        stopping: stopping.clone(),
        told: Mutex::default(),
        errors: Arc::default(),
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
    let mut response = Response::builder().status(answer.status);
    if answer.status != 304 {
        response = response.header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(etag) = answer.etag {
        response = response.header(header::ETAG, etag);
    }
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

/// The value of `name` in a query string. The values used here need no decoding.
fn query<'q>(query: Option<&'q str>, name: &str) -> Option<&'q str> {
    let mut pairs = query?.split('&').filter_map(|p| p.split_once('='));
    pairs.find(|(k, _)| *k == name).map(|(_, v)| v)
}

/// The view that a query asks for: `main` if it names none, and `None` if that is no text.
fn view(raw: Option<&str>) -> Option<String> {
    decoded(&query(raw, "view").unwrap_or("main").replace('+', " "))
}

/// A part of a URL without its `%` escapes. `None` if that is no text.
fn decoded(raw: &str) -> Option<String> {
    let mut bytes = raw.bytes();
    let mut text = Vec::new();
    while let Some(b) = bytes.next() {
        text.push(match b {
            b'%' => {
                let digits = [bytes.next()?, bytes.next()?].map(|b| char::from(b).to_digit(16));
                (digits[0]? * 16 + digits[1]?) as u8
            }
            b => b,
        });
    }
    String::from_utf8(text).ok()
}

/// A position in the log. Anything else means the beginning.
fn position(raw: Option<&str>) -> usize {
    raw.and_then(|s| s.parse().ok()).unwrap_or(0)
}

impl Server {
    /// Run something that blocks, for a request to `repo`. If it fails, the log says why, also when
    /// the client left.
    async fn blocking<T: Send + 'static>(
        &self,
        repo: &str,
        f: impl FnOnce() -> Result<T, Answer> + Send + 'static,
    ) -> Result<T, Answer> {
        let (errors, name) = (self.errors.clone(), repo.to_owned());
        let work = move || {
            f().map_err(|mut answer| {
                if let Some((kind, why)) = answer.fault.take() {
                    errors.tell(&name, kind, &why);
                }
                answer
            })
        };
        tokio::task::spawn_blocking(work).await.unwrap_or_else(|_| {
            // Where it panicked is in the log already.
            self.errors.tell(repo, Kind::Other, "a request failed");
            Err(Answer::error(500, "internal error"))
        })
    }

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
            return Err(Answer::error(503, CLOSED));
        }
        let post = parts.method == Method::POST;
        let writes = matches!(
            path.as_str(),
            "/objects" | "/objects/batch" | "/landed" | "/finalize" | "/integrate"
        );
        if post && writes {
            let answer = self.write(&way, name, path, auth, &parts.headers, body, found);
            let answer = answer.await?;
            if answer.body.len() <= SMALL_ANSWER {
                return small(answer, way);
            }
            // Asked again, the answer is the same.
            let room = self
                .sending
                .take(&way.keys(), kib(&answer), PLACE_TIME)
                .await;
            let room = Some(room.ok_or_else(busy)?);
            return Ok((answer, Out { way, room }));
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
            self.blocking(&name, read).await?
        };
        let since = position(query(parts.uri.query(), "since"));
        if path == "/events" {
            let wait = query(parts.uri.query(), "timeoutMs");
            let wait = wait.and_then(|s| s.parse().ok()).unwrap_or(30_000);
            return self.events(way, &name, repo, since, wait).await;
        }
        let blob = path.strip_prefix("/reduced/blob/").map(str::to_owned);
        if path == "/reduced" || blob.is_some() {
            let Some(view) = view(parts.uri.query()) else {
                return Err(Answer::error(400, "`view` is no text"));
            };
            let known = match blob {
                None => header::IF_NONE_MATCH,
                Some(_) => header::IF_MATCH,
            };
            let known = parts.headers.get(known).and_then(|h| h.to_str().ok());
            let known = known.map(str::to_owned);
            return self.reduced(way, name, repo, view, blob, known).await;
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
        let ticket = match path.strip_prefix("/integrations/") {
            Some(ticket) if !ticket.contains('/') => {
                let of = view(parts.uri.query()).zip(decoded(ticket));
                let of = of.ok_or_else(|| Answer::error(400, "`view` or the ticket is no text"));
                Some(of?)
            }
            _ => None,
        };
        let read = move || match (path.as_str(), &oid) {
            _ if ticket.is_some() => {
                let (view, ticket) = ticket.as_ref().expect("just looked");
                repo.integration(view, ticket)
            }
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
        let ((answer, _), room) = self.look(&way, &name, PLACE_TIME, read).await?;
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
        name: &str,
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
            let work = move || Ok((read()?, place));
            let (found, place) = self.blocking(name, work).await?;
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

    /// `GET /reduced`, or `GET /reduced/blob/:oid` if there is a `blob`. The client has the answer
    /// with the tag `known`.
    async fn reduced(
        &self,
        way: Way,
        name: String,
        repo: Option<Arc<Repo>>,
        view: String,
        blob: Option<String>,
        known: Option<String>,
    ) -> Routed {
        let stored = repo.clone();
        let reduced = match repo {
            None => Arc::new(Reduced::empty(&view)?),
            Some(repo) => {
                let place = self.reading.take(&way.keys(), 1, PLACE_TIME).await;
                let place = place.ok_or_else(busy)?;
                let tag = {
                    let (repo, view) = (repo.clone(), view.clone());
                    let tag = move || {
                        let _place = place;
                        repo.tag(&view)
                    };
                    self.blocking(&name, tag).await?
                };
                if blob.is_none() && known.as_ref() == Some(&tag.etag) {
                    return Ok((not_modified(&tag.etag), Out { way, room: None }));
                }
                match self.folds.find(&name, &view, &tag) {
                    Some(found) => found?,
                    None => self.fold(&way, name.clone(), repo, view.clone()).await?,
                }
            }
        };
        let Some(oid) = blob else {
            return Ok((reduced.answer(known.as_deref()), Out { way, room: None }));
        };
        // Made anew for everybody who asks, so the room comes first if it is large.
        let keys = way.keys();
        let mut room = None;
        let mut most = SMALL_ANSWER;
        loop {
            let place = self.reading.take(&keys, 1, PLACE_TIME).await;
            let place = place.ok_or_else(busy)?;
            let (reduced, stored) = (reduced.clone(), stored.clone());
            let (oid, view, known) = (oid.clone(), view.clone(), known.clone());
            // The room is moved in and out: it is taken until this is done, also when the client
            // leaves.
            let make = move || {
                let _place = place;
                let made = reduced.blob(stored.as_deref(), &oid, &view, known.as_deref(), most)?;
                Ok((made, room))
            };
            let (made, held) = self.blocking(&name, make).await?;
            most = match made {
                Content::Answer(answer) => return Ok((answer, Out { way, room: held })),
                // What is stored under an oid does not grow.
                Content::Large(_) if held.is_some() => return Err(busy()),
                Content::Large(bytes) => bytes,
            };
            let taken = self
                .sending
                .take(&keys, most.div_ceil(1024), PLACE_TIME)
                .await;
            room = Some(taken.ok_or_else(busy)?);
        }
    }

    /// Reduce a view when it is its turn. That goes on when the client leaves, for the next one.
    async fn fold(
        &self,
        way: &Way,
        name: String,
        repo: Arc<Repo>,
        view: String,
    ) -> Result<Arc<Reduced>, Answer> {
        let full = || Answer::again(503, "too many requests for a reduction", 5);
        let line = &self.folds.line;
        let turn = line.take(way.address.clone(), Key::Repo(name.clone()), FOLD_WAIT);
        let turn = turn.await.ok_or_else(full)?;
        let (folds, stopping) = (self.folds.clone(), self.stopping.clone());
        let repo_name = name.clone();
        let work = self.blocking(&repo_name, move || {
            let _turn = turn;
            // Somebody who waited, too, may have been first.
            if let Some(found) = folds.find(&name, &view, &repo.tag(&view)?) {
                return found;
            }
            let end = Instant::now() + FOLD_TIME;
            let outcome = repo.reduce(&view, &|| Instant::now() >= end || *stopping.borrow())?;
            if outcome.stopped && *stopping.borrow() {
                // The view may be as quick as any.
                return Err(Answer::again(503, "the server is stopping", 5));
            }
            folds.keep(&name, &view, &outcome);
            outcome.result
        });
        timeout(FOLD_TIME + FOLD_GRACE, work)
            .await
            .unwrap_or_else(|_| Err(stopped(FOLD_AGAIN)))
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
            "materializer": MATERIALIZER_VERSION,
            "gated": true,
            "auth": "required",
            "integrate": true,
            "events": true,
            "batch": true,
            "batchMaxBytes": BATCH_BYTES,
            "reduced": true,
            "reducedTreeMaxEntries": REDUCED_TREE,
            // No more than that: which ones is for the operator, who has the log.
            "unservedRepositories": self.repos.has_closed(),
        });
        // A credential that does not count is no error: a client asks this before all else.
        let credential = credential(auth.as_deref(), name).ok();
        if let (Found::Open(repo), Some(credential)) = (found, credential) {
            let server = self.clone();
            let state = self.blocking(name, move || {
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
                Some(self.blocking(&name, admit).await?)
            }
            None => None,
        };
        let places = match known {
            Some(_) => &self.receiving,
            None => &self.unproven,
        };
        let act = match path.as_str() {
            "/finalize" => Some(Act::Finalize),
            "/integrate" => Some(Act::Integrate),
            _ => None,
        };
        let most = act.map_or(BODY_BYTES, |_| FINALIZE_BODY_BYTES);
        let body = receive(places, way, headers, body, most).await?;
        let (server, repo_name) = (self.clone(), name.clone());
        let key = Key::Repo(name.clone());
        let (sender, repo, path, body) = self
            .blocking(&name, move || {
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
                let repo = match (repo, act) {
                    (Some(repo), _) => repo,
                    // There is no checkpoint.
                    (None, Some(act)) => return Err(act.missing()),
                    (None, None) => server.create(&repo_name)?,
                };
                // Also when that was so before the body, as the key may be revoked since.
                sender.may_write(&repo)?;
                Ok((sender, repo, path, body))
            })
            .await?;
        let keys = [way.address.clone(), key];
        if let Some(act) = act {
            let asked = Asked::read(act, &body.bytes)?;
            drop(body);
            return self.judge(keys, name, repo, sender, asked).await;
        }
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
        self.blocking(&name, move || {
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

    /// `POST /finalize` or `POST /integrate`, when it is its turn among the reductions: both reduce
    /// the view, too. That goes on when the client leaves. Others write to the repository meanwhile.
    async fn judge(
        &self,
        keys: [Key; 2],
        name: String,
        repo: Arc<Repo>,
        sender: Sender,
        request: Asked,
    ) -> Result<Answer, Answer> {
        let act = request.act();
        let mut attempt = self.attempts.begin(act, &name, sender.key())?;
        // Places and turns are for those who may have this done. The one of the key is taken by now, so it
        // has this done once at a time, too.
        let (asked, request) = (repo.clone(), Arc::new(request));
        let claim = request.clone();
        self.blocking(&name, move || claim.may(&asked)).await?;
        let place = self.finalizing.take(&keys, 1, PLACE_TIME).await;
        let full = || {
            let reason = "too many requests at once";
            act.later("busy", reason, Duration::from_secs(5))
        };
        let place = place.ok_or_else(full)?;
        let [address, repo_key] = keys;
        let turn = self.folds.line.take(address, repo_key, FOLD_WAIT).await;
        let turn = turn.ok_or_else(full)?;
        let (time, stopping) = (self.finalize_time, self.stopping.clone());
        let work = self.blocking(&name, move || {
            let _held = (place, turn);
            // The key may be revoked since. Who signed the request is looked at again below.
            sender.may_write(&repo)?;
            let begin = Instant::now();
            let stop = || begin.elapsed() >= time || *stopping.borrow();
            let verdict = request.judge(&repo, &stop);
            let is_stopped = matches!(verdict, Ok(None));
            if is_stopped && *stopping.borrow() {
                let reason = "the server is stopping";
                return Err(act.later("busy", reason, Duration::from_secs(5)));
            }
            // This is about whoever asked, and says nothing about `/reduced`.
            attempt.took(begin.elapsed(), is_stopped);
            verdict?.ok_or_else(|| act.stopped(FINALIZE_AGAIN))
        });
        timeout(time + FINALIZE_GRACE, work)
            .await
            .unwrap_or_else(|_| Err(act.stopped(FINALIZE_AGAIN)))
    }

    fn create(&self, name: &str) -> Result<Arc<Repo>, Answer> {
        match self.repos.find_or_create(name) {
            Ok(Found::Open(repo)) => Ok(repo),
            Ok(_) => Err(Answer::error(503, CLOSED)),
            Err(e) => Err(Answer::fault(
                503,
                CLOSED,
                format!("it cannot be made: {e}"),
            )),
        }
    }

    /// `GET /events`: answer when there is news, or after `wait` milliseconds.
    async fn events(
        &self,
        way: Way,
        name: &str,
        repo: Option<Arc<Repo>>,
        since: usize,
        wait: u64,
    ) -> Routed {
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
            self.look(&way, name, wait, move || repo.events(since))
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

#[cfg(test)]
mod tests {
    use super::*;
    use avcs_core::identity::{Keypair, PublicKey, generate_keypair, sign_message};

    #[test]
    fn the_name_of_a_view_is_decoded() {
        let name = |q| view(Some(q));
        assert_eq!(view(None).as_deref(), Some("main"));
        assert_eq!(name("a=b").as_deref(), Some("main"));
        assert_eq!(name("view=").as_deref(), Some(""));
        assert_eq!(
            name("a=b&view=x%2Fy+%ec%95%88&view=z").as_deref(),
            Some("x/y 안")
        );
        for bad in ["view=%", "view=%2", "view=%zz", "view=%ff", "view=%+1"] {
            assert_eq!(name(bad), None, "{bad}");
        }
    }

    fn server(data: &std::path::Path, roots: &[PublicKey]) -> (Arc<Server>, watch::Sender<bool>) {
        let (tell, stopping) = watch::channel(false);
        let server = Server {
            repos: Arc::new(Repos::open(data, roots).unwrap()),
            read: ReadAccess::Public,
            proxies: Vec::new(),
            nonces: Mutex::default(),
            receiving: Places::new(RECEIVING),
            unproven: Places::new(UNPROVEN),
            asking: Places::new(ASKING),
            writing: Places::new(WRITING),
            storing: Turns::new(STORING),
            reading: Places::new(READING),
            sending: Places::new(SENDING),
            waiting: Places::new(WAITING),
            folds: Arc::default(),
            finalizing: Places::new(FINALIZING),
            attempts: Attempts::default(),
            finalize_time: FINALIZE_TIME,
            stopping,
            told: Mutex::default(),
            errors: Arc::default(),
        };
        (Arc::new(server), tell)
    }

    /// A server with a repository whose members sign with `keys`.
    struct Finalizing {
        server: Arc<Server>,
        repo: Arc<Repo>,
        root: Keypair,
        keys: Vec<Keypair>,
        _tell: watch::Sender<bool>,
        _data: tempfile::TempDir,
    }

    impl Finalizing {
        /// Each of `roles` is the one of the member with that number.
        fn new(roles: &[&str]) -> Self {
            let data = tempfile::tempdir().unwrap();
            let root = generate_keypair().unwrap();
            let key = PublicKey::from_pem(&root.public_key).unwrap();
            let (server, _tell) = server(data.path(), &[key]);
            let Ok(Found::Open(repo)) = server.repos.find_or_create("a/b") else {
                panic!()
            };
            let keys = roles.iter().map(|_| generate_keypair().unwrap()).collect();
            let all = Self {
                server,
                repo,
                root,
                keys,
                _tell,
                _data: data,
            };
            for (who, role) in roles.iter().enumerate() {
                all.enlist(who, role, None);
            }
            all
        }

        fn enlist(&self, who: usize, role: &str, end: Option<&str>) {
            let mut m = json!({ "type": "membership", "actorId": format!("human:{who}"),
                "role": role, "publicKey": self.keys[who].public_key, "issuedBy": "root",
                "createdAt": "t" });
            if let Some(end) = end {
                m["revokedAt"] = end.into();
            }
            let oid = self.repo.store.put(&m.clone().into()).unwrap();
            let sig = sign_message(&self.root.private_key, &oid).unwrap();
            m["sig"] = json!({ "keyId": "root", "alg": "ed25519", "sig": sig });
            self.repo.store.put(&m.into()).unwrap();
        }

        /// `sender` sends from the address `n` what `by` signed.
        fn ask(&self, n: u8, sender: usize, by: usize) -> impl Future<Output = Answer> + use<> {
            self.ask_to(Act::Finalize, n, sender, by)
        }

        fn ask_to(
            &self,
            act: Act,
            n: u8,
            sender: usize,
            by: usize,
        ) -> impl Future<Output = Answer> + use<> {
            let (server, repo) = (self.server.clone(), self.repo.clone());
            let key = PublicKey::from_pem(&self.keys[sender].public_key).unwrap();
            let sender = Sender::of(&format!("human:{sender}"), key);
            let message = match act {
                Act::Finalize => "finalize:main:checkpoint_0:",
                Act::Integrate => "integrate:main:checkpoint_0:",
            };
            let sig = sign_message(&self.keys[by].private_key, message).unwrap();
            let body = json!({ "view": "main", "newCheckpoint": "checkpoint_0",
                "checkpoint": "checkpoint_0", "by": format!("human:{by}"), "sig": { "sig": sig } });
            let request = Asked::read(act, body.to_string().as_bytes()).unwrap();
            let keys = [Key::Address([10, 0, 0, n].into()), Key::Repo("a/b".into())];
            async move {
                let asked = server.judge(keys, "a/b".into(), repo, sender, request);
                asked.await.unwrap_or_else(|a| a)
            }
        }

        /// Have the turn, as somebody who reduces a view elsewhere.
        async fn hold(&self) -> crate::line::InLine {
            let address = Key::Address([10, 0, 0, 9].into());
            let line = &self.server.folds.line;
            let turn = line.take(address, Key::Repo("c/d".into()), FOLD_WAIT);
            turn.await.unwrap()
        }
    }

    fn code(a: &Answer) -> (u16, String) {
        let body: Json = serde_json::from_slice(&a.body).unwrap();
        let code = body["code"].as_str().unwrap_or_default();
        (a.status, code.to_owned())
    }

    /// The checkpoint is not there, which is seen when it is judged.
    fn judged() -> (u16, String) {
        (422, "missing_object".into())
    }

    #[tokio::test(start_paused = true)]
    async fn places_are_for_those_who_may_finalize() {
        let all = Finalizing::new(&["proposer", "reviewer", "proposer", "maintainer"]);
        let turn = all.hold().await;
        let start = tokio::time::Instant::now();
        let others: Vec<_> = (0..3)
            .map(|who| {
                let asks: Vec<_> = (0..20).map(|_| all.ask(who as u8, who, who)).collect();
                tokio::spawn(async move {
                    for ask in asks {
                        assert_eq!(code(&ask.await), (422, "role".into()));
                    }
                })
            })
            .collect();
        tokio::task::yield_now().await;
        let waits = tokio::spawn(all.ask(5, 3, 3));
        for other in others {
            other.await.unwrap();
        }
        // Nobody waited for that, though the turn is somebody else's.
        assert!(start.elapsed() < Duration::from_secs(1));
        tokio::time::sleep(PLACE_TIME * 2).await;
        assert!(!waits.is_finished());
        drop(turn);
        assert_eq!(code(&waits.await.unwrap()), judged());
    }

    #[tokio::test(start_paused = true)]
    async fn who_may_finalize_is_looked_at_again_when_it_is_their_turn() {
        let all = Finalizing::new(&["maintainer", "maintainer", "proposer"]);
        let turn = all.hold().await;
        let own = tokio::spawn(all.ask(1, 0, 0));
        // Somebody else sends it, whose own key is fine.
        let sent = tokio::spawn(all.ask(2, 2, 1));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!own.is_finished() && !sent.is_finished());
        for who in [0, 1] {
            all.enlist(who, "maintainer", Some("u"));
        }
        drop(turn);
        assert_eq!(own.await.unwrap().status, 403);
        assert_eq!(code(&sent.await.unwrap()), (422, "role".into()));
    }

    #[tokio::test(start_paused = true)]
    async fn finalizing_waits_for_its_turn_and_leaves_the_others_theirs() {
        let mut all = Finalizing::new(&["maintainer"; 4]);
        // Somebody reduces a view.
        let turn = all.hold().await;
        let start = tokio::time::Instant::now();
        let first = tokio::spawn(all.ask(1, 0, 0));
        let second = tokio::spawn(all.ask(2, 1, 1));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!first.is_finished() && !second.is_finished());
        // The same person does not even wait, and of the others only so many do.
        assert_eq!(code(&all.ask(3, 0, 0).await), (503, "busy".into()));
        assert_eq!(start.elapsed().as_secs(), 1);
        assert_eq!(all.ask(3, 2, 2).await.status, 503);
        assert_eq!(start.elapsed().as_secs(), 1 + PLACE_TIME.as_secs());
        drop(turn);
        for one in [first, second] {
            assert_eq!(code(&one.await.unwrap()), judged());
        }

        // There is no time at all.
        Arc::get_mut(&mut all.server).unwrap().finalize_time = Duration::ZERO;
        let late = all.ask(1, 0, 0).await;
        assert_eq!(code(&late), (503, "stopped".into()));
        assert_eq!(late.retry_after, Some(FINALIZE_AGAIN.as_secs()));
        // Whoever asked does not get another turn, not even when somebody has it.
        let turn = all.hold().await;
        assert_eq!(code(&all.ask(1, 0, 0).await), (503, "stopped".into()));
        drop(turn);
        // It is nobody else's fault, and the view is reduced as before.
        Arc::get_mut(&mut all.server).unwrap().finalize_time = FINALIZE_TIME;
        assert_eq!(all.ask(1, 3, 3).await.status, 422);
        let way = Way {
            address: Key::Address([10, 0, 0, 1].into()),
            repo: Some(Key::Repo("a/b".into())),
        };
        let reduced = all.server.reduced(
            way,
            "a/b".into(),
            Some(all.repo.clone()),
            "main".into(),
            None,
            None,
        );
        let reduced = reduced.await.map_or_else(|a| a, |(a, _)| a);
        assert_eq!(reduced.status, 200);
    }

    #[tokio::test(start_paused = true)]
    async fn finalizing_and_integrating_count_together() {
        let mut all = Finalizing::new(&["maintainer", "maintainer", "maintainer", "proposer"]);
        for (first, second) in [
            (Act::Finalize, Act::Integrate),
            (Act::Integrate, Act::Finalize),
        ] {
            let turn = all.hold().await;
            let start = tokio::time::Instant::now();
            // Who may not does not wait.
            let low = all.ask_to(Act::Integrate, 4, 3, 3).await;
            assert_eq!(code(&low), (422, "role".into()));
            let waits = tokio::spawn(all.ask_to(first, 1, 0, 0));
            let other = tokio::spawn(all.ask_to(second, 2, 1, 1));
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(!waits.is_finished() && !other.is_finished());
            // One at a time with each key, and only so many together.
            let same = all.ask_to(second, 3, 0, 0).await;
            assert_eq!(code(&same), (503, "busy".into()));
            assert_eq!(start.elapsed().as_secs(), 1);
            assert_eq!(all.ask_to(second, 3, 2, 2).await.status, 503);
            assert_eq!(start.elapsed().as_secs(), 1 + PLACE_TIME.as_secs());
            drop(turn);
            for one in [waits, other] {
                assert_eq!(code(&one.await.unwrap()), judged());
            }

            // After one that took too long, the other has to wait, too.
            Arc::get_mut(&mut all.server).unwrap().finalize_time = Duration::ZERO;
            let late = all.ask_to(first, 1, 0, 0).await;
            assert_eq!(code(&late), (503, "stopped".into()));
            Arc::get_mut(&mut all.server).unwrap().finalize_time = FINALIZE_TIME;
            assert_eq!(
                code(&all.ask_to(second, 1, 0, 0).await),
                (503, "stopped".into())
            );
            assert_eq!(code(&all.ask_to(second, 1, 1, 1).await), judged());
            Arc::get_mut(&mut all.server).unwrap().attempts = Attempts::default();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn who_may_integrate_is_looked_at_again_when_it_is_their_turn() {
        let all = Finalizing::new(&["maintainer", "maintainer", "proposer"]);
        let turn = all.hold().await;
        let own = tokio::spawn(all.ask_to(Act::Integrate, 1, 0, 0));
        let sent = tokio::spawn(all.ask_to(Act::Integrate, 2, 2, 1));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!own.is_finished() && !sent.is_finished());
        for who in [0, 1] {
            all.enlist(who, "maintainer", Some("u"));
        }
        drop(turn);
        assert_eq!(own.await.unwrap().status, 403);
        assert_eq!(code(&sent.await.unwrap()), (422, "role".into()));
        let records = all.repo.store.list_oids(Some("integration")).unwrap();
        assert!(records.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn one_view_is_reduced_at_a_time_and_only_so_many_wait() {
        let data = tempfile::tempdir().unwrap();
        let (server, tell) = server(data.path(), &[]);
        let repos = server.repos.clone();
        let Ok(Found::Open(repo)) = repos.find_or_create("a/b") else {
            panic!()
        };
        let way = |n: u8| Way {
            address: Key::Address([10, 0, 0, n].into()),
            repo: Some(Key::Repo("a/b".into())),
        };
        let ask = |n: u8| {
            let (server, repo) = (server.clone(), repo.clone());
            async move {
                let asked =
                    server.reduced(way(n), "a/b".into(), Some(repo), "main".into(), None, None);
                asked.await.map_or_else(|a| a, |(a, _)| a)
            }
        };
        // Somebody has the turn.
        let turn = server
            .folds
            .line
            .take(way(9).address, Key::Repo("c/d".into()), FOLD_WAIT)
            .await
            .unwrap();
        let most = crate::limits::FOLDS_WAITING;
        let start = tokio::time::Instant::now();
        let waiting: Vec<_> = (0..most.address).map(|_| tokio::spawn(ask(1))).collect();
        tokio::time::sleep(Duration::from_secs(1)).await;
        // One more of the same address does not wait, and another one does.
        let refused = ask(1).await;
        assert_eq!((refused.status, refused.retry_after), (503, Some(5)));
        assert!(start.elapsed() < Duration::from_secs(2));
        // Nobody else is kept from reading.
        let route = |path: &str| {
            let request = Request::get(path).body(Body::empty()).unwrap();
            server.clone().route(way(1).address, request)
        };
        assert_eq!(route("/a/b/have").await.unwrap().0.status, 200);
        for w in waiting {
            let late = w.await.unwrap();
            assert_eq!((late.status, late.retry_after), (503, Some(5)));
        }
        assert!(start.elapsed() < FOLD_WAIT + Duration::from_secs(1));
        // When it is given back, whoever waits is next, and the others find what that one made.
        let next = tokio::spawn(ask(1));
        let after = tokio::spawn(ask(1));
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(turn);
        let made = next.await.unwrap();
        assert_eq!(made.status, 200);
        let shared = after.await.unwrap();
        assert_eq!(shared.body.as_ptr(), made.body.as_ptr());
        let turn = server
            .folds
            .line
            .take(way(9).address, Key::Repo("c/d".into()), FOLD_WAIT)
            .await
            .unwrap();
        assert_eq!(ask(2).await, made);
        drop(turn);
        // What the end of the server cut off is not held against the view.
        let intent = json!({ "type": "intent", "title": "x" });
        repo.store.put(&intent.into()).unwrap();
        tell.send(true).unwrap();
        let cut_off = ask(2).await;
        assert_eq!((cut_off.status, cut_off.retry_after), (503, Some(5)));
        tell.send(false).unwrap();
        assert_eq!(ask(2).await.status, 200);
    }
}
