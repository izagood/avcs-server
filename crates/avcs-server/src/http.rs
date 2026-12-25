//! The axum binding: from HTTP to the functions of [`Repo`], and back.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody, to_bytes};
use axum::extract::Request;
use axum::http::{Method, Response, header};
use hyper::body::{Frame, SizeHint};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::time::timeout;

use crate::answer::Answer;
use crate::auth::{Credential, Nonces, Signed, now};
use crate::config::ReadAccess;
use crate::connection::{self, Network, client};
use crate::limits::{
    BODY_BYTES, BODY_PLACE_TIME, BODY_RATE, BODY_TIME, FETCH_BODY_BYTES, PLACE_TIME, READING,
    RECEIVING, SENDING, SMALL_ANSWER, STORING, WAITING, WAKE_TIME, WRITING,
};
use crate::members::Members;
use crate::places::{Key, Place, Places};
use crate::repo::{Repo, Sender, asked, authenticate};
use crate::repos::{Found, Repos, is_name};

/// The version of the protocol.
const PROTOCOL: u32 = 5;
/// The version of the merge that goes with the objects.
const MATERIALIZER: &str = "avcs-text3/0.4.0";

struct Server {
    repos: Arc<Repos>,
    read: ReadAccess,
    proxies: Vec<Network>,
    nonces: Mutex<Nonces>,
    receiving: Places,
    writing: Places,
    storing: Places,
    reading: Places,
    sending: Places,
    waiting: Places,
    stopping: watch::Receiver<bool>,
    /// Whether it was said that a proxy is there which the settings do not name.
    told: AtomicBool,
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
        writing: Places::new(WRITING),
        storing: Places::new(STORING),
        reading: Places::new(READING),
        sending: Places::new(SENDING),
        waiting: Places::new(WAITING),
        stopping: stopping.clone(),
        told: AtomicBool::new(false),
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
    let address = client(peer.ip(), request.headers(), &server.proxies);
    let forwarded = request.headers().contains_key("x-forwarded-for");
    if forwarded && server.proxies.is_empty() && !server.told.swap(true, Ordering::Relaxed) {
        crate::log(
            "warning",
            format_args!(
                "{} says that it is a proxy. If it is yours, name it in AVCS_SERVER_PROXIES: \
                 until then all its clients share the limits of one address",
                peer.ip()
            ),
        );
    }
    let answer = server.clone().route(Key::Address(address), request).await;
    // Large answers are counted until they are sent, and so is the work of finding them until
    // there is room.
    let (answer, place) = match answer {
        Ok((answer, _)) if answer.body.len() <= SMALL_ANSWER => (answer, None),
        Ok((answer, found)) => {
            let kib = answer.body.len().div_ceil(1024);
            let keys = found.way.keys();
            match server.sending.take(&keys, kib, PLACE_TIME).await {
                Some(place) => (answer, Some(place)),
                None => (busy(), None),
            }
        }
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

/// How an answer was found: its way, and the place of the work, which is held until there is
/// room to send it.
struct Work {
    way: Way,
    _place: Option<Place>,
}

type Routed = Result<(Answer, Work), Answer>;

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
            let _place = None;
            Ok((answer, Work { way, _place }))
        };
        if get && matches!(raw_path.as_str(), "/healthz" | "/health") {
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
            return small(self.version(found).await?, way);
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

        let credential = match self.read {
            ReadAccess::Public => None,
            ReadAccess::Members => Some(credential(auth.as_deref(), &name)?),
        };
        let body = match fetches {
            true => Some(
                self.body(&way, &parts.headers, body, FETCH_BODY_BYTES)
                    .await?,
            ),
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
                        body: bytes,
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
                ("/objects/fetch", _) if fetches => json!({ "objects": [], "truncated": false }),
                _ => return Err(Answer::not_found()),
            };
            return small(Answer::ok(empty), way);
        };
        self.look(way, PLACE_TIME, move || match (path.as_str(), oid) {
            ("/have", _) => repo.have(),
            ("/sync", _) => repo.sync(since),
            ("/refs", _) => repo.refs(),
            ("/landed", _) => repo.landed(),
            ("/unconfirmed", _) => repo.unconfirmed_oids(),
            ("/objects/fetch", _) if fetches => repo.fetch(&oids),
            (_, Some(oid)) => repo.object(&oid),
            _ => Err(Answer::not_found()),
        })
        .await
    }

    /// Read something from a repository, when there is a place.
    async fn look<T: Send + 'static>(
        &self,
        way: Way,
        wait: Duration,
        read: impl FnOnce() -> Result<T, Answer> + Send + 'static,
    ) -> Result<(T, Work), Answer> {
        let place = self.reading.take(&way.keys(), 1, wait).await;
        let place = place.ok_or_else(busy)?;
        // Moved in and out again: it is taken until the work is done, also when the client leaves.
        let (found, place) = blocking(move || Ok((read()?, place))).await?;
        let _place = Some(place);
        Ok((found, Work { way, _place }))
    }

    async fn version(&self, found: Found) -> Result<Answer, Answer> {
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
        });
        if let Found::Open(repo) = found {
            let unapplied = repo.unapplied_redactions().len();
            let unconfirmed = repo.unconfirmed().len();
            if unconfirmed > 0 {
                body["unconfirmedObjects"] = unconfirmed.into();
            }
            if repo.pack_failed() {
                body["packFailed"] = true.into();
            }
            let members = blocking(move || Ok(repo.members()?)).await?;
            if !members.unverified.is_empty() {
                body["unverifiedMemberships"] = members.unverified.len().into();
            }
            if unapplied > 0 {
                body["unappliedRedactions"] = unapplied.into();
            }
        }
        Ok(Answer::ok(body))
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
            None => Members::default(),
        };
        let roots = self.repos.roots();
        authenticate(&members, roots, credential, request, &self.nonces, now())
    }

    #[allow(clippy::too_many_arguments)]
    async fn write(
        self: &Arc<Self>,
        way: &Way,
        name: String,
        path: String,
        auth: Option<String>,
        headers: &axum::http::HeaderMap,
        body: Body,
        found: Found,
    ) -> Result<Answer, Answer> {
        // Before the body is read, which costs memory.
        let credential = credential(auth.as_deref(), &name)?;
        let body = self.body(way, headers, body, BODY_BYTES).await?;
        let repo = match found {
            Found::Open(repo) => Some(repo),
            _ => None,
        };
        let server = self.clone();
        let key = Key::Repo(name.clone());
        let (sender, repo, path, body) = blocking(move || {
            let request = Signed {
                method: "POST",
                path: &path,
                body: &body.bytes,
            };
            let sender = server.sender(repo.as_deref(), &credential, request)?;
            // Without members, only a root gets here.
            let repo = match repo {
                Some(repo) => repo,
                None => server.create(&name)?,
            };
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
        // The share of the address comes first here too: whoever waits for it does not keep the
        // others from writing to the same repository.
        let turn = self.storing.take(&keys, 1, Duration::MAX).await;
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

    async fn body(
        &self,
        way: &Way,
        headers: &axum::http::HeaderMap,
        body: Body,
        max: usize,
    ) -> Result<Received, Answer> {
        let length = headers.get(header::CONTENT_LENGTH);
        let length = length.and_then(|l| l.to_str().ok()?.parse::<usize>().ok());
        if length.is_some_and(|l| l > max) {
            return Err(Answer::too_large("bodyBytes", max));
        }
        // Nothing of the body is read before there is a place, so waiting costs little.
        let place = self.receiving.take(&way.keys(), 1, BODY_PLACE_TIME).await;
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

    /// `GET /events`: answer when there is news, or after `wait` milliseconds.
    async fn events(&self, way: Way, repo: Option<Arc<Repo>>, since: usize, wait: u64) -> Routed {
        let wait = Duration::from_millis(wait.clamp(10, 120_000));
        let now = Duration::from_millis(1);
        let place = self.waiting.take(&way.keys(), 1, now).await;
        let _place =
            place.ok_or_else(|| Answer::again(503, "too many parked /events waiters", 5))?;
        let mut stopping = self.stopping.clone();
        let stopped = stopping.wait_for(|stop| *stop);
        let Some(repo) = repo else {
            _ = timeout(wait, stopped).await;
            let empty = Answer::ok(json!({ "cursor": 0, "oids": [], "refs": {} }));
            return Ok((empty, Work { way, _place: None }));
        };
        // Before looking, so that nothing is missed in between.
        let mut changes = repo.changes();
        let look = |repo: Arc<Repo>, way, wait| self.look(way, wait, move || repo.events(since));
        let ((answer, news), work) = look(repo.clone(), way.clone(), PLACE_TIME).await?;
        if news {
            return Ok((answer, work));
        }
        // Nobody waits with a place among those who work.
        drop(work);
        let changed = async {
            tokio::select! {
                _ = changes.changed() => {}
                _ = stopped => {}
            }
        };
        match timeout(wait, changed).await {
            Err(_) => Ok((answer, Work { way, _place: None })),
            Ok(()) => {
                // Many are woken at once. Most of them get what the first one finds.
                let ((answer, _), work) = look(repo, way, WAKE_TIME).await?;
                Ok((answer, work))
            }
        }
    }
}

fn credential(header: Option<&str>, name: &str) -> Result<Credential, Answer> {
    Credential::read(header, &format!("/{name}"), now()).map_err(|e| Answer::error(401, e))
}
