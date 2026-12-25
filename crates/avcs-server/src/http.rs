//! The axum binding: from HTTP to the functions of [`Repo`], and back.

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{Method, Response, header};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::timeout;

use crate::answer::Answer;
use crate::auth::{Credential, Nonces, Signed, now};
use crate::config::ReadAccess;
use crate::limits::{BODIES, BODY_BYTES, BODY_TIME, FETCH_BODY_BYTES, PLACE_TIME, WAITERS};
use crate::members::Members;
use crate::repo::{Repo, Sender, authenticate};
use crate::repos::{Found, Repos, is_name};

/// The version of the protocol.
const PROTOCOL: u32 = 5;
/// The version of the merge that goes with the objects.
const MATERIALIZER: &str = "avcs-text3/0.4.0";

struct Server {
    repos: Arc<Repos>,
    read: ReadAccess,
    nonces: Mutex<Nonces>,
    bodies: Arc<Semaphore>,
    waiters: Semaphore,
    stopping: watch::Receiver<bool>,
}

/// A body, with its place among those that are handled at once. Whatever works on the body owns
/// this, so that the place is taken until the work is done, also when the client leaves.
#[derive(Default)]
struct Received {
    bytes: Vec<u8>,
    _place: Option<OwnedSemaphorePermit>,
}

/// Serve until `stop` resolves. Waiting `/events` are answered then.
pub async fn serve(
    listener: TcpListener,
    repos: Arc<Repos>,
    read: ReadAccess,
    stop: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let (tell, stopping) = watch::channel(false);
    let server = Arc::new(Server {
        repos,
        read,
        nonces: Mutex::default(),
        bodies: Arc::new(Semaphore::new(BODIES)),
        waiters: Semaphore::new(WAITERS),
        stopping,
    });
    let app = Router::new().fallback(handle).with_state(server);
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            stop.await;
            _ = tell.send(true);
        })
        .await
}

async fn handle(State(server): State<Arc<Server>>, request: Request) -> Response<Body> {
    let answer = server
        .route(request)
        .await
        .unwrap_or_else(|refusal| refusal);
    let mut response = Response::builder()
        .status(answer.status)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(seconds) = answer.retry_after {
        response = response.header(header::RETRY_AFTER, seconds);
    }
    response
        .body(Body::from(answer.body.to_string()))
        .unwrap_or_default()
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
    async fn route(self: Arc<Self>, request: Request) -> Result<Answer, Answer> {
        let (parts, body) = request.into_parts();
        let raw_path = parts.uri.path().to_owned();
        let get = parts.method == Method::GET;
        if get && matches!(raw_path.as_str(), "/healthz" | "/health") {
            return Ok(Answer::ok(json!({ "ok": true })));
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

        if get && path == "/version" {
            return self.version(found).await;
        }
        if matches!(found, Found::Closed) {
            return Err(Answer::error(503, "this repository needs its operator"));
        }
        let post = parts.method == Method::POST;
        let writes = matches!(path.as_str(), "/objects" | "/objects/batch" | "/landed");
        if post && writes {
            return self
                .write(name, path, auth, &parts.headers, body, found)
                .await;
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
            true => self.body(&parts.headers, body, FETCH_BODY_BYTES).await?,
            false => Received::default(),
        };
        let repo = match found {
            Found::Open(repo) => Some(repo),
            _ => None,
        };
        let body = match credential {
            None => body,
            Some(credential) => {
                let (server, repo) = (self.clone(), repo.clone());
                let (method, path) = (parts.method, path.clone());
                blocking(move || {
                    let request = Signed {
                        method: method.as_str(),
                        path: &path,
                        body: &body.bytes,
                    };
                    server.sender(repo.as_deref(), &credential, request)?;
                    Ok(body)
                })
                .await?
            }
        };
        let since = position(query(parts.uri.query(), "since"));
        if path == "/events" {
            let wait = query(parts.uri.query(), "timeoutMs");
            let wait = wait.and_then(|s| s.parse().ok()).unwrap_or(30_000);
            return self.events(repo, since, wait).await;
        }
        let oid = path.strip_prefix("/objects/").map(str::to_owned);
        let Some(repo) = repo else {
            // As an empty repository would. Reading does not make one.
            return match (path.as_str(), oid) {
                ("/have", _) => Ok(Answer::ok(json!([]))),
                ("/sync", _) => Ok(Answer::ok(json!({ "oids": [], "cursor": 0 }))),
                ("/refs", _) => Ok(Answer::ok(json!({ "refs": {} }))),
                ("/landed", _) => Ok(Answer::ok(json!({ "landed": [] }))),
                ("/unconfirmed", _) => Ok(Answer::ok(json!({ "oids": [] }))),
                ("/objects/fetch", _) if fetches => {
                    Ok(Answer::ok(json!({ "objects": [], "truncated": false })))
                }
                _ => Err(Answer::not_found()),
            };
        };
        blocking(move || match (path.as_str(), oid) {
            ("/have", _) => repo.have(),
            ("/sync", _) => repo.sync(since),
            ("/refs", _) => repo.refs(),
            ("/landed", _) => repo.landed(),
            ("/unconfirmed", _) => repo.unconfirmed_oids(),
            ("/objects/fetch", _) if fetches => repo.fetch(&body.bytes),
            (_, Some(oid)) => repo.object(&oid),
            _ => Err(Answer::not_found()),
        })
        .await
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

    async fn write(
        self: Arc<Self>,
        name: String,
        path: String,
        auth: Option<String>,
        headers: &axum::http::HeaderMap,
        body: Body,
        found: Found,
    ) -> Result<Answer, Answer> {
        // Before the body is read, which costs memory.
        let credential = credential(auth.as_deref(), &name)?;
        let body = self.body(headers, body, BODY_BYTES).await?;
        let repo = match found {
            Found::Open(repo) => Some(repo),
            _ => None,
        };
        let server = self.clone();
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
            Ok((sender, repo, path, body))
        })
        .await?;
        let turn = repo.writing.clone().lock_owned().await;
        blocking(move || {
            // Moved in here: the write goes on when the client leaves and this future is dropped.
            let _turn = turn;
            match path.as_str() {
                "/objects" => repo.put(&sender, &body.bytes),
                "/objects/batch" => repo.batch(&sender, &body.bytes),
                _ => repo.land(&sender, &body.bytes),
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
        let place = timeout(PLACE_TIME, self.bodies.clone().acquire_owned()).await;
        let Ok(Ok(place)) = place else {
            return Err(Answer::again(503, "too many requests at once", 1));
        };
        match timeout(BODY_TIME, to_bytes(body, max)).await {
            Err(_) => Err(Answer::error(408, "the body took too long")),
            Ok(Ok(bytes)) => Ok(Received {
                bytes: bytes.into(),
                _place: Some(place),
            }),
            // Either too long or cut off; whoever cut it off does not read this.
            Ok(Err(_)) => Err(Answer::too_large("bodyBytes", max)),
        }
    }

    /// `GET /events`: answer when there is news, or after `wait` milliseconds.
    async fn events(
        &self,
        repo: Option<Arc<Repo>>,
        since: usize,
        wait: u64,
    ) -> Result<Answer, Answer> {
        let wait = Duration::from_millis(wait.clamp(10, 120_000));
        let _place = self
            .waiters
            .try_acquire()
            .map_err(|_| Answer::again(503, "too many parked /events waiters", 5))?;
        let mut stopping = self.stopping.clone();
        let stopped = stopping.wait_for(|stop| *stop);
        let Some(repo) = repo else {
            _ = timeout(wait, stopped).await;
            return Ok(Answer::ok(json!({ "cursor": 0, "oids": [], "refs": {} })));
        };
        // Before looking, so that nothing is missed in between.
        let mut changes = repo.changes();
        let look = |repo: Arc<Repo>| blocking(move || repo.events(since));
        let (answer, news) = look(repo.clone()).await?;
        if news {
            return Ok(answer);
        }
        let changed = async {
            tokio::select! {
                _ = changes.changed() => {}
                _ = stopped => {}
            }
        };
        match timeout(wait, changed).await {
            Err(_) => Ok(answer),
            Ok(()) => Ok(look(repo).await?.0),
        }
    }
}

fn credential(header: Option<&str>, name: &str) -> Result<Credential, Answer> {
    Credential::read(header, &format!("/{name}"), now()).map_err(|e| Answer::error(401, e))
}
