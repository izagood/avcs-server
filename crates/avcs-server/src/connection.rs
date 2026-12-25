//! Connections: how many there are, how long they may stand still, and who is at the other end.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderMap, Response};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, Sleep, sleep, timeout};

use crate::limits::{CONNECTIONS, HEAD_BYTES, HEAD_TIME, SEND_BYTES, SEND_TIME, STOP_TIME};

/// Addresses that begin with the same bits: `10.0.0.0/8`, or a single one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    base: u128,
    bits: u32,
}

/// All addresses in one space, an IPv4 one as it is written in IPv6.
fn number(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().to_bits(),
        IpAddr::V6(v6) => v6.to_bits(),
    }
}

impl FromStr for Network {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let wrong = || format!("{text:?} is not an address or a network like 10.0.0.0/8");
        let (address, bits) = match text.split_once('/') {
            Some((address, bits)) => (address, Some(bits)),
            None => (text, None),
        };
        let address: IpAddr = address.trim().parse().map_err(|_| wrong())?;
        let (most, before) = if address.is_ipv4() {
            (32, 96)
        } else {
            (128, 0)
        };
        let bits = match bits {
            Some(bits) => bits.trim().parse().map_err(|_| wrong())?,
            None => most,
        };
        if bits > most {
            return Err(wrong());
        }
        Ok(Self {
            base: number(address),
            bits: before + bits,
        })
    }
}

impl Network {
    fn has(&self, address: IpAddr) -> bool {
        let differ = self.base ^ number(address);
        self.bits == 0 || differ >> (128 - self.bits) == 0
    }
}

/// What looks wrong with the settings of a proxy: the client behind it could not be told.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Doubt {
    /// `X-Forwarded-For` comes from a peer that the settings do not name.
    Unnamed,
    /// One of our proxies does not send `X-Forwarded-For`.
    Missing,
    /// It sends something that is not an address, such as one with a port.
    Unreadable,
    /// It sends nothing but addresses of our proxies.
    OnlyProxies,
}

impl Doubt {
    /// What to tell the operator about `peer`.
    pub(crate) fn advice(self, peer: IpAddr) -> String {
        let peer = peer.to_canonical();
        let shared = "Until then its clients share the limits of one address";
        match self {
            Self::Unnamed => format!(
                "{peer} says that it is a proxy, but AVCS_SERVER_PROXIES does not name it. If it \
                 is yours, add this address. {shared}"
            ),
            Self::Missing => format!(
                "the proxy {peer} sends no X-Forwarded-For. Let it append the address of the \
                 client. {shared}"
            ),
            Self::Unreadable => format!(
                "the proxy {peer} sends an X-Forwarded-For that does not end with an address. Let \
                 it append the address alone, without a port. {shared}"
            ),
            Self::OnlyProxies => format!(
                "the X-Forwarded-For from {peer} names only addresses in AVCS_SERVER_PROXIES. If \
                 clients have such addresses, name only the proxies there. {shared}"
            ),
        }
    }
}

/// The address that limits count for. The peer says so itself unless it is one of our own
/// `proxies`: then it is the last address in `X-Forwarded-For` that is not one of them. What
/// stands before that was sent by the client, which can write anything.
///
/// Also tells if that looks like a mistake in the settings.
pub fn client(peer: IpAddr, headers: &HeaderMap, proxies: &[Network]) -> (IpAddr, Option<Doubt>) {
    let ours = |address| proxies.iter().any(|p| p.has(address));
    let mut found = peer;
    let mut doubt;
    if !ours(peer) {
        doubt = headers
            .contains_key("x-forwarded-for")
            .then_some(Doubt::Unnamed);
    } else if !headers.contains_key("x-forwarded-for") {
        doubt = Some(Doubt::Missing);
    } else {
        doubt = Some(Doubt::OnlyProxies);
        let lines: Vec<_> = headers.get_all("x-forwarded-for").iter().collect();
        let names = lines.iter().rev().flat_map(|line| {
            let line = line.to_str().unwrap_or("?");
            line.rsplit(',')
        });
        for name in names {
            let Ok(address) = name.trim().parse() else {
                doubt = Some(Doubt::Unreadable);
                break;
            };
            found = address;
            if !ours(address) {
                doubt = None;
                break;
            }
        }
    }
    // Who has one IPv6 address usually has all that begin like it.
    let found = match found.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((v6.to_bits() >> 64 << 64).into()),
        v4 => v4,
    };
    (found, doubt)
}

/// A connection that ends with an error when the other side takes too little of what is sent.
struct Watched<S> {
    stream: S,
    /// Since the first time that something could not be sent at once.
    window: Option<Pin<Box<Sleep>>>,
    sent: usize,
}

impl<S> Watched<S> {
    fn watch<T>(
        &mut self,
        context: &mut Context<'_>,
        result: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if result.is_ready() {
            return result;
        }
        let window = self
            .window
            .get_or_insert_with(|| Box::pin(sleep(SEND_TIME)));
        while window.as_mut().poll(context).is_ready() {
            if self.sent < SEND_BYTES {
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
            self.sent = 0;
            window.as_mut().reset(Instant::now() + SEND_TIME);
        }
        result
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        into: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(context, into)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(context, data);
        if let Poll::Ready(Ok(n)) = result {
            self.sent += n;
        }
        self.watch(context, result)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Called when all is written. What comes next starts anew.
        self.window = None;
        self.sent = 0;
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

/// Take connections and answer each request with `answer` until `stopping`. Then finish what is
/// going on, for no longer than [`STOP_TIME`].
pub(crate) async fn accept<F, A>(listener: TcpListener, stopping: watch::Receiver<bool>, answer: F)
where
    F: Fn(SocketAddr, Request) -> A + Clone + Send + Sync + 'static,
    A: Future<Output = Response<Body>> + Send + 'static,
{
    accept_up_to(CONNECTIONS, listener, stopping, answer).await;
}

/// [`accept`], with no more than `most` connections at once.
async fn accept_up_to<F, A>(
    most: usize,
    listener: TcpListener,
    mut stopping: watch::Receiver<bool>,
    answer: F,
) where
    F: Fn(SocketAddr, Request) -> A + Clone + Send + Sync + 'static,
    A: Future<Output = Response<Body>> + Send + 'static,
{
    let places = Arc::new(Semaphore::new(most));
    let mut open = JoinSet::new();
    loop {
        let next = async {
            let place = places.clone().acquire_owned().await;
            (place, listener.accept().await)
        };
        let (place, accepted) = tokio::select! {
            next = next => next,
            _ = stopping.wait_for(|stop| *stop) => break,
        };
        while open.try_join_next().is_some() {}
        let (stream, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(e) => {
                // Such as too many open files. It passes when connections end.
                crate::log("error", format_args!("cannot take a connection: {e}"));
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        _ = stream.set_nodelay(true);
        let answer = answer.clone();
        let service = service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
            let answered = answer(peer, request.map(Body::new));
            async { Ok::<_, std::convert::Infallible>(answered.await) }
        });
        let stream = Watched {
            stream,
            window: None,
            sent: 0,
        };
        let connection = http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HEAD_TIME)
            .max_buf_size(HEAD_BYTES)
            .serve_connection(TokioIo::new(stream), service);
        let mut stopping = stopping.clone();
        open.spawn(async move {
            let _place = place;
            let mut connection = std::pin::pin!(connection);
            tokio::select! {
                _ = connection.as_mut() => return,
                _ = stopping.wait_for(|stop| *stop) => {}
            }
            connection.as_mut().graceful_shutdown();
            _ = connection.await;
        });
    }
    drop(listener);
    let rest = async { while open.join_next().await.is_some() {} };
    if timeout(STOP_TIME, rest).await.is_err() {
        crate::log(
            "info",
            format_args!("{} connections cut off at the end", open.len()),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn whoever_takes_too_little_is_cut_off() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // How many bytes the other side takes each second, and whether that is enough.
        for (rate, enough) in [(0, false), (1000, false), (SEND_BYTES / 25, true)] {
            let (near, mut far) = tokio::io::duplex(1024);
            let mut near = Watched {
                stream: near,
                window: None,
                sent: 0,
            };
            tokio::spawn(async move {
                let mut taken = vec![0; rate];
                loop {
                    sleep(Duration::from_secs(1)).await;
                    if rate > 0 && far.read_exact(&mut taken).await.is_err() {
                        break;
                    }
                }
            });
            let begin = Instant::now();
            let sent = near.write_all(&vec![0; 4 * SEND_BYTES]).await;
            assert_eq!(sent.is_ok(), enough, "{rate}");
            if !enough {
                assert!(begin.elapsed() < SEND_TIME * 2);
            }
        }
    }

    #[tokio::test]
    async fn no_more_connections_are_served_than_there_are_places_for() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopping) = watch::channel(false);
        let answer = |_, _| async { Response::new(Body::empty()) };
        let served = tokio::spawn(accept_up_to(2, listener, stopping, answer));
        let ask = || async {
            let mut s = TcpStream::connect(address).await.unwrap();
            s.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n")
                .await
                .unwrap();
            s
        };
        let is_answered = async |s: &mut TcpStream| {
            let mut into = [0; 1024];
            let read = s.read(&mut into);
            matches!(timeout(Duration::from_millis(500), read).await, Ok(Ok(n)) if n > 0)
        };
        // Idle ones count, too.
        let (mut one, mut two) = (ask().await, ask().await);
        assert!(is_answered(&mut one).await && is_answered(&mut two).await);
        let mut three = ask().await;
        assert!(!is_answered(&mut three).await);
        drop(one);
        assert!(is_answered(&mut three).await);
        drop((two, three));
        stop.send(true).unwrap();
        served.await.unwrap();
    }

    #[test]
    fn only_our_proxies_tell_who_the_client_is() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let of = |peer: &str, lines: &[&str], proxies: &[&str]| {
            let mut headers = HeaderMap::new();
            for line in lines {
                headers.append("x-forwarded-for", line.parse().unwrap());
            }
            let proxies: Vec<_> = proxies.iter().map(|p| p.parse().unwrap()).collect();
            client(ip(peer), &headers, &proxies)
        };
        let ours = ["127.0.0.1", "10.0.0.0/8"];
        use Doubt::{Missing, OnlyProxies, Unnamed, Unreadable};
        for (peer, lines, proxies, expected, doubt) in [
            (
                "9.9.9.9",
                &["1.1.1.1"][..],
                &ours[..],
                "9.9.9.9",
                Some(Unnamed),
            ),
            ("9.9.9.9", &[], &ours, "9.9.9.9", None),
            ("127.0.0.1", &["1.1.1.1"], &[], "127.0.0.1", Some(Unnamed)),
            ("127.0.0.1", &["1.1.1.1"], &ours, "1.1.1.1", None),
            ("127.0.0.1", &["6.6.6.6, 1.1.1.1"], &ours, "1.1.1.1", None),
            ("127.0.0.1", &["x:1, 1.1.1.1"], &ours, "1.1.1.1", None),
            (
                "127.0.0.1",
                &["6.6.6.6", "1.1.1.1, 10.1.2.3"],
                &ours,
                "1.1.1.1",
                None,
            ),
            (
                "127.0.0.1",
                &["1.1.1.1, x"],
                &ours,
                "127.0.0.1",
                Some(Unreadable),
            ),
            (
                "127.0.0.1",
                &["1.1.1.1:80"],
                &ours,
                "127.0.0.1",
                Some(Unreadable),
            ),
            (
                "127.0.0.1",
                &["[2001:db8::1]:80"],
                &ours,
                "127.0.0.1",
                Some(Unreadable),
            ),
            (
                "127.0.0.1",
                &["1.1.1.1, x, 10.1.2.3"],
                &ours,
                "10.1.2.3",
                Some(Unreadable),
            ),
            (
                "127.0.0.1",
                &["10.1.2.3"],
                &ours,
                "10.1.2.3",
                Some(OnlyProxies),
            ),
            ("127.0.0.1", &[], &ours, "127.0.0.1", Some(Missing)),
            (
                "::ffff:10.0.0.1",
                &["::ffff:1.1.1.1"],
                &ours,
                "1.1.1.1",
                None,
            ),
            ("2001:db8::1:2:3:4", &[], &[], "2001:db8::", None),
        ] {
            assert_eq!(
                of(peer, lines, proxies),
                (ip(expected), doubt),
                "{peer} {lines:?}"
            );
        }
        for bad in ["", "x", "10.0.0.0/33", "10.0.0.0/x", "::/129"] {
            assert!(bad.parse::<Network>().is_err(), "{bad}");
        }
        assert!("0.0.0.0/0".parse::<Network>().unwrap().has(ip("8.8.8.8")));
        assert!(!"0.0.0.0/0".parse::<Network>().unwrap().has(ip("2001::1")));
    }
}
