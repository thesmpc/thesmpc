//! A small HTTP/1.1 server for JSON requests over pinned mutual TLS.

use crate::{
    ApiError, ErrorCode, log,
    tls::{Pins, TlsIdentity, server_config},
    wire,
};
use http_body_util::{BodyExt, Full};
use hyper::{
    Method, Response, StatusCode,
    body::{Bytes, Incoming},
    header::CONTENT_TYPE,
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use nix::sys::resource::{Resource, getrlimit, setrlimit};
use std::{
    collections::{BTreeMap, HashMap},
    convert::Infallible,
    future::Future,
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    task::AbortHandle,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

/// The time limit for a TLS handshake and for reading a request. REQ-SEC-027
pub const READ_LIMIT: Duration = Duration::from_secs(10);
/// The limit for connections of one pinned peer. Another peer keeps its own places. REQ-SEC-032
const MAX_CONNECTIONS: u32 = 1024;
/// The limit for connections whose peer is not known yet. Strangers cannot use the places of pinned peers.
const MAX_HANDSHAKES: usize = 512;
/// The shortest time between two log lines about failed handshakes, so that a stranger cannot fill the log.
const REPORT_INTERVAL: Duration = Duration::from_secs(1);

/// One request of an authenticated peer.
#[derive(Debug)]
pub struct Request {
    /// The name that the local pin list gives to the peer.
    pub peer: String,
    pub method: Method,
    pub path: String,
    pub query: Option<String>,
    pub body: Vec<u8>,
}

pub struct Server {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    pins: Arc<Pins>,
    max_body: usize,
}

/// The connections that have not completed their TLS handshake, in the order of their arrival. REQ-SEC-030
#[derive(Default)]
struct Handshakes {
    next: u64,
    open: BTreeMap<u64, (IpAddr, AbortHandle)>,
    refused: u64,
    reported: Option<Instant>,
}

impl Handshakes {
    /// Makes room for one more connection. The address with the most open handshakes loses its oldest one, so a
    /// flood from one address displaces only itself.
    fn make_room(&mut self) {
        if self.open.len() < MAX_HANDSHAKES {
            return;
        }
        let mut counts: HashMap<IpAddr, usize> = HashMap::new();
        for (address, _) in self.open.values() {
            *counts.entry(*address).or_default() += 1;
        }
        let most = counts.into_iter().max_by_key(|(_, count)| *count).map(|(address, _)| address);
        let oldest = self.open.iter().find(|(_, (address, _))| Some(*address) == most).map(|(id, _)| *id);
        if let Some((_, task)) = oldest.and_then(|id| self.open.remove(&id)) {
            task.abort();
            self.refuse();
        }
    }

    fn refuse(&mut self) {
        self.refused += 1;
        if self.reported.is_none_or(|time| time.elapsed() >= REPORT_INTERVAL) {
            let text = format!("{} connections without a valid TLS handshake", self.refused);
            log::message("tls_rejected", &text);
            (self.refused, self.reported) = (0, Some(Instant::now()));
        }
    }
}

/// Returns what one stranger controls: an IPv4 address, or an IPv6 network of 64 bits.
fn source(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => IpAddr::V6(Ipv6Addr::from_bits(address.to_bits() >> 64 << 64)),
        address @ IpAddr::V4(_) => address,
    }
}

fn lock(handshakes: &Mutex<Handshakes>) -> MutexGuard<'_, Handshakes> {
    handshakes.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Server {
    pub async fn bind(
        address: &str,
        identity: &TlsIdentity,
        pins: Pins,
        max_body: usize,
    ) -> io::Result<Self> {
        let pins = Arc::new(pins);
        let config = server_config(identity, Arc::clone(&pins)).map_err(io::Error::other)?;
        raise_file_limit()?;
        let listener = TcpListener::bind(address).await?;
        Ok(Self { listener, acceptor: TlsAcceptor::from(config), pins, max_body })
    }

    pub fn address(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Serves requests until `stop` completes. Each connection has its own task.
    ///
    /// Then no new connection or request can start, and each open request has until `limit` to get its answer.
    pub async fn run<H, F>(self, handler: H, stop: impl Future<Output = ()>, limit: Duration)
    where
        H: Fn(Request) -> F + Clone + Send + Sync + 'static,
        F: Future<Output = Result<Vec<u8>, ApiError>> + Send + 'static,
    {
        let slots: HashMap<String, Arc<Semaphore>> =
            self.pins.names().map(|name| (name.to_owned(), places())).collect();
        let slots = Arc::new(slots);
        let handshakes = Arc::new(Mutex::new(Handshakes::default()));
        // Its end tells every connection to stop.
        let (running, ending) = watch::channel(());
        let mut stop = std::pin::pin!(stop);
        loop {
            let (stream, address) = tokio::select! {
                () = &mut stop => break,
                accepted = self.listener.accept() => match accepted {
                    Ok((stream, address)) => (stream, source(address.ip())),
                    Err(_) => {
                        // The usual cause is a lack of file descriptors. A short wait lets others close.
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
            };
            let (acceptor, pins, handler) = (self.acceptor.clone(), Arc::clone(&self.pins), handler.clone());
            let (max_body, mut ending) = (self.max_body, ending.clone());
            let (slots, waiting) = (Arc::clone(&slots), Arc::clone(&handshakes));
            // The new task waits for this lock before it removes its entry.
            let mut open = lock(&handshakes);
            open.make_room();
            let id = open.next;
            open.next += 1;
            let task = tokio::spawn(async move {
                let accepted = tokio::select! {
                    accepted = handshake(stream, acceptor, &pins) => accepted,
                    _ = ending.changed() => return,
                };
                {
                    let mut waiting = lock(&waiting);
                    waiting.open.remove(&id);
                    if accepted.is_none() {
                        waiting.refuse();
                    }
                }
                let Some((stream, peer)) = accepted else { return };
                let Some(places) = slots.get(&peer).map(Arc::clone) else { return };
                // A pinned peer waits for a place as long as for any other answer.
                if let Ok(Ok(_slot)) = timeout(READ_LIMIT, places.acquire_owned()).await {
                    serve(stream, peer, max_body, handler, ending).await;
                }
            });
            open.open.insert(id, (address, task.abort_handle()));
        }
        drop((self.listener, running));
        let ended = async {
            for places in slots.values() {
                drop(places.acquire_many(MAX_CONNECTIONS).await);
            }
        };
        if timeout(limit, ended).await.is_err() {
            log::message("stopping", "some requests did not end in time");
        }
    }
}

fn places() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(MAX_CONNECTIONS as usize))
}

/// Raises the soft limit for open files to the hard one. The usual soft limit of 1024 files is as small as the
/// number of connections that one peer may open.
fn raise_file_limit() -> io::Result<()> {
    let (_, hard) = getrlimit(Resource::RLIMIT_NOFILE)?;
    Ok(setrlimit(Resource::RLIMIT_NOFILE, hard, hard)?)
}

/// Completes the TLS handshake and returns the name of the pinned peer.
async fn handshake(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    pins: &Pins,
) -> Option<(TlsStream<TcpStream>, String)> {
    drop(stream.set_nodelay(true));
    let stream = timeout(READ_LIMIT, acceptor.accept(stream)).await.ok()?.ok()?;
    let certificate = stream.get_ref().1.peer_certificates()?.first()?;
    let peer = pins.name(certificate)?.to_owned();
    Some((stream, peer))
}

async fn serve<H, F>(
    stream: TlsStream<TcpStream>,
    peer: String,
    max_body: usize,
    handler: H,
    mut ending: watch::Receiver<()>,
) where
    H: Fn(Request) -> F + Clone + Send + Sync + 'static,
    F: Future<Output = Result<Vec<u8>, ApiError>> + Send + 'static,
{
    let service = service_fn(move |request| {
        let (peer, handler) = (peer.clone(), handler.clone());
        async move { Ok::<_, Infallible>(answer(peer, request, max_body, handler).await) }
    });
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(READ_LIMIT)
        .serve_connection(TokioIo::new(stream), service);
    let mut connection = std::pin::pin!(connection);
    // An error of the connection means that the peer closed it or sent invalid HTTP.
    tokio::select! {
        _ = connection.as_mut() => {}
        _ = ending.changed() => {
            // An idle connection closes now, and a busy one after its answer.
            connection.as_mut().graceful_shutdown();
            drop(connection.await);
        }
    }
}

async fn answer<H, F>(
    peer: String,
    request: hyper::Request<Incoming>,
    max_body: usize,
    handler: H,
) -> Response<Full<Bytes>>
where
    H: Fn(Request) -> F,
    F: Future<Output = Result<Vec<u8>, ApiError>>,
{
    let result = match read(peer, request, max_body).await {
        Ok(request) => handler(request).await,
        Err(error) => Err(error),
    };
    let (status, body) = match result {
        Ok(body) => (200, body),
        Err(error) => (error.code.status(), wire::encode(&error).unwrap_or_default()),
    };
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    response.headers_mut().insert(CONTENT_TYPE, hyper::header::HeaderValue::from_static("application/json"));
    response
}

async fn read(peer: String, request: hyper::Request<Incoming>, max_body: usize) -> Result<Request, ApiError> {
    let (head, mut incoming) = request.into_parts();
    let mut body = Vec::new();
    let mut too_large = false;
    // A body over the limit is read to its end, but not kept. A server that closes the connection while the
    // peer still sends would hide the error response from it.
    let complete = timeout(READ_LIMIT, async {
        while let Some(frame) = incoming.frame().await {
            let frame = frame.map_err(|_| ErrorCode::InvalidParams)?;
            let Some(data) = frame.data_ref() else { continue };
            too_large |= data.len() > max_body - body.len();
            if too_large {
                body = Vec::new();
            } else {
                body.extend_from_slice(data);
            }
        }
        Ok::<_, ErrorCode>(())
    })
    .await;
    if too_large {
        return Err(ErrorCode::PayloadTooLarge.into());
    }
    complete.map_err(|_| ErrorCode::InvalidParams)??;
    Ok(Request {
        peer,
        method: head.method,
        path: head.uri.path().to_owned(),
        query: head.uri.query().map(str::to_owned),
        body,
    })
}
