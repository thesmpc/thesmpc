//! The client side of the internal API.

use crate::{
    ApiError, ErrorCode,
    tls::{TlsIdentity, client_config},
    wire,
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Method, Request, StatusCode,
    body::Bytes,
    client::conn::http1::{SendRequest, handshake},
    header::{CONTENT_TYPE, HOST},
};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, pki_types::ServerName};
use serde::{Serialize, de::DeserializeOwned};
use smpc_crypto::Hash;
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::TlsConnector;

const CONNECT_LIMIT: Duration = Duration::from_secs(5);
const ANSWER_LIMIT: Duration = Duration::from_secs(20);
const MAX_ANSWER: usize = 16 << 20;

/// The address and the pinned certificates of one server.
#[derive(Clone)]
pub struct Endpoint {
    pub name: String,
    pub address: String,
    tls: Arc<ClientConfig>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallError {
    /// No valid answer. The server may still have processed the request.
    Unreachable,
    Api(ApiError),
}

impl From<CallError> for ApiError {
    fn from(error: CallError) -> Self {
        match error {
            CallError::Unreachable => ErrorCode::SignersUnavailable.into(),
            CallError::Api(error) => error,
        }
    }
}

impl Endpoint {
    pub fn new(name: &str, address: &str, pins: Vec<Hash>, identity: &TlsIdentity) -> Result<Self, String> {
        let tls = client_config(identity, name, pins)?;
        Ok(Self { name: name.to_owned(), address: address.to_owned(), tls })
    }
}

/// A connection for the requests of one session. It connects at the first request.
pub struct Link {
    endpoint: Endpoint,
    open: Option<SendRequest<Full<Bytes>>>,
}

impl Link {
    #[must_use]
    pub const fn new(endpoint: Endpoint) -> Self {
        Self { endpoint, open: None }
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.endpoint.name
    }

    async fn connect(&self) -> Option<SendRequest<Full<Bytes>>> {
        let stream = TcpStream::connect(&self.endpoint.address).await.ok()?;
        stream.set_nodelay(true).ok()?;
        // The pin identifies the server, so this name has no meaning. TLS needs one all the same.
        let name = ServerName::try_from("smpc.invalid").ok()?;
        let stream = TlsConnector::from(Arc::clone(&self.endpoint.tls)).connect(name, stream).await.ok()?;
        let (sender, connection) = handshake(TokioIo::new(stream)).await.ok()?;
        tokio::spawn(connection);
        Some(sender)
    }

    async fn send(&mut self, method: Method, path: &str, body: Vec<u8>) -> Option<(StatusCode, Bytes)> {
        let mut open = self.open.take();
        if let Some(sender) = &mut open
            && sender.ready().await.is_err()
        {
            open = None;
        }
        let mut sender = match open {
            Some(sender) => sender,
            None => timeout(CONNECT_LIMIT, self.connect()).await.ok()??,
        };
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, &self.endpoint.address)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .ok()?;
        let answer = async {
            let (head, body) = sender.send_request(request).await.ok()?.into_parts();
            let body = Limited::new(body, MAX_ANSWER).collect().await.ok()?.to_bytes();
            Some((head.status, body))
        };
        let answer = timeout(ANSWER_LIMIT, answer).await.ok()??;
        self.open = Some(sender);
        Some(answer)
    }

    async fn call<T: DeserializeOwned>(
        &mut self,
        method: Method,
        path: &str,
        body: Vec<u8>,
    ) -> Result<T, CallError> {
        let (status, body) = self.send(method, path, body).await.ok_or(CallError::Unreachable)?;
        if status.is_success() {
            wire::parse(&body).map_err(|_| CallError::Unreachable)
        } else {
            Err(wire::parse(&body).map_or(CallError::Unreachable, CallError::Api))
        }
    }

    pub async fn get<T: DeserializeOwned>(&mut self, path: &str) -> Result<T, CallError> {
        self.call(Method::GET, path, Vec::new()).await
    }

    pub async fn post<T: DeserializeOwned>(
        &mut self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T, CallError> {
        self.call(Method::POST, path, wire::encode(body).map_err(CallError::Api)?).await
    }
}
