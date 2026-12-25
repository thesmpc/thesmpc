//! The internal HTTP API. One thread owns the node, and every request is one job for it.

use crate::{Hook, node::Node};
use hyper::Method;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use smpc_crypto::{encoding::valid_key_id, json};
use smpc_proto::{
    ApiError, ErrorCode, log,
    server::Request,
    wire::{self, PackagesRequest, Round1Request},
};
use std::{thread::JoinHandle, time::Duration};
use tokio::sync::{mpsc, oneshot};

type Job<H> = Box<dyn FnOnce(&mut Node<H>) + Send>;

/// Sends jobs to the thread that owns the node.
pub struct Handle<H: Hook>(mpsc::Sender<Job<H>>);

impl<H: Hook> Clone for Handle<H> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<H: Hook> Handle<H> {
    /// Moves the node to its own thread. The thread ends, and the node drops, after the last handle drops.
    pub fn spawn(mut node: Node<H>) -> std::io::Result<(Self, JoinHandle<()>)> {
        let (sender, mut jobs) = mpsc::channel::<Job<H>>(64);
        let thread = std::thread::Builder::new().name("node".into()).spawn(move || {
            while let Some(job) = jobs.blocking_recv() {
                job(&mut node);
            }
        })?;
        Ok((Self(sender), thread))
    }

    /// Runs a job to its end, even if the caller goes away.
    pub async fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce(&mut Node<H>) -> T + Send + 'static,
    ) -> Result<T, ApiError> {
        let (sender, answer) = oneshot::channel();
        let job: Job<H> = Box::new(move |node| drop(sender.send(job(node))));
        self.0.send(job).await.map_err(|_| ErrorCode::Internal)?;
        answer.await.map_err(|_| ErrorCode::Internal.into())
    }

    /// Ends expired sessions every second until the node thread ends.
    pub async fn tick(self) {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if self.run(Node::tick).await.is_err() {
                return;
            }
        }
    }

    async fn step<Q, A>(
        &self,
        body: &[u8],
        step: impl FnOnce(&mut Node<H>, &Q) -> Result<A, ApiError> + Send + 'static,
    ) -> Result<Vec<u8>, ApiError>
    where
        Q: DeserializeOwned + Send + 'static,
        A: Serialize + Send + 'static,
    {
        let value = json::parse(body).map_err(|_| ErrorCode::InvalidParams)?;
        let key_id = value.get("key_id").and_then(Value::as_str).filter(|key_id| valid_key_id(key_id));
        let key_id = key_id.map(str::to_owned);
        let request: Q = serde_json::from_value(value).map_err(|_| ErrorCode::InvalidParams)?;
        let result = self.run(move |node| step(node, &request)).await?;
        if let Err(error) = &result {
            log::event("request_rejected", key_id.as_deref(), None, Some(error));
        }
        wire::encode(&result?)
    }

    /// Answers one request of a pinned coordinator.
    pub async fn route(self, request: Request) -> Result<Vec<u8>, ApiError> {
        let body = &request.body;
        if request.method == Method::GET {
            if let Some(key_id) = request.path.strip_prefix("/internal/keys/") {
                let nonce = wire::nonce(request.query.as_deref())?.ok_or(ErrorCode::InvalidParams)?;
                let key_id = key_id.to_owned();
                return wire::encode(&self.run(move |node| node.key_status(&key_id, nonce)).await??);
            }
            return match request.path.as_str() {
                "/internal/health" => wire::encode(&self.run(|node| node.health()).await?),
                "/internal/audit/head" => {
                    let nonce = wire::nonce(request.query.as_deref())?.ok_or(ErrorCode::InvalidParams)?;
                    wire::encode(&self.run(move |node| node.audit_head(nonce)).await??)
                }
                _ => Err(ErrorCode::InvalidParams.into()),
            };
        }
        if request.method != Method::POST {
            return Err(ErrorCode::InvalidParams.into());
        }
        let refresh = request.path.starts_with("/internal/refresh/");
        match request.path.as_str() {
            "/internal/init/round1" | "/internal/refresh/round1" => {
                self.step(body, move |node, request: &Round1Request| node.key_round1(refresh, request)).await
            }
            "/internal/init/round2" | "/internal/refresh/round2" => {
                self.step(body, move |node, request: &PackagesRequest| node.key_round2(refresh, request))
                    .await
            }
            "/internal/init/finalize" | "/internal/refresh/finalize" => {
                self.step(body, move |node, request: &PackagesRequest| node.key_finalize(refresh, request))
                    .await
            }
            "/internal/init/commit" | "/internal/refresh/commit" => {
                self.step(body, move |node, request| node.key_commit(refresh, request)).await
            }
            "/internal/refresh/purge" => self.step(body, Node::key_purge).await,
            "/internal/sign/round1" => self.step(body, Node::sign_round1).await,
            "/internal/sign/round2" => self.step(body, Node::sign_round2).await,
            "/internal/sign/abort" => self.step(body, Node::sign_abort).await,
            _ => Err(ErrorCode::InvalidParams.into()),
        }
    }
}
