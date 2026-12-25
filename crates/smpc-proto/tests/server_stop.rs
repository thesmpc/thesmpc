//! A planned stop gives every accepted request its answer. REQ-OPS-016, 017

use serde_json::{Value, json};
use smpc_proto::{
    client::{Endpoint, Link},
    server::Server,
    tls::{Pins, TlsIdentity},
};
use std::{sync::Arc, time::Duration};
use tokio::{
    net::TcpStream,
    sync::{Notify, oneshot},
    time::{sleep, timeout},
};

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_waits_for_open_requests_only() {
    let (server_tls, client_tls) = (TlsIdentity::generate("server"), TlsIdentity::generate("client"));
    let (server_tls, client_tls) = (server_tls.expect("certificate"), client_tls.expect("certificate"));
    let pins = Pins::new([("client".to_owned(), vec![client_tls.fingerprint()])]).expect("pins");
    let server = Server::bind("127.0.0.1:0", &server_tls, pins, 1024).await.expect("bind");
    let address = server.address().expect("address").to_string();
    let link = || {
        Link::new(
            Endpoint::new("server", &address, vec![server_tls.fingerprint()], &client_tls).expect("endpoint"),
        )
    };

    let (reached, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (inside, open) = (Arc::clone(&reached), Arc::clone(&release));
    let handler = move |request: smpc_proto::server::Request| {
        let (inside, open) = (Arc::clone(&inside), Arc::clone(&open));
        async move {
            if request.path == "/slow" {
                inside.notify_one();
                open.notified().await;
            }
            Ok(b"{\"done\":true}".to_vec())
        }
    };
    let (stop, stopped) = oneshot::channel::<()>();
    let limit = Duration::from_secs(20);
    let running = tokio::spawn(server.run(handler, async { drop(stopped.await) }, limit));

    // One connection had a request and is idle now, and one never sends anything.
    let mut idle = link();
    assert_eq!(idle.get::<Value>("/fast").await.expect("answer"), json!({"done": true}));
    let _silent = TcpStream::connect(&address).await.expect("connect");
    let mut busy = link();
    let slow = tokio::spawn(async move { busy.get::<Value>("/slow").await });
    reached.notified().await;

    stop.send(()).expect("the server runs");
    sleep(Duration::from_millis(200)).await;
    assert!(!running.is_finished(), "the server did not wait for the open request");
    assert!(link().get::<Value>("/fast").await.is_err(), "the server accepted a new connection");
    release.notify_one();
    assert_eq!(slow.await.expect("task").expect("answer"), json!({"done": true}));
    // The idle connection and the silent one do not hold up the stop.
    timeout(Duration::from_secs(2), running).await.expect("the server stops").expect("task");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_has_a_limit() {
    let (server_tls, client_tls) = (TlsIdentity::generate("server"), TlsIdentity::generate("client"));
    let (server_tls, client_tls) = (server_tls.expect("certificate"), client_tls.expect("certificate"));
    let pins = Pins::new([("client".to_owned(), vec![client_tls.fingerprint()])]).expect("pins");
    let server = Server::bind("127.0.0.1:0", &server_tls, pins, 1024).await.expect("bind");
    let address = server.address().expect("address").to_string();
    let endpoint = Endpoint::new("server", &address, vec![server_tls.fingerprint()], &client_tls);
    let reached = Arc::new(Notify::new());
    let inside = Arc::clone(&reached);
    let handler = move |_| {
        let inside = Arc::clone(&inside);
        async move {
            inside.notify_one();
            std::future::pending().await
        }
    };
    let (stop, stopped) = oneshot::channel::<()>();
    let running =
        tokio::spawn(server.run(handler, async { drop(stopped.await) }, Duration::from_millis(300)));
    let mut link = Link::new(endpoint.expect("endpoint"));
    tokio::spawn(async move { drop(link.get::<Value>("/").await) });
    reached.notified().await;
    stop.send(()).expect("the server runs");
    timeout(Duration::from_secs(5), running).await.expect("the limit ends the wait").expect("task");
}
