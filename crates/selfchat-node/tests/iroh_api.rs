//! The personal node over a real iroh connection on localhost.

use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey};
use selfchat_node::iroh_api::{IrohConfig, NodeEndpoint};
use selfchat_node::{now_ms, Node, NodeConfig};
use selfchat_proto::dm::{decode_frame_body, encode_frame, MAX_FRAME};
use selfchat_proto::envelope::Envelope;
use selfchat_proto::identity::{DeviceCert, DeviceKey, RecoveryWords};
use selfchat_proto::node::{NodeRequest, NodeResponse, ALPN};

struct Client {
    ep: Endpoint,
    cert: DeviceCert,
    node: EndpointAddr,
}

impl Client {
    async fn new(words: &RecoveryWords, node: EndpointAddr) -> Self {
        let key = DeviceKey::generate();
        let cert = words.identity().certify(&key, now_ms());
        let lookup = MemoryLookup::new();
        lookup.add_endpoint_info(node.clone());
        let ep = Endpoint::builder(presets::Minimal)
            .secret_key(SecretKey::from_bytes(&key.to_bytes()))
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0")
            .unwrap()
            .address_lookup(lookup)
            .bind()
            .await
            .unwrap();
        Self { ep, cert, node }
    }

    async fn ask(&self, req: &NodeRequest) -> NodeResponse {
        let conn = self.ep.connect(self.node.clone(), ALPN).await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&encode_frame(req).unwrap()).await.unwrap();
        send.finish().unwrap();
        let buf = recv.read_to_end(MAX_FRAME + 4).await.unwrap();
        decode_frame_body(&buf[4..]).unwrap()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pair_deposit_fetch_and_key_packages() {
    let dir = tempfile::tempdir().unwrap();
    let node = Node::open(NodeConfig::new(dir.path())).await.unwrap();
    let cfg = IrohConfig { relays: false, dht: false, mdns: false, localhost_only: true };
    let endpoint = NodeEndpoint::start(node.clone(), cfg).await.unwrap();
    let addr = endpoint.addr();

    let me = RecoveryWords::generate();
    let laptop = Client::new(&me, addr.clone()).await;
    assert!(matches!(laptop.ask(&NodeRequest::Info).await, NodeResponse::Info { paired: false, .. }));

    // Pairing needs the code, and a certificate for the device that connected.
    let code = node.new_pairing_code().await.unwrap();
    let stranger = Client::new(&RecoveryWords::generate(), addr.clone()).await;
    let stolen = NodeRequest::Pair { code: code.clone(), cert: laptop.cert.clone() };
    assert!(matches!(stranger.ask(&stolen).await, NodeResponse::Error { .. }), "a cert for another device is refused");
    let pair = NodeRequest::Pair { code, cert: laptop.cert.clone() };
    assert!(matches!(laptop.ask(&pair).await, NodeResponse::Paired { .. }));

    // A friend (anyone) deposits; only the owner's device fetches.
    let env = Envelope::new(&me.identity().id(), b"dm request bytes", now_ms()).unwrap();
    assert_eq!(stranger.ask(&NodeRequest::Deposit { envelope: env.clone() }).await, NodeResponse::Ok);
    let fetch_as_stranger = NodeRequest::Fetch { cert: stranger.cert.clone(), limit: 10 };
    assert!(matches!(stranger.ask(&fetch_as_stranger).await, NodeResponse::Error { .. }));
    let NodeResponse::Mail { items } = laptop.ask(&NodeRequest::Fetch { cert: laptop.cert.clone(), limit: 10 }).await else {
        panic!("expected mail");
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].envelope, env);
    let ack = NodeRequest::Ack { cert: laptop.cert.clone(), ids: vec![items[0].id.clone()] };
    assert_eq!(laptop.ask(&ack).await, NodeResponse::Ok);
    let NodeResponse::Mail { items } = laptop.ask(&NodeRequest::Fetch { cert: laptop.cert.clone(), limit: 10 }).await else {
        panic!("expected mail");
    };
    assert!(items.is_empty());

    // Key packages: stocked by the owner's device, claimed once each by anyone.
    let put = NodeRequest::PutKeyPackages { cert: laptop.cert.clone(), key_packages: vec!["kp1".into(), "kp2".into()] };
    assert_eq!(laptop.ask(&put).await, NodeResponse::Ok);
    let claim = NodeRequest::ClaimKeyPackages { identity: me.identity().id().encode() };
    assert_eq!(stranger.ask(&claim).await, NodeResponse::KeyPackages { key_packages: vec!["kp1".into()] });
    assert_eq!(stranger.ask(&claim).await, NodeResponse::KeyPackages { key_packages: vec!["kp2".into()] });
    assert_eq!(stranger.ask(&claim).await, NodeResponse::KeyPackages { key_packages: vec![] });

    endpoint.shutdown().await;
}
