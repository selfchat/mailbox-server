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

#[tokio::test(flavor = "multi_thread")]
async fn files_and_backups_in_parts() {
    use selfchat_proto::dm::{decode_bytes, encode_bytes};
    use selfchat_proto::node::PART_BYTES;
    let dir = tempfile::tempdir().unwrap();
    let node = Node::open(NodeConfig::new(dir.path())).await.unwrap();
    let cfg = IrohConfig { relays: false, dht: false, mdns: false, localhost_only: true };
    let endpoint = NodeEndpoint::start(node.clone(), cfg).await.unwrap();
    let addr = endpoint.addr();
    let me = RecoveryWords::generate();
    let laptop = Client::new(&me, addr.clone()).await;
    let code = node.new_pairing_code().await.unwrap();
    assert!(matches!(laptop.ask(&NodeRequest::Pair { code, cert: laptop.cert.clone() }).await, NodeResponse::Paired { .. }));

    // A file bigger than one part, uploaded in order, fetched by anyone.
    let file: Vec<u8> = (0..(PART_BYTES * 2 + 1234)).map(|i| (i % 253) as u8).collect();
    let id = blake3::hash(&file).to_hex().to_string();
    let stranger = Client::new(&RecoveryWords::generate(), addr.clone()).await;
    let put = |offset: usize, end: usize, cert: &DeviceCert| NodeRequest::PutBlob {
        cert: cert.clone(),
        id: id.clone(),
        offset: offset as u64,
        data: encode_bytes(&file[offset..end]),
        total: file.len() as u64,
    };
    assert!(matches!(stranger.ask(&put(0, PART_BYTES, &stranger.cert)).await, NodeResponse::Error { .. }), "only owners store files");
    assert!(matches!(laptop.ask(&put(PART_BYTES, PART_BYTES * 2, &laptop.cert)).await, NodeResponse::Error { .. }), "parts go in order");
    let mut offset = 0;
    while offset < file.len() {
        let end = (offset + PART_BYTES).min(file.len());
        assert_eq!(laptop.ask(&put(offset, end, &laptop.cert)).await, NodeResponse::Ok);
        offset = end;
    }
    let mut got = Vec::new();
    while got.len() < file.len() {
        let NodeResponse::Part { data, total, .. } = stranger.ask(&NodeRequest::GetBlob { id: id.clone(), offset: got.len() as u64 }).await else {
            panic!("expected a part");
        };
        assert_eq!(total, file.len() as u64);
        got.extend(decode_bytes(&data).unwrap());
    }
    assert_eq!(got, file);

    // A backup: only devices of the owner get it, including a brand-new one.
    let backup = b"sealed backup bytes".to_vec();
    let put = NodeRequest::PutBackup { cert: laptop.cert.clone(), offset: 0, data: encode_bytes(&backup), total: backup.len() as u64 };
    assert_eq!(laptop.ask(&put).await, NodeResponse::Ok);
    assert!(matches!(stranger.ask(&NodeRequest::GetBackup { cert: stranger.cert.clone(), offset: 0 }).await, NodeResponse::Error { .. }));
    let new_phone = Client::new(&me, addr.clone()).await;
    let NodeResponse::Part { data, total, updated_at } = new_phone.ask(&NodeRequest::GetBackup { cert: new_phone.cert.clone(), offset: 0 }).await else {
        panic!("expected the backup");
    };
    assert_eq!((decode_bytes(&data).unwrap(), total), (backup.clone(), backup.len() as u64));
    assert!(updated_at.is_some());
    endpoint.shutdown().await;
}
