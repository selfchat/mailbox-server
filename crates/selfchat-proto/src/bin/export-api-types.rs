//! Writes packages/server-api/src/index.ts from the API types.
//! Run: cargo run -p selfchat-proto --features specta --bin export-api-types

use selfchat_proto::mailbox::{
    InboxRule, InboxStatus, Keep, MailboxLimits, MailboxSettings, MailboxStatus, OwnerCommand, SignedCommand, WhenFull,
};
use selfchat_proto::node::ErrorCode;
use selfchat_proto::{api::*, envelope::Envelope, event::Event, identity::DeviceCert, pairing::PairingLink};
use selfchat_proto::setup::{SetupHello, SetupReply, SetupToken};
use specta::TypeCollection;
use specta_typescript::{BigIntExportBehavior, Typescript};

fn main() {
    let mut types = TypeCollection::default();
    types
        .register::<WellKnown>()
        .register::<Mode>()
        .register::<PairRequest>()
        .register::<PairResponse>()
        .register::<DepositResponse>()
        .register::<MailboxItem>()
        .register::<MailboxList>()
        .register::<AckRequest>()
        .register::<BackupInfo>()
        .register::<BackupList>()
        .register::<Health>()
        .register::<ErrorBody>()
        .register::<Envelope>()
        .register::<Event>()
        .register::<DeviceCert>()
        .register::<PairingLink>()
        .register::<NodeStatus>()
        .register::<DeviceStatus>()
        .register::<InboxFetchRequest>()
        .register::<InboxAckRequest>()
        .register::<ErrorCode>()
        .register::<Keep>()
        .register::<WhenFull>()
        .register::<MailboxLimits>()
        .register::<InboxRule>()
        .register::<MailboxSettings>()
        .register::<OwnerCommand>()
        .register::<SignedCommand>()
        .register::<InboxStatus>()
        .register::<MailboxStatus>()
        .register::<SetupToken>()
        .register::<SetupHello>()
        .register::<SetupReply>();

    let out = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packages/server-api/src/index.ts");
    Typescript::default()
        .bigint(BigIntExportBehavior::Number)
        .export_to(out, &types)
        .expect("export TypeScript types");
    println!("wrote {out}");
}
