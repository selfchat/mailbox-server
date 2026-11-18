//! Writes packages/server-api/src/index.ts from the API types.
//! Run: cargo run -p selfchat-proto --features specta --bin export-api-types

use selfchat_proto::{api::*, envelope::Envelope, event::Event, identity::DeviceCert, pairing::PairingLink};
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
        .register::<Health>()
        .register::<ErrorBody>()
        .register::<Envelope>()
        .register::<Event>()
        .register::<DeviceCert>()
        .register::<PairingLink>();

    let out = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packages/server-api/src/index.ts");
    Typescript::default()
        .bigint(BigIntExportBehavior::Number)
        .export_to(out, &types)
        .expect("export TypeScript types");
    println!("wrote {out}");
}
