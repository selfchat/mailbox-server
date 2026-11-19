# Roadmap
Source: https://docs.iroh.computer/about/roadmap

(Text taken from the rendered page; the export leaves it empty.)

iroh 1.0 roadmap
Here's where we're headed, and progress we made against our goal to date. For more details see the iroh 1.0 roadmap post , and check past releases in the changelog
Last Updated February 9, 2026
past releases
15 releases: Sep 30, 2024 - Oct 20, 2025
docs are disabled by default
transition node builder away from assuming all users want the docs protocol
#2748
v0.26.0
Sep 30, 2024
v0.27.0
Oct 21, 2024
pull custom protocols out of iroh
pull custom protocols out of iroh and into separate repositories
iroh-blobs
iroh-docs
iroh-gossip
blobs, docs, and gossip are disabled by default
protocols remain in the codebase but must be explicitly enabled
Implement QUIC Address Discovery
Add QUIC Address Discovery functionality to `iroh-quinn`
#12
Iroh CLI Deprecation Warning
warn users that the iroh CLI is deprecated and will be converted to an example in the next release
Iroh client Deprecation Warning
warn users that the iroh client is deprecated and will be converted to an example in the next release
v0.28.1
Nov 4, 2024
net-tools repo
factor a number of networking tools out of iroh and into a separate repo
netcheck
portmapper
Add QUIC Address Discovery to iroh-relay
serve QUIC Address Discovery on the relay
#2842
blobs, docs, and gossip are removed from iroh
protocols exist in their own repos and are published separately from iroh
CLI is removed from iroh
there is no more CLI or Node in iroh, look at the specific protocols to play with a CLI centered around that protocol
iroh-net is now just iroh
we no longer publish `iroh-net`, `iroh` contains all of `iroh-net`
v0.29.0
Dec 2, 2024
Add QUIC Address Discovery to `iroh-net-report`
net-report has QUIC Address Discovery probes
#2842
v0.30.0
Dec 16, 2024
Auth on Relays
Blacklist or whitelist `NodeId`s on the relay
#3086
Iroh Doctor CLI v0.1
release the first version of the iroh doctor CLI as a standalone tool for diagnosing and reporting on connectivity
v0.31.0
Jan 14, 2025
Add QUIC Address Discovery to `iroh`
iroh can launch QUIC Address Discovery probes
#3049
v0.32.0
Feb 3, 2025
browser support
iroh compiles to web assembly and runs in the browser
#2799 details
User-defined data in Discovery
Allow users to publish and resolve a user-defined data.
Discovery stream subscription
Add simple API to allow users to subscribe to a stream of discoveries.
QUIC connections: graceful shutdown
finalize our APIs for graceful shutdown of QUIC connections
#3170
0-RTT
iroh QUIC connections can now leverage 0-RTT
#3163
v0.33.0
Feb 24, 2025
use Raw Public Keys (RFC 7250) in TLS
use Raw Public Keys instead of self-signed certificates in TLS
#2798 details
improved tags API for `iroh-blobs`
expand tags API
v0.34.1
Mar 18, 2025
relay connections over websockets
Connections to the relay happen over websockets
metrics are collected per-endpoint
Previously, metrics were collected globably. Now, each `iroh` endpoint collects metrics for itself.
v0.35.0
May 12, 2025
Formalize Error Responses
transition from anyhow to thiserror in all critical code paths
#2741
iroh-blobs 1.0 candidate API
Overhaul the blobs API
iroh-blobs: multiprovider fan-in
Download data from multiple providers using the `SplitStrategy` enum
#4 details
v0.90.0
Jun 27, 2025
deprecate TCP relay connections
We no longer support connecting to the relays using raw TCP, only WebSockets
Overhaul the relay protocol
Fix the relay handshake, clean up unused frames.
v0.91.0
Jul 30, 2025
mDNS passive mode
Allow discovering local nodes without advertising your own.
mDNS Expiry Events
Emit expiry events in the `subscribe` stream.
v0.92.0
Sep 18, 2025
`Endpoint::online`
Add method for determining if your endpoint is "online".
Dynamically add Discovery services
Add discovery services to an already running endpoint
v0.93.0
Oct 8, 2025
Use `endpoint` instead of `node`
Replace references to `node` with `endpoint` in methods, structs, docs, etc
Dynamically add `RelayUrl`s
Allow adding and removing `RelayUrl`s to your `RelayMap` in the endpoint
Introduce endpoint presets
Introducing presets, that allow you to easily set discovery and relay defaults for your project
Move `Tickets` into their own crate
Tickets now exist in `iroh-ticket`
v0.94.0
Oct 20, 2025
Switch to `n0-error`
Replace `snafu` and `n0-snafu` errors with `n0-error`
Make `Connection::alpn` and `Connection::remote_id` infallible
Also adds additional APIs for working with 0-RTT connections
`iroh-blobs` compiles to WASM
v0.95.1
Nov 5, 2025
QUIC Multipath support
implement QUIC multipath
quinn iroh fork
plumb into iroh
QUIC NAT traversal
Using Quic to traverse NATs
details
Add `EndpointHooks` to enable auth and connection inspection
`EndpointHooks` allow adding callbacks to specific moments in a connection lifecycle, to give users more control over what happens during the connection and storing both incoming/outgoing connection information
Rename `Discovery` to `AddressLookup`
Use `AddressLookup` rather than `Discovery` for clarity
v0.96.0
Jan 27, 2026
Address prioritization in `AddressLookup`
Allow users to prioritize which addresses get published in the address lookup system.
Custom Transports
Allow users to add custom transports.
Own all foreign types
Any types that are from dependencies need to be owned or made private
v0.97.0
2026-02-23
release candidate
publish a release candidate, seeking feedback from the community
v1.0.0-rc.0
Q1 2026
future work
draft specification
draft a specification for the iroh protocol, outlining all open standards iroh uses, noting any deviations
self-signed TLS
QUIC
ICE over QUIC
STUN over QUIC
DNS Discovery
Pkarr
MDNs
WebSockets
iroh relay
finalize 1.0 spec
ratify the iroh 1.0 wire protocol
Finalize FFI integration
protocol developers have a clear path for integrating rust protocols into other languages
documentation refinement
ensure documentation is accurate and robust
v1.0
Q1 2026
Party
That's it. All done. no more work left to do, ever. :)
