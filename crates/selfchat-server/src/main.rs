//! selfchat-server: one binary for mailbox servers and community servers.
//!
//! ```text
//! selfchat-server run                 start (a mailbox server for now)
//! selfchat-server pair                show a pairing link and QR code for the app
//! selfchat-server address             the link anyone can join with (open sign-up)
//! selfchat-server init-key            make the storage key file
//! selfchat-server mailbox show        who this mailbox holds mail for
//! selfchat-server status              devices, mail waiting, disk
//! selfchat-server forget <device>     forget a device
//! selfchat-server backup now|list|test-restore|restore
//! ```
//!
//! Every setting has a default, so `selfchat-server run` is enough to start.

mod backup;
mod mailbox;
mod metrics;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use qrcode::render::unicode::Dense1x2;
use qrcode::QrCode;
use selfchat_mailbox::iroh_api::{IrohConfig, NodeEndpoint};
use selfchat_mailbox::open::{OpenSignUp, OPEN_CODE};
use selfchat_mailbox::{now_ms, GifService, Node, NodeConfig, StorageKey};
use selfchat_proto::pairing::PairingLink;
use selfchat_proto::setup::SetupToken;
use tower_http::trace::TraceLayer;

#[derive(Parser)]
#[command(version, about = "selfchat mailbox server and community server")]
struct Cli {
    /// Where the server keeps its data.
    #[arg(long, global = true, env = "SELFCHAT_DATA_DIR", default_value = default_data_dir())]
    data_dir: PathBuf,

    /// The key that encrypts what the server stores, base64url. Takes the
    /// place of the key file.
    #[arg(long, global = true, env = "SELFCHAT_STORAGE_KEY", hide_env_values = true)]
    storage_key: Option<String>,

    /// Where the storage key is kept. Keep it outside the data folder, so a
    /// copy of the data folder alone reveals nothing. Made on first start.
    #[arg(long, global = true, env = "SELFCHAT_STORAGE_KEY_FILE", default_value = default_key_file())]
    storage_key_file: PathBuf,

    /// Let more than one person pair with this server. Off by default: a
    /// mailbox server is one person's, and friends get room on it through
    /// "Hold messages for my friends". People already paired keep working.
    #[arg(long, global = true, env = "SELFCHAT_MORE_OWNERS", value_parser = clap::builder::FalseyValueParser::new())]
    more_owners: bool,

    /// Let anyone with this server's link join it, each with a room of their
    /// own. Off by default. For a server of its own, not your own mailbox:
    /// no one's app can change its settings. See docs/open-sign-up.md.
    #[arg(long, global = true, env = "SELFCHAT_OPEN_SIGN_UP", value_parser = clap::builder::FalseyValueParser::new())]
    open_sign_up: bool,

    /// With open sign-up, all one person may keep, in megabytes: messages,
    /// files and their newest backup together.
    #[arg(long, global = true, env = "SELFCHAT_ROOM_MB", default_value_t = 500, value_parser = clap::value_parser!(u64).range(1..=1_000_000))]
    room_mb: u64,

    /// With open sign-up, how many people may join.
    #[arg(long, global = true, env = "SELFCHAT_MAX_PEOPLE", default_value_t = 1000)]
    max_people: u64,

    /// Settings file (TOML). Read if it's there; see docs/mailbox-server.md.
    #[arg(long, global = true, env = "SELFCHAT_CONFIG")]
    config: Option<PathBuf>,

    /// The age key backups are encrypted to. Keep a copy: restoring needs
    /// it. Made on first use.
    #[arg(long, global = true, env = "SELFCHAT_BACKUP_KEY_FILE", default_value = default_backup_key_file())]
    backup_key_file: PathBuf,

    /// Where backups go when the config file names no destination.
    #[arg(long, global = true, env = "SELFCHAT_BACKUP_DIR", default_value = default_backup_dir())]
    backup_dir: PathBuf,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Start the server.
    Run(RunArgs),
    /// Make a one-time pairing link and show it, with a QR code, for the app.
    Pair(PairArgs),
    /// Show the link anyone can join with, when open sign-up is on. It
    /// doesn't run out.
    Address,
    /// Make the storage key file if there isn't one yet, and say where it is.
    InitKey,
    /// Paired devices, last contact, mail waiting, files, backups and disk.
    Status,
    /// Forget a device: it can't collect mail or backups until it pairs
    /// again. Give its id, or the start of it shown by `status`.
    // `unpair` is its old name, which keeps working.
    #[command(alias = "unpair")]
    Forget { device: String },
    /// Back up the whole server, list backups, or check one restores.
    #[command(subcommand)]
    Backup(BackupCommand),
    /// Who this mailbox holds mail for, limits and keep-for.
    #[command(subcommand)]
    Mailbox(mailbox::MailboxCommand),
}

#[derive(Subcommand)]
enum BackupCommand {
    /// Make a backup now and send it to every destination.
    Now,
    /// The backups at each destination.
    List,
    /// Restore the newest backup into a temporary folder and open it,
    /// without touching the running server.
    TestRestore,
    /// Restore a backup into a new data folder.
    Restore {
        /// Which backup (a name from `backup list`); the newest by default.
        name: Option<String>,
        /// The new data folder. Must be empty.
        #[arg(long)]
        into: PathBuf,
        /// Where to write the restored storage key.
        #[arg(long)]
        key_out: PathBuf,
    },
}

#[derive(clap::Args, Clone)]
struct RunArgs {
    /// Address to listen on.
    #[arg(long, env = "SELFCHAT_LISTEN", default_value = "0.0.0.0:7480")]
    listen: SocketAddr,

    /// What to run.
    #[arg(long, value_enum, env = "SELFCHAT_MODE", default_value = "mailbox")]
    mode: RunMode,

    /// Largest file the mailbox keeps, in megabytes.
    #[arg(long, env = "SELFCHAT_MAX_FILE_MB", default_value_t = 2048)]
    max_file_mb: u64,

    /// Serve only the HTTP API, not iroh.
    #[arg(long, env = "SELFCHAT_NO_IROH")]
    no_iroh: bool,

    /// The setup token in the app's setup command (Settings › Mailbox ›
    /// Add a mailbox server). The mailbox server connects to that device and
    /// pairs with it, with no `pair` step.
    #[arg(long, env = "SELFCHAT_SETUP", hide_env_values = true)]
    setup: Option<String>,

    /// A KLIPY app key, to offer GIF search to the app. Searches go
    /// through this server, so KLIPY never sees who's searching.
    #[arg(long, env = "SELFCHAT_KLIPY_KEY", hide_env_values = true)]
    klipy_key: Option<String>,

    /// A GIPHY API key, for GIF search from GIPHY. With a KLIPY key too,
    /// searches ask both and mix the answers.
    #[arg(long, env = "SELFCHAT_GIPHY_KEY", hide_env_values = true)]
    giphy_key: Option<String>,

    /// Also run a relay, under this hostname (it must point at this
    /// server): your apps, and friends reaching you, connect through it
    /// when they can't connect directly, instead of iroh's public relays.
    /// Needs ports 80 and 443 open; the certificate comes from Let's
    /// Encrypt. No domain? `<your-ip-with-dashes>.sslip.io` works.
    #[arg(long, env = "SELFCHAT_RELAY_HOSTNAME")]
    relay_hostname: Option<String>,

    /// An email address Let's Encrypt can write to about the certificate.
    #[arg(long, env = "SELFCHAT_RELAY_CONTACT")]
    relay_contact: Option<String>,

    /// Ports the relay listens on: plain HTTP (for the certificate and
    /// captive-portal checks) and HTTPS.
    #[arg(long, env = "SELFCHAT_RELAY_HTTP_PORT", default_value_t = 80)]
    relay_http_port: u16,
    #[arg(long, env = "SELFCHAT_RELAY_HTTPS_PORT", default_value_t = 443)]
    relay_https_port: u16,

    /// Also answer Prometheus on this address, at /metrics: how much is
    /// stored and waiting, never whose. Off unless set. Anyone who can reach
    /// the address can read it, so use a private one, like 127.0.0.1:9480.
    #[arg(long, env = "SELFCHAT_METRICS_LISTEN", value_parser = metrics::parse_listen)]
    metrics_listen: Option<metrics::Listen>,
}

/// The relay's own traffic limit for each connected app, so one can't use
/// all of the server's bandwidth.
const RELAY_BYTES_PER_SEC: u32 = 4 * 1024 * 1024;

/// Starts the built-in relay. Returns its URL and a handle that keeps it
/// running.
async fn start_relay(args: &RunArgs, data_dir: &std::path::Path) -> Result<Option<(iroh::RelayUrl, iroh_relay::server::Server)>> {
    use iroh_relay::server as relay;
    let Some(host) = args.relay_hostname.as_deref().map(str::trim).filter(|h| !h.is_empty()) else {
        return Ok(None);
    };
    let url: iroh::RelayUrl = format!("https://{host}").parse().context("--relay-hostname isn't a hostname")?;
    let server_config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .context("TLS setup")?
        .with_no_client_auth();
    let mut acme = relay::AcmeConfig::letsencrypt(true).domains(vec![host.to_owned()]).cache_path(data_dir.join("relay-certs"));
    if let Some(c) = args.relay_contact.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
        acme = acme.contact(vec![format!("mailto:{c}")]);
    }
    let cert = relay::CertConfig::LetsEncrypt { acme_config: acme, server_config_builder: server_config };
    let mut relay_config = relay::RelayConfig::new(SocketAddr::from(([0, 0, 0, 0], args.relay_http_port)));
    relay_config.tls = Some(relay::TlsConfig::new(SocketAddr::from(([0, 0, 0, 0], args.relay_https_port)), cert));
    relay_config.limits.client_rx = std::num::NonZeroU32::new(RELAY_BYTES_PER_SEC).map(relay::ClientRateLimit::new);
    let mut config = relay::ServerConfig::default();
    config.relay = Some(relay_config);
    let server = relay::Server::spawn(config)
        .await
        .with_context(|| format!("couldn't start the relay. Are ports {} and {} free and open?", args.relay_http_port, args.relay_https_port))?;
    tracing::info!(%url, "relay running");
    Ok(Some((url, server)))
}

#[derive(clap::Args)]
struct PairArgs {
    /// The address the app should use to reach this server, e.g.
    /// https://mailbox.example.com. Defaults to this machine on port 7480.
    #[arg(long, env = "SELFCHAT_PUBLIC_URL")]
    public_url: Option<String>,
}

#[derive(Clone, Copy, ValueEnum)]
enum RunMode {
    /// A mailbox server.
    // `personal-node` and `community-server` are the old names, still accepted.
    #[value(alias = "personal-node")]
    Mailbox,
    /// Communities run on selfchat-community now; kept so the old value
    /// says where to go instead of failing to parse.
    #[value(alias = "community-server", alias = "both", hide = true)]
    Community,
}

fn load_config(cli: &Cli) -> Result<mailbox::ConfigFile> {
    match &cli.config {
        Some(path) => mailbox::read_config(path, true),
        None => mailbox::read_config(std::path::Path::new(default_config_file()), false),
    }
}

fn backup_setup(cli: &Cli, config: backup::BackupConfig, needs_storage_key: bool) -> Result<backup::Setup> {
    let storage_key = if needs_storage_key { Some(storage_key(cli)?) } else { None };
    // Make sure the backup key exists before the first backup needs it.
    if config.recipient.is_none() {
        backup::load_or_create_identity(&cli.backup_key_file)
            .with_context(|| format!("couldn't read or make the backup key {}", cli.backup_key_file.display()))?;
    }
    Ok(backup::Setup { config, key_file: cli.backup_key_file.clone(), default_dir: cli.backup_dir.clone(), storage_key })
}

fn default_backup_key_file() -> &'static str {
    if cfg!(target_os = "linux") {
        "/etc/selfchat/backup.age"
    } else {
        "./selfchat-backup.age"
    }
}

fn default_backup_dir() -> &'static str {
    if cfg!(target_os = "linux") {
        "/var/lib/selfchat-backups"
    } else {
        "./selfchat-backups"
    }
}

fn short(id: &str) -> &str {
    &id[..id.len().min(10)]
}

fn bytes(b: u64) -> String {
    const UNITS: [&str; 5] = ["bytes", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{b} bytes") } else { format!("{v:.1} {}", UNITS[i]) }
}

fn ago(ms: i64) -> String {
    let secs = (now_ms() - ms).max(0) / 1000;
    match secs {
        0..=59 => "just now".into(),
        60..=3599 => format!("{} minutes ago", secs / 60),
        3600..=86_399 => format!("{} hours ago", secs / 3600),
        _ => format!("{} days ago", secs / 86_400),
    }
}

async fn status(node: &Node, open: bool) -> Result<()> {
    let s = node.status_local().await?;
    println!("selfchat-server {}", s.version);
    if let Some(name) = &s.name {
        println!("Mailbox name: {name}");
    }
    if let Some(id) = &s.node_id {
        println!("Mailbox id: {id}");
    }
    if open {
        let people: std::collections::HashSet<&str> = s.devices.iter().map(|d| d.identity.as_str()).collect();
        println!("\nOpen sign-up: {} people, {} devices", people.len(), s.devices.len());
    } else if s.devices.is_empty() {
        println!("
No devices paired yet. Run `selfchat-server pair`.");
    } else {
        println!("
Paired devices:");
        for d in &s.devices {
            println!("  {}  last contact {}, {} messages waiting", short(&d.device), ago(d.last_seen), d.waiting);
        }
    }
    println!("
Messages waiting: {} ({})", s.mail_waiting, bytes(s.mail_bytes));
    println!("Files: {} ({})", s.files, bytes(s.file_bytes));
    println!("Backups: {} ({})", s.backups, bytes(s.backup_bytes));
    match s.disk_free {
        Some(free) => println!("Disk: {} used, {} free", bytes(s.disk_used), bytes(free)),
        None => println!("Disk: {} used", bytes(s.disk_used)),
    }
    Ok(())
}

fn default_config_file() -> &'static str {
    if cfg!(target_os = "linux") {
        "/etc/selfchat/config.toml"
    } else {
        "./selfchat.toml"
    }
}

fn default_key_file() -> &'static str {
    if cfg!(target_os = "linux") {
        "/etc/selfchat/storage.key"
    } else {
        "./selfchat-storage.key"
    }
}

/// The storage key, from `--storage-key` or the key file (made if missing).
fn storage_key(cli: &Cli) -> Result<StorageKey> {
    if let Some(k) = &cli.storage_key {
        // Not from the environment, so it was typed on the command line.
        if std::env::var_os("SELFCHAT_STORAGE_KEY").is_none() {
            eprintln!("selfchat: --storage-key shows in the list of running programs; use SELFCHAT_STORAGE_KEY or --storage-key-file instead.");
        }
        return StorageKey::decode(k).context("SELFCHAT_STORAGE_KEY isn't a storage key (32 bytes, base64url)");
    }
    let path = &cli.storage_key_file;
    if let (Ok(key_dir), Ok(data)) = (std::fs::canonicalize(path.parent().unwrap_or(path)), std::fs::canonicalize(&cli.data_dir)) {
        if key_dir.starts_with(&data) {
            tracing::warn!("the storage key file is inside the data folder, so a copy of the folder can be opened");
        }
    }
    StorageKey::load_or_create(path).with_context(|| {
        format!(
            "couldn't read or make the storage key file {}. Run `selfchat-server init-key` as a user who can write there, or set SELFCHAT_STORAGE_KEY",
            path.display()
        )
    })
}

fn default_data_dir() -> &'static str {
    if cfg!(target_os = "linux") {
        "/var/lib/selfchat"
    } else {
        "./selfchat-data"
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| selfchat_mailbox::DEFAULT_LOG_FILTER.into()),
        )
        .init();
    let mut cli = Cli::parse();
    let command = cli.command.take().unwrap_or(Command::Run(RunArgs {
        listen: "0.0.0.0:7480".parse().unwrap(),
        mode: RunMode::Mailbox,
        max_file_mb: 2048,
        no_iroh: false,
        setup: None,
        klipy_key: std::env::var("SELFCHAT_KLIPY_KEY").ok(),
        giphy_key: std::env::var("SELFCHAT_GIPHY_KEY").ok(),
        relay_hostname: std::env::var("SELFCHAT_RELAY_HOSTNAME").ok(),
        relay_contact: std::env::var("SELFCHAT_RELAY_CONTACT").ok(),
        relay_http_port: std::env::var("SELFCHAT_RELAY_HTTP_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(80),
        relay_https_port: std::env::var("SELFCHAT_RELAY_HTTPS_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(443),
        metrics_listen: std::env::var("SELFCHAT_METRICS_LISTEN").ok().map(|a| metrics::parse_listen(&a)).transpose().map_err(anyhow::Error::msg)?,
    }));
    match command {
        Command::Run(args) => run(&cli, args).await,
        Command::Pair(args) => pair(&cli, args).await,
        Command::Address => {
            if !cli.open_sign_up {
                bail!("Open sign-up is off, so only a one-time link works: run `selfchat-server pair`. To let anyone with the link join, set SELFCHAT_OPEN_SIGN_UP=true.");
            }
            let node = open_node(&cli, None).await?;
            println!("{}", pairing_link(&node, OPEN_CODE.into(), None).await?.encode());
            Ok(())
        }
        Command::Backup(cmd) => {
            let config = load_config(&cli)?;
            let needs_key = matches!(cmd, BackupCommand::Now);
            let setup = backup_setup(&cli, config.backup.unwrap_or_default(), needs_key)?;
            match cmd {
                BackupCommand::Now => {
                    let node = open_node(&cli, None).await?;
                    let name = backup::run(&node, &setup).await?;
                    println!("Made {name}.");
                    Ok(())
                }
                BackupCommand::List => backup::list(&setup).await,
                BackupCommand::TestRestore => backup::test_restore(&setup).await,
                BackupCommand::Restore { name, into, key_out } => backup::restore(&setup, name.as_deref(), &into, &key_out).await,
            }
        }
        Command::Status => status(&open_node(&cli, None).await?, cli.open_sign_up).await,
        Command::Forget { device } => {
            let node = open_node(&cli, None).await?;
            match node.unpair(&device).await {
                Ok(id) => println!("Forgot device {}. It can pair again with a new pairing link.", short(&id)),
                Err(selfchat_mailbox::NodeError::NotFound) => {
                    bail!("No single paired device starts with \"{device}\". Run `selfchat-server status` to see them.")
                }
                Err(e) => return Err(e.into()),
            }
            Ok(())
        }
        Command::Mailbox(cmd) => mailbox::run(&open_node(&cli, None).await?, cmd).await,
        Command::InitKey => {
            storage_key(&cli)?;
            backup::load_or_create_identity(&cli.backup_key_file)?;
            println!("The backup key is in {}. Restoring a backup needs it.", cli.backup_key_file.display());
            println!("The storage key is in {}. Back it up somewhere safe: without it, this server's data can't be read.", cli.storage_key_file.display());
            Ok(())
        }
    }
}

async fn open_node(cli: &Cli, run: Option<&RunArgs>) -> Result<Node> {
    let data_dir = &cli.data_dir;
    let mut cfg = NodeConfig::new(data_dir);
    cfg.storage_key = Some(storage_key(cli)?);
    cfg.more_owners = cli.more_owners;
    if cli.open_sign_up {
        // One backup each: more would take the room messages and files need.
        cfg.backups_kept = 1;
        cfg.open = Some(OpenSignUp { room_bytes: cli.room_mb * 1024 * 1024, max_people: cli.max_people, ..OpenSignUp::default() });
    }
    if let Some(run) = run {
        cfg.max_blob_bytes = run.max_file_mb * 1024 * 1024;
        let key = |k: &Option<String>| k.as_deref().map(str::trim).filter(|k| !k.is_empty()).map(str::to_owned);
        cfg.gifs = key(&run.klipy_key).map(GifService::klipy).into_iter().chain(key(&run.giphy_key).map(GifService::giphy)).collect();
    }
    Node::open(cfg)
        .await
        .with_context(|| format!("couldn't open the data folder {}", data_dir.display()))
}

async fn run(cli: &Cli, args: RunArgs) -> Result<()> {
    let data_dir = cli.data_dir.clone();
    if matches!(args.mode, RunMode::Community) {
        bail!(
            "Communities run on their own program now: selfchat-community (ghcr.io/selfchat/community), beside this mailbox server. Leave out --mode (or SELFCHAT_MODE) here."
        );
    }
    let node = open_node(cli, Some(&args)).await?;
    let config = load_config(cli)?;
    match backup_setup(cli, config.backup.clone().unwrap_or_default(), true) {
        Ok(setup) => {
            if setup.every_hours() > 0 {
                let places: Vec<String> = setup.destinations().iter().map(|d| d.kind.clone()).collect();
                tracing::info!(every_hours = setup.every_hours(), to = %places.join(", "), "scheduled backups on");
            }
            backup::schedule(node.clone(), setup);
        }
        Err(e) => tracing::warn!(error = %e, "scheduled backups are off"),
    }
    if let Some(m) = config.mailbox {
        // From now on over every change too, so the app can't undo them.
        node.set_config_limits(std::sync::Arc::new(move |current| m.limits(current)));
        let limits = node.limits().await?;
        node.apply_command(&selfchat_proto::mailbox::OwnerCommand::SetLimits { limits }).await?;
        tracing::info!("applied the [mailbox] settings from the config file");
    }

    // Clear expired mail and files every ten minutes.
    let sweeper = node.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(600));
        loop {
            tick.tick().await;
            match sweeper.sweep(now_ms()).await {
                Ok(s) if s.mail + s.blobs > 0 => tracing::info!(mail = s.mail, blobs = s.blobs, "cleared expired data"),
                Ok(_) => {}
                Err(e) => tracing::warn!(error = %e, "sweep failed"),
            }
        }
    });

    let setup = match args.setup.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => Some(SetupToken::decode(s).context(
            "SELFCHAT_SETUP isn't a setup token. Copy the whole setup command again from the app",
        )?),
        None => None,
    };

    // The built-in relay, if any, runs until the server stops.
    let _relay_server;
    // Reachable over iroh by the mailbox's own key: no domain or open port needed.
    let iroh = if args.no_iroh {
        _relay_server = None;
        None
    } else {
        let relay = start_relay(&args, &data_dir).await?;
        let own_relay = relay.as_ref().map(|(url, _)| url.clone());
        node.set_own_relay(own_relay.as_ref().map(|u| u.to_string()));
        // Kept for as long as the server runs.
        _relay_server = relay.map(|(_, server)| server);
        let mut iroh = NodeEndpoint::start(node.clone(), IrohConfig { own_relay, ..IrohConfig::default() })
            .await
            .context("couldn't start the iroh endpoint")?;
        if let Some(token) = setup {
            iroh.start_setup(token).await?;
        } else if cli.open_sign_up {
            tracing::info!(
                "Open sign-up is on: anyone with the link from `selfchat-server address` can join, up to {} people with {} MB each.",
                cli.max_people,
                cli.room_mb
            );
        } else if !node.is_paired().await? {
            // So a mailbox server in Docker can be paired from its logs, without
            // `docker exec`. Wait briefly for the relay, so pairing is fast.
            for _ in 0..20 {
                if node.meta(selfchat_mailbox::iroh_api::META_RELAY).await?.is_some() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
            tracing::info!("Not paired yet. Pair it with the link below, or make a new one with `selfchat-server pair`.");
            print_pairing(&node, None).await?;
        }
        Some(iroh)
    };
    if iroh.is_none() && !cli.open_sign_up && !node.is_paired().await? {
        tracing::info!("Not paired yet. Run `selfchat-server pair` and scan the QR code in the app.");
    }

    if let Some(addr) = args.metrics_listen.and_then(|l| l.0) {
        metrics::serve(node.clone(), addr).await?;
    }

    // Spans name the method only: paths carry file hashes, and logs never
    // hold anything that could identify what a person stores.
    let app = selfchat_mailbox::http::router(node)
        .layer(TraceLayer::new_for_http().make_span_with(|req: &axum::http::Request<_>| tracing::info_span!("request", method = %req.method())));
    let listener = tokio::net::TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("couldn't listen on {}. Is something else using that port?", args.listen))?;
    tracing::info!(data = %data_dir.display(), "mailbox server listening on {}", args.listen);
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("shutting down");
        })
        .await?;
    if let Some(iroh) = iroh {
        iroh.shutdown().await;
    }
    Ok(())
}

async fn pair(cli: &Cli, args: PairArgs) -> Result<()> {
    let node = open_node(cli, None).await?;
    let relay = print_pairing(&node, args.public_url).await?;
    if relay.is_none() {
        println!("Tip: start the server first (`selfchat-server run`) so the link includes its relay and pairing is instant.");
    }
    Ok(())
}

/// Makes a pairing code and prints the pairing link holding it, with its QR
/// code. Returns the relay the link names, if the mailbox knew one.
async fn print_pairing(node: &Node, public_url: Option<String>) -> Result<Option<String>> {
    let code = node.new_pairing_code().await?;
    let link = pairing_link(node, code.clone(), public_url).await?;
    let relay = link.relay.clone();
    let link = link.encode();
    let qr = QrCode::new(link.as_bytes())?
        .render::<Dense1x2>()
        .dark_color(Dense1x2::Light)
        .light_color(Dense1x2::Dark)
        .quiet_zone(true)
        .build();
    println!("\nIn the selfchat app, open Settings › Mailbox › Add a mailbox server, choose Pairing link, and paste the link below (or scan this code on a phone):\n");
    println!("{qr}");
    println!("Or paste this link:\n  {link}\n");
    println!("The link works once, for the next 15 minutes (code {code}).");
    Ok(relay)
}

/// The link to this server with `code`.
async fn pairing_link(node: &Node, code: String, url: Option<String>) -> Result<PairingLink> {
    // The mailbox's iroh id comes from its key; the running server records its
    // relay so the app's first connection is fast.
    let id = iroh::SecretKey::from_bytes(&node.node_secret().await?).public();
    Ok(PairingLink {
        v: 1,
        code,
        node: Some(selfchat_mailbox::iroh_api::id_string(&id)),
        relay: node.meta(selfchat_mailbox::iroh_api::META_RELAY).await?,
        url,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_and_new_names_both_work() {
        let mode = |value: &str| match Cli::try_parse_from(["selfchat-server", "run", "--mode", value]).map(|c| c.command) {
            Ok(Some(Command::Run(args))) => Some(args.mode),
            _ => None,
        };
        for value in ["mailbox", "personal-node"] {
            assert!(matches!(mode(value), Some(RunMode::Mailbox)), "{value}");
        }
        // Old community values still parse, to say where communities went.
        for value in ["community", "community-server", "both"] {
            assert!(matches!(mode(value), Some(RunMode::Community)), "{value}");
        }
        assert!(mode("node").is_none());
        for name in ["forget", "unpair"] {
            let cli = Cli::try_parse_from(["selfchat-server", name, "3fQ9xK"]).unwrap();
            assert!(matches!(cli.command, Some(Command::Forget { device }) if device == "3fQ9xK"), "{name}");
        }
    }
}
