//! `selfchat-server mailbox …` and the `[mailbox]` part of the config file:
//! the same settings the owner's app changes, for people who run their own
//! server.

use anyhow::{bail, Result};
use clap::{Args, Subcommand, ValueEnum};
use selfchat_mailbox::Node;
use selfchat_proto::mailbox::{InboxRule, Keep, MailboxLimits, OwnerCommand, WhenFull};
use serde::Deserialize;

const MB: u64 = 1024 * 1024;

#[derive(Subcommand)]
pub enum MailboxCommand {
    /// What's held, for which inbox, and how much.
    Show,
    /// Hold mail for an inbox. The app shows a friend's inbox id when you
    /// offer to hold their mail.
    Hold {
        /// Inbox ids may start with a hyphen.
        #[arg(allow_hyphen_values = true)]
        inbox: String,
        #[command(flatten)]
        limits: InboxArgs,
    },
    /// Stop holding mail for an inbox, and delete what's held.
    Release {
        #[arg(allow_hyphen_values = true)]
        inbox: String,
    },
    /// Delete what's held for an inbox, but keep holding new mail.
    Clear {
        #[arg(allow_hyphen_values = true)]
        inbox: String,
    },
    /// Limits for everyone. Only the settings you name change.
    Limits(LimitArgs),
}

#[derive(Args)]
pub struct InboxArgs {
    /// Most mail kept for this inbox, in megabytes. Leave out to use the
    /// server's per-person limit.
    #[arg(long)]
    limit_mb: Option<u64>,
    /// Keep mail this many days. Leave out to use the server's setting.
    #[arg(long, conflicts_with = "keep_forever")]
    keep_days: Option<u32>,
    /// Keep mail until it's collected, however long that takes.
    #[arg(long)]
    keep_forever: bool,
}

#[derive(Args)]
pub struct LimitArgs {
    /// Most mail kept for everyone together, in megabytes, or `unlimited`.
    #[arg(long, value_parser = parse_limit)]
    total_mb: Option<Limit>,
    /// Most mail kept for one person, in megabytes, or `unlimited`.
    #[arg(long, value_parser = parse_limit)]
    per_person_mb: Option<Limit>,
    /// Keep uncollected mail this many days.
    #[arg(long, conflicts_with = "keep_forever")]
    keep_days: Option<u32>,
    /// Keep uncollected mail until it's collected.
    #[arg(long)]
    keep_forever: bool,
    /// What happens to new mail once a limit is reached.
    #[arg(long, value_enum)]
    when_full: Option<WhenFullArg>,
}

#[derive(Clone, Copy, Debug)]
pub struct Limit(Option<u64>);

fn parse_limit(s: &str) -> Result<Limit, String> {
    if s.eq_ignore_ascii_case("unlimited") {
        return Ok(Limit(None));
    }
    s.parse::<u64>().map(|mb| Limit(Some(mb * MB))).map_err(|_| "a number of megabytes, or `unlimited`".into())
}

#[derive(Clone, Copy, Debug, ValueEnum, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum WhenFullArg {
    /// Refuse it; the sender's app tries the person's next mailbox.
    Refuse,
    /// Delete that person's oldest mail to make room.
    DeleteOldest,
}

impl From<WhenFullArg> for WhenFull {
    fn from(w: WhenFullArg) -> Self {
        match w {
            WhenFullArg::Refuse => WhenFull::Refuse,
            WhenFullArg::DeleteOldest => WhenFull::DeleteOldest,
        }
    }
}

fn keep(days: Option<u32>, forever: bool) -> Option<Keep> {
    if forever {
        Some(Keep::Forever)
    } else {
        days.map(Keep::Days)
    }
}

pub async fn run(node: &Node, cmd: MailboxCommand) -> Result<()> {
    match cmd {
        MailboxCommand::Show => show(node).await,
        MailboxCommand::Hold { inbox, limits } => {
            if !selfchat_proto::inbox::valid_id(&inbox) {
                bail!("That isn't an inbox id. It's 22 characters, shown in the app.");
            }
            let rule = InboxRule { inbox, limit_bytes: limits.limit_mb.map(|m| m * MB), keep: keep(limits.keep_days, limits.keep_forever) };
            node.apply_command(&OwnerCommand::Hold { rule }).await?;
            println!("Holding mail for that inbox.");
            Ok(())
        }
        MailboxCommand::Release { inbox } => {
            node.apply_command(&OwnerCommand::Release { inbox }).await?;
            println!("No longer holding mail for that inbox; what was held is deleted.");
            Ok(())
        }
        MailboxCommand::Clear { inbox } => {
            node.apply_command(&OwnerCommand::Clear { inbox }).await?;
            println!("Deleted the mail held for that inbox.");
            Ok(())
        }
        MailboxCommand::Limits(args) => {
            let mut limits = node.limits().await?;
            if let Some(Limit(l)) = args.total_mb {
                limits.total_bytes = l;
            }
            if let Some(Limit(l)) = args.per_person_mb {
                limits.per_inbox_bytes = l;
            }
            if let Some(k) = keep(args.keep_days, args.keep_forever) {
                limits.keep = k;
            }
            if let Some(w) = args.when_full {
                limits.when_full = w.into();
            }
            node.apply_command(&OwnerCommand::SetLimits { limits }).await?;
            show(node).await
        }
    }
}

fn size(bytes: Option<u64>) -> String {
    match bytes {
        None => "unlimited".into(),
        Some(b) if b >= MB => format!("{} MB", b / MB),
        Some(b) => format!("{} KB", b.div_ceil(1024)),
    }
}

fn keep_words(k: Keep) -> String {
    match k {
        Keep::Days(1) => "1 day".into(),
        Keep::Days(d) => format!("{d} days"),
        Keep::Forever => "until collected".into(),
    }
}

async fn show(node: &Node) -> Result<()> {
    let s = node.mailbox_status_local().await?;
    let l = &s.limits;
    println!("Mail held: {}", size(Some(s.bytes)));
    println!("Limit for everyone: {}", size(l.total_bytes));
    println!("Limit per person: {}", size(l.per_inbox_bytes));
    println!("Kept for: {}", keep_words(l.keep));
    println!(
        "When full: {}",
        match l.when_full {
            WhenFull::Refuse => "refuse new mail (senders try the next mailbox)",
            WhenFull::DeleteOldest => "delete the oldest",
        }
    );
    if s.inboxes.is_empty() {
        println!("\nHolding mail for friends: nobody yet.");
    } else {
        println!("\nHolding mail for {} inboxes:", s.inboxes.len());
        for i in &s.inboxes {
            let limit = i.rule.limit_bytes.map_or_else(|| "server limit".into(), |b| size(Some(b)));
            let kept = i.rule.keep.map_or_else(|| "server setting".into(), keep_words);
            println!("  {}  {} messages, {} (limit {limit}, kept {kept})", i.rule.inbox, i.messages, size(Some(i.bytes)));
        }
    }
    Ok(())
}

/// The config file. Every part is optional.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    #[serde(default)]
    pub mailbox: Option<MailboxConfig>,
    #[serde(default)]
    pub backup: Option<crate::backup::BackupConfig>,
}

/// `[mailbox]`: applied each time the server starts, over what the app set.
#[derive(Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MailboxConfig {
    /// Megabytes, or leave out for unlimited.
    pub total_mb: Option<u64>,
    pub per_person_mb: Option<u64>,
    /// Days, or leave out and set `keep_forever = true`.
    pub keep_days: Option<u32>,
    #[serde(default)]
    pub keep_forever: bool,
    pub when_full: Option<WhenFullArg>,
    /// How many of each person's app backups are kept, 1 to 30. Leave out
    /// to keep what the app chose (3 until it chooses).
    pub backups_kept: Option<u32>,
}

impl MailboxConfig {
    pub fn limits(&self, current: &MailboxLimits) -> MailboxLimits {
        MailboxLimits {
            total_bytes: self.total_mb.map(|m| m * MB),
            per_inbox_bytes: self.per_person_mb.map(|m| m * MB),
            keep: keep(self.keep_days, self.keep_forever).unwrap_or(current.keep),
            when_full: self.when_full.map_or(current.when_full, Into::into),
            backups_kept: self.backups_kept.map(|n| n.clamp(1, selfchat_proto::mailbox::MAX_BACKUPS_KEPT)).or(current.backups_kept),
            ..current.clone()
        }
    }
}

pub fn read_config(path: &std::path::Path, required: bool) -> Result<ConfigFile> {
    match std::fs::read_to_string(path) {
        Ok(s) => toml::from_str(&s).map_err(|e| anyhow::anyhow!("{} has a mistake: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !required => Ok(ConfigFile::default()),
        Err(e) => Err(anyhow::anyhow!("couldn't read {}: {e}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_file_reads_and_applies() {
        let c: ConfigFile = toml::from_str("[mailbox]\ntotal_mb = 100\nkeep_forever = true\nwhen_full = \"delete-oldest\"\n").unwrap();
        let l = c.mailbox.unwrap().limits(&MailboxLimits::default());
        assert_eq!(l.total_bytes, Some(100 * MB));
        assert_eq!(l.per_inbox_bytes, None);
        assert_eq!(l.keep, Keep::Forever);
        assert_eq!(l.when_full, WhenFull::DeleteOldest);
        assert!(toml::from_str::<ConfigFile>("[mailbox]\ntypo = 1\n").is_err());
        assert_eq!(parse_limit("unlimited").unwrap().0, None);
        assert_eq!(parse_limit("2").unwrap().0, Some(2 * MB));
    }
}
