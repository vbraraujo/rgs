use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use rgs::config::{Config, PrivacyMode};
use rgs::core::privilege::PrivilegeContext;
use rgs::snapshot::{create_snapshot, diff_snapshots, SnapshotLevel, SnapshotStore};

#[derive(Parser)]
#[command(name = "rgs", version, about = "TUI vim-like para diagnostico de sistemas Linux")]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    #[arg(long)]
    refresh: Option<String>,

    #[arg(long, value_enum)]
    privacy: Option<PrivacyMode>,
}

#[derive(Subcommand)]
enum Command {
    Snap {
        #[command(subcommand)]
        cmd: SnapCommand,
    },
}

#[derive(Subcommand)]
enum SnapCommand {
    List,
    Create {
        tag: Option<String>,
        #[arg(long)]
        full: bool,
        #[arg(long)]
        reason: Option<String>,
    },
    Diff { a: String, b: String },
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    let mut config = Config::default();
    if let Some(refresh) = cli.refresh {
        config
            .set_refresh_from_str(&refresh)
            .map_err(|err| anyhow::anyhow!(err))
            .context("invalid refresh value")?;
    }
    if let Some(privacy) = cli.privacy {
        config.privacy_mode = privacy;
    }

    match cli.command {
        Some(Command::Snap { cmd }) => run_snap_command(cmd, config),
        None => rgs::tui::run(config),
    }
}

fn run_snap_command(cmd: SnapCommand, config: Config) -> Result<()> {
    let privilege = PrivilegeContext::detect();
    let mut collector = rgs::providers::Collector::new(privilege);
    let store = SnapshotStore::new();

    match cmd {
        SnapCommand::List => {
            let list = store.list()?;
            for snapshot in list {
                println!("{} {}", snapshot.id, snapshot.created_at);
            }
        }
        SnapCommand::Create { tag, full, reason } => {
            let level = if full {
                SnapshotLevel::Full
            } else {
                SnapshotLevel::Light
            };
            let snapshot = create_snapshot(&mut collector, level, tag, reason, config.privacy_mode)?;
            let path = store.save(&snapshot)?;
            println!("snapshot salvo em {}", path.display());
        }
        SnapCommand::Diff { a, b } => {
            let snap_a = store.load(&a)?;
            let snap_b = store.load(&b)?;
            let diff = diff_snapshots(&snap_a, &snap_b);
            if let Some((old, new)) = diff.kernel_change {
                println!("Kernel: {old} -> {new}");
            }
            if !diff.fs_changes.is_empty() {
                println!("Filesystem:");
                for change in diff.fs_changes {
                    println!("- {change}");
                }
            }
            if !diff.storage_changes.is_empty() {
                println!("Storage consumers:");
                for change in diff.storage_changes {
                    println!("- {change}");
                }
            }
            if !diff.added_packages.is_empty() {
                println!("Pacotes adicionados:");
                for pkg in diff.added_packages {
                    println!("- {} {}", pkg.name, pkg.version);
                }
            }
            if !diff.removed_packages.is_empty() {
                println!("Pacotes removidos:");
                for pkg in diff.removed_packages {
                    println!("- {} {}", pkg.name, pkg.version);
                }
            }
        }
    }

    Ok(())
}
