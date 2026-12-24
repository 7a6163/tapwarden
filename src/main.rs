use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

mod agent;
mod authorizer;
mod config;
mod daemon;
mod doctor;
mod keychain;
mod peer;
mod runtime_paths;
mod secret_source;
mod session_bind;
mod setup;
#[cfg(test)]
mod test_support;
mod vaultwarden;

use config::Config;

#[derive(Parser)]
#[command(
    name = "tapwarden",
    version,
    about = "SSH agent backed by Bitwarden Secrets Manager with per-use biometric authorization"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the agent (background LaunchAgent; --fg for foreground)
    Start {
        /// Run in the foreground of this shell instead of under launchd
        #[arg(long)]
        fg: bool,
        /// Path to the config file
        #[arg(long)]
        config: Option<String>,
        /// Socket path to bind (set by the LaunchAgent so the agent binds the
        /// path `tapwarden start` printed; defaults to `tapwarden socket-path`)
        #[arg(long, requires = "fg")]
        socket: Option<String>,
    },
    /// Interactive wizard: log in to Vaultwarden once, obtain the personal
    /// API key, pick the SSH keys to serve, and write the config file
    Setup,
    /// Store the Bitwarden Secrets Manager access token in the macOS Keychain
    /// (needed for `credentials: keychain`, so the background agent can fetch
    /// keys without an inherited env var)
    StoreToken,
    /// Register a FIDO2 security key (e.g. YubiKey) as the presence factor;
    /// prints the config to add for `authorization.factor: yubikey`
    RegisterYubikey,
    /// Read-only diagnostics: config, credentials, LaunchAgent, socket, SSH
    /// wiring, and Touch ID. Exits non-zero if any check fails.
    Doctor {
        /// Path to the config file
        #[arg(long)]
        config: Option<String>,
        /// Also fetch the configured keys from the backend end-to-end
        /// (needs network + credentials; keychain creds may prompt Touch ID)
        #[arg(long)]
        check_backend: bool,
    },
    /// Stop the background agent (the LaunchAgent stays installed)
    Stop,
    /// Show the last lines of the agent log
    Logs,
    /// Stop the agent and remove the LaunchAgent
    Uninstall,
    /// Print the agent socket path
    SocketPath,
}

#[tokio::main]
async fn main() -> Result<()> {
    let command = Cli::parse().command;
    // Here, not in `run`: tests drive `run`, and denying debugger attach
    // would kill a test process that is being debugged.
    if holds_secrets(&command) {
        agent::harden_process()?;
    }
    run(command).await
}

/// One-shot commands that hold backend credentials or decrypted keys in
/// memory. `start --fg` hardens itself in `agent::run_foreground`.
fn holds_secrets(command: &Commands) -> bool {
    matches!(
        command,
        Commands::Setup
            | Commands::StoreToken
            | Commands::Doctor {
                check_backend: true,
                ..
            }
    )
}

/// Dispatch one parsed subcommand. Split out of `main` so the arms that only
/// resolve and validate — `start`, `doctor`, `socket-path` — can be driven
/// from tests without launchd, a terminal, or a security key.
async fn run(command: Commands) -> Result<()> {
    match command {
        Commands::Start { fg, config, socket } => {
            // Load the config in both paths: an invalid config must fail here,
            // not crash-loop inside a freshly installed LaunchAgent.
            let cfg = Config::load(config.as_deref()).context("failed to load configuration")?;
            if fg {
                agent::run_foreground(cfg, socket.as_deref()).await?;
            } else {
                daemon::start(&cfg, config.as_deref())?;
            }
        }
        Commands::Setup => setup::run().await?,
        Commands::StoreToken => setup::store_bws_token()?,
        Commands::RegisterYubikey => {
            let registered = authorizer::register_yubikey()?;
            println!("\nRegistered. Add this to ~/.config/tapwarden/config.yaml:\n");
            println!("authorization:");
            println!("  factor: yubikey");
            println!("  yubikey:");
            println!("    credential_id: {}", registered.credential_id);
            println!("    public_key:");
            println!("      algorithm: {}", registered.public_key_algorithm);
            println!("      bytes: {}", registered.public_key_bytes);
        }
        Commands::Doctor {
            config,
            check_backend,
        } => doctor::run(config.as_deref(), check_backend).await?,
        Commands::Stop => daemon::stop()?,
        Commands::Logs => daemon::logs()?,
        Commands::Uninstall => daemon::uninstall()?,
        Commands::SocketPath => println!("{}", runtime_paths::socket_path()?.display()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_internally_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn subcommands_and_their_flags_parse() {
        assert!(matches!(
            Cli::parse_from(["tapwarden", "start", "--fg", "--config", "/tmp/c.yaml"]).command,
            Commands::Start { fg: true, config: Some(path), socket: None } if path == "/tmp/c.yaml"
        ));
        assert!(matches!(
            Cli::parse_from(["tapwarden", "start", "--fg", "--socket", "/tmp/a.sock"]).command,
            Commands::Start { socket: Some(path), .. } if path == "/tmp/a.sock"
        ));
        assert!(matches!(
            Cli::parse_from(["tapwarden", "doctor", "--check-backend"]).command,
            Commands::Doctor {
                check_backend: true,
                ..
            }
        ));
        for (args, expected) in [
            (["tapwarden", "stop"], "Stop"),
            (["tapwarden", "logs"], "Logs"),
            (["tapwarden", "uninstall"], "Uninstall"),
            (["tapwarden", "socket-path"], "SocketPath"),
            (["tapwarden", "setup"], "Setup"),
            (["tapwarden", "store-token"], "StoreToken"),
            (["tapwarden", "register-yubikey"], "RegisterYubikey"),
        ] {
            let parsed = Cli::parse_from(args).command;
            let name = match parsed {
                Commands::Stop => "Stop",
                Commands::Logs => "Logs",
                Commands::Uninstall => "Uninstall",
                Commands::SocketPath => "SocketPath",
                Commands::Setup => "Setup",
                Commands::StoreToken => "StoreToken",
                Commands::RegisterYubikey => "RegisterYubikey",
                _ => "other",
            };
            assert_eq!(name, expected, "for {args:?}");
        }
    }

    #[test]
    fn an_unknown_subcommand_is_rejected() {
        assert!(Cli::try_parse_from(["tapwarden", "definitely-not-a-command"]).is_err());
    }

    /// The arms that only resolve and validate. Deliberately not covered:
    /// `stop`/`logs`/`uninstall` would drive the real launchd and the real log,
    /// `setup`/`store-token` read the terminal, and `register-yubikey` needs a
    /// security key.
    #[tokio::test]
    async fn socket_path_prints_without_touching_anything() {
        run(Commands::SocketPath)
            .await
            .expect("printing the socket path must not need a running agent");
    }

    #[tokio::test]
    async fn start_rejects_a_bad_config_before_installing_a_launchagent() {
        // The whole point of loading the config in `start`: a broken config
        // must fail here, not crash-loop inside a freshly installed agent.
        for fg in [true, false] {
            let err = run(Commands::Start {
                fg,
                config: Some("/nonexistent/tapwarden.yaml".into()),
                socket: None,
            })
            .await
            .expect_err("a missing config must stop start in its tracks");
            assert!(err.to_string().contains("configuration"), "{err:#}");
        }
    }

    #[test]
    fn only_the_commands_that_hold_secrets_are_hardened() {
        let doctor = |check_backend| Commands::Doctor {
            config: None,
            check_backend,
        };
        assert!(holds_secrets(&Commands::Setup));
        assert!(holds_secrets(&Commands::StoreToken));
        assert!(holds_secrets(&doctor(true)));
        assert!(!holds_secrets(&doctor(false)));
        assert!(!holds_secrets(&Commands::Logs));
    }

    #[tokio::test]
    async fn doctor_runs_the_local_checks_from_a_parsed_command() {
        let dir = crate::test_support::TmpDir::new("cli");
        let path = dir.join("config.yaml");
        std::fs::write(
            &path,
            "secret_ids: [00000000-0000-0000-0000-000000000000]\n",
        )
        .unwrap();
        run(Commands::Doctor {
            config: Some(path.to_str().unwrap().to_string()),
            check_backend: false,
        })
        .await
        .expect("local diagnostics must pass against a valid config");
    }
}
