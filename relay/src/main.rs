use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use vault_crypto::StorageKey;
use vault_protocol::Hash;
use vault_relay::{App, Config, Credentials, Error, serve};

#[derive(Parser)]
#[command(version, about = "Forwards notifications from servers to Apple")]
struct Arguments {
    /// File with the key for the handles, from `new-key`.
    #[arg(
        long,
        env = "VAULT_RELAY_KEY_FILE",
        default_value = "relay.key",
        global = true
    )]
    key_file: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a key for the handles.
    NewKey,
    /// Run the relay. TLS is expected to be handled by a reverse proxy.
    Serve {
        #[arg(long, env = "VAULT_RELAY_LISTEN", default_value = "127.0.0.1:8070")]
        listen: SocketAddr,
        /// Read client addresses from X-Forwarded-For.
        #[arg(long, env = "VAULT_RELAY_BEHIND_PROXY")]
        behind_proxy: bool,
        /// File with the key for the push service, as Apple offers it.
        #[arg(long, env = "VAULT_RELAY_APNS_KEY_FILE")]
        apns_key_file: PathBuf,
        #[arg(long, env = "VAULT_RELAY_APNS_KEY_ID")]
        apns_key_id: String,
        #[arg(long, env = "VAULT_RELAY_APNS_TEAM_ID")]
        apns_team_id: String,
        /// Identifier of the app.
        #[arg(
            long,
            env = "VAULT_RELAY_APNS_TOPIC",
            default_value = "digital.wltr.vault"
        )]
        apns_topic: String,
    },
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_ansi(std::io::stderr().is_terminal())
        .with_writer(std::io::stderr)
        .init();
    match run(Arguments::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!("{error}");
            ExitCode::FAILURE
        }
    }
}

/// Creates a file that only its owner can read, and never replaces one.
fn create_key(path: &Path) -> Result<(), Error> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let key = StorageKey::generate().map_err(|e| Error::Internal(e.to_string()))?;
    let mut options = std::fs::OpenOptions::new();
    let mut file = options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    writeln!(file, "{}", Hash::from(*key.expose()))?;
    Ok(())
}

fn read(path: &Path) -> Result<String, Error> {
    std::fs::read_to_string(path).map_err(|e| Error::Internal(format!("{}: {e}", path.display())))
}

fn run(arguments: Arguments) -> Result<(), Error> {
    let Command::Serve {
        listen,
        behind_proxy,
        apns_key_file,
        apns_key_id,
        apns_team_id,
        apns_topic,
    } = arguments.command
    else {
        return create_key(&arguments.key_file);
    };
    let key = read(&arguments.key_file)?.trim().parse::<Hash>();
    let key = key.map_err(|_| Error::Internal("the key file is damaged".into()))?;
    let config = Config {
        credentials: Credentials {
            key: read(&apns_key_file)?,
            key_id: apns_key_id,
            team_id: apns_team_id,
            topic: apns_topic,
        },
        behind_proxy,
        apns_address: None,
    };
    let app = App::new(StorageKey::from_bytes(key.0), config)?;
    tokio::runtime::Runtime::new()?.block_on(async {
        let listener = tokio::net::TcpListener::bind(listen).await?;
        tracing::info!("listening on {}", listener.local_addr()?);
        serve(app, listener).await
    })
}
