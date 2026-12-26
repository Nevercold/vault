mod prompt;

use std::collections::BTreeSet;
use std::io::{ErrorKind, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand, ValueEnum};
use prompt::Prompt;
use vault_client::{
    Characters, Client, Error, ErrorCode, Hash, Id, Item, Kit, OrgRole, RecoveryKey, Report, Role,
    SecretKey, Value, VaultInfo,
};
use vault_exchange::{Draft, UrlRule};
use vault_model::Totp;
use zeroize::Zeroizing;

/// Pause after an error while the program keeps running.
const RETRY: Duration = Duration::from_secs(30);
const MIN_FILE_PASSWORD: usize = 12;

/// Like `println!`, but fails instead of panicking when nobody reads the output
/// anymore.
macro_rules! out {
    ($($argument:tt)*) => {
        writeln!(std::io::stdout(), $($argument)*)?
    };
}

/// For messages that nobody has to read.
macro_rules! note {
    ($($argument:tt)*) => {{
        let _ = writeln!(std::io::stderr(), $($argument)*);
    }};
}

type Result<T, E = Box<dyn std::error::Error>> = std::result::Result<T, E>;

#[derive(Parser)]
#[command(
    name = "vault",
    version,
    about = "Password manager for the command line"
)]
struct Arguments {
    /// Directory for the encrypted local copy.
    #[arg(long, env = "VAULT_DIR")]
    dir: Option<PathBuf>,
    /// Read passwords and answers from standard input, one per line.
    #[arg(long)]
    stdin: bool,
    /// Do not contact the server.
    #[arg(long)]
    offline: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Account {
    #[arg(long)]
    server: String,
    #[arg(long)]
    email: String,
}

#[derive(Subcommand)]
enum Command {
    /// Create an account.
    Register {
        #[command(flatten)]
        account: Account,
        #[arg(long)]
        invite: Option<String>,
    },
    /// Use an existing account on this device.
    SignIn(Account),
    /// Get back into an account with the recovery key.
    Recover(Account),
    /// Exchange changes with the server.
    Sync,
    /// Show the account, its vaults and devices.
    Status,
    /// List items.
    List {
        /// Only items that contain this text in the title, user name or URL.
        search: Option<String>,
        #[arg(long)]
        vault: Option<String>,
    },
    /// Show an item. Secrets are hidden unless a field is selected.
    Show {
        item: String,
        /// Print only this field.
        #[arg(long)]
        field: Option<String>,
        #[arg(long)]
        reveal: bool,
    },
    /// Print the current one-time code.
    Code { item: String },
    /// Add a login.
    Add {
        title: String,
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        url: Vec<String>,
        /// Generate a password instead of asking for one.
        #[arg(long)]
        generate: bool,
        #[arg(long)]
        vault: Option<String>,
    },
    /// Change a field. Asks for the value.
    Set { item: String, field: String },
    /// Delete an item. It can be restored for 30 days.
    Delete { item: String },
    /// Restore a deleted item.
    Restore { item: String },
    /// Generate a password or passphrase.
    Generate {
        #[arg(long, default_value_t = 20)]
        length: usize,
        #[arg(long)]
        no_letters: bool,
        #[arg(long)]
        no_digits: bool,
        #[arg(long)]
        no_symbols: bool,
        /// Generate a passphrase with this many words.
        #[arg(long)]
        words: Option<usize>,
    },
    /// Import a Bitwarden export, a CSV file or an export of this program.
    Import {
        file: PathBuf,
        #[arg(long)]
        vault: Option<String>,
    },
    /// Export all items into a file.
    Export {
        file: PathBuf,
        /// Do not encrypt the file.
        #[arg(long)]
        plain: bool,
    },
    /// Manage vaults.
    #[command(subcommand)]
    Vault(VaultCommand),
    /// Verify people you want to share vaults with.
    #[command(subcommand)]
    Contact(ContactCommand),
    /// Add people to an organization after they have logged in at its identity
    /// provider.
    #[command(subcommand)]
    Confirm(ConfirmCommand),
    /// Change the master password.
    Password,
    /// Remove a lost device and replace all keys.
    RemoveDevice { id: String },
    /// Replace all keys and the fingerprint, after someone had access to an
    /// unlocked device.
    ReplaceIdentity,
    /// Delete the local copy.
    Forget,
    /// Delete the account and all its vaults from the server.
    DeleteAccount,
}

#[derive(Subcommand)]
enum VaultCommand {
    Create {
        name: String,
    },
    Rename {
        vault: String,
        name: String,
    },
    /// Delete a vault for everyone.
    Delete {
        vault: String,
    },
    /// Share a vault, or change the role of a member.
    Share {
        vault: String,
        email: String,
        #[arg(long, default_value = "read")]
        role: RoleArgument,
    },
    /// Remove a member and replace the key of the vault.
    Unshare {
        vault: String,
        email: String,
    },
}

#[derive(Subcommand)]
enum ContactCommand {
    /// Compare the fingerprint with the person before you confirm.
    Add {
        email: String,
    },
    List,
}

#[derive(Subcommand)]
enum ConfirmCommand {
    /// Ask an owner to make this account the confirmation service.
    Join {
        /// Asked for if it is missing. Other users of the computer can see
        /// arguments.
        link: Option<String>,
    },
    /// Add people until the program is stopped.
    Run,
}

#[derive(Clone, Copy, ValueEnum)]
enum RoleArgument {
    Read,
    Write,
    Manage,
}

impl From<RoleArgument> for Role {
    fn from(role: RoleArgument) -> Self {
        match role {
            RoleArgument::Read => Role::Read,
            RoleArgument::Write => Role::Write,
            RoleArgument::Manage => Role::Manage,
        }
    }
}

fn main() -> ExitCode {
    match run(Arguments::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let output = error.downcast_ref::<std::io::Error>();
            if output.is_some_and(|e| e.kind() == ErrorKind::BrokenPipe) {
                return ExitCode::FAILURE;
            }
            note!("error: {}", printable(&error.to_string()));
            ExitCode::FAILURE
        }
    }
}

/// Text of other people could contain sequences that control the terminal, and
/// change what else is on the screen.
fn printable(text: &str) -> String {
    let replace = |c: char| match c {
        '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => char::REPLACEMENT_CHARACTER,
        c if c.is_control() => char::REPLACEMENT_CHARACTER,
        c => c,
    };
    text.chars().map(replace).collect()
}

/// Like [`printable`] for text with several lines. They are indented, so that
/// none of them looks like another field.
fn printable_lines(text: &str) -> String {
    let lines: Vec<String> = text.lines().map(printable).collect();
    lines.join("\n  ")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Groups of four digits are easier to compare.
fn fingerprint(hash: &Hash) -> String {
    let groups: Vec<String> = hash.chunks(2).map(hex).collect();
    groups.join(" ")
}

fn directory(given: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(directory) = given {
        return Ok(directory);
    }
    let data = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from);
    let home = std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share"));
    let base = data.or(home).ok_or("set VAULT_DIR")?;
    Ok(base.join("vault"))
}

/// Shows new keys and waits until the user has saved them.
fn save_kit(prompt: &Prompt, kit: &Kit, account: &Account, new_secret_key: bool) -> Result<()> {
    out!("Server:       {}", account.server);
    out!("Email:        {}", account.email);
    if new_secret_key {
        out!("Secret Key:   {}", *kit.secret_key.to_text());
    }
    out!("Recovery key: {}\n", *kit.recovery_key.to_words()?);
    out!("You need the Secret Key and your password to sign in on another device.");
    out!("The recovery key gives access on its own. Keep it offline in a safe place.");
    prompt.confirm("Have you saved both?")
}

fn run(arguments: Arguments) -> Result<()> {
    let prompt = Prompt {
        from_stdin: arguments.stdin,
    };
    let directory = directory(arguments.dir)?;
    match arguments.command {
        Command::Generate {
            length,
            no_letters,
            no_digits,
            no_symbols,
            words,
        } => {
            let password = match words {
                Some(words) => vault_client::generate_passphrase(words)?,
                None if no_letters && no_digits && no_symbols => {
                    return Err("a password needs letters, digits or symbols".into());
                }
                None => {
                    let characters = Characters {
                        letters: !no_letters,
                        digits: !no_digits,
                        symbols: !no_symbols,
                    };
                    vault_client::generate_password(length, characters)?
                }
            };
            out!("{}", *password);
            Ok(())
        }
        Command::Register { account, invite } => {
            let password = prompt.new_secret("New master password")?;
            vault_client::check_password(&password, &account.email)?;
            let kit = Kit::generate()?;
            save_kit(&prompt, &kit, &account, true)?;
            Client::register(
                &directory,
                &account.server,
                &account.email,
                &password,
                &kit,
                invite.as_deref(),
            )?;
            out!("The account is ready.");
            Ok(())
        }
        Command::SignIn(account) => {
            let secret_key = SecretKey::from_text(&prompt.secret("Secret Key")?)?;
            let password = prompt.secret("Master password")?;
            Client::sign_in(
                &directory,
                &account.server,
                &account.email,
                &password,
                &secret_key,
            )?;
            out!("Signed in.");
            Ok(())
        }
        Command::Recover(account) => {
            let recovery_key = RecoveryKey::from_words(&prompt.secret("Recovery key")?)?;
            let password = prompt.new_secret("New master password")?;
            vault_client::check_password(&password, &account.email)?;
            let kit = Kit::generate()?;
            save_kit(&prompt, &kit, &account, true)?;
            Client::recover(
                &directory,
                &account.server,
                &account.email,
                &recovery_key,
                &password,
                &kit,
            )?;
            out!("The account is yours again. Your old keys no longer work.");
            Ok(())
        }
        command => {
            if !Client::exists(&directory)? {
                return Err(Error::NoAccount.into());
            }
            let password = prompt.secret("Master password")?;
            let client = Client::unlock(&directory, &password)?;
            let mut session = Session {
                client,
                password,
                prompt,
                offline: arguments.offline,
            };
            session.run(command)
        }
    }
}

struct Session {
    client: Client,
    password: Zeroizing<String>,
    prompt: Prompt,
    offline: bool,
}

impl Session {
    fn run(&mut self, command: Command) -> Result<()> {
        // Work on the newest state, but do not depend on the server.
        if !matches!(command, Command::Forget | Command::Sync) {
            self.sync(false)?;
        }
        match command {
            Command::Sync => return self.sync(true),
            Command::Status => return self.status(),
            Command::List { search, vault } => return self.list(search, vault),
            Command::Show {
                item,
                field,
                reveal,
            } => return self.show(&item, field.as_deref(), reveal),
            Command::Code { item } => return self.code(&item),
            Command::Export { file, plain } => return self.export(&file, plain),
            Command::Forget => {
                self.prompt
                    .confirm("Delete the local copy, including changes not synced yet?")?;
                return Ok(self.client.clear()?);
            }
            Command::DeleteAccount => {
                self.prompt.confirm(
                    "Delete the account and its vaults for everyone? This cannot be undone.",
                )?;
                self.client.delete_account(&self.password)?;
                out!("Deleted.");
                return Ok(());
            }
            Command::Add {
                title,
                username,
                url,
                generate,
                vault,
            } => {
                let mut draft = Draft::new("login", &title);
                draft.text("username", &username.unwrap_or_default());
                for url in url {
                    draft.url(&url, UrlRule::ExactHost)?;
                }
                let password = if generate {
                    vault_client::generate_password(20, Characters::ALL)?
                } else {
                    self.prompt.secret("Password for the item")?
                };
                draft.text("password", &password);
                let vault = self.vault(vault.as_deref())?;
                self.create(&vault, &draft)?;
            }
            Command::Set { item, field } => {
                let (vault, id) = self.find(&item)?;
                let value = self.prompt.secret("New value")?;
                self.client.edit_item(&vault, &id, |item| {
                    if value.is_empty() {
                        item.remove(&field)
                    } else {
                        item.set_text(&field, &value)
                    }
                })?;
            }
            Command::Delete { item } => {
                let (vault, id) = self.find(&item)?;
                self.client.delete_item(&vault, &id)?;
            }
            Command::Restore { item } => {
                let (vault, id) = self.find_deleted(&item)?;
                self.client.restore_item(&vault, &id)?;
            }
            Command::Import { file, vault } => self.import(&file, vault.as_deref())?,
            Command::Vault(command) => self.vault_command(command)?,
            Command::Contact(command) => self.contact_command(command)?,
            Command::Confirm(ConfirmCommand::Join { link }) => {
                let link = match link {
                    Some(link) => Zeroizing::new(link),
                    None => self.prompt.secret("Invitation link")?,
                };
                self.client.join_as_service(&link)?;
                out!("An owner of the organization has to accept this account now.");
            }
            Command::Confirm(ConfirmCommand::Run) => return self.confirm(),
            Command::Password => {
                let new = self.prompt.new_secret("New master password")?;
                vault_client::check_password(&new, self.client.email())?;
                let kit = Kit {
                    secret_key: self.client.secret_key(),
                    recovery_key: Kit::generate()?.recovery_key,
                };
                save_kit(&self.prompt, &kit, &self.account(), false)?;
                self.client.change_password(&self.password, &new, &kit)?;
                out!("Changed. Your other devices need the new password.");
            }
            Command::RemoveDevice { id } => {
                let devices: Vec<Id> = self
                    .client
                    .devices()
                    .iter()
                    .filter(|(device, own)| !own && hex(device).starts_with(&id))
                    .map(|(device, _)| *device)
                    .collect();
                let [device] = devices.as_slice() else {
                    return Err("no single device matches".into());
                };
                let kit = Kit::generate()?;
                save_kit(&self.prompt, &kit, &self.account(), true)?;
                self.client
                    .remove_devices(&[*device], &self.password, &kit)?;
                out!("Removed. Your other devices need the new Secret Key.");
            }
            Command::ReplaceIdentity => {
                let new = self.prompt.new_secret("New master password")?;
                vault_client::check_password(&new, self.client.email())?;
                let kit = Kit::generate()?;
                save_kit(&self.prompt, &kit, &self.account(), true)?;
                self.client.replace_identity(&self.password, &new, &kit)?;
                out!(
                    "Replaced. Set up your other devices again and let your contacts compare the \
                     new fingerprint:\n  {}",
                    fingerprint(&self.client.fingerprint())
                );
            }
            Command::Register { .. }
            | Command::SignIn(_)
            | Command::Recover(_)
            | Command::Generate { .. } => {}
        }
        self.sync(false)
    }

    fn account(&self) -> Account {
        Account {
            server: self.client.server().to_owned(),
            email: self.client.email().to_owned(),
        }
    }

    /// Without `required`, an unreachable server is not an error.
    fn sync(&mut self, required: bool) -> Result<()> {
        if self.offline {
            return Ok(());
        }
        let mut result = self.client.sync();
        if matches!(
            result,
            Err(Error::Refused(
                ErrorCode::Unauthorized | ErrorCode::FreshLoginRequired
            ))
        ) {
            result = self
                .client
                .reconnect(&self.password, None)
                .and_then(|()| self.client.sync());
        }
        match result {
            Ok(report) => {
                self.print_report(&report);
                Ok(())
            }
            Err(Error::Network(error)) if !required => {
                note!("The server cannot be reached, changes stay on this device ({error})");
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }

    fn print_report(&self, report: &Report) {
        for invitation in &report.invitations {
            note!(
                "Someone shares a vault with you. Add its owner as a contact to open it. Their \
                 fingerprint is\n  {}",
                fingerprint(&invitation.owner)
            );
        }
        for person in &report.changed_contacts {
            note!(
                "{} has a new fingerprint. Compare it with them and add them again:\n  {}",
                printable(&person.email),
                fingerprint(&person.fingerprint)
            );
        }
        for (vault, error) in &report.problems {
            note!("Vault {}: {error}", hex(vault));
        }
    }

    fn status(&self) -> Result<()> {
        out!("Server:      {}", self.client.server());
        out!("Email:       {}", self.client.email());
        out!("Fingerprint: {}", fingerprint(&self.client.fingerprint()));
        out!("\nVaults");
        for vault in self.client.vaults() {
            let mut notes = Vec::new();
            if vault.home {
                notes.push("private".to_owned());
            }
            if vault.members.members.len() > 1 {
                notes.push(format!("{} members", vault.members.members.len()));
            }
            if !vault.available {
                notes.push("no longer on the server".to_owned());
            }
            if vault.has_changes {
                notes.push("has unsynced changes".to_owned());
            }
            out!("  {}  {}", printable(&vault.name), notes.join(", "));
        }
        out!("\nDevices");
        for (device, own) in self.client.devices() {
            out!("  {}{}", hex(&device), if own { "  this one" } else { "" });
        }
        Ok(())
    }

    /// Finds a vault by its name. The default is the private one.
    fn vault(&self, name: Option<&str>) -> Result<Hash> {
        let Some(name) = name else {
            return Ok(self.client.home().ok_or(Error::NotFound)?);
        };
        let vaults = self.client.vaults();
        let matches: Vec<&VaultInfo> = vaults
            .iter()
            .filter(|v| v.name.eq_ignore_ascii_case(name) || hex(&v.id) == name)
            .collect();
        match matches.as_slice() {
            [vault] => Ok(vault.id),
            [] => Err(format!("there is no vault called {name}").into()),
            _ => Err(format!("there are several vaults called {name}").into()),
        }
    }

    /// Finds an item by its title or the start of its id.
    fn find(&self, name: &str) -> Result<(Hash, Id)> {
        let mut matches = Vec::new();
        for vault in self.client.vaults() {
            for (id, item) in self.client.items(&vault.id)? {
                if is_match(name, id, item) {
                    matches.push((vault.id, *id));
                }
            }
        }
        single(name, &matches)
    }

    fn find_deleted(&self, name: &str) -> Result<(Hash, Id)> {
        let mut matches = Vec::new();
        for vault in self.client.vaults() {
            for (id, item, _) in self.client.deleted_items(&vault.id)? {
                if is_match(name, id, item) {
                    matches.push((vault.id, *id));
                }
            }
        }
        single(name, &matches)
    }

    fn list(&self, search: Option<String>, vault: Option<String>) -> Result<()> {
        let search = search.unwrap_or_default().to_lowercase();
        let only = vault.map(|name| self.vault(Some(&name))).transpose()?;
        let mut rows = Vec::new();
        for vault in self.client.vaults() {
            if only.is_some_and(|id| id != vault.id) {
                continue;
            }
            for (id, item) in self.client.items(&vault.id)? {
                let title = item.text("title").unwrap_or_default().to_owned();
                let username = item.text("username").unwrap_or_default().to_owned();
                let urls = urls(item).join(" ");
                let text = format!("{title} {username} {urls}").to_lowercase();
                if text.contains(&search) {
                    rows.push((title, username, vault.name.clone(), hex(id)));
                }
            }
        }
        rows.sort();
        for (title, username, vault, id) in rows {
            let id: String = id.chars().take(8).collect();
            let row = format!("{id}  {title}  {username}  [{vault}]");
            out!("{}", printable(&row));
        }
        Ok(())
    }

    fn show(&self, name: &str, field: Option<&str>, reveal: bool) -> Result<()> {
        let (vault, id) = self.find(name)?;
        let item = self.client.item(&vault, &id)?;
        if let Some(field) = field {
            let text = item.text(field).ok_or("the item has no such field")?;
            if std::io::stdout().is_terminal() {
                out!("{}", printable_lines(text));
            } else {
                out!("{text}");
            }
            return Ok(());
        }
        for (name, value) in item.fields() {
            let (label, text, hidden) = describe(name, value);
            let text = if hidden && !reveal {
                "••••••••"
            } else {
                &text
            };
            out!("{}: {}", printable(&label), printable_lines(text));
        }
        Ok(())
    }

    fn code(&self, name: &str) -> Result<()> {
        let (vault, id) = self.find(name)?;
        let item = self.client.item(&vault, &id)?;
        let totp = Totp::parse(item.text("totp").ok_or("the item has no one-time codes")?)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let (code, remaining) = totp.code(now)?;
        out!("{code}");
        note!("valid for {remaining} seconds");
        Ok(())
    }

    fn create(&mut self, vault: &Hash, draft: &Draft) -> Result<()> {
        self.client.create_item(vault, |item| {
            draft
                .fields
                .iter()
                .try_for_each(|(name, value)| item.set(name, value.clone()))
        })?;
        Ok(())
    }

    fn import(&mut self, file: &PathBuf, vault: Option<&str>) -> Result<()> {
        let contents = Zeroizing::new(std::fs::read(file)?);
        let import = match vault_exchange::import(&contents) {
            Err(vault_exchange::Error::Encrypted) if contents.starts_with(b"age-") => {
                let password = self.prompt.secret("Password of the file")?;
                vault_exchange::import_encrypted(&contents, &password)?
            }
            other => other?,
        };
        let vault = self.vault(vault)?;
        for draft in &import.drafts {
            self.create(&vault, draft)?;
        }
        out!("Imported {} items.", import.drafts.len());
        if import.skipped > 0 {
            out!("Skipped {} unknown or empty entries.", import.skipped);
        }
        out!("The file still contains your passwords. Delete it if you do not need it.");
        Ok(())
    }

    fn export(&self, file: &PathBuf, plain: bool) -> Result<()> {
        let (items, left_out) = self.client.exportable_items()?;
        for vault in left_out {
            note!(
                "Without the vault {}, its organization does not allow exports.",
                printable(&vault)
            );
        }
        let items = items.into_iter();
        let contents = if plain {
            self.prompt
                .confirm("Anyone with this file can read all your passwords. Continue?")?;
            vault_exchange::export_plain(items)?
        } else {
            let password = self.prompt.new_secret("Password for the file")?;
            if password.chars().count() < MIN_FILE_PASSWORD {
                return Err(format!("use at least {MIN_FILE_PASSWORD} characters").into());
            }
            Zeroizing::new(vault_exchange::export_encrypted(items, &password)?)
        };
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut output = options.open(file)?;
        let result = output.write_all(&contents);
        if result.is_err() {
            // Nobody should mistake a part for the whole file.
            let _ = std::fs::remove_file(file);
        }
        Ok(result?)
    }

    fn vault_command(&mut self, command: VaultCommand) -> Result<()> {
        match command {
            VaultCommand::Create { name } => {
                self.client.create_vault(&name)?;
            }
            VaultCommand::Rename { vault, name } => {
                let vault = self.vault(Some(&vault))?;
                self.client.rename_vault(&vault, &name)?;
            }
            VaultCommand::Delete { vault } => {
                let id = self.vault(Some(&vault))?;
                self.prompt
                    .confirm(&format!("Delete {vault} for all its members?"))?;
                self.client.delete_vault(&id)?;
            }
            VaultCommand::Share { vault, email, role } => {
                let vault = self.vault(Some(&vault))?;
                self.client.share_vault(&vault, &email, role.into())?;
            }
            VaultCommand::Unshare { vault, email } => {
                let vault = self.vault(Some(&vault))?;
                let contacts = self.client.contacts();
                let contact = contacts
                    .iter()
                    .find(|c| c.person.email == email.trim().to_lowercase())
                    .ok_or(Error::NotFound)?;
                self.client.remove_member(&vault, &contact.person.user_id)?;
                out!("Removed. Change the passwords in this vault, they may have a copy.");
            }
        }
        Ok(())
    }

    /// Runs until it is stopped, or until no organization needs it anymore.
    fn confirm(&mut self) -> Result<()> {
        let mut shown = BTreeSet::new();
        loop {
            let result = self.confirm_once(&mut shown);
            if self.services().is_empty() {
                return Err(
                    "this account is not the confirmation service of an organization".into(),
                );
            }
            if let Err(error) = result {
                note!("error: {error}");
                std::thread::sleep(RETRY);
                continue;
            }
            // Ends early if something has changed.
            if self.client.watcher().wait().is_err() {
                std::thread::sleep(RETRY);
            }
        }
    }

    fn services(&self) -> Vec<Hash> {
        let organizations = self.client.organizations().into_iter();
        organizations
            .filter(|o| o.available && o.role == Some(OrgRole::Confirmer))
            .map(|o| o.id)
            .collect()
    }

    fn confirm_once(&mut self, shown: &mut BTreeSet<Hash>) -> Result<()> {
        self.sync(true)?;
        for id in self.services() {
            if !shown.contains(&id) {
                out!(
                    "Link for new members: {}",
                    self.client.open_invitation(&id)?
                );
                shown.insert(id);
            }
            for name in self.client.confirm_requests(&id)? {
                out!("Added {}", printable(&name));
            }
        }
        Ok(())
    }

    fn contact_command(&mut self, command: ContactCommand) -> Result<()> {
        match command {
            ContactCommand::List => {
                for contact in self.client.contacts() {
                    let person = contact.person;
                    out!(
                        "{}  {}",
                        printable(&person.email),
                        fingerprint(&person.fingerprint)
                    );
                }
            }
            ContactCommand::Add { email } => {
                let person = self.client.find_person(&email)?;
                out!("Their fingerprint: {}", fingerprint(&person.fingerprint));
                out!(
                    "Yours:             {}",
                    fingerprint(&self.client.fingerprint())
                );
                out!("Compare both in person or on a call. `vault status` shows them as well.");
                self.prompt.confirm("Are they the same on both sides?")?;
                self.client.add_contact(&person)?;
            }
        }
        Ok(())
    }
}

fn is_match(name: &str, id: &Id, item: &Item) -> bool {
    let title = item.text("title").unwrap_or_default();
    title.to_lowercase() == name.to_lowercase() || name.len() >= 8 && hex(id).starts_with(name)
}

fn single(name: &str, matches: &[(Hash, Id)]) -> Result<(Hash, Id)> {
    match matches {
        [item] => Ok(*item),
        [] => Err(format!("there is no item called {name}").into()),
        _ => Err(format!("several items are called {name}, use the id from `vault list`").into()),
    }
}

fn urls(item: &Item) -> Vec<String> {
    item.fields()
        .filter(|(name, _)| name.starts_with("url."))
        .filter_map(|(_, value)| match value.clone().fields().ok()? {
            [Value::Text(url), Value::Uint(_)] => Some(url),
            _ => None,
        })
        .collect()
}

/// Label, text and whether the value is secret.
fn describe(name: &str, value: &Value) -> (String, String, bool) {
    if name.starts_with("url.")
        && let Ok([Value::Text(url), _]) = value.clone().fields()
    {
        return ("url".into(), url, false);
    }
    if name.starts_with("custom.")
        && let Ok([Value::Text(label), Value::Text(text), Value::Uint(hidden)]) =
            value.clone().fields()
    {
        return (label, text, hidden == 1);
    }
    if let Some(tag) = name.strip_prefix("tag.") {
        return ("tag".into(), tag.into(), false);
    }
    const SECRET: &[&str] = &["password", "totp", "cc-number", "cc-csc", "private-key"];
    match value {
        Value::Text(text) => (name.into(), text.clone(), SECRET.contains(&name)),
        _ => (name.into(), "(not shown)".into(), false),
    }
}
