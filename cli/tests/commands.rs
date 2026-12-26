#![allow(clippy::unwrap_used)]

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use vault_client::RegistrationMode;
use vault_server::{App, Config, Database};

const PASSWORD: &str = "correct horse battery staple";

struct Vault<'a> {
    directory: &'a Path,
}

impl Vault<'_> {
    /// Returns whether the command succeeded, and its output.
    fn try_run(&self, arguments: &[&str], input: &[&str]) -> (bool, String) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_vault"))
            .arg("--stdin")
            .arg("--dir")
            .arg(self.directory)
            .args(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // The program may exit before it has read everything.
        let _ = writeln!(child.stdin.take().unwrap(), "{}", input.join("\n"));
        let output = child.wait_with_output().unwrap();
        let mut text = String::from_utf8(output.stdout).unwrap();
        if !output.status.success() {
            text += &String::from_utf8(output.stderr).unwrap();
        }
        (output.status.success(), text)
    }

    fn run(&self, arguments: &[&str], input: &[&str]) -> String {
        let input = [&[PASSWORD], input].concat();
        let (success, output) = self.try_run(arguments, &input);
        assert!(success, "{arguments:?}: {output}");
        output
    }
}

fn line<'a>(output: &'a str, start: &str) -> &'a str {
    let mut lines = output.lines();
    lines.find_map(|l| l.strip_prefix(start)).unwrap().trim()
}

#[test]
fn output_that_nobody_reads() {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let output = Command::new(env!("CARGO_BIN_EXE_vault"))
        .arg("generate")
        .stdout(writer)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stderr.is_empty(), "{output:?}");
}

#[test]
fn everyday_use() {
    let directory = tempfile::tempdir().unwrap();
    let config = Config {
        registration: RegistrationMode::Open,
        behind_proxy: false,
        storage_limit: 0,
        sso_issuers: Vec::new(),
        push_relay: None,
    };
    let database = Database::open(&directory.path().join("server.db")).unwrap();
    let app = App::new(database, config).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    runtime.spawn(vault_server::serve(app, listener));

    let first = Vault {
        directory: &directory.path().join("first"),
    };
    let account = ["--server", &url, "--email", "ada@example.org"];
    let (success, output) = first.try_run(&["list"], &[]);
    assert!(!success && output.contains("no account"), "{output}");

    let kit = first.run(&[&["register"], &account[..]].concat(), &["y"]);
    let secret_key = line(&kit, "Secret Key:");
    let recovery_key = line(&kit, "Recovery key:");

    first.run(
        &[
            "add",
            "Mail",
            "--username",
            "ada",
            "--url",
            "https://mail.example.org",
        ],
        &["hunter2"],
    );
    first.run(&["set", "mail", "totp"], &["GEZDGNBVGY3TQOJQ"]);
    let code = first.run(&["code", "Mail"], &[]);
    assert_eq!(code.trim().len(), 6, "{code}");
    let shown = first.run(&["show", "Mail"], &[]);
    assert!(shown.contains("username: ada") && !shown.contains("hunter2"));

    let second = Vault {
        directory: &directory.path().join("second"),
    };
    let sign_in = [&["sign-in"], &account[..]].concat();
    let (success, output) = second.try_run(&sign_in, &[secret_key, PASSWORD]);
    assert!(success, "{output}");
    let password = second.run(&["show", "mail", "--field", "password"], &[]);
    assert_eq!(password.trim(), "hunter2");
    assert!(second.run(&["status"], &[]).contains("this one"));

    second.run(&["delete", "Mail"], &[]);
    assert!(!first.run(&["list"], &[]).contains("Mail"));
    first.run(&["restore", "Mail"], &[]);
    assert!(second.run(&["list", "EXAMPLE"], &[]).contains("Mail"));

    let (success, output) = second.try_run(&["confirm", "run"], &[PASSWORD]);
    assert!(!success && output.contains("not the confirmation service"));

    let csv = directory.path().join("import.csv");
    std::fs::write(&csv, "name,password\nBank,x\nShop,y\n").unwrap();
    let csv = csv.to_str().unwrap();
    first.run(&["vault", "create", "Work"], &[]);
    first.run(&["import", csv, "--vault", "work"], &[]);
    let list = second.run(&["list", "--vault", "Work"], &[]);
    assert_eq!(list.lines().count(), 2, "{list}");

    let title = "a\u{1b}]0;x\u{7}\u{1b}[1A\u{202e}\u{9b}b";
    first.run(&["vault", "create", title], &[]);
    first.run(&["add", title, "--username", title], &["x"]);
    first.run(&["set", title, "notes"], &["\u{1b}[2J"]);
    for command in [&["list"][..], &["status"], &["show", title]] {
        let output = first.run(command, &[]);
        assert!(output.contains("\u{fffd}b"), "{output:?}");
        let mut characters = output.chars().filter(|c| *c != '\n');
        assert!(!characters.any(|c| c.is_control() || c == '\u{202e}'));
    }
    first.run(&["delete", title], &[]);

    let export = directory.path().join("export.age");
    let export = export.to_str().unwrap();
    let (success, _) = second.try_run(&["export", export], &[PASSWORD, "short"]);
    assert!(!success && !Path::new(export).exists());
    second.run(&["export", export], &["file password"]);
    let output = second.run(&["--offline", "import", export], &["file password"]);
    assert!(output.contains("Imported 3 items"), "{output}");

    let third = Vault {
        directory: &directory.path().join("third"),
    };
    let recover = [&["recover"], &account[..]].concat();
    let (success, output) = third.try_run(&recover, &[recovery_key, PASSWORD, "y"]);
    assert!(success, "{output}");
    assert!(third.run(&["list"], &[]).contains("Bank"));

    third.run(&["forget"], &["y"]);
    assert!(!third.try_run(&["list"], &[PASSWORD]).0);

    let fourth = Vault {
        directory: &directory.path().join("fourth"),
    };
    let account = ["--server", &url, "--email", "ben@example.org"];
    let register = [&["register"], &account[..]].concat();
    fourth.run(&register, &["y"]);
    assert!(!fourth.try_run(&["delete-account"], &[PASSWORD, "n"]).0);
    fourth.run(&["delete-account"], &["y"]);
    assert!(!fourth.try_run(&["list"], &[PASSWORD]).0);
    fourth.run(&register, &["y"]);
}
