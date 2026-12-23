use std::io::{self, BufRead, Write};

use zeroize::Zeroizing;

use crate::Result;

/// Asks the user, or reads one line of standard input per question.
pub struct Prompt {
    pub from_stdin: bool,
}

impl Prompt {
    fn line(&self) -> Result<Zeroizing<String>> {
        let mut line = Zeroizing::new(String::new());
        if io::stdin().lock().read_line(&mut line)? == 0 {
            return Err("unexpected end of input".into());
        }
        while line.ends_with(['\n', '\r']) {
            line.pop();
        }
        Ok(line)
    }

    pub fn secret(&self, question: &str) -> Result<Zeroizing<String>> {
        if self.from_stdin {
            return self.line();
        }
        Ok(Zeroizing::new(rpassword::prompt_password(format!(
            "{question}: "
        ))?))
    }

    pub fn new_secret(&self, question: &str) -> Result<Zeroizing<String>> {
        let first = self.secret(question)?;
        if !self.from_stdin && *self.secret("Repeat")? != *first {
            return Err("the inputs differ".into());
        }
        Ok(first)
    }

    pub fn confirm(&self, question: &str) -> Result<()> {
        eprint!("{question} [y/N] ");
        io::stderr().flush()?;
        if self.line()?.eq_ignore_ascii_case("y") {
            Ok(())
        } else {
            Err("cancelled".into())
        }
    }
}
