use hc640::format::{self, KdfParams, Secret, Style, SALT};
use std::io::{Read, Write};
use std::process::exit;

const USAGE: &str = "\
HC640 — H-Code Encryption (EXPERIMENTAL, unreviewed; do not protect real data)

USAGE:
  hc640 keygen                          print a random 256-bit key (64 hex chars)
  hc640 encrypt <SECRET> [--style text|html]          stdin -> stdout
  hc640 decrypt <SECRET>                              stdin -> stdout

SECRET (pick one):
  --password              prompt for a password on the terminal (Argon2id, 64 MiB, 3 passes)
  --password-file PATH    read the password from a file (first line)
  --key HEX               raw 256-bit key (64 hex chars)
  --key-file PATH         raw key from a file
";

fn die(msg: &str) -> ! {
    eprintln!("hc640: {msg}");
    exit(1)
}

fn parse_key(hex: &str) -> [u8; 32] {
    let hex = hex.trim();
    if hex.len() != 64 || !hex.is_ascii() {
        die("key must be 64 hex characters (256 bits)");
    }
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap_or_else(|_| die("key is not valid hex"));
    }
    k
}

fn read_file(p: &str) -> String {
    std::fs::read_to_string(p).unwrap_or_else(|e| die(&format!("{p}: {e}")))
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).unwrap_or_else(|e| die(&e.to_string()));
    b
}

enum Src {
    Key([u8; 32]),
    Password(String),
    PromptPassword,
}

fn prompt(label: &str) -> String {
    rpassword::prompt_password(label).unwrap_or_else(|e| die(&format!("cannot read password from terminal: {e}")))
}

/// Turns `--password` into an actual password by prompting (twice when encrypting).
fn resolve(src: Option<Src>, confirm: bool) -> Src {
    match src.unwrap_or_else(|| die("missing secret (--password, --key, ...)")) {
        Src::PromptPassword => {
            let a = prompt("Password: ");
            if confirm && a != prompt("Confirm password: ") {
                die("passwords do not match");
            }
            Src::Password(a)
        }
        s => s,
    }
}

fn secret(src: &Src) -> Secret<'_> {
    match src {
        Src::Key(k) => Secret::Key(k),
        Src::Password(p) => Secret::Password(p.as_bytes()),
        Src::PromptPassword => unreachable!("resolved before use"),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or_else(|| {
        eprint!("{USAGE}");
        exit(2)
    });

    let mut src = None;
    let mut style = Style::Text;
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        let mut val = || it.next().unwrap_or_else(|| die(&format!("{a} needs a value"))).clone();
        let new_src = match a.as_str() {
            "--key" => Some(Src::Key(parse_key(&val()))),
            "--key-file" => Some(Src::Key(parse_key(&read_file(&val())))),
            "--password" => Some(Src::PromptPassword),
            "--password-file" => {
                let s = read_file(&val());
                Some(Src::Password(s.lines().next().unwrap_or("").to_string()))
            }
            "--style" => {
                style = match val().as_str() {
                    "text" => Style::Text,
                    "html" => Style::Html,
                    s => die(&format!("unknown style {s}")),
                };
                None
            }
            _ => die(&format!("unknown argument {a}")),
        };
        if new_src.is_some() {
            if src.is_some() {
                die("give only one of --key, --key-file, --password, --password-file");
            }
            src = new_src;
        }
    }

    let mut out = std::io::stdout().lock();
    match cmd {
        "keygen" => {
            let k: [u8; 32] = random();
            writeln!(out, "{}", k.iter().map(|b| format!("{b:02x}")).collect::<String>()).unwrap();
        }
        "encrypt" => {
            let src = resolve(src, true);
            if let Src::Password(p) = &src {
                if p.is_empty() {
                    die("empty password");
                }
                if p.chars().count() < 12 {
                    eprintln!("hc640: warning: password is under 12 characters; a long passphrase is much safer");
                }
            }
            let mut input = Vec::new();
            std::io::stdin().read_to_end(&mut input).unwrap();
            let salt: [u8; SALT] = random();
            let syms = format::seal(secret(&src), &random(), &salt, KdfParams::default(), &input)
                .unwrap_or_else(|e| die(&e));
            out.write_all(format::render(&syms, style).as_bytes()).unwrap();
        }
        "decrypt" => {
            let mut input = Vec::new();
            std::io::stdin().read_to_end(&mut input).unwrap();
            let text = String::from_utf8(input).unwrap_or_else(|_| die("input is not UTF-8"));
            let syms = format::parse(&text).unwrap_or_else(|e| die(&e));
            // Catch key/password mismatch before prompting for anything.
            let gave_password = matches!(src, Some(Src::Password(_) | Src::PromptPassword));
            match format::needs_password(&syms) {
                Ok(true) if !gave_password => die("this message was encrypted with a password; use --password"),
                Ok(false) if gave_password => die("this message was encrypted with a key; use --key or --key-file"),
                Err(e) => die(&e),
                _ => {}
            }
            let src = resolve(src, false);
            let pt = format::open(secret(&src), &syms).unwrap_or_else(|e| die(&e));
            out.write_all(&pt).unwrap();
        }
        _ => {
            eprint!("{USAGE}");
            exit(2)
        }
    }
}
