use hc640::format::{self, Style};
use std::io::{Read, Write};
use std::process::exit;

const USAGE: &str = "\
HC640 — H-Code Encryption (EXPERIMENTAL, unreviewed; do not protect real data)

USAGE:
  hc640 keygen                                   print a random 256-bit key (64 hex chars)
  hc640 encrypt (--key HEX | --key-file PATH) [--style text|ansi|html]   stdin -> stdout
  hc640 decrypt (--key HEX | --key-file PATH)                             stdin -> stdout
";

fn die(msg: &str) -> ! {
    eprintln!("hc640: {msg}");
    exit(1)
}

fn parse_key(hex: &str) -> [u8; 32] {
    let hex = hex.trim();
    if hex.len() != 64 {
        die("key must be 64 hex characters (256 bits)");
    }
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap_or_else(|_| die("key is not valid hex"));
    }
    k
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or_else(|| {
        eprint!("{USAGE}");
        exit(2)
    });

    let mut key = None;
    let mut style = Style::Text;
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        let mut val = || it.next().unwrap_or_else(|| die(&format!("{a} needs a value"))).clone();
        match a.as_str() {
            "--key" => key = Some(parse_key(&val())),
            "--key-file" => {
                let p = val();
                let s = std::fs::read_to_string(&p).unwrap_or_else(|e| die(&format!("{p}: {e}")));
                key = Some(parse_key(&s));
            }
            "--style" => {
                style = match val().as_str() {
                    "text" => Style::Text,
                    "ansi" => Style::Ansi,
                    "html" => Style::Html,
                    s => die(&format!("unknown style {s}")),
                }
            }
            _ => die(&format!("unknown argument {a}")),
        }
    }

    let mut input = Vec::new();
    let mut out = std::io::stdout().lock();
    match cmd {
        "keygen" => {
            let mut k = [0u8; 32];
            getrandom::getrandom(&mut k).unwrap_or_else(|e| die(&e.to_string()));
            writeln!(out, "{}", k.iter().map(|b| format!("{b:02x}")).collect::<String>()).unwrap();
        }
        "encrypt" => {
            let key = key.unwrap_or_else(|| die("missing --key or --key-file"));
            std::io::stdin().read_to_end(&mut input).unwrap();
            let mut nonce = [0u8; 12];
            getrandom::getrandom(&mut nonce).unwrap_or_else(|e| die(&e.to_string()));
            let syms = format::seal(&key, &nonce, &input);
            out.write_all(format::render(&syms, style).as_bytes()).unwrap();
        }
        "decrypt" => {
            let key = key.unwrap_or_else(|| die("missing --key or --key-file"));
            std::io::stdin().read_to_end(&mut input).unwrap();
            let text = String::from_utf8(input).unwrap_or_else(|_| die("input is not UTF-8"));
            let syms = format::parse(&text).unwrap_or_else(|e| die(&e));
            let pt = format::open(&key, &syms).unwrap_or_else(|e| die(&e));
            out.write_all(&pt).unwrap();
        }
        _ => {
            eprint!("{USAGE}");
            exit(2)
        }
    }
}
