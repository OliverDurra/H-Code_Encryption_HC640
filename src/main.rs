use hc640::batch;
use hc640::epoch;
use hc640::format::{self, KdfParams, KeyKind, Plane, Secret, Style, SALT};
use hc640::pq;
use hc640::stream;
use hc640::suite::Suite;
use hc640::pairing;
use hc640::trust;
use std::io::{BufRead, Read, Write};
use std::process::exit;

const USAGE: &str = "\
HC640 — H-Code Encryption (EXPERIMENTAL, unreviewed; do not protect real data)

USAGE:
  hc640 keygen                          print a random 256-bit key (64 hex chars)
  hc640 pq-keygen NAME [--unprotected]  make a post-quantum key pair: NAME.pub (share) + NAME.sec (keep);
                                        NAME.sec is passphrase-protected unless --unprotected;
                                        --kems LIST makes an agile key: senders must use exactly
                                        these key exchanges, all combined (x25519, mlkem1024,
                                        frodo1344; 2+, one post-quantum), e.g. --kems x25519,frodo1344
                                        --sigs LIST picks its signatures, ALL of which must verify
                                        (ed25519, mldsa65, mldsa87, slhdsa256s; 2+, one post-quantum;
                                        default ed25519,mldsa65), e.g. --sigs ed25519,mldsa87
                                        --archive = --kems x25519,mlkem1024,frodo1344
                                          --sigs ed25519,mldsa87,slhdsa256s (~21.7 KB more per
                                          message, ~34 KB per signature; for long-term stored data)
  hc640 protect FILE.sec                passphrase-protect an existing unprotected key file in place
  hc640 fingerprint FILE.pub [--long]  show a key's glyph fingerprint + words to read aloud
                                        (--long: 12 glyphs, plus the full hex)
  hc640 phrase YOU.pub                  your challenge + countersign card (for when others verify you)
  hc640 verify THEM.pub [--answer WORDS] check someone's key by challenge and countersign, then trust it
  hc640 trusted                         list keys you have verified in person

FORWARD SECRECY (short-lived epoch keys, like Signal's signed prekeys):
  hc640 epoch new --identity YOU.sec [--days 7] > YOU.epoch   publish this; senders use --to YOU.epoch
  hc640 epoch list YOU.pub | hc640 epoch prune YOU.pub [--keep-days 7]
  hc640 epoch revoke --identity YOU.sec YOU.epoch > revoke.txt   withdraw one epoch key
  hc640 epoch revoke --identity YOU.sec --older > revoke.txt     withdraw every epoch key made before now
  hc640 epoch revoke --identity YOU.sec --whole-identity > revoke.txt   YOU.sec itself is compromised
        Send revoke.txt to the people who write to you. They run:
  hc640 epoch import-revocation revoke.txt
        Senders also refuse an epoch key OLDER than one they've already used for you (rollback).
        Epoch secrets are deleted --keep-days after they expire (also automatically on decrypt and
        epoch new). After that, messages sent to that epoch can't be read by anyone, even with YOU.sec.

PAIRING (hotel key cards: a fresh spoken challenge every time, with a duress answer):
  hc640 pair create NAME --to THEM.pub --identity YOU.sec [--valid-days N]   > invite.txt
  hc640 pair accept NAME --from THEM.pub --identity YOU.sec                  < invite.txt
  hc640 pair list | hc640 pair revoke NAME
  hc640 challenge NAME --identity YOU.sec     give a fresh 4-word challenge, check the answer
  hc640 respond NAME WORD WORD WORD WORD --identity YOU.sec
        type your KEY passphrase for the normal answer, or your DURESS passphrase for the
        duress answer. Both look identical; only the challenger's screen shows the difference.
  --duress-passphrase-file PATH   set the duress passphrase from a file (pair create/accept)
  hc640 encrypt <SECRET> [--sign YOU.sec] [--style text|ascii|html]
                                        [--suite cascade-v4|xchacha|cascade|hc640v4|hc640]   stdin -> stdout
  hc640 decrypt <SECRET> [--from THEM.pub] [--out FILE]         stdin -> stdout (or FILE)

BATCHES (many small messages, one key setup and one signature; one message per input line):
  hc640 batch encrypt <SECRET> [--sign YOU.sec] [--plane P] [--style ascii|text]   lines -> frames
  hc640 batch decrypt <SECRET> [--from THEM.pub] [--plane P]                        frames -> lines
                          Each message is authenticated on arrival. The CLOSE frame proves the batch
                          is complete and, if signed, who sent it. With --from, messages are held
                          until that signature verifies.

COLOR-CODED PLANES (key separation per traffic zone, not extra layers of encryption):
  --plane blue|red|yellow|purple|green
                          encrypt: seal for this plane; each plane gets its own key from the
                          same secret, and the plane is authenticated.
                          decrypt: REQUIRE this plane; a message for any other plane (or none)
                          is refused. Without --plane, any plane opens and is reported.

LARGE FILES:
  --style binary          encrypt as a chunked binary stream (64 KiB chunks, constant memory,
                          any size). decrypt detects streams automatically.
  --out FILE              (decrypt) write to FILE.tmp and rename only after everything verifies.
                          Without --out, stream output goes to stdout as chunks verify: if decrypt
                          exits non-zero, discard what it wrote.

CIPHER SUITE (encrypt; decrypt reads it from the message):
  --suite cascade-v4      XChaCha20-Poly1305 + HC640v4-Poly1305, independent keys (default)
  --suite xchacha         XChaCha20-Poly1305 only: standard algorithms, no home-grown cipher
  --suite cascade         XChaCha20-Poly1305 + XHC640-Poly1305 (HC640 v3 block cipher)
  --suite hc640v4         HC640v4-Poly1305 only (home-grown cipher alone; warns; for testing)
  --suite hc640           XHC640-Poly1305 only (home-grown cipher alone; warns; for testing)

KEY-FILE PASSPHRASE (for protected .sec files; otherwise you are prompted):
  --key-passphrase-file PATH   read it from a file (first line), for scripts

SIGNATURES (hybrid ML-DSA-65 + Ed25519):
  --sign YOU.sec          sign the message with your key (works with any SECRET)
  --from THEM.pub         require a valid signature from this sender, or fail

SECRET (pick one):
  --password              prompt for a password on the terminal (Argon2id, 64 MiB, 3 passes)
  --password-file PATH    read the password from a file (first line)
  --key HEX               raw 256-bit key (64 hex chars)
  --key-file PATH         raw key from a file
  --to PATH               (encrypt) post-quantum: encrypt to someone's .pub file;
                          repeat for several recipients (up to 64; use --sign with more than one)
  --identity PATH         (decrypt) post-quantum: decrypt with your .sec file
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

/// A --to argument: (path, identity fingerprint, key to encrypt to, epoch bundle if it was one).
type RecipientArg = (String, Option<[u8; 32]>, pq::PublicKey, Option<epoch::Bundle>);

enum Src {
    Key([u8; 32]),
    Recipient(pq::PublicKey),
    Recipients(Vec<pq::PublicKey>),
    EpochRecipient(epoch::Bundle),
    Identity(pq::SecretKey),
    Password(String),
    PromptPassword,
}

fn prompt(label: &str) -> String {
    rpassword::prompt_password(label).unwrap_or_else(|e| die(&format!("cannot read password from terminal: {e}")))
}

/// Write a secret key file readable only by the owner (on Unix).
fn write_secret_file(path: &str, contents: &str) {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(path).unwrap_or_else(|e| die(&format!("{path}: {e}")));
    f.write_all(contents.as_bytes()).unwrap_or_else(|e| die(&format!("{path}: {e}")));
}

fn first_line(path: &str) -> String {
    read_file(path).lines().next().unwrap_or("").to_string()
}

/// Passphrase for a key file: from --key-passphrase-file, else the terminal (twice when creating).
fn key_passphrase(pass_file: &Option<String>, label: &str, confirm: bool) -> String {
    let p = match pass_file {
        Some(f) => first_line(f),
        None => {
            let a = prompt(&format!("Passphrase for {label}: "));
            if confirm && a != prompt("Confirm passphrase: ") {
                die("passphrases do not match");
            }
            a
        }
    };
    if p.is_empty() {
        die("empty passphrase");
    }
    if confirm && p.chars().count() < 12 {
        eprintln!("hc640: warning: passphrase is under 12 characters; a long passphrase is much safer");
    }
    p
}

/// Loads a .sec file, asking for its passphrase if it is protected.
fn load_secret(path: &str, pass_file: &Option<String>) -> pq::SecretKey {
    let text = read_file(path);
    if pq::is_protected(&text) {
        let p = key_passphrase(pass_file, path, false);
        pq::SecretKey::from_protected_text(&text, p.as_bytes()).unwrap_or_else(|e| die(&format!("{path}: {e}")))
    } else {
        eprintln!("hc640: warning: {path} is NOT passphrase-protected; run `hc640 protect {path}`");
        pq::SecretKey::from_text(&text).unwrap_or_else(|e| die(&format!("{path}: {e}")))
    }
}

/// Replace a secret file atomically: write PATH.tmp (0600), fsync, rename over PATH.
fn replace_secret_file(path: &str, contents: &str) {
    let tmp = format!("{path}.tmp");
    let _ = std::fs::remove_file(&tmp);
    write_secret_file(&tmp, contents);
    std::fs::File::open(&tmp).and_then(|f| f.sync_all()).unwrap_or_else(|e| die(&format!("{tmp}: {e}")));
    std::fs::rename(&tmp, path).unwrap_or_else(|e| die(&format!("{path}: {e}")));
}

fn words_of(syms: &[hc640::glyph::Symbol]) -> String {
    hc640::words::word_line(syms)
}

fn store() -> std::path::PathBuf {
    trust::default_store().unwrap_or_else(|| die("set HOME or HC640_HOME to keep a trusted-keys list"))
}

/// Warns, when decrypting, that the data rested on a home-grown cipher alone.
fn warn_if_home_grown(suite: Suite) {
    if suite.home_grown_only() {
        eprintln!(
            "hc640: WARNING: this was encrypted with {}, a home-grown cipher ALONE. It has had no \
             independent review, and no standard cipher backs it up. Ask the sender to use the default \
             (cascade-v4) or --suite xchacha.",
            suite.name()
        );
    }
}

/// Where a sender keeps epochs it has used and revocations it has imported.
fn epoch_state() -> Option<epoch::SenderState> {
    trust::default_store().map(|s| epoch::SenderState::at(s.with_file_name("epoch-state")))
}

/// " [verified in person]" or a warning, for a fingerprint.
fn trust_note(fp: &[u8; 32]) -> &'static str {
    if epoch_state().is_some_and(|s| s.identity_revoked(fp)) {
        " [REVOKED by its owner: this key may be in someone else's hands]"
    } else if trust::default_store().is_some_and(|s| trust::is_compromised(&s, fp)) {
        " [COMPROMISED: a duress signal was received for this key]"
    } else if trust::default_store().is_some_and(|s| trust::is_trusted(&s, fp)) {
        " [verified in person]"
    } else {
        " [NOT verified in person: run `hc640 verify THEM.pub` on a call with them]"
    }
}

/// Opens a passphrase-protected .sec and returns it with the passphrase (pairing needs both).
fn unlock_protected(path: &str, pass_file: &Option<String>) -> (pq::SecretKey, String) {
    let text = read_file(path);
    if !pq::is_protected(&text) {
        die(&format!("pairing needs a passphrase-protected key; run `hc640 protect {path}` first"));
    }
    let p = key_passphrase(pass_file, path, false);
    let sk = pq::SecretKey::from_protected_text(&text, p.as_bytes()).unwrap_or_else(|e| die(&format!("{path}: {e}")));
    (sk, p)
}

fn duress_passphrase(file: &Option<String>, key_pass: &str) -> String {
    let d = match file {
        Some(f) => first_line(f),
        None => {
            eprintln!("Set a DURESS passphrase. Type it instead of your key passphrase at `hc640 respond` if you are");
            eprintln!("ever forced to answer: you'll get an answer that looks normal but tells the other side you're coerced.");
            let a = prompt("Duress passphrase: ");
            if a != prompt("Confirm duress passphrase: ") {
                die("duress passphrases do not match");
            }
            a
        }
    };
    if d.is_empty() {
        die("empty duress passphrase");
    }
    if d == key_pass {
        die("the duress passphrase must be different from your key passphrase");
    }
    d
}

fn pairs_dir() -> std::path::PathBuf {
    let d = store().parent().map(|p| p.join("pairs")).unwrap_or_else(|| die("no place to keep pairings"));
    std::fs::create_dir_all(&d).unwrap_or_else(|e| die(&format!("{}: {e}", d.display())));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
    }
    d
}

fn pair_path(name: &str) -> String {
    if !pairing::valid_name(name) {
        die("pairing names use letters, digits, '-' and '_' (max 64)");
    }
    pairs_dir().join(format!("{name}.pair")).to_string_lossy().into_owned()
}

fn parse_words(ws: &[String]) -> Vec<hc640::glyph::Symbol> {
    let all = ws.join(" ");
    let parts: Vec<&str> = all.split(|c: char| c.is_whitespace() || c == ',' || c == '·').filter(|s| !s.is_empty()).collect();
    if parts.len() != pairing::WORDS {
        die(&format!("expected {} words, got {}", pairing::WORDS, parts.len()));
    }
    parts
        .iter()
        .map(|w| hc640::glyph::Symbol(hc640::words::glyph_of(w).unwrap_or_else(|| die(&format!("'{w}' is not an HC640 word")))))
        .collect()
}

fn expiry_note(exp: u64) -> String {
    let now = pairing::now();
    if exp <= now {
        format!("EXPIRED {} day(s) ago", (now - exp) / 86400)
    } else {
        format!("valid for {} more day(s)", (exp - now).div_ceil(86400))
    }
}

fn home() -> std::path::PathBuf {
    store().parent().map(|p| p.to_path_buf()).unwrap_or_else(|| die("no HC640 home directory"))
}

/// For an identity: prune expired epoch secrets, then load the rest.
fn held_epochs(src: &Src, keep_days: u64) -> Vec<epoch::Held> {
    match src {
        Src::Identity(sk) => {
            let d = epoch::dir(&home(), &sk.public());
            let n = epoch::prune(&d, pairing::now(), keep_days * 86400);
            if n > 0 {
                eprintln!("hc640: deleted {n} expired epoch key(s) (forward secrecy)");
            }
            epoch::load_all(&d, sk)
        }
        _ => Vec::new(),
    }
}

fn keyring_secret<'a>(src: &'a Src, held: &'a [epoch::Held]) -> Secret<'a> {
    match src {
        Src::Identity(sk) => Secret::Keyring(sk, held),
        other => secret(other),
    }
}

/// Turns `--password` into an actual password by prompting (twice when encrypting).
fn resolve(src: Option<Src>, confirm: bool) -> Src {
    match src.unwrap_or_else(|| die("missing secret (--password, --key, --to, --identity, ...)")) {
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
        Src::Recipient(pk) => Secret::Recipient(pk),
        Src::Recipients(pks) => Secret::Recipients(pks),
        Src::EpochRecipient(b) => Secret::EpochRecipient(b),
        Src::Identity(sk) => Secret::Identity(sk),
        Src::PromptPassword => unreachable!("resolved before use"),
    }
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // `hc640 batch encrypt ...` -> internal command "batch-encrypt".
    if args.first().map(String::as_str) == Some("batch") {
        match args.get(1).map(String::as_str) {
            Some(s @ ("encrypt" | "decrypt")) => {
                let c = format!("batch-{s}");
                args.splice(0..2, [c]);
            }
            _ => die("usage: hc640 batch encrypt|decrypt <SECRET> ..."),
        }
    }
    let cmd = args.first().map(String::as_str).unwrap_or_else(|| {
        eprint!("{USAGE}");
        exit(2)
    });

    // Needed before key files are loaded, so read it first.
    let pass_file: Option<String> = args.windows(2).find(|w| w[0] == "--key-passphrase-file").map(|w| w[1].clone());
    let mut unprotected = false;
    let mut revoke_older = false;
    let mut revoke_identity = false;
    let mut kems: Option<Vec<hc640::kem::KemId>> = None;
    let mut sigs: Option<Vec<hc640::sig::SigId>> = None;
    let mut long = false;
    let mut answer: Option<String> = None;
    let mut src = None;
    let mut pos: Vec<String> = Vec::new();
    // (label, identity fingerprint, key to encrypt to, epoch bundle if any)
    let mut recipients: Vec<RecipientArg> = Vec::new();
    let mut keep_days: u64 = 7;
    let mut epoch_days: u64 = 7;
    let mut id_path: Option<String> = None;
    let mut valid_days: u64 = 30;
    let mut duress_file: Option<String> = None;
    let pairing_cmd = matches!(cmd, "pair" | "challenge" | "respond" | "epoch");
    let mut signer: Option<pq::SecretKey> = None;
    let mut from: Option<pq::PublicKey> = None;
    let mut style = Style::Text;
    let mut style_set = false;
    let mut binary = false;
    let mut out_path: Option<String> = None;
    let mut suite = hc640::suite::DEFAULT;
    let mut plane: Option<Plane> = None;
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        let mut val = || it.next().unwrap_or_else(|| die(&format!("{a} needs a value"))).clone();
        let new_src = match a.as_str() {
            "--key" => Some(Src::Key(parse_key(&val()))),
            "--key-file" => Some(Src::Key(parse_key(&read_file(&val())))),
            "--password" => Some(Src::PromptPassword),
            "--to" => {
                let p = val();
                let text = read_file(&p);
                if epoch::is_bundle(&text) {
                    let b = epoch::verify(&text, pairing::now()).unwrap_or_else(|e| die(&format!("{p}: {e}")));
                    match epoch_state() {
                        Some(st) => st.accept(&b).unwrap_or_else(|e| die(&format!("{p}: {e}"))),
                        None => eprintln!("hc640: warning: no HC640 home directory, so revocation and rollback checks are skipped"),
                    }
                    recipients.push((p.clone(), b.identity.fingerprint(), b.key.clone(), Some(b)));
                } else {
                    let k = pq::PublicKey::from_text(&text).unwrap_or_else(|e| die(&format!("{p}: {e}")));
                    if let (Some(st), Some(fp)) = (epoch_state(), k.fingerprint()) {
                        if st.identity_revoked(&fp) {
                            die(&format!("{p}: this key was REVOKED by its owner: do not use it"));
                        }
                    }
                    recipients.push((p.clone(), k.fingerprint(), k, None));
                }
                None
            }
            "--identity" if pairing_cmd => {
                id_path = Some(val());
                None
            }
            "--identity" => Some(Src::Identity(load_secret(&val(), &pass_file))),
            "--keep-days" => {
                keep_days = val().parse().ok().filter(|d| *d <= 3650).unwrap_or_else(|| die("--keep-days must be 0..3650"));
                None
            }
            "--days" => {
                epoch_days = val().parse().ok().filter(|d| (1..=365).contains(d)).unwrap_or_else(|| die("--days must be 1..365"));
                None
            }
            "--valid-days" => {
                valid_days = val().parse().ok().filter(|d| (1..=3650).contains(d)).unwrap_or_else(|| die("--valid-days must be 1..3650"));
                None
            }
            "--duress-passphrase-file" => {
                duress_file = Some(val());
                None
            }
            "--key-passphrase-file" => {
                val();
                None
            }
            "--older" => {
                revoke_older = true;
                None
            }
            "--whole-identity" => {
                revoke_identity = true;
                None
            }
            "--unprotected" => {
                unprotected = true;
                None
            }
            "--archive" => {
                kems = Some(vec![hc640::kem::KemId::X25519, hc640::kem::KemId::MlKem1024, hc640::kem::KemId::Frodo1344]);
                sigs = Some(pq::ARCHIVE_SIGS.to_vec());
                None
            }
            "--sigs" => {
                sigs = Some(hc640::sig::parse_set(&val()).unwrap_or_else(|e| die(&e)));
                None
            }
            "--kems" => {
                kems = Some(hc640::kem::parse_set(&val()).unwrap_or_else(|e| die(&e)));
                None
            }
            "--long" => {
                long = true;
                None
            }
            "--password-file" => {
                let s = read_file(&val());
                Some(Src::Password(s.lines().next().unwrap_or("").to_string()))
            }
            "--sign" => {
                signer = Some(load_secret(&val(), &pass_file));
                None
            }
            "--from" => {
                from = Some(pq::PublicKey::from_text(&read_file(&val())).unwrap_or_else(|e| die(&e)));
                None
            }
            "--plane" => {
                plane = Some(Plane::parse(&val()).unwrap_or_else(|e| die(&e)));
                None
            }
            "--suite" => {
                suite = match val().as_str() {
                    "cascade-v4" => Suite::CascadeV4,
                    "hc640v4" => Suite::V4,
                    "cascade" => Suite::Cascade,
                    "hc640" => Suite::Hc640,
                    "xchacha" => Suite::XChaCha,
                    s => die(&format!("unknown suite {s} (cascade-v4, xchacha, hc640v4, cascade or hc640)")),
                };
                if suite.home_grown_only() {
                    eprintln!(
                        "WARNING: suite {} uses a home-grown cipher ALONE. It has had no independent review, and no \
                         standard cipher backs it up. Use the default (cascade-v4) or --suite xchacha for real data.",
                        suite.name()
                    );
                }
                None
            }
            "--style" => {
                style_set = true;
                style = match val().as_str() {
                    "binary" => {
                        binary = true;
                        Style::Text
                    }
                    "text" => Style::Text,
                    "ascii" => Style::Ascii,
                    "html" => Style::Html,
                    s => die(&format!("unknown style {s}")),
                };
                None
            }
            "--out" => {
                out_path = Some(val());
                None
            }
            "--answer" => {
                answer = Some(val());
                None
            }
            _ if !a.starts_with("--") && (pairing_cmd || (matches!(cmd, "pq-keygen" | "fingerprint" | "protect" | "phrase" | "verify") && pos.is_empty())) => {
                pos.push(a.clone());
                None
            }
            _ => die(&format!("unknown argument {a}")),
        };
        if new_src.is_some() {
            if src.is_some() {
                die("give only one secret (--key, --key-file, --password, --password-file, --to, --identity)");
            }
            src = new_src;
        }
    }

    let mut recipient_ids: Vec<(String, Option<[u8; 32]>, Option<u64>)> = Vec::new();
    if !recipients.is_empty() {
        if src.is_some() {
            die("give only one secret (--key, --key-file, --password, --password-file, --to, --identity)");
        }
        // Drop duplicates (same identity), keeping the first.
        let mut seen = std::collections::HashSet::new();
        recipients.retain(|(p, fp, _, _)| {
            let new = seen.insert(*fp);
            if !new {
                eprintln!("hc640: note: {p} is a duplicate recipient; ignoring it");
            }
            new
        });
        if recipients.len() > format::MAX_RECIPIENTS {
            die(&format!("at most {} recipients", format::MAX_RECIPIENTS));
        }
        recipient_ids = recipients.iter().map(|(p, fp, _, b)| (p.clone(), *fp, b.as_ref().map(|b| b.not_after))).collect();
        src = Some(if recipients.len() == 1 {
            let (_, _, k, b) = recipients.pop().unwrap();
            match b {
                Some(b) => Src::EpochRecipient(b),
                None => Src::Recipient(k),
            }
        } else {
            Src::Recipients(recipients.into_iter().map(|(_, _, k, _)| k).collect())
        });
    }
    let name: Option<String> = pos.first().cloned();
    let mut out = std::io::stdout().lock();
    match cmd {
        "keygen" => {
            let k: [u8; 32] = random();
            writeln!(out, "{}", k.iter().map(|b| format!("{b:02x}")).collect::<String>()).unwrap();
        }
        "pq-keygen" => {
            let name = name.unwrap_or_else(|| die("usage: hc640 pq-keygen NAME"));
            let (pub_path, sec_path) = (format!("{name}.pub"), format!("{name}.sec"));
            for p in [&pub_path, &sec_path] {
                if std::path::Path::new(p).exists() {
                    die(&format!("{p} already exists; not overwriting"));
                }
            }
            let sk = if kems.is_none() && sigs.is_none() {
                pq::SecretKey::generate()
            } else {
                let k = kems.clone().unwrap_or_else(|| vec![hc640::kem::KemId::X25519, hc640::kem::KemId::MlKem1024]);
                let s = sigs.clone().unwrap_or_else(|| pq::DEFAULT_SIGS.to_vec());
                pq::SecretKey::generate_agile_signed(&k, &s).unwrap_or_else(|e| die(&e))
            };
            let text = if unprotected {
                eprintln!("hc640: warning: writing {sec_path} WITHOUT a passphrase (--unprotected)");
                sk.to_text()
            } else {
                let p = key_passphrase(&pass_file, &sec_path, true);
                sk.to_protected_text(p.as_bytes(), KdfParams::default()).unwrap_or_else(|e| die(&e))
            };
            write_secret_file(&sec_path, &text);
            std::fs::write(&pub_path, sk.public().to_text()).unwrap_or_else(|e| die(&format!("{pub_path}: {e}")));
            let agile = match (sk.kems(), sk.sigs()) {
                (Some(k), Some(s)) => format!("; agile key: {}, signed with {}", hc640::kem::set_name(k), hc640::sig::set_name(s)),
                _ => String::new(),
            };
            eprintln!("wrote {pub_path} (share this) and {sec_path} (keep private){agile}");
            eprintln!("fingerprint: {}", pq::fingerprint_glyphs(&sk.public().fingerprint().unwrap()));
        }
        "protect" => {
            let path = name.unwrap_or_else(|| die("usage: hc640 protect FILE.sec"));
            let text = read_file(&path);
            if pq::is_protected(&text) {
                die(&format!("{path} is already passphrase-protected"));
            }
            let sk = pq::SecretKey::from_text(&text).unwrap_or_else(|e| die(&format!("{path}: {e}")));
            let p = key_passphrase(&pass_file, &path, true);
            let protected = sk.to_protected_text(p.as_bytes(), KdfParams::default()).unwrap_or_else(|e| die(&e));
            // Check it opens before replacing the original.
            let back = pq::SecretKey::from_protected_text(&protected, p.as_bytes()).unwrap_or_else(|e| die(&e));
            if back.public().to_text() != sk.public().to_text() {
                die("internal error: protected key does not match; original left unchanged");
            }
            replace_secret_file(&path, &protected);
            eprintln!("{path} is now passphrase-protected (Argon2id + XChaCha20-Poly1305 + XHC640-Poly1305)");
        }
        "pair" => {
            let action = pos.first().map(String::as_str).unwrap_or("");
            let pname = pos.get(1).cloned();
            match action {
                "create" => {
                    let pname = pname.unwrap_or_else(|| die("usage: hc640 pair create NAME --to THEM.pub --identity YOU.sec"));
                    let path = pair_path(&pname);
                    let peer = match src {
                        Some(Src::Recipient(pk)) => pk,
                        Some(Src::EpochRecipient(_)) => die("pair with their long-term .pub, not an epoch key"),
                        _ => die("pair create needs --to THEM.pub"),
                    };
                    let (sk, kp) = unlock_protected(&id_path.unwrap_or_else(|| die("pair create needs --identity YOU.sec")), &pass_file);
                    let peer_fp = peer.fingerprint().unwrap_or_else(|| die("old-format key"));
                    if trust::default_store().is_some_and(|s| trust::is_compromised(&s, &peer_fp)) {
                        die("that key is flagged COMPROMISED (a duress signal was received); refusing to pair");
                    }
                    if !trust::default_store().is_some_and(|s| trust::is_trusted(&s, &peer_fp)) {
                        eprintln!("hc640: warning: pairing with a key{}", trust_note(&peer_fp));
                    }
                    let dp = duress_passphrase(&duress_file, &kp);
                    let me = sk.public().fingerprint().unwrap();
                    let inv = pairing::Invite::new(me, peer_fp, valid_days * 86400);
                    let rec = pairing::Record { pair_id: inv.pair_id, secret: inv.secret, created: inv.created, expires: inv.expires, me, peer: peer_fp };
                    let text = pairing::save(&pname, &rec, &sk.storage_key(b"HC640 pair store v1"), dp.as_bytes(), KdfParams::default()).unwrap_or_else(|e| die(&e));
                    let salt: [u8; SALT] = random();
                    let syms = format::seal_with(Suite::Cascade, Secret::Recipient(&peer), &random(), &salt, KdfParams::default(), &inv.to_bytes(), Some(&sk))
                        .unwrap_or_else(|e| die(&e));
                    if std::path::Path::new(&path).exists() {
                        eprintln!("hc640: replacing the previous pairing '{pname}'; the old card no longer works");
                    }
                    replace_secret_file(&path, &text);
                    out.write_all(format::render(&syms, style).as_bytes()).unwrap();
                    eprintln!("paired as '{pname}' ({}). Send the invitation above to them.", expiry_note(inv.expires));
                }
                "accept" => {
                    let pname = pname.unwrap_or_else(|| die("usage: hc640 pair accept NAME --from THEM.pub --identity YOU.sec < invite"));
                    let path = pair_path(&pname);
                    let from = from.unwrap_or_else(|| die("pair accept needs --from THEM.pub (the invitation must be signed by them)"));
                    let (sk, kp) = unlock_protected(&id_path.unwrap_or_else(|| die("pair accept needs --identity YOU.sec")), &pass_file);
                    let mut input = String::new();
                    std::io::stdin().read_to_string(&mut input).unwrap_or_else(|e| die(&e.to_string()));
                    let syms = format::parse(&input).unwrap_or_else(|e| die(&e));
                    let o = format::open_verified(Secret::Identity(&sk), &syms, Some(&from)).unwrap_or_else(|e| die(&e));
                    let inv = pairing::Invite::from_bytes(&o.plaintext).unwrap_or_else(|e| die(&e));
                    let me = sk.public().fingerprint().unwrap();
                    let from_fp = from.fingerprint().unwrap();
                    if inv.responder != me || inv.initiator != from_fp {
                        die("this invitation is not between these two keys");
                    }
                    let now = pairing::now();
                    if inv.expires <= now || inv.created > now + 600 {
                        die("this invitation has expired (or its clock is wrong)");
                    }
                    if !trust::default_store().is_some_and(|s| trust::is_trusted(&s, &from_fp)) {
                        eprintln!("hc640: warning: pairing with a key{}", trust_note(&from_fp));
                    }
                    let dp = duress_passphrase(&duress_file, &kp);
                    let rec = pairing::Record { pair_id: inv.pair_id, secret: inv.secret, created: inv.created, expires: inv.expires, me, peer: from_fp };
                    let text = pairing::save(&pname, &rec, &sk.storage_key(b"HC640 pair store v1"), dp.as_bytes(), KdfParams::default()).unwrap_or_else(|e| die(&e));
                    replace_secret_file(&path, &text);
                    eprintln!("paired as '{pname}' ({}).", expiry_note(inv.expires));
                }
                "list" => {
                    let mut names: Vec<String> = std::fs::read_dir(pairs_dir())
                        .map(|d| d.filter_map(|e| e.ok()?.file_name().into_string().ok()?.strip_suffix(".pair").map(String::from)).collect())
                        .unwrap_or_default();
                    names.sort();
                    if names.is_empty() {
                        writeln!(out, "no pairings").unwrap();
                    }
                    for n in names {
                        writeln!(out, "{n}").unwrap();
                    }
                }
                "revoke" => {
                    let pname = pname.unwrap_or_else(|| die("usage: hc640 pair revoke NAME"));
                    let path = pair_path(&pname);
                    std::fs::remove_file(&path).unwrap_or_else(|e| die(&format!("{path}: {e}")));
                    eprintln!("pairing '{pname}' revoked on this side. Ask them to revoke theirs too.");
                }
                _ => die("usage: hc640 pair create|accept|list|revoke ..."),
            }
        }
        "challenge" => {
            let pname = name.unwrap_or_else(|| die("usage: hc640 challenge NAME --identity YOU.sec"));
            let path = pair_path(&pname);
            let idp = id_path.unwrap_or_else(|| die("challenge needs --identity YOU.sec"));
            let sk = load_secret(&idp, &pass_file);
            let text = read_file(&path);
            let rec = pairing::open_normal(&pname, &text, &sk.storage_key(b"HC640 pair store v1")).unwrap_or_else(|e| die(&e));
            if Some(rec.me) != sk.public().fingerprint() {
                die("this pairing belongs to a different key (the card was coded for another guest)");
            }
            if rec.expires <= pairing::now() {
                die(&format!("pairing '{pname}' {}: pair again", expiry_note(rec.expires)));
            }
            let c = pairing::new_challenge();
            eprintln!("Pairing '{pname}' ({}).", expiry_note(rec.expires));
            eprintln!("1. Say to them:   \"{}\"", words_of(&c));
            eprintln!("2. They run: hc640 respond <name> {} --identity THEIR.sec", c.iter().map(|s| hc640::words::word(s.0)).collect::<Vec<_>>().join(" "));
            let heard = match answer {
                Some(a) => a,
                None => {
                    eprint!("3. Type the 4 words they answer: ");
                    let mut line = String::new();
                    std::io::stdin().read_line(&mut line).unwrap_or_else(|e| die(&e.to_string()));
                    line
                }
            };
            let heard = parse_words(&[heard]);
            match pairing::check(&rec, &c, &heard) {
                pairing::Verdict::Match => eprintln!("MATCH. The person answering holds the '{pname}' pairing."),
                pairing::Verdict::Duress => {
                    let st = store();
                    let _ = trust::mark_compromised(&st, &rec.peer, &format!("duress signal via pairing '{pname}'"));
                    eprintln!("!!! DURESS SIGNAL. They are telling you they are being COERCED. Act normal on the call.");
                    eprintln!("!!! Their key is now flagged COMPROMISED in {}; HC640 will refuse to encrypt to it.", st.display());
                    exit(3)
                }
                pairing::Verdict::NoMatch => {
                    eprintln!("NO MATCH. Do not trust this person: they don't hold the '{pname}' pairing.");
                    exit(1)
                }
            }
        }
        "respond" => {
            let pname = name.unwrap_or_else(|| die("usage: hc640 respond NAME WORD WORD WORD WORD --identity YOU.sec"));
            let path = pair_path(&pname);
            let challenge = parse_words(&pos[1..]);
            let idp = id_path.unwrap_or_else(|| die("respond needs --identity YOU.sec"));
            let sec_text = read_file(&idp);
            if !pq::is_protected(&sec_text) {
                die(&format!("pairing needs a passphrase-protected key; run `hc640 protect {idp}` first"));
            }
            let rec_text = read_file(&path);
            let p = key_passphrase(&pass_file, &idp, false);
            // Always run BOTH passphrase checks so normal and duress take the same time.
            let normal = pq::SecretKey::from_protected_text(&sec_text, p.as_bytes());
            let duress = pairing::open_duress(&pname, &rec_text, p.as_bytes());
            let expired = || die(&format!("pairing '{pname}' has expired: pair again"));
            let ans = match (normal, duress) {
                (Ok(sk), _) => {
                    let rec = pairing::open_normal(&pname, &rec_text, &sk.storage_key(b"HC640 pair store v1")).unwrap_or_else(|e| die(&e));
                    if Some(rec.me) != sk.public().fingerprint() {
                        die("this pairing belongs to a different key (the card was coded for another guest)");
                    }
                    if rec.expires <= pairing::now() {
                        expired();
                    }
                    pairing::normal_answer(&rec.secret, &rec.pair_id, &rec.me, &challenge)
                }
                (Err(_), Ok(d)) => {
                    if d.expires <= pairing::now() {
                        expired();
                    }
                    pairing::duress_answer(&d.key, &d.pair_id, &challenge)
                }
                (Err(_), Err(_)) => die(&format!("{idp}: wrong passphrase or corrupted key file")),
            };
            writeln!(out, "Answer: \"{}\"", words_of(&ans)).unwrap();
        }
        "epoch" => {
            let action = pos.first().map(String::as_str).unwrap_or("");
            match action {
                "new" => {
                    let idp = id_path.unwrap_or_else(|| die("usage: hc640 epoch new --identity YOU.sec [--days 7]"));
                    let sk = load_secret(&idp, &pass_file);
                    if !sk.can_sign() {
                        die("that key file has no signing keys; run pq-keygen again");
                    }
                    let d = epoch::dir(&home(), &sk.public());
                    let pruned = epoch::prune(&d, pairing::now(), keep_days * 86400);
                    let days = epoch_days;
                    let (bundle, stored, id, not_after) = epoch::create(&sk, pairing::now(), days * 86400).unwrap_or_else(|e| die(&e));
                    epoch::save(&d, &id, &stored).unwrap_or_else(|e| die(&e));
                    out.write_all(bundle.as_bytes()).unwrap();
                    eprintln!("new epoch key ({}); its secret is deleted {keep_days} day(s) after that.", expiry_note(not_after));
                    eprintln!("Publish the output; senders use --to on it. Make the next one before this expires.");
                    if pruned > 0 {
                        eprintln!("deleted {pruned} expired epoch key(s)");
                    }
                }
                "list" | "prune" => {
                    let path = pos.get(1).cloned().unwrap_or_else(|| die(&format!("usage: hc640 epoch {action} YOU.pub")));
                    let pk = pq::PublicKey::from_text(&read_file(&path)).unwrap_or_else(|e| die(&e));
                    let d = epoch::dir(&home(), &pk);
                    if action == "prune" {
                        let n = epoch::prune(&d, pairing::now(), keep_days * 86400);
                        eprintln!("deleted {n} expired epoch key(s)");
                    }
                    let l = epoch::list(&d);
                    if l.is_empty() {
                        writeln!(out, "no epoch keys held").unwrap();
                    }
                    for (id, until) in l {
                        writeln!(out, "{}  {}", id[..8].iter().map(|b| format!("{b:02x}")).collect::<String>(), expiry_note(until)).unwrap();
                    }
                }
                "revoke" => {
                    let idp = id_path.unwrap_or_else(|| die("usage: hc640 epoch revoke --identity YOU.sec (YOU.epoch | --older | --whole-identity)"));
                    let sk = load_secret(&idp, &pass_file);
                    let what = match (pos.get(1), revoke_older, revoke_identity) {
                        (Some(path), false, false) => {
                            let b = epoch::verify_signature(&read_file(path)).unwrap_or_else(|e| die(&format!("{path}: {e}")));
                            if b.identity.fingerprint() != sk.public().fingerprint() {
                                die(&format!("{path} is not one of your epoch keys"));
                            }
                            epoch::Revoke::Epoch(b.epoch_id)
                        }
                        (None, true, false) => epoch::Revoke::Before,
                        (None, false, true) => epoch::Revoke::Identity,
                        _ => die("give exactly one of: an epoch file, --older, --whole-identity"),
                    };
                    let text = epoch::revoke(&sk, what, pairing::now()).unwrap_or_else(|e| die(&e));
                    out.write_all(text.as_bytes()).unwrap();
                    eprintln!("Send this to everyone who writes to you; they run `hc640 epoch import-revocation` on it.");
                    match what {
                        epoch::Revoke::Before => eprintln!("Then make a new epoch key (hc640 epoch new) and publish it."),
                        epoch::Revoke::Identity => eprintln!("Then make a new identity (hc640 pq-keygen) and have people verify it again."),
                        epoch::Revoke::Epoch(_) => {}
                    }
                }
                "import-revocation" => {
                    let path = pos.get(1).cloned().unwrap_or_else(|| die("usage: hc640 epoch import-revocation revoke.txt"));
                    let r = epoch::verify_revocation(&read_file(&path)).unwrap_or_else(|e| die(&format!("{path}: {e}")));
                    let st = epoch_state().unwrap_or_else(|| die("set HOME or HC640_HOME to keep revocations"));
                    let fp = r.fingerprint();
                    st.import(&r).unwrap_or_else(|e| die(&e));
                    let what = match r.what {
                        epoch::Revoke::Epoch(id) => format!("epoch key {}", id[..8].iter().map(|b| format!("{b:02x}")).collect::<String>()),
                        epoch::Revoke::Before => format!("every epoch key made before Unix time {}", r.issued),
                        epoch::Revoke::Identity => "the whole identity, and every epoch key".into(),
                    };
                    eprintln!("revoked: {what} of {}{}", pq::fingerprint_glyphs(&fp), trust_note(&fp));
                }
                _ => die("usage: hc640 epoch new|list|prune|revoke|import-revocation ..."),
            }
        }
        "phrase" => {
            let path = name.unwrap_or_else(|| die("usage: hc640 phrase YOU.pub"));
            let pk = pq::PublicKey::from_text(&read_file(&path)).unwrap_or_else(|e| die(&e));
            let fp = pk.fingerprint().unwrap_or_else(|| die("old-format key; no fingerprint"));
            let p = trust::phrase(&fp);
            writeln!(out, "Your key: {}", hc640::words::glyph_line(&hc640::words::glyphs_of(&fp, 8))).unwrap();
            writeln!(out, "When someone verifies you, they will say:   \"{}\"", words_of(&p.challenge)).unwrap();
            writeln!(out, "You answer:                                 \"{}\"", words_of(&p.countersign)).unwrap();
            writeln!(out, "If they say anything else, STOP: the copy of your key they have is not yours.").unwrap();
        }
        "verify" => {
            let path = name.unwrap_or_else(|| die("usage: hc640 verify THEM.pub"));
            let pk = pq::PublicKey::from_text(&read_file(&path)).unwrap_or_else(|e| die(&e));
            let fp = pk.fingerprint().unwrap_or_else(|| die("old-format key; no fingerprint"));
            let p = trust::phrase(&fp);
            eprintln!("Verifying {path} by challenge and countersign. Do this on a live call or in person.");
            eprintln!("1. Say to them:   \"{}\"", words_of(&p.challenge));
            eprintln!("2. They answer with 4 words from their own `hc640 phrase`.");
            let heard = match answer {
                Some(a) => a,
                None => {
                    eprint!("3. Type the 4 words you heard: ");
                    let mut line = String::new();
                    std::io::stdin().read_line(&mut line).unwrap_or_else(|e| die(&e.to_string()));
                    line
                }
            };
            match trust::countersign_matches(&fp, &heard) {
                Ok(true) => {
                    let st = store();
                    trust::add_trusted(&st, &fp, &path).unwrap_or_else(|e| die(&e));
                    eprintln!("MATCH. {path} is verified and recorded in {}", st.display());
                }
                Ok(false) => {
                    eprintln!("NO MATCH. Do NOT trust {path}: the key you have is not the one they hold.");
                    eprintln!("Someone may have swapped it. Get their key again by another route.");
                    exit(1)
                }
                Err(e) => die(&format!("{e}; try again")),
            }
        }
        "trusted" => {
            let st = store();
            let l = trust::list(&st);
            if l.is_empty() {
                writeln!(out, "no keys verified yet ({})", st.display()).unwrap();
            }
            for (hexfp, label) in l {
                let mut fp = [0u8; 32];
                for (i, b) in fp.iter_mut().enumerate() {
                    *b = u8::from_str_radix(hexfp.get(2 * i..2 * i + 2).unwrap_or("00"), 16).unwrap_or(0);
                }
                let g = hc640::words::glyphs_of(&fp, 8);
                writeln!(out, "{}  {}  {}", hc640::words::glyph_line(&g), words_of(&g), label).unwrap();
            }
        }
        "fingerprint" => {
            let path = name.unwrap_or_else(|| die("usage: hc640 fingerprint FILE.pub"));
            let pk = pq::PublicKey::from_text(&read_file(&path)).unwrap_or_else(|e| die(&e));
            let fp = pk.fingerprint().unwrap_or_else(|| die("old-format key without signing keys; no fingerprint"));
            if long {
                let g = hc640::words::glyphs_of(&fp, 12);
                writeln!(out, "{}", hc640::words::glyph_line(&g)).unwrap();
                writeln!(out, "{}", hc640::words::word_line(&g)).unwrap();
                writeln!(out, "{}", pq::fingerprint_hex(&fp)).unwrap();
            } else {
                let g = hc640::words::glyphs_of(&fp, 8);
                writeln!(out, "{}", hc640::words::glyph_line(&g)).unwrap();
                writeln!(out, "{}", hc640::words::word_line(&g)).unwrap();
            }
            let kems = pk.kems().map_or("x25519 + mlkem1024".into(), hc640::kem::set_name);
            let sigs = pk.sigs().map_or("ed25519 + mldsa65".into(), hc640::sig::set_name);
            eprintln!("key exchange: {kems}; signatures: {sigs}");
        }
        "encrypt" | "batch-encrypt" => {
            let src = resolve(src, true);
            if let Src::Identity(_) = &src {
                die("encrypt with --to THEIR.pub; --identity is for decrypting");
            }
            if let Src::Password(p) = &src {
                if p.is_empty() {
                    die("empty password");
                }
                if p.chars().count() < 12 {
                    eprintln!("hc640: warning: password is under 12 characters; a long passphrase is much safer");
                }
            }
            let salt: [u8; SALT] = random();
            if from.is_some() {
                die("--from is for decrypting; to sign, use --sign YOU.sec");
            }
            let to = &recipient_ids;
            for (path, fp, epoch_until) in to {
                match epoch_until {
                    Some(t) => eprintln!("hc640: {path}: forward-secret epoch key ({})", expiry_note(*t)),
                    None => eprintln!("hc640: note: {path} is a long-term key: no forward secrecy (ask them for `hc640 epoch new`)"),
                }
                if let Some(fp) = *fp {
                    let who = pq::fingerprint_glyphs(&fp);
                    if trust::default_store().is_some_and(|s| trust::is_compromised(&s, &fp)) {
                        die(&format!("recipient {who} is flagged COMPROMISED (a duress signal was received); refusing to encrypt to it"));
                    }
                    if !trust::default_store().is_some_and(|s| trust::is_trusted(&s, &fp)) {
                        eprintln!("hc640: warning: recipient {who}{}", trust_note(&fp));
                    }
                }
            }
            let to: Vec<_> = to.iter().collect();
            if to.len() > 1 && signer.is_none() {
                eprintln!("hc640: warning: {} recipients and no --sign: any one of them could alter this message for the others", to.len());
            }
            if signer.as_ref().is_some_and(|k| !k.can_sign()) {
                die("that secret key file is an old format without signing keys; run pq-keygen again");
            }
            if cmd == "batch-encrypt" {
                if binary || matches!(style, Style::Html) {
                    die("batch frames are text lines: use --style ascii (default) or --style text");
                }
                let ascii = !style_set || matches!(style, Style::Ascii);
                let (mut w, open) = batch::Writer::open(secret(&src), &salt, KdfParams::default(), suite, plane.unwrap_or(Plane::None), signer.as_ref())
                    .unwrap_or_else(|e| die(&e));
                let mut o = std::io::BufWriter::new(&mut out);
                writeln!(o, "{}", batch::render_frame(&open, ascii)).unwrap();
                let mut n = 0u64;
                for line in std::io::stdin().lock().lines() {
                    let line = line.unwrap_or_else(|e| die(&e.to_string()));
                    let f = w.seal(line.as_bytes()).unwrap_or_else(|e| die(&e));
                    writeln!(o, "{}", batch::render_frame(&f, ascii)).unwrap();
                    o.flush().unwrap(); // one frame per message, out as soon as it is sealed
                    n += 1;
                }
                writeln!(o, "{}", batch::render_frame(&w.close().unwrap_or_else(|e| die(&e)), ascii)).unwrap();
                o.flush().unwrap();
                eprintln!("hc640: batch of {n} message(s), one key setup{}", if signer.is_some() { " and one signature" } else { "" });
            } else if binary {
                let stdin = std::io::stdin().lock();
                let w = std::io::BufWriter::with_capacity(1 << 20, &mut out);
                stream::encrypt(secret(&src), &salt, KdfParams::default(), suite, plane.unwrap_or(Plane::None), stream::DEFAULT_CHUNK_LOG2, signer.as_ref(), stdin, w)
                    .unwrap_or_else(|e| die(&e));
            } else {
                let mut input = Vec::new();
                std::io::stdin().read_to_end(&mut input).unwrap();
                let syms = format::seal_plane(suite, plane.unwrap_or(Plane::None), secret(&src), &random(), &salt, KdfParams::default(), &input, signer.as_ref())
                    .unwrap_or_else(|e| die(&e));
                out.write_all(format::render(&syms, style).as_bytes()).unwrap();
            }
        }
        "batch-decrypt" => {
            if signer.is_some() {
                die("--sign is for encrypting; to check the sender, use --from THEM.pub");
            }
            let src = resolve(src, false);
            if matches!(src, Src::Recipient(_) | Src::Recipients(_) | Src::EpochRecipient(_)) {
                die("decrypt with --identity YOUR.sec; --to is for encrypting");
            }
            let held = held_epochs(&src, keep_days);
            // With --from, nothing is released until the signed CLOSE verifies.
            let hold = from.is_some();
            let mut o = std::io::BufWriter::new(&mut out);
            let mut reader: Option<batch::Reader> = None;
            let mut pending: Vec<Vec<u8>> = Vec::new();
            let mut got = 0u64;
            for line in std::io::stdin().lock().lines() {
                let line = line.unwrap_or_else(|e| die(&e.to_string()));
                if line.trim().is_empty() {
                    continue;
                }
                let f = batch::parse_frame(&line).unwrap_or_else(|e| die(&e));
                if f.first() == Some(&b'O') {
                    if reader.is_some() {
                        die(&format!("a new batch started before the previous one closed ({got} message(s) unverified)"));
                    }
                    let r = batch::Reader::open(&f, keyring_secret(&src, &held), plane, from.as_ref()).unwrap_or_else(|e| die(&e));
                    warn_if_home_grown(r.suite());
                    if r.plane != Plane::None {
                        eprintln!("hc640: plane: {}", r.plane.name());
                    }
                    reader = Some(r);
                    got = 0;
                    continue;
                }
                let r = reader.as_mut().unwrap_or_else(|| die("batch frame before its OPEN frame"));
                match r.read(&f, from.as_ref()).unwrap_or_else(|e| die(&e)) {
                    batch::Event::Message { data, .. } => {
                        got += 1;
                        if hold {
                            pending.push(data);
                        } else {
                            o.write_all(&data).unwrap();
                            o.write_all(b"\n").unwrap();
                            o.flush().unwrap();
                        }
                    }
                    batch::Event::Closed { count, signer: fp, verified } => {
                        for m in pending.drain(..) {
                            o.write_all(&m).unwrap();
                            o.write_all(b"\n").unwrap();
                        }
                        o.flush().unwrap();
                        match (fp, verified) {
                            (Some(fp), true) => eprintln!("hc640: batch complete: {count} message(s), good signature from {}{}", pq::fingerprint_glyphs(&fp), trust_note(&fp)),
                            (Some(fp), false) => eprintln!("hc640: batch complete: {count} message(s), signed by {} but NOT verified (pass --from THEM.pub)", pq::fingerprint_glyphs(&fp)),
                            (None, _) => eprintln!("hc640: batch complete: {count} message(s), unsigned"),
                        }
                        reader = None;
                    }
                }
            }
            if reader.is_some() {
                die(&format!("batch NOT closed (CLOSE frame missing): {got} message(s) {}", if hold { "withheld" } else { "were output but are unverified; treat them as untrusted" }));
            }
        }
        "decrypt" => {
            if signer.is_some() {
                die("--sign is for encrypting; to check the sender, use --from THEM.pub");
            }
            let gave = match &src {
                Some(Src::Password(_) | Src::PromptPassword) => KeyKind::Password,
                Some(Src::Key(_)) => KeyKind::Key,
                Some(Src::Identity(_)) => KeyKind::PublicKey,
                Some(Src::Recipient(_) | Src::Recipients(_) | Src::EpochRecipient(_)) => die("decrypt with --identity YOUR.sec; --to is for encrypting"),
                None => die("missing secret (--password, --key, --identity, ...)"),
            };
            let mismatch = |k: KeyKind| match k {
                KeyKind::Password => die("this message was encrypted with a password; use --password"),
                KeyKind::Key => die("this message was encrypted with a key; use --key or --key-file"),
                KeyKind::PublicKey => die("this message was encrypted to a public key; use --identity"),
            };
            let mut stdin = std::io::stdin().lock();
            // Peek at the start to tell a binary stream from a text message.
            let mut head = vec![0u8; stream::MAGIC.len() + 2];
            let mut got = 0;
            while got < head.len() {
                match stdin.read(&mut head[got..]) {
                    Ok(0) => break,
                    Ok(n) => got += n,
                    Err(e) => die(&e.to_string()),
                }
            }
            head.truncate(got);
            // Output goes to FILE.tmp and is renamed only on success, or straight to stdout.
            let tmp = out_path.as_ref().map(|p| format!("{p}.tmp"));
            let fail = |e: String| -> ! {
                if let Some(t) = &tmp {
                    let _ = std::fs::remove_file(t);
                }
                die(&e)
            };
            let mut sink: Box<dyn Write> = match &tmp {
                Some(t) => {
                    let _ = std::fs::remove_file(t);
                    let mut o = std::fs::OpenOptions::new();
                    o.write(true).create_new(true);
                    #[cfg(unix)]
                    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
                    Box::new(std::io::BufWriter::new(o.open(t).unwrap_or_else(|e| die(&format!("{t}: {e}")))))
                }
                None => Box::new(std::io::BufWriter::with_capacity(1 << 20, &mut out)),
            };
            let (signer_fp, verified, got_plane, got_suite) = if stream::is_stream(&head) {
                let k = head.get(stream::MAGIC.len() + 1).and_then(|b| format::kind_of_kdf_byte(*b));
                if let Some(k) = k {
                    if k != gave {
                        mismatch(k);
                    }
                }
                let src = resolve(src, false);
                let held = held_epochs(&src, keep_days);
                let input = std::io::Cursor::new(head).chain(stdin);
                let info = stream::decrypt(keyring_secret(&src, &held), from.as_ref(), plane, input, &mut sink).unwrap_or_else(|e| fail(e));
                (info.signer, info.verified, info.plane, info.suite)
            } else {
                let mut input = head;
                stdin.read_to_end(&mut input).unwrap_or_else(|e| fail(e.to_string()));
                let text = String::from_utf8(input).unwrap_or_else(|_| fail("input is not UTF-8 text or an HC640 stream".into()));
                let syms = format::parse(&text).unwrap_or_else(|e| fail(e));
                match format::key_kind(&syms) {
                    Ok(k) if k == gave => {}
                    Ok(k) => mismatch(k),
                    Err(e) => fail(e),
                }
                let src = resolve(src, false);
                let held = held_epochs(&src, keep_days);
                let o = format::open_plane(keyring_secret(&src, &held), &syms, from.as_ref(), plane).unwrap_or_else(|e| fail(e));
                sink.write_all(&o.plaintext).unwrap_or_else(|e| fail(e.to_string()));
                (o.signer, o.verified, o.plane, o.suite)
            };
            sink.flush().unwrap_or_else(|e| fail(e.to_string()));
            drop(sink);
            if let (Some(t), Some(p)) = (&tmp, &out_path) {
                std::fs::rename(t, p).unwrap_or_else(|e| fail(format!("{p}: {e}")));
            }
            warn_if_home_grown(got_suite);
            if got_plane != Plane::None {
                eprintln!("hc640: plane: {}", got_plane.name());
            }
            match (signer_fp, verified) {
                (Some(fp), true) => eprintln!("hc640: good signature from {}{}", pq::fingerprint_glyphs(&fp), trust_note(&fp)),
                (Some(fp), false) => eprintln!(
                    "hc640: WARNING: signed by {} but NOT verified (pass --from THEM.pub to check)",
                    pq::fingerprint_glyphs(&fp)
                ),
                (None, _) => {}
            }
        }
        _ => {
            eprint!("{USAGE}");
            exit(2)
        }
    }
}
