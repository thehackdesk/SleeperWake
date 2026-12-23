//! sleeperwake-verify — fast ledger verifier for SleeperWake.
//!
//! Reads a JSONL provenance ledger, extracts the string fields
//! `id` / `ts` / `source` / `text` / `prev` / `hash` from each line with a
//! small hand-written parser, and recomputes the SHA-256 hash chain exactly
//! as the Python implementation does:
//!
//!   canonical = json.dumps({id, ts, source, text, prev},
//!                          sort_keys=True, ensure_ascii=False,
//!                          separators=(",", ":"))
//!   hash      = sha256(canonical.encode("utf-8")).hexdigest()
//!   genesis prev = "0" * 64, each entry's prev = previous entry's hash
//!
//! Sorted keys give the field order: id, prev, source, text, ts.
//! No external crates; SHA-256 is implemented below from FIPS 180-4.
//!
//! Usage: sleeperwake-verify <ledger.jsonl>
//! Exit:  0 = intact, 2 = chain break / tampered, 1 = usage or I/O error.

use std::env;
use std::fs;
use std::process::ExitCode;

const GENESIS: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Default)]
struct Entry {
    id: String,
    ts: String,
    source: String,
    text: String,
    prev: String,
    hash: String,
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 || args[1] == "-h" || args[1] == "--help" {
        eprintln!("usage: sleeperwake-verify <ledger.jsonl>");
        return if args.len() == 2 {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        };
    }
    let raw = match fs::read_to_string(&args[1]) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("sleeperwake-verify: cannot read {}: {e}", args[1]);
            return ExitCode::from(1);
        }
    };

    let mut prev = GENESIS.to_string();
    let mut count: usize = 0;
    for (lineno, line) in raw.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let entry = match parse_entry(line) {
            Some(e) => e,
            None => {
                println!(
                    "chain break at line {}: unparseable ledger entry",
                    lineno + 1
                );
                return ExitCode::from(2);
            }
        };
        count += 1;
        if entry.prev != prev {
            println!(
                "chain break at {}: prev does not match previous hash (insert/delete/reorder?)",
                entry.id
            );
            return ExitCode::from(2);
        }
        if entry.hash != entry_hash(&entry) {
            println!("tampered memory {}: content hash mismatch", entry.id);
            return ExitCode::from(2);
        }
        prev = entry.hash;
    }
    let head: String = prev.chars().take(12).collect();
    println!("ledger intact: {count} memories, head {head}\u{2026}");
    ExitCode::SUCCESS
}

/// Canonical JSON identical to Python:
/// `json.dumps(core, sort_keys=True, ensure_ascii=False, separators=(",", ":"))`
/// over {id, ts, source, text, prev} -> sorted order id, prev, source, text, ts.
fn canonical(e: &Entry) -> String {
    let mut s = String::with_capacity(e.text.len() + 160);
    s.push_str("{\"id\":");
    push_json_string(&mut s, &e.id);
    s.push_str(",\"prev\":");
    push_json_string(&mut s, &e.prev);
    s.push_str(",\"source\":");
    push_json_string(&mut s, &e.source);
    s.push_str(",\"text\":");
    push_json_string(&mut s, &e.text);
    s.push_str(",\"ts\":");
    push_json_string(&mut s, &e.ts);
    s.push('}');
    s
}

/// Escape exactly like Python's json encoder with ensure_ascii=False:
/// `"` and `\` backslash-escaped, \n \r \t \b \f short forms, other
/// control chars < 0x20 as \u00xx, everything else raw UTF-8.
fn push_json_string(out: &mut String, value: &str) {
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn entry_hash(e: &Entry) -> String {
    to_hex(&sha256(canonical(e).as_bytes()))
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

// ---------------------------------------------------------------------------
// Minimal JSON object parser: extracts top-level string fields, skips any
// other values (numbers, booleans, null, nested objects/arrays). Handles
// all JSON string escapes including \uXXXX surrogate pairs.
// ---------------------------------------------------------------------------

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Parser {
            bytes: s.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, b: u8) -> Option<()> {
        self.skip_ws();
        if self.peek() == Some(b) {
            self.pos += 1;
            Some(())
        } else {
            None
        }
    }

    fn parse_string(&mut self) -> Option<String> {
        self.skip_ws();
        if self.peek() != Some(b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let b = self.peek()?;
            match b {
                b'"' => {
                    self.pos += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek()?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let cp = self.parse_hex4()?;
                            if (0xD800..0xDC00).contains(&cp) {
                                // High surrogate: expect \uDC00-\uDFFF next.
                                if self.peek() == Some(b'\\')
                                    && self.bytes.get(self.pos + 1) == Some(&b'u')
                                {
                                    self.pos += 2;
                                    let lo = self.parse_hex4()?;
                                    if (0xDC00..0xE000).contains(&lo) {
                                        let c = 0x10000
                                            + ((cp - 0xD800) << 10)
                                            + (lo - 0xDC00);
                                        out.push(char::from_u32(c)?);
                                    } else {
                                        return None;
                                    }
                                } else {
                                    return None;
                                }
                            } else {
                                out.push(char::from_u32(cp)?);
                            }
                        }
                        _ => return None,
                    }
                }
                _ => {
                    // Copy one UTF-8 char verbatim (input is a &str).
                    let rest = std::str::from_utf8(&self.bytes[self.pos..]).ok()?;
                    let c = rest.chars().next()?;
                    out.push(c);
                    self.pos += c.len_utf8();
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Option<u32> {
        let mut v: u32 = 0;
        for _ in 0..4 {
            let b = self.peek()?;
            self.pos += 1;
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u32,
                b'a'..=b'f' => (b - b'a' + 10) as u32,
                b'A'..=b'F' => (b - b'A' + 10) as u32,
                _ => return None,
            };
            v = (v << 4) | d;
        }
        Some(v)
    }

    /// Skip any JSON value.
    fn skip_value(&mut self) -> Option<()> {
        self.skip_ws();
        match self.peek()? {
            b'"' => {
                self.parse_string()?;
            }
            b'{' => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Some(());
                }
                loop {
                    self.parse_string()?;
                    self.expect(b':')?;
                    self.skip_value()?;
                    self.skip_ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Some(());
                }
                loop {
                    self.skip_value()?;
                    self.skip_ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            _ => {
                // number / true / false / null: consume to a delimiter.
                let start = self.pos;
                while matches!(self.peek(), Some(b) if !matches!(b, b',' | b'}' | b']' | b' ' | b'\t' | b'\n' | b'\r'))
                {
                    self.pos += 1;
                }
                if self.pos == start {
                    return None;
                }
            }
        }
        Some(())
    }
}

fn parse_entry(line: &str) -> Option<Entry> {
    let mut p = Parser::new(line);
    let mut e = Entry::default();
    p.expect(b'{')?;
    p.skip_ws();
    if p.peek() == Some(b'}') {
        return Some(e);
    }
    loop {
        let key = p.parse_string()?;
        p.expect(b':')?;
        p.skip_ws();
        if p.peek() == Some(b'"') {
            let value = p.parse_string()?;
            match key.as_str() {
                "id" => e.id = value,
                "ts" => e.ts = value,
                "source" => e.source = value,
                "text" => e.text = value,
                "prev" => e.prev = value,
                "hash" => e.hash = value,
                _ => {}
            }
        } else {
            p.skip_value()?;
        }
        p.skip_ws();
        match p.peek()? {
            b',' => p.pos += 1,
            b'}' => return Some(e),
            _ => return None,
        }
    }
}

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4), pure Rust, no external crates.
// ---------------------------------------------------------------------------

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
        0x1f83d9ab, 0x5be0cd19,
    ];

    // Padding: append 0x80, zeros, then 64-bit big-endian bit length.
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vectors() {
        // FIPS 180-4 / NIST examples.
        assert_eq!(
            to_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            to_hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn canonical_sorted_keys() {
        let e = Entry {
            id: "m0001".into(),
            ts: "2026-03-01".into(),
            source: "user".into(),
            text: "hi \"there\"\n".into(),
            prev: GENESIS.into(),
            hash: String::new(),
        };
        assert_eq!(
            canonical(&e),
            "{\"id\":\"m0001\",\"prev\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"source\":\"user\",\"text\":\"hi \\\"there\\\"\\n\",\"ts\":\"2026-03-01\"}"
        );
    }

    #[test]
    fn parse_escapes_and_extra_fields() {
        let line = r#"{"id":"m1","ts":"2026-01-01","source":"web","text":"aé😀\n\"q\"","prev":"00","hash":"ff","trust":10,"alg":"sha256-chain-v1","meta":{"x":[1,true,null]}}"#;
        let e = parse_entry(line).expect("parse");
        assert_eq!(e.id, "m1");
        assert_eq!(e.text, "a\u{e9}\u{1f600}\n\"q\"");
        assert_eq!(e.hash, "ff");
    }
}
