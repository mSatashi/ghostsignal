//! Covert-channel codecs.
//!
//! Each codec turns a byte string into a carrier and back. The carriers are
//! intentionally diverse — DNS query names, inter-packet timing, trailing
//! whitespace, letter case and HTTP headers — so the toolkit doubles as a
//! catalogue of *how* data can exfiltrate when the payload is obvious.
//!
//! Research/educational. Only use these techniques on systems and networks you
//! are authorised to test.

/// Hex encode/decode helpers (avoid an extra dependency).
pub fn hex_encode(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Pack bytes into MSB-first bits.
pub fn bytes_to_bits(data: &[u8]) -> Vec<bool> {
    let mut v = Vec::with_capacity(data.len() * 8);
    for &b in data {
        for i in (0..8).rev() {
            v.push((b >> i) & 1 == 1);
        }
    }
    v
}

/// Unpack bits (MSB-first) into bytes, zero-padding a trailing partial byte.
pub fn bits_to_bytes(bits: &[bool]) -> Vec<u8> {
    let mut v = Vec::new();
    for chunk in bits.chunks(8) {
        let mut b = 0u8;
        for &bit in chunk {
            b = (b << 1) | bit as u8;
        }
        if chunk.len() < 8 {
            b <<= 8 - chunk.len();
        }
        v.push(b);
    }
    v
}

/// A 32-bit big-endian length prefix, as bits, so decoders know how much data
/// to read back out of an unbounded carrier.
fn length_header(n: usize) -> Vec<bool> {
    bytes_to_bits(&(n as u32).to_be_bytes())
}

fn read_length(bits: &[bool]) -> usize {
    let b = bits_to_bytes(&bits[..32]);
    u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize
}

// ---------------------------------------------------------------------------
// DNS codec — data as hex labels inside query names
// ---------------------------------------------------------------------------

const DNS_SUFFIX: &str = "ghostsignal.io";

pub fn dns_encode(data: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    for chunk in data.chunks(60) {
        let h = hex_encode(chunk);
        let labels: Vec<&str> = h
            .as_bytes()
            .chunks(60)
            .map(|l| std::str::from_utf8(l).unwrap_or_default())
            .collect();
        names.push(format!("{}.{DNS_SUFFIX}", labels.join(".")));
    }
    names
}

pub fn dns_decode(name: &str) -> Option<Vec<u8>> {
    let base = name
        .strip_suffix(&format!(".{DNS_SUFFIX}"))
        .or_else(|| name.strip_suffix(DNS_SUFFIX))?;
    let h: String = base.split('.').filter(|l| !l.is_empty()).collect();
    hex_decode(&h)
}

// ---------------------------------------------------------------------------
// Whitespace codec — one bit per line, encoded as trailing space (0) or tab (1)
// ---------------------------------------------------------------------------

pub fn whitespace_encode(data: &[u8]) -> String {
    let mut bits = length_header(data.len());
    bits.extend(bytes_to_bits(data));
    let mut lines = Vec::with_capacity(bits.len());
    for (i, bit) in bits.iter().enumerate() {
        let ch = if *bit { '\t' } else { ' ' };
        lines.push(format!("The quick brown fox jumps over the lazy dog — line {i}{ch}"));
    }
    lines.join("\n")
}

pub fn whitespace_decode(text: &str) -> Vec<u8> {
    let mut bits = Vec::new();
    for line in text.lines() {
        if line.ends_with('\t') {
            bits.push(true);
        } else if line.ends_with(' ') {
            bits.push(false);
        }
    }
    if bits.len() < 32 {
        return Vec::new();
    }
    let n = read_length(&bits);
    bits_to_bytes(&bits[32..]).into_iter().take(n).collect()
}

// ---------------------------------------------------------------------------
// Letter-case codec — one bit per letter, uppercase = 1, lowercase = 0
// ---------------------------------------------------------------------------

pub fn case_encode(cover: &str, data: &[u8]) -> Option<String> {
    let mut bits = length_header(data.len());
    bits.extend(bytes_to_bits(data));
    let letter_count = cover.chars().filter(|c| c.is_ascii_alphabetic()).count();
    if letter_count < bits.len() {
        return None;
    }
    let mut bi = 0usize;
    let out: String = cover
        .chars()
        .map(|c| {
            if c.is_ascii_alphabetic() && bi < bits.len() {
                let newc = if bits[bi] {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                };
                bi += 1;
                newc
            } else {
                c
            }
        })
        .collect();
    Some(out)
}

pub fn case_decode(text: &str) -> Vec<u8> {
    let mut bits = Vec::new();
    for c in text.chars() {
        if c.is_ascii_alphabetic() {
            bits.push(c.is_ascii_uppercase());
        }
    }
    if bits.len() < 32 {
        return Vec::new();
    }
    let n = read_length(&bits);
    bits_to_bytes(&bits[32..]).into_iter().take(n).collect()
}

// ---------------------------------------------------------------------------
// Timing codec — one bit per delay: unit_ms (0) or 3×unit_ms (1)
// ---------------------------------------------------------------------------

pub fn timing_encode(data: &[u8], unit_ms: u64) -> Vec<u64> {
    let mut bits = length_header(data.len());
    bits.extend(bytes_to_bits(data));
    bits.iter()
        .map(|b| if *b { unit_ms * 3 } else { unit_ms })
        .collect()
}

pub fn timing_decode(delays: &[u64], unit_ms: u64) -> Vec<u8> {
    let threshold = unit_ms * 2;
    let bits: Vec<bool> = delays.iter().map(|d| *d >= threshold).collect();
    if bits.len() < 32 {
        return Vec::new();
    }
    let n = read_length(&bits);
    bits_to_bytes(&bits[32..]).into_iter().take(n).collect()
}

// ---------------------------------------------------------------------------
// HTTP-header codec — data as a hex value in a custom header
// ---------------------------------------------------------------------------

pub fn header_encode(data: &[u8]) -> String {
    format!("X-Covert-Data: {}\r\n", hex_encode(data))
}

pub fn header_decode(text: &str) -> Vec<u8> {
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("X-Covert-Data:") {
            return hex_decode(v.trim()).unwrap_or_default();
        }
    }
    Vec::new()
}
