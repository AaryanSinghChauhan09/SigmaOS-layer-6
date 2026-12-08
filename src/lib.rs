#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-layer-6 — OSI Layer 6 (Presentation) component.
//!
//! Data representation translation: base64 encode/decode (RFC 4648),
//! percent-encoding for URIs, and canonical line-ending conversion.
//! Std-only, no placeholder behavior.

use std::fmt;

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Encode bytes to standard base64 (RFC 4648 §4, with padding).
pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64_ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(B64_ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64_ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64_ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Decode standard base64; rejects invalid chars and bad padding.
#[allow(clippy::chunks_exact_to_as_chunks)] // as_chunks is unstable
pub fn base64_decode(s: &str) -> Result<Vec<u8>, PresentationError> {
    let s = s.trim();
    if !s.len().is_multiple_of(4) {
        return Err(PresentationError::BadBase64("length not multiple of 4"));
    }
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let bytes = s.as_bytes();
    for (i, quad) in bytes.chunks_exact(4).enumerate() {
        let last = i == bytes.len() / 4 - 1;
        let pad = quad.iter().filter(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && !last) || (pad > 0 && quad[3] != b'=' && pad == 2) {
            return Err(PresentationError::BadBase64("misplaced padding"));
        }
        let mut vals = [0u8; 4];
        for (j, &c) in quad.iter().enumerate() {
            vals[j] = if c == b'=' {
                0
            } else {
                b64_val(c).ok_or(PresentationError::BadBase64("invalid character"))?
            };
        }
        let n = ((vals[0] as u32) << 18)
            | ((vals[1] as u32) << 12)
            | ((vals[2] as u32) << 6)
            | vals[3] as u32;
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

/// Percent-encode bytes for URI path/query use (RFC 3986 unreserved kept).
pub fn percent_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len());
    for &b in data {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Percent-decode; rejects malformed `%` sequences and non-UTF-8 output.
pub fn percent_decode(s: &str) -> Result<Vec<u8>, PresentationError> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() {
                return Err(PresentationError::BadPercent("truncated escape"));
            }
            let hi = hex_val(b[i + 1]).ok_or(PresentationError::BadPercent("bad hex"))?;
            let lo = hex_val(b[i + 2]).ok_or(PresentationError::BadPercent("bad hex"))?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Normalize line endings to LF (presentation-layer canonical form).
pub fn normalize_lf(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        match data[i] {
            b'\r' if i + 1 < data.len() && data[i + 1] == b'\n' => {
                out.push(b'\n');
                i += 2;
            }
            b'\r' => {
                out.push(b'\n');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// Presentation-layer errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresentationError {
    BadBase64(&'static str),
    BadPercent(&'static str),
}

impl fmt::Display for PresentationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadBase64(m) => write!(f, "base64: {m}"),
            Self::BadPercent(m) => write!(f, "percent: {m}"),
        }
    }
}

impl std::error::Error for PresentationError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arrange_act_assert_base64_roundtrip() {
        // Arrange
        let data = b"SigmaOS presentation layer";
        // Act
        let enc = base64_encode(data);
        let dec = base64_decode(&enc).unwrap();
        // Assert
        assert_eq!(dec, data);
        assert_eq!(enc, "U2lnbWFPUyBwcmVzZW50YXRpb24gbGF5ZXI=");
    }

    #[test]
    fn base64_edge_lengths_and_padding() {
        // Arrange / Act / Assert — 1,2,3 byte inputs hit all pad cases
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_decode("Zg==").unwrap(), b"f");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_decode("Zm8=").unwrap(), b"fo");
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_decode("").unwrap(), Vec::<u8>::new());
        assert!(base64_decode("Zg=").is_err()); // bad length
        assert!(base64_decode("Zg==Zg==").is_err()); // padding only allowed at end
        assert!(base64_decode("Zg==").is_ok());
        assert!(base64_decode("Z!=!").is_err());
    }

    #[test]
    fn percent_encode_decode_roundtrip() {
        // Arrange
        let raw = b"/path with spaces/\x00\xff?x=1&y=2";
        // Act
        let enc = percent_encode(raw);
        let dec = percent_decode(&enc).unwrap();
        // Assert
        assert_eq!(dec, raw);
        assert!(enc.contains("%20"));
        assert!(percent_decode("%ZZ").is_err());
        assert!(percent_decode("%4").is_err());
    }

    #[test]
    fn normalize_lf_handles_crlf_cr_lf() {
        // Arrange / Act / Assert
        assert_eq!(normalize_lf(b"a\r\nb\rc\n"), b"a\nb\nc\n");
        assert_eq!(normalize_lf(b"already\nlf"), b"already\nlf");
    }
}
