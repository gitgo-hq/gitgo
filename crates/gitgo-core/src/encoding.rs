//! Shared text encoding detection and decoding (`UTF-8`, `UTF-8` BOM,
//! `UTF-16LE`, and `UTF-16BE`).
//!
//! Used across scanners and CLI commands so Windows-generated `UTF-16` source
//! files (such as `supabase gen types` output like `types_db.ts`) decode
//! cleanly while genuine binary files containing NUL bytes are still rejected
//! by [`decode_text_strict`].

/// Maximum byte prefix inspected when probing for BOM-less `UTF-16`.
const BOMLESS_SAMPLE_MAX_BYTES: usize = 4096;

/// Detected text encoding of a decoded byte buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextEncoding {
    Utf8,
    Utf8Bom,
    Utf16Le,
    Utf16Be,
}

/// Decoded text together with its detected encoding and lossiness flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedText {
    pub text: String,
    pub encoding: TextEncoding,
    /// True only when invalid bytes had to be replaced with `U+FFFD`.
    pub lossy: bool,
}

/// Detect whether `bytes` is encoded as `UTF-16LE` or `UTF-16BE`, either via
/// a leading BOM (`0xFF 0xFE` / `0xFE 0xFF`) or via a BOM-less heuristic on
/// buffers of at least 4 bytes that are not valid UTF-8 without NUL bytes.
/// The heuristic reads an even-length sample of up to 4096 bytes in each byte
/// order; see [`bomless_candidate`] for the acceptance rules.
pub fn detect_utf16(bytes: &[u8]) -> Option<TextEncoding> {
    if bytes.starts_with(&[0xFF, 0xFE]) && !bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        return Some(TextEncoding::Utf16Le);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        return Some(TextEncoding::Utf16Be);
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) || bytes.len() < 4 {
        return None;
    }
    // Valid UTF-8 without NUL or raw C0 control bytes is plain text. Valid
    // UTF-8 containing NULs (ASCII-heavy UTF-16) or C0 control bytes (such as
    // U+3002 `。` encoded as `0x02 0x30` in BOM-less UTF-16LE) still goes on
    // to the heuristic below.
    let has_nul_or_raw_ctrl = bytes
        .iter()
        .any(|&b| b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0C | 0x1B)));
    if !has_nul_or_raw_ctrl && std::str::from_utf8(bytes).is_ok() {
        return None;
    }
    // Single-byte ASCII text containing stray invalid UTF-8 / Latin-1 bytes
    // (for example `hello \xFF world` or `caf\xE9 au lait`) has no NUL bytes
    // and is overwhelmingly printable ASCII; pairing adjacent ASCII letters in
    // UTF-16BE lands in the CJK Unified Ideographs range ("Bush hid the facts").
    if !bytes.contains(&0) {
        let ascii_text = bytes
            .iter()
            .filter(|&&b| (0x20..=0x7E).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r'))
            .count();
        if ascii_text * 10 >= bytes.len() * 8 {
            return None;
        }
    }

    let sample_len = bytes.len().min(BOMLESS_SAMPLE_MAX_BYTES) & !1;
    let sample = &bytes[..sample_len];
    let le = bomless_candidate(sample, u16::from_le_bytes);
    let be = bomless_candidate(sample, u16::from_be_bytes);
    match (le, be) {
        (Some(le), Some(be)) => {
            if be.rank() > le.rank() {
                Some(TextEncoding::Utf16Be)
            } else {
                Some(TextEncoding::Utf16Le)
            }
        }
        (Some(_), None) => Some(TextEncoding::Utf16Le),
        (None, Some(_)) => Some(TextEncoding::Utf16Be),
        (None, None) => None,
    }
}

/// Per-byte-order counts for a BOM-less `UTF-16` candidate reading.
#[derive(Debug, Clone, Copy)]
struct BomlessCandidate {
    /// ASCII text code units (printable ASCII, tab, LF, CR).
    ascii: usize,
    /// Code units in CJK punctuation, kana, Hangul or fullwidth ranges.
    marker: usize,
}

impl BomlessCandidate {
    fn rank(self) -> usize {
        self.ascii + self.marker
    }
}

/// Test one byte order of a BOM-less sample. The sample is accepted only
/// when it decodes as plausible text: no NUL unit, no unpaired surrogate,
/// no noncharacter, at most 2% control characters, at least 90% of units in
/// plausible text ranges, and either 85% ASCII text or ideographic text with
/// CJK punctuation, kana, Hangul or fullwidth forms present.
fn bomless_candidate(sample: &[u8], read: fn([u8; 2]) -> u16) -> Option<BomlessCandidate> {
    let mut units: Vec<u16> = sample
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| read(pair))
        .collect();
    // A sample cut inside a surrogate pair ends with a lone high surrogate.
    if matches!(units.last(), Some(0xD800..=0xDBFF)) {
        units.pop();
    }
    let n = units.len();
    if n == 0 {
        return None;
    }

    let (mut ascii, mut ideographic, mut marker, mut plausible, mut control) =
        (0usize, 0usize, 0usize, 0usize, 0usize);
    let mut i = 0;
    while i < n {
        let u = units[i];
        match u {
            0x0000 | 0xFFFE | 0xFFFF | 0xDC00..=0xDFFF => return None,
            0xD800..=0xDBFF => match units.get(i + 1) {
                Some(0xDC00..=0xDFFF) => {
                    plausible += 2;
                    i += 2;
                    continue;
                }
                _ => return None,
            },
            0x20..=0x7E | 0x09 | 0x0A | 0x0D => {
                ascii += 1;
                plausible += 1;
            }
            0x01..=0x08 | 0x0B | 0x0C | 0x0E..=0x1F | 0x7F..=0x9F => control += 1,
            0xA0..=0x2FFF => plausible += 1,
            0x3000..=0x9FFF | 0xAC00..=0xD7A3 | 0xF900..=0xFAFF | 0xFF00..=0xFFEF => {
                plausible += 1;
                ideographic += 1;
                if matches!(u, 0x3000..=0x30FF | 0xAC00..=0xD7A3 | 0xFF00..=0xFFEF) {
                    marker += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }

    if control * 50 > n || plausible * 10 < n * 9 {
        return None;
    }
    let candidate = BomlessCandidate { ascii, marker };
    if ascii * 100 >= n * 85 {
        return Some(candidate);
    }
    let text_like = ascii + ideographic;
    let cjk_text = marker >= 1 && ideographic * 5 >= n && text_like * 10 >= n * 9;
    cjk_text.then_some(candidate)
}

/// Strictly decode `bytes` as `UTF-16LE`, `UTF-16BE`, `UTF-8` with BOM, or
/// plain `UTF-8`.
///
/// Returns `None` when the buffer is not `UTF-16` and contains a NUL byte
/// (genuine binary), or when decoding would require replacing invalid bytes
/// or unpaired surrogates with `U+FFFD`.
pub fn decode_text_strict(bytes: &[u8]) -> Option<DecodedText> {
    if let Some(encoding) = detect_utf16(bytes) {
        let decoded = decode_utf16(bytes, encoding);
        return (!decoded.lossy).then_some(decoded);
    }
    if bytes.contains(&0) {
        return None;
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        let text = std::str::from_utf8(rest).ok()?;
        return Some(DecodedText {
            text: text.to_owned(),
            encoding: TextEncoding::Utf8Bom,
            lossy: false,
        });
    }
    let text = std::str::from_utf8(bytes).ok()?;
    Some(DecodedText {
        text: text.to_owned(),
        encoding: TextEncoding::Utf8,
        lossy: false,
    })
}

/// Lossily decode `bytes` as `UTF-16LE`, `UTF-16BE`, `UTF-8` with BOM, or
/// plain `UTF-8`, replacing invalid sequences or unpaired surrogates with
/// `U+FFFD` and setting `lossy = true` only when a replacement occurred.
pub fn decode_text_lossy(bytes: &[u8]) -> DecodedText {
    if let Some(encoding) = detect_utf16(bytes) {
        return decode_utf16(bytes, encoding);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return match std::str::from_utf8(rest) {
            Ok(text) => DecodedText {
                text: text.to_owned(),
                encoding: TextEncoding::Utf8Bom,
                lossy: false,
            },
            Err(_) => DecodedText {
                text: String::from_utf8_lossy(rest).into_owned(),
                encoding: TextEncoding::Utf8Bom,
                lossy: true,
            },
        };
    }
    match std::str::from_utf8(bytes) {
        Ok(text) => DecodedText {
            text: text.to_owned(),
            encoding: TextEncoding::Utf8,
            lossy: false,
        },
        Err(_) => DecodedText {
            text: String::from_utf8_lossy(bytes).into_owned(),
            encoding: TextEncoding::Utf8,
            lossy: true,
        },
    }
}

fn decode_utf16(bytes: &[u8], encoding: TextEncoding) -> DecodedText {
    let body = match encoding {
        TextEncoding::Utf16Le => bytes.strip_prefix(&[0xFF, 0xFE]).unwrap_or(bytes),
        TextEncoding::Utf16Be => bytes.strip_prefix(&[0xFE, 0xFF]).unwrap_or(bytes),
        TextEncoding::Utf8 | TextEncoding::Utf8Bom => bytes,
    };

    let (chunks, remainder) = body.as_chunks::<2>();
    let has_trailing_byte = !remainder.is_empty();
    let is_le = encoding == TextEncoding::Utf16Le;

    let mut text = String::with_capacity(body.len() / 2);
    let mut lossy = false;

    let units = chunks.iter().map(|&pair| {
        if is_le {
            u16::from_le_bytes(pair)
        } else {
            u16::from_be_bytes(pair)
        }
    });

    for decoded in char::decode_utf16(units) {
        if let Ok(ch) = decoded {
            text.push(ch);
        } else {
            text.push(char::REPLACEMENT_CHARACTER);
            lossy = true;
        }
    }

    if has_trailing_byte {
        text.push(char::REPLACEMENT_CHARACTER);
        lossy = true;
    }

    DecodedText {
        text,
        encoding,
        lossy,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_utf16le(s: &str, bom: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if bom {
            out.extend_from_slice(&[0xFF, 0xFE]);
        }
        for unit in s.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }

    fn encode_utf16be(s: &str, bom: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if bom {
            out.extend_from_slice(&[0xFE, 0xFF]);
        }
        for unit in s.encode_utf16() {
            out.extend_from_slice(&unit.to_be_bytes());
        }
        out
    }

    #[test]
    fn decodes_plain_utf8_and_utf8_bom() {
        let plain = b"export type Json = string | number;\n";
        assert_eq!(detect_utf16(plain), None);
        let strict = decode_text_strict(plain).expect("valid utf8");
        assert_eq!(strict.encoding, TextEncoding::Utf8);
        assert!(!strict.lossy);
        assert_eq!(strict.text, "export type Json = string | number;\n");

        let mut with_bom = vec![0xEF, 0xBB, 0xBF];
        with_bom.extend_from_slice(b"const key = \"ok\";\n");
        assert_eq!(detect_utf16(&with_bom), None);
        let strict_bom = decode_text_strict(&with_bom).expect("valid utf8 bom");
        assert_eq!(strict_bom.encoding, TextEncoding::Utf8Bom);
        assert!(!strict_bom.lossy);
        assert_eq!(strict_bom.text, "const key = \"ok\";\n");
        assert!(!strict_bom.text.starts_with('\u{FEFF}'));

        // Existing literal U+FFFD in valid UTF-8 must NOT mark lossy.
        let literal_fffd = "ok \u{FFFD} end".as_bytes();
        let lossy_check = decode_text_lossy(literal_fffd);
        assert_eq!(lossy_check.encoding, TextEncoding::Utf8);
        assert!(!lossy_check.lossy);
        assert_eq!(lossy_check.text, "ok \u{FFFD} end");
    }

    #[test]
    fn decodes_utf16le_bom_like_types_db_ts() {
        let sample = "export type Database = {\n  public: {\n    Tables: { users: { Row: { id: string } } }\n  }\n}\n// emoji: \u{1F680}\n";
        let bytes = encode_utf16le(sample, true);
        assert_eq!(detect_utf16(&bytes), Some(TextEncoding::Utf16Le));

        let strict = decode_text_strict(&bytes).expect("valid utf16le");
        assert_eq!(strict.encoding, TextEncoding::Utf16Le);
        assert!(!strict.lossy);
        assert_eq!(strict.text, sample);

        let lossy = decode_text_lossy(&bytes);
        assert_eq!(lossy, strict);
    }

    #[test]
    fn decodes_utf16be_bom() {
        let sample = "export const API_URL = \"https://api.stripe.com/v1\";\n";
        let bytes = encode_utf16be(sample, true);
        assert_eq!(detect_utf16(&bytes), Some(TextEncoding::Utf16Be));

        let strict = decode_text_strict(&bytes).expect("valid utf16be");
        assert_eq!(strict.encoding, TextEncoding::Utf16Be);
        assert!(!strict.lossy);
        assert_eq!(strict.text, sample);
    }

    #[test]
    fn detects_and_decodes_bomless_utf16_le_and_be() {
        let sample = "export interface User {\n  id: string;\n  email: string;\n}\n";
        let le_bytes = encode_utf16le(sample, false);
        assert_eq!(detect_utf16(&le_bytes), Some(TextEncoding::Utf16Le));
        let le = decode_text_strict(&le_bytes).expect("bomless utf16le");
        assert_eq!(le.encoding, TextEncoding::Utf16Le);
        assert!(!le.lossy);
        assert_eq!(le.text, sample);

        let be_bytes = encode_utf16be(sample, false);
        assert_eq!(detect_utf16(&be_bytes), Some(TextEncoding::Utf16Be));
        let be = decode_text_strict(&be_bytes).expect("bomless utf16be");
        assert_eq!(be.encoding, TextEncoding::Utf16Be);
        assert!(!be.lossy);
        assert_eq!(be.text, sample);
    }

    #[test]
    fn rejects_binary_with_nuls_and_handles_lossy_sequences() {
        // PNG header + NUL bytes
        let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10";
        assert_eq!(detect_utf16(png), None);
        assert!(decode_text_strict(png).is_none());

        // Plain ASCII with embedded NUL byte is binary, not UTF-16.
        let nul_bin = b"hello\x00world\x00binary";
        assert_eq!(detect_utf16(nul_bin), None);
        assert!(decode_text_strict(nul_bin).is_none());

        // All-zero buffer must NOT be misdetected as UTF-16.
        let zeros = [0u8; 32];
        assert_eq!(detect_utf16(&zeros), None);
        assert!(decode_text_strict(&zeros).is_none());

        // UTF-32LE BOM must NOT be misdetected as UTF-16LE.
        let utf32_le = [0xFF, 0xFE, 0x00, 0x00, b'a', 0x00, 0x00, 0x00];
        assert_eq!(detect_utf16(&utf32_le), None);
        assert!(decode_text_strict(&utf32_le).is_none());

        // Unpaired high surrogate in UTF-16LE triggers lossy=true and strict=None.
        let bad_surrogate = [0xFF, 0xFE, b'a', 0x00, 0x00, 0xD8, b'b', 0x00];
        assert!(decode_text_strict(&bad_surrogate).is_none());
        let lossy_sur = decode_text_lossy(&bad_surrogate);
        assert_eq!(lossy_sur.encoding, TextEncoding::Utf16Le);
        assert!(lossy_sur.lossy);
        assert_eq!(lossy_sur.text, "a\u{FFFD}b");

        // Trailing odd byte in UTF-16LE triggers lossy=true and strict=None.
        let odd_utf16 = [0xFF, 0xFE, b'a', 0x00, b'b'];
        assert!(decode_text_strict(&odd_utf16).is_none());
        let lossy_odd = decode_text_lossy(&odd_utf16);
        assert_eq!(lossy_odd.encoding, TextEncoding::Utf16Le);
        assert!(lossy_odd.lossy);
        assert_eq!(lossy_odd.text, "a\u{FFFD}");

        // Invalid UTF-8 bytes trigger lossy=true and strict=None.
        let bad_utf8 = b"hello \xFF world";
        assert!(decode_text_strict(bad_utf8).is_none());
        let lossy_utf8 = decode_text_lossy(bad_utf8);
        assert_eq!(lossy_utf8.encoding, TextEncoding::Utf8);
        assert!(lossy_utf8.lossy);
        assert_eq!(lossy_utf8.text, "hello \u{FFFD} world");

        // Stray Latin-1 bytes inside ASCII text must not trigger CJK UTF-16BE detection.
        for sample in [
            b"hello \xAC world".as_slice(),
            b"caf\xE9 au lait".as_slice(),
        ] {
            assert_eq!(detect_utf16(sample), None);
            let lossy = decode_text_lossy(sample);
            assert_eq!(lossy.encoding, TextEncoding::Utf8);
            assert!(lossy.lossy);
        }
    }

    #[test]
    fn detects_bomless_mostly_cjk_utf16_with_stripe_call() {
        let mut sample = String::new();
        for _ in 0..6 {
            sample.push_str("// 支付意图的创建与确认。\n");
        }
        sample.push_str(
            "const pi = await stripe.paymentIntents.create({ amount: 1000, currency: 'usd' });\n",
        );
        let le_bytes = encode_utf16le(&sample, false);
        assert_eq!(detect_utf16(&le_bytes), Some(TextEncoding::Utf16Le));
        let le = decode_text_strict(&le_bytes).expect("bomless cjk utf16le");
        assert_eq!(le.encoding, TextEncoding::Utf16Le);
        assert!(!le.lossy);
        assert_eq!(le.text, sample);

        let be_bytes = encode_utf16be(&sample, false);
        assert_eq!(detect_utf16(&be_bytes), Some(TextEncoding::Utf16Be));
        let be = decode_text_strict(&be_bytes).expect("bomless cjk utf16be");
        assert_eq!(be.encoding, TextEncoding::Utf16Be);
        assert!(!be.lossy);
        assert_eq!(be.text, sample);
    }

    #[test]
    fn valid_utf8_cjk_without_nul_stays_utf8() {
        let sample = "// 支付意图的创建与确认。\nconst amount = 1000;\n";
        assert_eq!(detect_utf16(sample.as_bytes()), None);
        let strict = decode_text_strict(sample.as_bytes()).expect("valid utf8 cjk");
        assert_eq!(strict.encoding, TextEncoding::Utf8);
        assert_eq!(strict.text, sample);
    }

    #[test]
    fn binary_inputs_are_not_detected_as_bomless_utf16() {
        // Deterministic pseudo-random bytes (xorshift), 4 KiB.
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let random: Vec<u8> = (0..4096)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state & 0xFF) as u8
            })
            .collect();
        assert_eq!(detect_utf16(&random), None);
        assert!(decode_text_strict(&random).is_none());

        // PNG signature followed by high-entropy bytes with no NUL byte.
        let mut png_like = b"\x89PNG\r\n\x1a\n".to_vec();
        png_like.extend(random.iter().copied().filter(|b| *b != 0).take(512));
        assert_eq!(detect_utf16(&png_like), None);

        // Zip local file header shape (contains NUL bytes).
        let zip = b"PK\x03\x04\x14\x00\x00\x00\x08\x00\x12\x34\x56\x78\x9a\xbc\xde\xf0";
        assert_eq!(detect_utf16(zip), None);
        assert!(decode_text_strict(zip).is_none());
    }

    #[test]
    fn surrogate_pair_cut_by_sample_boundary_still_detects_utf16le() {
        // 2047 CJK units then an emoji pair straddles the 4096-byte sample end.
        let mut sample: String = "。".repeat(2047);
        sample.push('\u{1F680}');
        sample.push_str("tail");
        let bytes = encode_utf16le(&sample, false);
        assert_eq!(detect_utf16(&bytes), Some(TextEncoding::Utf16Le));
        let strict = decode_text_strict(&bytes).expect("utf16le with astral char");
        assert!(!strict.lossy);
        assert_eq!(strict.text, sample);
    }

    #[test]
    fn odd_length_bomless_utf16_is_lossy_not_strict() {
        let sample = "。".repeat(64);
        let mut bytes = encode_utf16le(&sample, false);
        bytes.push(b'x');
        assert_eq!(detect_utf16(&bytes), Some(TextEncoding::Utf16Le));
        assert!(decode_text_strict(&bytes).is_none());
        assert!(decode_text_lossy(&bytes).lossy);
    }
}
