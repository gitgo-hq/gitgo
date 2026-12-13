//! Shared text encoding detection and decoding (`UTF-8`, `UTF-8` BOM,
//! `UTF-16LE`, and `UTF-16BE`).
//!
//! Used across scanners and CLI commands so Windows-generated `UTF-16` source
//! files (such as `supabase gen types` output like `types_db.ts`) decode
//! cleanly while genuine binary files containing NUL bytes are still rejected
//! by [`decode_text_strict`].
//!
//! Known limit: BOM-less `UTF-16` is found by a byte-pattern guess. A legacy
//! 8-bit code page (for example GBK or Shift-JIS) without NUL bytes that is
//! not valid UTF-8 can still look like plausible `UTF-16` and be read that
//! way. A BOM, or saving the file as UTF-8, avoids the guess.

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
    // Strictly valid `UTF-8` with zero `NUL` bytes is always `UTF-8`, never
    // BOM-less `UTF-16`. Any realistic BOM-less `UTF-16` text either contains
    // `NUL` high bytes (ASCII/Latin-1) or bytes `>= 0x80` that fail `UTF-8`
    // validation; accepting pure-7-bit `UTF-8` containing `\x01` would open a
    // trivial secret-scanner bypass via `UTF-16BE` misdetection.
    if !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok() {
        return None;
    }

    let even_len = bytes.len() & !1;
    let head_len = even_len.min(BOMLESS_SAMPLE_MAX_BYTES);
    let head_truncated = even_len > BOMLESS_SAMPLE_MAX_BYTES;
    let head = &bytes[..head_len];
    let le = bomless_candidate(head, u16::from_le_bytes, head_truncated)
        .filter(|_| secondary_chunks_consistent(bytes, even_len, u16::from_le_bytes));
    let be = bomless_candidate(head, u16::from_be_bytes, head_truncated)
        .filter(|_| secondary_chunks_consistent(bytes, even_len, u16::from_be_bytes));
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
    /// ASCII or Latin-1 supplement (`U+00A0..=U+00FF`) code units.
    ascii_or_latin1: usize,
    /// Code units in CJK punctuation, kana, Hangul or fullwidth ranges.
    marker: usize,
}

impl BomlessCandidate {
    fn rank(self) -> usize {
        self.ascii_or_latin1 + self.marker
    }
}

#[derive(Debug, Clone, Copy)]
struct ChunkOptions {
    truncated_start: bool,
    truncated_end: bool,
    allow_nul_control: bool,
}

#[derive(Debug, Clone, Copy)]
struct ChunkStats {
    n: usize,
    ascii_or_latin1: usize,
    ideographic: usize,
    marker: usize,
    kana: usize,
    plausible: usize,
    control: usize,
    high_nuls: usize,
    low_nuls: usize,
}

fn is_ascii_text_byte(b: u8) -> bool {
    (0x20..=0x7E).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r')
}

fn valid_utf8_multibyte_len(bytes: &[u8]) -> Option<usize> {
    let len = match *bytes.first()? {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => return None,
    };
    let seq = bytes.get(..len)?;
    std::str::from_utf8(seq).is_ok().then_some(len)
}

/// True when valid multi-byte `UTF-8` sequences (`0xC2..=0xF4` followed by
/// valid `0x80..=0xBF` continuations) account for at least 30% of the
/// non-ASCII bytes in `sample`.
fn has_significant_utf8_multibyte(sample: &[u8]) -> bool {
    let mut non_ascii = 0usize;
    let mut utf8_mb_bytes = 0usize;
    let mut i = 0usize;
    while i < sample.len() {
        if sample[i] < 0x80 {
            i += 1;
            continue;
        }
        if let Some(len) = valid_utf8_multibyte_len(&sample[i..]) {
            non_ascii += len;
            utf8_mb_bytes += len;
            i += len;
        } else {
            non_ascii += 1;
            i += 1;
        }
    }
    non_ascii > 0 && utf8_mb_bytes * 10 >= non_ascii * 3
}

/// True when `sample` contains a run of at least `min_pairs` consecutive
/// 2-byte pairs where both bytes are printable ASCII text and fewer than half
/// of those pairs decode as Hiragana (`U+3040..=U+309F`).
fn has_unpadded_ascii_run(sample: &[u8], read: fn([u8; 2]) -> u16, min_pairs: usize) -> bool {
    let mut run_pairs = 0usize;
    let mut kana_pairs = 0usize;
    for &pair in sample.as_chunks::<2>().0 {
        if is_ascii_text_byte(pair[0]) && is_ascii_text_byte(pair[1]) {
            run_pairs += 1;
            if (0x3040..=0x309F).contains(&read(pair)) {
                kana_pairs += 1;
            }
        } else {
            if run_pairs >= min_pairs && kana_pairs * 2 < run_pairs {
                return true;
            }
            run_pairs = 0;
            kana_pairs = 0;
        }
    }
    run_pairs >= min_pairs && kana_pairs * 2 < run_pairs
}

/// True when `sample` contains a run of at least `min_pairs` consecutive
/// dual-ASCII pairs that do NOT decode as Hiragana/Katakana (`U+3040..=U+30FF`).
fn has_non_kana_ascii_pair_run(sample: &[u8], read: fn([u8; 2]) -> u16, min_pairs: usize) -> bool {
    let mut run = 0usize;
    for &pair in sample.as_chunks::<2>().0 {
        if is_ascii_text_byte(pair[0])
            && is_ascii_text_byte(pair[1])
            && !(0x3040..=0x30FF).contains(&read(pair))
        {
            run += 1;
            if run >= min_pairs {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// True when `sample` contains a run of 3 or more consecutive ASCII letters.
fn has_ascii_words(sample: &[u8]) -> bool {
    let mut run = 0usize;
    for &b in sample {
        if b.is_ascii_alphabetic() {
            run += 1;
            if run >= 3 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

fn analyze_utf16_chunk(
    sample: &[u8],
    read: fn([u8; 2]) -> u16,
    opts: ChunkOptions,
) -> Option<ChunkStats> {
    let mut units: Vec<u16> = sample
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| read(pair))
        .collect();
    if opts.truncated_end && matches!(units.last(), Some(0xD800..=0xDBFF)) {
        units.pop();
    }
    let start_idx =
        usize::from(opts.truncated_start && matches!(units.first(), Some(0xDC00..=0xDFFF)));
    let slice = &units[start_idx..];
    let n = slice.len();
    let mut stats = ChunkStats {
        n,
        ascii_or_latin1: 0,
        ideographic: 0,
        marker: 0,
        kana: 0,
        plausible: 0,
        control: 0,
        high_nuls: 0,
        low_nuls: 0,
    };
    let mut i = 0;
    while i < n {
        let u = slice[i];
        match u {
            0x0000 if opts.allow_nul_control => stats.control += 1,
            0x0000 | 0xFFFE | 0xFFFF | 0xDC00..=0xDFFF => return None,
            0xD800..=0xDBFF => match slice.get(i + 1) {
                Some(0xDC00..=0xDFFF) => {
                    stats.plausible += 2;
                    i += 2;
                    continue;
                }
                _ => return None,
            },
            0x20..=0x7E | 0x09 | 0x0A | 0x0D | 0x00A0..=0x00FF => {
                stats.ascii_or_latin1 += 1;
                stats.plausible += 1;
            }
            0x01..=0x08 | 0x0B | 0x0C | 0x0E..=0x1F | 0x7F..=0x9F => stats.control += 1,
            0x0100..=0x2FFF => stats.plausible += 1,
            0x3000..=0x9FFF | 0xAC00..=0xD7A3 | 0xF900..=0xFAFF | 0xFF00..=0xFFEF => {
                stats.plausible += 1;
                stats.ideographic += 1;
                if matches!(u, 0x3000..=0x30FF | 0xAC00..=0xD7A3 | 0xFF00..=0xFFEF) {
                    stats.marker += 1;
                }
                if matches!(u, 0x3040..=0x30FF) {
                    stats.kana += 1;
                }
            }
            _ => {}
        }
        if u != 0 {
            let [lo, hi] = u.to_le_bytes();
            if hi == 0 {
                stats.high_nuls += 1;
            } else if lo == 0 {
                stats.low_nuls += 1;
            }
        }
        i += 1;
    }
    Some(stats)
}

fn is_plausible_utf16_chunk(
    sample: &[u8],
    read: fn([u8; 2]) -> u16,
    stats: ChunkStats,
    require_marker: bool,
) -> bool {
    if stats.n == 0 {
        return !require_marker;
    }
    if stats.control * 50 > stats.n || stats.plausible * 10 < stats.n * 9 {
        return false;
    }
    // Genuine `UTF-16` places `NUL` bytes overwhelmingly on the high-byte lane
    // (ASCII/Latin-1 code units); frequent low-byte `NUL`s (`0xXX00`) indicate
    // wrong byte order or single-byte text/binary with embedded `NUL` bytes.
    if stats.low_nuls > 1 && stats.low_nuls * 10 > stats.n && stats.high_nuls < stats.low_nuls * 4 {
        return false;
    }
    if stats.ascii_or_latin1 * 100 >= stats.n * 85 {
        return !has_unpadded_ascii_run(sample, read, 8);
    }
    let text_like = stats.ascii_or_latin1 + stats.ideographic;
    let cjk_text = (!require_marker || stats.marker >= 1)
        && stats.ideographic * 5 >= stats.n
        && text_like * 10 >= stats.n * 9;
    if !cjk_text {
        return false;
    }
    // No legitimate BOM-less `UTF-16` CJK file mixes low-lane `NUL`s or
    // high-lane `NUL`s with unpadded ASCII runs, or looks predominantly like
    // valid multi-byte `UTF-8` (e.g. Cyrillic/Greek/Hebrew + stray byte).
    if stats.low_nuls > 0
        || (stats.high_nuls > 0 && has_unpadded_ascii_run(sample, read, 8))
        || has_significant_utf8_multibyte(sample)
    {
        return false;
    }
    // Single-byte ASCII/Latin-1 text containing stray invalid `UTF-8` or `NUL`
    // bytes pairs into CJK Unified Ideographs ("Bush hid the facts"). Exempt
    // genuine `UTF-16` Hiragana/Katakana (`U+3040..=U+30FF`, where `hi == 0x30`
    // consistently) when no ASCII words or non-kana dual-ASCII runs appear.
    let ascii_raw_bytes = sample.iter().filter(|&&b| is_ascii_text_byte(b)).count();
    if ascii_raw_bytes * 4 >= sample.len() * 3 {
        let genuine_kana = stats.kana * 2 >= stats.n
            && !has_ascii_words(sample)
            && !has_non_kana_ascii_pair_run(sample, read, 4);
        if !genuine_kana {
            return false;
        }
    }
    true
}

/// Test one byte order of a BOM-less sample. The sample is accepted only
/// when it decodes as plausible text: no `NUL` unit, no unpaired surrogate,
/// no noncharacter, at most 2% control characters, at least 90% of units in
/// plausible text ranges, and either 85% ASCII/Latin-1 text or ideographic
/// text with CJK punctuation, kana, Hangul or fullwidth forms present.
fn bomless_candidate(
    sample: &[u8],
    read: fn([u8; 2]) -> u16,
    truncated: bool,
) -> Option<BomlessCandidate> {
    let stats = analyze_utf16_chunk(
        sample,
        read,
        ChunkOptions {
            truncated_start: false,
            truncated_end: truncated,
            allow_nul_control: false,
        },
    )?;
    if !is_plausible_utf16_chunk(sample, read, stats, true) {
        return None;
    }
    Some(BomlessCandidate {
        ascii_or_latin1: stats.ascii_or_latin1,
        marker: stats.marker,
    })
}

fn bomless_chunk_consistent(
    sample: &[u8],
    read: fn([u8; 2]) -> u16,
    truncated_start: bool,
    truncated_end: bool,
) -> bool {
    let Some(stats) = analyze_utf16_chunk(
        sample,
        read,
        ChunkOptions {
            truncated_start,
            truncated_end,
            allow_nul_control: true,
        },
    ) else {
        return false;
    };
    is_plausible_utf16_chunk(sample, read, stats, false)
}

/// Verify that additional 2-byte-aligned windows past the first 4 KiB stay
/// consistent with the same `UTF-16` byte order, rejecting mixed files that
/// prefix 4 KiB of `UTF-16` before plain ASCII or `UTF-8` content.
fn secondary_chunks_consistent(bytes: &[u8], even_len: usize, read: fn([u8; 2]) -> u16) -> bool {
    let w = BOMLESS_SAMPLE_MAX_BYTES;
    if even_len <= w {
        return true;
    }
    if even_len <= w * 2 {
        return bomless_chunk_consistent(&bytes[w..even_len], read, true, false);
    }
    if !bomless_chunk_consistent(&bytes[w..w * 2], read, true, true) {
        return false;
    }
    if even_len > w * 3 {
        let mid = ((even_len - w) / 2) & !1;
        if !bomless_chunk_consistent(&bytes[mid..mid + w], read, true, true) {
            return false;
        }
    }
    let tail_start = (even_len - w) & !1;
    bomless_chunk_consistent(&bytes[tail_start..even_len], read, true, false)
}

/// Strictly decode `bytes` as `UTF-16LE`, `UTF-16BE`, `UTF-8` with BOM, or
/// plain `UTF-8`.
///
/// Returns `None` when the decoded text contains a NUL character (genuine
/// binary), when the buffer is not `UTF-16` and contains a NUL byte, or when
/// decoding would require replacing invalid bytes or unpaired surrogates with
/// `U+FFFD`.
pub fn decode_text_strict(bytes: &[u8]) -> Option<DecodedText> {
    if let Some(encoding) = detect_utf16(bytes) {
        let decoded = decode_utf16(bytes, encoding);
        return (!decoded.lossy && !decoded.text.contains('\0')).then_some(decoded);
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
        // Real BOM-less `UTF-16` CJK text contains bytes `>= 0x80` that fail
        // `UTF-8` validation (unlike pure-7-bit `U+3002` alone, which is valid
        // 7-bit ASCII/UTF-8 without NULs).
        let sample = "日本語。".repeat(16);
        let mut bytes = encode_utf16le(&sample, false);
        bytes.push(b'x');
        assert_eq!(detect_utf16(&bytes), Some(TextEncoding::Utf16Le));
        assert!(decode_text_strict(&bytes).is_none());
        assert!(decode_text_lossy(&bytes).lossy);
    }

    #[test]
    fn latin1_secret_line_is_not_misdetected_as_utf16be() {
        let fake_key = format!("{}{}", "sk_live_", "9a8b7c6d5e4f3a2b1c0d9e8f");
        let expected = format!("STRIPE_SECRET_KEY=\"{fake_key}\"");
        let mut latin1 = b"# caf\xe9\n".to_vec();
        latin1.extend_from_slice(expected.as_bytes());
        latin1.push(b'\n');
        assert_eq!(latin1.len(), 60);
        assert_eq!(detect_utf16(&latin1), None);
        assert!(decode_text_strict(&latin1).is_none());
        let lossy = decode_text_lossy(&latin1);
        assert_eq!(lossy.encoding, TextEncoding::Utf8);
        assert!(lossy.lossy);
        assert!(lossy.text.contains(&expected), "{}", lossy.text);

        // Even with a trailing NUL past the 4 KiB sample window, Latin-1 prefix must not become UTF-16BE.
        let mut with_late_nul = latin1.repeat(70);
        with_late_nul.push(0);
        assert_eq!(detect_utf16(&with_late_nul), None);

        // 75% ASCII + 25% Latin-1 (e.g. accented French) still avoids CJK misdetection.
        let accented = b"0d\xe9 a0d\xe9 b0d\xe9 c0d\xe9 d";
        assert_eq!(detect_utf16(accented), None);
    }

    #[test]
    fn decode_text_strict_rejects_utf16_nul_code_units_and_untruncated_lone_surrogate() {
        // UTF-16LE with BOM containing a NUL code unit (`U+0000`).
        let nul_utf16 = [0xFF, 0xFE, b'a', 0x00, 0x00, 0x00];
        assert_eq!(detect_utf16(&nul_utf16), Some(TextEncoding::Utf16Le));
        assert!(decode_text_strict(&nul_utf16).is_none());

        // BOM-less UTF-16LE with trailing NUL code unit past the 4 KiB sample window.
        let mut late_nul = encode_utf16le(&"a".repeat(2100), false);
        late_nul.extend_from_slice(&[0x00, 0x00]);
        assert_eq!(detect_utf16(&late_nul), Some(TextEncoding::Utf16Le));
        assert!(decode_text_strict(&late_nul).is_none());

        // Untruncated short BOM-less buffer ending in a lone high surrogate must NOT be accepted,
        // whether even-length or odd-length.
        let mut short_lone_high = encode_utf16le(&"。".repeat(16), false);
        short_lone_high.extend_from_slice(&0xD800u16.to_le_bytes());
        assert_eq!(detect_utf16(&short_lone_high), None);
        assert!(decode_text_strict(&short_lone_high).is_none());

        let mut odd_short_lone_high = short_lone_high.clone();
        odd_short_lone_high.push(b'x');
        assert_eq!(detect_utf16(&odd_short_lone_high), None);
        assert!(decode_text_strict(&odd_short_lone_high).is_none());
    }

    #[test]
    fn single_nul_and_cyrillic_ctrl_bypasses_do_not_misdetect_as_utf16() {
        let key = format!("{}{}", "sk_live_", "51RealSecretKey1234567890");

        // 1. Single-NUL Bush-hid-the-facts bypass in `.env` and JS must stay UTF-8 (not UTF-16BE).
        let env_bypass = format!("# \x00a0\nSTRIPE_KEY={key}\n");
        assert_eq!(detect_utf16(env_bypass.as_bytes()), None);
        let env_lossy = decode_text_lossy(env_bypass.as_bytes());
        assert_eq!(env_lossy.encoding, TextEncoding::Utf8);
        assert!(env_lossy.text.contains(&key), "{}", env_lossy.text);

        let js_bypass = format!("// \x00a0\nexport const k = \"{key}\";\n");
        assert_eq!(detect_utf16(js_bypass.as_bytes()), None);
        let js_lossy = decode_text_lossy(js_bypass.as_bytes());
        assert_eq!(js_lossy.encoding, TextEncoding::Utf8);
        assert!(js_lossy.text.contains(&key), "{}", js_lossy.text);

        // Low-lane NUL smuggling (`0\x00` repeated to look like UTF-16BE U+3000) is also rejected.
        let low_nul_bypass = format!("{}STRIPE_KEY={key}", "0\x00".repeat(25));
        assert_eq!(detect_utf16(low_nul_bypass.as_bytes()), None);

        // 2. Zero-NUL 100%-valid-UTF-8 Cyrillic + `\x01` + secret must decode strictly as UTF-8.
        let cyrillic_bypass = format!("{}\x01\nSTRIPE_KEY={key}\n", "а".repeat(100));
        assert_eq!(detect_utf16(cyrillic_bypass.as_bytes()), None);
        let cyrillic_strict =
            decode_text_strict(cyrillic_bypass.as_bytes()).expect("valid utf8 cyrillic");
        assert_eq!(cyrillic_strict.encoding, TextEncoding::Utf8);
        assert!(!cyrillic_strict.lossy);
        assert!(
            cyrillic_strict.text.contains(&key),
            "{}",
            cyrillic_strict.text
        );
    }

    #[test]
    fn rejects_zero_nul_ctrl_multibyte_utf8_hangul_window_smuggle_and_mixed_nuls() {
        let key = format!("{}{}", "sk_live_", "51RealSecretKey1234567890");

        // 1. Pure-ASCII + `\x01` zero-NUL UTF-16BE bypass stays strictly UTF-8.
        let ctrl_bypass = format!("{}\nSTRIPE_KEY={key}\n", "0\x01".repeat(45));
        assert_eq!(detect_utf16(ctrl_bypass.as_bytes()), None);
        let strict = decode_text_strict(ctrl_bypass.as_bytes()).expect("valid utf8 with ctrl");
        assert_eq!(strict.encoding, TextEncoding::Utf8);
        assert!(strict.text.contains(&key), "{}", strict.text);

        // 2. 2-byte UTF-8 (Cyrillic, Greek, Hebrew, Latin-Extended) + stray `\xE9` or `\x00`.
        for prefix in [
            "а".repeat(60),
            "α".repeat(60),
            "א".repeat(60),
            "é".repeat(60),
        ] {
            for stray in [0xE9u8, 0x00u8] {
                let mut buf = prefix.as_bytes().to_vec();
                buf.push(stray);
                buf.extend_from_slice(format!("\nSTRIPE_KEY={key}\n").as_bytes());
                assert_eq!(detect_utf16(&buf), None, "stray 0x{stray:02X}");
                let lossy = decode_text_lossy(&buf);
                assert_eq!(lossy.encoding, TextEncoding::Utf8);
                assert!(lossy.text.contains(&key), "{}", lossy.text);
            }
        }

        // 3. 4 KiB UTF-16LE prefix followed by plain ASCII secret tail (or sandwiched in middle).
        let mut tail_smuggle = encode_utf16le(&"a".repeat(2048), false);
        tail_smuggle.extend_from_slice(format!("STRIPE_KEY={key}\n").as_bytes());
        assert_eq!(detect_utf16(&tail_smuggle), None);
        let tail_lossy = decode_text_lossy(&tail_smuggle);
        assert_eq!(tail_lossy.encoding, TextEncoding::Utf8);
        assert!(tail_lossy.text.contains(&key), "{}", tail_lossy.text);

        let mut mid_smuggle = encode_utf16le(&"a".repeat(2048), false);
        mid_smuggle.extend_from_slice(format!("STRIPE_KEY={key}\n").as_bytes());
        mid_smuggle.extend_from_slice(&encode_utf16le(&"b".repeat(2048), false));
        assert_eq!(detect_utf16(&mid_smuggle), None);

        // 4. Mixed `high_nuls` / `low_nuls` or `high_nuls` + unpadded ASCII in `cjk_text`.
        let mut mixed_low = Vec::new();
        mixed_low.extend_from_slice(b"0\x00");
        mixed_low.extend_from_slice(&b"\x00a".repeat(8));
        mixed_low.extend_from_slice(&encode_utf16be("支付意图的创建与确认", false));
        assert_eq!(detect_utf16(&mixed_low), None);

        let mut cjk_plus_ascii =
            encode_utf16be("支付意图的创建与确认。支付意图的创建与确认。", false);
        cjk_plus_ascii.extend_from_slice(&b"\x00a".repeat(4));
        cjk_plus_ascii.extend_from_slice(format!("STRIPE_KEY={key}\n").as_bytes());
        assert_eq!(detect_utf16(&cjk_plus_ascii), None);
    }

    #[test]
    fn detects_bomless_hiragana_and_accented_latin1_above_15_percent() {
        let hiragana = "あいうえおん。";
        {
            let encoded = encode_utf16le(hiragana, false);
            assert_eq!(detect_utf16(&encoded), Some(TextEncoding::Utf16Le));
            assert_eq!(decode_text_strict(&encoded).unwrap().text, hiragana);
        }
        {
            let encoded = encode_utf16be(hiragana, false);
            assert_eq!(detect_utf16(&encoded), Some(TextEncoding::Utf16Be));
            assert_eq!(decode_text_strict(&encoded).unwrap().text, hiragana);
        }

        // >15% accented Latin-1 (`0x00A0..=0x00FF`) in BOM-less UTF-16LE and UTF-16BE.
        let latin1 = "café résumé naïve über façade crème brûlée\n";
        {
            let encoded = encode_utf16le(latin1, false);
            assert_eq!(detect_utf16(&encoded), Some(TextEncoding::Utf16Le));
            assert_eq!(decode_text_strict(&encoded).unwrap().text, latin1);
        }
        {
            let encoded = encode_utf16be(latin1, false);
            assert_eq!(detect_utf16(&encoded), Some(TextEncoding::Utf16Be));
            assert_eq!(decode_text_strict(&encoded).unwrap().text, latin1);
        }
    }
}
