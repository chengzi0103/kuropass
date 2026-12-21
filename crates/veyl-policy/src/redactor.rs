use std::collections::HashSet;

use aho_corasick::{AhoCorasick, MatchKind};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;

/// Streaming Aho-Corasick secret redactor with a sliding tail buffer
/// so secrets split across arbitrary `read()` chunk boundaries cannot leak.
pub struct StreamingRedactor {
    ac: Option<AhoCorasick>,
    replacements: Vec<String>,
    max_pattern_len: usize,
    patterns_have_newline: bool,
    buf: Vec<u8>,
    pub redaction_count: usize,
}

impl StreamingRedactor {
    pub fn new(secrets: &[(String, String)]) -> Self {
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut replacements: Vec<String> = Vec::new();
        let mut seen: HashSet<Vec<u8>> = HashSet::new();
        let mut max_pattern_len = 0usize;

        for (handle, raw_value) in secrets {
            if raw_value.len() < 4 {
                continue;
            }
            let tag = format!("[REDACTED:veyl:{handle}]");
            let variants = [
                raw_value.as_bytes().to_vec(),
                STANDARD.encode(raw_value.as_bytes()).into_bytes(),
                URL_SAFE_NO_PAD.encode(raw_value.as_bytes()).into_bytes(),
                percent_encode_rfc3986(raw_value.as_bytes()).into_bytes(),
            ];
            for variant in variants {
                if variant.len() >= 4 && seen.insert(variant.clone()) {
                    max_pattern_len = max_pattern_len.max(variant.len());
                    patterns.push(variant);
                    replacements.push(tag.clone());
                }
            }
        }

        let patterns_have_newline = patterns.iter().any(|p| p.contains(&b'\n'));
        let ac = if patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasick::builder()
                    .match_kind(MatchKind::LeftmostLongest)
                    .build(&patterns)
                    .expect("valid aho-corasick patterns"),
            )
        };

        Self {
            ac,
            replacements,
            max_pattern_len,
            patterns_have_newline,
            buf: Vec::new(),
            redaction_count: 0,
        }
    }

    /// Feeds a stream chunk and emits bytes guaranteed to contain zero leaked secret prefixes.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.buf.extend_from_slice(chunk);

        let Some(ref ac) = self.ac else {
            return std::mem::take(&mut self.buf);
        };
        if self.max_pattern_len <= 1 {
            return self.finish();
        }

        let mut out = Vec::new();

        // Complete lines ending in `\n` cannot span across a newline when no pattern has `\n`,
        // so flush complete redacted lines immediately (e.g., server startup banners).
        if !self.patterns_have_newline {
            if let Some(last_nl) = self.buf.iter().rposition(|&b| b == b'\n') {
                let mut cursor = 0usize;
                for m in ac.find_iter(&self.buf[..=last_nl]) {
                    out.extend_from_slice(&self.buf[cursor..m.start()]);
                    out.extend_from_slice(self.replacements[m.pattern().as_usize()].as_bytes());
                    self.redaction_count += 1;
                    cursor = m.end();
                }
                out.extend_from_slice(&self.buf[cursor..=last_nl]);
                self.buf.drain(..=last_nl);
            }
        }

        let tail_reserve = self.max_pattern_len - 1;

        loop {
            if self.buf.len() <= tail_reserve {
                break;
            }
            let safe_limit = self.buf.len() - tail_reserve;

            match ac.find(&self.buf) {
                Some(m) if m.start() < safe_limit => {
                    out.extend_from_slice(&self.buf[..m.start()]);
                    out.extend_from_slice(self.replacements[m.pattern().as_usize()].as_bytes());
                    self.redaction_count += 1;
                    self.buf.drain(..m.end());
                }
                _ => {
                    out.extend_from_slice(&self.buf[..safe_limit]);
                    self.buf.drain(..safe_limit);
                    break;
                }
            }
        }

        out
    }

    /// Flushes remaining buffered bytes at EOF after redacting any trailing secret matches.
    pub fn finish(&mut self) -> Vec<u8> {
        let Some(ref ac) = self.ac else {
            return std::mem::take(&mut self.buf);
        };

        let mut out = Vec::with_capacity(self.buf.len());
        let mut cursor = 0usize;
        for m in ac.find_iter(&self.buf) {
            out.extend_from_slice(&self.buf[cursor..m.start()]);
            out.extend_from_slice(self.replacements[m.pattern().as_usize()].as_bytes());
            self.redaction_count += 1;
            cursor = m.end();
        }
        out.extend_from_slice(&self.buf[cursor..]);
        self.buf.clear();
        out
    }
}

fn percent_encode_rfc3986(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for &b in input {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_chunked(redactor_seed: &[(String, String)], input: &[u8], chunk_size: usize) -> (Vec<u8>, usize) {
        let mut redactor = StreamingRedactor::new(redactor_seed);
        let mut out = Vec::new();
        for chunk in input.chunks(chunk_size) {
            out.extend_from_slice(&redactor.push(chunk));
        }
        out.extend_from_slice(&redactor.finish());
        (out, redactor.redaction_count)
    }

    #[test]
    fn sec03_streaming_redactor_chunk_boundaries() {
        let secret = "sk_live+Secret/Key=2026!".to_string();
        let b64 = STANDARD.encode(secret.as_bytes());
        let b64u = URL_SAFE_NO_PAD.encode(secret.as_bytes());
        let url_enc = percent_encode_rfc3986(secret.as_bytes());

        let seeds = vec![("stripe_live".to_string(), secret.clone())];
        let full_log = format!(
            "HEAD raw={secret} mid1 b64={b64} mid2 b64u={b64u} mid3 url={url_enc} TAIL\n"
        );
        let expected = "HEAD raw=[REDACTED:veyl:stripe_live] mid1 b64=[REDACTED:veyl:stripe_live] mid2 b64u=[REDACTED:veyl:stripe_live] mid3 url=[REDACTED:veyl:stripe_live] TAIL\n";

        // Test 1-byte, 3-byte, and mid-secret split boundaries
        for chunk_size in [1usize, 3, 7, 13, 19] {
            let (out, count) = run_chunked(&seeds, full_log.as_bytes(), chunk_size);
            let out_str = String::from_utf8(out).unwrap();
            assert_eq!(out_str, expected, "mismatch at chunk_size={chunk_size}");
            assert_eq!(count, 4);
            assert!(!out_str.contains(&secret));
            assert!(!out_str.contains(&b64));
            assert!(!out_str.contains(&b64u));
            assert!(!out_str.contains(&url_enc));
        }
    }

    #[test]
    fn complete_lines_flush_immediately_and_1byte_chunks_still_redact() {
        let secret = "sk_test_LongStripeTestSecretValueThatExceedsBannerLength123456".to_string();
        let b64 = STANDARD.encode(secret.as_bytes());
        let seeds = vec![("stripe_test".to_string(), secret.clone())];

        let mut redactor = StreamingRedactor::new(&seeds);
        let banner = b"Node server listening at http://localhost:4242!\n";
        let flushed = redactor.push(banner);
        assert_eq!(flushed, banner);

        let leaked_line = format!("debug token raw={secret} b64={b64}\n");
        let mut out = Vec::new();
        for b in leaked_line.as_bytes().chunks(1) {
            out.extend_from_slice(&redactor.push(b));
        }
        out.extend_from_slice(&redactor.finish());
        let out_str = String::from_utf8(out).unwrap();
        assert_eq!(
            out_str,
            "debug token raw=[REDACTED:veyl:stripe_test] b64=[REDACTED:veyl:stripe_test]\n"
        );
        assert_eq!(redactor.redaction_count, 2);
    }
}
