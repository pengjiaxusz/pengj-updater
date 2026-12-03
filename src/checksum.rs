//! FIPS 180-4 SHA-256 计算与 `SHA256SUMS.txt` 校验器。
//!
//! 本模块采用纯 Rust 零第三方依赖实现标准 SHA-256 算法，
//! 严格对齐全生态发布流水线的 `SHA256SUMS.txt` 校验契约。

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::error::{UpdateError, UpdateResult};

/// 默认校验清单文件名（随每次 GitHub Release 上传）。
pub const CHECKSUM_MANIFEST_NAME: &str = "SHA256SUMS.txt";

/// 纯 Rust 零依赖 FIPS 180-4 SHA-256 计算，返回 64 位小写十六进制摘要。
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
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

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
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

    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}

/// 解析标准 `SHA256SUMS.txt` 清单。
///
/// 兼容 `sha256sum` 的双空格、`*filename` 二进制标记、`./filename` 相对前缀、
/// 注释行（`#`）与大小写十六进制摘要。
#[must_use]
pub fn parse_sha256sums(content: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(rest) = parts.next() else {
            continue;
        };
        let filename = rest.trim().trim_start_matches('*').trim_start_matches("./");
        if hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) && !filename.is_empty() {
            map.insert(filename.to_string(), hash.to_ascii_lowercase());
        }
    }
    map
}

/// 校验字节内容的 SHA-256 是否与预期十六进制摘要完全一致。
pub fn verify_sha256(asset: &str, bytes: &[u8], expected_hex: &str) -> UpdateResult<String> {
    let actual = sha256_hex(bytes);
    let expected = expected_hex.trim().to_ascii_lowercase();
    if actual != expected {
        return Err(UpdateError::ChecksumMismatch {
            asset: asset.to_string(),
            expected,
            actual,
        });
    }
    Ok(actual)
}

/// SHA-256 完整性校验器，封装摘要计算、清单解析与资产校验契约。
#[derive(Debug, Default, Clone, Copy)]
pub struct ChecksumVerifier;

impl ChecksumVerifier {
    /// 计算字节切片的小写 SHA-256 十六进制摘要。
    #[must_use]
    pub fn compute_hex(bytes: &[u8]) -> String {
        sha256_hex(bytes)
    }

    /// 解析 `SHA256SUMS.txt` 文本为 `资产名 -> 小写 SHA-256` 映射表。
    #[must_use]
    pub fn parse_manifest(content: &str) -> BTreeMap<String, String> {
        parse_sha256sums(content)
    }

    /// 校验内存字节与指定十六进制摘要是否一致。
    pub fn verify_bytes(asset: &str, bytes: &[u8], expected_hex: &str) -> UpdateResult<String> {
        verify_sha256(asset, bytes, expected_hex)
    }

    /// 在 `SHA256SUMS.txt` 清单中查找目标资产的预期摘要并执行校验。
    pub fn verify_against_manifest(
        asset: &str,
        bytes: &[u8],
        manifest_content: &str,
    ) -> UpdateResult<String> {
        let entries = Self::parse_manifest(manifest_content);
        let expected = entries
            .get(asset)
            .ok_or_else(|| UpdateError::MissingChecksum(asset.to_string()))?;
        Self::verify_bytes(asset, bytes, expected)
    }

    /// 读取本地文件并校验其 SHA-256 摘要。
    pub fn verify_file(asset: &str, path: &Path, expected_hex: &str) -> UpdateResult<String> {
        let bytes = fs::read(path)?;
        Self::verify_bytes(asset, &bytes, expected_hex)
    }
}
