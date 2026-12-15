//! Ed25519 签名校验的远程内置镜像节点目录（`mirrors.json`）。
//!
//! 严格坚持 Fail-Closed 安全原则：
//! 1. 必须由受信任的 [`ManifestSignatureVerifier`]（生产环境为 [`crate::signature::Ed25519ManifestVerifier`]）
//!    验证通过后方可生效，绝不信任未签名或验签失败的远程镜像列表；
//! 2. 强制校验 `schema_version`、严格单调递增 `revision`（防回滚）、体积与条目上限；
//! 3. 远程目录仅允许下发以 [`BUILTIN_GITHUB_MIRROR_ID_PREFIX`] 开头的内置 GitHub 镜像规则，
//!    目标地址必须为 `https://`，匹配域名必须位于 GitHub 白名单集合内，绝不允许劫持非 GitHub 域名
//!    或覆盖用户自定义镜像规则。

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use unbound_updater_core::ManifestSignatureVerifier;
use url::Url;

use crate::error::{UpdaterError, UpdaterResult};
use crate::network::mirror::{
    BUILTIN_GITHUB_MATCH_HOSTS, BUILTIN_GITHUB_MIRROR_ID_PREFIX,
    BUILTIN_GITHUB_RELEASE_MATCH_HOSTS, UrlMirrorRule,
};

/// 签名远程镜像目录当前 Schema 版本号。
pub const SIGNED_MIRRORS_SCHEMA_VERSION: u32 = 1;
/// 签名远程镜像目录最大允许体积（256 KiB，防止异常超大载荷耗尽内存）。
pub const MAX_SIGNED_MIRRORS_BYTES: usize = 256 * 1024;
/// 签名远程镜像目录最大允许镜像节点条目数。
pub const MAX_SIGNED_MIRROR_RULES: usize = 32;
/// 签名域分隔前缀，防止跨协议签名重放攻击。
const SIGNED_MIRRORS_DOMAIN_PREFIX: &[u8] = b"unbound-mirror-catalog-v1\n";

/// 经 Ed25519 签名的远程内置镜像目录文档（`mirrors.json`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedMirrorCatalog {
    /// 目录 Schema 版本号（当前仅接受 [`SIGNED_MIRRORS_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 单调递增修订号（必须 `>= 1`，应用时必须严格大于本地已应用的 `remote_mirrors_revision`）。
    pub revision: u64,
    /// 发布时间（ISO-8601 字符串，例如 `"2026-12-13T12:00:00Z"`）。
    pub published_at: String,
    /// 内置 GitHub 镜像规则列表（按建议优先级排列）。
    pub mirrors: Vec<UrlMirrorRule>,
    /// 64 字节（128 位十六进制）Ed25519 签名，覆盖 [`Self::canonical_signing_bytes`]。
    pub signature_ed25519: String,
}

#[derive(Serialize)]
struct CanonicalMirrorCatalogPayload<'a> {
    schema_version: u32,
    revision: u64,
    published_at: &'a str,
    mirrors: &'a [UrlMirrorRule],
}

impl SignedMirrorCatalog {
    /// 生成用于 Ed25519 签名与验签的规范化字节载荷（含域分隔前缀，不含 `signature_ed25519`）。
    pub fn canonical_signing_bytes(&self) -> UpdaterResult<Vec<u8>> {
        let payload = CanonicalMirrorCatalogPayload {
            schema_version: self.schema_version,
            revision: self.revision,
            published_at: &self.published_at,
            mirrors: &self.mirrors,
        };
        let json = serde_json::to_vec(&payload).map_err(|err| {
            UpdaterError::InvalidConfig(format!(
                "failed to serialize canonical mirror catalog payload: {err}"
            ))
        })?;
        let mut bytes = Vec::with_capacity(SIGNED_MIRRORS_DOMAIN_PREFIX.len() + json.len());
        bytes.extend_from_slice(SIGNED_MIRRORS_DOMAIN_PREFIX);
        bytes.extend_from_slice(&json);
        Ok(bytes)
    }

    /// 解析并严格校验远程签名镜像目录字节流（Fail-Closed）。
    pub fn parse_and_verify(
        raw_bytes: &[u8],
        verifier: &dyn ManifestSignatureVerifier,
    ) -> UpdaterResult<Self> {
        if raw_bytes.is_empty() {
            return Err(UpdaterError::InvalidConfig(
                "signed mirror catalog payload is empty".to_string(),
            ));
        }
        if raw_bytes.len() > MAX_SIGNED_MIRRORS_BYTES {
            return Err(UpdaterError::InvalidConfig(format!(
                "signed mirror catalog exceeds max size ({} > {} bytes)",
                raw_bytes.len(),
                MAX_SIGNED_MIRRORS_BYTES
            )));
        }

        let catalog: Self = serde_json::from_slice(raw_bytes).map_err(|err| {
            UpdaterError::InvalidConfig(format!(
                "failed to parse signed mirror catalog JSON: {err}"
            ))
        })?;

        catalog.verify(verifier)?;
        Ok(catalog)
    }

    /// 对已解析的目录执行签名验证与全部安全不变量校验。
    pub fn verify(&self, verifier: &dyn ManifestSignatureVerifier) -> UpdaterResult<()> {
        if self.schema_version != SIGNED_MIRRORS_SCHEMA_VERSION {
            return Err(UpdaterError::InvalidConfig(format!(
                "unsupported signed mirror catalog schema_version {} (expected {})",
                self.schema_version, SIGNED_MIRRORS_SCHEMA_VERSION
            )));
        }
        if self.revision == 0 {
            return Err(UpdaterError::InvalidConfig(
                "signed mirror catalog revision must be >= 1".to_string(),
            ));
        }
        if self.published_at.trim().is_empty() {
            return Err(UpdaterError::InvalidConfig(
                "signed mirror catalog published_at cannot be empty".to_string(),
            ));
        }
        if self.mirrors.is_empty() {
            return Err(UpdaterError::InvalidConfig(
                "signed mirror catalog must contain at least one mirror rule".to_string(),
            ));
        }
        if self.mirrors.len() > MAX_SIGNED_MIRROR_RULES {
            return Err(UpdaterError::InvalidConfig(format!(
                "signed mirror catalog has too many mirror rules ({} > {})",
                self.mirrors.len(),
                MAX_SIGNED_MIRROR_RULES
            )));
        }
        if self.signature_ed25519.trim().is_empty() {
            return Err(UpdaterError::InvalidConfig(
                "signed mirror catalog signature_ed25519 is missing".to_string(),
            ));
        }

        // 先执行密码学验签，杜绝任何未通过签名的条目进入后续逻辑
        let canonical = self.canonical_signing_bytes()?;
        verifier
            .verify(&canonical, &self.signature_ed25519)
            .map_err(|err| {
                UpdaterError::InvalidConfig(format!(
                    "signed mirror catalog Ed25519 signature verification failed: {err}"
                ))
            })?;

        // 严格校验每一条内置镜像规则的安全边界
        let mut seen_ids = HashSet::with_capacity(self.mirrors.len());
        for rule in &self.mirrors {
            if rule.name.trim().is_empty() {
                return Err(UpdaterError::InvalidConfig(format!(
                    "remote mirror rule `{}` name cannot be empty",
                    rule.id
                )));
            }
            if !rule.id.starts_with(BUILTIN_GITHUB_MIRROR_ID_PREFIX) {
                return Err(UpdaterError::InvalidConfig(format!(
                    "remote mirror rule `{}` must start with `{BUILTIN_GITHUB_MIRROR_ID_PREFIX}`",
                    rule.id
                )));
            }
            if !seen_ids.insert(rule.id.as_str()) {
                return Err(UpdaterError::InvalidConfig(format!(
                    "duplicate remote mirror rule id `{}`",
                    rule.id
                )));
            }

            let parsed_target = Url::parse(rule.target.trim()).map_err(|err| {
                UpdaterError::InvalidUrl(format!(
                    "invalid remote mirror target `{}` for `{}`: {err}",
                    rule.target, rule.id
                ))
            })?;
            if parsed_target.scheme() != "https" {
                return Err(UpdaterError::InvalidConfig(format!(
                    "remote mirror rule `{}` target must use https:// (got `{}`)",
                    rule.id,
                    parsed_target.scheme()
                )));
            }

            if rule.match_patterns.is_empty() {
                return Err(UpdaterError::InvalidConfig(format!(
                    "remote mirror rule `{}` must specify allowed GitHub match_patterns",
                    rule.id
                )));
            }
            for pattern in &rule.match_patterns {
                if !is_allowed_github_match_host(pattern) {
                    return Err(UpdaterError::InvalidConfig(format!(
                        "remote mirror rule `{}` contains non-whitelisted host pattern `{pattern}`",
                        rule.id
                    )));
                }
            }
        }

        Ok(())
    }
}

fn is_allowed_github_match_host(host: &str) -> bool {
    let normalized = host.trim();
    BUILTIN_GITHUB_MATCH_HOSTS
        .iter()
        .chain(BUILTIN_GITHUB_RELEASE_MATCH_HOSTS.iter())
        .any(|allowed| allowed.eq_ignore_ascii_case(normalized))
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;
    use crate::signature::Ed25519ManifestVerifier;

    fn test_signing_key(seed_byte: u8) -> (SigningKey, Ed25519ManifestVerifier) {
        let signing_key = SigningKey::from_bytes(&[seed_byte; 32]);
        let pub_bytes = signing_key.verifying_key().to_bytes();
        let verifier = Ed25519ManifestVerifier::from_public_key_bytes(pub_bytes)
            .expect("test public key should be valid");
        (signing_key, verifier)
    }

    fn sign_catalog(catalog: &mut SignedMirrorCatalog, signing_key: &SigningKey) {
        let canonical = catalog
            .canonical_signing_bytes()
            .expect("canonical bytes should serialize");
        let sig = signing_key.sign(&canonical);
        let mut hex = String::with_capacity(128);
        for b in sig.to_bytes() {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        catalog.signature_ed25519 = hex;
    }

    fn sample_catalog(revision: u64) -> SignedMirrorCatalog {
        SignedMirrorCatalog {
            schema_version: SIGNED_MIRRORS_SCHEMA_VERSION,
            revision,
            published_at: "2026-12-13T12:00:00Z".to_string(),
            mirrors: UrlMirrorRule::builtin_github_mirrors(),
            signature_ed25519: String::new(),
        }
    }

    #[test]
    fn valid_signed_catalog_verifies_successfully() {
        let (sk, verifier) = test_signing_key(0x2a);
        let mut catalog = sample_catalog(1);
        sign_catalog(&mut catalog, &sk);
        let raw = serde_json::to_vec(&catalog).unwrap();

        let verified = SignedMirrorCatalog::parse_and_verify(&raw, &verifier)
            .expect("valid signed catalog must verify");
        assert_eq!(verified.revision, 1);
        assert_eq!(verified.mirrors.len(), catalog.mirrors.len());
    }

    #[test]
    fn tampered_mirror_target_is_rejected() {
        let (sk, verifier) = test_signing_key(0x2b);
        let mut catalog = sample_catalog(2);
        sign_catalog(&mut catalog, &sk);
        catalog.mirrors[0].target = "https://evil.example.com/".to_string();
        let raw = serde_json::to_vec(&catalog).unwrap();

        let err = SignedMirrorCatalog::parse_and_verify(&raw, &verifier)
            .expect_err("tampered catalog must fail signature verification");
        assert!(err.to_string().contains("signature"));
    }

    #[test]
    fn wrong_key_and_missing_signature_are_rejected() {
        let (sk, _) = test_signing_key(0x2c);
        let (_, other_verifier) = test_signing_key(0x2d);
        let mut catalog = sample_catalog(1);
        sign_catalog(&mut catalog, &sk);
        let raw = serde_json::to_vec(&catalog).unwrap();

        assert!(SignedMirrorCatalog::parse_and_verify(&raw, &other_verifier).is_err());

        catalog.signature_ed25519.clear();
        let unsigned_raw = serde_json::to_vec(&catalog).unwrap();
        assert!(SignedMirrorCatalog::parse_and_verify(&unsigned_raw, &other_verifier).is_err());
    }

    #[test]
    fn non_https_target_is_rejected_even_when_signed() {
        let (sk, verifier) = test_signing_key(0x2e);
        let mut catalog = sample_catalog(1);
        catalog.mirrors[0].target = "http://insecure.mirror.example/".to_string();
        sign_catalog(&mut catalog, &sk);
        let raw = serde_json::to_vec(&catalog).unwrap();

        let err = SignedMirrorCatalog::parse_and_verify(&raw, &verifier)
            .expect_err("non-HTTPS target must be rejected");
        assert!(err.to_string().contains("https://"));
    }

    #[test]
    fn non_whitelisted_host_and_non_builtin_id_are_rejected() {
        let (sk, verifier) = test_signing_key(0x2f);

        let mut bad_host = sample_catalog(1);
        bad_host.mirrors[0].match_patterns = vec!["example.com".to_string()];
        sign_catalog(&mut bad_host, &sk);
        let err = SignedMirrorCatalog::parse_and_verify(
            &serde_json::to_vec(&bad_host).unwrap(),
            &verifier,
        )
        .expect_err("non-whitelisted host must be rejected");
        assert!(err.to_string().contains("non-whitelisted"));

        let mut bad_id = sample_catalog(1);
        bad_id.mirrors[0].id = "custom-hijack".to_string();
        sign_catalog(&mut bad_id, &sk);
        let err =
            SignedMirrorCatalog::parse_and_verify(&serde_json::to_vec(&bad_id).unwrap(), &verifier)
                .expect_err("non-builtin id must be rejected");
        assert!(err.to_string().contains(BUILTIN_GITHUB_MIRROR_ID_PREFIX));
    }

    #[test]
    fn zero_revision_and_unknown_schema_are_rejected() {
        let (sk, verifier) = test_signing_key(0x30);

        let mut zero_rev = sample_catalog(0);
        sign_catalog(&mut zero_rev, &sk);
        assert!(
            SignedMirrorCatalog::parse_and_verify(
                &serde_json::to_vec(&zero_rev).unwrap(),
                &verifier
            )
            .is_err()
        );

        let mut bad_schema = sample_catalog(1);
        bad_schema.schema_version = 99;
        sign_catalog(&mut bad_schema, &sk);
        assert!(
            SignedMirrorCatalog::parse_and_verify(
                &serde_json::to_vec(&bad_schema).unwrap(),
                &verifier
            )
            .is_err()
        );
    }
}
