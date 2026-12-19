//! Mirror of `api/src/config.ts deriveEncryptionKey` and `api/src/webhooks/crypto.ts`
//! (`encryptionKey`, `decrypt`, `webhookHeaderViews`, `webhookUrlHint`).
//!
//! Uses `ring` (already compiled into `nightmail-api` via `tokio-rustls`) for HKDF-SHA256 and
//! AES-256-GCM. Derived keys are stored inside `ring::aead::LessSafeKey`; raw root secrets are
//! never retained, logged, or formatted by `Debug`.

use std::fmt;
use std::sync::Arc;

use axum::http::StatusCode;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::respond::Failure;

const HKDF_SALT: &[u8] = b"opensend:keys:v1";
const HKDF_INFO: &[u8] = b"webhook-encryption";
const KEY_ROTATION_MESSAGE: &str = "The webhook secret cannot be decrypted with configured keys. Restore its encryption key or rotate the webhook secret.";

struct KeyEntry {
    /// First 16 lowercase hex chars of `SHA-256(raw_key)` (`encryptionKey().id` in crypto.ts).
    id: String,
    /// Full `SHA-256(raw_key)` digest for equality checks without retaining the raw 32-byte key.
    fingerprint: [u8; 32],
    aead: LessSafeKey,
}

impl KeyEntry {
    fn from_raw(raw: [u8; 32]) -> Option<Self> {
        let digest = Sha256::digest(raw);
        let mut fingerprint = [0u8; 32];
        fingerprint.copy_from_slice(&digest);
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut id = String::with_capacity(16);
        for &byte in &fingerprint[..8] {
            id.push(HEX[(byte >> 4) as usize] as char);
            id.push(HEX[(byte & 0x0f) as usize] as char);
        }
        let unbound = UnboundKey::new(&AES_256_GCM, &raw).ok()?;
        Some(Self {
            id,
            fingerprint,
            aead: LessSafeKey::new(unbound),
        })
    }

    fn decrypt(&self, iv: &[u8; 12], ciphertext_and_tag: &[u8], binding: &[u8]) -> Option<String> {
        let mut buf = ciphertext_and_tag.to_vec();
        let nonce = Nonce::assume_unique_for_key(*iv);
        let plain = self
            .aead
            .open_in_place(nonce, Aad::from(binding), &mut buf)
            .ok()?;
        Some(String::from_utf8_lossy(plain).into_owned())
    }
}

/// Active and optional previous AES-256-GCM keys for decrypting stored webhook headers and
/// endpoint targets (`operation_webhooks.encrypted_headers`, `mailbox_webhooks.encrypted_headers`,
/// `mailbox_webhooks.encrypted_target`).
#[derive(Clone)]
pub struct WebhookKeys {
    current: Arc<KeyEntry>,
    previous: Option<Arc<KeyEntry>>,
}

impl fmt::Debug for WebhookKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookKeys")
            .field("current_id", &self.current.id)
            .field("has_previous", &self.previous.is_some())
            .finish()
    }
}

impl PartialEq for WebhookKeys {
    fn eq(&self, other: &Self) -> bool {
        self.current.fingerprint == other.current.fingerprint
            && self.previous.as_ref().map(|k| k.fingerprint)
                == other.previous.as_ref().map(|k| k.fingerprint)
    }
}

struct KeyLen32;

impl hkdf::KeyType for KeyLen32 {
    fn len(&self) -> usize {
        32
    }
}

/// `api/src/config.ts deriveEncryptionKey`: `hkdfSync('sha256', secret, 'opensend:keys:v1', 'webhook-encryption', 32)`.
pub(crate) fn derive_hkdf(secret: &[u8]) -> Option<[u8; 32]> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, HKDF_SALT);
    let prk = salt.extract(secret);
    let okm = prk.expand(&[HKDF_INFO], KeyLen32).ok()?;
    let mut out = [0u8; 32];
    okm.fill(&mut out).ok()?;
    Some(out)
}

/// Decodes a 64-hex-char AES-256 key (`ENCRYPTION_KEY`).
pub(crate) fn decode_hex_key(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = decode_hex(hex)?;
    bytes.try_into().ok()
}

impl WebhookKeys {
    pub(crate) fn from_raw(current: [u8; 32], previous: Option<[u8; 32]>) -> Option<Self> {
        let current = Arc::new(KeyEntry::from_raw(current)?);
        let previous = match previous {
            Some(raw) => Some(Arc::new(KeyEntry::from_raw(raw)?)),
            None => None,
        };
        Some(Self { current, previous })
    }

    /// Mirrors `api/src/webhooks/crypto.ts decrypt`. Supports versioned `v1.<id>.<iv>.<ct>` and
    /// legacy `<iv>.<ct>` envelopes.
    pub(crate) fn decrypt(&self, ciphertext: &str, binding: &str) -> Result<String, Failure> {
        let fail = || {
            Failure::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "KEY_ROTATION_REQUIRED",
                KEY_ROTATION_MESSAGE,
            )
        };
        let parts: Vec<&str> = ciphertext.split('.').collect();
        let (versioned_id, iv_hex, val_hex) = match parts.as_slice() {
            ["v1", id, iv, val] => (Some(*id), *iv, *val),
            [iv, val] => (None, *iv, *val),
            _ => return Err(fail()),
        };
        if iv_hex.len() != 24
            || val_hex.len() < 32
            || !val_hex.len().is_multiple_of(2)
            || !iv_hex.bytes().all(|b| b.is_ascii_hexdigit())
            || !val_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(fail());
        }
        let iv_bytes = decode_hex(iv_hex).ok_or_else(fail)?;
        let iv: [u8; 12] = iv_bytes.try_into().map_err(|_| fail())?;
        let val_bytes = decode_hex(val_hex).ok_or_else(fail)?;
        let aad = binding.as_bytes();
        let candidates = [Some(self.current.as_ref()), self.previous.as_deref()];
        for candidate in candidates.into_iter().flatten() {
            if let Some(id) = versioned_id
                && candidate.id != id
            {
                continue;
            }
            if let Some(plain) = candidate.decrypt(&iv, &val_bytes, aad) {
                return Ok(plain);
            }
        }
        Err(fail())
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    let (pairs, rest) = hex.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi, lo] in pairs {
        out.push((hex_nibble(hi)? << 4) | hex_nibble(lo)?);
    }
    Some(out)
}

/// Last 4 UTF-16 code units matching JavaScript `value.slice(-4)` (used by `webhookUrlHint` and
/// `webhookHeaderViews`). Valid UTF-8 scalar values cannot produce lone surrogates unless the slice
/// boundary falls mid-pair, in which case `from_utf16_lossy` replaces the lone trailing half with U+FFFD.
fn js_slice_last4(value: &str) -> String {
    if value.is_ascii() {
        let start = value.len().saturating_sub(4);
        return value[start..].to_owned();
    }
    let units: Vec<u16> = value.encode_utf16().collect();
    let start = units.len().saturating_sub(4);
    String::from_utf16_lossy(&units[start..])
}

/// `api/src/core/access.ts webhookUrlHint`: `'••••' + url.slice(-4)`.
pub(crate) fn webhook_url_hint(url: &str) -> String {
    format!("••••{}", js_slice_last4(url))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredHeaders {
    headers: Vec<StoredHeader>,
    updated_at: String,
}

#[derive(Deserialize)]
struct StoredHeader {
    name: String,
    value: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HeaderView<'a> {
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    updated_at: Option<&'a str>,
}

/// Mirrors `api/src/webhooks/crypto.ts webhookHeaderViews`, returning the compact JSON array string.
pub(crate) fn webhook_header_views_json(
    keys: &WebhookKeys,
    ciphertext: Option<&str>,
    binding: &str,
    manage: bool,
) -> Result<String, Failure> {
    let Some(ct) = ciphertext else {
        return Ok("[]".to_owned());
    };
    let plain = keys.decrypt(ct, &format!("{binding}:headers"))?;
    let stored: StoredHeaders = serde_json::from_str(&plain).map_err(|_| Failure::internal())?;
    let views: Vec<HeaderView<'_>> = stored
        .headers
        .iter()
        .map(|h| {
            if manage {
                let utf16_len = if h.value.is_ascii() {
                    h.value.len()
                } else {
                    h.value.encode_utf16().count()
                };
                let tail = if utf16_len > 8 {
                    js_slice_last4(&h.value)
                } else {
                    String::new()
                };
                HeaderView {
                    name: &h.name,
                    hint: Some(format!("••••{tail}")),
                    updated_at: Some(&stored.updated_at),
                }
            } else {
                HeaderView {
                    name: &h.name,
                    hint: None,
                    updated_at: None,
                }
            }
        })
        .collect();
    serde_json::to_string(&views).map_err(|_| Failure::internal())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_node_hkdf_and_aes_gcm_vectors() {
        let derived = derive_hkdf(b"test-root-secret-0123456789abcdef").unwrap();
        let expected =
            decode_hex_key("7fa07ecbb2fdc4a57e4d7a5f0b51cfbc3d2068fbb5c33c4b099f7027f8e33aa6")
                .unwrap();
        assert_eq!(derived, expected);
        let prev = decode_hex_key(&"fe".repeat(32)).unwrap();
        let keys = WebhookKeys::from_raw(derived, Some(prev)).unwrap();
        assert_eq!(keys.current.id, "be8569c24dffdd6f");

        let versioned = "v1.be8569c24dffdd6f.00112233445566778899aabb.e2a3f9e8df2d76d7bf0f55c5656e151d0a62c19d12ca8e5753600b7969aebdb7b7de2df680ced80eb017a54f10534e0dd1b32c2176d8d95d6092977fba499c780c0a0eef2ab6120c5c272d8222003010a04bd14b2570f965652fbcaa95ef1b80d63f9481435d3ca7c5b5a4bc8b2e8d386c66b02eca478b648b86cfb50c1b840c8e60a6c8d2f602ed43477c32e78da9eadec03c220ea52da2d97b673f152a36c5a2855b7941658ea1b2309e8c412c7328642f8c8dc0445a344a2c08f087491907fafe6e6fb563c6ff7517";
        let managed =
            webhook_header_views_json(&keys, Some(versioned), "ws_1:live:wh_1", true).unwrap();
        assert_eq!(
            managed,
            r#"[{"name":"Authorization","hint":"••••1234","updatedAt":"2026-12-18T00:00:00.000Z"},{"name":"X-Short","hint":"••••","updatedAt":"2026-12-18T00:00:00.000Z"},{"name":"X-Emoji","hint":"••••89😀","updatedAt":"2026-12-18T00:00:00.000Z"}]"#
        );
        let reader =
            webhook_header_views_json(&keys, Some(versioned), "ws_1:live:wh_1", false).unwrap();
        assert_eq!(
            reader,
            r#"[{"name":"Authorization"},{"name":"X-Short"},{"name":"X-Emoji"}]"#
        );

        let legacy = "00112233445566778899aabb.e2bdfbec5673ea4c5adcb159791152cd90c62dde7e4862db696966205cabfb766c";
        assert_eq!(
            keys.decrypt(legacy, "ws_1:endpoint:con_1").unwrap(),
            "alice@example.com"
        );
        let err = keys.decrypt(legacy, "ws_2:endpoint:con_1").unwrap_err();
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.code, "KEY_ROTATION_REQUIRED");
        assert_eq!(
            keys.decrypt("v1.0000000000000000.00112233445566778899aabb.00", "x")
                .unwrap_err()
                .code,
            "KEY_ROTATION_REQUIRED"
        );
        assert_eq!(webhook_url_hint("https://example.com/hook"), "••••hook");
        assert_eq!(webhook_url_hint("ab"), "••••ab");
        let dbg = format!("{keys:?}");
        assert!(dbg.contains("be8569c24dffdd6f"));
        assert!(!dbg.contains("7fa07ecb"));
    }
}
