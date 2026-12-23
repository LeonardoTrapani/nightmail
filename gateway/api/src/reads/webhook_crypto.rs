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
use ring::rand::{SecureRandom, SystemRandom};
use ring::{hkdf, hmac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::respond::Failure;

const HKDF_SALT: &[u8] = b"opensend:keys:v1";
const HKDF_INFO: &[u8] = b"webhook-encryption";
const PROTOCOL_PASSWORD_INFO: &[u8] = b"bane:protocol-password:v1";
const MAIL_OBJECT_INFO: &[u8] = b"bane:mail-object:v1";
const PREVIEW_IMAGE_INFO: &[u8] = b"bane:preview-image:v1";
const DOMAIN_CONNECT_RETURN_INFO: &[u8] = b"domain-connect-return:v1";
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

    fn encrypt(&self, iv: &[u8; 12], plaintext: &[u8], binding: &[u8]) -> Option<Vec<u8>> {
        let mut buf = plaintext.to_vec();
        let nonce = Nonce::assume_unique_for_key(*iv);
        self.aead
            .seal_in_place_append_tag(nonce, Aad::from(binding), &mut buf)
            .ok()?;
        Some(buf)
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

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn base64_encode(input: &[u8]) -> String {
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHA[((n >> 18) & 0x3f) as usize] as char);
        out.push(ALPHA[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHA[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHA[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some(u32::from(b - b'A')),
            b'a'..=b'z' => Some(u32::from(b - b'a' + 26)),
            b'0'..=b'9' => Some(u32::from(b - b'0' + 52)),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let (quads, _) = bytes.as_chunks::<4>();
    for (idx, &[a, b, c, d]) in quads.iter().enumerate() {
        let last = idx + 1 == quads.len();
        let v0 = val(a)?;
        let v1 = val(b)?;
        match (c, d) {
            (b'=', b'=') if last => out.push(((v0 << 2) | (v1 >> 4)) as u8),
            (c, b'=') if last => {
                let v2 = val(c)?;
                out.push(((v0 << 2) | (v1 >> 4)) as u8);
                out.push((((v1 & 0x0f) << 4) | (v2 >> 2)) as u8);
            }
            (c, d) => {
                let v2 = val(c)?;
                let v3 = val(d)?;
                out.push(((v0 << 2) | (v1 >> 4)) as u8);
                out.push((((v1 & 0x0f) << 4) | (v2 >> 2)) as u8);
                out.push((((v2 & 0x03) << 6) | v3) as u8);
            }
        }
    }
    Some(out)
}

/// Fills a fixed-size array with OS cryptographic randomness (`ring::rand::SystemRandom`).
pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N], Failure> {
    let rng = SystemRandom::new();
    let mut out = [0u8; N];
    rng.fill(&mut out).map_err(|_| Failure::internal())?;
    Ok(out)
}

/// `api/src/core/http.ts randomSecret`: prefix + 64 lowercase hex characters (32 random bytes).
pub(crate) fn random_secret(prefix: &str) -> Result<String, Failure> {
    let bytes = random_bytes::<32>()?;
    Ok(format!("{prefix}{}", encode_hex(&bytes)))
}

/// `api/src/webhooks/crypto.ts webhookSecret`: `whsec_` + standard base64 of 32 random bytes.
pub(crate) fn webhook_secret() -> Result<String, Failure> {
    let bytes = random_bytes::<32>()?;
    Ok(format!("whsec_{}", base64_encode(&bytes)))
}

/// `api/src/webhooks/crypto.ts hmac`: HMAC-SHA256 of `value` keyed with the 32 base64 bytes
/// after `whsec_`, returned as standard base64.
pub(crate) fn hmac_sha256_b64(secret: &str, value: &str) -> Result<String, Failure> {
    let raw = secret
        .strip_prefix("whsec_")
        .and_then(base64_decode)
        .filter(|bytes| bytes.len() == 32)
        .ok_or_else(|| {
            Failure::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "WEBHOOK_SECRET_ROTATION_REQUIRED",
                "Rotate this endpoint secret to enable Standard Webhooks signatures.",
            )
        })?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, &raw);
    let tag = hmac::sign(&key, value.as_bytes());
    Ok(base64_encode(tag.as_ref()))
}

struct ProtocolKey {
    fingerprint: [u8; 32],
    hmac: hmac::Key,
}

impl ProtocolKey {
    fn from_raw(raw: [u8; 32]) -> Self {
        let digest = Sha256::digest(raw);
        let mut fingerprint = [0u8; 32];
        fingerprint.copy_from_slice(&digest);
        Self {
            fingerprint,
            hmac: hmac::Key::new(hmac::HMAC_SHA256, &raw),
        }
    }
}

/// Constant-time comparison of two equal-length decoded hex strings (`ring::constant_time`).
pub(crate) fn constant_time_eq_hex(stored_hex: Option<&str>, candidate_hex: &str) -> bool {
    const MISSING: &str = "0000000000000000000000000000000000000000000000000000000000000000";
    let present = stored_hex.is_some();
    let Some(left) = decode_hex(stored_hex.unwrap_or(MISSING)) else {
        return false;
    };
    let Some(right) = decode_hex(candidate_hex) else {
        return false;
    };
    if left.len() != 32 || right.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in left.iter().zip(&right) {
        diff |= a ^ b;
    }
    std::hint::black_box(diff) == 0 && present
}

/// `api/src/mailbox/inboxes/passwords.ts passwordDigest` key derivation:
/// `hkdfSync('sha256', pepper, '', 'bane:protocol-password:v1', 32)`.
pub(crate) fn derive_protocol_password_key(secret: &[u8]) -> Option<[u8; 32]> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"");
    let prk = salt.extract(secret);
    let okm = prk.expand(&[PROTOCOL_PASSWORD_INFO], KeyLen32).ok()?;
    let mut out = [0u8; 32];
    okm.fill(&mut out).ok()?;
    Some(out)
}

/// `api/src/mailbox/object-route.ts` key derivation:
/// `hkdfSync('sha256', secret, '', 'bane:mail-object:v1', 32)`.
pub(crate) fn derive_mail_object_key(secret: &[u8]) -> Option<[u8; 32]> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"");
    let prk = salt.extract(secret);
    let okm = prk.expand(&[MAIL_OBJECT_INFO], KeyLen32).ok()?;
    let mut out = [0u8; 32];
    okm.fill(&mut out).ok()?;
    Some(out)
}

/// `api/src/sending/preview-images.ts linkTag` key derivation:
/// `hkdfSync('sha256', authSecret, '', 'bane:preview-image:v1', 32)` (empty salt).
pub(crate) fn derive_preview_image_key(secret: &[u8]) -> Option<[u8; 32]> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"");
    let prk = salt.extract(secret);
    let okm = prk.expand(&[PREVIEW_IMAGE_INFO], KeyLen32).ok()?;
    let mut out = [0u8; 32];
    okm.fill(&mut out).ok()?;
    Some(out)
}

/// `api/src/domains/connect.ts mac` key derivation:
/// `hkdfSync('sha256', authSecret, 'opensend:keys:v1', 'domain-connect-return:v1', 32)`.
pub(crate) fn derive_domain_connect_return_key(secret: &[u8]) -> Option<[u8; 32]> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, HKDF_SALT);
    let prk = salt.extract(secret);
    let okm = prk.expand(&[DOMAIN_CONNECT_RETURN_INFO], KeyLen32).ok()?;
    let mut out = [0u8; 32];
    okm.fill(&mut out).ok()?;
    Some(out)
}

/// Active and optional previous AES-256-GCM keys for decrypting stored webhook headers and
/// endpoint targets (`operation_webhooks.encrypted_headers`, `mailbox_webhooks.encrypted_headers`,
/// `mailbox_webhooks.encrypted_target`), plus HKDF-derived IMAP/SMTP app-password and
/// signed mail-object URL HMAC keys.
#[derive(Clone)]
pub struct WebhookKeys {
    current: Arc<KeyEntry>,
    previous: Option<Arc<KeyEntry>>,
    protocol_password: Option<Arc<ProtocolKey>>,
    mail_object: Option<Arc<ProtocolKey>>,
    preview_image: Option<Arc<ProtocolKey>>,
    domain_connect_return: Option<Arc<ProtocolKey>>,
}

impl fmt::Debug for WebhookKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookKeys")
            .field("current_id", &self.current.id)
            .field("has_previous", &self.previous.is_some())
            .field("has_protocol_password", &self.protocol_password.is_some())
            .field("has_mail_object", &self.mail_object.is_some())
            .field("has_preview_image", &self.preview_image.is_some())
            .field(
                "has_domain_connect_return",
                &self.domain_connect_return.is_some(),
            )
            .finish()
    }
}

impl PartialEq for WebhookKeys {
    fn eq(&self, other: &Self) -> bool {
        self.current.fingerprint == other.current.fingerprint
            && self.previous.as_ref().map(|k| k.fingerprint)
                == other.previous.as_ref().map(|k| k.fingerprint)
            && self.protocol_password.as_ref().map(|k| k.fingerprint)
                == other.protocol_password.as_ref().map(|k| k.fingerprint)
            && self.mail_object.as_ref().map(|k| k.fingerprint)
                == other.mail_object.as_ref().map(|k| k.fingerprint)
            && self.preview_image.as_ref().map(|k| k.fingerprint)
                == other.preview_image.as_ref().map(|k| k.fingerprint)
            && self.domain_connect_return.as_ref().map(|k| k.fingerprint)
                == other.domain_connect_return.as_ref().map(|k| k.fingerprint)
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
        Some(Self {
            current,
            previous,
            protocol_password: None,
            mail_object: None,
            preview_image: None,
            domain_connect_return: None,
        })
    }

    pub(crate) fn with_protocol_password(mut self, raw: [u8; 32]) -> Self {
        self.protocol_password = Some(Arc::new(ProtocolKey::from_raw(raw)));
        self
    }

    pub(crate) fn has_protocol_password(&self) -> bool {
        self.protocol_password.is_some()
    }

    pub(crate) fn with_mail_object(mut self, raw: [u8; 32]) -> Self {
        self.mail_object = Some(Arc::new(ProtocolKey::from_raw(raw)));
        self
    }

    pub(crate) fn has_mail_object(&self) -> bool {
        self.mail_object.is_some()
    }

    pub(crate) fn with_preview_image(mut self, raw: [u8; 32]) -> Self {
        self.preview_image = Some(Arc::new(ProtocolKey::from_raw(raw)));
        self
    }

    pub(crate) fn has_preview_image(&self) -> bool {
        self.preview_image.is_some()
    }

    /// Mirrors `api/src/sending/preview-images.ts linkTag`: 43-char base64url HMAC-SHA256.
    pub(crate) fn preview_image_tag(&self, data: &str) -> Result<String, Failure> {
        let key = self
            .preview_image
            .as_deref()
            .ok_or_else(Failure::internal)?;
        let tag = hmac::sign(&key.hmac, data.as_bytes());
        Ok(crate::reads::base64url_encode(tag.as_ref()))
    }

    pub(crate) fn with_domain_connect_return(mut self, raw: [u8; 32]) -> Self {
        self.domain_connect_return = Some(Arc::new(ProtocolKey::from_raw(raw)));
        self
    }

    pub(crate) fn has_domain_connect_return(&self) -> bool {
        self.domain_connect_return.is_some()
    }

    /// Mirrors `api/src/domains/connect.ts verifyReturn` HMAC-SHA256 constant-time check
    /// against a 43-char unpadded base64url tag.
    pub(crate) fn verify_domain_connect_return(&self, encoded: &str, sig_b64url: &str) -> bool {
        let Some(key) = self.domain_connect_return.as_deref() else {
            return false;
        };
        if sig_b64url.len() != 43 {
            return false;
        }
        let Some(sig) = crate::reads::base64url_decode_strict(sig_b64url) else {
            return false;
        };
        hmac::verify(&key.hmac, encoded.as_bytes(), &sig).is_ok()
    }

    /// Mirrors `api/src/mailbox/object-route.ts tag`: 43-char base64url HMAC-SHA256.
    pub(crate) fn mail_object_tag(&self, data: &str) -> Result<String, Failure> {
        let key = self.mail_object.as_deref().ok_or_else(Failure::internal)?;
        let tag = hmac::sign(&key.hmac, data.as_bytes());
        Ok(crate::reads::base64url_encode(tag.as_ref()))
    }

    /// Mirrors `api/src/mailbox/inboxes/passwords.ts passwordDigest`.
    pub(crate) fn protocol_password_digest(&self, password: &str) -> Result<String, Failure> {
        let key = self
            .protocol_password
            .as_deref()
            .ok_or_else(Failure::internal)?;
        let normalized: String = password
            .bytes()
            .filter(|b| !matches!(b, b' ' | b'-'))
            .map(|b| b.to_ascii_lowercase() as char)
            .collect();
        let tag = hmac::sign(&key.hmac, normalized.as_bytes());
        Ok(encode_hex(tag.as_ref()))
    }

    /// Mirrors `api/src/webhooks/crypto.ts encrypt`. Produces `v1.<id>.<iv_hex>.<ct_and_tag_hex>`
    /// with a fresh 96-bit OS-random IV and `binding` as AES-256-GCM AAD.
    pub(crate) fn encrypt(&self, plaintext: &str, binding: &str) -> Result<String, Failure> {
        let iv = random_bytes::<12>()?;
        let sealed = self
            .current
            .encrypt(&iv, plaintext.as_bytes(), binding.as_bytes())
            .ok_or_else(Failure::internal)?;
        Ok(format!(
            "v1.{}.{}.{}",
            self.current.id,
            encode_hex(&iv),
            encode_hex(&sealed)
        ))
    }

    /// Mirrors `api/src/webhooks/crypto.ts encryptWebhookHeaders`. An empty slice returns `Ok(None)`.
    pub(crate) fn encrypt_headers(
        &self,
        headers: &[(String, String)],
        binding: &str,
        updated_at: &str,
    ) -> Result<Option<String>, Failure> {
        if headers.is_empty() {
            return Ok(None);
        }
        #[derive(Serialize)]
        struct Entry<'a> {
            name: &'a str,
            value: &'a str,
        }
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Payload<'a> {
            headers: Vec<Entry<'a>>,
            updated_at: &'a str,
        }
        let payload = Payload {
            headers: headers
                .iter()
                .map(|(name, value)| Entry { name, value })
                .collect(),
            updated_at,
        };
        let encoded = serde_json::to_string(&payload).map_err(|_| Failure::internal())?;
        self.encrypt(&encoded, &format!("{binding}:headers"))
            .map(Some)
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

    #[test]
    fn encrypt_roundtrip_and_hmac_match_node() {
        let raw = derive_hkdf(b"0123456789abcdef0123456789abcdef").unwrap();
        let keys = WebhookKeys::from_raw(raw, None).unwrap();
        let ct = keys.encrypt("whsec_test", "ws_1:live:wh_1").unwrap();
        let parts: Vec<&str> = ct.split('.').collect();
        assert_eq!(parts.len(), 4);
        assert_eq!(parts[0], "v1");
        assert_eq!(parts[1], "57022ed693abd550");
        assert_eq!(parts[2].len(), 24);
        assert_eq!(keys.decrypt(&ct, "ws_1:live:wh_1").unwrap(), "whsec_test");
        assert!(keys.decrypt(&ct, "ws_2:live:wh_1").is_err());

        let enc_headers = keys
            .encrypt_headers(
                &[(
                    "Authorization".to_owned(),
                    "Bearer tok_123456789".to_owned(),
                )],
                "ws_1:live:wh_1",
                "2026-12-18T00:00:00.000Z",
            )
            .unwrap()
            .unwrap();
        let views =
            webhook_header_views_json(&keys, Some(&enc_headers), "ws_1:live:wh_1", true).unwrap();
        assert_eq!(
            views,
            r#"[{"name":"Authorization","hint":"••••6789","updatedAt":"2026-12-18T00:00:00.000Z"}]"#
        );
        assert_eq!(
            keys.encrypt_headers(&[], "ws_1:live:wh_1", "2026-12-18T00:00:00.000Z")
                .unwrap(),
            None
        );

        let secret = "whsec_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        assert_eq!(
            hmac_sha256_b64(secret, "inbound-verification-token").unwrap(),
            "lo2R1YNYKZUfCc3TlNetId/2V9Dp/u8VKpbaeTO8F5A="
        );
        let generated = webhook_secret().unwrap();
        assert!(generated.starts_with("whsec_"));
        assert_eq!(generated.len(), "whsec_".len() + 44);
        assert!(hmac_sha256_b64(&generated, "inbound-verification-token").is_ok());

        let api_key = random_secret("nm_").unwrap();
        assert!(api_key.starts_with("nm_"));
        assert_eq!(api_key.len(), 67);

        let proto = derive_protocol_password_key(b"test-root-secret-0123456789abcdef").unwrap();
        let proto_keys = keys.with_protocol_password(proto);
        assert_eq!(
            proto_keys
                .protocol_password_digest("0123-4567-89ab-cdef-0123-4567-89ab-cdef")
                .unwrap(),
            "6b456ceac69189ec12f71029cffec9cc94a630c03ed7e74dc74c058743e8dd2a"
        );
        assert!(constant_time_eq_hex(
            Some(&"ab".repeat(32)),
            &"ab".repeat(32)
        ));
        assert!(!constant_time_eq_hex(
            Some(&"ab".repeat(32)),
            &"cd".repeat(32)
        ));
        assert!(!constant_time_eq_hex(None, &"00".repeat(32)));

        let mail_key = derive_mail_object_key(b"test-root-secret-0123456789abcdef").unwrap();
        let preview_key = derive_preview_image_key(b"test-root-secret-0123456789abcdef").unwrap();
        let mail_keys = proto_keys
            .with_mail_object(mail_key)
            .with_preview_image(preview_key);
        assert!(mail_keys.has_mail_object());
        assert!(mail_keys.has_preview_image());
        assert_eq!(
            mail_keys
                .preview_image_tag("eyJ3Ijoid3NfMSIsImsiOiJwcmV2aWV3cy93c18xL3ByZXZpZXdfMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYuanNvbiIsImUiOjQxMDI0NDQ4MDB9")
                .unwrap(),
            "0xiDIE3fbBfVH10e9dyp5HT1fnAHQlRR2kMtQavZWr8"
        );
        let tag = mail_keys.mail_object_tag("eyJ3Ijoid3NfMSJ9").unwrap();
        assert_eq!(tag.len(), 43);
        assert!(
            tag.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        );
    }
}
