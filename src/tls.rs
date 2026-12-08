pub use crate::secrets::{ClientSecrets, TlsSecrets, TrafficSecrets};

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes128Gcm, Aes256Gcm, Nonce,
};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::Mac;
use rustls::CipherSuite;
use sha2::{Sha256, Sha384};

#[derive(Debug, Clone, Copy)]
pub struct CipherSuiteInfo {
    pub suite: CipherSuite,
}

impl CipherSuiteInfo {
    pub fn from_id(id: u16) -> Option<Self> {
        let suite = CipherSuite::from(id);
        let name = format!("{:?}", suite);

        // Reject unknown suites
        if name.starts_with("Unknown") {
            return None;
        }

        // Only support AEAD suites (GCM or ChaCha20-Poly1305)
        if !name.contains("GCM") && !name.contains("CHACHA20") {
            return None;
        }

        Some(Self { suite })
    }

    pub fn key_len(&self) -> usize {
        let name = format!("{:?}", self.suite);
        // AES-128-GCM uses 16-byte key, AES-256-GCM and ChaCha20-Poly1305 use 32-byte key
        if name.contains("128") {
            16
        } else {
            32
        }
    }

    pub fn uses_sha384(&self) -> bool {
        let name = format!("{:?}", self.suite);
        name.contains("SHA384")
    }

    pub fn uses_chacha20(&self) -> bool {
        let name = format!("{:?}", self.suite);
        name.contains("CHACHA20")
    }
}

pub fn derive_key_iv(secret: &[u8], key_len: usize) -> (Vec<u8>, Vec<u8>) {
    let key_info = hkdf_expand_label(b"key", b"", key_len);
    let iv_info = hkdf_expand_label(b"iv", b"", 12);
    let mut key = vec![0u8; key_len];
    let mut iv = vec![0u8; 12];

    if secret.len() >= 48 {
        let hkdf = Hkdf::<Sha384>::from_prk(secret).unwrap();
        hkdf.expand(&key_info, &mut key).unwrap();
        hkdf.expand(&iv_info, &mut iv).unwrap();
    } else {
        let hkdf = Hkdf::<Sha256>::from_prk(secret).unwrap();
        hkdf.expand(&key_info, &mut key).unwrap();
        hkdf.expand(&iv_info, &mut iv).unwrap();
    }

    (key, iv)
}

fn hkdf_expand_label(label: &[u8], context: &[u8], length: usize) -> Vec<u8> {
    let mut info = Vec::new();
    info.extend_from_slice(&(length as u16).to_be_bytes());

    let tls_label = [b"tls13 ", label].concat();
    info.push(tls_label.len() as u8);
    info.extend_from_slice(&tls_label);

    info.push(context.len() as u8);
    info.extend_from_slice(context);

    info
}

pub struct DecryptedRecord {
    pub content_type: u8,
    pub data: Vec<u8>,
}

pub fn decrypt_tls13_record(
    ciphertext: &[u8],
    secret: &[u8],
    sequence_number: u64,
    record_length: u16,
) -> Option<Vec<u8>> {
    decrypt_tls13_record_full(ciphertext, secret, sequence_number, record_length)
        .filter(|r| r.content_type == 23)
        .map(|r| r.data)
}

pub fn decrypt_tls13_record_full(
    ciphertext: &[u8],
    secret: &[u8],
    sequence_number: u64,
    record_length: u16,
) -> Option<DecryptedRecord> {
    let suite = if secret.len() >= 48 {
        CipherSuiteInfo::from_id(0x1302)?
    } else {
        CipherSuiteInfo::from_id(0x1301)?
    };
    decrypt_tls13_record_full_with_suite(ciphertext, secret, sequence_number, record_length, &suite)
}

pub fn decrypt_tls13_record_full_with_suite(
    ciphertext: &[u8],
    secret: &[u8],
    sequence_number: u64,
    record_length: u16,
    cipher_info: &CipherSuiteInfo,
) -> Option<DecryptedRecord> {
    if ciphertext.len() < 16 {
        return None;
    }

    let key_len = cipher_info.key_len();
    let (key, iv) = derive_key_iv_for_suite(secret, cipher_info);

    let mut nonce = iv.clone();
    let seq_bytes = sequence_number.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_bytes[i];
    }

    let nonce = Nonce::from_slice(&nonce);
    let aad = [
        23u8,
        0x03,
        0x03,
        (record_length >> 8) as u8,
        (record_length & 0xff) as u8,
    ];

    let payload = Payload {
        msg: ciphertext,
        aad: &aad,
    };

    let result = if cipher_info.uses_chacha20() {
        ChaCha20Poly1305::new_from_slice(&key)
            .ok()?
            .decrypt(nonce, payload)
            .ok()?
    } else if key_len == 32 {
        Aes256Gcm::new_from_slice(&key)
            .ok()?
            .decrypt(nonce, payload)
            .ok()?
    } else {
        Aes128Gcm::new_from_slice(&key)
            .ok()?
            .decrypt(nonce, payload)
            .ok()?
    };

    if result.is_empty() {
        return None;
    }

    let mut end = result.len();
    while end > 0 && result[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        return None;
    }

    let content_type = result[end - 1];
    Some(DecryptedRecord {
        content_type,
        data: result[..end - 1].to_vec(),
    })
}

fn derive_key_iv_for_suite(secret: &[u8], cipher_info: &CipherSuiteInfo) -> (Vec<u8>, Vec<u8>) {
    let key_info = hkdf_expand_label(b"key", b"", cipher_info.key_len());
    let iv_info = hkdf_expand_label(b"iv", b"", 12);
    let mut key = vec![0u8; cipher_info.key_len()];
    let mut iv = vec![0u8; 12];

    if cipher_info.uses_sha384() {
        let hkdf = Hkdf::<Sha384>::from_prk(secret).unwrap();
        hkdf.expand(&key_info, &mut key).unwrap();
        hkdf.expand(&iv_info, &mut iv).unwrap();
    } else {
        let hkdf = Hkdf::<Sha256>::from_prk(secret).unwrap();
        hkdf.expand(&key_info, &mut key).unwrap();
        hkdf.expand(&iv_info, &mut iv).unwrap();
    }

    (key, iv)
}

#[derive(Debug)]
pub struct TlsRecord {
    pub content_type: u8,
    pub version: u16,
    pub length: u16,
    pub payload: Vec<u8>,
}

pub const TLS_GROUP_MLKEM512: u16 = 0x0200;
pub const TLS_GROUP_MLKEM768: u16 = 0x0201;
pub const TLS_GROUP_MLKEM1024: u16 = 0x0202;
pub const TLS_GROUP_SECP256R1_MLKEM512: u16 = 0x11e9;
pub const TLS_GROUP_MLKEM512_X25519: u16 = 0x11ea;
pub const TLS_GROUP_SECP256R1_MLKEM768: u16 = 0x11eb;
pub const TLS_GROUP_X25519_MLKEM768: u16 = 0x11ec;
pub const TLS_GROUP_SECP384R1_MLKEM1024: u16 = 0x11ed;
pub const TLS_GROUP_CURVE_SM2_MLKEM768: u16 = 0x11ee;
pub const TLS_GROUP_MLKEM1024_X448: u16 = 0x11ef;
pub const TLS_GROUP_X25519_KYBER768_DRAFT00: u16 = 0x6399;
pub const TLS_GROUP_SECP256R1_KYBER768_DRAFT00: u16 = 0x639a;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqcGroup {
    MlKem512,
    MlKem768,
    MlKem1024,
    SecP256r1MlKem512,
    MlKem512X25519,
    SecP256r1MlKem768,
    X25519MlKem768,
    SecP384r1MlKem1024,
    CurveSm2MlKem768,
    MlKem1024X448,
    X25519Kyber768Draft00,
    SecP256r1Kyber768Draft00,
}

impl PqcGroup {
    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            TLS_GROUP_MLKEM512 => Some(Self::MlKem512),
            TLS_GROUP_MLKEM768 => Some(Self::MlKem768),
            TLS_GROUP_MLKEM1024 => Some(Self::MlKem1024),
            TLS_GROUP_SECP256R1_MLKEM512 => Some(Self::SecP256r1MlKem512),
            TLS_GROUP_MLKEM512_X25519 => Some(Self::MlKem512X25519),
            TLS_GROUP_SECP256R1_MLKEM768 => Some(Self::SecP256r1MlKem768),
            TLS_GROUP_X25519_MLKEM768 => Some(Self::X25519MlKem768),
            TLS_GROUP_SECP384R1_MLKEM1024 => Some(Self::SecP384r1MlKem1024),
            TLS_GROUP_CURVE_SM2_MLKEM768 => Some(Self::CurveSm2MlKem768),
            TLS_GROUP_MLKEM1024_X448 => Some(Self::MlKem1024X448),
            TLS_GROUP_X25519_KYBER768_DRAFT00 => Some(Self::X25519Kyber768Draft00),
            TLS_GROUP_SECP256R1_KYBER768_DRAFT00 => Some(Self::SecP256r1Kyber768Draft00),
            _ => None,
        }
    }

    pub const fn id(self) -> u16 {
        match self {
            Self::MlKem512 => TLS_GROUP_MLKEM512,
            Self::MlKem768 => TLS_GROUP_MLKEM768,
            Self::MlKem1024 => TLS_GROUP_MLKEM1024,
            Self::SecP256r1MlKem512 => TLS_GROUP_SECP256R1_MLKEM512,
            Self::MlKem512X25519 => TLS_GROUP_MLKEM512_X25519,
            Self::SecP256r1MlKem768 => TLS_GROUP_SECP256R1_MLKEM768,
            Self::X25519MlKem768 => TLS_GROUP_X25519_MLKEM768,
            Self::SecP384r1MlKem1024 => TLS_GROUP_SECP384R1_MLKEM1024,
            Self::CurveSm2MlKem768 => TLS_GROUP_CURVE_SM2_MLKEM768,
            Self::MlKem1024X448 => TLS_GROUP_MLKEM1024_X448,
            Self::X25519Kyber768Draft00 => TLS_GROUP_X25519_KYBER768_DRAFT00,
            Self::SecP256r1Kyber768Draft00 => TLS_GROUP_SECP256R1_KYBER768_DRAFT00,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::MlKem512 => "MLKEM512",
            Self::MlKem768 => "MLKEM768",
            Self::MlKem1024 => "MLKEM1024",
            Self::SecP256r1MlKem512 => "SecP256r1MLKEM512",
            Self::MlKem512X25519 => "MLKEM512X25519",
            Self::SecP256r1MlKem768 => "SecP256r1MLKEM768",
            Self::X25519MlKem768 => "X25519MLKEM768",
            Self::SecP384r1MlKem1024 => "SecP384r1MLKEM1024",
            Self::CurveSm2MlKem768 => "curveSM2MLKEM768",
            Self::MlKem1024X448 => "MLKEM1024X448",
            Self::X25519Kyber768Draft00 => "X25519Kyber768Draft00",
            Self::SecP256r1Kyber768Draft00 => "SecP256r1Kyber768Draft00",
        }
    }

    pub const fn is_obsolete(self) -> bool {
        matches!(
            self,
            Self::X25519Kyber768Draft00 | Self::SecP256r1Kyber768Draft00
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsHandshakeMetadata {
    pub client_random: Option<[u8; 32]>,
    pub server_random: Option<[u8; 32]>,
    pub cipher_suite: Option<u16>,
    pub supported_groups: Vec<u16>,
    pub client_key_share_groups: Vec<u16>,
    pub server_key_share_group: Option<u16>,
}

impl TlsHandshakeMetadata {
    pub fn offered_pqc_groups(&self) -> impl Iterator<Item = PqcGroup> + '_ {
        self.supported_groups
            .iter()
            .copied()
            .filter_map(PqcGroup::from_id)
    }

    pub fn client_pqc_key_shares(&self) -> impl Iterator<Item = PqcGroup> + '_ {
        self.client_key_share_groups
            .iter()
            .copied()
            .filter_map(PqcGroup::from_id)
    }

    pub fn negotiated_pqc_group(&self) -> Option<PqcGroup> {
        self.server_key_share_group.and_then(PqcGroup::from_id)
    }
}

pub fn parse_tls_records(data: &[u8]) -> Vec<TlsRecord> {
    let mut records = Vec::new();
    let mut pos = 0;

    while pos + 5 <= data.len() {
        let content_type = data[pos];
        let version = u16::from_be_bytes([data[pos + 1], data[pos + 2]]);
        let length = u16::from_be_bytes([data[pos + 3], data[pos + 4]]);

        let payload_end = pos + 5 + length as usize;
        if payload_end > data.len() {
            break;
        }

        records.push(TlsRecord {
            content_type,
            version,
            length,
            payload: data[pos + 5..payload_end].to_vec(),
        });

        pos = payload_end;
    }

    records
}

pub fn parse_tls_handshake_metadata(records: &[TlsRecord]) -> TlsHandshakeMetadata {
    let total_len = records
        .iter()
        .filter(|record| record.content_type == 22)
        .map(|record| record.payload.len())
        .sum();
    let mut handshake = Vec::with_capacity(total_len);
    for record in records.iter().filter(|record| record.content_type == 22) {
        handshake.extend_from_slice(&record.payload);
    }

    let mut metadata = TlsHandshakeMetadata::default();
    let mut offset = 0usize;
    while handshake.len().saturating_sub(offset) >= 4 {
        let body_len = (usize::from(handshake[offset + 1]) << 16)
            | (usize::from(handshake[offset + 2]) << 8)
            | usize::from(handshake[offset + 3]);
        let Some(end) = offset
            .checked_add(4)
            .and_then(|value| value.checked_add(body_len))
        else {
            break;
        };
        let Some(body) = handshake.get(offset + 4..end) else {
            break;
        };
        match handshake[offset] {
            1 => parse_client_hello_metadata(body, &mut metadata),
            2 => parse_server_hello_metadata(body, &mut metadata),
            _ => {}
        }
        offset = end;
    }
    metadata
}

fn parse_client_hello_metadata(body: &[u8], metadata: &mut TlsHandshakeMetadata) {
    let mut cursor = TlsCursor::new(body);
    if cursor.take(2).is_none() {
        return;
    }
    if let Some(random) = cursor.take(32).and_then(|bytes| bytes.try_into().ok()) {
        metadata.client_random = Some(random);
    } else {
        return;
    }
    if cursor.u8_vector().is_none() || cursor.u16_vector().is_none() || cursor.u8_vector().is_none()
    {
        return;
    }
    let Some(extensions) = cursor.u16_vector() else {
        return;
    };
    parse_client_extensions(extensions, metadata);
}

fn parse_server_hello_metadata(body: &[u8], metadata: &mut TlsHandshakeMetadata) {
    let mut cursor = TlsCursor::new(body);
    if cursor.take(2).is_none() {
        return;
    }
    if let Some(random) = cursor.take(32).and_then(|bytes| bytes.try_into().ok()) {
        metadata.server_random = Some(random);
    } else {
        return;
    }
    if cursor.u8_vector().is_none() {
        return;
    }
    let Some(suite) = cursor.u16() else {
        return;
    };
    metadata.cipher_suite = Some(suite);
    if cursor.take(1).is_none() {
        return;
    }
    let Some(extensions) = cursor.u16_vector() else {
        return;
    };
    parse_server_extensions(extensions, metadata);
}

fn parse_client_extensions(extensions: &[u8], metadata: &mut TlsHandshakeMetadata) {
    let mut cursor = TlsCursor::new(extensions);
    while cursor.remaining() > 0 {
        let (Some(extension_type), Some(data)) = (cursor.u16(), cursor.u16_vector()) else {
            return;
        };
        match extension_type {
            10 => {
                let Some(groups) = TlsCursor::new(data).u16_vector() else {
                    continue;
                };
                let mut groups = TlsCursor::new(groups);
                while let Some(group) = groups.u16() {
                    metadata.supported_groups.push(group);
                }
            }
            51 => {
                let Some(shares) = TlsCursor::new(data).u16_vector() else {
                    continue;
                };
                let mut shares = TlsCursor::new(shares);
                while shares.remaining() > 0 {
                    let (Some(group), Some(_key_exchange)) = (shares.u16(), shares.u16_vector())
                    else {
                        break;
                    };
                    metadata.client_key_share_groups.push(group);
                }
            }
            _ => {}
        }
    }
}

fn parse_server_extensions(extensions: &[u8], metadata: &mut TlsHandshakeMetadata) {
    let mut cursor = TlsCursor::new(extensions);
    while cursor.remaining() > 0 {
        let (Some(extension_type), Some(data)) = (cursor.u16(), cursor.u16_vector()) else {
            return;
        };
        if extension_type != 51 {
            continue;
        }
        let mut key_share = TlsCursor::new(data);
        let Some(group) = key_share.u16() else {
            return;
        };
        if key_share.remaining() != 0 && key_share.u16_vector().is_none() {
            return;
        }
        metadata.server_key_share_group = Some(group);
    }
}

struct TlsCursor<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> TlsCursor<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.offset)
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.offset.checked_add(len)?;
        let value = self.input.get(self.offset..end)?;
        self.offset = end;
        Some(value)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u8_vector(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(*self.take(1)?.first()?);
        self.take(len)
    }

    fn u16_vector(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }
}

pub fn extract_client_random(data: &[u8]) -> Option<String> {
    if data.len() < 38 || data[0] != 1 {
        return None;
    }
    Some(hex::encode(&data[6..38]))
}

pub fn extract_server_random(data: &[u8]) -> Option<String> {
    if data.len() < 38 || data[0] != 2 {
        return None;
    }
    Some(hex::encode(&data[6..38]))
}

pub fn extract_cipher_suite(data: &[u8]) -> Option<u16> {
    if data.len() < 39 || data[0] != 2 {
        return None;
    }

    let session_id_len = data[38] as usize;
    let offset = 39 + session_id_len;

    if data.len() < offset + 2 {
        return None;
    }

    Some(u16::from_be_bytes([data[offset], data[offset + 1]]))
}

fn tls12_prf_sha256(secret: &[u8], label: &[u8], seed: &[u8], output_len: usize) -> Vec<u8> {
    use hmac::Hmac;
    type HmacSha256 = Hmac<Sha256>;

    let mut result = Vec::with_capacity(output_len);
    let mut full_seed = label.to_vec();
    full_seed.extend_from_slice(seed);
    let mut a = full_seed.clone();

    while result.len() < output_len {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).unwrap();
        mac.update(&a);
        a = mac.finalize().into_bytes().to_vec();

        let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).unwrap();
        mac.update(&a);
        mac.update(&full_seed);
        result.extend_from_slice(&mac.finalize().into_bytes());
    }

    result.truncate(output_len);
    result
}

fn tls12_prf_sha384(secret: &[u8], label: &[u8], seed: &[u8], output_len: usize) -> Vec<u8> {
    use hmac::Hmac;
    type HmacSha384 = Hmac<Sha384>;

    let mut result = Vec::with_capacity(output_len);
    let mut full_seed = label.to_vec();
    full_seed.extend_from_slice(seed);
    let mut a = full_seed.clone();

    while result.len() < output_len {
        let mut mac = <HmacSha384 as Mac>::new_from_slice(secret).unwrap();
        mac.update(&a);
        a = mac.finalize().into_bytes().to_vec();

        let mut mac = <HmacSha384 as Mac>::new_from_slice(secret).unwrap();
        mac.update(&a);
        mac.update(&full_seed);
        result.extend_from_slice(&mac.finalize().into_bytes());
    }

    result.truncate(output_len);
    result
}

pub struct Tls12Keys {
    pub client_write_key: Vec<u8>,
    pub server_write_key: Vec<u8>,
    pub client_write_iv: Vec<u8>,
    pub server_write_iv: Vec<u8>,
}

pub fn derive_tls12_keys(
    master_secret: &[u8],
    client_random: &[u8],
    server_random: &[u8],
    cipher_info: &CipherSuiteInfo,
) -> Tls12Keys {
    let mut seed = server_random.to_vec();
    seed.extend_from_slice(client_random);

    let key_len = cipher_info.key_len();
    let iv_len = 4; // GCM implicit IV
    let key_block_len = 2 * key_len + 2 * iv_len;

    let key_block = if cipher_info.uses_sha384() {
        tls12_prf_sha384(master_secret, b"key expansion", &seed, key_block_len)
    } else {
        tls12_prf_sha256(master_secret, b"key expansion", &seed, key_block_len)
    };

    let mut pos = 0;
    let client_write_key = key_block[pos..pos + key_len].to_vec();
    pos += key_len;
    let server_write_key = key_block[pos..pos + key_len].to_vec();
    pos += key_len;
    let client_write_iv = key_block[pos..pos + iv_len].to_vec();
    pos += iv_len;
    let server_write_iv = key_block[pos..pos + iv_len].to_vec();

    Tls12Keys {
        client_write_key,
        server_write_key,
        client_write_iv,
        server_write_iv,
    }
}

pub fn decrypt_tls12_record(
    ciphertext: &[u8],
    key: &[u8],
    implicit_iv: &[u8],
    sequence_number: u64,
    content_type: u8,
) -> Option<Vec<u8>> {
    if ciphertext.len() < 24 {
        return None;
    }

    let explicit_nonce = &ciphertext[0..8];
    let encrypted = &ciphertext[8..];

    let mut nonce = implicit_iv.to_vec();
    nonce.extend_from_slice(explicit_nonce);

    let plaintext_len = encrypted.len().checked_sub(16)?;
    let mut aad = Vec::with_capacity(13);
    aad.extend_from_slice(&sequence_number.to_be_bytes());
    aad.push(content_type);
    aad.extend_from_slice(&[0x03, 0x03]);
    aad.extend_from_slice(&(plaintext_len as u16).to_be_bytes());

    let nonce = Nonce::from_slice(&nonce);
    let payload = Payload {
        msg: encrypted,
        aad: &aad,
    };

    if key.len() == 32 {
        Aes256Gcm::new_from_slice(key)
            .ok()?
            .decrypt(nonce, payload)
            .ok()
    } else {
        Aes128Gcm::new_from_slice(key)
            .ok()?
            .decrypt(nonce, payload)
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extension(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut output = kind.to_be_bytes().to_vec();
        output.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        output.extend_from_slice(data);
        output
    }

    fn handshake(kind: u8, body: &[u8]) -> Vec<u8> {
        let len = u32::try_from(body.len()).unwrap().to_be_bytes();
        let mut output = vec![kind, len[1], len[2], len[3]];
        output.extend_from_slice(body);
        output
    }

    fn record(payload: &[u8]) -> Vec<u8> {
        let mut output = vec![22, 0x03, 0x03];
        output.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        output.extend_from_slice(payload);
        output
    }

    #[test]
    fn parses_fragmented_mlkem_client_and_server_key_shares() {
        let mut supported_groups = 4u16.to_be_bytes().to_vec();
        supported_groups.extend_from_slice(&0x001du16.to_be_bytes());
        supported_groups.extend_from_slice(&TLS_GROUP_X25519_MLKEM768.to_be_bytes());

        let mut key_share_entry = TLS_GROUP_X25519_MLKEM768.to_be_bytes().to_vec();
        key_share_entry.extend_from_slice(&1216u16.to_be_bytes());
        key_share_entry.extend_from_slice(&vec![0xa5; 1216]);
        let mut client_key_share = u16::try_from(key_share_entry.len())
            .unwrap()
            .to_be_bytes()
            .to_vec();
        client_key_share.extend_from_slice(&key_share_entry);

        let mut client_extensions = extension(10, &supported_groups);
        client_extensions.extend_from_slice(&extension(51, &client_key_share));
        let mut client = vec![0x03, 0x03];
        client.extend_from_slice(&[0x11; 32]);
        client.extend_from_slice(&[0, 0, 2, 0x13, 0x02, 1, 0]);
        client.extend_from_slice(
            &u16::try_from(client_extensions.len())
                .unwrap()
                .to_be_bytes(),
        );
        client.extend_from_slice(&client_extensions);

        let mut server_key_share = TLS_GROUP_X25519_MLKEM768.to_be_bytes().to_vec();
        server_key_share.extend_from_slice(&1088u16.to_be_bytes());
        server_key_share.extend_from_slice(&vec![0x5a; 1088]);
        let server_extensions = extension(51, &server_key_share);
        let mut server = vec![0x03, 0x03];
        server.extend_from_slice(&[0x22; 32]);
        server.extend_from_slice(&[0, 0x13, 0x02, 0]);
        server.extend_from_slice(
            &u16::try_from(server_extensions.len())
                .unwrap()
                .to_be_bytes(),
        );
        server.extend_from_slice(&server_extensions);

        let client = handshake(1, &client);
        let server = handshake(2, &server);
        let wire = [
            record(&client[..300]),
            record(&client[300..]),
            record(&server[..400]),
            record(&server[400..]),
        ]
        .concat();
        let metadata = parse_tls_handshake_metadata(&parse_tls_records(&wire));

        assert_eq!(metadata.client_random, Some([0x11; 32]));
        assert_eq!(metadata.server_random, Some([0x22; 32]));
        assert_eq!(metadata.cipher_suite, Some(0x1302));
        assert_eq!(
            metadata.offered_pqc_groups().collect::<Vec<_>>(),
            vec![PqcGroup::X25519MlKem768]
        );
        assert_eq!(
            metadata.client_pqc_key_shares().collect::<Vec<_>>(),
            vec![PqcGroup::X25519MlKem768]
        );
        assert_eq!(
            metadata.negotiated_pqc_group(),
            Some(PqcGroup::X25519MlKem768)
        );
        assert_eq!(PqcGroup::X25519MlKem768.name(), "X25519MLKEM768");
        assert!(!PqcGroup::X25519MlKem768.is_obsolete());
        assert!(PqcGroup::X25519Kyber768Draft00.is_obsolete());
    }

    #[test]
    fn decrypts_tls13_chacha20_with_negotiated_suite() {
        let secret = [0x42; 32];
        let suite = CipherSuiteInfo::from_id(0x1303).unwrap();
        let (key, iv) = derive_key_iv_for_suite(&secret, &suite);
        let mut inner = b"hello pqc".to_vec();
        inner.push(23);
        let record_length = u16::try_from(inner.len() + 16).unwrap();
        let aad = [
            23,
            0x03,
            0x03,
            (record_length >> 8) as u8,
            record_length as u8,
        ];
        let ciphertext = ChaCha20Poly1305::new_from_slice(&key)
            .unwrap()
            .encrypt(
                Nonce::from_slice(&iv),
                Payload {
                    msg: &inner,
                    aad: &aad,
                },
            )
            .unwrap();

        let decrypted =
            decrypt_tls13_record_full_with_suite(&ciphertext, &secret, 0, record_length, &suite)
                .unwrap();
        assert_eq!(decrypted.content_type, 23);
        assert_eq!(decrypted.data, b"hello pqc");
    }
}
