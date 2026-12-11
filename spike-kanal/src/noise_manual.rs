//! Noise_XX_25519_AESGCM_SHA256 implementasi manual Rust — port dari
//! `NoiseXX.java` (NEO x AI Android), yang terbukti identik byte-per-byte
//! dengan vektor kanonis Noise (flynn/noise vectors.txt).
//!
//! Peran di spike ini:
//! - Bukti interoperabilitas: tes vektor kanonis yang sama dengan Java.
//! - Responder lokal untuk uji ujung-ke-ujung tanpa kredensial.
//! Jalur produksi memakai `snow` (lihat `noise.rs`); tes interop
//! membuktikan snow ↔ implementasi ini saling berbicara.
//!
//! Beda dari Java: X25519 memakai x25519-dalek (constant-time), bukan
//! BigInteger — batas jujur Java "tidak constant-time" tidak ikut ke sini.
//!
//! Pola XX:
//!   -> e
//!   <- e, ee, s, es
//!   -> s, se

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

pub const PROTOCOL_NAME: &str = "Noise_XX_25519_AESGCM_SHA256";
const HASHLEN: usize = 32;
const TAGLEN: usize = 16;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, PartialEq)]
pub enum NoiseError {
    OutOfOrder,
    Decrypt,
    Truncated,
    NotComplete,
}

impl std::fmt::Display for NoiseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NoiseError::OutOfOrder => write!(f, "noise: pesan di luar urutan"),
            NoiseError::Decrypt => write!(f, "noise: dekripsi AEAD gagal"),
            NoiseError::Truncated => write!(f, "noise: pesan terpotong"),
            NoiseError::NotComplete => write!(f, "noise: handshake belum selesai"),
        }
    }
}
impl std::error::Error for NoiseError {}

#[derive(Clone)]
pub struct KeyPair {
    pub private: [u8; 32],
    pub public: [u8; 32],
}

impl KeyPair {
    pub fn from_private(private: [u8; 32]) -> Self {
        let secret = StaticSecret::from(private);
        let public = PublicKey::from(&secret).to_bytes();
        KeyPair { private, public }
    }

    pub fn generate() -> Self {
        let secret = StaticSecret::random_from_rng(rand::thread_rng());
        let public = PublicKey::from(&secret).to_bytes();
        KeyPair {
            private: secret.to_bytes(),
            public,
        }
    }
}

fn scalarmult(private: &[u8; 32], public: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*private);
    let peer = PublicKey::from(*public);
    secret.diffie_hellman(&peer).to_bytes()
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC menerima kunci apa pun");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn hkdf(salt: &[u8], ikm: &[u8], outputs: usize) -> Vec<[u8; 32]> {
    let temp_key = hmac(salt, ikm);
    let mut out = Vec::with_capacity(outputs);
    let mut previous: Vec<u8> = Vec::new();
    for i in 0..outputs {
        let mut input = previous.clone();
        input.push((i + 1) as u8);
        previous = hmac(&temp_key, &input).to_vec();
        out.push(previous.clone().try_into().unwrap());
    }
    out
}

fn aes_gcm(key: &[u8; 32], nonce: u64, ad: &[u8], input: &[u8], encrypt: bool) -> Result<Vec<u8>, NoiseError> {
    // Noise spec 5.3: nonce AESGCM = 32 bit nol + counter 64-bit BIG-endian.
    let mut iv = [0u8; 12];
    iv[4..12].copy_from_slice(&nonce.to_be_bytes());
    let cipher = Aes256Gcm::new_from_slice(key).expect("kunci 32 byte");
    let nonce = Nonce::from_slice(&iv);
    let payload = Payload { msg: input, aad: ad };
    if encrypt {
        cipher.encrypt(nonce, payload).map_err(|_| NoiseError::Decrypt)
    } else {
        cipher.decrypt(nonce, payload).map_err(|_| NoiseError::Decrypt)
    }
}

struct CipherState {
    key: Option<[u8; 32]>,
    nonce: u64,
}

impl CipherState {
    fn new() -> Self {
        CipherState { key: None, nonce: 0 }
    }

    fn initialize_key(&mut self, k: [u8; 32]) {
        self.key = Some(k);
        self.nonce = 0;
    }

    fn encrypt_with_ad(&mut self, ad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        match self.key {
            None => Ok(plaintext.to_vec()),
            Some(k) => {
                let out = aes_gcm(&k, self.nonce, ad, plaintext, true)?;
                self.nonce += 1;
                Ok(out)
            }
        }
    }

    fn decrypt_with_ad(&mut self, ad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        match self.key {
            None => Ok(ciphertext.to_vec()),
            Some(k) => {
                let out = aes_gcm(&k, self.nonce, ad, ciphertext, false)?;
                self.nonce += 1;
                Ok(out)
            }
        }
    }
}

struct SymmetricState {
    h: [u8; 32],
    ck: [u8; 32],
    cipher: CipherState,
}

impl SymmetricState {
    fn new() -> Self {
        let name = PROTOCOL_NAME.as_bytes();
        let h = if name.len() <= HASHLEN {
            let mut h = [0u8; 32];
            h[..name.len()].copy_from_slice(name);
            h
        } else {
            sha256(name)
        };
        SymmetricState {
            h,
            ck: h,
            cipher: CipherState::new(),
        }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut buf = Vec::with_capacity(32 + data.len());
        buf.extend_from_slice(&self.h);
        buf.extend_from_slice(data);
        self.h = sha256(&buf);
    }

    fn mix_key(&mut self, ikm: &[u8]) {
        let out = hkdf(&self.ck, ikm, 2);
        self.ck = out[0];
        self.cipher.initialize_key(out[1]);
    }

    fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let h = self.h;
        let ciphertext = self.cipher.encrypt_with_ad(&h, plaintext)?;
        self.mix_hash(&ciphertext);
        Ok(ciphertext)
    }

    fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let h = self.h;
        let plaintext = self.cipher.decrypt_with_ad(&h, ciphertext)?;
        self.mix_hash(ciphertext);
        Ok(plaintext)
    }

    fn split(&self) -> (CipherState, CipherState) {
        let out = hkdf(&self.ck, &[], 2);
        let mut c1 = CipherState::new();
        let mut c2 = CipherState::new();
        c1.initialize_key(out[0]);
        c2.initialize_key(out[1]);
        (c1, c2)
    }
}

/// HandshakeState pola XX (initiator atau responder).
pub struct Handshake {
    initiator: bool,
    sym: SymmetricState,
    s: KeyPair,
    e: Option<KeyPair>,
    rs: Option<[u8; 32]>,
    re: Option<[u8; 32]>,
    message_index: usize,
    send_cipher: Option<CipherState>,
    receive_cipher: Option<CipherState>,
    fixed_ephemeral_private: Option<[u8; 32]>,
}

impl Handshake {
    pub fn new(initiator: bool, static_keypair: KeyPair) -> Self {
        let mut sym = SymmetricState::new();
        sym.mix_hash(&[]); // prologue kosong
        Handshake {
            initiator,
            sym,
            s: static_keypair,
            e: None,
            rs: None,
            re: None,
            message_index: 0,
            send_cipher: None,
            receive_cipher: None,
            fixed_ephemeral_private: None,
        }
    }

    /// Kait tes: paksa kunci ephemeral (vektor resmi Noise).
    pub fn set_fixed_ephemeral_private(&mut self, private_key: [u8; 32]) {
        self.fixed_ephemeral_private = Some(private_key);
    }

    fn next_ephemeral(&self) -> KeyPair {
        match self.fixed_ephemeral_private {
            Some(p) => KeyPair::from_private(p),
            None => KeyPair::generate(),
        }
    }

    pub fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let mut out = Vec::new();
        if self.message_index == 0 && self.initiator {
            // -> e
            let e = self.next_ephemeral();
            out.extend_from_slice(&e.public);
            self.sym.mix_hash(&e.public);
            self.e = Some(e);
        } else if self.message_index == 1 && !self.initiator {
            // <- e, ee, s, es
            let e = self.next_ephemeral();
            out.extend_from_slice(&e.public);
            self.sym.mix_hash(&e.public);
            let re = self.re.ok_or(NoiseError::OutOfOrder)?;
            self.sym.mix_key(&scalarmult(&e.private, &re)); // ee
            let enc_s = self.sym.encrypt_and_hash(&self.s.public)?; // s
            out.extend_from_slice(&enc_s);
            self.sym.mix_key(&scalarmult(&self.s.private, &re)); // es
            self.e = Some(e);
        } else if self.message_index == 2 && self.initiator {
            // -> s, se
            let enc_s = self.sym.encrypt_and_hash(&self.s.public)?; // s
            out.extend_from_slice(&enc_s);
            let re = self.re.ok_or(NoiseError::OutOfOrder)?;
            self.sym.mix_key(&scalarmult(&self.s.private, &re)); // se
        } else {
            return Err(NoiseError::OutOfOrder);
        }
        let enc_payload = self.sym.encrypt_and_hash(payload)?;
        out.extend_from_slice(&enc_payload);
        self.message_index += 1;
        if self.message_index == 3 {
            self.finish_split();
        }
        Ok(out)
    }

    pub fn read_message(&mut self, message: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let mut pos = 0usize;
        if self.message_index == 0 && !self.initiator {
            let re: [u8; 32] = message
                .get(pos..pos + 32)
                .ok_or(NoiseError::Truncated)?
                .try_into()
                .unwrap();
            pos += 32;
            self.sym.mix_hash(&re);
            self.re = Some(re);
        } else if self.message_index == 1 && self.initiator {
            let re: [u8; 32] = message
                .get(pos..pos + 32)
                .ok_or(NoiseError::Truncated)?
                .try_into()
                .unwrap();
            pos += 32;
            self.sym.mix_hash(&re);
            self.re = Some(re);
            let e = self.e.as_ref().ok_or(NoiseError::OutOfOrder)?;
            self.sym.mix_key(&scalarmult(&e.private, &re)); // ee
            let enc_s = message
                .get(pos..pos + 32 + TAGLEN)
                .ok_or(NoiseError::Truncated)?;
            let rs = self.sym.decrypt_and_hash(enc_s)?; // s
            pos += 32 + TAGLEN;
            let rs: [u8; 32] = rs.try_into().map_err(|_| NoiseError::Truncated)?;
            self.rs = Some(rs);
            let e = self.e.as_ref().unwrap();
            self.sym.mix_key(&scalarmult(&e.private, &rs)); // es
        } else if self.message_index == 2 && !self.initiator {
            let enc_s = message
                .get(pos..pos + 32 + TAGLEN)
                .ok_or(NoiseError::Truncated)?;
            let rs = self.sym.decrypt_and_hash(enc_s)?; // s
            pos += 32 + TAGLEN;
            let rs: [u8; 32] = rs.try_into().map_err(|_| NoiseError::Truncated)?;
            self.rs = Some(rs);
            let e = self.e.as_ref().ok_or(NoiseError::OutOfOrder)?;
            self.sym.mix_key(&scalarmult(&e.private, &rs)); // se
        } else {
            return Err(NoiseError::OutOfOrder);
        }
        let payload = self.sym.decrypt_and_hash(&message[pos..])?;
        self.message_index += 1;
        if self.message_index == 3 {
            self.finish_split();
        }
        Ok(payload)
    }

    fn finish_split(&mut self) {
        let (c1, c2) = self.sym.split();
        if self.initiator {
            self.send_cipher = Some(c1);
            self.receive_cipher = Some(c2);
        } else {
            self.send_cipher = Some(c2);
            self.receive_cipher = Some(c1);
        }
    }

    pub fn is_complete(&self) -> bool {
        self.send_cipher.is_some()
    }

    pub fn handshake_hash(&self) -> [u8; 32] {
        self.sym.h
    }

    pub fn remote_static_key(&self) -> Option<[u8; 32]> {
        self.rs
    }

    pub fn encrypt_transport(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        self.send_cipher
            .as_mut()
            .ok_or(NoiseError::NotComplete)?
            .encrypt_with_ad(&[], plaintext)
    }

    pub fn decrypt_transport(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        self.receive_cipher
            .as_mut()
            .ok_or(NoiseError::NotComplete)?
            .decrypt_with_ad(&[], ciphertext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    fn hex32(s: &str) -> [u8; 32] {
        hex(s).try_into().unwrap()
    }

    /// Vektor kanonis Noise_XX_25519_AESGCM_SHA256 (flynn/noise vectors.txt
    /// baris 5051–5079) — vektor yang sama yang membuktikan NoiseXX.java.
    #[test]
    fn canonical_vectors_byte_identical() {
        let init_static = KeyPair::from_private(hex32(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ));
        let resp_static = KeyPair::from_private(hex32(
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        ));
        let mut initiator = Handshake::new(true, init_static);
        initiator.set_fixed_ephemeral_private(hex32(
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        ));
        let mut responder = Handshake::new(false, resp_static);
        responder.set_fixed_ephemeral_private(hex32(
            "4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60",
        ));

        let m0 = initiator.write_message(&hex("746573745f6d73675f30")).unwrap();
        assert_eq!(
            m0,
            hex("358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254746573745f6d73675f30")
        );
        responder.read_message(&m0).unwrap();

        let m1 = responder.write_message(&hex("746573745f6d73675f31")).unwrap();
        assert_eq!(
            m1,
            hex("64b101b1d0be5a8704bd078f9895001fc03e8e9f9522f188dd128d9846d484665393019dbd6f438795da206db0886610b26108e424142c2e9b5fd1f7ea70cde8c9f29dcec8d3ab554f4a5330657867fe4917917195c8cf360e08d6dc5f71baf875ec6e3bfc7afda4c9c2")
        );
        initiator.read_message(&m1).unwrap();

        let m2 = initiator.write_message(&hex("746573745f6d73675f32")).unwrap();
        assert_eq!(
            m2,
            hex("e610eadc4b00c17708bf223f29a66f02342fbedf6c0044736544b9271821ae40232c55cd96d1350af861f6a04978f7d5e070c07602c6b84d25a331242a71c50ae31dd4c164267fd48bd2")
        );
        responder.read_message(&m2).unwrap();

        assert!(initiator.is_complete() && responder.is_complete());
        assert_eq!(initiator.handshake_hash(), responder.handshake_hash());
        assert_eq!(
            initiator.remote_static_key().unwrap(),
            KeyPair::from_private(hex32(
                "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
            ))
            .public
        );

        let m3 = initiator
            .encrypt_transport(&hex("79656c6c6f777375626d6172696e65"))
            .unwrap();
        assert_eq!(m3, hex("9ea1da1ec3bfecfffab213e537ed1791bfa887dd9c631351b3f63d6315ab9a"));
        assert_eq!(
            responder.decrypt_transport(&m3).unwrap(),
            hex("79656c6c6f777375626d6172696e65")
        );

        let m4 = responder
            .encrypt_transport(&hex("7375626d6172696e6579656c6c6f77"))
            .unwrap();
        assert_eq!(m4, hex("217c5111fad7afde33bd28abaff3def88a57ab50515115d23a10f28621f842"));
        assert_eq!(
            initiator.decrypt_transport(&m4).unwrap(),
            hex("7375626d6172696e6579656c6c6f77")
        );
    }

    #[test]
    fn tampered_transport_rejected() {
        let mut a = Handshake::new(true, KeyPair::generate());
        let mut b = Handshake::new(false, KeyPair::generate());
        let m0 = a.write_message(&[]).unwrap();
        b.read_message(&m0).unwrap();
        let m1 = b.write_message(&[]).unwrap();
        a.read_message(&m1).unwrap();
        let m2 = a.write_message(&[]).unwrap();
        b.read_message(&m2).unwrap();
        let mut ct = a.encrypt_transport(b"rahasia").unwrap();
        ct[0] ^= 0xFF;
        assert!(b.decrypt_transport(&ct).is_err());
    }

    #[test]
    fn out_of_order_rejected() {
        let mut a = Handshake::new(true, KeyPair::generate());
        assert!(a.read_message(&[0u8; 32]).is_err());
        let mut b = Handshake::new(false, KeyPair::generate());
        assert!(b.write_message(&[]).is_err());
    }
}
