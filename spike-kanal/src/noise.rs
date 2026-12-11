//! Noise_XX_25519_AESGCM_SHA256 lewat crate `snow` — jalur produksi.
//! Implementasi yang sama yang dipakai gateway Muse (audit protokol
//! ldjx7 memakai snow dengan pola identik).
//!
//! API kecil yang disengaja mirip `NoiseXX.Handshake` di Android:
//! write_message/read_message untuk 3 pesan handshake, lalu
//! encrypt_transport/decrypt_transport.

use snow::params::NoiseParams;
use snow::{Builder, HandshakeState, TransportState};

pub const PATTERN: &str = "Noise_XX_25519_AESGCM_SHA256";
const BUF_LEN: usize = 65_535 + 1024;

#[derive(Debug)]
pub enum SnowNoiseError {
    Snow(snow::Error),
    NotTransport,
}

impl std::fmt::Display for SnowNoiseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SnowNoiseError::Snow(e) => write!(f, "noise(snow): {e}"),
            SnowNoiseError::NotTransport => write!(f, "noise(snow): handshake belum selesai"),
        }
    }
}
impl std::error::Error for SnowNoiseError {}
impl From<snow::Error> for SnowNoiseError {
    fn from(e: snow::Error) -> Self {
        SnowNoiseError::Snow(e)
    }
}

fn params() -> NoiseParams {
    PATTERN.parse().expect("pola Noise sah")
}

/// Pasangan kunci statis baru (privat, publik) dari snow.
pub fn generate_keypair() -> Result<([u8; 32], [u8; 32]), SnowNoiseError> {
    let kp = Builder::new(params()).generate_keypair()?;
    let mut priv_key = [0u8; 32];
    let mut pub_key = [0u8; 32];
    priv_key.copy_from_slice(&kp.private);
    pub_key.copy_from_slice(&kp.public);
    Ok((priv_key, pub_key))
}

enum State {
    Handshake(Box<HandshakeState>),
    /// TransportState snow 0.10 tidak lagi membuka handshake hash /
    /// remote static — keduanya ditangkap sebelum konversi.
    Transport {
        ts: Box<TransportState>,
        handshake_hash: Vec<u8>,
        remote_static: Option<Vec<u8>>,
    },
}

pub struct SnowHandshake {
    state: Option<State>,
    initiator: bool,
}

impl SnowHandshake {
    pub fn new_initiator() -> Result<Self, SnowNoiseError> {
        let (priv_key, _) = generate_keypair()?;
        Self::initiator_with_private(&priv_key)
    }

    pub fn new_responder() -> Result<Self, SnowNoiseError> {
        let (priv_key, _) = generate_keypair()?;
        Self::responder_with_private(&priv_key)
    }

    pub fn initiator_with_private(private_key: &[u8]) -> Result<Self, SnowNoiseError> {
        let hs = Builder::new(params())
            .local_private_key(private_key)?
            .build_initiator()?;
        Ok(SnowHandshake {
            state: Some(State::Handshake(Box::new(hs))),
            initiator: true,
        })
    }

    pub fn responder_with_private(private_key: &[u8]) -> Result<Self, SnowNoiseError> {
        let hs = Builder::new(params())
            .local_private_key(private_key)?
            .build_responder()?;
        Ok(SnowHandshake {
            state: Some(State::Handshake(Box::new(hs))),
            initiator: false,
        })
    }

    pub fn is_initiator(&self) -> bool {
        self.initiator
    }

    pub fn is_complete(&self) -> bool {
        matches!(self.state, Some(State::Transport { .. }))
    }

    fn maybe_finish(&mut self) -> Result<(), SnowNoiseError> {
        let finished = match &self.state {
            Some(State::Handshake(hs)) => hs.is_handshake_finished(),
            _ => false,
        };
        if finished {
            // Tangkap hash + kunci statis lawan sebelum konversi
            // (TransportState snow 0.10 tidak membukanya lagi).
            let (handshake_hash, remote_static) = match &self.state {
                Some(State::Handshake(hs)) => (
                    hs.get_handshake_hash().to_vec(),
                    hs.get_remote_static().map(|k| k.to_vec()),
                ),
                _ => unreachable!(),
            };
            if let Some(State::Handshake(hs)) = self.state.take() {
                self.state = Some(State::Transport {
                    ts: Box::new(hs.into_transport_mode()?),
                    handshake_hash,
                    remote_static,
                });
            }
        }
        Ok(())
    }

    pub fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>, SnowNoiseError> {
        let mut buf = vec![0u8; BUF_LEN];
        let len = match &mut self.state {
            Some(State::Handshake(hs)) => hs.write_message(payload, &mut buf)?,
            _ => return Err(SnowNoiseError::NotTransport),
        };
        buf.truncate(len);
        self.maybe_finish()?;
        Ok(buf)
    }

    pub fn read_message(&mut self, message: &[u8]) -> Result<Vec<u8>, SnowNoiseError> {
        let mut buf = vec![0u8; BUF_LEN];
        let len = match &mut self.state {
            Some(State::Handshake(hs)) => hs.read_message(message, &mut buf)?,
            _ => return Err(SnowNoiseError::NotTransport),
        };
        buf.truncate(len);
        self.maybe_finish()?;
        Ok(buf)
    }

    pub fn encrypt_transport(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, SnowNoiseError> {
        let mut buf = vec![0u8; BUF_LEN];
        match &mut self.state {
            Some(State::Transport { ts, .. }) => {
                let len = ts.write_message(plaintext, &mut buf)?;
                buf.truncate(len);
                Ok(buf)
            }
            _ => Err(SnowNoiseError::NotTransport),
        }
    }

    pub fn decrypt_transport(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, SnowNoiseError> {
        let mut buf = vec![0u8; BUF_LEN];
        match &mut self.state {
            Some(State::Transport { ts, .. }) => {
                let len = ts.read_message(ciphertext, &mut buf)?;
                buf.truncate(len);
                Ok(buf)
            }
            _ => Err(SnowNoiseError::NotTransport),
        }
    }

    pub fn handshake_hash(&self) -> Option<Vec<u8>> {
        match &self.state {
            Some(State::Handshake(hs)) => Some(hs.get_handshake_hash().to_vec()),
            Some(State::Transport { handshake_hash, .. }) => Some(handshake_hash.clone()),
            None => None,
        }
    }

    pub fn remote_static_key(&self) -> Option<Vec<u8>> {
        match &self.state {
            Some(State::Handshake(hs)) => hs.get_remote_static().map(|k| k.to_vec()),
            Some(State::Transport { remote_static, .. }) => remote_static.clone(),
            None => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::noise_manual::{Handshake as ManualHandshake, KeyPair};

    #[test]
    fn snow_pair_roundtrip() {
        let mut a = SnowHandshake::new_initiator().unwrap();
        let mut b = SnowHandshake::new_responder().unwrap();
        let m0 = a.write_message(&[]).unwrap();
        b.read_message(&m0).unwrap();
        let m1 = b.write_message(&[]).unwrap();
        a.read_message(&m1).unwrap();
        let m2 = a.write_message(&[]).unwrap();
        b.read_message(&m2).unwrap();
        assert!(a.is_complete() && b.is_complete());
        assert_eq!(a.handshake_hash(), b.handshake_hash());
        let ct = a.encrypt_transport(b"halo dari snow").unwrap();
        assert_eq!(b.decrypt_transport(&ct).unwrap(), b"halo dari snow");
        let ct = b.encrypt_transport(b"balasan").unwrap();
        assert_eq!(a.decrypt_transport(&ct).unwrap(), b"balasan");
    }

    /// Interop: initiator snow ↔ responder manual (implementasi yang
    /// terbukti identik vektor kanonis). Bila snow menyimpang dari
    /// spesifikasi, handshake ini gagal.
    #[test]
    fn snow_initiator_vs_manual_responder() {
        let manual_kp = KeyPair::generate();
        let manual_pub = manual_kp.public;
        let mut snow_init = SnowHandshake::new_initiator().unwrap();
        let mut manual_resp = ManualHandshake::new(false, manual_kp);
        let m0 = snow_init.write_message(b"ping").unwrap();
        assert_eq!(manual_resp.read_message(&m0).unwrap(), b"ping");
        let m1 = manual_resp.write_message(b"pong").unwrap();
        assert_eq!(snow_init.read_message(&m1).unwrap(), b"pong");
        let m2 = snow_init.write_message(&[]).unwrap();
        manual_resp.read_message(&m2).unwrap();
        assert!(snow_init.is_complete() && manual_resp.is_complete());
        assert_eq!(
            snow_init.handshake_hash().unwrap(),
            manual_resp.handshake_hash().to_vec()
        );
        assert_eq!(snow_init.remote_static_key().unwrap(), manual_pub.to_vec());
        let ct = snow_init.encrypt_transport(b"transport snow->manual").unwrap();
        assert_eq!(manual_resp.decrypt_transport(&ct).unwrap(), b"transport snow->manual");
        let ct = manual_resp.encrypt_transport(b"transport manual->snow").unwrap();
        assert_eq!(snow_init.decrypt_transport(&ct).unwrap(), b"transport manual->snow");
    }

    /// Interop arah sebaliknya: initiator manual ↔ responder snow.
    #[test]
    fn manual_initiator_vs_snow_responder() {
        let mut manual_init = ManualHandshake::new(true, KeyPair::generate());
        let mut snow_resp = SnowHandshake::new_responder().unwrap();
        let m0 = manual_init.write_message(&[]).unwrap();
        snow_resp.read_message(&m0).unwrap();
        let m1 = snow_resp.write_message(&[]).unwrap();
        manual_init.read_message(&m1).unwrap();
        let m2 = manual_init.write_message(&[]).unwrap();
        snow_resp.read_message(&m2).unwrap();
        assert!(manual_init.is_complete() && snow_resp.is_complete());
        let ct = manual_init.encrypt_transport(b"dari manual").unwrap();
        assert_eq!(snow_resp.decrypt_transport(&ct).unwrap(), b"dari manual");
        let ct = snow_resp.encrypt_transport(b"dari snow").unwrap();
        assert_eq!(manual_init.decrypt_transport(&ct).unwrap(), b"dari snow");
    }

    #[test]
    fn snow_tampered_transport_rejected() {
        let mut a = SnowHandshake::new_initiator().unwrap();
        let mut b = SnowHandshake::new_responder().unwrap();
        b.read_message(&a.write_message(&[]).unwrap()).unwrap();
        a.read_message(&b.write_message(&[]).unwrap()).unwrap();
        b.read_message(&a.write_message(&[]).unwrap()).unwrap();
        let mut ct = a.encrypt_transport(b"rahasia").unwrap();
        let last = ct.len() - 1;
        ct[last] ^= 0x01;
        assert!(b.decrypt_transport(&ct).is_err());
    }
}
