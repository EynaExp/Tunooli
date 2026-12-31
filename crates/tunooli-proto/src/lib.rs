//! Inner encrypted tunnel protocol.
//!
//! The carrier (HTTP/3 WebTransport, WebSocket/HTTP2, DoH) only transports opaque
//! frames. This crate handles mutual PSK+pinned-key authentication, directional
//! session keys, padded AEAD framing, and multiplexed control/data messages.
//!
//! Wire frame:
//! ```text
//! [u16 BE total_len][u64 BE seq][ChaCha20Poly1305 ciphertext + tag]
//! ```
//! AAD is `total_len || seq`; the 12-byte nonce is `nonce_prefix(4) || seq(8)`.
//! Sequence numbers are strictly increasing, giving replay protection and
//! eliminating reordering assumptions on the carrier.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};

pub const MAX_FRAME_LEN: usize = u16::MAX as usize;
const HEADER_LEN: usize = 2 + 8;
const TAG_LEN: usize = 16;
const FRAME_OVERHEAD: usize = HEADER_LEN + TAG_LEN;
const MAGIC: &[u8; 4] = b"TNL1";
const HELLO_LEN: usize = 4 + 32 + 16 + 32;
const ACK_LEN: usize = 4 + 16 + 32;

pub type Psk = [u8; 32];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtoError {
    #[error("malformed handshake")]
    MalformedHello,
    #[error("handshake authentication failed")]
    AuthFailed,
    #[error("handshake nonce mismatch")]
    NonceMismatch,
    #[error("frame too short")]
    ShortFrame,
    #[error("frame length mismatch")]
    LengthMismatch,
    #[error("frame exceeds maximum size")]
    OversizedFrame,
    #[error("out-of-order or replayed frame (expected {expected}, got {actual})")]
    BadSequence { expected: u64, actual: u64 },
    #[error("frame decryption failed")]
    DecryptFailed,
    #[error("malformed message: {0}")]
    MalformedMessage(&'static str),
    #[error("sequence number exhausted")]
    SequenceExhausted,
    #[error("key derivation failed")]
    KeyDerivation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    Normal = 0,
    Refused = 1,
    Reset = 2,
    Timeout = 3,
}

impl CloseReason {
    fn from_u8(value: u8) -> Result<Self, ProtoError> {
        match value {
            0 => Ok(Self::Normal),
            1 => Ok(Self::Refused),
            2 => Ok(Self::Reset),
            3 => Ok(Self::Timeout),
            _ => Err(ProtoError::MalformedMessage("unknown close reason")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// Ask the agent to open an outbound TCP connection to `host:port`.
    Open {
        flow: u32,
        host: String,
        port: u16,
    },
    /// Relayed TCP bytes for a flow.
    Data {
        flow: u32,
        data: Vec<u8>,
    },
    /// Close a flow.
    Close {
        flow: u32,
        reason: CloseReason,
    },
    /// Raw IP packet for L3/TUN mode.
    Packet {
        flow: u32,
        data: Vec<u8>,
    },
    Ping {
        id: u64,
    },
    Pong {
        id: u64,
    },
    /// Chained pivot: listen on `bind` and forward accepted peers to `target`.
    ListenerAdd {
        id: u32,
        bind: String,
        target: String,
    },
    ListenerStop {
        id: u32,
    },
    OpenOk {
        flow: u32,
    },
    OpenFail {
        flow: u32,
        reason: u8,
    },
    /// Agent's display label (hostname/user), sent once after handshake.
    AgentInfo {
        name: String,
    },
}

fn put_u16(buf: &mut Vec<u8>, value: u16) {
    buf.extend_from_slice(&value.to_be_bytes());
}

fn put_u32(buf: &mut Vec<u8>, value: u32) {
    buf.extend_from_slice(&value.to_be_bytes());
}

fn put_u64(buf: &mut Vec<u8>, value: u64) {
    buf.extend_from_slice(&value.to_be_bytes());
}

fn put_str(buf: &mut Vec<u8>, value: &str, what: &'static str) -> Result<(), ProtoError> {
    let bytes = value.as_bytes();
    if bytes.len() > u16::MAX as usize {
        return Err(ProtoError::MalformedMessage(what));
    }
    put_u16(buf, bytes.len() as u16);
    buf.extend_from_slice(bytes);
    Ok(())
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize, what: &'static str) -> Result<&'a [u8], ProtoError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(ProtoError::MalformedMessage(what))?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(ProtoError::MalformedMessage(what))?;
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self, what: &'static str) -> Result<u8, ProtoError> {
        Ok(self.take(1, what)?[0])
    }

    fn u16(&mut self, what: &'static str) -> Result<u16, ProtoError> {
        let raw = self.take(2, what)?;
        Ok(u16::from_be_bytes([raw[0], raw[1]]))
    }

    fn u32(&mut self, what: &'static str) -> Result<u32, ProtoError> {
        let raw = self.take(4, what)?;
        Ok(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }

    fn u64(&mut self, what: &'static str) -> Result<u64, ProtoError> {
        let raw = self.take(8, what)?;
        Ok(u64::from_be_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]))
    }

    fn str(&mut self, what: &'static str) -> Result<String, ProtoError> {
        let len = self.u16(what)? as usize;
        let raw = self.take(len, what)?;
        String::from_utf8(raw.to_vec()).map_err(|_| ProtoError::MalformedMessage(what))
    }

    fn bytes(&mut self, what: &'static str) -> Result<Vec<u8>, ProtoError> {
        let len = self.u16(what)? as usize;
        Ok(self.take(len, what)?.to_vec())
    }
}

impl Message {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut buf = Vec::new();
        match self {
            Self::Open { flow, host, port } => {
                buf.push(1);
                put_u32(&mut buf, *flow);
                put_str(&mut buf, host, "open host")?;
                put_u16(&mut buf, *port);
            }
            Self::Data { flow, data } => {
                if data.len() > u16::MAX as usize {
                    return Err(ProtoError::OversizedFrame);
                }
                buf.push(2);
                put_u32(&mut buf, *flow);
                put_u16(&mut buf, data.len() as u16);
                buf.extend_from_slice(data);
            }
            Self::Close { flow, reason } => {
                buf.push(3);
                put_u32(&mut buf, *flow);
                buf.push(*reason as u8);
            }
            Self::Packet { flow, data } => {
                if data.len() > u16::MAX as usize {
                    return Err(ProtoError::OversizedFrame);
                }
                buf.push(4);
                put_u32(&mut buf, *flow);
                put_u16(&mut buf, data.len() as u16);
                buf.extend_from_slice(data);
            }
            Self::Ping { id } => {
                buf.push(5);
                put_u64(&mut buf, *id);
            }
            Self::Pong { id } => {
                buf.push(6);
                put_u64(&mut buf, *id);
            }
            Self::ListenerAdd { id, bind, target } => {
                buf.push(7);
                put_u32(&mut buf, *id);
                put_str(&mut buf, bind, "listener bind")?;
                put_str(&mut buf, target, "listener target")?;
            }
            Self::ListenerStop { id } => {
                buf.push(8);
                put_u32(&mut buf, *id);
            }
            Self::OpenOk { flow } => {
                buf.push(9);
                put_u32(&mut buf, *flow);
            }
            Self::OpenFail { flow, reason } => {
                buf.push(10);
                put_u32(&mut buf, *flow);
                buf.push(*reason);
            }
            Self::AgentInfo { name } => {
                buf.push(11);
                put_str(&mut buf, name, "agent name")?;
            }
        }
        Ok(buf)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, ProtoError> {
        let mut r = Reader::new(raw);
        match r.u8("message kind")? {
            1 => Ok(Self::Open {
                flow: r.u32("flow")?,
                host: r.str("open host")?,
                port: r.u16("open port")?,
            }),
            2 => Ok(Self::Data {
                flow: r.u32("flow")?,
                data: r.bytes("data")?,
            }),
            3 => Ok(Self::Close {
                flow: r.u32("flow")?,
                reason: CloseReason::from_u8(r.u8("close reason")?)?,
            }),
            4 => Ok(Self::Packet {
                flow: r.u32("flow")?,
                data: r.bytes("packet")?,
            }),
            5 => Ok(Self::Ping {
                id: r.u64("ping id")?,
            }),
            6 => Ok(Self::Pong {
                id: r.u64("pong id")?,
            }),
            7 => Ok(Self::ListenerAdd {
                id: r.u32("listener id")?,
                bind: r.str("listener bind")?,
                target: r.str("listener target")?,
            }),
            8 => Ok(Self::ListenerStop {
                id: r.u32("listener id")?,
            }),
            9 => Ok(Self::OpenOk {
                flow: r.u32("flow")?,
            }),
            10 => Ok(Self::OpenFail {
                flow: r.u32("flow")?,
                reason: r.u8("reason")?,
            }),
            11 => Ok(Self::AgentInfo {
                name: r.str("agent name")?,
            }),
            _ => Err(ProtoError::MalformedMessage("unknown message kind")),
        }
    }
}

#[derive(Clone, Copy)]
struct DerivedKeys {
    c2s: [u8; 32],
    s2c: [u8; 32],
    c2s_nonce: [u8; 4],
    s2c_nonce: [u8; 4],
}

fn derive_keys(shared: &[u8; 32], psk: &Psk, nonce: &[u8; 16]) -> Result<DerivedKeys, ProtoError> {
    let mut ikm = Vec::with_capacity(64);
    ikm.extend_from_slice(shared);
    ikm.extend_from_slice(psk);
    let hkdf = Hkdf::<Sha256>::new(Some(nonce), &ikm);
    let mut okm = [0u8; 72];
    hkdf.expand(b"tunooli-session-v1", &mut okm)
        .map_err(|_| ProtoError::KeyDerivation)?;
    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    let mut c2s_nonce = [0u8; 4];
    let mut s2c_nonce = [0u8; 4];
    c2s.copy_from_slice(&okm[0..32]);
    s2c.copy_from_slice(&okm[32..64]);
    c2s_nonce.copy_from_slice(&okm[64..68]);
    s2c_nonce.copy_from_slice(&okm[68..72]);
    Ok(DerivedKeys {
        c2s,
        s2c,
        c2s_nonce,
        s2c_nonce,
    })
}

type HmacSha256 = Hmac<Sha256>;

fn client_tag(
    psk: &Psk,
    server_pub: &PublicKey,
    eph_pub: &PublicKey,
    nonce: &[u8; 16],
) -> Result<[u8; 32], ProtoError> {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(psk).map_err(|_| ProtoError::KeyDerivation)?;
    mac.update(b"tunooli-client-v1");
    mac.update(server_pub.as_bytes());
    mac.update(eph_pub.as_bytes());
    mac.update(nonce);
    let mut tag = [0u8; 32];
    tag.copy_from_slice(mac.finalize().into_bytes().as_slice());
    Ok(tag)
}

fn server_tag(psk: &Psk, eph_pub: &PublicKey, nonce: &[u8; 16]) -> Result<[u8; 32], ProtoError> {
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(psk).map_err(|_| ProtoError::KeyDerivation)?;
    mac.update(b"tunooli-server-v1");
    mac.update(eph_pub.as_bytes());
    mac.update(nonce);
    let mut tag = [0u8; 32];
    tag.copy_from_slice(mac.finalize().into_bytes().as_slice());
    Ok(tag)
}

/// Agent-side handshake state, consumed by `finish`.
pub struct ClientHandshake {
    secret: StaticSecret,
    public: PublicKey,
    nonce: [u8; 16],
    server_public: PublicKey,
}

impl ClientHandshake {
    pub fn new(server_public: PublicKey) -> Self {
        let secret = StaticSecret::random();
        let public = PublicKey::from(&secret);
        let mut nonce = [0u8; 16];
        rand::rng().fill_bytes(&mut nonce);
        Self {
            secret,
            public,
            nonce,
            server_public,
        }
    }

    /// First carrier frame: `magic || eph_pub || nonce || tag`.
    pub fn client_hello(&self, psk: &Psk) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::with_capacity(HELLO_LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(self.public.as_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&client_tag(
            psk,
            &self.server_public,
            &self.public,
            &self.nonce,
        )?);
        Ok(out)
    }

    /// Verify the server's ack and derive the client's directional session keys.
    pub fn finish(self, psk: &Psk, server_ack: &[u8]) -> Result<Session, ProtoError> {
        if server_ack.len() != ACK_LEN || &server_ack[0..4] != MAGIC {
            return Err(ProtoError::MalformedHello);
        }
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&server_ack[4..20]);
        if nonce != self.nonce {
            return Err(ProtoError::NonceMismatch);
        }
        let mut expected = [0u8; 32];
        expected.copy_from_slice(&server_ack[20..52]);
        let actual = server_tag(psk, &self.public, &self.nonce)?;
        if !constant_time_eq(&expected, &actual) {
            return Err(ProtoError::AuthFailed);
        }
        let shared = self.secret.diffie_hellman(&self.server_public);
        let shared_bytes = *shared.as_bytes();
        let keys = derive_keys(&shared_bytes, psk, &self.nonce)?;
        Ok(Session {
            sender: SessionSender {
                key: keys.c2s,
                nonce_prefix: keys.c2s_nonce,
                seq: 0,
            },
            receiver: SessionReceiver {
                key: keys.s2c,
                nonce_prefix: keys.s2c_nonce,
                seq: 0,
            },
        })
    }
}

/// Proxy-side long-term identity.
#[derive(Clone)]
pub struct ServerIdentity {
    secret: StaticSecret,
    pub public: PublicKey,
}

impl ServerIdentity {
    pub fn generate() -> Self {
        let secret = StaticSecret::random();
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    pub fn from_secret(secret: StaticSecret) -> Self {
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    /// Authenticate `client_hello` and produce `(server_ack, session)`.
    pub fn accept(&self, psk: &Psk, client_hello: &[u8]) -> Result<(Vec<u8>, Session), ProtoError> {
        if client_hello.len() != HELLO_LEN || &client_hello[0..4] != MAGIC {
            return Err(ProtoError::MalformedHello);
        }
        let mut eph_bytes = [0u8; 32];
        eph_bytes.copy_from_slice(&client_hello[4..36]);
        let eph_pub = PublicKey::from(eph_bytes);
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&client_hello[36..52]);
        let mut provided = [0u8; 32];
        provided.copy_from_slice(&client_hello[52..84]);
        let expected = client_tag(psk, &self.public, &eph_pub, &nonce)?;
        if !constant_time_eq(&provided, &expected) {
            return Err(ProtoError::AuthFailed);
        }
        let shared = self.secret.diffie_hellman(&eph_pub);
        let shared_bytes = *shared.as_bytes();
        let keys = derive_keys(&shared_bytes, psk, &nonce)?;
        let mut ack = Vec::with_capacity(ACK_LEN);
        ack.extend_from_slice(MAGIC);
        ack.extend_from_slice(&nonce);
        ack.extend_from_slice(&server_tag(psk, &eph_pub, &nonce)?);
        let session = Session {
            sender: SessionSender {
                key: keys.s2c,
                nonce_prefix: keys.s2c_nonce,
                seq: 0,
            },
            receiver: SessionReceiver {
                key: keys.c2s,
                nonce_prefix: keys.c2s_nonce,
                seq: 0,
            },
        };
        Ok((ack, session))
    }
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Authenticated, padded frame stream derived from a completed handshake.
#[derive(Debug)]
pub struct Session {
    sender: SessionSender,
    receiver: SessionReceiver,
}

impl Session {
    /// Seal `msg`, padding the total frame length up to `bucket` bytes.
    pub fn seal(&mut self, msg: &Message, bucket: usize) -> Result<Vec<u8>, ProtoError> {
        self.sender.seal(msg, bucket)
    }

    /// Verify and decode one frame. Trailing random padding is ignored.
    pub fn open(&mut self, wire: &[u8]) -> Result<Message, ProtoError> {
        self.receiver.open(wire)
    }

    /// Split into independent send and receive halves for concurrent tasks.
    pub fn split(self) -> (SessionSender, SessionReceiver) {
        (self.sender, self.receiver)
    }
}

#[derive(Debug)]
pub struct SessionSender {
    key: [u8; 32],
    nonce_prefix: [u8; 4],
    seq: u64,
}

impl SessionSender {
    pub fn seal(&mut self, msg: &Message, bucket: usize) -> Result<Vec<u8>, ProtoError> {
        let body = msg.encode()?;
        let minimum = body.len().saturating_add(FRAME_OVERHEAD);
        if minimum > MAX_FRAME_LEN {
            return Err(ProtoError::OversizedFrame);
        }
        let bucket = bucket.max(FRAME_OVERHEAD).next_power_of_two();
        let total = minimum.div_ceil(bucket).saturating_mul(bucket);
        if total > MAX_FRAME_LEN {
            return Err(ProtoError::OversizedFrame);
        }
        let pad_len = total - FRAME_OVERHEAD - body.len();
        let mut plaintext = Vec::with_capacity(body.len() + pad_len);
        plaintext.extend_from_slice(&body);
        let mut padding = vec![0u8; pad_len];
        rand::rng().fill_bytes(&mut padding);
        plaintext.extend_from_slice(&padding);

        let seq = self.seq;
        if seq == u64::MAX {
            return Err(ProtoError::SequenceExhausted);
        }
        let mut aad = Vec::with_capacity(HEADER_LEN);
        put_u16(&mut aad, total as u16);
        put_u64(&mut aad, seq);
        let nonce = make_nonce(&self.nonce_prefix, seq);
        let cipher =
            ChaCha20Poly1305::new_from_slice(&self.key).map_err(|_| ProtoError::KeyDerivation)?;
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| ProtoError::DecryptFailed)?;
        self.seq = seq + 1;
        let mut frame = Vec::with_capacity(total);
        frame.extend_from_slice(&aad);
        frame.extend_from_slice(&ciphertext);
        Ok(frame)
    }
}

#[derive(Debug)]
pub struct SessionReceiver {
    key: [u8; 32],
    nonce_prefix: [u8; 4],
    seq: u64,
}

impl SessionReceiver {
    pub fn open(&mut self, wire: &[u8]) -> Result<Message, ProtoError> {
        if wire.len() < FRAME_OVERHEAD {
            return Err(ProtoError::ShortFrame);
        }
        let declared = u16::from_be_bytes([wire[0], wire[1]]) as usize;
        if declared > MAX_FRAME_LEN {
            return Err(ProtoError::OversizedFrame);
        }
        if declared != wire.len() {
            return Err(ProtoError::LengthMismatch);
        }
        let seq = u64::from_be_bytes([
            wire[2], wire[3], wire[4], wire[5], wire[6], wire[7], wire[8], wire[9],
        ]);
        if seq != self.seq {
            return Err(ProtoError::BadSequence {
                expected: self.seq,
                actual: seq,
            });
        }
        let nonce = make_nonce(&self.nonce_prefix, seq);
        let cipher =
            ChaCha20Poly1305::new_from_slice(&self.key).map_err(|_| ProtoError::KeyDerivation)?;
        let plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &wire[HEADER_LEN..],
                    aad: &wire[..HEADER_LEN],
                },
            )
            .map_err(|_| ProtoError::DecryptFailed)?;
        self.seq = seq + 1;
        Message::decode(&plaintext)
    }
}

fn make_nonce(prefix: &[u8; 4], seq: u64) -> chacha20poly1305::Nonce {
    let mut bytes = [0u8; 12];
    bytes[0..4].copy_from_slice(prefix);
    bytes[4..12].copy_from_slice(&seq.to_be_bytes());
    *chacha20poly1305::Nonce::from_slice(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(psk: &Psk) -> (Session, Session) {
        let server = ServerIdentity::generate();
        let client = ClientHandshake::new(server.public);
        let hello = client.client_hello(psk).expect("client hello");
        let (ack, server_session) = server.accept(psk, &hello).expect("server accept");
        let client_session = client.finish(psk, &ack).expect("client finish");
        (client_session, server_session)
    }

    fn all_messages() -> Vec<Message> {
        vec![
            Message::Open {
                flow: 7,
                host: "10.0.0.5".into(),
                port: 445,
            },
            Message::Data {
                flow: 7,
                data: b"hello tunnel".to_vec(),
            },
            Message::Close {
                flow: 7,
                reason: CloseReason::Refused,
            },
            Message::Packet {
                flow: 1,
                data: vec![0x45, 0x00, 0x00, 0x14],
            },
            Message::Ping { id: 42 },
            Message::Pong { id: 42 },
            Message::ListenerAdd {
                id: 3,
                bind: "0.0.0.0:11601".into(),
                target: "127.0.0.1:11601".into(),
            },
            Message::ListenerStop { id: 3 },
            Message::AgentInfo {
                name: "operator@host".into(),
            },
        ]
    }

    #[test]
    fn handshake_and_bidirectional_roundtrip() {
        let psk = [7u8; 32];
        let (mut client, mut server) = pair(&psk);
        for msg in all_messages() {
            let frame = client.seal(&msg, 256).expect("seal");
            assert_eq!(frame.len() % 256, 0, "frame padded to bucket");
            assert_eq!(server.open(&frame).expect("open"), msg);
        }
        let reply = Message::Pong { id: 99 };
        let frame = server.seal(&reply, 128).expect("seal reply");
        assert_eq!(frame.len() % 128, 0);
        assert_eq!(client.open(&frame).expect("open reply"), reply);
    }

    #[test]
    fn wrong_psk_fails_handshake() {
        let server = ServerIdentity::generate();
        let client = ClientHandshake::new(server.public);
        let hello = client.client_hello(&[1u8; 32]).expect("client hello");
        assert_eq!(
            server.accept(&[2u8; 32], &hello).err(),
            Some(ProtoError::AuthFailed)
        );
    }

    #[test]
    fn tampered_frame_fails_auth() {
        let (mut client, mut server) = pair(&[3u8; 32]);
        let mut frame = client.seal(&Message::Ping { id: 1 }, 64).expect("seal");
        let last = frame.len() - 1;
        frame[last] ^= 0x01;
        assert_eq!(server.open(&frame), Err(ProtoError::DecryptFailed));
        // A failed open does not advance the receive sequence, while the sender
        // has already consumed its sequence number: the session must be dropped.
        let next = client.seal(&Message::Ping { id: 2 }, 64).expect("seal");
        assert_eq!(
            server.open(&next),
            Err(ProtoError::BadSequence {
                expected: 0,
                actual: 1
            })
        );
    }

    #[test]
    fn replay_is_rejected() {
        let (mut client, mut server) = pair(&[4u8; 32]);
        let frame = client.seal(&Message::Ping { id: 1 }, 64).expect("seal");
        assert!(server.open(&frame).is_ok());
        assert_eq!(
            server.open(&frame),
            Err(ProtoError::BadSequence {
                expected: 1,
                actual: 0
            })
        );
    }

    #[test]
    fn length_mismatch_is_rejected() {
        let (mut client, mut server) = pair(&[5u8; 32]);
        let frame = client.seal(&Message::Ping { id: 1 }, 64).expect("seal");
        let mut truncated = frame.clone();
        truncated.pop();
        assert_eq!(server.open(&truncated), Err(ProtoError::LengthMismatch));
        assert!(server.open(&frame).is_ok());
    }

    #[test]
    fn oversized_payload_is_rejected() {
        let (mut client, _) = pair(&[6u8; 32]);
        let huge = Message::Data {
            flow: 1,
            data: vec![0u8; u16::MAX as usize + 1],
        };
        assert_eq!(client.seal(&huge, 256), Err(ProtoError::OversizedFrame));
    }

    #[test]
    fn message_encoding_rejects_truncated_input() {
        let encoded = Message::Open {
            flow: 1,
            host: "a".into(),
            port: 80,
        }
        .encode()
        .expect("encode");
        for cut in 0..encoded.len() {
            assert!(Message::decode(&encoded[..cut]).is_err());
        }
    }
}
