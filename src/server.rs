<<<<<<< HEAD
use aes::{
    Aes128,
    cipher::{Array, KeyIvInit, StreamCipher, array::ArraySize},
};
use anyhow::{Context, Result, anyhow};
use futures::SinkExt;
use p256::{U32, ecdh::EphemeralSecret, elliptic_curve::rand_core::OsRng};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_stream::StreamExt;
use tokio_util::{
    bytes::{Buf, BufMut, Bytes, BytesMut},
    codec::Framed,
};
use tracing::info;

use crate::{
    Algorithm, AuthMethod, AuthRequest, BinaryPacketProtocol, Channel, ChannelData,
    ChannelOpenRequest, ChannelRequest, Cipher, Codec, EncodeToBytesMut,
    EncryptedBinaryPacketCodec, EphemeralPublicKey, Identification, Kex, KexAlgorithm,
    MessageNumber, Parse, RawMessage, RawMessageBuilder, ServiceRequest, SharedSecretKey,
    SignatureAlgorithm, SigningKey, SshBytesMut, SshNameList, SshString, VerifyingKey,
};

pub type Aes128Ctr128BE = ctr::Ctr128BE<aes::Aes128>;
pub struct SshServer {
    server_identification: Identification,
    client_identification: Option<String>,
    client_kexinit_payload: Option<Bytes>,
    algorithm: Algorithm,
    codec: Framed<TcpStream, Codec>,
    cipher: Option<Aes128Ctr128BE>,
    state: SshServerState,
    channels: Vec<Channel>,
}

#[derive(Debug)]
pub enum SshServerState {
    WaitForProtoVerEx,
    WaitForKexInit,
}

#[derive(Debug)]
pub struct SshServerBuilder {
    kex_algorithm: KexAlgorithm,
    server_host_key_algorithm: SignatureAlgorithm,
}

impl Default for SshServerBuilder {
    fn default() -> Self {
        SshServerBuilder {
            kex_algorithm: KexAlgorithm::EcdhSha2NistP256,
            server_host_key_algorithm: SignatureAlgorithm::EcdsaSha2NistP256,
        }
    }
}

impl SshServerBuilder {
    pub fn build(self, stream: TcpStream) -> SshServer {
        let protoversion = "2.0"; // RFC4253 version 2.0
        let softwareversion = "0.0"; // manually increment
        let identification = Identification::new(protoversion, softwareversion);

        SshServer {
            server_identification: identification,
            client_identification: None,
            client_kexinit_payload: None,
            algorithm: Algorithm::default(),
            codec: Framed::new(stream, Codec::Plain(BinaryPacketProtocol::new())),
            cipher: None,
            state: SshServerState::WaitForProtoVerEx,
            channels: Vec::new(),
        }
    }
}

impl SshServer {
    pub async fn run(&mut self) -> Result<()> {
        loop {
            if let SshServerState::WaitForProtoVerEx = self.state {
                info!("waiting for protocol version exchange");

                self.protocol_version_exchange().await?;
                self.checked_transition()?;

                continue;
            }

            let mut packet: BytesMut = self
                .codec
                .next()
                .await
                .context("failed to read binary packet for some reasons")??
                .into();

            if let Some(cipher) = self.cipher.as_mut() {
                cipher.apply_keystream(&mut packet);
            }

            let raw_msg = RawMessage::parse(&packet.freeze())?;
            info!("recv: {:?}", raw_msg.message_number);

            match raw_msg.message_number {
                MessageNumber::SSH_MSG_KEXINIT => {
                    self.client_kexinit_payload = Some(raw_msg.to_bytes());

                    let client_algorithm = Algorithm::parse(&raw_msg.paylaod)?;

                    info!(
                        "client: kex_algorithm: {:?}",
                        client_algorithm.kex_algorithms[0]
                    );

                    info!(
                        "client: server_host_key_algorithm: {:?}",
                        client_algorithm.server_host_key_algorithms[0]
                    );

                    info!(
                        "client: encryption_algorithms_client_to_server: {:?}",
                        client_algorithm.encryption_algorithms_client_to_server[0]
                    );

                    info!(
                        "client: encryption_algorithms_server_to_client: {:?}",
                        client_algorithm.encryption_algorithms_server_to_client[0]
                    );

                    self.algorithm_negotiation(&client_algorithm).await?;
                }
                MessageNumber::SSH_MSG_KEX_ECDH_INIT => {
                    let kex = Kex::parse(&raw_msg.paylaod, &self.algorithm)?;
                    self.kex_exchange(&kex).await?;
                }
                MessageNumber::SSH_MSG_SERVICE_REQUEST => {
                    let service_req = ServiceRequest::parse(&raw_msg.paylaod)?;
                    self.service_request(service_req).await?;
                }
                MessageNumber::SSH_MSG_USERAUTH_REQUEST => {
                    let auth_req = AuthRequest::parse(&raw_msg.paylaod)?;
                    self.auth_request(auth_req).await?;
                }
                MessageNumber::SSH_MSG_CHANNEL_OPEN => {
                    let channel_open_req = ChannelOpenRequest::parse(&raw_msg.paylaod)?;
                    self.channel_open_confirm(&channel_open_req).await?;
                }
                MessageNumber::SSH_MSG_CHANNEL_REQUEST => {
                    let channel_req = ChannelRequest::parse(&raw_msg.paylaod)?;
                    self.channel_open_request(&channel_req).await?;
                }
                MessageNumber::SSH_MSG_CHANNEL_DATA => {
                    let channel_data = ChannelData::parse(&raw_msg.paylaod)?;
                    self.channel_data(&channel_data).await?;
                }
                _ => {
                    println!("{:#?}", raw_msg);
                    todo!();
                }
            }
            // }
        }
    }

    pub fn checked_transition(&mut self) -> Result<()> {
        match &mut self.state {
            SshServerState::WaitForProtoVerEx => {
                if self.client_identification.is_some() {
                    self.state = SshServerState::WaitForKexInit;
                }

                Ok(())
            }
            SshServerState::WaitForKexInit => {
                todo!()
            }
        }
    }

    pub fn channel_mut(&mut self, recipient_channel: u32) -> Option<&mut Channel> {
        SshServer::find_channel(&mut self.channels, recipient_channel)
    }

    fn find_channel(channels: &mut [Channel], recipient_channel: u32) -> Option<&mut Channel> {
        channels
            .iter_mut()
            .find(|c| c.recipient_channel == recipient_channel)
    }

    pub async fn channel_data(&mut self, channel_data: &ChannelData) -> Result<()> {
        let Self {
            channels, codec, ..
        } = self;

        if let Some(channel) = Self::find_channel(channels, channel_data.recipient_channel) {
            channel.process(channel_data, codec).await?;
        }

        Ok(())
    }

    pub async fn channel_open_request(&mut self, channel_req: &ChannelRequest) -> Result<()> {
        if let Some(channel) = self.channel_mut(channel_req.recipient_channel) {
            // channel.process(channel_req);

            let success_raw_msg = RawMessageBuilder::new(MessageNumber::SSH_MSG_CHANNEL_SUCCESS)
                // クライアント側チャネル
                .put_u32(channel.recipient_channel)
                .build();

            self.codec.send(success_raw_msg.to_bytes()).await?;
            info!("send: SSH_MSG_CHANNEL_SUCCESS");
        }

        Ok(())
    }

    pub async fn channel_open_confirm(&mut self, channel_req: &ChannelOpenRequest) -> Result<()> {
        let channel = Channel::new(channel_req.sender_channel).await;

        let confirm_raw_msg =
            RawMessageBuilder::new(MessageNumber::SSH_MSG_CHANNEL_OPEN_CONFIRMATION)
                // クライアント側のチャンネル
                // .put_u32(channel_req.sender_channel)
                .put_u32(channel_req.sender_channel)
                // ホスト側のチャンネル
                .put_u32(channel.sender_channel)
                // .put_u32(channel.sender_channel)
                .put_u32(channel_req.initial_window_size)
                .put_u32(channel_req.maximum_packet_size)
                .build();

        self.codec.send(confirm_raw_msg.to_bytes()).await?;
        info!(
            "send: SSH_MSG_CHANNEL_OPEN_CONFIRMATION by channel {:?} {:?} {:?}",
            channel.recipient_channel, channel.sender_channel, channel_req.sender_channel
        );

        self.channels.push(channel);

        Ok(())
    }

    pub async fn auth_request(&mut self, auth_req: AuthRequest) -> Result<()> {
        match auth_req.method {
            AuthMethod::Password(plaintext_password) => {
                if plaintext_password == "test" {
                    let accept =
                        RawMessageBuilder::new(MessageNumber::SSH_MSG_USERAUTH_SUCCESS).build();

                    self.codec.send(accept.to_bytes()).await?;
                    info!("send: SSH_MSG_USERAUTH_SUCCESS");
                } else {
                    // let failure =
                    //     RawMessageBuilder::new(MessageNumber::SSH_MSG_USERAUTH_FAILURE).build();

                    // self.codec.send(failure.to_bytes()).await?;
                }
            }
            AuthMethod::None => {
                let msg = RawMessageBuilder::new(MessageNumber::SSH_MSG_USERAUTH_FAILURE)
                    .put_name_list(vec!["password"])
                    .put_bool(false)
                    .build();

                self.codec.send(msg.to_bytes()).await?;
            }
        }

        Ok(())
    }

    pub async fn service_request(&mut self, service_request: ServiceRequest) -> Result<()> {
        match service_request {
            ServiceRequest::UserAuth => {
                let accept_msg = RawMessageBuilder::new(MessageNumber::SSH_MSG_SERVICE_ACCEPT)
                    .put_ssh_string("ssh-userauth")
                    .build();

                self.codec.send(accept_msg.to_bytes()).await?;
            }
            ServiceRequest::Connection => todo!(),
        }

        Ok(())
    }

    pub async fn kex_exchange(&mut self, kex: &Kex) -> Result<()> {
        let (server_host_key, server_public_key) =
            match &self.algorithm.server_host_key_algorithms[0] {
                SignatureAlgorithm::EcdsaSha2NistP256 => Ok(SigningKey::ecdsa()),
                SignatureAlgorithm::Unsupported(unsupported) => {
                    Err(anyhow!("unsupported signature: {:?}", unsupported))
                }
            }?;

        let (shared_secret, server_emphemeral_key) = match &self.algorithm.kex_algorithms[0] {
            KexAlgorithm::EcdhSha2NistP256 => {
                let server_secret = EphemeralSecret::random(&mut OsRng);
                let server_emphemeral_key =
                    EphemeralPublicKey::EcdaNistP256(server_secret.public_key());
                let shared_secret = match kex.client_ephemeral_public_key {
                    EphemeralPublicKey::EcdaNistP256(client_ephemeral_public_key) => {
                        SharedSecretKey::EcdaNistP256(
                            server_secret.diffie_hellman(&client_ephemeral_public_key),
                        )
                    }
                };

                Ok((shared_secret, server_emphemeral_key))
            }
            KexAlgorithm::Unsupported(unsupported) => {
                Err(anyhow!("unsupported kex exchange: {:?}", unsupported))
            }
        }?;

        let V_C: String = self.client_identification.as_ref().unwrap().clone();
        let V_S: String = self.server_identification.to_crlf_excluded_str();
        let I_C = self.client_kexinit_payload.clone().context("unreachable")?;
        let I_S = self.algorithm.encode();
        let K_S: VerifyingKey = server_public_key;
        let Q_C: EphemeralPublicKey = kex.client_ephemeral_public_key.clone();
        let Q_S: EphemeralPublicKey = server_emphemeral_key.clone();
        let K: SharedSecretKey = shared_secret;

        let concatenation: BytesMut = BytesMut::new()
            .put_ssh_string(V_C)
            .put_ssh_string(V_S)
            .put_ssh_string(I_C)
            .put_ssh_string(I_S)
            .put_ssh_string(K_S.encode())
            .put(Q_C.clone())
            .put(Q_S.clone())
            .put_ssh_mpint(K.encode());

        let H: Array<u8, U32> = Sha256::digest(concatenation);
        let sign = server_host_key.sign(&H);

        let edch_reply = RawMessageBuilder::new(MessageNumber::SSH_MSG_KEX_ECDH_REPLY)
            .put_ssh_string(K_S.encode())
            .put(Q_S)
            .put(sign)
            .build();

        self.codec.send(edch_reply.to_bytes()).await?;

        let mut new_keys = self.codec.next().await.unwrap()?;

        let new_keys = RawMessageBuilder::new(MessageNumber::SSH_MSG_NEWKEYS).build();
        self.codec.send(new_keys.to_bytes()).await?;

        let session_id = H.clone();

        let (c2s_cipher, c2s_hmac_key) = {
            let c2s_iv = SshServer::compute_shared_secret_hash(&K, H, 'A', session_id);
            let c2s_iv: [u8; 16] = c2s_iv[0..16].try_into().unwrap();

            let c2s_enc_key = SshServer::compute_shared_secret_hash(&K, H, 'C', session_id);
            let c2s_enc_key: [u8; 16] = c2s_enc_key[0..16].try_into().unwrap();

            let c2s_int_key = SshServer::compute_shared_secret_hash(&K, H, 'E', session_id);
            let cipher = Aes128Ctr128BE::new(&c2s_enc_key.into(), &c2s_iv.into());

            (cipher, c2s_int_key)
        };

        let (s2c_cipher, s2c_hmac_key) = {
            let s2c_iv = SshServer::compute_shared_secret_hash(&K, H, 'B', session_id);
            let s2c_iv: [u8; 16] = s2c_iv[0..16].try_into().unwrap();

            let s2c_enc_key = SshServer::compute_shared_secret_hash(&K, H, 'D', session_id);
            let s2c_enc_key: [u8; 16] = s2c_enc_key[0..16].try_into().unwrap();

            let s2c_int_key = SshServer::compute_shared_secret_hash(&K, H, 'F', session_id);
            let cipher = Aes128Ctr128BE::new(&s2c_enc_key.into(), &s2c_iv.into());

            (cipher, s2c_int_key)
        };

        self.codec
            .codec_mut()
            .upgrade(c2s_cipher, s2c_cipher, c2s_hmac_key, s2c_hmac_key);
=======
use aes::Aes128;
// use aes_wasm::aes128ctr::{self, IV};
use bytes::{Buf, BufMut, BytesMut};
use ed25519_dalek::Signer;
use ed25519_dalek::pkcs8::KeypairBytes;
// use ecdsa::VerifyingKey;
use bytes::Bytes;
use futures::{SinkExt, Stream, StreamExt};
use p256::ecdh::EphemeralSecret;
use p256::ecdsa::Signature;
use p256::ecdsa::signature::SignerMut;
use p256::elliptic_curve::PublicKey;
use p256::elliptic_curve::rand_core::OsRng;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use p256::{EncodedPoint, NistP256, ecdsa};
use sha2::{Digest, Sha256};
// use ssh_key::PublicKey;
// use sec1::EncodedPoint;
use crate::{
    AlgorithmNegotiation, BinaryPacketCodec, ByteStream, Encode, EncodeToBytesMut, Message,
    MessageNumber, NameList, Parse, Payload, SshMpInt, SshPublicKey, SshSignature, SshString,
    algo_nego,
};
use crate::{EcdhKex, Msg};
use std::io::{self, Error, Sink};
use tokio::io::AsyncWrite;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
// use tokio_stream::StreamExt;
use p256::ecdsa::{VerifyingKey, signature::Verifier};
use tokio_util::codec::{Framed, FramedRead, FramedWrite};
#[derive(Debug, Clone)]
pub struct Identification {
    softwareversion: String,
    protoversion: String,
}

type Aes128Ctr64LE = ctr::Ctr64LE<aes::Aes128>;
use aes::cipher::{Array, BlockCipherDecrypt, KeyInit};

use ctr::Ctr128BE; // or LE depending on spec
use ctr::cipher::{KeyIvInit, StreamCipher};

type Aes128Ctr = Ctr128BE<Aes128>;

impl Identification {
    pub fn new(protoversion: String, softwareversion: String) -> Self {
        Identification {
            softwareversion,
            protoversion,
        }
    }

    pub fn as_crlf_excluded_str(&self) -> String {
        format!("SSH-{}-{}", self.protoversion, self.softwareversion)
            .trim_end_matches("\r\n")
            .to_string()
    }
}

#[derive(Debug, Clone)]
pub enum SshServerState {
    WaitForProtoEx,
    AfterProtoEx(State),
}

#[derive(Debug, Clone)]
pub enum State {
    WaitForKexInit,
    WaitForDhInit,
}

pub struct SshServer {
    // binary_packet_reader: Framed<TcpStream, BinaryPacketDecoder>,
    stream: TcpStream,
    client_identification: Option<Identification>,
    client_kex_init_payload: Option<Bytes>,
    server_kex_init_payload: Option<Bytes>,

    kex_algorithms: String,
    server_host_key_algorithms: String,
    encryption_algorithms_client_to_server: String,
    encryption_algorithms_server_to_client: String,
    mac_algorithms_client_to_server: String,
    mac_algorithms_server_to_client: String,

    state: SshServerState,
}

impl SshServer {
    pub fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            client_identification: None,
            client_kex_init_payload: None,
            server_kex_init_payload: None,
            kex_algorithms: "ecdh-sha2-nistp256".to_owned(),
            server_host_key_algorithms: "ecdsa-sha2-nistp256".to_owned(),
            encryption_algorithms_client_to_server: "aes128-ctr".to_owned(),
            encryption_algorithms_server_to_client: "aes128-ctr".to_owned(),
            mac_algorithms_client_to_server: "hmac-sha2-256".to_owned(),
            mac_algorithms_server_to_client: "hmac-sha2-256".to_owned(),
            state: SshServerState::WaitForProtoEx,
        }
    }

    pub async fn run(mut self) -> io::Result<()> {
        let j: tokio::task::JoinHandle<io::Result<()>> = tokio::spawn(async move {
            loop {
                match self.state {
                    SshServerState::WaitForProtoEx => {
                        let mut buf = BytesMut::new();

                        loop {
                            self.stream.read_buf(&mut buf).await?;
                            if buf.windows(2).any(|w| w == b"\r\n") {
                                break;
                            }
                        }

                        self.excahnge_identification(&mut buf).await?;
                    }
                    SshServerState::AfterProtoEx(ref state) => {
                        let mut binary_codec = {
                            match state {
                                _ => Framed::new(&mut self.stream, BinaryPacketCodec::Header),
                            }
                        };

                        let binary_packet = binary_codec
                            .next()
                            .await
                            .ok_or(Error::other("failed to read binary packet"))??;

                        match Msg::parse(binary_packet.payload.inner)? {
                            Msg::KexInit(payload) => {
                                self.alghorithm_negotiation(&payload).await?;
                            }
                            Msg::DhInit(mut payload) => self.key_exchange(&mut payload).await?,
                            _ => todo!(),
                        };
                    }
                }
            }
        });

        j.await?
    }

    pub async fn handle_connection(&mut self) -> io::Result<()> {
        // let client_identification = self.excahnge_identification().await?;
        // self.client_identification = Some(client_identification);

        // self.key_exchange().await?;
>>>>>>> main

        Ok(())
    }

<<<<<<< HEAD
    pub async fn algorithm_negotiation(&mut self, client_algorithm: &Algorithm) -> Result<()> {
        let server_algorithm = self.algorithm.encode();

        self.codec.send(server_algorithm).await?;
=======
    async fn key_exchange(&mut self, ecdh: &mut BytesMut) -> io::Result<()> {
        // let client_algorithm = self.alghorithm_negotiation().await?;

        // println!("{:#?}", client_algorithm);

        // let (mut read_half, write_half) = self.stream.split();
        // let mut binary_packet_reader = FramedRead::new(read_half, BinaryPacketDecoder::default());
        let mut binary_packet_codec = Framed::new(&mut self.stream, BinaryPacketCodec::Header);

        // let mut ecdh = binary_packet_codec
        //     .next()
        //     .await
        //     .ok_or(Error::other("failed to read binary packet"))??;

        let ecdh = EcdhKex::parse(ecdh.clone())?;
        let server_signing_key = ecdsa::SigningKey::random(&mut OsRng);
        let server_secret = EphemeralSecret::random(&mut OsRng);
        let server_shared = server_secret.diffie_hellman(&ecdh.client_public_key);
        let server_tmp_public = server_secret.public_key();
        let verifying_key = server_signing_key.verifying_key();

        let k_s = SshPublicKey::new("nistp256", *verifying_key);
        let v_c = self
            .client_identification
            .as_ref()
            .unwrap()
            .as_crlf_excluded_str();

        let k = server_shared.raw_secret_bytes().to_vec();
        let q_c = ecdh.client_public_key.to_encoded_point(false).to_bytes();
        let q_s = server_tmp_public.to_encoded_point(false).to_bytes();

        let exchange_concatation = ByteStream::new()
            .ssh_string(v_c) // V_C
            .ssh_string("SSH-2.0-OpenSSH_10.0") // V_S
            .ssh_string(self.client_kex_init_payload.clone().unwrap()) // I_C
            .ssh_string(self.server_kex_init_payload.clone().unwrap()) // I_S
            .extend(k_s.clone()) // K_S
            .ssh_string(q_c) // Q_C
            .ssh_string(q_s.clone()) // Q_S
            .ssh_mpint(k.clone()); // K

        let h = Sha256::digest(exchange_concatation.buffer);

        let session_id = h.clone();
        let iv = ByteStream::new()
            .ssh_mpint(k.clone())
            .put(Bytes::from_iter(h.clone()))
            .put(Bytes::from("A"))
            .put(Bytes::from_iter(session_id.clone()));
        let iv = Sha256::digest(iv.buffer);
        let iv: [u8; 16] = iv[0..16].try_into().unwrap();
        // self.

        let sign: Signature = server_signing_key.sign(&h);
        let sign = SshSignature::new(sign, "nistp256");

        let msg = Message::new(MessageNumber::SSH_MSG_KEX_ECDH_REPLY)
            .extend(k_s)
            .ssh_string(q_s)
            .extend(sign);

        // let mut writer = FramedWrite::new(write_half, BinaryPacketEncoder::default());
        binary_packet_codec.send(msg.buffer).await?;

        let mut new_keys = binary_packet_codec
            .next()
            .await
            .ok_or(Error::other("failed to read binary packet"))??;

        let msg = Message::new(MessageNumber::SSH_MSG_NEWKEYS);
        binary_packet_codec.send(msg.buffer).await?;

        // self.state = SshServerState::Encrypted { iv };

        let mut test_buf = [0; 1024];
        binary_packet_codec.get_mut().read(&mut test_buf).await?;

        let key_bytes = server_shared.raw_secret_bytes();
        let key: [u8; 16] = key_bytes[0..16].try_into().unwrap();

        let enc_key_material = ByteStream::new()
            .ssh_mpint(k.clone())
            .put(Bytes::from_iter(h.clone()))
            .put(Bytes::from("C"))
            .put(Bytes::from_iter(session_id.clone()));
        let enc_key = Sha256::digest(enc_key_material.buffer);
        let enc_key: [u8; 16] = enc_key[0..16].try_into().unwrap();

        let mut cipher = Aes128Ctr64LE::new(&enc_key.into(), &iv.into());

        println!("{:?}", &test_buf[..32]);
        cipher.apply_keystream(&mut test_buf[..32]);

        println!("{:?}", &test_buf[..32]);
>>>>>>> main

        Ok(())
    }

<<<<<<< HEAD
    pub async fn protocol_version_exchange(&mut self) -> Result<()> {
        let mut buf = BytesMut::new();

        loop {
            self.codec.get_mut().read_buf(&mut buf).await?;
            if buf.windows(2).any(|w| w == b"\r\n") {
                break;
            }
        }

        let client_identification = String::from_utf8_lossy(&buf).to_string();
        self.client_identification =
            Some(client_identification.trim_end_matches("\r\n").to_string());

        let mut client_identification = client_identification.split(" ");
        let client_identification = client_identification.next().unwrap().to_string();

        let (protoversion, softwareversion) = {
            let mut splitted = client_identification.splitn(3, "-");
=======
    async fn alghorithm_negotiation(
        &mut self,
        algo_nego: &AlgorithmNegotiation,
    ) -> io::Result<AlgorithmNegotiation> {
        let mut binary_packet_codec = Framed::new(&mut self.stream, BinaryPacketCodec::default());
        self.client_kex_init_payload = Some(algo_nego.payload.clone().freeze());

        // let algo_nego = AlgorithmNegotiation::parse(algo_nego.clone())?;

        // Selfに保存するなり何なり
        let mut server_algo_nego = algo_nego.clone();
        server_algo_nego.server_host_key_algorithms =
            NameList::new(vec![self.server_host_key_algorithms.clone()]);

        server_algo_nego.encryption_algorithms_client_to_server =
            NameList::new(vec![self.encryption_algorithms_client_to_server.clone()]);
        server_algo_nego.encryption_algorithms_server_to_client =
            NameList::new(vec![self.encryption_algorithms_server_to_client.clone()]);

        server_algo_nego.mac_algorithms_client_to_server =
            NameList::new(vec![self.mac_algorithms_client_to_server.clone()]);
        server_algo_nego.mac_algorithms_server_to_client =
            NameList::new(vec![self.mac_algorithms_server_to_client.clone()]);

        let server_algo_nego_encoded = server_algo_nego.encode();
        self.server_kex_init_payload = Some(server_algo_nego_encoded.clone().freeze());

        binary_packet_codec
            .send(server_algo_nego_encoded.clone())
            .await?;

        self.state = SshServerState::AfterProtoEx(State::WaitForDhInit);

        Ok(algo_nego.clone())
    }

    async fn excahnge_identification(&mut self, buf: &mut BytesMut) -> io::Result<Identification> {
        let identification = String::from_utf8_lossy(&buf);

        let (protoversion, softwareversion) = {
            let mut splitted = identification.split("-").map(String::from);
>>>>>>> main
            let _ = splitted.next();

            let protoversion = splitted
                .next()
<<<<<<< HEAD
                .map(String::from)
                .context("failed to parse protoversion")?;

            let softwareversion = splitted
                .next()
                .map(String::from)
                .context("failed to parse softwareversion")?;
=======
                .ok_or(Error::other("failed to parse protoversion"))?;

            let softwareversion = splitted
                .next()
                .ok_or(Error::other("failed to parse softwareversion"))?;
>>>>>>> main

            (protoversion, softwareversion)
        };

<<<<<<< HEAD
        info!(
            "client: identification: {}",
            self.client_identification.clone().unwrap()
        );

        self.codec
            .get_mut()
            .write_all(
                format!("{}\r\n", self.server_identification.to_crlf_excluded_str()).as_bytes(),
            )
            .await?;

        Ok(())
    }

    fn compute_shared_secret_hash(
        k: &SharedSecretKey,
        h: Array<u8, U32>,
        c: char,
        session_id: Array<u8, U32>,
    ) -> Array<u8, U32> {
        let shared = BytesMut::new()
            .put_ssh_mpint(k.encode())
            .put_bytes(Bytes::from_iter(h.clone()))
            .put_bytes(Bytes::from(String::from(c)))
            .put_bytes(Bytes::from_iter(session_id.clone()));

        Sha256::digest(shared)
=======
        self.stream.write_all(b"SSH-2.0-OpenSSH_10.0\r\n").await?;

        self.client_identification = Some(Identification::new(
            protoversion.clone(),
            softwareversion.clone(),
        ));

        self.state = SshServerState::AfterProtoEx(State::WaitForKexInit);

        Ok(Identification::new(protoversion, softwareversion))
        // Ok(SshServerState::AfterProtoEx(State::WaitForKexInit))
    }
}

fn dump<const N: usize>(src: &BytesMut) {
    for row in src.chunks(N) {
        println!("{:02x?}", row);
>>>>>>> main
    }
}
