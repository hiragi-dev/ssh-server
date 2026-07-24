use anyhow::anyhow;
use tokio_util::bytes::{Buf, Bytes};

use crate::{Parse, SshString};

#[derive(Debug)]
pub struct ChannelRequest {
    // ホスト側のチャンネル
    pub recipient_channel: u32,
    pub request_type: String,
    pub want_reply: bool,
}

#[derive(Debug)]
pub enum ChannelOpenType {
    PtyReq {
        term_env_value: String,
        term_width_characters: u32,
        term_height_rows: u32,
        term_width_pixels: u32,
        term_height_pixels: u32,
        encoded_term_modes: String,
    },
}

#[derive(Debug)]
pub struct ChannelOpenRequest {
    pub channel_type: ChannelType,
    pub sender_channel: u32,
    pub initial_window_size: u32,
    pub maximum_packet_size: u32,
}

#[derive(Debug)]
pub enum ChannelType {
    Session,
}

impl Parse for ChannelRequest {
    type Item = Bytes;

    fn parse(src: &Self::Item) -> anyhow::Result<(Self, usize)>
    where
        Self: Sized,
    {
        let mut src = src.clone();

        let recipient_channel = src.get_u32();
        let request_type = SshString::parse_mut(&mut src)?.to_string();
        let want_reply = if src.get_u8() == 0x01 { true } else { false };

        Ok((
            ChannelRequest {
                recipient_channel,
                request_type,
                want_reply,
            },
            0,
        ))
    }
}

impl Parse for ChannelOpenRequest {
    type Item = Bytes;

    fn parse(src: &Self::Item) -> anyhow::Result<(Self, usize)>
    where
        Self: Sized,
    {
        let mut src = src.clone();

        let channel_type = ChannelType::parse_mut(&mut src)?;
        let sender_channel = src.get_u32();
        let initial_window_size = src.get_u32();
        let maximum_packet_size = src.get_u32();

        Ok((
            ChannelOpenRequest {
                channel_type,
                sender_channel,
                initial_window_size,
                maximum_packet_size,
            },
            0,
        ))
    }
}

impl Parse for ChannelOpenType {
    type Item = Bytes;

    fn parse(src: &Self::Item) -> anyhow::Result<(Self, usize)>
    where
        Self: Sized,
    {
        let mut src = src.clone();
    }
}

impl Parse for ChannelType {
    type Item = Bytes;

    fn parse(src: &Self::Item) -> anyhow::Result<(Self, usize)>
    where
        Self: Sized,
    {
        let mut src = src.clone();

        let method = SshString::parse_mut(&mut src)?;

        match method.to_string().as_str() {
            // TODO: parse -> parse_mutの導出が逆
            "session" => Ok((ChannelType::Session, 7 + 4)),
            e => Err(anyhow!("unsupported channel type {}", e)),
        }
    }
}
