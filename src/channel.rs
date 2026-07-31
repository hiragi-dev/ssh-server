use anyhow::anyhow;
use tokio_util::bytes::{Buf, Bytes};

use crate::{Parse, ShellEnv, SshString};

#[derive(Debug)]
pub struct ChannelRequest {
    // ホスト側のチャンネル
    pub recipient_channel: u32,
    pub request_type: String,
    pub want_reply: bool,
    pub req_type: ChannelType,
}

#[derive(Debug)]
pub enum ChannelType {
    PtyReq {
        term_env_var: String,
        term_width_characters: u32,
        term_height_rows: u32,
        term_width_pixels: u32,
        term_height_pixels: u32,
        encoded_term_modes: String,
    },
    Env(ShellEnv),
    Shell,
}

#[derive(Debug)]
pub struct ChannelOpenRequest {
    pub channel_type: ChannelOpenType,
    pub sender_channel: u32,
    pub initial_window_size: u32,
    pub maximum_packet_size: u32,
}

#[derive(Debug)]
pub enum ChannelOpenType {
    Session,
}

impl Parse for ChannelRequest {
    type Item = Bytes;

    // fn parse(src: &Self::Item) -> anyhow::Result<(Self, usize)>
    // where
    //     Self: Sized,
    // {
    //     let mut src = src.clone();

    //     let recipient_channel = src.get_u32();
    //     let request_type = SshString::parse_mut(&mut src)?.to_string();
    //     let want_reply = if src.get_u8() == 0x01 { true } else { false };

    //     let req_type = match request_type.as_str() {
    //         "pty-req" => ChannelType::parse_mut(&mut src)?,
    //         "env" => ChannelType::Env(ShellEnv::parse_mut(&mut src)?),
    //         "shell" => ChannelType::Shell,
    //         e => unreachable!("{:?}", e),
    //     };

    //     Ok((
    //         ChannelRequest {
    //             recipient_channel,
    //             request_type,
    //             want_reply,
    //             req_type,
    //         },
    //         0,
    //     ))
    // }

    fn parse_mut(src: &mut Self::Item) -> anyhow::Result<Self>
    where
        Self: Sized,
    {
        let recipient_channel = src.get_u32();
        let request_type = SshString::parse_mut(src)?.to_string();
        let want_reply = if src.get_u8() == 0x01 { true } else { false };

        let req_type = match request_type.as_str() {
            "pty-req" => ChannelType::parse_mut(src)?,
            "env" => ChannelType::Env(ShellEnv::parse_mut(src)?),
            "shell" => ChannelType::Shell,
            e => unreachable!("{:?}", e),
        };

        Ok(ChannelRequest {
            recipient_channel,
            request_type,
            want_reply,
            req_type,
        })
    }
}

impl Parse for ChannelOpenRequest {
    type Item = Bytes;

    // fn parse(src: &Self::Item) -> anyhow::Result<(Self, usize)>
    // where
    //     Self: Sized,
    // {
    //     let mut src = src.clone();

    //     let channel_type = ChannelOpenType::parse_mut(&mut src)?;
    //     let sender_channel = src.get_u32();
    //     let initial_window_size = src.get_u32();
    //     let maximum_packet_size = src.get_u32();

    //     Ok((
    //         ChannelOpenRequest {
    //             channel_type,
    //             sender_channel,
    //             initial_window_size,
    //             maximum_packet_size,
    //         },
    //         0,
    //     ))
    // }

    fn parse_mut(src: &mut Self::Item) -> anyhow::Result<Self>
    where
        Self: Sized,
    {
        let channel_type = ChannelOpenType::parse_mut(src)?;
        let sender_channel = src.get_u32();
        let initial_window_size = src.get_u32();
        let maximum_packet_size = src.get_u32();

        Ok(ChannelOpenRequest {
            channel_type,
            sender_channel,
            initial_window_size,
            maximum_packet_size,
        })
    }
}

impl Parse for ChannelType {
    type Item = Bytes;

    // fn parse(src: &Self::Item) -> anyhow::Result<(Self, usize)>
    // where
    //     Self: Sized,
    // {
    //     let mut src = src.clone();

    //     let term_env_var = SshString::parse_mut(&mut src)?.to_string();
    //     let term_width_characters = src.get_u32();
    //     let term_height_rows = src.get_u32();
    //     let term_width_pixels = src.get_u32();
    //     let term_height_pixels = src.get_u32();
    //     let encoded_term_modes = SshString::parse_mut(&mut src)?.to_string();

    //     Ok((
    //         ChannelType::PtyReq {
    //             term_env_var,
    //             term_width_characters,
    //             term_height_rows,
    //             term_width_pixels,
    //             term_height_pixels,
    //             encoded_term_modes,
    //         },
    //         0,
    //     ))
    // }
    fn parse_mut(src: &mut Self::Item) -> anyhow::Result<Self>
    where
        Self: Sized,
    {
        let term_env_var = SshString::parse_mut(src)?.to_string();
        let term_width_characters = src.get_u32();
        let term_height_rows = src.get_u32();
        let term_width_pixels = src.get_u32();
        let term_height_pixels = src.get_u32();
        let encoded_term_modes = SshString::parse_mut(src)?.to_string();

        Ok(ChannelType::PtyReq {
            term_env_var,
            term_width_characters,
            term_height_rows,
            term_width_pixels,
            term_height_pixels,
            encoded_term_modes,
        })
    }
}

impl Parse for ChannelOpenType {
    type Item = Bytes;

    // fn parse(src: &Self::Item) -> anyhow::Result<(Self, usize)>
    // where
    //     Self: Sized,
    // {
    //     let mut src = src.clone();

    //     let method = SshString::parse_mut(&mut src)?;

    //     match method.to_string().as_str() {
    //         // TODO: parse -> parse_mutの導出が逆
    //         "session" => Ok((ChannelOpenType::Session, 7 + 4)),
    //         e => Err(anyhow!("unsupported channel type {}", e)),
    //     }
    // }

    fn parse_mut(src: &mut Self::Item) -> anyhow::Result<Self>
    where
        Self: Sized,
    {
        let method = SshString::parse(src)?;

        match method.to_string().as_str() {
            // TODO: parse -> parse_mutの導出が逆
            "session" => Ok(ChannelOpenType::Session),
            e => Err(anyhow!("unsupported channel type {}", e)),
        }
    }
}
