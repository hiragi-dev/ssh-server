use tokio_util::bytes::{Buf, Bytes};

use crate::{Parse, SshString};

#[derive(Debug)]
pub struct ChannelData {
    pub recipient_channel: u32,
    pub data: Bytes,
}

impl Parse for ChannelData {
    type Item = Bytes;

    fn parse_mut(src: &mut Self::Item) -> anyhow::Result<Self>
    where
        Self: Sized,
    {
        let recipient_channel = src.get_u32();
        let data = SshString::parse_mut(src)?.as_bytes();

        Ok(ChannelData {
            recipient_channel,
            data,
        })
    }
}
