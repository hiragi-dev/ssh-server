use tokio_util::bytes::{Buf, Bytes};

use crate::{Parse, SshString};

#[derive(Debug)]
pub struct ChannelData {
    pub recipient_channel: u32,
    pub data: String,
}

impl Parse for ChannelData {
    type Item = Bytes;

    fn parse(src: &Self::Item) -> anyhow::Result<(Self, usize)>
    where
        Self: Sized,
    {
        let mut src = src.clone();

        let recipient_channel = src.get_u32();
        let data = SshString::parse_mut(&mut src)?.to_string();

        Ok((
            ChannelData {
                recipient_channel,
                data,
            },
            0,
        ))
    }
}
