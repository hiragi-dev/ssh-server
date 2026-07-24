use tokio_util::bytes::Bytes;

use crate::{Parse, SshString};

#[derive(Debug)]
pub struct Env {
    var_name: String,
    var_value: String,
}

impl Parse for Env {
    type Item = Bytes;

    fn parse(src: &Self::Item) -> anyhow::Result<(Self, usize)>
    where
        Self: Sized,
    {
        let mut src = src.clone();

        let var_name = SshString::parse_mut(&mut src)?.to_string();
        let var_value = SshString::parse_mut(&mut src)?.to_string();

        Ok((
            Env {
                var_name,
                var_value,
            },
            0,
        ))
    }
}
