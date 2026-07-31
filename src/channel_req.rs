use tokio_util::bytes::Bytes;

use crate::{Parse, SshString};

#[derive(Debug)]
pub struct ShellEnv {
    var_name: String,
    var_value: String,
}

impl Parse for ShellEnv {
    type Item = Bytes;

    // fn parse(src: &Self::Item) -> anyhow::Result<(Self, usize)>
    // where
    //     Self: Sized,
    // {
    //     let mut src = src.clone();

    //     let var_name = SshString::parse_mut(&mut src)?.to_string();
    //     let var_value = SshString::parse_mut(&mut src)?.to_string();

    //     Ok((
    //         ShellEnv {
    //             var_name,
    //             var_value,
    //         },
    //         0,
    //     ))
    // }\
    fn parse_mut(src: &mut Self::Item) -> anyhow::Result<Self>
    where
        Self: Sized,
    {
        let var_name = SshString::parse_mut(src)?.to_string();
        let var_value = SshString::parse_mut(src)?.to_string();

        Ok(ShellEnv {
            var_name,
            var_value,
        })
    }
}
