use anyhow::anyhow;
use tokio_util::bytes::Bytes;

use crate::{Parse, SshString};

#[derive(Debug)]
pub enum ServiceRequest {
    UserAuth,
    Connection,
}

impl Parse for ServiceRequest {
    type Item = Bytes;

    fn parse_mut(src: &mut Self::Item) -> anyhow::Result<Self>
    where
        Self: Sized,
    {
        let service_name = SshString::parse_mut(src)?;

        match service_name.to_string().as_str() {
            "ssh-userauth" => Ok(ServiceRequest::UserAuth),
            "ssh-connection" => Ok(ServiceRequest::Connection),
            _ => Err(anyhow!("unsupported service: {:?}", service_name)),
        }
    }
}
