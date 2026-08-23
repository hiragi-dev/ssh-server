use tokio_util::bytes::{Buf, Bytes};

use crate::{Parse, SshString};

#[derive(Debug, Clone)]
pub struct AuthRequest {
    pub user_name: String,
    pub service_name: String,
    pub method: AuthMethod,
}

#[derive(Debug, Clone)]
pub enum AuthMethod {
    Password(String),
    None,
}

impl Parse for AuthRequest {
    type Item = Bytes;

    fn parse_mut(src: &mut Self::Item) -> anyhow::Result<Self>
    where
        Self: Sized,
    {
        let user_name = SshString::parse_mut(src)?.to_string();
        let service_name = SshString::parse_mut(src)?.to_string();
        let method = AuthMethod::parse_mut(src)?;

        Ok(AuthRequest {
            user_name,
            service_name,
            method,
        })
    }
}

impl Parse for AuthMethod {
    type Item = Bytes;

    fn parse_mut(src: &mut Self::Item) -> anyhow::Result<Self>
    where
        Self: Sized,
    {
        let method = SshString::parse_mut(src)?;

        match method.to_string().as_str() {
            "password" => {
                let _ = src.get_u8();
                let plain_password = SshString::parse_mut(src)?.to_string();

                Ok(AuthMethod::Password(plain_password))
            }
            "none" => Ok(AuthMethod::None),
            _ => todo!(),
        }
    }
}
