use super::auth_proxy::{AuthProxy, AuthRpcRet, FACTOTUM_RPC};
use super::{AuthError, AuthInfo};

pub struct Challenge {
    proxy: AuthProxy,
    bytes: Vec<u8>,
}

impl Challenge {
    pub fn start(params: &str) -> Result<Self, AuthError> {
        let mut proxy = AuthProxy::new();
        proxy.connect(FACTOTUM_RPC)?;
        if proxy.start(params)? != AuthRpcRet::ARok || proxy.read()? != AuthRpcRet::ARok {
            return Err(AuthError::ProtocolError);
        }
        let bytes = proxy.reply().to_vec();
        Ok(Self { proxy, bytes })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn respond(mut self, user: Option<&str>, domain: Option<&str>, response: &[u8]) -> Result<AuthInfo, AuthError> {
        if response.is_empty() {
            return Err(AuthError::InvalidFormat);
        }
        for attribute in user.into_iter().chain(domain) {
            if self.proxy.write(attribute.as_bytes())? != AuthRpcRet::ARok {
                return Err(AuthError::ProtocolError);
            }
        }
        if self.proxy.write(response)? != AuthRpcRet::ARok || self.proxy.read()? != AuthRpcRet::ARdone {
            return Err(AuthError::AuthFailed);
        }
        self.proxy.get_info()
    }
}
