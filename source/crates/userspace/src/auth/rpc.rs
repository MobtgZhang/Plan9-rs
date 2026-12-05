pub use super::auth_proxy::{auth_allocrpc, auth_freerpc, auth_getinfo, auth_getkey, auth_rpc};

use super::auth_proxy::{AuthProxy, AuthRpcRet, FACTOTUM_RPC};
use super::{AuthError, AuthGetkey};

pub fn auth_respond(params: &str, challenge: &[u8], response: &mut [u8], getkey: Option<AuthGetkey>) -> Result<usize, AuthError> {
    let mut proxy = AuthProxy::new();
    proxy.connect(FACTOTUM_RPC)?;
    if let Some(getkey) = getkey {
        proxy.set_getkey(getkey);
    }
    if proxy.start(params)? != AuthRpcRet::ARok
        || proxy.write(challenge)? != AuthRpcRet::ARok
        || proxy.read()? != AuthRpcRet::ARok
    {
        return Err(AuthError::ProtocolError);
    }
    let reply = proxy.reply();
    let output = response.get_mut(..reply.len()).ok_or(AuthError::BufferTooSmall)?;
    output.copy_from_slice(reply);
    Ok(reply.len())
}
