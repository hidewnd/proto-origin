use super::*;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PasswordWrap {
    format: u32,
    memory_kib: u32,
    iterations: u32,
    lanes: u32,
    salt: String,
    body: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RecoveryWrap {
    format: u32,
    body: String,
}

pub fn seal_with(key: &[u8; 32], vault_id: &str, context: &str, bytes: &[u8]) -> Result<String> {
    let mut nonce = [0; 24];
    OsRng.fill_bytes(&mut nonce);
    let aad = serde_json::to_vec(&("ProtoOrigin", 1, vault_id, context))?;
    let ciphertext = XChaCha20Poly1305::new(key.into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: bytes,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("加密失败"))?;
    let mut body = Vec::with_capacity(24 + ciphertext.len());
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&ciphertext);
    Ok(B64.encode(body))
}
pub fn unseal_with(
    key: &[u8; 32],
    vault_id: &str,
    context: &str,
    body: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let raw = B64.decode(body).context("密文编码无效")?;
    if raw.len() < 40 {
        bail!("密文被截断");
    }
    let aad = serde_json::to_vec(&("ProtoOrigin", 1, vault_id, context))?;
    let clear = XChaCha20Poly1305::new(key.into())
        .decrypt(
            XNonce::from_slice(&raw[..24]),
            Payload {
                msg: &raw[24..],
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("无法解密或完整性校验失败"))?;
    Ok(Zeroizing::new(clear))
}
fn derive(password: &str, wrap: &PasswordWrap) -> Result<Zeroizing<[u8; 32]>> {
    // 读取时先限定持久化参数，避免损坏或外来备份诱发无界内存与 CPU 分配。
    if wrap.format != 1 || wrap.memory_kib != 65536 || wrap.iterations != 3 || wrap.lanes != 4 {
        bail!("不支持的 Argon2id 参数");
    }
    let salt = B64.decode(&wrap.salt)?;
    if salt.len() != 16 {
        bail!("密码盐长度无效");
    }
    let params = Params::new(wrap.memory_kib, wrap.iterations, wrap.lanes, Some(32))
        .map_err(|_| anyhow!("密码参数无效"))?;
    let mut key = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), &salt, key.as_mut())
        .map_err(|_| anyhow!("密码派生失败"))?;
    Ok(key)
}
pub(super) fn wrap_password(password: &str, id: &str, key: &[u8; 32]) -> Result<PasswordWrap> {
    let mut salt = [0; 16];
    OsRng.fill_bytes(&mut salt);
    let mut wrap = PasswordWrap {
        format: 1,
        memory_kib: 65536,
        iterations: 3,
        lanes: 4,
        salt: B64.encode(salt),
        body: String::new(),
    };
    wrap.body = seal_with(&*derive(password, &wrap)?, id, "wrap/password", key)?;
    Ok(wrap)
}
pub(super) fn unwrap_password(
    password: &str,
    id: &str,
    wrap: &PasswordWrap,
) -> Result<Zeroizing<[u8; 32]>> {
    let raw = unseal_with(&*derive(password, wrap)?, id, "wrap/password", &wrap.body)?;
    Ok(Zeroizing::new(
        raw.as_slice()
            .try_into()
            .map_err(|_| anyhow!("封装密钥长度无效"))?,
    ))
}
pub(super) fn wrap_recovery(recovery: &[u8; 32], id: &str, key: &[u8; 32]) -> Result<RecoveryWrap> {
    Ok(RecoveryWrap {
        format: 1,
        body: seal_with(recovery, id, "wrap/recovery", key)?,
    })
}
pub(super) fn unwrap_recovery(
    recovery: &str,
    id: &str,
    wrap: &RecoveryWrap,
) -> Result<Zeroizing<[u8; 32]>> {
    if wrap.format != 1 {
        bail!("不支持的恢复封装格式");
    }
    let raw = Zeroizing::new(B64.decode(recovery).context("恢复密钥格式无效")?);
    let recovery: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("恢复密钥长度无效"))?;
    let recovery = Zeroizing::new(recovery);
    let clear = unseal_with(&recovery, id, "wrap/recovery", &wrap.body)?;
    Ok(Zeroizing::new(
        clear
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("封装密钥长度无效"))?,
    ))
}
