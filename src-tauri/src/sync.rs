use crate::{
    vault::{self, RemoteRecord, Vault},
    Engine,
};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine as _};
use crypto_box::{PublicKey, SecretKey};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use reqwest::{blocking::Client, Method};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard},
};
use uuid::Uuid;
use zeroize::Zeroizing;

#[path = "sync/conflicts.rs"]
mod conflicts;

#[derive(Serialize, Deserialize)]
struct Identity {
    id: String,
    sign: String,
    box_key: String,
    token: String,
    #[serde(default)]
    bind_op: String,
    #[serde(default)]
    origin: String,
    #[serde(default)]
    epoch: String,
}
impl Identity {
    fn generate(id: String) -> Self {
        let mut a = [0; 32];
        let mut b = [0; 32];
        let mut t = [0; 32];
        OsRng.fill_bytes(&mut a);
        OsRng.fill_bytes(&mut b);
        OsRng.fill_bytes(&mut t);
        Self {
            id,
            sign: B64.encode(a),
            box_key: B64.encode(b),
            token: B64.encode(t),
            bind_op: uuid(),
            origin: String::new(),
            epoch: String::new(),
        }
    }
    fn for_binding(saved: Option<Self>, origin: &str, epoch: &str, bound: bool) -> Result<Self> {
        // 只允许同一中继代次恢复原回执；reset 后不能复活旧设备 bearer。
        match saved {
            Some(identity) if identity.origin == origin && identity.epoch == epoch => Ok(identity),
            _ if bound => bail!("RELAY_ALREADY_BOUND_JOIN"),
            _ => {
                let mut identity = Self::generate(uuid());
                identity.origin = origin.to_owned();
                identity.epoch = epoch.to_owned();
                Ok(identity)
            }
        }
    }
    fn signing(&self) -> Result<SigningKey> {
        Ok(SigningKey::from_bytes(&bytes32(&self.sign)?))
    }
    fn secret(&self) -> Result<SecretKey> {
        Ok(SecretKey::from(bytes32(&self.box_key)?))
    }
    fn public(&self) -> Result<(String, String)> {
        Ok((
            B64.encode(self.signing()?.verifying_key().as_bytes()),
            B64.encode(self.secret()?.public_key().as_bytes()),
        ))
    }
    fn fingerprint(&self) -> Result<String> {
        let (s, b) = self.public()?;
        fingerprint(&s, &b)
    }
    fn proof(&self, action: &str, op: &str, box_pk: Option<&str>) -> Result<String> {
        let mut text = format!("protoorigin-pair-v1\n{action}\n{}\n{op}", self.id);
        if let Some(b) = box_pk {
            text.push('\n');
            text.push_str(b);
        }
        Ok(B64.encode(self.signing()?.sign(text.as_bytes()).to_bytes()))
    }
}
#[derive(Serialize, Deserialize)]
struct Pairing {
    identity: Identity,
    url: String,
    start_op: String,
    claim_op: String,
    cancel_op: String,
    label: String,
    #[serde(default)]
    epoch: String,
    #[serde(default)]
    vault: String,
    #[serde(default)]
    expires_at: i64,
}
struct Bound {
    generation: u64,
    instance: String,
    url: String,
    epoch: String,
    vault: String,
    identity: Identity,
}

#[derive(Default)]
pub struct SyncService {
    gate: Mutex<()>,
}
fn uuid() -> String {
    Uuid::new_v4().to_string()
}
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().with_context(|| format!("缺少 {k}"))
}
fn bytes32(s: &str) -> Result<[u8; 32]> {
    B64.decode(s)?
        .try_into()
        .map_err(|_| anyhow!("设备公钥或私钥长度无效"))
}
fn fingerprint(s: &str, b: &str) -> Result<String> {
    let mut h = Sha256::new();
    h.update(b"protoorigin-device-v1\0");
    h.update(bytes32(s)?);
    h.update(bytes32(b)?);
    Ok(hex::encode(h.finalize()))
}
fn meta(v: &Vault, k: &str) -> Result<Option<String>> {
    Ok(v.conn
        .query_row("SELECT value FROM meta WHERE key=?1", [k], |r| r.get(0))
        .optional()?)
}
fn lock(engine: &Arc<Mutex<Engine>>) -> Result<MutexGuard<'_, Engine>> {
    engine.lock().map_err(|_| anyhow!("核心状态不可用"))
}
fn current<'a>(e: &'a mut Engine, b: &Bound) -> Result<&'a mut Vault> {
    if e.generation != b.generation {
        bail!("密钥库已锁定或切换");
    }
    let v = e.vault.as_mut().context("密钥库已锁定")?;
    if v.instance != b.instance {
        bail!("密钥库已切换");
    }
    Ok(v)
}
fn identity_account(instance: &str) -> String {
    format!("sync/{instance}")
}
fn read_identity(instance: &str) -> Result<Identity> {
    let raw = Zeroizing::new(
        crate::native::secret_get(&identity_account(instance))?
            .context("同步设备凭据缺失，请重新绑定")?,
    );
    Ok(serde_json::from_str(&raw)?)
}
fn save_identity(instance: &str, id: &Identity) -> Result<()> {
    let raw = Zeroizing::new(serde_json::to_string(id)?);
    crate::native::secret_set(&identity_account(instance), &raw)
}
fn url(raw: &str) -> Result<String> {
    let mut u = reqwest::Url::parse(raw).context("中继地址无效")?;
    if u.scheme() != "https"
        || u.host_str().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
    {
        bail!("中继地址必须为不含凭据的 HTTPS 地址");
    }
    let path = u.path().trim_end_matches('/').to_owned();
    u.set_path(&path);
    Ok(u.to_string().trim_end_matches('/').to_owned())
}
fn request(
    client: &Client,
    url: &str,
    method: Method,
    path: &str,
    id: Option<&Identity>,
    body: Option<&Value>,
    bootstrap: Option<&str>,
) -> Result<Value> {
    let mut r = client.request(method, format!("{url}/v1{path}"));
    if let Some(id) = id {
        r = r.bearer_auth(&id.token).header("X-Device-ID", &id.id);
    }
    if let Some(b) = body {
        r = r.json(b);
    }
    if let Some(b) = bootstrap {
        r = r.header("X-ProtoOrigin-Bootstrap", b);
    }
    let response = r.send().map_err(|error| {
        // 只提取结构化错误类别或操作系统代码，不把 URL、头、请求体写入错误消息。
        let mut cause = std::error::Error::source(&error);
        while let Some(source) = cause {
            if let Some(io) = source.downcast_ref::<std::io::Error>() {
                if let Some(code) = io.raw_os_error() {
                    #[cfg(target_os = "macos")]
                    if matches!(code, libc::EHOSTUNREACH | libc::EACCES | libc::EPERM) {
                        return anyhow!("中继连接失败：系统无法访问目标网络（OS {code}），请检查局域网连接，并在系统设置的隐私与安全性中允许本应用访问本地网络");
                    }
                    return anyhow!("中继连接失败（OS {code}）：请核对地址、端口和服务器状态");
                }
                if io.kind() == std::io::ErrorKind::InvalidData { return anyhow!("中继 TLS 校验失败，请核对服务器证书、地址及系统时间"); }
            }
            cause = source.source();
        }
        anyhow!("中继连接失败：{}", if error.is_timeout() {"连接超时"} else if error.is_connect() {"请检查网络、地址与 TLS 证书"} else {"网络请求失败"})
    })?;
    let status = response.status();
    let value: Value = response.json().context("中继响应格式无效")?;
    if status.is_success() {
        return Ok(value);
    }
    if value["error"] == "STALE_BASE" {
        return Ok(value);
    }
    bail!("{}", value["error"].as_str().unwrap_or("RELAY_ERROR"))
}
fn conflict_remote(value: &Value) -> Result<RemoteRecord> {
    let id = text(value, "id")?.to_owned();
    Uuid::parse_str(&id)?;
    let version = value["version"]
        .as_i64()
        .filter(|v| *v >= 0)
        .context("冲突版本无效")?;
    let body = match value.get("body") {
        Some(Value::String(body)) if !body.is_empty() => body.clone(),
        Some(Value::Null) if version == 0 => String::new(),
        _ => bail!("冲突密文无效"),
    };
    let source = match value.get("source") {
        Some(Value::String(source)) => source.clone(),
        Some(Value::Null) if version == 0 => "本地独有：请确认是否上传".into(),
        _ => bail!("冲突来源无效"),
    };
    Ok(RemoteRecord {
        id,
        body,
        version,
        source,
    })
}
fn health(client: &Client, url: &str) -> Result<Value> {
    let h = request(client, url, Method::GET, "/health", None, None, None)?;
    if h["protocol"] != 1 {
        bail!("PROTOCOL_INCOMPATIBLE");
    }
    if h["ready"] != true {
        bail!("RELAY_NOT_READY");
    }
    Ok(h)
}
impl SyncService {
    pub fn new() -> Self {
        Self {
            gate: Mutex::new(()),
        }
    }
    pub fn command(
        &self,
        engine: &Arc<Mutex<Engine>>,
        action: &str,
        args: &Value,
    ) -> Result<Value> {
        // 状态和字段读取不等待网络；锁屏只依赖核心短锁。
        if action == "sync_status" {
            return self.status(engine);
        }
        if action == "pair_status" {
            return match crate::native::secret_get("pairing")? {
                None => Ok(Value::Null),
                Some(raw) => {
                    let p: Pairing = serde_json::from_str(&Zeroizing::new(raw))?;
                    Ok(
                        json!({"id":p.identity.id,"fingerprint":p.identity.fingerprint()?,"expires_at":p.expires_at}),
                    )
                }
            };
        }
        if matches!(action, "conflicts" | "conflict_field") {
            let mut e = lock(engine)?;
            return conflicts::command(e.vault.as_mut().context("请先解锁密钥库")?, action, args);
        }
        // 设备页会并行读取设备和配对列表。只读请求各自校验会话，不参与写入队列。
        if matches!(action, "devices" | "pair_requests") {
            return self.run(engine, action, args);
        }
        let generation = lock(engine)?.generation;
        let _gate = self.gate.lock().map_err(|_| anyhow!("同步服务不可用"))?;
        if lock(engine)?.generation != generation {
            bail!("密钥库已锁定或切换");
        }
        let result = if action == "resolve" {
            let mut e = lock(engine)?;
            conflicts::command(e.vault.as_mut().context("请先解锁密钥库")?, action, args)
        } else {
            self.run(engine, action, args)
        };
        if let Err(error) = &result {
            if let Ok(e) = lock(engine) {
                if e.generation == generation {
                    if let Some(v) = &e.vault {
                        let _ = vault::set_meta(&v.conn, "sync_message", &error.to_string());
                    }
                }
            }
        }
        result
    }
    fn bound(&self, engine: &Arc<Mutex<Engine>>) -> Result<Bound> {
        let (generation, instance, url, epoch, vault) = {
            let e = lock(engine)?;
            let v = e.vault.as_ref().context("请先解锁密钥库")?;
            (
                e.generation,
                v.instance.clone(),
                meta(v, "relay_url")?.context("尚未绑定中继")?,
                meta(v, "epoch")?.context("同步代次缺失")?,
                v.id.clone(),
            )
        };
        // 钥匙串可能等待系统解锁或访问确认，不能占用控制锁屏的核心锁。
        let identity = read_identity(&instance)?;
        let b = Bound {
            generation,
            instance,
            url,
            epoch,
            vault,
            identity,
        };
        let mut e = lock(engine)?;
        let v = current(&mut e, &b)?;
        if meta(v, "device_fp")?.is_none() {
            vault::set_meta(&v.conn, "device_fp", &b.identity.fingerprint()?)?;
        }
        Ok(b)
    }
    fn status(&self, engine: &Arc<Mutex<Engine>>) -> Result<Value> {
        let e = lock(engine)?;
        let Some(v) = e.vault.as_ref() else {
            return Ok(json!({"bound":false,"pending":0,"conflicts":0}));
        };
        let relay = meta(v, "relay_url")?;
        let mut result = json!({"bound":relay.is_some(),"url":relay,"device_id":meta(v,"device_id")?,"epoch":meta(v,"epoch")?,"pending":v.conn.query_row("SELECT count(*) FROM pending",[],|r|r.get::<_,i64>(0))?,"conflicts":v.conn.query_row("SELECT count(*) FROM conflicts",[],|r|r.get::<_,i64>(0))?,"last_success":meta(v,"last_success")?.and_then(|s|s.parse::<i64>().ok()),"message":meta(v,"sync_message")?});
        if relay.is_some() {
            result["device_fp"] = json!(meta(v, "device_fp")?);
        }
        Ok(result)
    }
    fn run(&self, engine: &Arc<Mutex<Engine>>, action: &str, args: &Value) -> Result<Value> {
        if action == "sync_unbind" {
            if args["confirm"] != true {
                bail!("请确认解绑并保留本地内容");
            }
            let mut e = lock(engine)?;
            let v = e.vault.as_mut().context("请先解锁密钥库")?;
            let tx = v.conn.transaction()?;
            tx.execute("DELETE FROM meta WHERE key IN ('relay_url','device_id','device_fp','epoch','cursor','sync_inflight','last_success','sync_message','reconcile')",[])?;
            tx.execute("DELETE FROM pending", [])?;
            tx.execute("DELETE FROM conflicts", [])?;
            vault::set_meta(&tx, "sync_rebind", "1")?;
            tx.commit()?;
            return Ok(Value::Null);
        }
        match action {
            "sync_bind" => self.bind(engine, args),
            "sync_now" => {
                let b = self.bound(engine)?;
                let client = crate::native::relay_client(&b.url)?;
                let changed = self.synchronize(engine, &client, &b)?;
                let mut status = self.status(engine)?;
                status["changed"] = json!(changed);
                Ok(status)
            }
            "devices" | "pair_requests" => {
                let b = self.bound(engine)?;
                let client = crate::native::relay_client(&b.url)?;
                let path = if action == "devices" {
                    "/devices"
                } else {
                    "/pairings"
                };
                let mut value = request(
                    &client,
                    &b.url,
                    Method::GET,
                    path,
                    Some(&b.identity),
                    None,
                    None,
                )?;
                current(&mut *lock(engine)?, &b)?;
                if action == "pair_requests" {
                    for p in value.as_array_mut().context("配对列表格式无效")? {
                        p["fingerprint"] =
                            json!(fingerprint(text(p, "sign_pk")?, text(p, "box_pk")?)?);
                    }
                }
                Ok(value)
            }
            "device_revoke" => {
                let b = self.bound(engine)?;
                let client = crate::native::relay_client(&b.url)?;
                let id = text(args, "id")?;
                Uuid::parse_str(id)?;
                let result = request(
                    &client,
                    &b.url,
                    Method::DELETE,
                    &format!("/devices/{id}"),
                    Some(&b.identity),
                    Some(&json!({"op":uuid()})),
                    None,
                )?;
                let mut e = lock(engine)?;
                let v = current(&mut e, &b)?;
                if id == b.identity.id {
                    vault::set_meta(&v.conn, "sync_message", "DEVICE_REVOKED")?;
                }
                Ok(result)
            }
            "pair_start" => self.pair_start(args),
            "pair_claim" => self.pair_claim(engine, args),
            "pair_cancel" => self.pair_cancel(),
            "pair_decide" => self.pair_decide(engine, args),
            _ => bail!("未知同步操作"),
        }
    }
    fn bind(&self, engine: &Arc<Mutex<Engine>>, args: &Value) -> Result<Value> {
        let relay = url(text(args, "url")?)?;
        let client = crate::native::relay_client(&relay)?;
        let (generation, instance, id) = {
            let e = lock(engine)?;
            let v = e.vault.as_ref().context("请先解锁密钥库")?;
            if meta(v, "relay_url")?.is_some() {
                bail!("请先解绑当前中继");
            }
            (e.generation, v.instance.clone(), v.id.clone())
        };
        let state = health(&client, &relay)?;
        let epoch = text(&state, "epoch")?;
        let saved = crate::native::secret_get(&identity_account(&instance))?
            .map(|raw| serde_json::from_str::<Identity>(&Zeroizing::new(raw)))
            .transpose()?;
        let identity = Identity::for_binding(saved, &relay, epoch, state["bound"] == true)?;
        save_identity(&instance, &identity)?;
        {
            let e = lock(engine)?;
            if e.generation != generation
                || e.vault.as_ref().map(|v| v.instance.as_str()) != Some(instance.as_str())
            {
                bail!("密钥库已锁定或切换");
            }
        }
        let (s, b) = identity.public()?;
        let response = request(
            &client,
            &relay,
            Method::POST,
            "/bindings",
            Some(&identity),
            Some(
                &json!({"op":identity.bind_op,"vault":id,"device_id":identity.id,"label":text(args,"label")?,"sign_pk":s,"box_pk":b}),
            ),
            Some(text(args, "bootstrap")?),
        )?;
        if response["vault"] != id {
            bail!("中继绑定了不同的密钥库");
        }
        let epoch = text(&response, "epoch")?.to_owned();
        let bound = Bound {
            generation,
            instance,
            url: relay,
            epoch,
            vault: id,
            identity,
        };
        {
            let mut e = lock(engine)?;
            let v = current(&mut e, &bound)?;
            let needs_reconcile =
                response["reconcile"] == true || meta(v, "sync_rebind")?.as_deref() == Some("1");
            let tx = v.conn.transaction()?;
            for (k, value) in [
                ("relay_url", bound.url.as_str()),
                ("device_id", bound.identity.id.as_str()),
                ("device_fp", &bound.identity.fingerprint()?),
                ("epoch", bound.epoch.as_str()),
                ("cursor", ""),
                ("reconcile", if needs_reconcile { "1" } else { "0" }),
            ] {
                vault::set_meta(&tx, k, value)?;
            }
            if !needs_reconcile {
                let records = {
                    let mut stmt = tx.prepare("SELECT id,body FROM records ORDER BY id")?;
                    let rows = stmt
                        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                        .collect::<std::result::Result<Vec<_>, _>>()?;
                    rows
                };
                for (id, body) in records {
                    tx.execute("UPDATE records SET version=0 WHERE id=?1", [&id])?;
                    tx.execute(
                        "INSERT INTO pending(op,record_id,body) VALUES(?1,?2,?3)",
                        params![uuid(), id, body],
                    )?;
                }
            }
            tx.commit()?;
        }
        self.synchronize(engine, &client, &bound)?;
        self.status(engine)
    }
    fn synchronize(&self, engine: &Arc<Mutex<Engine>>, client: &Client, b: &Bound) -> Result<bool> {
        let mut changed = false;
        let reconcile = {
            let mut e = lock(engine)?;
            meta(current(&mut e, b)?, "reconcile")?.as_deref() == Some("1")
        };
        if reconcile {
            self.reconcile(engine, client, b)?;
            changed = true;
        }
        // 固定已发送请求的 base/body，回执丢失后保持相同操作标识及负载。
        loop {
            let payload = {
                let mut e = lock(engine)?;
                let v = current(&mut e, b)?;
                if let Some(raw) = meta(v, "sync_inflight")? {
                    Some(serde_json::from_str::<Value>(&raw)?)
                } else {
                    let next:Option<(String,String,String,i64)>=v.conn.query_row("SELECT p.op,p.record_id,p.body,r.version FROM pending p JOIN records r ON r.id=p.record_id WHERE NOT EXISTS(SELECT 1 FROM conflicts c WHERE c.id=p.record_id) ORDER BY p.seq LIMIT 1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
                    if let Some((op, id, body, base)) = next {
                        let value = json!({"op":op,"vault":b.vault,"epoch":b.epoch,"id":id,"base":base,"body":body});
                        vault::set_meta(&v.conn, "sync_inflight", &value.to_string())?;
                        Some(value)
                    } else {
                        None
                    }
                }
            };
            let Some(payload) = payload else {
                break;
            };
            let response = request(
                client,
                &b.url,
                Method::POST,
                "/changes",
                Some(&b.identity),
                Some(&payload),
                None,
            )?;
            let mut e = lock(engine)?;
            let v = current(&mut e, b)?;
            changed = true;
            if response["error"] == "STALE_BASE" {
                let remote = conflict_remote(&response["remote"])?;
                if remote.id != text(&payload, "id")? {
                    bail!("冲突记录标识不符");
                }
                if !remote.body.is_empty() {
                    v.decode_record(&remote.id, &remote.body)?;
                }
                if !remote.body.is_empty() {
                    let local_body: String = v.conn.query_row(
                        "SELECT body FROM records WHERE id=?1",
                        [&remote.id],
                        |r| r.get(0),
                    )?;
                    if v.decode_record(&remote.id, &remote.body)?["type"] == "deleted"
                        || v.decode_record(&remote.id, &local_body)?["type"] == "deleted"
                    {
                        let cursor = meta(v, "cursor")?.unwrap_or_default();
                        v.apply_remote(&[remote], &cursor)?;
                        v.conn
                            .execute("DELETE FROM meta WHERE key='sync_inflight'", [])?;
                        continue;
                    }
                }
                let tx = v.conn.transaction()?;
                tx.execute("INSERT INTO conflicts(id,body,version,source) VALUES(?1,?2,?3,?4) ON CONFLICT(id) DO UPDATE SET body=excluded.body,version=excluded.version,source=excluded.source",params![remote.id,remote.body,remote.version,remote.source])?;
                tx.execute("DELETE FROM meta WHERE key='sync_inflight'", [])?;
                tx.commit()?;
            } else {
                let version = response["version"]
                    .as_i64()
                    .filter(|n| *n > 0)
                    .context("中继确认版本无效")?;
                let tx = v.conn.transaction()?;
                tx.execute(
                    "UPDATE records SET version=?1 WHERE id=?2",
                    params![version, text(&payload, "id")?],
                )?;
                tx.execute("DELETE FROM pending WHERE op=?1", [text(&payload, "op")?])?;
                tx.execute("DELETE FROM meta WHERE key='sync_inflight'", [])?;
                tx.commit()?;
            }
        }
        loop {
            let cursor = {
                let mut e = lock(engine)?;
                meta(current(&mut e, b)?, "cursor")?.unwrap_or_default()
            };
            let path = if cursor.is_empty() {
                "/changes".to_owned()
            } else {
                let mut u = reqwest::Url::parse("https://unused/changes")?;
                u.query_pairs_mut().append_pair("cursor", &cursor);
                format!("/changes?{}", u.query().unwrap())
            };
            let response = match request(
                client,
                &b.url,
                Method::GET,
                &path,
                Some(&b.identity),
                None,
                None,
            ) {
                Ok(v) => v,
                Err(error) if error.to_string() == "CURSOR_INVALID" => {
                    let mut e = lock(engine)?;
                    vault::set_meta(&current(&mut e, b)?.conn, "reconcile", "1")?;
                    drop(e);
                    self.reconcile(engine, client, b)?;
                    changed = true;
                    continue;
                }
                Err(e) => return Err(e),
            };
            let changes: Vec<RemoteRecord> = serde_json::from_value(response["changes"].clone())?;
            changed |= !changes.is_empty();
            {
                let mut e = lock(engine)?;
                current(&mut e, b)?.apply_remote(&changes, text(&response, "cursor")?)?;
            }
            if response["more"] != true {
                break;
            }
        }
        let mut e = lock(engine)?;
        let v = current(&mut e, b)?;
        let tx = v.conn.transaction()?;
        changed |= tx
            .query_row("SELECT value FROM meta WHERE key='sync_message'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .is_some();
        vault::set_meta(&tx, "last_success", &vault::now().to_string())?;
        tx.execute("DELETE FROM meta WHERE key='sync_message'", [])?;
        tx.commit()?;
        Ok(changed)
    }
    fn reconcile(&self, engine: &Arc<Mutex<Engine>>, client: &Client, b: &Bound) -> Result<()> {
        let mut remote = BTreeMap::<String, RemoteRecord>::new();
        let mut trashed = std::collections::HashSet::new();
        let mut cursor = String::new();
        let mut high: Option<i64> = None;
        loop {
            let mut u = reqwest::Url::parse("https://unused/changes")?;
            {
                let mut q = u.query_pairs_mut();
                if !cursor.is_empty() {
                    q.append_pair("cursor", &cursor);
                }
                if let Some(high) = high {
                    q.append_pair("until", &high.to_string());
                }
            }
            let path = format!(
                "/changes{}",
                u.query().map(|q| format!("?{q}")).unwrap_or_default()
            );
            let response = request(
                client,
                &b.url,
                Method::GET,
                &path,
                Some(&b.identity),
                None,
                None,
            )?;
            if high.is_none() {
                high = Some(
                    response["high_water"]
                        .as_i64()
                        .context("中继不支持固定快照对账")?,
                );
            }
            let changes: Vec<RemoteRecord> = serde_json::from_value(response["changes"].clone())?;
            {
                let mut e = lock(engine)?;
                let v = current(&mut e, b)?;
                for record in changes {
                    let decoded = v.decode_record(&record.id, &record.body)?;
                    if decoded["type"] == "deleted"
                        || (decoded["type"] == "item" && decoded["data"]["trashed"] == true)
                    {
                        trashed.insert(record.id.clone());
                    }
                    remote.insert(record.id.clone(), record);
                }
            }
            cursor = text(&response, "cursor")?.to_owned();
            if response["more"] != true {
                break;
            }
        }
        let mut e = lock(engine)?;
        let v = current(&mut e, b)?;
        let locals = {
            let mut stmt = v.conn.prepare("SELECT id,body FROM records")?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                .collect::<std::result::Result<BTreeMap<_, _>, _>>()?;
            rows
        };
        // 对账的并集先全部解密验证，事务内仅提交已确认相同或远端独有的记录。
        let mut conflicts = Vec::new();
        let mut apply = Vec::new();
        let mut deletions = Vec::new();
        for (id, body) in &locals {
            let local = v.decode_record(id, body)?;
            match remote.remove(id) {
                Some(r) => {
                    let other = v.decode_record(id, &r.body)?;
                    if local == other {
                        apply.push((r, false));
                    } else if other["type"] == "deleted" {
                        apply.push((r, true));
                    } else if local["type"] == "deleted" {
                        let mut deletion = r;
                        deletion.body = body.clone();
                        deletions.push(id.clone());
                        apply.push((deletion, true));
                    } else {
                        conflicts.push(r);
                    }
                }
                None if local["type"] == "deleted" => {
                    deletions.push(id.clone());
                    apply.push((
                        RemoteRecord {
                            id: id.clone(),
                            body: body.clone(),
                            version: 0,
                            source: String::new(),
                        },
                        true,
                    ));
                }
                None => conflicts.push(RemoteRecord {
                    id: id.clone(),
                    body: String::new(),
                    version: 0,
                    source: "本地独有：请确认是否上传".into(),
                }),
            }
        }
        for (_, r) in remote {
            v.decode_record(&r.id, &r.body)?;
            apply.push((r, true));
        }
        let tx = v.conn.transaction()?;
        tx.execute("DELETE FROM pending", [])?;
        tx.execute("DELETE FROM conflicts", [])?;
        tx.execute("DELETE FROM meta WHERE key='sync_inflight'", [])?;
        for id in trashed {
            crate::grants::remove_item(&tx, &v.key, &v.id, &id)?;
        }
        for (r, download) in apply {
            if download {
                let decoded = serde_json::from_slice::<Value>(&vault::unseal_with(
                    &v.key,
                    &v.id,
                    &format!("record/{}", r.id),
                    &r.body,
                )?)?;
                if decoded["type"] == "deleted"
                    || (decoded["type"] == "item" && decoded["data"]["trashed"] == true)
                {
                    crate::grants::remove_item(&tx, &v.key, &v.id, &r.id)?;
                }
                tx.execute("INSERT INTO records(id,body,version) VALUES(?1,?2,?3) ON CONFLICT(id) DO UPDATE SET body=excluded.body,version=excluded.version",params![r.id,r.body,r.version])?;
            } else {
                tx.execute(
                    "UPDATE records SET version=?1 WHERE id=?2",
                    params![r.version, r.id],
                )?;
            }
        }
        for id in deletions {
            tx.execute(
                "INSERT INTO pending(op,record_id,body) SELECT ?1,id,body FROM records WHERE id=?2",
                params![uuid(), id],
            )?;
        }
        for r in conflicts {
            tx.execute(
                "INSERT INTO conflicts(id,body,version,source) VALUES(?1,?2,?3,?4)",
                params![r.id, r.body, r.version, r.source],
            )?;
        }
        vault::set_meta(&tx, "cursor", &cursor)?;
        vault::set_meta(&tx, "reconcile", "0")?;
        tx.commit()?;
        Ok(())
    }
    fn pair_start(&self, args: &Value) -> Result<Value> {
        let relay = url(text(args, "url")?)?;
        let client = crate::native::relay_client(&relay)?;
        health(&client, &relay)?;
        let label = text(args, "label")?.to_owned();
        let mut p = match crate::native::secret_get("pairing")? {
            Some(raw) => {
                let p: Pairing = serde_json::from_str(&Zeroizing::new(raw))?;
                if p.url != relay || p.label != label {
                    bail!("请先取消现有配对请求");
                }
                p
            }
            None => Pairing {
                identity: Identity::generate(uuid()),
                url: relay,
                start_op: uuid(),
                claim_op: uuid(),
                cancel_op: uuid(),
                label,
                epoch: String::new(),
                vault: String::new(),
                expires_at: 0,
            },
        };
        crate::native::secret_set("pairing", &Zeroizing::new(serde_json::to_string(&p)?))?;
        let (s, b) = p.identity.public()?;
        let result = request(
            &client,
            &p.url,
            Method::POST,
            "/pairings",
            None,
            Some(
                &json!({"op":p.start_op,"id":p.identity.id,"label":p.label,"sign_pk":s,"box_pk":b,"proof":p.identity.proof("start",&p.start_op,Some(&b))?}),
            ),
            None,
        )?;
        if result["id"] != p.identity.id {
            bail!("中继配对标识无效");
        }
        p.expires_at = result["expires_at"].as_i64().context("缺少配对有效期")?;
        p.epoch = text(&result, "epoch")?.to_owned();
        p.vault = text(&result, "vault")?.to_owned();
        crate::native::secret_set("pairing", &Zeroizing::new(serde_json::to_string(&p)?))?;
        Ok(
            json!({"id":p.identity.id,"fingerprint":p.identity.fingerprint()?,"expires_at":result["expires_at"]}),
        )
    }
    fn pair_cancel(&self) -> Result<Value> {
        let Some(raw) = crate::native::secret_get("pairing")? else {
            return Ok(Value::Null);
        };
        let p: Pairing = serde_json::from_str(&Zeroizing::new(raw))?;
        let client = crate::native::relay_client(&p.url)?;
        let result = request(
            &client,
            &p.url,
            Method::DELETE,
            &format!("/pairings/{}", p.identity.id),
            None,
            Some(&json!({"op":p.cancel_op,"proof":p.identity.proof("cancel",&p.cancel_op,None)?})),
            None,
        );
        if let Err(e) = result {
            if !["PAIRING_EXPIRED", "PAIRING_CANCELLED"].contains(&e.to_string().as_str()) {
                return Err(e);
            }
        }
        crate::native::secret_delete("pairing")?;
        Ok(Value::Null)
    }
    fn pair_claim(&self, engine: &Arc<Mutex<Engine>>, args: &Value) -> Result<Value> {
        let reconcile_existing = match args.get("reconcile_existing") {
            None => false,
            Some(value) => value.as_bool().context("对账选择必须为布尔值")?,
        };
        let (generation, existing_instance) = {
            let e = lock(engine)?;
            (
                e.generation,
                if reconcile_existing {
                    Some(
                        e.vault
                            .as_ref()
                            .context("请先解锁要对账的本地库")?
                            .instance
                            .clone(),
                    )
                } else {
                    None
                },
            )
        };
        let password = Zeroizing::new(if reconcile_existing {
            String::new()
        } else {
            text(args, "password")?.to_owned()
        });
        if !reconcile_existing
            && (password.is_empty() || password.as_str() != text(args, "confirm")?)
        {
            bail!("主密码为空或两次输入不一致");
        }
        let expected = text(args, "fingerprint")?;
        if expected.len() != 64
            || !expected
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            bail!("请输入批准设备的完整小写指纹");
        }
        let raw =
            Zeroizing::new(crate::native::secret_get("pairing")?.context("没有待领取的配对请求")?);
        let p: Pairing = serde_json::from_str(&raw)?;
        let client = crate::native::relay_client(&p.url)?;
        if let Some(instance) = &existing_instance {
            let e = lock(engine)?;
            if e.generation != generation {
                bail!("密钥库已锁定或切换");
            }
            let v = e.vault.as_ref().context("请先解锁要对账的本地库")?;
            if &v.instance != instance || v.id != p.vault {
                bail!("EXISTING_VAULT_MISMATCH");
            }
            if meta(v, "relay_url")?.is_some()
                && !(meta(v, "relay_url")?.as_deref() == Some(p.url.as_str())
                    && meta(v, "device_id")?.as_deref() == Some(p.identity.id.as_str())
                    && meta(v, "epoch")?.as_deref() == Some(p.epoch.as_str()))
            {
                bail!("UNBIND_BEFORE_RECONCILE");
            }
        }
        {
            if lock(engine)?.generation != generation {
                bail!("密钥库已锁定或切换");
            }
        }
        let result = request(
            &client,
            &p.url,
            Method::POST,
            &format!("/pairings/{}/claim", p.identity.id),
            None,
            Some(&json!({"op":p.claim_op,"proof":p.identity.proof("claim",&p.claim_op,None)?})),
            None,
        )?;
        if result["status"] == "pending" || result["status"] == "rejected" {
            return Ok(json!({"status":result["status"]}));
        }
        if result["status"] != "approved" {
            bail!("配对状态无效");
        }
        let approver_sign = text(&result, "approver_sign_pk")?;
        let approver_box = text(&result, "approver_box_pk")?;
        if fingerprint(approver_sign, approver_box)? != expected {
            bail!("FINGERPRINT_MISMATCH");
        }
        let packet = Zeroizing::new(B64.decode(text(&result, "packet")?)?);
        let mut signed = b"protoorigin-delivery-v1\0".to_vec();
        signed.extend_from_slice(&packet);
        let signature = Signature::from_slice(&B64.decode(text(&result, "signature")?)?)?;
        VerifyingKey::from_bytes(&bytes32(approver_sign)?)?
            .verify(&signed, &signature)
            .context("配对交付签名无效")?;
        let packet: Value = serde_json::from_slice(&packet)?;
        let (s, b) = p.identity.public()?;
        if packet["id"] != p.identity.id
            || packet["vault"] != p.vault
            || packet["epoch"] != p.epoch
            || packet["origin"] != p.url
            || packet["recipient_sign_pk"] != s
            || packet["recipient_box_pk"] != b
            || packet["approver_sign_pk"] != approver_sign
            || packet["approver_box_pk"] != approver_box
        {
            bail!("配对交付身份或中继不匹配");
        }
        let sealed = B64.decode(text(&packet, "sealed")?)?;
        let plain = Zeroizing::new(
            p.identity
                .secret()?
                .unseal(&sealed)
                .map_err(|_| anyhow!("无法解密配对材料"))?,
        );
        let mut delivery: Value = serde_json::from_slice(&plain)?;
        if delivery["device_id"] != p.identity.id || delivery["material"]["id"] != p.vault {
            bail!("配对库标识不匹配");
        }
        let mut identity = p.identity;
        identity.origin = p.url.clone();
        identity.epoch = p.epoch.clone();
        identity.token = text(&delivery, "token")?.to_owned();
        if B64.decode(&identity.token)?.len() != 32 {
            bail!("设备凭据长度无效");
        }
        if let Some(instance) = existing_instance {
            let already_applied = {
                let e = lock(engine)?;
                if e.generation != generation {
                    bail!("密钥库已锁定或切换，请重新领取");
                }
                let v = e.vault.as_ref().context("请先解锁要对账的本地库")?;
                if v.instance != instance || v.id != p.vault {
                    bail!("EXISTING_VAULT_MISMATCH");
                }
                let key = Zeroizing::new(
                    base64::engine::general_purpose::STANDARD
                        .decode(text(&delivery["material"], "key")?)?,
                );
                if key.as_slice() != v.key.as_ref() {
                    bail!("EXISTING_KEY_MISMATCH");
                }
                let applied = meta(v, "relay_url")?.as_deref() == Some(p.url.as_str())
                    && meta(v, "device_id")?.as_deref() == Some(identity.id.as_str())
                    && meta(v, "epoch")?.as_deref() == Some(p.epoch.as_str());
                if meta(v, "relay_url")?.is_some() && !applied {
                    bail!("UNBIND_BEFORE_RECONCILE");
                }
                applied
            };
            save_identity(&instance, &identity)?;
            let mut e = lock(engine)?;
            if e.generation != generation {
                bail!("密钥库已锁定或切换，请重新领取");
            }
            let v = e.vault.as_mut().context("请先解锁要对账的本地库")?;
            if v.instance != instance {
                bail!("密钥库已切换");
            }
            let tx = v.conn.transaction()?;
            for (k, value) in [
                ("relay_url", p.url.as_str()),
                ("device_id", identity.id.as_str()),
                ("device_fp", &identity.fingerprint()?),
                ("epoch", p.epoch.as_str()),
            ] {
                vault::set_meta(&tx, k, value)?;
            }
            if !already_applied {
                vault::set_meta(&tx, "cursor", "")?;
                vault::set_meta(&tx, "reconcile", "1")?;
            }
            tx.commit()?;
        } else {
            let root = {
                let e = lock(engine)?;
                if e.generation != generation {
                    bail!("密钥库已锁定或切换，请重新领取");
                }
                e.root.clone()
            };
            let v = Vault::join(&root, delivery["material"].take(), &password)?;
            save_identity(&v.instance, &identity)?;
            for (k, value) in [
                ("relay_url", p.url.as_str()),
                ("device_id", identity.id.as_str()),
                ("device_fp", &identity.fingerprint()?),
                ("epoch", p.epoch.as_str()),
                ("cursor", ""),
                ("reconcile", "0"),
            ] {
                vault::set_meta(&v.conn, k, value)?;
            }
            {
                let mut e = lock(engine)?;
                if e.generation != generation {
                    bail!("密钥库已锁定或切换，请重新打开已加入的库");
                }
                e.activate(v)?;
            }
        }
        crate::native::secret_delete("pairing")?;
        let b = self.bound(engine)?;
        if let Err(error) = self.synchronize(engine, &client, &b) {
            let mut e = lock(engine)?;
            let v = current(&mut e, &b)?;
            vault::set_meta(&v.conn, "sync_message", &error.to_string())?;
            return Ok(json!({"status":"joined", "message":error.to_string()}));
        }
        Ok(json!({"status":"joined"}))
    }
    fn pair_decide(&self, engine: &Arc<Mutex<Engine>>, args: &Value) -> Result<Value> {
        let b = self.bound(engine)?;
        let client = crate::native::relay_client(&b.url)?;
        let id = text(args, "id")?;
        Uuid::parse_str(id)?;
        let approve = args["approve"].as_bool().context("缺少批准决定")?;
        let draft_key = format!("pair-decision/{id}");
        let existing = {
            let mut e = lock(engine)?;
            meta(current(&mut e, &b)?, &draft_key)?
        };
        if !approve {
            let value = if let Some(raw) = existing {
                let value: Value = serde_json::from_str(&raw)?;
                if value["approve"] != false {
                    bail!("该配对申请已有批准决定");
                }
                value
            } else {
                let value = json!({"op":uuid(),"approve":false,"fingerprint":""});
                let mut e = lock(engine)?;
                vault::set_meta(&current(&mut e, &b)?.conn, &draft_key, &value.to_string())?;
                value
            };
            return request(
                &client,
                &b.url,
                Method::POST,
                &format!("/pairings/{id}/decision"),
                Some(&b.identity),
                Some(&value),
                None,
            );
        }
        let expected = text(args, "fingerprint")?;
        let payload = if let Some(raw) = existing {
            let value: Value = serde_json::from_str(&raw)?;
            if value["approve"] != true || value["fingerprint"] != expected {
                bail!("FINGERPRINT_MISMATCH");
            }
            value
        } else {
            let requests = request(
                &client,
                &b.url,
                Method::GET,
                "/pairings",
                Some(&b.identity),
                None,
                None,
            )?;
            let p = requests
                .as_array()
                .context("配对列表格式无效")?
                .iter()
                .find(|p| p["id"] == id)
                .context("配对申请不存在或已过期")?;
            if fingerprint(text(p, "sign_pk")?, text(p, "box_pk")?)? != expected {
                bail!("FINGERPRINT_MISMATCH");
            }
            if p["vault"] != b.vault || p["epoch"] != b.epoch {
                bail!("配对代次不匹配");
            }
            let material = {
                let mut e = lock(engine)?;
                current(&mut e, &b)?.pair_material()?
            };
            let mut token_bytes = [0; 32];
            OsRng.fill_bytes(&mut token_bytes);
            let token = Zeroizing::new(B64.encode(token_bytes));
            let delivery = Zeroizing::new(serde_json::to_vec(
                &json!({"material":material,"token":token.as_str(),"device_id":id}),
            )?);
            let recipient = PublicKey::from(bytes32(text(p, "box_pk")?)?);
            let sealed = recipient
                .seal(&mut OsRng, &delivery)
                .map_err(|_| anyhow!("无法封装配对材料"))?;
            let (s, box_pk) = b.identity.public()?;
            let packet = serde_json::to_vec(
                &json!({"id":id,"vault":b.vault,"epoch":b.epoch,"origin":b.url,"recipient_sign_pk":p["sign_pk"],"recipient_box_pk":p["box_pk"],"approver_sign_pk":s,"approver_box_pk":box_pk,"sealed":B64.encode(sealed)}),
            )?;
            let mut signed = b"protoorigin-delivery-v1\0".to_vec();
            signed.extend_from_slice(&packet);
            let value = json!({"op":uuid(),"approve":true,"fingerprint":expected,"packet":B64.encode(&packet),"signature":B64.encode(b.identity.signing()?.sign(&signed).to_bytes()),"verifier":hex::encode(Sha256::digest(token.as_bytes()))});
            let mut e = lock(engine)?;
            vault::set_meta(&current(&mut e, &b)?.conn, &draft_key, &value.to_string())?;
            value
        };
        let result = request(
            &client,
            &b.url,
            Method::POST,
            &format!("/pairings/{id}/decision"),
            Some(&b.identity),
            Some(&payload),
            None,
        )?;
        current(&mut *lock(engine)?, &b)?;
        Ok(result)
    }
}

#[cfg(test)]
#[path = "sync/tests.rs"]
mod tests;
