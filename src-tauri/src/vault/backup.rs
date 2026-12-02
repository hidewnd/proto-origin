use super::*;
use std::io::Write;

#[derive(Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct RecoveryCredential {
    format: u32,
    kind: String,
    vault_id: String,
    recovery: String,
}

impl Creation {
    pub fn export_recovery(&self, path: &Path) -> Result<()> {
        let credential = RecoveryCredential {
            format: 1,
            kind: "protoorigin-recovery".into(),
            vault_id: self.id.clone(),
            recovery: self.recovery().into(),
        };
        let bytes = Zeroizing::new(serde_json::to_vec_pretty(&credential)?);
        let parent = path.parent().context("恢复凭证目标目录无效")?;
        let temporary = parent.join(format!(".protoorigin-{}.partial", uuid()));
        let result = (|| -> Result<()> {
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            crate::paths::publish(&temporary, path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    format: u32,
    id: String,
    backup_id: String,
    password_wrap: PasswordWrap,
    recovery_wrap: RecoveryWrap,
    body: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    id: String,
    backup_id: String,
    exported_at: i64,
    password_wrap: PasswordWrap,
    recovery_wrap: RecoveryWrap,
    records: Vec<RemoteRecord>,
}

pub struct Restore {
    envelope: Envelope,
    snapshot: Snapshot,
    key: Zeroizing<[u8; 32]>,
    used_recovery: bool,
    active: usize,
    trashed: usize,
}
impl Vault {
    pub fn backup(&self, path: &Path) -> Result<i64> {
        let exported_at = now();
        let backup_id = uuid();
        let tx = self.conn.unchecked_transaction()?;
        let records = {
            let mut stmt = tx.prepare("SELECT id,body,version FROM records ORDER BY id")?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(RemoteRecord {
                        id: r.get(0)?,
                        body: r.get(1)?,
                        version: r.get(2)?,
                        source: String::new(),
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            rows
        };
        for record in &records {
            self.decode(&record.id, &record.body)?;
        }
        let password_wrap: PasswordWrap = serde_json::from_str(&meta(&tx, "password_wrap")?)?;
        let recovery_wrap: RecoveryWrap = serde_json::from_str(&meta(&tx, "recovery_wrap")?)?;
        let snapshot = Snapshot {
            id: self.id.clone(),
            backup_id: backup_id.clone(),
            exported_at,
            password_wrap: password_wrap.clone(),
            recovery_wrap: recovery_wrap.clone(),
            records,
        };
        let bytes = Zeroizing::new(serde_json::to_vec(&snapshot)?);
        // 清单与两份密钥封装一并认证；用任一凭据恢复时也须识别另一份封装被替换。
        let envelope = Envelope {
            format: 1,
            id: self.id.clone(),
            backup_id: backup_id.clone(),
            password_wrap,
            recovery_wrap,
            body: self.seal(&format!("backup/{backup_id}"), &bytes)?,
        };
        tx.commit()?;
        let parent = path.parent().context("备份目标目录无效")?;
        let temporary = parent.join(format!(".protoorigin-{}.partial", uuid()));
        let result = (|| -> Result<()> {
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&temporary)?;
            file.write_all(&serde_json::to_vec(&envelope)?)?;
            file.sync_all()?;
            drop(file);
            crate::paths::publish(&temporary, path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result?;
        Ok(exported_at)
    }
}
impl Restore {
    pub fn preview_recovery_file(backup: &Path, credential: &Path) -> Result<Self> {
        let bytes = Zeroizing::new(fs::read(credential)?);
        let credential: RecoveryCredential =
            serde_json::from_slice(&bytes).context("恢复密钥凭证格式损坏")?;
        if credential.format != 1 || credential.kind != "protoorigin-recovery" {
            bail!("不支持的恢复密钥凭证格式");
        }
        valid_id(&credential.vault_id)?;
        let restore = Self::preview(backup, &credential.recovery, true)?;
        if restore.snapshot.id != credential.vault_id {
            bail!("恢复密钥凭证与备份所属库不匹配");
        }
        Ok(restore)
    }

    pub fn preview(path: &Path, credential: &str, recovery: bool) -> Result<Self> {
        let envelope: Envelope =
            serde_json::from_slice(&fs::read(path)?).context("备份格式损坏")?;
        if envelope.format != 1 {
            bail!("不支持的备份格式");
        }
        valid_id(&envelope.id)?;
        valid_id(&envelope.backup_id)?;
        let key = if recovery {
            crypto::unwrap_recovery(credential, &envelope.id, &envelope.recovery_wrap)?
        } else {
            crypto::unwrap_password(credential, &envelope.id, &envelope.password_wrap)?
        };
        let bytes = unseal_with(
            &key,
            &envelope.id,
            &format!("backup/{}", envelope.backup_id),
            &envelope.body,
        )?;
        let snapshot: Snapshot = serde_json::from_slice(&bytes)?;
        if snapshot.id != envelope.id || snapshot.backup_id != envelope.backup_id {
            bail!("备份标识不匹配");
        }
        if serde_json::to_value((&snapshot.password_wrap, &snapshot.recovery_wrap))?
            != serde_json::to_value((&envelope.password_wrap, &envelope.recovery_wrap))?
        {
            bail!("备份密钥封装完整性校验失败");
        }
        let mut ids = HashSet::new();
        let mut active = 0;
        let mut trashed = 0;
        for record in &snapshot.records {
            valid_id(&record.id)?;
            if record.version < 0 || !ids.insert(&record.id) {
                bail!("备份记录清单无效");
            }
            let bytes = unseal_with(
                &key,
                &snapshot.id,
                &format!("record/{}", record.id),
                &record.body,
            )?;
            let decoded: Record = serde_json::from_slice(&bytes)?;
            match decoded {
                Record::Item(item) => {
                    if item.id != record.id {
                        bail!("备份记录标识不匹配");
                    }
                    validate_item(&item)?;
                    if item.trashed {
                        trashed += 1;
                    } else {
                        active += 1;
                    }
                }
                Record::Category(category) => {
                    if category.id != record.id || category.name.trim().is_empty() {
                        bail!("备份分类无效");
                    }
                }
                Record::Deleted { id } => {
                    if id != record.id {
                        bail!("备份删除记录标识不匹配");
                    }
                }
            }
        }
        Ok(Self {
            envelope,
            snapshot,
            key,
            used_recovery: recovery,
            active,
            trashed,
        })
    }
    pub fn summary(&self) -> Value {
        json!({"id":self.snapshot.id,"active":self.active,"trashed":self.trashed,"exported_at":self.snapshot.exported_at})
    }
    pub fn finish(self, root: &Path, new_password: Option<&str>) -> Result<Vault> {
        self.finish_local(root, new_password, None)
    }

    pub(crate) fn finish_local(
        self,
        root: &Path,
        new_password: Option<&str>,
        hello_binding: Option<&str>,
    ) -> Result<Vault> {
        let password = match new_password {
            Some(password) => {
                if password.is_empty() {
                    bail!("新主密码不能为空");
                }
                crypto::wrap_password(password, &self.snapshot.id, &self.key)?
            }
            None => {
                if self.used_recovery {
                    bail!("使用恢复密钥后必须设置新主密码");
                }
                self.envelope.password_wrap
            }
        };
        // install 只导入记录与封装：设备、游标、待同步项、MCP 授权和审计均不继承。
        Vault::install(
            root,
            &self.snapshot.id,
            self.key,
            &password,
            &self.envelope.recovery_wrap,
            &self.snapshot.records,
            hello_binding,
        )
    }
}
