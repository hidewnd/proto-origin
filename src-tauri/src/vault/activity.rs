use super::*;

impl Vault {
    pub(crate) fn record_operation(&self, action: &str) -> Result<()> {
        // 仅存固定操作码，避免名称、密钥、文件路径与用户输入进入日志。
        self.conn.execute(
            "INSERT INTO operation_audit(at,action,result) VALUES(?1,?2,'success')",
            params![now(), action],
        )?;
        Ok(())
    }

    pub(crate) fn operation_log(&self) -> Result<Value> {
        let mut statement = self
            .conn
            .prepare("SELECT at,action,result FROM operation_audit ORDER BY seq DESC LIMIT 200")?;
        let rows = statement.query_map([], |row| {
            Ok(json!({
                "at": row.get::<_, i64>(0)?,
                "action": row.get::<_, String>(1)?,
                "result": row.get::<_, String>(2)?,
            }))
        })?;
        Ok(Value::Array(rows.collect::<rusqlite::Result<Vec<_>>>()?))
    }
}
