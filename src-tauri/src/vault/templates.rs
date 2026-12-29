use super::*;
use std::sync::OnceLock;

#[derive(Deserialize)]
pub struct Template {
    pub id: String,
    tag: Option<String>,
    pub fields: Vec<TemplateField>,
    pub required: Vec<Vec<String>>,
}
#[derive(Deserialize)]
pub struct TemplateField {
    pub key: String,
    pub label: [String; 2],
    pub mode: String,
    slot: Option<String>,
}

pub const COMMON_FIELD_KEYS: &[&str] = &["name", "alias", "category", "notes", "expires"];
pub const CUSTOM_TEXT_KEY: &str = "custom_text";
pub const CUSTOM_SECRET_KEY: &str = "custom_secret";

pub fn item_templates() -> Value {
    serde_json::from_str(include_str!("../../../ui/templates.json"))
        .expect("bundled item templates must be valid JSON")
}
pub fn catalog() -> &'static [Template] {
    static CATALOG: OnceLock<Vec<Template>> = OnceLock::new();
    CATALOG
        .get_or_init(|| serde_json::from_value(item_templates()).expect("bundled template schema"))
}

pub fn template_by_id(id: &str) -> Option<&'static Template> {
    catalog().iter().find(|t| t.id == id)
}

/// 判断给定类型与规范字段键是否合法（供 MCP 类型/字段级统一授权校验）。
pub fn is_valid_type_field_key(template_id: &str, key: &str) -> bool {
    let Some(template) = template_by_id(template_id) else {
        return false;
    };
    if COMMON_FIELD_KEYS.contains(&key) {
        return true;
    }
    if template.fields.iter().any(|f| f.key == key) {
        return true;
    }
    // 自定义类型及模板的附加自定义字段统一使用 custom_text / custom_secret 类别键控制。
    key == CUSTOM_TEXT_KEY || key == CUSTOM_SECRET_KEY
}

/// 判断规范字段键是否属于敏感密文字段。
pub fn is_secret_type_field_key(template_id: &str, key: &str) -> bool {
    if key == CUSTOM_SECRET_KEY {
        return true;
    }
    template_by_id(template_id).is_some_and(|template| {
        template
            .fields
            .iter()
            .any(|f| f.key == key && f.mode == "secret")
    })
}

// 仅识别保留 UUID v8 段；随机首尾仍是字段身份，删除重建不会复用旧授权。
pub(super) fn role(id: &str) -> Option<(&'static Template, &'static TemplateField)> {
    let uuid = Uuid::parse_str(id).ok()?;
    let bytes = uuid.as_bytes();
    if bytes[6] >> 4 != 8 || bytes[8] & 0xc0 != 0x80 {
        return None;
    }
    let tag = format!("{:02x}{:02x}", bytes[4], bytes[5]);
    let slot = format!("{:03x}", u16::from_be_bytes([bytes[6] & 0xf, bytes[7]]));
    let template = catalog().iter().find(|t| t.tag.as_deref() == Some(&tag))?;
    let field = template
        .fields
        .iter()
        .find(|f| f.slot.as_deref() == Some(&slot))?;
    Some((template, field))
}

impl Template {
    // 与桌面编辑器的 draft 一致，固定模板使用字段键，预设模板使用带角色的 UUID v8。
    pub(crate) fn draft(
        &self,
        name: String,
        category: Option<String>,
        notes: Option<String>,
    ) -> Result<Item> {
        let tag = self
            .tag
            .as_deref()
            .map(|s| u16::from_str_radix(s, 16))
            .transpose()?;
        let mut fields = Vec::with_capacity(self.fields.len());
        for field in &self.fields {
            let id = if let Some(tag) = tag {
                let slot = field.slot.as_deref().context("缺少预设模板字段编号")?;
                let role = u16::from_str_radix(slot, 16)?;
                let random = Uuid::new_v4();
                let (head, _, _, tail) = random.as_fields();
                Uuid::from_fields(head, tag, 0x8000 | role, tail).to_string()
            } else {
                field.key.clone()
            };
            fields.push(Field {
                id,
                label: field.label[0].clone(),
                mode: field.mode.clone(),
                value: tag.map(|_| String::new()),
                present: None,
            });
        }
        Ok(Item {
            id: uuid(),
            kind: if tag.is_some() {
                "custom".into()
            } else {
                self.id.clone()
            },
            name,
            alias: None,
            category,
            notes,
            expires: None,
            trashed: false,
            trashed_at: None,
            fields,
        })
    }
}

impl Field {
    pub(super) fn protect_template_secret(&mut self) {
        if self.mode != "secret" && role(&self.id).is_some_and(|(_, role)| role.mode == "secret") {
            self.mode = "secret".into();
        }
    }
}
impl Item {
    pub fn template(&self) -> Option<&'static Template> {
        if self.kind != "custom" {
            return catalog().iter().find(|t| t.id == self.kind);
        }
        let mut family = None;
        for field in &self.fields {
            if let Some((template, _)) = role(&field.id) {
                if family.is_some_and(|id| id != template.id) {
                    return None;
                }
                family = Some(template.id.as_str());
            }
        }
        catalog().iter().find(|t| Some(t.id.as_str()) == family)
    }
    pub fn template_id(&self) -> &'static str {
        self.template().map(|t| t.id.as_str()).unwrap_or("custom")
    }
    /// 将条目内具体字段映射为所属类型的规范字段键；非模板自定义字段返回 None。
    pub fn canonical_field_key<'a>(&self, field: &'a Field) -> Option<&'a str> {
        if self.kind != "custom" {
            return Some(field.id.as_str());
        }
        let template = self.template()?;
        let (role_template, role_field) = role(&field.id)?;
        if role_template.id == template.id {
            Some(role_field.key.as_str())
        } else {
            None
        }
    }
    pub fn find_field_by_key<'a>(&'a self, key: &str) -> Option<&'a Field> {
        if let Some(exact) = self.fields.iter().find(|f| f.id == key) {
            return Some(exact);
        }
        self.fields
            .iter()
            .find(|f| self.canonical_field_key(f) == Some(key))
    }
    pub fn projected_value<'a>(&self, field: &'a Field) -> Option<&'a str> {
        let value = field.value.as_deref()?;
        // 旧 custom 的 Some("") 仍是有效值；只有长度为零的模板可选字段才是缺失，空格和换行属于用户原文。
        if value.is_empty() {
            if let (Some(template), Some((_, role))) = (self.template(), role(&field.id)) {
                if !template
                    .required
                    .iter()
                    .any(|group| group.contains(&role.key))
                {
                    return None;
                }
            }
        }
        Some(value)
    }
    pub(super) fn validate_template_required(&self) -> Result<()> {
        if let Some(template) = self.template() {
            for group in &template.required {
                if !group.iter().any(|key| {
                    self.fields.iter().any(|field| {
                        let matches = if self.kind == "custom" {
                            role(&field.id).is_some_and(|(_, role)| &role.key == key)
                        } else {
                            &field.id == key
                        };
                        matches && field.value.as_ref().is_some_and(|value| !value.is_empty())
                    })
                }) {
                    bail!("请填写此类型所需字段");
                }
            }
        }
        Ok(())
    }
}
pub(super) fn fixed(kind: &str) -> Result<Vec<(&'static str, &'static str, &'static str)>> {
    if kind == "custom" {
        return Ok(vec![]);
    }
    let template = catalog()
        .iter()
        .find(|t| t.id == kind && t.tag.is_none())
        .context("不支持的条目类型")?;
    Ok(template
        .fields
        .iter()
        .map(|f| (f.key.as_str(), f.label[0].as_str(), f.mode.as_str()))
        .collect())
}
