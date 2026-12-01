use super::*;
use std::sync::OnceLock;

#[derive(Deserialize)]
pub(super) struct Template {
    pub id: String,
    tag: Option<String>,
    pub fields: Vec<TemplateField>,
    pub required: Vec<Vec<String>>,
}
#[derive(Deserialize)]
pub(super) struct TemplateField {
    pub key: String,
    pub label: [String; 2],
    pub mode: String,
    slot: Option<String>,
}

pub fn item_templates() -> Value {
    serde_json::from_str(include_str!("../../../ui/templates.json"))
        .expect("bundled item templates must be valid JSON")
}
fn catalog() -> &'static [Template] {
    static CATALOG: OnceLock<Vec<Template>> = OnceLock::new();
    CATALOG
        .get_or_init(|| serde_json::from_value(item_templates()).expect("bundled template schema"))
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
impl Field {
    pub(super) fn protect_template_secret(&mut self) {
        if self.mode != "secret" && role(&self.id).is_some_and(|(_, role)| role.mode == "secret") {
            self.mode = "secret".into();
        }
    }
}
impl Item {
    pub(super) fn template(&self) -> Option<&'static Template> {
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
    pub(super) fn projected_value<'a>(&self, field: &'a Field) -> Option<&'a str> {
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
