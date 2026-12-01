// 新模板的角色位只出现在加密的字段 UUID 中。其余随机位区分同一角色的不同字段实例。
export class TemplateLibrary {
  constructor(entries) {
    this.entries = entries;
    this.byId = new Map(entries.map((entry) => [entry.id, entry]));
    this.byTag = new Map(
      entries.filter((entry) => entry.tag).map((entry) => [entry.tag, entry]),
    );
  }

  fieldRole(id) {
    if (id.length !== 36 || id[14] !== "8" || !/[89ab]/i.test(id[19]))
      return null;
    const template = this.byTag.get(id.slice(9, 13).toLowerCase());
    const field = template?.fields.find(
      (f) => f.slot === id.slice(15, 18).toLowerCase(),
    );
    return field ? { template, field } : null;
  }

  forItem(item) {
    if (item.kind !== "custom")
      return this.byId.get(item.kind) || this.byId.get("custom");
    if (!item.fields)
      return this.byId.get(item.template) || this.byId.get("custom");
    let found;
    for (const f of item.fields) {
      const role = this.fieldRole(f.id);
      if (!role) continue;
      if (found && found !== role.template) return this.byId.get("custom");
      found = role.template;
    }
    return found || this.byId.get("custom");
  }

  definition(template, field) {
    if (!template.tag) return template.fields.find((f) => f.key === field.id);
    const role = this.fieldRole(field.id);
    return role?.template === template ? role.field : null;
  }

  editDraft(item) {
    const template = this.forItem(item);
    if (!template.tag) return item;
    // 旧客户端可按自定义条目删改字段。缺失角色在再次编辑时得到新身份，保留其它用户字段。
    const remaining = new Set(item.fields);
    const fields = template.fields.map((definition) => {
      const existing = item.fields.find(
        (field) => this.definition(template, field) === definition,
      );
      if (!existing) return this.makeField(template, definition);
      remaining.delete(existing);
      return existing;
    });
    return { ...item, fields: [...fields, ...remaining] };
  }

  makeField(template, definition) {
    let id = definition.key;
    if (template.tag) {
      const random = crypto.randomUUID();
      id =
        random.slice(0, 9) +
        template.tag +
        "-8" +
        definition.slot +
        random.slice(18);
    }
    return {
      id,
      label: definition.label[0],
      mode: definition.mode,
      value: template.tag ? "" : null,
    };
  }

  draft(template, category) {
    return {
      kind: template.tag ? "custom" : template.id,
      name: "",
      category,
      alias: null,
      expires: null,
      notes: null,
      fields:
        template.id === "custom"
          ? [{ id: crypto.randomUUID(), label: "", mode: "secret", value: "" }]
          : template.fields.map((field) => this.makeField(template, field)),
    };
  }
}

export const groups = [
  ["account", "账号与验证", "Accounts & authentication"],
  ["developer", "开发与连接", "Developer & network"],
  ["personal", "身份与财务", "Identity & finance"],
  ["records", "笔记与其他", "Notes & other"],
];
