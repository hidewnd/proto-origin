import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { TemplateLibrary } from "../ui/template-library.js";

const catalog = new TemplateLibrary(
  JSON.parse(
    await readFile(new URL("../ui/templates.json", import.meta.url), "utf8"),
  ),
);

test("drafts match every catalog entry without recording its type in the item ID", () => {
  for (const template of catalog.entries) {
    const item = catalog.draft(template, null);
    assert.equal(catalog.forItem(item).id, template.id);
    assert.equal(item.id, undefined);
    if (!template.tag) continue;
    const second = catalog.draft(template, null);
    assert.equal(item.kind, "custom");
    for (const [i, f] of item.fields.entries()) {
      assert.equal(catalog.definition(template, f).key, template.fields[i].key);
      assert.notEqual(second.fields[i].id, f.id);
    }
  }
});

test("editing legacy changes keeps identity, labels and values; re-added roles get fresh IDs", () => {
  const template = catalog.byId.get("wifi");
  const old = catalog.draft(template, null);
  const [removed, , retained] = old.fields;
  retained.label = "My own label";
  retained.value = "  demo\r\nend\n";
  old.fields.shift();
  const extra = {
    id: crypto.randomUUID(),
    label: "备注字段",
    mode: "text",
    value: "\nold full text\r\n",
  };
  old.fields.push(extra);
  const next = catalog.editDraft(old);
  assert.equal(catalog.forItem(next).id, "wifi");
  assert.notEqual(next.fields[0].id, removed.id);
  assert.equal(catalog.definition(template, next.fields[0]).key, "ssid");
  assert.equal(next.fields[2], retained);
  assert.equal(next.fields.at(-1), extra);
});

test("ordinary custom and mixed families do not acquire a template", () => {
  const wifi = catalog.draft(catalog.byId.get("wifi"), null);
  const card = catalog.draft(catalog.byId.get("card"), null);
  assert.equal(
    catalog.forItem({ ...wifi, fields: [wifi.fields[0], card.fields[0]] }).id,
    "custom",
  );
  const unrelated = {
    kind: "custom",
    fields: [{ id: crypto.randomUUID(), label: "网络名称（SSID）" }],
  };
  assert.equal(catalog.forItem(unrelated).id, "custom");
  assert.equal(catalog.editDraft(unrelated), unrelated);
});
