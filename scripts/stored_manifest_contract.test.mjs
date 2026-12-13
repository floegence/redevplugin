import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";
import { parse } from "yaml";

const read = path => readFile(new URL(`../${path}`, import.meta.url), "utf8");

test("current inventory and history share package admission", async () => {
  const { components: { schemas } } = parse(await read("spec/openapi/plugin-platform.yaml"));
  for (const name of ["PluginRecord", "PluginVersion"]) {
    assert.equal(schemas[name].properties.manifest.$ref, "../plugin/manifest-v10.schema.json");
  }
  const ajv = new Ajv2020({ strict: false, validateFormats: false });
  ajv.addSchema(JSON.parse(await read("spec/plugin/host-capability-pin-v1.schema.json")));
  const admit = ajv.compile(JSON.parse(await read("spec/plugin/manifest-v10.schema.json")));
  const original = JSON.parse(await read("testdata/generated_plugins/method-contract/manifest.json"));
  assert.equal(admit(original), true);
  for (const mutate of [
    value => { delete value.surfaces[0].web; },
    value => { value.surfaces[0].web = {}; },
    value => { value.schema_version = "redevplugin.manifest.v11"; },
    value => { value.plugin = value.app; },
    value => { value.schema_version = "redevplugin.manifest.v9"; value.plugin = { plugin_id: value.app.app_id, display_name: value.app.display_name, version: value.app.version }; delete value.app; },
  ]) {
    const invalid = structuredClone(original);
    mutate(invalid);
    assert.equal(admit(invalid), false);
  }
  const resource = JSON.parse(await read("testdata/generated_plugins/networked/manifest.json"));
  resource.api.required_features.push("surface.resources.v1");
  resource.surfaces[0].web.storage = [{ store_id: "workspace", operations: ["read"] }];
  assert.equal(admit(resource), true);
  resource.api.required_features = resource.api.required_features.filter(feature => feature !== "surface.resources.v1");
  assert.equal(admit(resource), false);
});
