import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const root = new URL("../", import.meta.url);
const readJSON = async (path) => JSON.parse(await readFile(new URL(path, root), "utf8"));

test("stored manifests preserve history without widening package admission", async () => {
 const current = await readJSON("spec/plugin/manifest-v10.schema.json");
 const stored = await readJSON("spec/plugin/stored-manifest.schema.json");
 const ajv = new Ajv2020({strict: false, validateFormats: false});
 ajv.addSchema(await readJSON("spec/plugin/host-capability-pin-v1.schema.json"));
 const admit = ajv.compile(current);
 const retain = ajv.compile(stored);
 const original = await readJSON("testdata/generated_plugins/method-contract/manifest.json");
 assert.equal(admit(original), true);
 assert.equal(retain(original), true);
 const missingCurrentWeb = structuredClone(original);
 for (const surface of missingCurrentWeb.surfaces) delete surface.web;
 assert.equal(admit(missingCurrentWeb), false);
 assert.equal(retain(missingCurrentWeb), false);
 const historical = structuredClone(missingCurrentWeb);
 historical.schema_version = "redevplugin.manifest.v9";
 historical.plugin = { ...historical.app, plugin_id: historical.app.app_id };
 delete historical.plugin.app_id;
 delete historical.app;
 assert.equal(admit(historical), false);
 assert.equal(retain(historical), true);
 const historicalWeb = structuredClone(original);
 historicalWeb.schema_version = "redevplugin.manifest.v9";
 historicalWeb.plugin = { ...historicalWeb.app, plugin_id: historicalWeb.app.app_id };
 delete historicalWeb.plugin.app_id;
 delete historicalWeb.app;
 assert.equal(retain(historicalWeb), true);
 const resourceSurface = await readJSON("testdata/generated_plugins/networked/manifest.json");
 resourceSurface.api.required_features.push("surface.resources.v1");
 resourceSurface.surfaces[0].web.storage = [{store_id: "workspace", operations: ["read"]}];
 assert.equal(admit(resourceSurface), true);
 assert.equal(retain(resourceSurface), true);
 const missingSurfaceResourcesFeature = structuredClone(resourceSurface);
 missingSurfaceResourcesFeature.api.required_features = missingSurfaceResourcesFeature.api.required_features.filter((feature) => feature !== "surface.resources.v1");
 assert.equal(admit(missingSurfaceResourcesFeature), false);
 assert.equal(retain(missingSurfaceResourcesFeature), false);
 const mixed = structuredClone(historical);
 mixed.surfaces.push({...original.surfaces[0], surface_id: "current"});
 assert.equal(retain(mixed), false);
 for (const mutate of [
  (value) => { value.surfaces[0].web = {}; },
  (value) => { value.surfaces[0].unknown = true; },
  (value) => { value.schema_version = "redevplugin.manifest.v11"; },
  (value) => { value.app = { app_id: value.plugin.plugin_id, display_name: "App", version: "1.0.0" }; },
  (value) => { value.plugin.plugin_id = ""; },
 ]) {
  const invalid = structuredClone(historical); mutate(invalid); assert.equal(retain(invalid), false);
 }
 const openAPI = await readFile(new URL("spec/openapi/plugin-platform.yaml", root), "utf8");
 for (const name of ["PluginRecord", "PluginVersion"]) {
  const block = openAPI.split(`    ${name}:`)[1].split(/\n    [A-Z]/)[0];
  assert.match(block, /stored-manifest.schema.json/);
 }
});
