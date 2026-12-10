import { readFile, writeFile } from "node:fs/promises";
const root = new URL("../", import.meta.url);
const schema = JSON.parse(await readFile(new URL("spec/plugin/manifest-v10.schema.json", root), "utf8"));
const app = structuredClone(schema.properties.app);
const legacyPlugin = structuredClone(app);
legacyPlugin.required = legacyPlugin.required.map((field) => field === "app_id" ? "plugin_id" : field);
legacyPlugin.properties.plugin_id = legacyPlugin.properties.app_id;
delete legacyPlugin.properties.app_id;
schema.properties.plugin = legacyPlugin;
schema.required = schema.required.filter((field) => field !== "app");
schema.$id = "https://schemas.redevplugin.dev/plugin-api/1/stored-manifest.schema.json";
schema.title = "Stored app manifest identity";
schema.description = "Read-only inventory projection for current v10 Apps and retained signed v9 packages. v9 bytes keep plugin.plugin_id; v10 bytes use app.app_id. Original signed bytes are never rewritten. Pre-Web v9 surfaces cannot execute. New package admission uses manifest-v10.schema.json exclusively.";
schema.properties.schema_version = { enum: ["redevplugin.manifest.v9", "redevplugin.manifest.v10"] };
schema.properties.surfaces.items.required = schema.properties.surfaces.items.required.filter((field) => field !== "web");
schema.properties.surfaces.allOf = [{ anyOf: [
 { items: { required: ["web"] } },
 { items: { not: { required: ["web"] } } },
] }];
schema.allOf = [...(schema.allOf ?? []),
 {
  if: { properties: { schema_version: { const: "redevplugin.manifest.v9" } }, required: ["schema_version"] },
  then: { required: ["plugin"], not: { required: ["app"] } },
 },
 {
  if: { properties: { schema_version: { const: "redevplugin.manifest.v10" } }, required: ["schema_version"] },
  then: { required: ["app"], not: { required: ["plugin"] }, properties: { surfaces: { items: { required: ["web"] } } } },
 },
];
const expected = JSON.stringify(schema, null, 2) + String.fromCharCode(10);
const output = new URL("spec/plugin/stored-manifest.schema.json", root);
if (process.argv.includes("--check")) {
 if (await readFile(output, "utf8") !== expected) throw new Error("Stored manifest projection is stale; run npm run stored-manifest:generate");
} else { await writeFile(output, expected); }
