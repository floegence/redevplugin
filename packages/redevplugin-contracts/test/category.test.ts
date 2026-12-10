import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { appCategories, resolveAppCategory } from "../src/category.js";

test("categories match package and author schemas with an explicit default", () => {
  for (const name of ["manifest-v10", "source-manifest", "stored-manifest"]) {
    const schema = JSON.parse(readFileSync(new URL(`../../../../spec/plugin/${name}.schema.json`, import.meta.url), "utf8"));
    assert.deepEqual(schema.properties.presentation.properties.category.enum, [...appCategories]);
  }
  for (const category of appCategories) assert.equal(resolveAppCategory(category), category);
  assert.equal(resolveAppCategory(undefined), "other");
  for (const invalid of [null, "", "weather", "Data", "data ", [], 1]) {
    assert.throws(() => resolveAppCategory(invalid), TypeError);
  }
});

test("includes everyday categories and keeps other last", () => {
  for (const category of ["games", "lifestyle", "health", "education", "finance", "media"]) {
    assert.equal(resolveAppCategory(category), category);
  }
  assert.equal(appCategories.at(-1), "other");
});
