import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { githubAppIdentity, validateGitHubAppIdentity } from "../src/app-identity.js";

type Fixture = { repository_id: number; slug: string; publisher_id: string; app_id: string };
const fixtures = JSON.parse(readFileSync(new URL("../../../../spec/plugin/repository-identity-fixtures.json", import.meta.url), "utf8")) as { valid: Fixture[]; invalid: Fixture[] };

test("Go and TypeScript share the source-derived identity fixtures", () => {
  for (const item of fixtures.valid) {
    assert.deepEqual(githubAppIdentity(item.repository_id, item.slug), { publisher_id: item.publisher_id, app_id: item.app_id });
    validateGitHubAppIdentity(item.repository_id, item.publisher_id, item.app_id);
  }
  for (const item of fixtures.invalid) assert.throws(() => validateGitHubAppIdentity(item.repository_id, item.publisher_id, item.app_id));
  for (const id of [0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1, NaN, Infinity]) assert.throws(() => githubAppIdentity(id, "app"));
  for (const slug of ["", "A", "a.b", "a_b", "a--b", "a-", "-a", "a".repeat(81)]) assert.throws(() => githubAppIdentity(1, slug));
});
