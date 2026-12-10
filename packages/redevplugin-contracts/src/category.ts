/** Author-owned discovery categories. Omission means other; unknown values are invalid. */
export const appCategories = [
  "development", "infrastructure", "utilities", "data",
  "collaboration", "productivity", "games", "lifestyle",
  "health", "education", "finance", "media", "other",
] as const;

import type { AppCategory } from "./security-summary.gen.js";
export type { AppCategory } from "./security-summary.gen.js";

export function resolveAppCategory(value: unknown): AppCategory {
  if (value === undefined) return "other";
  if (typeof value === "string" && appCategories.some(category => category === value)) return value as AppCategory;
  throw new TypeError("presentation.category must be a predefined app category");
}
