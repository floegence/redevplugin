package manifest

import "encoding/json"

// AppCategory is author-owned discovery metadata, never execution authority.
type AppCategory string

func (category AppCategory) Valid() bool {
	switch category {
	case "development", "infrastructure", "utilities", "data", "collaboration", "productivity", "games", "lifestyle", "health", "education", "finance", "media", "other":
		return true
	default:
		return false
	}
}

// Effective assigns uncategorized packages to other without rewriting package bytes
// or their presentation digest. Explicit values must pass manifest validation.
func (category AppCategory) Effective() AppCategory {
	if category == "" {
		return "other"
	}
	return category
}

func (category *AppCategory) UnmarshalJSON(raw []byte) error {
	var value string
	if err := json.Unmarshal(raw, &value); err != nil || !AppCategory(value).Valid() {
		return ValidationError{Field: "presentation.category", Message: "must be a predefined app category"}
	}
	*category = AppCategory(value)
	return nil
}
