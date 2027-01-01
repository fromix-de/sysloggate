package profiles

import "testing"

func TestProfilesAreValid(t *testing.T) {
	seen := map[string]bool{}
	for _, profile := range BuiltIn {
		if seen[profile.Key] {
			t.Errorf("%s: duplicate key", profile.Key)
		}
		seen[profile.Key] = true
		if err := profile.Policy().Validate(); err != nil {
			t.Errorf("%s: %v", profile.Key, err)
		}
		if found, ok := BuiltIn.Find(profile.Key); !ok || found != profile {
			t.Errorf("%s: not found", profile.Key)
		}
	}
}
