package redact

import (
	"encoding/json"
	"os"
	"testing"
)

// The web app's cases (cve-monitor/web/backend/tests/Fixtures/url-secrets.json): both sides take out the same.
func TestTheWebAppsCases(t *testing.T) {
	raw, err := os.ReadFile("testdata/url-secrets.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Text, Stripped string }
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases) < 30 {
		t.Fatalf("%d cases, %v", len(cases), err)
	}
	for _, c := range cases {
		if got := Text(c.Text); got != c.Stripped {
			t.Errorf("Text(%q) = %q, want %q", c.Text, got, c.Stripped)
		}
	}
}
