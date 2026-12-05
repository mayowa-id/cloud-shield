package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mayowa-id/cloud-shield/internal/shared"
)

func TestLoadPrincipals(t *testing.T) {
	raw := `[{"id":"assessor","tenant_id":"tenant_demo","source_id":"demo_assessor","token":"` + strings.Repeat("a", 32) + `","scopes":["assess"]}]`
	path := filepath.Join(t.TempDir(), "principals.json")
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, file, inline, errorMessage string
	}{
		{name: "file", file: path},
		{name: "runtime secret", inline: raw},
		{name: "both sources", file: path, inline: raw, errorMessage: "configure exactly one of PRINCIPALS_FILE or PRINCIPALS_JSON"},
		{name: "missing credentials", errorMessage: "PRINCIPALS_FILE or PRINCIPALS_JSON is required"},
		{name: "invalid runtime secret", inline: "test-sensitive-value", errorMessage: "invalid principals JSON"},
		{name: "unreadable file", file: path + ".missing", errorMessage: "PRINCIPALS_FILE must point to a readable credential file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			principals, err := loadPrincipals(tc.file, tc.inline)
			if tc.errorMessage != "" {
				if err == nil || err.Error() != tc.errorMessage {
					t.Fatalf("expected error %q", tc.errorMessage)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(principals) != 1 || principals[0].ID != "assessor" ||
				principals[0].Source != "demo_assessor" || len(principals[0].Scopes) != 1 || principals[0].Scopes[0] != shared.Assess {
				t.Fatal("unexpected principal configuration")
			}
		})
	}
}
