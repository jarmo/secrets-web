package templates

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jarmo/secrets/secret"
)

func TestSecretListOmitsValuesAndEscapesNames(t *testing.T) {
	tmpl, err := Create()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	data := map[string]interface{}{
		"vaultPath": "/vaults/test",
		"secrets":   []secret.Secret{{Id: uuid.MustParse("2b57a54a-c70b-4a81-87db-7839d16f0176"), Name: "<script>alert(1)</script>", Value: "distinct-private-value"}},
	}
	if err := tmpl.ExecuteTemplate(&output, Path("_secrets"), data); err != nil {
		t.Fatal(err)
	}
	html := output.String()
	if strings.Contains(html, "distinct-private-value") || strings.Contains(html, "<script>alert(1)</script>") {
		t.Fatal("List leaked value or unescaped name")
	}
	for _, expected := range []string{`data-secret-value="/vaults/test/2b57a54a-c70b-4a81-87db-7839d16f0176/value"`, `&lt;script&gt;`, `name="value"`, `disabled`} {
		if !strings.Contains(html, expected) {
			t.Fatalf("Missing %q", expected)
		}
	}
}

func TestSecretListTimestamps(t *testing.T) {
	tmpl, err := Create()
	if err != nil {
		t.Fatal(err)
	}
	created := time.Date(2026, 12, 9, 10, 3, 45, 0, time.UTC)
	updated := created.Add(25 * time.Hour)
	for _, tc := range []struct {
		name  string
		entry secret.Secret
		want  string
	}{
		{"legacy", secret.Secret{}, ""},
		{"created", secret.Secret{CreatedAt: created}, `<time class="secret-date" datetime="2026-12-09T10:03:45Z">2026-12-09 10:03</time>`},
		{"updated", secret.Secret{CreatedAt: created, UpdatedAt: updated}, `<time class="secret-date" datetime="2026-12-10T11:03:45Z">2026-12-10 11:03</time>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			if err := tmpl.ExecuteTemplate(&out, Path("_secrets"), map[string]interface{}{"secrets": []secret.Secret{tc.entry}, "vaultPath": "/vaults/test"}); err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if strings.Contains(out.String(), `class="secret-date"`) {
					t.Fatal("Legacy secret rendered a timestamp")
				}
			} else if !strings.Contains(out.String(), tc.want) {
				t.Fatalf("Missing expected timestamp: %s", tc.want)
			}
		})
	}
}
