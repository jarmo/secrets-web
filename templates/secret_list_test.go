package templates

import (
	"bytes"
	"strings"
	"testing"
)

func TestSecretListOmitsValuesAndEscapesNames(t *testing.T) {
	tmpl, err := Create()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	data := map[string]interface{}{
		"vaultPath": "/vaults/test",
		"secrets":   []struct{ Id, Name, Value string }{{"example-id", "<script>alert(1)</script>", "distinct-private-value"}},
	}
	if err := tmpl.ExecuteTemplate(&output, Path("_secrets"), data); err != nil {
		t.Fatal(err)
	}
	html := output.String()
	if strings.Contains(html, "distinct-private-value") || strings.Contains(html, "<script>alert(1)</script>") {
		t.Fatal("List leaked value or unescaped name")
	}
	for _, expected := range []string{`data-secret-value="/vaults/test/example-id/value"`, `&lt;script&gt;`, `name="value"`, `disabled`} {
		if !strings.Contains(html, expected) {
			t.Fatalf("Missing %q", expected)
		}
	}
}
