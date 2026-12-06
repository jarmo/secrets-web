package templates

import (
	"bytes"
	"strings"
	"testing"
)

func TestHomeScreenIconLinks(t *testing.T) {
	tmpl, err := Create()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"activate", "login", "settings", "vault", "vaults", "verify_password"} {
		t.Run(name, func(t *testing.T) {
			var output bytes.Buffer
			if err := tmpl.ExecuteTemplate(&output, Path(name), map[string]interface{}{}); err != nil {
				t.Fatal(err)
			}
			head, _, ok := strings.Cut(output.String(), "</head>")
			if !ok {
				t.Fatal("Missing page head")
			}
			for _, link := range []string{
				`<link rel="icon" type="image/png" href="/public/assets/favicon.png">`,
				`<link rel="apple-touch-icon" sizes="180x180" href="/public/assets/img/apple-touch-icon.png">`,
				`<link rel="manifest" href="/public/assets/manifest.json">`,
			} {
				if strings.Count(head, link) != 1 {
					t.Errorf("Expected exactly one %s", link)
				}
			}
		})
	}
}
