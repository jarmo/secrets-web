package templates

import (
  "bytes"
  "strings"
  "testing"
)

func TestErrorToasts(t *testing.T) {
  tmpl, err := Create()
  if err != nil {
    t.Fatal(err)
  }
  for _, view := range []string{"login", "activate", "vault", "settings"} {
    t.Run(view, func(t *testing.T) {
      var output bytes.Buffer
      data := map[string]interface{}{
        "error": "Invalid <request>",
        "passkeysEnabled": true,
        "passkeys": []string{},
        "vaultName": "production",
        "vaultPath": "/vaults/production",
      }
      if err := tmpl.ExecuteTemplate(&output, Path(view), data); err != nil {
        t.Fatal(err)
      }
      html := output.String()
      if strings.Count(html, `class="toast toast-error" role="alert"`) != 1 || !strings.Contains(html, "Invalid &lt;request&gt;") {
        t.Fatal("Expected a single escaped error toast")
      }
      if !strings.Contains(html, `/public/assets/js/toast.js`) || strings.Contains(html, `data-passkey-error`) {
        t.Fatal("Expected shared toast handling instead of inline passkey errors")
      }
      if view == "settings" && (!strings.Contains(html, "Passkeys (unavailable)") || strings.Contains(html, `id="add-passkey"`)) {
        t.Fatal("Passkey management must remain unavailable when records cannot be read")
      }
    })
  }
}

func TestPasswordReminderKeepsWarning(t *testing.T) {
  tmpl, err := Create()
  if err != nil {
    t.Fatal(err)
  }
  var output bytes.Buffer
  if err := tmpl.ExecuteTemplate(&output, Path("verify_password"), map[string]interface{}{}); err != nil {
    t.Fatal(err)
  }
  html := output.String()
  if !strings.Contains(html, `class="password-reminder" role="alert"`) || strings.Contains(html, `data-passkey-error`) || !strings.Contains(html, `/public/assets/js/toast.js`) {
    t.Fatal("Expected persistent recovery warning and shared toast handling")
  }
}
