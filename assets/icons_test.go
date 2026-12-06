package assets

import (
	"encoding/json"
	"image/png"
	"mime"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHomeScreenAssets(t *testing.T) {
	server := http.StripPrefix("/public/assets", http.FileServer(http.FS(Files)))
	get := func(path, contentType string) *httptest.ResponseRecorder {
		t.Helper()
		res := httptest.NewRecorder()
		server.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/public/assets/"+path, nil))
		if res.Code != http.StatusOK {
			t.Fatalf("%s: status %d", path, res.Code)
		}
		mediaType, _, err := mime.ParseMediaType(res.Header().Get("Content-Type"))
		if err != nil || mediaType != contentType {
			t.Fatalf("%s: unexpected content type %q", path, res.Header().Get("Content-Type"))
		}
		return res
	}
	checkIcon := func(path string, size int) {
		t.Helper()
		img, err := png.Decode(get(path, "image/png").Body)
		if err != nil {
			t.Fatal(err)
		}
		if img.Bounds().Dx() != size || img.Bounds().Dy() != size {
			t.Fatalf("%s: unexpected dimensions %v", path, img.Bounds())
		}
		for y := 0; y < size; y++ {
			for x := 0; x < size; x++ {
				_, _, _, alpha := img.At(x, y).RGBA()
				if alpha != 0xffff {
					t.Fatalf("%s: icon must have an opaque background", path)
				}
			}
		}
	}
	checkIcon("img/apple-touch-icon.png", 180)
	var manifest struct {
		Name     string `json:"name"`
		StartURL string `json:"start_url"`
		Scope    string `json:"scope"`
		Display  string `json:"display"`
		Icons    []struct {
			Src, Sizes, Type, Purpose string
		} `json:"icons"`
	}
	if err := json.Unmarshal(get("manifest.json", "application/json").Body.Bytes(), &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Name != "Secrets" || manifest.StartURL != "/" || manifest.Scope != "/" || manifest.Display != "browser" {
		t.Fatalf("Unexpected manifest configuration: %+v", manifest)
	}
	expected := map[string]struct {
		size           int
		sizes, purpose string
	}{
		"img/icon-192.png":          {192, "192x192", "any"},
		"img/icon-512.png":          {512, "512x512", "any"},
		"img/icon-maskable-512.png": {512, "512x512", "maskable"},
	}
	for _, icon := range manifest.Icons {
		want, ok := expected[icon.Src]
		if !ok || icon.Sizes != want.sizes || icon.Type != "image/png" || icon.Purpose != want.purpose {
			t.Fatalf("Unexpected manifest icon: %+v", icon)
		}
		checkIcon(icon.Src, want.size)
		delete(expected, icon.Src)
	}
	if len(expected) != 0 {
		t.Fatalf("Missing manifest icons: %v", expected)
	}
}
