package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"0.4.0", "0.4.0", 0},
		{"0.4.0", "0.10.0", -1},
		{"1.0.0", "0.9.9", 1},
		{"0.4.0-2", "0.4.0-1", 1},
		{"0.4", "0.4.1", -1},
	} {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestDownloads(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{
		"mdm-agent_0.4.0_amd64.deb", "mdm-agent_0.10.0_amd64.deb", "mdm-agent_0.9.0_arm64.deb",
		"mdm-agent-0.4.0-1.x86_64.rpm", "mdm-agent-0.4.0-2.x86_64.rpm", "mdm-agent-0.5.0-1.aarch64.rpm", "notes.txt",
	} {
		os.WriteFile(filepath.Join(dir, n), []byte(n), 0o644)
	}
	s := &Server{cfg: Config{DownloadsDir: dir}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /downloads/{name}", s.handleDownload)
	get := func(path string) (int, string) {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		return rec.Code, rec.Body.String()
	}
	for path, want := range map[string]string{
		"/downloads/latest?format=deb&arch=amd64":   "mdm-agent_0.10.0_amd64.deb",
		"/downloads/latest?format=deb&arch=arm64":   "mdm-agent_0.9.0_arm64.deb",
		"/downloads/latest?format=rpm&arch=x86_64":  "mdm-agent-0.4.0-2.x86_64.rpm",
		"/downloads/latest?format=rpm&arch=aarch64": "mdm-agent-0.5.0-1.aarch64.rpm",
		"/downloads/mdm-agent_0.4.0_amd64.deb":      "mdm-agent_0.4.0_amd64.deb",
	} {
		if code, body := get(path); code != 200 || body != want {
			t.Errorf("%s: %d %q, want %q", path, code, body, want)
		}
	}
	for _, path := range []string{
		"/downloads/latest?format=deb&arch=armhf",
		"/downloads/..%2fetc%2fpasswd",
		"/downloads/.hidden",
		"/downloads/missing.deb",
	} {
		if code, _ := get(path); code != 404 {
			t.Errorf("%s: %d, want 404", path, code)
		}
	}
}
