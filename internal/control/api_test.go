package control

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAPI(t *testing.T) {
	m, _, _ := newManager(t)
	srv := httptest.NewServer((&API{M: m, Token: "operator-token-0123456789abcdef"}).Handler())
	defer srv.Close()
	do := func(method, path, token, body string) (int, map[string]any) {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	const tok = "operator-token-0123456789abcdef"

	if code, _ := do("GET", "/v1/tenants", "", ""); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := do("GET", "/v1/tenants", "wrong", ""); code != 401 {
		t.Fatalf("wrong token: %d", code)
	}
	if code, out := do("POST", "/v1/tenants", tok, `{"slug":"Bad Slug"}`); code != 400 || !strings.Contains(out["error"].(string), "lowercase") {
		t.Fatalf("bad slug: %d %v", code, out)
	}
	code, out := do("POST", "/v1/tenants", tok, `{"slug":"acme","name":"Acme"}`)
	if code != 202 || out["status"] != StatusProvisioning {
		t.Fatalf("create: %d %v", code, out)
	}
	if _, ok := out["sealed"]; ok {
		t.Fatal("sealed secrets in the API")
	}
	m.Wait()
	code, out = do("GET", "/v1/tenants/acme", tok, "")
	if code != 200 || out["status"] != StatusReady || out["url"] != "https://203.0.113.1:8443" {
		t.Fatalf("get: %d %v", code, out)
	}
	if code, out = do("GET", "/v1/tenants/acme/credentials", tok, ""); code != 200 || len(out["admin_token"].(string)) != 64 {
		t.Fatalf("credentials: %d %v", code, out)
	}
	if code, _ = do("GET", "/v1/tenants/nope", tok, ""); code != 404 {
		t.Fatalf("unknown: %d", code)
	}
	if code, _ = do("DELETE", "/v1/tenants/acme", tok, ""); code != 400 {
		t.Fatalf("delete without confirm: %d", code)
	}
	if code, _ = do("DELETE", "/v1/tenants/acme?confirm=acme", tok, ""); code != 202 {
		t.Fatalf("delete: %d", code)
	}
	m.Wait()
	resp, _ := http.Get(srv.URL + "/")
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("console: %d", resp.StatusCode)
	}
}
