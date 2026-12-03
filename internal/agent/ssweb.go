package agent

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"html/template"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/mr-mish/linux-mdm/internal/protocol"
)

// The Self Service page: a small web page on 127.0.0.1 that the desktop
// launcher opens. The launcher gets a one-time link over the Self Service
// socket, which tells the agent who the user is; the link starts a
// session for that user.

const (
	ssCookie     = "mdm_self_service"
	ssTokenTTL   = 2 * time.Minute
	ssSessionTTL = 12 * time.Hour
)

type ssSession struct {
	user    string
	csrf    string
	expires time.Time
	notice  string
	run     *protocol.PolicyRun
}

type ssWeb struct {
	e        *Engine
	addr     string
	mu       sync.Mutex
	tokens   map[string]ssToken
	sessions map[string]*ssSession
}

type ssToken struct {
	user    string
	expires time.Time
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// selfServiceURL returns a one-time link to the Self Service page for
// user, starting the page's server on first use.
func (e *Engine) selfServiceURL(_ context.Context, who string) (string, error) {
	e.ss.mu.Lock()
	w := e.ss.web
	base := e.ss.ctx
	e.ss.mu.Unlock()
	if w == nil {
		if base == nil {
			return "", errors.New("Self Service is not running")
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return "", err
		}
		w = &ssWeb{e: e, addr: ln.Addr().String(), tokens: map[string]ssToken{}, sessions: map[string]*ssSession{}}
		srv := &http.Server{Handler: w, ReadHeaderTimeout: 10 * time.Second}
		go func() { _ = srv.Serve(ln) }()
		go func() {
			<-base.Done()
			_ = srv.Close()
		}()
		e.ss.mu.Lock()
		if e.ss.web != nil { // lost a race; use the first one
			_ = srv.Close()
			w = e.ss.web
		} else {
			e.ss.web = w
		}
		e.ss.mu.Unlock()
	}
	tok := randomHex(24)
	w.mu.Lock()
	now := time.Now()
	for k, t := range w.tokens {
		if now.After(t.expires) {
			delete(w.tokens, k)
		}
	}
	w.tokens[tok] = ssToken{user: who, expires: now.Add(ssTokenTTL)}
	w.mu.Unlock()
	return "http://" + w.addr + "/login?t=" + tok, nil
}

func (w *ssWeb) session(r *http.Request) *ssSession {
	c, err := r.Cookie(ssCookie)
	if err != nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.sessions[c.Value]
	if s == nil || time.Now().After(s.expires) {
		delete(w.sessions, c.Value)
		return nil
	}
	return s
}

func (w *ssWeb) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	// Only this exact origin: no DNS rebinding, no cross-site posts.
	if r.Host != w.addr {
		http.Error(rw, "wrong host", http.StatusForbidden)
		return
	}
	if o := r.Header.Get("Origin"); r.Method == http.MethodPost && o != "" && o != "http://"+w.addr {
		http.Error(rw, "cross-site request refused", http.StatusForbidden)
		return
	}
	rw.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
	rw.Header().Set("X-Frame-Options", "DENY")
	rw.Header().Set("Cache-Control", "no-store")
	switch {
	case r.URL.Path == "/login" && r.Method == http.MethodGet:
		w.login(rw, r)
		return
	case r.URL.Path == "/favicon.ico":
		http.NotFound(rw, r)
		return
	}
	s := w.session(r)
	if s == nil {
		rw.WriteHeader(http.StatusUnauthorized)
		_ = ssPage.Execute(rw, ssView{Expired: true})
		return
	}
	switch {
	case r.URL.Path == "/" && r.Method == http.MethodGet:
		w.render(rw, s)
	case (r.URL.Path == "/run" || r.URL.Path == "/profile") && r.Method == http.MethodPost:
		if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(s.csrf)) != 1 {
			http.Error(rw, "the page is out of date; reload it", http.StatusForbidden)
			return
		}
		name := r.PostFormValue("name")
		resp := w.e.selfService(r.Context(), SelfServiceRequest{Action: map[bool]string{true: SelfServiceRun, false: r.PostFormValue("action")}[r.URL.Path == "/run"], Name: name}, s.user)
		w.mu.Lock()
		s.run, s.notice = resp.Run, resp.Message
		if resp.Error != "" {
			s.notice = resp.Error
		}
		w.mu.Unlock()
		http.Redirect(rw, r, "/", http.StatusSeeOther)
	default:
		http.NotFound(rw, r)
	}
}

func (w *ssWeb) login(rw http.ResponseWriter, r *http.Request) {
	tok := r.URL.Query().Get("t")
	w.mu.Lock()
	t, ok := w.tokens[tok]
	delete(w.tokens, tok)
	var sid string
	if ok && time.Now().Before(t.expires) {
		sid = randomHex(24)
		w.sessions[sid] = &ssSession{user: t.user, csrf: randomHex(16), expires: time.Now().Add(ssSessionTTL)}
	}
	w.mu.Unlock()
	if sid == "" {
		rw.WriteHeader(http.StatusUnauthorized)
		_ = ssPage.Execute(rw, ssView{Expired: true})
		return
	}
	http.SetCookie(rw, &http.Cookie{Name: ssCookie, Value: sid, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: int(ssSessionTTL / time.Second)})
	http.Redirect(rw, r, "/", http.StatusSeeOther)
}

type ssItem struct {
	Name, Description, Button string
	Kind                      string // "policy" or "profile"
	ID                        string
	Installed                 bool
	Pending                   string
}

type ssGroup struct {
	Category string
	Items    []ssItem
}

type ssView struct {
	Expired  bool
	User     string
	Host     string
	CSRF     string
	Notice   string
	Run      *protocol.PolicyRun
	Groups   []ssGroup
	Waiting  bool
	Empty    bool
	Hostname string
}

func (w *ssWeb) render(rw http.ResponseWriter, s *ssSession) {
	pols, profs := w.e.SelfServiceItems()
	byCat := map[string][]ssItem{}
	v := ssView{User: s.user, CSRF: s.csrf}
	for _, p := range pols {
		byCat[p.Category] = append(byCat[p.Category], ssItem{Name: displayName(p.Name, p.Policy), Description: p.Description, Button: displayName(p.Button, "Run"), Kind: "policy", ID: p.Policy})
	}
	for _, p := range profs {
		it := ssItem{Name: displayName(p.Name, p.Profile), Description: p.Description, Button: displayName(p.Button, "Install"), Kind: "profile", ID: p.Profile, Installed: p.Installed, Pending: p.Pending}
		v.Waiting = v.Waiting || p.Pending != ""
		byCat[p.Category] = append(byCat[p.Category], it)
	}
	cats := make([]string, 0, len(byCat))
	for c := range byCat {
		cats = append(cats, c)
	}
	sort.Slice(cats, func(i, j int) bool { return cats[i] != "" && (cats[j] == "" || cats[i] < cats[j]) })
	for _, c := range cats {
		name := c
		if name == "" {
			name = "General"
		}
		v.Groups = append(v.Groups, ssGroup{Category: name, Items: byCat[c]})
	}
	v.Empty = len(v.Groups) == 0
	if f := w.e.Facts(); f != nil {
		v.Hostname, _ = f["device.hostname"].(string)
	}
	w.mu.Lock()
	v.Notice, v.Run = s.notice, s.run
	s.notice, s.run = "", nil
	w.mu.Unlock()
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = ssPage.Execute(rw, v)
}

var ssPage = template.Must(template.New("ss").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
{{if .Waiting}}<meta http-equiv="refresh" content="3">{{end}}
<title>Self Service</title>
<style>
:root { --bg: #f5f6f8; --card: #fff; --text: #1b1f24; --muted: #5d6673; --border: #dfe3e8; --accent: #2563eb; --ok: #15803d; --bad: #b91c1c; }
@media (prefers-color-scheme: dark) { :root { --bg: #15181c; --card: #1e2227; --text: #e8eaed; --muted: #9aa3ad; --border: #333a42; --accent: #60a5fa; --ok: #4ade80; --bad: #f87171; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text); font: 15px/1.5 system-ui, -apple-system, "Segoe UI", Ubuntu, Cantarell, sans-serif; }
main { max-width: 880px; margin: 0 auto; padding: 28px 16px 48px; }
header { display: flex; justify-content: space-between; align-items: baseline; gap: 12px; flex-wrap: wrap; margin-bottom: 20px; }
h1 { margin: 0; font-size: 24px; }
h2 { font-size: 13px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); margin: 26px 0 10px; }
.muted { color: var(--muted); }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(250px, 1fr)); gap: 12px; }
.card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; display: flex; flex-direction: column; gap: 8px; }
.card h3 { margin: 0; font-size: 16px; }
.card p { margin: 0; color: var(--muted); font-size: 14px; flex: 1; white-space: pre-line; }
.row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
button { font: inherit; border-radius: 7px; padding: 6px 14px; border: 1px solid var(--accent); background: var(--accent); color: #fff; cursor: pointer; }
button.secondary { background: transparent; color: var(--text); border-color: var(--border); }
.badge { font-size: 12px; padding: 2px 8px; border-radius: 99px; border: 1px solid var(--border); color: var(--muted); }
.badge.ok { color: var(--ok); border-color: currentColor; }
.notice { background: var(--card); border: 1px solid var(--border); border-left: 4px solid var(--accent); border-radius: 8px; padding: 10px 14px; margin-bottom: 14px; }
.notice.ok { border-left-color: var(--ok); } .notice.bad { border-left-color: var(--bad); }
pre { white-space: pre-wrap; word-break: break-word; font-size: 12.5px; max-height: 320px; overflow: auto; background: var(--bg); padding: 8px; border-radius: 6px; margin: 8px 0 0; }
form { margin: 0; }
</style></head><body><main>
{{if .Expired}}
<h1>Self Service</h1>
<p class="muted">This link has expired. Open Self Service again from the applications menu, or run <code>mdm-agent self-service open</code>.</p>
{{else}}
<header><h1>Self Service</h1><span class="muted">{{.User}}{{if .Hostname}} on {{.Hostname}}{{end}}</span></header>
{{with .Run}}<div class="notice {{if eq .Status "succeeded"}}ok{{else}}bad{{end}}" role="status"><strong>{{.Policy}}</strong> {{if eq .Status "succeeded"}}finished.{{else}}did not finish. Your IT team can see what went wrong.{{end}}
{{if .Output}}<details><summary>Details</summary><pre>{{.Output}}</pre></details>{{end}}</div>{{end}}
{{if .Notice}}<div class="notice" role="status">{{.Notice}}</div>{{end}}
{{if .Empty}}<p class="muted">Your IT team hasn't made anything available here yet.</p>{{end}}
{{$csrf := .CSRF}}
{{range .Groups}}<h2>{{.Category}}</h2><div class="grid">
{{range .Items}}<div class="card"><h3>{{.Name}}</h3>{{if .Description}}<p>{{.Description}}</p>{{else}}<p></p>{{end}}
<div class="row">
{{if eq .Kind "policy"}}<form method="post" action="/run"><input type="hidden" name="csrf" value="{{$csrf}}"><input type="hidden" name="name" value="{{.ID}}"><button>{{.Button}}</button></form>
{{else if eq .Pending "install"}}<span class="badge">Installing…</span>
{{else if eq .Pending "remove"}}<span class="badge">Removing…</span>
{{else if .Installed}}<span class="badge ok">Installed</span><form method="post" action="/profile"><input type="hidden" name="csrf" value="{{$csrf}}"><input type="hidden" name="name" value="{{.ID}}"><input type="hidden" name="action" value="remove"><button class="secondary">Remove</button></form>
{{else}}<form method="post" action="/profile"><input type="hidden" name="csrf" value="{{$csrf}}"><input type="hidden" name="name" value="{{.ID}}"><input type="hidden" name="action" value="install"><button>{{.Button}}</button></form>{{end}}
</div></div>{{end}}
</div>{{end}}
{{end}}
</main></body></html>`))
