package agent

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

func TestSelfServiceSocketAndPage(t *testing.T) {
	e := policyEngine(t, sys.NewFake(t),
		protocol.PolicyDeclaration{Name: "fix-printing", Frequency: protocol.FrequencyOncePerComputer,
			SelfService: &protocol.SelfService{Name: "Fix printing", Description: "Restarts the print service.", Button: "Fix"},
			Files:       &protocol.PolicyFiles{Command: "echo printing fixed for $USER"}},
		protocol.PolicyDeclaration{Name: "hidden", Triggers: []string{protocol.TriggerCheckIn}, Frequency: protocol.FrequencyOngoing, Files: &protocol.PolicyFiles{Command: "true"}},
	)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sock := filepath.Join(t.TempDir(), "ss.sock")
	go e.ServeSelfService(ctx, sock)
	time.Sleep(100 * time.Millisecond)
	me, _ := user.Current()

	resp, err := SendSelfService(ctx, sock, SelfServiceRequest{Action: SelfServiceList})
	if err != nil || len(resp.Policies) != 1 || resp.Policies[0].Policy != "fix-printing" || resp.Policies[0].Name != "Fix printing" {
		t.Fatalf("list: %+v %v", resp, err)
	}
	// Runs as often as the user asks, recorded as their run.
	for i := 0; i < 2; i++ {
		resp, err = SendSelfService(ctx, sock, SelfServiceRequest{Action: SelfServiceRun, Name: "fix-printing"})
		if err != nil || resp.Run.Status != protocol.RunSucceeded || resp.Run.User != me.Username || !strings.Contains(resp.Run.Output, "printing fixed") {
			t.Fatalf("run %d: %+v %v", i, resp, err)
		}
	}
	if _, err := SendSelfService(ctx, sock, SelfServiceRequest{Action: SelfServiceRun, Name: "hidden"}); err == nil {
		t.Fatal("ran a policy that isn't offered")
	}

	// The page: a one-time link starts a session.
	resp, err = SendSelfService(ctx, sock, SelfServiceRequest{Action: SelfServiceOpen})
	if err != nil || !strings.HasPrefix(resp.URL, "http://127.0.0.1:") {
		t.Fatalf("open: %+v %v", resp, err)
	}
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	get := func(u string) (int, string) {
		r, err := c.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r.StatusCode, string(b)
	}
	code, page := get(resp.URL)
	if code != 200 || !strings.Contains(page, "Fix printing") || !strings.Contains(page, ">Fix</button>") || strings.Contains(page, `value="hidden"`) {
		t.Fatalf("page %d:\n%s", code, page)
	}
	base, _ := url.Parse(resp.URL)
	root := "http://" + base.Host
	// The link works once.
	if code, _ := (&http.Client{}).Get(resp.URL); code.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reused link: %d", code.StatusCode)
	}
	// Posts need the page's token.
	r, _ := c.PostForm(root+"/run", url.Values{"name": {"fix-printing"}})
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("post without token: %d", r.StatusCode)
	}
	csrf := regexp.MustCompile(`name="csrf" value="([0-9a-f]+)"`).FindStringSubmatch(page)[1]
	r, err = c.PostForm(root+"/run", url.Values{"name": {"fix-printing"}, "csrf": {csrf}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != 200 || !strings.Contains(string(b), "fix-printing</strong> finished") || !strings.Contains(string(b), "printing fixed") {
		t.Fatalf("after run %d:\n%s", r.StatusCode, b)
	}
	// Another origin or host name is refused.
	req, _ := http.NewRequest("POST", root+"/run", strings.NewReader("name=fix-printing&csrf="+csrf))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://evil.example")
	if r, _ := c.Do(req); r.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site post: %d", r.StatusCode)
	}
	req, _ = http.NewRequest("GET", root+"/", nil)
	req.Host = "localhost"
	if r, _ := c.Do(req); r.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong host: %d", r.StatusCode)
	}
	if code, _ := (&http.Client{}).Get(root + "/"); code.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no session: %d", code.StatusCode)
	}
}
