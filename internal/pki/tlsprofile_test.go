package pki

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"
)

// handshake runs one TLS handshake between client and server and returns
// the server's view of the connection.
func handshake(t *testing.T, server, client *tls.Config) (tls.ConnectionState, error) {
	t.Helper()
	c, s := net.Pipe()
	defer c.Close()
	defer s.Close()
	done := make(chan tls.ConnectionState, 1)
	srvErr := make(chan error, 1)
	go func() {
		conn := tls.Server(s, server)
		err := conn.Handshake()
		srvErr <- err
		done <- conn.ConnectionState()
	}()
	cc := tls.Client(c, client)
	cc.SetDeadline(time.Now().Add(10 * time.Second))
	cerr := cc.Handshake()
	if cerr != nil {
		c.Close()
	}
	serr := <-srvErr
	st := <-done
	if cerr != nil {
		return st, cerr
	}
	return st, serr
}

func serverConfig(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	ca, err := NewCA("test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.IssueServerCert([]string{"mdm.test"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: ServerCurves, Certificates: []tls.Certificate{cert}}, ca.Pool()
}

func TestAgentGetsMLKEM1024(t *testing.T) {
	srv, pool := serverConfig(t)
	cfg := ClientTLS(pool)
	cfg.ServerName = "mdm.test"
	st, err := handshake(t, srv, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != tls.VersionTLS13 || st.CurveID != tls.SecP384r1MLKEM1024 || !PostQuantum(st.CurveID) {
		t.Fatalf("negotiated %s with %s", tls.VersionName(st.Version), st.CurveID)
	}
}

func TestAdminClientIsPostQuantum(t *testing.T) {
	srv, pool := serverConfig(t)
	cfg := AdminTLS(pool)
	cfg.ServerName = "mdm.test"
	st, err := handshake(t, srv, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !PostQuantum(st.CurveID) {
		t.Fatalf("admin connection used %s", st.CurveID)
	}
}

// Browsers without post-quantum key exchange can still reach the console.
func TestServerAcceptsClassicalBrowsers(t *testing.T) {
	srv, pool := serverConfig(t)
	st, err := handshake(t, srv, &tls.Config{RootCAs: pool, ServerName: "mdm.test", CurvePreferences: []tls.CurveID{tls.CurveP256}})
	if err != nil {
		t.Fatal(err)
	}
	if PostQuantum(st.CurveID) {
		t.Fatalf("got %s", st.CurveID)
	}
}

func TestServerRefusesTLS12(t *testing.T) {
	srv, pool := serverConfig(t)
	_, err := handshake(t, srv, &tls.Config{RootCAs: pool, ServerName: "mdm.test", MaxVersion: tls.VersionTLS12})
	if err == nil {
		t.Fatal("TLS 1.2 handshake succeeded")
	}
}

func TestKeyAlgorithm(t *testing.T) {
	ca, err := NewCA("test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got := KeyAlgorithm(ca.Cert); got != "ECDSA P-256" {
		t.Fatalf("KeyAlgorithm = %q", got)
	}
}
