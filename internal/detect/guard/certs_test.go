package guard

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Kytherion/KyGate/internal/detect/guard/guardpb"
)

// The files WriteCerts makes carry a real mutual TLS call: the Guard with its
// certificate and the CA as client CA, the gateway with KYGATE_GUARD_TLS_*.
func TestWriteCertsMutualTLS(t *testing.T) {
	dir := t.TempDir()
	until, err := WriteCerts(dir, []string{"guard1", "127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Until(until); d < 50*time.Minute || d > time.Hour {
		t.Fatalf("valid until %v", until)
	}
	server, err := tls.LoadX509KeyPair(filepath.Join(dir, ServerCertFile), filepath.Join(dir, ServerKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	caPEM, _ := os.ReadFile(filepath.Join(dir, CAFile))
	ca := x509.NewCertPool()
	if !ca.AppendCertsFromPEM(caPEM) {
		t.Fatal("ca.crt holds no certificate")
	}
	g := &counting{}
	addr, _ := serveMTLS(t, "127.0.0.1:0", ca, server, g)

	t.Setenv("KYGATE_GUARD_TLS_CA", filepath.Join(dir, CAFile))
	t.Setenv("KYGATE_GUARD_TLS_CERT", filepath.Join(dir, GatewayCertFile))
	t.Setenv("KYGATE_GUARD_TLS_KEY", filepath.Join(dir, GatewayKeyFile))
	t.Setenv("KYGATE_GUARD_TLS_SERVER_NAME", "guard1")
	c, err := Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := c.api.Info(ctx, &guardpb.InfoRequest{}); err != nil || g.n.Load() != 1 {
		t.Fatalf("%v %d", err, g.n.Load())
	}
	// The Guard's certificate names what it was made for, nothing else.
	t.Setenv("KYGATE_GUARD_TLS_SERVER_NAME", "guard2")
	other, _ := Dial(addr)
	defer other.Close()
	if _, err := other.api.Info(ctx, &guardpb.InfoRequest{}); err == nil {
		t.Fatal("a name the certificate does not hold is refused")
	}
	if runtime.GOOS != "windows" {
		for _, f := range []string{ServerKeyFile, GatewayKeyFile} {
			if st, _ := os.Stat(filepath.Join(dir, f)); st.Mode().Perm() != 0o600 {
				t.Fatalf("%s: %v", f, st.Mode())
			}
		}
	}
}

// A Guard on another machine needs TLS, or the operator's word that the
// network is trusted: the gateway sends it the text before masking.
func TestCheckLink(t *testing.T) {
	for target, local := range map[string]bool{
		"127.0.0.1:4002": true, "localhost:4002": true, "LOCALHOST:4002": true, "[::1]:4002": true, "127.0.0.2:4002": true,
		"dns:///localhost:4002": true, "dns://8.8.8.8/127.0.0.1:4002": true, "dns:localhost:4002": true, "passthrough:///127.0.0.1:4002": true,
		"unix:///run/guard.sock": true, "unix:guard.sock": true, "localhost": true,
		"guard:4002": false, "guard1:4002": false, "10.0.0.5:4002": false, "0.0.0.0:4002": true, "[::]:4002": true, ":4002": true, "[2001:db8::1]:4002": false,
		"dns:///guard.kygate.svc:4002": false, "xds:///guard": false, "localhost.evil.example:4002": false, "": false,
	} {
		if Local(target) != local {
			t.Errorf("Local(%q) = %v", target, !local)
		}
	}
	t.Setenv("KYGATE_GUARD_TLS_CA", "")
	if err := CheckLink("127.0.0.1:4002", false); err != nil {
		t.Fatal(err)
	}
	err := CheckLink("guard:4002", false)
	if err == nil || !strings.Contains(err.Error(), "--guard-plaintext") || !strings.Contains(err.Error(), "kygate guard certs") {
		t.Fatalf("%v", err)
	}
	if err := CheckLink("guard:4002", true); err != nil {
		t.Fatalf("the operator allowed it: %v", err)
	}
	t.Setenv("KYGATE_GUARD_TLS_CA", filepath.Join(t.TempDir(), "ca.crt"))
	if err := CheckLink("guard:4002", false); err != nil {
		t.Fatalf("TLS: %v", err)
	}
}
