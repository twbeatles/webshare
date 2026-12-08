package main

import (
	"os"
	"path/filepath"
	"testing"

	"webshare-core/internal/config"
)

// GAP-01: use_https+Go serves TLS when a certificate pair is provided,
// and is refused (never plain HTTP with Secure cookies) when it is not.
func TestRequireTLSForHTTPS(t *testing.T) {
	plain := config.Defaults()
	plain.UseHTTPS = false
	if err := requireTLSForHTTPS(plain, commonFlags{}); err != nil {
		t.Fatalf("plain HTTP config rejected: %v", err)
	}
	dir := t.TempDir()
	cert := filepath.Join(dir, "tls_cert.pem")
	key := filepath.Join(dir, "tls_key.pem")
	if err := os.WriteFile(cert, []byte("cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	secure := config.Defaults()
	secure.UseHTTPS = true
	if err := requireTLSForHTTPS(secure, commonFlags{tlsCert: cert, tlsKey: key}); err != nil {
		t.Fatalf("use_https with pair rejected: %v", err)
	}
	if err := requireTLSForHTTPS(secure, commonFlags{}); err == nil {
		t.Fatal("use_https=true without pair accepted, want refusal")
	}
	if err := requireTLSForHTTPS(secure, commonFlags{tlsCert: cert}); err == nil {
		t.Fatal("use_https=true with cert only accepted, want refusal")
	}
}

// ISSUE-001: CLI flags must override the config display_host/port so the
// launcher-passed bind address (LAN/0.0.0.0) takes effect.
func TestParseFlagsHostPortOverride(t *testing.T) {
	f := parseFlags([]string{"--host", "0.0.0.0", "--port", "5001"})
	if f.host != "0.0.0.0" {
		t.Fatalf("host = %q, want 0.0.0.0", f.host)
	}
	if f.port != 5001 {
		t.Fatalf("port = %d, want 5001", f.port)
	}
	f = parseFlags(nil)
	if f.host != "" || f.port != 0 {
		t.Fatalf("defaults = %+v, want empty override", f)
	}
}
