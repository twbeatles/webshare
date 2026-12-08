package upload

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// GAP-02: malformed hash declarations are rejected, well-formed ones pass.
func TestParseChunkHashes(t *testing.T) {
	if got, err := ParseChunkHashes(nil, 2); err != nil || got != nil {
		t.Fatalf("nil = %v, %v; want nil, nil", got, err)
	}
	good := []any{sha256Hex([]byte("a")), sha256Hex([]byte("b"))}
	got, err := ParseChunkHashes(good, 2)
	if err != nil || len(got) != 2 {
		t.Fatalf("valid = %v, %v; want 2 hashes, nil", got, err)
	}
	for _, bad := range []any{
		"not-a-hash",
		[]any{sha256Hex([]byte("a"))}, // length mismatch
		"nope",
		42,
	} {
		if _, err := ParseChunkHashes(bad, 2); err == nil {
			t.Fatalf("invalid input %v accepted", bad)
		}
	}
	if _, err := ParseChunkHashes([]any{sha256Hex([]byte("a"))}, 0); err == nil {
		t.Fatal("hashes for empty upload accepted")
	}
}

// GAP-02: file content verification round-trips.
func TestVerifyChunkFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "chunk")
	data := []byte("chunk-bytes")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if !VerifyChunkFile(path, sha256Hex(data)) {
		t.Fatal("valid chunk rejected")
	}
	if VerifyChunkFile(path, sha256Hex([]byte("other"))) {
		t.Fatal("tampered chunk accepted")
	}
	if VerifyChunkFile(filepath.Join(dir, "missing"), sha256Hex(data)) {
		t.Fatal("missing chunk accepted")
	}
}
