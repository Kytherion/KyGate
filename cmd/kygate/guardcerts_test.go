package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kytherion/KyGate/internal/detect/guard"
)

// 'kygate guard certs' runs at every start of the Team Compose file: it keeps
// the certificates already there, and --force makes new ones.
func TestGuardCertsKeepsWhatIsThere(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tls")
	if err := guardCmd([]string{"certs", "--out", dir, "--host", "guard1, guard2"}); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(filepath.Join(dir, guard.CAFile))
	if err := guardCmd([]string{"certs", "--out", dir, "--host", "guard1,guard2"}); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(filepath.Join(dir, guard.CAFile)); !bytes.Equal(first, again) {
		t.Fatal("a second run without --force replaced the certificates")
	}
	if err := guardCmd([]string{"certs", "--out", dir, "--host", "guard1", "--force"}); err != nil {
		t.Fatal(err)
	}
	if forced, _ := os.ReadFile(filepath.Join(dir, guard.CAFile)); bytes.Equal(first, forced) {
		t.Fatal("--force makes new certificates")
	}
	for _, args := range [][]string{{}, {"keys"}, {"certs"}, {"certs", "--out", dir, "--host", " , ", "--force"}, {"certs", "--out", dir, "--days", "0", "--force"}} {
		if guardCmd(args) == nil {
			t.Fatalf("%v: refused", args)
		}
	}
}
