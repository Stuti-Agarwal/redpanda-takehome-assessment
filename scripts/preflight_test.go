package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
)

// A fake docker on PATH answers `docker info` with $MEM bytes, or fails as docker does with no daemon.
func TestPreflightRefusesAVMBelowTheCaps(t *testing.T) {
	const need = 10588 << 20 // the caps' sum in bytes, as preflight.sh computes it
	for name, c := range map[string]struct {
		mem   string
		fails bool
	}{
		"exactly the caps": {strconv.Itoa(need), false},
		"one byte short":   {strconv.Itoa(need - 1), true},
		"no daemon":        {"", true},
	} {
		dir := t.TempDir()
		fake := "#!/bin/sh\n[ -n \"$MEM\" ] || { echo 'Cannot connect to the Docker daemon' >&2; exit 1; }\necho \"$MEM\"\n"
		if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(fake), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "preflight.sh")
		cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "MEM="+c.mem)
		out, err := cmd.CombinedOutput()
		if failed := err != nil; failed != c.fails {
			t.Errorf("%s: failed = %v, want %v:\n%s", name, failed, c.fails, out)
		}
	}
}
