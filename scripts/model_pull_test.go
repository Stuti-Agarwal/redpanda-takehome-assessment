package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A fake ollama on PATH: `show --modelfile` prints the Modelfile of a published gemma4 tag (model, draft, projector),
// `create` copies the Modelfile it is given, and every call is logged.
const fakeOllama = `#!/bin/sh
echo "$@" >> "$DIR/calls"
case "$1" in
show) printf 'FROM /b/model\nDRAFT /b/draft\nFROM /b/projector\nTEMPLATE {{ .Prompt }}\nRENDERER gemma4\nPARAMETER draft_num_predict 3\nPARAMETER top_k 64\n' ;;
create) cp "$4" "$DIR/created" ;;
esac
`

func runPull(t *testing.T, model string) (calls, created string) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ollama"), []byte(fakeOllama), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "model-pull.sh")
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "DIR="+dir, "LLM_MODEL="+model)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	c, _ := os.ReadFile(filepath.Join(dir, "calls"))
	m, _ := os.ReadFile(filepath.Join(dir, "created"))
	return string(c), string(m)
}

func TestModelPullPlainName(t *testing.T) {
	calls, created := runPull(t, "gemma4:e4b-it-q4_K_M")
	if calls != "pull gemma4:e4b-it-q4_K_M\n" || created != "" {
		t.Errorf("calls %q, created %q", calls, created)
	}
}

func TestModelPullTextBuild(t *testing.T) {
	calls, created := runPull(t, "gemma4:e4b-it-q4_K_M-text")
	if !strings.HasPrefix(calls, "pull gemma4:e4b-it-q4_K_M\nshow --modelfile gemma4:e4b-it-q4_K_M\ncreate gemma4:e4b-it-q4_K_M-text -f ") {
		t.Errorf("calls %q", calls)
	}
	want := "FROM /b/model\nTEMPLATE {{ .Prompt }}\nRENDERER gemma4\nPARAMETER top_k 64\n"
	if created != want {
		t.Errorf("created Modelfile\n%s\nwant\n%s", created, want)
	}
}
