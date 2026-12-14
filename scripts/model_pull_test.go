package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A fake ollama on PATH: `show --modelfile` prints the Modelfile of a published gemma4 tag (model, draft, projector),
// a plain `show` (does the server have the model?) exits with $SHOW_RC, `create` copies the Modelfile it is given,
// and every call is logged with the server it went to. A fake timeout runs its command (macOS has none).
const fakeOllama = `#!/bin/sh
echo "$OLLAMA_HOST $@" >> "$DIR/calls"
case "$1 $2" in
"show --modelfile") printf 'FROM /b/model\nDRAFT /b/draft\nFROM /b/projector\nTEMPLATE {{ .Prompt }}\nRENDERER gemma4\nPARAMETER draft_num_predict 3\nPARAMETER top_k 64\n' ;;
show*) exit "$SHOW_RC" ;;
create*) cp "$4" "$DIR/created" ;;
esac
`

const bundled = "http://ollama:11434"

func runPull(t *testing.T, env ...string) (calls, created string) {
	dir := t.TempDir()
	for name, body := range map[string]string{"ollama": fakeOllama, "timeout": "#!/bin/sh\nshift\nexec \"$@\"\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("sh", "model-pull.sh")
	cmd.Env = append(os.Environ(), append([]string{"PATH=" + dir + ":" + os.Getenv("PATH"), "DIR=" + dir, "OLLAMA_HOST=" + bundled}, env...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	c, _ := os.ReadFile(filepath.Join(dir, "calls"))
	m, _ := os.ReadFile(filepath.Join(dir, "created"))
	return string(c), string(m)
}

func TestModelPullPlainName(t *testing.T) {
	calls, created := runPull(t, "LLM_MODEL=gemma4:e4b-it-q4_K_M")
	if calls != bundled+" pull gemma4:e4b-it-q4_K_M\n" || created != "" {
		t.Errorf("calls %q, created %q", calls, created)
	}
}

func TestModelPullTextBuild(t *testing.T) {
	calls, created := runPull(t, "LLM_MODEL=gemma4:e4b-it-q4_K_M-text")
	b := bundled + " "
	if !strings.HasPrefix(calls, b+"pull gemma4:e4b-it-q4_K_M\n"+b+"show --modelfile gemma4:e4b-it-q4_K_M\n"+b+"create gemma4:e4b-it-q4_K_M-text -f ") {
		t.Errorf("calls %q", calls)
	}
	want := "FROM /b/model\nTEMPLATE {{ .Prompt }}\nRENDERER gemma4\nPARAMETER top_k 64\n"
	if created != want {
		t.Errorf("created Modelfile\n%s\nwant\n%s", created, want)
	}
}

// With a fallback set (compose), the bundled server gets only the model the workers will ask it for.
func TestModelPullFallback(t *testing.T) {
	const host = "http://host.docker.internal:11434"
	env := func(base, fallback, showRC string) []string {
		return []string{"LLM_BASE_URL=" + base + "/v1", "LLM_MODEL=m", "LLM_FALLBACK_URL=" + fallback + "/v1", "LLM_FALLBACK_MODEL=m-fb", "SHOW_RC=" + showRC}
	}
	for name, c := range map[string]struct {
		env  []string
		want string
	}{
		"host serves the model: nothing pulled": {env(host, bundled, "0"), host + " show m\n"},
		"host does not: the fallback model":     {env(host, bundled, "1"), host + " show m\n" + bundled + " pull m-fb\n"},
		"preferred is the bundled one: its own": {env(bundled, bundled, "1"), bundled + " pull m\n"},
		"neither is the bundled one: nothing":   {env(host, "http://elsewhere:1", "1"), ""},
	} {
		if calls, _ := runPull(t, c.env...); calls != c.want {
			t.Errorf("%s: calls %q, want %q", name, calls, c.want)
		}
	}
}
