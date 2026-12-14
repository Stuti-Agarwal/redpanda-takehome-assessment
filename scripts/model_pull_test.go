package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// A fake ollama on PATH: `show --modelfile` prints the Modelfile of a published gemma4 tag (model, draft, projector),
// a plain `show NAME` (is the model here?) succeeds when NAME is in $HAVE, `create` copies the Modelfile it is given,
// and every call is logged with the server it went to.
const fakeOllama = `#!/bin/sh
echo "$OLLAMA_HOST $@" >> "$DIR/calls"
case "$1 $2" in
"show --modelfile") printf 'FROM /b/model\nDRAFT /b/draft\nFROM /b/projector\nTEMPLATE {{ .Prompt }}\nRENDERER gemma4\nPARAMETER draft_num_predict 3\nPARAMETER top_k 64\n' ;;
show*) case " $HAVE " in *" $2 "*) exit 0 ;; esac; exit 1 ;;
create*) cp "$4" "$DIR/created" ;;
esac
`

const bundled = "http://ollama:11434"

func runPull(t *testing.T, env ...string) (calls, created string) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ollama"), []byte(fakeOllama), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "model-pull.sh")
	cmd.Env = append(os.Environ(), append([]string{"PATH=" + dir + ":" + os.Getenv("PATH"), "DIR=" + dir, "OLLAMA_HOST=" + bundled, "HAVE="}, env...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	c, _ := os.ReadFile(filepath.Join(dir, "calls"))
	m, _ := os.ReadFile(filepath.Join(dir, "created"))
	return string(c), string(m)
}

func TestModelPullPlainName(t *testing.T) {
	b := bundled + " "
	for name, c := range map[string]struct{ have, want string }{
		"absent: pulled":               {"", b + "show m\n" + b + "pull m\n"},
		"present: no registry contact": {"m", b + "show m\n"},
	} {
		if calls, created := runPull(t, "LLM_MODEL=m", "HAVE="+c.have); calls != c.want || created != "" {
			t.Errorf("%s: calls %q, created %q, want calls %q", name, calls, created, c.want)
		}
	}
}

func TestModelPullTextBuild(t *testing.T) {
	b := bundled + " "
	build := b + "show --modelfile m\n" + b + "create m-text -f /tmp/uc1-text.Modelfile\n"
	for name, c := range map[string]struct{ have, want string }{
		"nothing here: pull, then build": {"", b + "show m-text\n" + b + "show m\n" + b + "pull m\n" + build},
		"source here: build, no pull":    {"m", b + "show m-text\n" + b + "show m\n" + build},
		"already built: nothing":         {"m-text", b + "show m-text\n"},
	} {
		calls, created := runPull(t, "LLM_MODEL=m-text", "HAVE="+c.have)
		if calls != c.want {
			t.Errorf("%s: calls %q, want %q", name, calls, c.want)
		}
		if want := "FROM /b/model\nTEMPLATE {{ .Prompt }}\nRENDERER gemma4\nPARAMETER top_k 64\n"; c.have != "m-text" && created != want {
			t.Errorf("%s: created Modelfile\n%s\nwant\n%s", name, created, want)
		}
	}
}

// With a fallback set (the host opt-in), the bundled server always holds the fallback model: the worker switches to it
// without checking, and the preferred server can go away between model-pull and a worker's start. The preferred
// server is never asked, so a hosted one that needs an API key changes nothing. With no fallback, the bundled
// server gets a model only when it is LLM_BASE_URL (the compose default).
func TestModelPullFallback(t *testing.T) {
	const host = "http://host.docker.internal:11434"
	env := func(base, fallback string) []string {
		return []string{"LLM_BASE_URL=" + base + "/v1", "LLM_MODEL=m", "LLM_FALLBACK_URL=" + fallback + "/v1", "LLM_FALLBACK_MODEL=m-fb"}
	}
	b := bundled + " "
	for name, c := range map[string]struct {
		env  []string
		want string
	}{
		"preferred is another server: the fallback model":        {env(host, bundled), b + "show m-fb\n" + b + "pull m-fb\n"},
		"preferred serves the model: the fallback still":         {append(env(host, bundled), "HAVE=m"), b + "show m-fb\n" + b + "pull m-fb\n"},
		"preferred is the bundled one: its own":                  {env(bundled, bundled), b + "show m\n" + b + "pull m\n"},
		"neither is the bundled one: nothing":                    {env(host, "http://elsewhere:1"), ""},
		"preferred is another server, no fallback: nothing":      {[]string{"LLM_BASE_URL=" + host + "/v1", "LLM_MODEL=m"}, ""},
		"the compose default, bundled with no fallback: its own": {[]string{"LLM_BASE_URL=" + bundled + "/v1", "LLM_MODEL=m"}, b + "show m\n" + b + "pull m\n"},
	} {
		if calls, _ := runPull(t, c.env...); calls != c.want {
			t.Errorf("%s: calls %q, want %q", name, calls, c.want)
		}
	}
}
