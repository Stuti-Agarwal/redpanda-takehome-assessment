package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A fake ollama on PATH: `show --modelfile` prints the Modelfile of a published gemma4 tag (model, draft, projector),
// a plain `show NAME` (is the model here?) succeeds when NAME is in $HAVE, `create` copies the Modelfile it is given,
// `pull NAME` fails as the registry does for an unknown tag when NAME is in $BAD, and every call is logged with the
// server it went to.
const fakeOllama = `#!/bin/sh
echo "$OLLAMA_HOST $@" >> "$DIR/calls"
case "$1 $2" in
"show --modelfile") printf 'FROM /b/model\nDRAFT /b/draft\nFROM /b/projector\nTEMPLATE {{ .Prompt }}\nRENDERER gemma4\nPARAMETER draft_num_predict 3\nPARAMETER top_k 64\n' ;;
show*) case " $HAVE " in *" $2 "*) exit 0 ;; esac; exit 1 ;;
pull*) case " $BAD " in *" $2 "*) echo "Error: pull model manifest: file does not exist" >&2; exit 1 ;; esac ;;
create*) cp "$4" "$DIR/created" ;;
esac
`

const bundled = "http://ollama:11434"

// pullScript runs model-pull.sh against the fake ollama and returns its output, the fake's folder and its error.
func pullScript(t *testing.T, env ...string) (string, string, error) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ollama"), []byte(fakeOllama), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "model-pull.sh")
	cmd.Env = append(os.Environ(), append([]string{"PATH=" + dir + ":" + os.Getenv("PATH"), "DIR=" + dir, "OLLAMA_HOST=" + bundled, "HAVE=", "BAD="}, env...)...)
	out, err := cmd.CombinedOutput()
	return string(out), dir, err
}

func runPull(t *testing.T, env ...string) (calls, created string) {
	out, dir, err := pullScript(t, env...)
	if err != nil {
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

// A failed pull names the setting and the value it came from, so a typo there is obvious; Ollama's own error names
// only the tag.
func TestModelPullFailureNamesTheSetting(t *testing.T) {
	const host = "http://host.docker.internal:11434"
	for name, c := range map[string]struct {
		env  []string
		want string
	}{
		"plain name":    {[]string{"LLM_MODEL=typo", "BAD=typo"}, "could not pull typo for LLM_MODEL=typo: check LLM_MODEL"},
		"text build":    {[]string{"LLM_MODEL=typo-text", "BAD=typo"}, "could not pull typo for LLM_MODEL=typo-text: check LLM_MODEL"},
		"fallback name": {[]string{"LLM_BASE_URL=" + host + "/v1", "LLM_MODEL=m", "LLM_FALLBACK_URL=" + bundled + "/v1", "LLM_FALLBACK_MODEL=typo", "BAD=typo"}, "could not pull typo for LLM_FALLBACK_MODEL=typo: check LLM_FALLBACK_MODEL"},
		"verify name":   {[]string{"LLM_MODEL=m", "VERIFY_MODEL=typo", "BAD=typo"}, "could not pull typo for VERIFY_MODEL=typo: check VERIFY_MODEL"},
	} {
		out, dir, err := pullScript(t, c.env...)
		if err == nil || !strings.Contains(out, c.want) || !strings.Contains(out, "file does not exist") {
			t.Errorf("%s: err %v, output %q, want it to contain %q and Ollama's error", name, err, out, c.want)
		}
		if _, statErr := os.Stat(filepath.Join(dir, "created")); statErr == nil {
			t.Errorf("%s: built a model after a failed pull", name)
		}
	}
}

// VERIFY_MODEL is stocked here when the verifier can run here: VERIFY_BASE_URL is this server, or it is empty (the
// endpoint the worker chose) and a main model is stocked here. Unset, nothing more is pulled.
func TestModelPullVerify(t *testing.T) {
	const host = "http://host.docker.internal:11434"
	b := bundled + " "
	main, verify := b+"show m\n"+b+"pull m\n", b+"show v\n"+b+"pull v\n"
	for name, c := range map[string]struct {
		env  []string
		want string
	}{
		"unset: the main model only":                       {[]string{"LLM_MODEL=m"}, main},
		"no URL, main model here: both":                    {[]string{"LLM_MODEL=m", "VERIFY_MODEL=v"}, main + verify},
		"no URL, fallback here: both":                      {[]string{"LLM_BASE_URL=" + host + "/v1", "LLM_MODEL=x", "LLM_FALLBACK_URL=" + bundled + "/v1", "LLM_FALLBACK_MODEL=m", "VERIFY_MODEL=v"}, main + verify},
		"no URL, no main model here: nothing":              {[]string{"LLM_BASE_URL=" + host + "/v1", "LLM_MODEL=m", "VERIFY_MODEL=v"}, ""},
		"URL is this server, main model elsewhere: verify": {[]string{"LLM_BASE_URL=" + host + "/v1", "LLM_MODEL=m", "VERIFY_MODEL=v", "VERIFY_BASE_URL=" + bundled + "/v1"}, verify},
		"URL is another server: the main model only":       {[]string{"LLM_MODEL=m", "VERIFY_MODEL=v", "VERIFY_BASE_URL=" + host + "/v1"}, main},
		"same model, already here":                         {[]string{"LLM_MODEL=m", "VERIFY_MODEL=m", "HAVE=m"}, b + "show m\n" + b + "show m\n"},
	} {
		if calls, _ := runPull(t, c.env...); calls != c.want {
			t.Errorf("%s: calls %q, want %q", name, calls, c.want)
		}
	}
}
