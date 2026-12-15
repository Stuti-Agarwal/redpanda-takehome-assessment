package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Three PRs on a local origin: #1 and #2 change the same line of f.txt, #3 changes g.txt.
// The merged view must merge #1 and #3, name #2 with #1 and f.txt, fail before the tests, and leave no worktree behind.
func TestMergedViewNamesTheConflictingPair(t *testing.T) {
	// No global or system git config and no guessed identity, so the script's merges work only through its own -c identity.
	env := append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=user.useConfigOnly", "GIT_CONFIG_VALUE_0=true")
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@invalid"}, args...)...)
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write := func(path, s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	origin, work, repo, bin := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	git(origin, "init", "-q", "--bare")
	git(work, "init", "-q", "-b", "feature/merge-reach-confidence")
	write(filepath.Join(work, "f.txt"), "base\n")
	write(filepath.Join(work, "g.txt"), "base\n")
	git(work, "add", ".")
	git(work, "commit", "-q", "-m", "base")
	git(work, "push", "-q", origin, "HEAD:refs/heads/feature/merge-reach-confidence")
	for _, pr := range []struct{ n, file, text string }{{"1", "f.txt", "one\n"}, {"2", "f.txt", "two\n"}, {"3", "g.txt", "three\n"}} {
		git(work, "checkout", "-q", "--detach", "feature/merge-reach-confidence")
		write(filepath.Join(work, pr.file), pr.text)
		git(work, "commit", "-q", "-am", "pr "+pr.n)
		git(work, "push", "-q", origin, "HEAD:refs/pull/"+pr.n+"/head")
	}

	git(repo, "clone", "-q", origin, ".")
	script, err := os.ReadFile("merged-view.sh")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(repo, "scripts", "merged-view.sh"), string(script))
	write(filepath.Join(bin, "gh"), "#!/bin/sh\nprintf '1 pr-one\\n2 pr-two\\n3 pr-three\\n'\n")

	cmd := exec.Command("sh", filepath.Join(repo, "scripts", "merged-view.sh"))
	cmd.Env = append(env, "PATH="+bin+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("merged view passed with a conflict:\n%s", out)
	}
	for _, want := range []string{"merged #1 pr-one\n", "CONFLICT #2 pr-two with #1:\n  f.txt\n", "merged #3 pr-three\n", "merged view failed"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	list := exec.Command("git", "-C", repo, "worktree", "list")
	list.Env = env
	if wt, _ := list.Output(); strings.Count(string(wt), "\n") != 1 {
		t.Errorf("worktree left behind:\n%s", wt)
	}
}
