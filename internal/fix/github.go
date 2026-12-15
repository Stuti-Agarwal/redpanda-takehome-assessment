// OpenPR: opt-in, called only when GITHUB_TOKEN and FIX_REPO are both set.
// One PR per CVE per repository on branch cve-fix/<cve_id>, checked before creating so re-triage cannot open duplicates.
// Uses a fine-grained token scoped to the repositories FIX_REPO names.

package fix

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"regexp"
	"strings"

	"cvetriage/internal/cve"
)

// GitHub holds what OpenPR needs. The token should be a fine-grained
// personal access token limited to the repositories in Repo, with "Contents: read and write"
// and "Pull requests: read and write" and nothing else: the worker then
// cannot touch any other repository, settings, secrets or workflows.
type GitHub struct {
	API string // "https://api.github.com"; tests point it at a local server
	// "owner/name" sends every fix there. "scanned=owner/name,..." sends
	// each scanned repository's fix to its own; one not listed gets none.
	Repo   string
	Token  string
	Client *http.Client
}

var repoName = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

// Enabled reports whether real pull requests were asked for. Both settings
// are needed, so a token left in the environment does nothing by itself.
func (g GitHub) Enabled() bool { return g.Token != "" && g.Repo != "" }

// PerRepository reports whether Repo lists a repository per scanned one.
func (g GitHub) PerRepository() bool { return strings.Contains(g.Repo, "=") }

// In is g for the fixes of the scanned repository: Repo is that
// repository's entry, or empty (and Enabled false) when it has none.
func (g GitHub) In(scanned string) GitHub {
	if !g.PerRepository() {
		return g
	}
	repo := ""
	for _, kv := range strings.Split(g.Repo, ",") {
		if k, v, _ := strings.Cut(kv, "="); strings.TrimSpace(k) == scanned && scanned != "" {
			repo = strings.TrimSpace(v)
		}
	}
	g.Repo = repo
	return g
}

// OpenPR opens one pull request for the proposal and returns its URL. It
// makes no request at all unless Enabled. If any pull request was ever
// opened from cve-fix/<cve_id> it opens nothing and returns the newest one's
// URL: an earlier triage (or a replay of this one) got there first, and its
// pull request (open, merged, or closed by a person, branch deleted or not)
// is the answer. A branch with no pull request is an error.
//
// The change is recomputed from the manifest as it is on the default branch,
// not copied from the local checkout, so a checkout that is behind cannot
// overwrite newer lines.
//
// No error ever contains the token: errors name the method, path and status.
//
// A failure after the branch is created deletes the branch again, so a later
// run can retry.
//
// shortcut: a personal token; move to a GitHub App when this runs unattended.
func (g GitHub) OpenPR(ctx context.Context, cveID string, p Proposal) (url string, err error) {
	if !g.Enabled() {
		return "", nil
	}
	if !repoName.MatchString(g.Repo) || strings.Contains(g.Repo, "..") || !cve.ValidID(cveID) {
		return "", errors.New("fix: each repository in FIX_REPO must be owner/name and the CVE id well formed")
	}
	repo := g.API + "/repos/" + g.Repo
	branch := "cve-fix/" + cveID

	// Pull requests first, not the branch: a pull request keeps its head
	// ref after the branch is deleted, and head= with state=all still finds
	// it, so one a person closed is not opened again. Newest first
	// (GitHub's default order); one is enough.
	owner, _, _ := strings.Cut(g.Repo, "/")
	existing := func(ctx context.Context) (string, error) {
		var prs []struct {
			URL string `json:"html_url"`
		}
		err := g.must(ctx, http.MethodGet, repo+"/pulls?head="+owner+":"+branch+"&state=all&per_page=1", nil, &prs)
		if err != nil || len(prs) == 0 {
			return "", err
		}
		return prs[0].URL, nil
	}
	if url, err := existing(ctx); err != nil || url != "" {
		return url, err
	}
	if status, err := g.call(ctx, http.MethodGet, repo+"/git/ref/heads/"+branch, nil, nil); err != nil {
		return "", err
	} else if status == http.StatusOK {
		return "", fmt.Errorf("fix: branch %s exists with no pull request; delete it to retry", branch)
	}

	var meta struct {
		DefaultBranch string `json:"default_branch"`
	}
	if err := g.must(ctx, http.MethodGet, repo, nil, &meta); err != nil {
		return "", err
	}
	var ref struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := g.must(ctx, http.MethodGet, repo+"/git/ref/heads/"+meta.DefaultBranch, nil, &ref); err != nil {
		return "", err
	}
	var file struct {
		SHA     string `json:"sha"`
		Content string `json:"content"`
	}
	contents := repo + "/contents/" + escapePath(p.File)
	if err := g.must(ctx, http.MethodGet, contents+"?ref="+meta.DefaultBranch, nil, &file); err != nil {
		return "", err
	}
	remote, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(file.Content, "\n", ""))
	if err != nil {
		return "", fmt.Errorf("fix: decode %s from the repository: %w", p.File, err)
	}
	fresh, ok := propose(remote, p.File, p.Package, p.From, p.To)
	if !ok {
		return "", fmt.Errorf("fix: %s on %s no longer pins %s at %s; nothing to propose", p.File, meta.DefaultBranch, p.Package, p.From)
	}

	title := fmt.Sprintf("Bump %s from %s to %s (%s)", p.Package, p.From, p.To, cveID)
	if err := g.must(ctx, http.MethodPost, repo+"/git/refs",
		map[string]string{"ref": "refs/heads/" + branch, "sha": ref.Object.SHA}, nil); err != nil {
		return "", err
	}
	// From here a failure deletes the branch again, so the next run starts
	// over instead of finding a branch with no pull request. Not under ctx,
	// whose deadline may be what failed: g.Client's timeout bounds the call.
	defer func() {
		if err != nil {
			if derr := g.must(context.WithoutCancel(ctx), http.MethodDelete, repo+"/git/refs/heads/"+branch, nil, nil); derr != nil {
				err = errors.Join(err, derr)
			}
		}
	}()
	if err := g.must(ctx, http.MethodPut, contents, map[string]string{
		"message": title, "content": base64.StdEncoding.EncodeToString(fresh.After), "sha": file.SHA, "branch": branch,
	}, nil); err != nil {
		return "", err
	}
	var pr struct {
		URL string `json:"html_url"`
	}
	verdict := "Breaking change: " + string(p.Breaking) + " (decided by " + p.DecidedBy + ")"
	if len(p.Reasons) > 0 {
		// In a code span: a reason can quote release notes, and an @name or
		// a link there must not notify anyone or render.
		verdict += ": `" + strings.NewReplacer("`", "'", "\n", " ").Replace(p.Reasons[0]) + "`"
	}
	if err = g.must(ctx, http.MethodPost, repo+"/pulls", map[string]string{
		"title": title, "head": branch, "base": meta.DefaultBranch,
		"body": "Proposed by CVE triage for " + cveID + ". The manifest line is changed; the lockfile is not. " +
			verdict + ". Run the tests before merging.",
	}, &pr); err != nil {
		// GitHub may have opened it and the answer was lost (a timeout, a
		// 502): ask before the deferred delete, which would close it.
		if url, lerr := existing(context.WithoutCancel(ctx)); lerr == nil && url != "" {
			return url, nil
		}
	}
	return pr.URL, err
}

// escapePath escapes each segment of a repository path, so a "#", "?" or
// "%" in a file name stays part of the path.
func escapePath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = neturl.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

// must is call for requests where anything but 2xx is a failure.
func (g GitHub) must(ctx context.Context, method, url string, body, out any) error {
	status, err := g.call(ctx, method, url, body, out)
	if err == nil && status/100 != 2 {
		err = fmt.Errorf("fix: %s %s: status %d", method, strings.TrimPrefix(url, g.API), status)
	}
	return err
}

// call sends one request and decodes a 2xx answer into out.
func (g GitHub) call(ctx context.Context, method, url string, body, out any) (status int, err error) {
	var payload io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		payload = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, payload)
	if err != nil {
		return 0, fmt.Errorf("fix: build %s request", method) // the URL is not echoed: it is built from settings
	}
	req.Header.Set("Authorization", "Bearer "+g.Token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := g.Client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("fix: %s %s: %w", method, strings.TrimPrefix(url, g.API), err)
	}
	defer func() { _ = resp.Body.Close() }()    // read only: a close error loses nothing
	limited := io.LimitReader(resp.Body, 2<<20) // a manifest is at most 1 MiB, base64 adds a third
	if out != nil && resp.StatusCode/100 == 2 {
		if err := json.NewDecoder(limited).Decode(out); err != nil {
			return resp.StatusCode, fmt.Errorf("fix: %s %s: unreadable answer", method, strings.TrimPrefix(url, g.API))
		}
	}
	_, _ = io.Copy(io.Discard, limited) // drains the rest so the connection is reused; the answer is already decoded
	return resp.StatusCode, nil
}
