// FixFromNotes: for an asset affected only through a range with no upper bound, which release fixes the CVE, read from the package's GitHub releases page.
// Code fetches the page and keeps only the releases whose notes name the CVE (to save tokens; a page that names it nowhere costs no call).
// The model says which release fixes it, with a quote; code accepts the answer only when the quote is in that release's notes and names the CVE.

package triage

import (
	"context"
	_ "embed"
	"encoding/json"
	"regexp"
	"strings"

	"cvetriage/internal/cve"
)

// NotesPromptVersion is the version of the release-notes fix prompt and schema.
const NotesPromptVersion = "notes-v1"

//go:embed prompts/notes.json
var notesSchema []byte

const notesSystem = `You read the release notes of a software package and say which release fixes one vulnerability. ` + untrustedRule + `
The FACTS object is trusted: the CVE id and the package.
verdict:
- "fixed" if the notes of a release state that this release fixes the CVE id in FACTS.
- "not_fixed" if the notes name the CVE id but no release states that it fixes it.
- "unclear" if the notes do not say.
release: for "fixed", the version of that release as its tag shows it. If several releases fix it, the highest version. Otherwise "".
quote: for "fixed", the sentence of that release's notes that names the CVE id, copied word for word. Otherwise "".`

type notesAnswer struct {
	Verdict string `json:"verdict"`
	Release string `json:"release"`
	Quote   string `json:"quote"`
}

// notesResult is a cached FixFromNotes answer.
type notesResult struct{ fix, why string }

// releaseHead is how a release starts after "<who> released this" on a GitHub
// releases page fetched as text: the date and time, a note GitHub may add,
// then the tag ("11 Oct 00:56 v3.14.5", "27 Nov 21:17 Immutable release. …
// v1.6.0"). A release whose heading has another shape is skipped, so its fix
// is not found and the result goes to review.
var releaseHead = regexp.MustCompile(`^\d{1,2} [A-Z][a-z]{2} \d{1,2}:\d{2} (?:· \d+ commits to \S+ since this release )?(?:Immutable release\. Only release title and notes can be modified\. )?(\S+)`)

// tagVersion is the version in a tag or an answer: "docker-v29.10.2",
// "release-1.31.9", "R_2_8_3", "v1.6.0-rc.2", "7.1.2-37".
var tagVersion = regexp.MustCompile(`\d+(?:[._]\d+)+(?:-?[A-Za-z][0-9A-Za-z.]*|-\d+)?`)

func tagToVersion(tag string) string {
	return strings.ReplaceAll(tagVersion.FindString(tag), "_", ".")
}

// release is one release on a releases page: its tag's version and its notes.
type release struct{ version, notes string }

// releases splits a GitHub releases page (as text, one line) into its
// releases. A release whose tag holds no version ("nightly") is skipped.
func releases(page string) []release {
	var out []release
	for _, s := range strings.Split(page, " released this ")[1:] {
		h := releaseHead.FindStringSubmatchIndex(s)
		if h == nil {
			continue
		}
		if v := tagToVersion(s[h[2]:h[3]]); v != "" {
			out = append(out, release{version: v, notes: s[h[1]:]})
		}
	}
	return out
}

// FixFromNotes returns the version whose release notes say it fixes cveID,
// or "" and why not. It reads the package's GitHub releases page, the
// source the breaking-change step reads, through the same fetcher.
//
// shortcut: reads the first releases page only, cut to FETCH_MAX_CHARS; a fix
// in an older release is not found and the result goes to review. Page back
// through "?page=N" if that sends too much to review.
func (p *Pipeline) FixFromNotes(ctx context.Context, cveID string, a cve.AssetHit) (fix, why string) {
	if !p.o.ReleaseNotes {
		return "", "reading release notes is switched off (RELEASE_NOTES_FETCH)"
	}
	repo := p.repository(cveID, a)
	if repo == "" {
		return "", "no GitHub repository is known for the package"
	}
	key := strings.ToLower(repo + "\x00" + cveID)
	if v, ok := p.notes.Load(key); ok {
		r := v.(notesResult)
		return r.fix, r.why
	}
	docs := p.d.Fetcher.Advisories(ctx, []cve.Reference{{URL: repo + "/releases"}}, "")
	if len(docs) == 0 {
		return "", "the releases page of " + repo + " could not be fetched"
	}
	id := strings.ToLower(cveID)
	var named []release
	var notes []Source
	for _, r := range releases(docs[0].Text) {
		if strings.Contains(strings.ToLower(r.notes), id) {
			named = append(named, r)
			notes = append(notes, Source{Name: "release " + r.version, Text: r.version + " " + r.notes})
		}
	}
	r := notesResult{why: "no release on the first releases page of " + repo + " names " + cveID}
	if len(named) > 0 {
		facts, _ := json.Marshal(map[string]string{"cve": cveID, "package": a.Package})
		raw, err := p.call(ctx, p.d.Verifier, "notes", notesSystem, "FACTS "+string(facts)+"\n\n"+sourcesBlock(notes), notesSchema)
		if err != nil {
			return "", "the release-notes model call failed"
		}
		ans, err := ParseJSON[notesAnswer](raw)
		if err != nil {
			ans.Verdict = "unclear"
		}
		r = judgeNotes(ans, cveID, named)
	}
	// shortcut: kept in this process and never emptied, like the breaking answers.
	p.notes.Store(key, r)
	return r.fix, r.why
}

// judgeNotes accepts a "fixed" answer only when the release is one of
// those on the page that name the CVE, and the quote is in its notes and
// names the CVE too.
func judgeNotes(ans notesAnswer, cveID string, named []release) notesResult {
	switch ans.Verdict {
	case "fixed":
	case "not_fixed":
		return notesResult{why: "the release notes name " + cveID + " but, the model says, no release fixes it"}
	default:
		return notesResult{why: "the model could not tell from the release notes which release fixes " + cveID}
	}
	version := tagToVersion(ans.Release)
	q := normalizeText(ans.Quote)
	for _, r := range named {
		if r.version != version {
			continue
		}
		if len(q) < minQuoteLen || !strings.Contains(q, normalizeText(cveID)) || !strings.Contains(normalizeText(r.notes), q) {
			return notesResult{why: "the model said " + version + " fixes it, but its quote is not in that release's notes or does not name " + cveID}
		}
		return notesResult{fix: version}
	}
	return notesResult{why: "the model named " + truncate(ans.Release, 40) + ", not a release on the page that names " + cveID}
}
