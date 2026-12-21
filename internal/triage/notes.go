// FixFromNotes: for an asset affected only through a range with no upper bound, which release fixes the CVE, read from the package's GitHub releases page.
// Code fetches the page and keeps only the releases whose notes name the CVE (to save tokens; a page that names it nowhere costs no call).
// The model lists every release that fixes it, each with a quote; code keeps the answer only when each quote is in that release's notes and names the CVE.
// A second, narrow model question then confirms each quoted line says that release fixes the CVE itself (not an incomplete fix, not a bypass).

package triage

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"cvetriage/internal/cve"
)

// NotesPromptVersion is the version of the release-notes prompts and
// schemas: the list of fixing releases, then the check of each quoted line.
const NotesPromptVersion = "notes-v3+fixline-v2"

//go:embed prompts/notes.json
var notesSchema []byte

//go:embed prompts/fixline.json
var fixLineSchema []byte

const notesSystem = `You read the release notes of a software package and say which releases fix one vulnerability. ` + untrustedRule + `
The FACTS object is trusted: the CVE id and the package.
verdict:
- "fixed" if the notes of a release state that this release fixes the CVE id in FACTS.
- "not_fixed" if the notes name the CVE id but no release states that it fixes it.
- "unclear" if the notes do not say.
fixes: for "fixed", one entry for every release whose notes state that it fixes the CVE id, a fix on an older release line included. Otherwise [].
- release: the version of that release as its tag shows it.
- quote: the one item or sentence of that release's notes that names the CVE id, copied word for word. Only that item, never the whole notes.
- heading: the section heading that item sits under in that release's notes ("Security fixes", "Security"), copied word for word. "" when there is none.`

const fixLineSystem = `You read one line from the release notes of a software package, with the text of its section from the section heading up to the line when there is one, and say whether it states that this release fixes one vulnerability itself. ` + untrustedRule + `
The FACTS object is trusted: the CVE id and the release.
fixes_itself:
- "yes" if the line says this release fixes the CVE id in FACTS, or lists it among the vulnerabilities this release addresses, as a line naming only the CVE and its flaw does when the last heading above it is one such as "Security fixes", or says versions before this release are affected by it.
- "no" if the line names the CVE id only as an earlier or incomplete fix of it, a bypass of its fix, a regression from it, a known issue, or a bug of the same kind.`

type notesAnswer struct {
	Verdict string     `json:"verdict"`
	Fixes   []notesFix `json:"fixes"`
}

type notesFix struct {
	Release string `json:"release"`
	Quote   string `json:"quote"`
	Heading string `json:"heading"`
}

// notesResult is a cached FixFromNotes answer: the versions whose notes fix
// the CVE, or why there are none. Exported for its JSON form in answer_cache.
type notesResult struct {
	Fixes []string `json:"fixes"`
	Why   string   `json:"why"`
}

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

// text is the release as the model is shown it: its version, then its notes.
func (r release) text() string { return r.version + " " + r.notes }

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

// FixFromNotes returns every version whose release notes say it fixes
// cveID (one per release line when the project backports), or none and
// why not. It reads the package's GitHub releases page, the source the
// breaking-change step reads, through the same fetcher. A failed model call
// is returned as the error and is not cached, so the worker holds the
// record and asks again. An answer with no fix is cached only for the
// release text it was given, and one that did not parse not at all.
//
// shortcut: reads the first releases page only, cut to FETCH_MAX_CHARS; a fix
// in an older release is not found and the result goes to review. Page back
// through "?page=N" if that sends too much to review.
func (p *Pipeline) FixFromNotes(ctx context.Context, cveID string, a cve.AssetHit) (fixes []string, why string, err error) {
	if !p.o.ReleaseNotes {
		return nil, "reading release notes is switched off (RELEASE_NOTES_FETCH)", nil
	}
	repo := p.repository(cveID, a)
	if repo == "" {
		return nil, "no GitHub repository is known for the package", nil
	}
	key := strings.ToLower(repo + "\x00" + cveID)
	if r, ok := recall[notesResult](ctx, p, p.notes, key); ok {
		return r.Fixes, r.Why, nil
	}
	docs := p.d.Fetcher.Advisories(ctx, []cve.Reference{{URL: repo + "/releases"}}, "")
	if len(docs) == 0 {
		return nil, "the releases page of " + repo + " could not be fetched", nil
	}
	id := strings.ToLower(cveID)
	var named []release
	var notes []Source
	for _, r := range releases(docs[0].Text) {
		if strings.Contains(strings.ToLower(r.notes), id) {
			named = append(named, r)
			notes = append(notes, Source{Name: "release " + r.version, Text: r.text()})
		}
	}
	r := notesResult{Why: "no release on the first releases page of " + repo + " names " + cveID}
	if len(named) > 0 {
		facts, _ := json.Marshal(map[string]string{"cve": cveID, "package": a.Package})
		user := "FACTS " + string(facts) + "\n\n" + sourcesBlock(notes)
		// An answer with no fix is kept for the text it was given only: the
		// same releases ask the same question (judge runs once per matched
		// product, so one record can ask several times), and a new release
		// that names the CVE changes the text and asks again.
		sum := sha256.Sum256([]byte(user))
		asked := key + "\x00" + string(sum[:])
		if r, ok := recall[notesResult](ctx, p, p.notes, asked); ok {
			return r.Fixes, r.Why, nil
		}
		raw, err := p.call(ctx, p.d.Verifier, "notes", notesSystem, user, notesSchema)
		if err != nil {
			return nil, "the release-notes model call failed", err
		}
		ans, err := ParseJSON[notesAnswer](raw)
		parsed := err == nil
		if !parsed {
			ans.Verdict = "unclear"
		}
		r = judgeNotes(ans, cveID, named)
		if r.Why == "" {
			if r.Why, err = p.checkFixLines(ctx, cveID, ans.Fixes, named); err != nil {
				return nil, "the release-notes line check failed", err
			}
			if r.Why != "" {
				r.Fixes = nil
			}
		}
		// An answer that did not parse is not kept: the next call asks again.
		if parsed && len(r.Fixes) == 0 {
			p.remember(ctx, p.notes, asked, r)
		}
	}
	// A page that names the CVE in no release is not kept: it may predate
	// the fixing release, and within FETCH_CACHE_TTL it is not refetched.
	if len(r.Fixes) > 0 {
		p.remember(ctx, p.notes, key, r)
	}
	return r.Fixes, r.Why, nil
}

// judgeNotes accepts a "fixed" answer only when every release it lists is
// one of those on the page that name the CVE, and each quote is in that
// release's notes and names the CVE too. One bad entry sends the whole
// answer to review: the model misread the page.
func judgeNotes(ans notesAnswer, cveID string, named []release) notesResult {
	switch {
	case ans.Verdict == "not_fixed":
		return notesResult{Why: "the release notes name " + cveID + " but, the model says, no release fixes it"}
	case ans.Verdict != "fixed" || len(ans.Fixes) == 0:
		return notesResult{Why: "the model could not tell from the release notes which release fixes " + cveID}
	}
	var r notesResult
	for _, f := range ans.Fixes {
		version := tagToVersion(f.Release)
		i := slices.IndexFunc(named, func(n release) bool { return n.version == version })
		if i < 0 {
			return notesResult{Why: "the model named " + truncate(f.Release, 40) + ", not a release on the page that names " + cveID}
		}
		q := normalizeText(f.Quote)
		if !quoteSaysMore(f.Quote, cveID) || !strings.Contains(q, normalizeText(cveID)) || !strings.Contains(normalizeText(named[i].text()), q) {
			return notesResult{Why: "the model said " + version + " fixes it, but its quote is not in that release's notes, does not name " + cveID + ", or is only the id"}
		}
		if !slices.Contains(r.Fixes, version) {
			r.Fixes = append(r.Fixes, version)
		}
	}
	return r
}

// checkFixLines asks, for each quoted line, whether it says that release
// fixes cveID itself; "" when every line does. "Incomplete fix of CVE-X"
// and "bypasses CVE-X fix" name the CVE and pass the quote check, so a "no",
// or an answer that does not parse, sends the result to review. The line is
// sent with its section, from the heading up to the line, so "[CVE-X] flaw"
// under "Security fixes" can be judged. fixes have passed judgeNotes, so
// each release is in named. A failed model call is returned as the error.
func (p *Pipeline) checkFixLines(ctx context.Context, cveID string, fixes []notesFix, named []release) (string, error) {
	var checked []string
	for _, f := range fixes {
		version := tagToVersion(f.Release)
		if slices.Contains(checked, version) {
			continue // a release listed twice needs one check
		}
		checked = append(checked, version)
		facts, _ := json.Marshal(map[string]string{"cve": cveID, "release": version})
		r := named[slices.IndexFunc(named, func(n release) bool { return n.version == version })]
		var line []Source
		if sec := section(r.text(), f); sec != "" {
			line = append(line, Source{Name: "section of release " + version + " up to the line", Text: sec})
		}
		line = append(line, Source{Name: "line of release " + version, Text: f.Quote})
		raw, err := p.call(ctx, p.d.Verifier, "fixline", fixLineSystem, "FACTS "+string(facts)+"\n\n"+sourcesBlock(line), fixLineSchema)
		if err != nil {
			return "", err
		}
		ans, err := ParseJSON[struct {
			FixesItself string `json:"fixes_itself"`
		}](raw)
		if err != nil || ans.FixesItself != "yes" {
			return "the model listed " + version + " as fixing " + cveID + ", but on a second reading its line does not say that release fixes it: " + f.Quote, nil
		}
	}
	return "", nil
}

// section returns the release's text from the last place f's heading
// appears before f's quote up to the quote (normalised), else "". The whole
// stretch is sent, not the heading alone, so a later heading in between
// ("Known issues") is in front of the line check too; a heading the model
// made up, or took from after the line, gives "".
func section(text string, f notesFix) string {
	h, t := normalizeText(f.Heading), normalizeText(text)
	at := strings.Index(t, normalizeText(f.Quote))
	if h == "" || at < 0 {
		return ""
	}
	if from := strings.LastIndex(t[:at], h); from >= 0 {
		return strings.TrimSpace(t[from:at])
	}
	return ""
}
