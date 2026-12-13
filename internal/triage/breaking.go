// fixVerdicts: for each affected asset, would moving to the fixed version break the code that uses it? no, likely, yes or unknown, with reasons.
// The version numbers decide first (match.BreakingByRules). Only when release notes could be read is the model asked, and it is boxed in: it can lower a major bump to "likely", never to "no", and every answer needs a quote found in the notes.
// The verdict informs the action (diff, pull request, "needs code changes"). It never changes a priority.

package triage

import (
	"context"
	_ "embed"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"cvetriage/internal/cve"
	"cvetriage/internal/match"
	"cvetriage/internal/osv"
)

// BreakingPromptVersion is the version of the breaking-change prompt and schema.
const BreakingPromptVersion = "breaking-v2"

//go:embed prompts/breaking.json
var breakingSchema []byte

const breakingSystem = `You read the release notes of a software package and say whether upgrading it breaks the code that uses it. ` + untrustedRule + `
The FACTS object is trusted: the package, its ecosystem, the version in use (from) and the version to move to (to).
breaking:
- "yes" if the notes state a change that makes existing users change their code or configuration: a removed or renamed function, option or default, a dropped runtime or language version, a changed format.
- "no" if the notes show only fixes and additions.
- "unclear" if the notes do not cover this step or do not say.
quotes: text copied word for word from the notes that supports the answer. At least one for "yes" or "no".
must_change: for "yes", one short sentence on what a user has to change; otherwise "".`

type breakingAnswer struct {
	Breaking   string   `json:"breaking"`
	Quotes     []string `json:"quotes"`
	MustChange string   `json:"must_change"`
}

// fixVerdicts fills in the breaking verdict on the remediation: one entry
// per affected asset, and the entry for the suggested step on top. A fix
// that is breaking is no longer a "bump".
func (p *Pipeline) fixVerdicts(ctx context.Context, res *cve.Result) {
	r := res.Remediation
	if r == nil || r.To == "" {
		return
	}
	// shortcut: no cap on steps per CVE (the owner's decision; name checks keep theirs): a CVE on many assets costs up to two page fetches and one model call per distinct step, add a cap when a CVE's breaking calls outweigh the rest of its triage.
	for _, a := range res.Match.Assets {
		if a.Affected == cve.No || a.Version == "" {
			continue
		}
		to := a.Fixed
		if to == "" {
			to = r.To
		}
		r.Assets = append(r.Assets, p.Breaking(ctx, res.CVEID, a, to))
	}
	i := slices.IndexFunc(r.Assets, func(f cve.AssetFix) bool { return f.From == r.From && f.To == r.To })
	if i < 0 {
		r.Breaking, r.BreakingReasons = match.BreakingByRules("", "", r.From, r.To)
		r.BreakingDecidedBy = "rules"
		return
	}
	r.Breaking, r.BreakingReasons, r.BreakingDecidedBy = r.Assets[i].Breaking, r.Assets[i].BreakingReasons, r.Assets[i].BreakingDecidedBy
	if r.Breaking == cve.BreakYes && r.Action == cve.ActionBump {
		r.Action = cve.ActionCodeChanges
	}
}

// Breaking is the verdict for moving one asset to the version to.
func (p *Pipeline) Breaking(ctx context.Context, cveID string, a cve.AssetHit, to string) cve.AssetFix {
	fix := cve.AssetFix{Asset: a.Name, Package: a.Package, From: a.Version, To: to, BreakingDecidedBy: "rules"}
	fix.Breaking, fix.BreakingReasons = match.BreakingByRules(a.Ecosystem, a.Package, a.Version, to)
	if a.Package == "" {
		return fix
	}
	note := func(why string) cve.AssetFix {
		fix.BreakingReasons = append(fix.BreakingReasons, "release notes not read: "+why)
		return fix
	}
	if !p.o.ReleaseNotes {
		return note("reading them is switched off (RELEASE_NOTES_FETCH)")
	}
	repo := p.repository(cveID, a)
	if repo == "" {
		return note("no GitHub repository is known for the package")
	}
	key := strings.ToLower(a.Ecosystem + "\x00" + a.Package + "\x00" + a.Version + "\x00" + to)
	var ans breakingAnswer
	if v, ok := p.breaks.Load(key); ok {
		ans = v.(breakingAnswer)
	} else {
		// The release page of the fixed version, under the two usual tag forms.
		docs := p.d.Fetcher.Advisories(ctx, []cve.Reference{{URL: repo + "/releases/tag/v" + to}, {URL: repo + "/releases/tag/" + to}}, "")
		// A tag with no release is served as a 200 page holding only the tag's commit message under "<who> tagged this"; seen live for lodash 4.17.21.
		docs = slices.DeleteFunc(docs, func(d cve.Document) bool { return strings.Contains(d.Text, " tagged this ") })
		if len(docs) == 0 {
			return note("no release page for " + to + " could be fetched from " + repo)
		}
		notes := make([]Source, len(docs))
		for i, d := range docs {
			notes[i] = Source{Name: "release notes", Text: d.Text}
		}
		facts, _ := json.Marshal(map[string]string{"ecosystem": a.Ecosystem, "package": a.Package, "from": a.Version, "to": to})
		raw, err := p.call(ctx, p.d.Verifier, "breaking", breakingSystem, "FACTS "+string(facts)+"\n\n"+sourcesBlock(notes), breakingSchema)
		if err != nil {
			return note("the model call failed")
		}
		ans, err = ParseJSON[breakingAnswer](raw)
		// Every quote must be in the notes, and there must be one.
		quoted := err == nil && len(ans.Quotes) > 0 && !slices.ContainsFunc(ans.Quotes, func(q string) bool {
			n := normalizeText(q)
			return len(n) < minQuoteLen || !slices.ContainsFunc(notes, func(s Source) bool { return strings.Contains(normalizeText(s.Text), n) })
		})
		if !quoted || (ans.Breaking != "yes" && ans.Breaking != "no") {
			fix.BreakingReasons = append(fix.BreakingReasons, "release notes of "+to+" read; the model's answer was unclear or its quotes are not in them")
			return fix
		}
		// shortcut: kept in this process and never emptied, like the name answers; move both to Postgres together.
		p.breaks.Store(key, ans)
	}
	verdict, byModel := combineBreaking(fix.Breaking, ans.Breaking)
	if byModel {
		fix.Breaking, fix.BreakingDecidedBy = verdict, "model"
		reason := "release notes of " + to + ` say: "` + truncate(ans.Quotes[0], 200) + `"`
		if ans.Breaking == "yes" && ans.MustChange != "" {
			reason += "; to change: " + truncate(ans.MustChange, 200)
		}
		fix.BreakingReasons = append(fix.BreakingReasons, reason)
	} else {
		fix.BreakingReasons = append(fix.BreakingReasons, "release notes of "+to+" read; they change nothing")
	}
	return fix
}

// combineBreaking applies a quoted model answer ("yes" or "no") to what
// the rules said. The model can settle likely and unknown either way. It
// can move a rules "no" or "yes" one step, to "likely", never across: a
// major bump is never cleared to "no" and a same-major step is never "yes"
// on the model's word alone.
func combineBreaking(rules cve.Breaking, model string) (verdict cve.Breaking, byModel bool) {
	switch {
	case model == "no" && rules == cve.BreakYes:
		return cve.BreakLikely, true
	case rules == cve.BreakYes:
	case model == "yes" && rules == cve.BreakNo:
		return cve.BreakLikely, true
	case model == "yes":
		return cve.BreakYes, true
	case model == "no" && rules != cve.BreakNo:
		return cve.BreakNo, true
	}
	return rules, false
}

// repository returns the GitHub repository of an asset's package: the one
// the OSV advisory names, or the module path itself for a Go module hosted
// there. "" when neither is known.
func (p *Pipeline) repository(cveID string, a cve.AssetHit) string {
	for _, v := range p.d.Vulns.ByCVE(cveID) {
		if v.Repository != "" && v.Repo == a.Repo && v.Source == a.Source && v.Package == a.Package {
			return v.Repository
		}
	}
	if parts := strings.Split(a.Package, "/"); a.Ecosystem == "go" && len(parts) >= 3 && parts[0] == "github.com" {
		if repo := "https://" + strings.Join(parts[:3], "/"); osv.RepoForm.MatchString(repo) {
			return repo
		}
	}
	return ""
}

// fixFromNotes returns the version whose release notes say it fixes cveID,
// for an asset affected only through a range with no upper bound. It reads
// the package's GitHub releases page, the source the breaking-change step
// reads, through the same fetcher. "" when reading release notes is off,
// no repository is known for the package, or no release names the fix.
//
// shortcut: reads the first releases page only, cut to FETCH_MAX_CHARS; a fix
// in an older release is not found and the result goes to review. Page back
// through "?page=N" if that sends too much to review.
func (p *Pipeline) fixFromNotes(ctx context.Context, cveID string, a cve.AssetHit) string {
	if !p.o.ReleaseNotes {
		return ""
	}
	repo := p.repository(cveID, a)
	if repo == "" {
		return ""
	}
	for _, d := range p.d.Fetcher.Advisories(ctx, []cve.Reference{{URL: repo + "/releases"}}, "") {
		if fix := fixedIn(d.Text, cveID); fix != "" {
			return fix
		}
	}
	return ""
}

// releaseTag is the first dotted version after "released this" on a GitHub
// releases page ("… released this 11 Oct 00:56 v3.14.5 …").
var releaseTag = regexp.MustCompile(`\bv?(\d+(?:\.\d+)+)\b`)

// fixedIn returns the highest release on a GitHub releases page (as text, one
// line) whose notes have a sentence naming cveID and a fix. The highest, not
// the lowest: a fix backported to an older line must not clear the versions
// between the two. "" when no release names it.
func fixedIn(text, cveID string) string {
	best := ""
	for _, release := range strings.Split(text, " released this ")[1:] {
		tag := releaseTag.FindStringSubmatchIndex(release)
		if tag == nil {
			continue
		}
		version, notes := release[tag[2]:tag[3]], release[tag[1]:]
		names := slices.ContainsFunc(strings.Split(notes, ". "), func(s string) bool {
			s = strings.ToLower(s)
			return strings.Contains(s, strings.ToLower(cveID)) && strings.Contains(s, "fix")
		})
		if c, _ := match.Compare(version, best); names && (best == "" || c > 0) {
			best = version
		}
	}
	return best
}
