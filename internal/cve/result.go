// Output types: Result, Extraction, Range, Evidence, Match, Remediation, Decision.
// String enums AssetClass, Priority, Status, Action with ParseAssetClass and ParsePriority (trim, lowercase, enum check).
// Priority.Clamp(highest, lowest), the single place priority bounds are applied.

package cve

import (
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// AssetClass is what kind of thing a CVE is about.
type AssetClass string

const (
	ClassOSSPackage    AssetClass = "oss_package"
	ClassVendorProduct AssetClass = "vendor_product"
	ClassSaaS          AssetClass = "saas"
	ClassOS            AssetClass = "os"
	ClassHobbyProject  AssetClass = "hobby_project"
	ClassUnknown       AssetClass = "unknown"
)

// ParseAssetClass normalises a model-supplied label and checks it is known.
// Neither parser repeats the label in its error: the error goes back to
// the model in a repair prompt, outside the untrusted block.
func ParseAssetClass(s string) (AssetClass, error) {
	c := AssetClass(normalizeLabel(s))
	switch c {
	case ClassOSSPackage, ClassVendorProduct, ClassSaaS, ClassOS, ClassHobbyProject, ClassUnknown:
		return c, nil
	}
	return ClassUnknown, errors.New("not one of oss_package, vendor_product, saas, os, hobby_project, unknown")
}

// Priority is the urgency of a CVE for this organisation. P1 is most urgent.
type Priority string

const (
	P1 Priority = "P1"
	P2 Priority = "P2"
	P3 Priority = "P3"
	P4 Priority = "P4"
)

// ParsePriority normalises a model-supplied label and checks it is known.
func ParsePriority(s string) (Priority, error) {
	p := Priority(strings.ToUpper(strings.TrimSpace(s)))
	if p.rank() == 0 {
		return "", errors.New("not one of P1, P2, P3, P4")
	}
	return p, nil
}

// rank orders priorities: 1 is most urgent, 0 means invalid.
func (p Priority) rank() int {
	switch p {
	case P1:
		return 1
	case P2:
		return 2
	case P3:
		return 3
	case P4:
		return 4
	}
	return 0
}

// Clamp forces p into the range [highest, lowest], where highest is the most
// urgent value allowed and lowest the least urgent. An invalid p becomes
// lowest, the cautious end for cost but never above what the rules allow.
func (p Priority) Clamp(highest, lowest Priority) Priority {
	switch {
	case p.rank() == 0, p.rank() > lowest.rank():
		return lowest
	case p.rank() < highest.rank():
		return highest
	}
	return p
}

// Status says what happened to a triage result.
type Status string

const (
	StatusPublished        Status = "published"
	StatusReview           Status = "review"
	StatusExtractionFailed Status = "extraction_failed"
	// StatusLowValue marks a record the router stopped early.
	StatusLowValue Status = "low_value"
)

// Tri is a yes/no answer that can also be unknown.
type Tri string

const (
	Yes     Tri = "yes"
	No      Tri = "no"
	Unknown Tri = "unknown"
)

// Action is the kind of fix a Remediation proposes.
type Action string

const (
	ActionBump     Action = "bump"
	ActionUpgrade  Action = "upgrade"
	ActionMitigate Action = "mitigate"
	// ActionCodeChanges: a fixed version exists but moving to it is a
	// breaking change, so no diff is proposed.
	ActionCodeChanges Action = "upgrade_needs_code_changes"
)

// Range is a span of affected versions. Empty bounds are open.
type Range struct {
	From   string `json:"from,omitempty"`
	ToExcl string `json:"to_excl,omitempty"`
	ToIncl string `json:"to_incl,omitempty"`
}

// Evidence ties one extracted field to the exact words it came from.
type Evidence struct {
	Field  string `json:"field"`
	Quote  string `json:"quote"`
	Source string `json:"source"`
}

// Extraction is what the model read out of the advisory text.
type Extraction struct {
	Vendor         string     `json:"vendor"`
	Product        string     `json:"product"`
	AffectedRanges []Range    `json:"affected_ranges"`
	FixedVersions  []string   `json:"fixed_versions"`
	Preconditions  []string   `json:"preconditions"`
	NotAffected    []string   `json:"not_affected"`
	AttackVector   string     `json:"attack_vector"`
	AuthRequired   *bool      `json:"auth_required"`
	Mitigation     string     `json:"mitigation"`
	Evidence       []Evidence `json:"evidence"`
	// Confidence is the model's own estimate. It is stored but decides
	// nothing: it is the one answer code cannot check.
	Confidence float64 `json:"confidence"`
}

// AssetHit is one inventory asset checked against an extraction.
type AssetHit struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	Affected     Tri    `json:"affected"`
	Precondition Tri    `json:"precondition"`
	// Set only for an asset built from a scanned manifest.
	Package string `json:"package,omitempty"`
	Source  string `json:"source,omitempty"`
	Repo    string `json:"repo,omitempty"`
	// NameOnly: the asset or the CVE has no publisher name, so it matched
	// the CVE on its package name alone.
	NameOnly bool `json:"name_only,omitempty"`
	// Reachable is a code scan's verdict for this asset; empty means the
	// scan did not cover it.
	Reachable Tri `json:"reachable,omitempty"`
	// ReachNote says why Reachable is unknown when no scanner could answer.
	ReachNote string `json:"reach_note,omitempty"`
	// ConfirmedBy names the check that tied this exact package version to
	// the CVE: "govulncheck", or "osv:<advisory id>". Empty means the asset
	// matched on names only.
	ConfirmedBy string `json:"confirmed_by,omitempty"`
	// LinkedBy says what tied the asset to the CVE: "exact" (vendor and
	// product names), "name_only" (a package name with no vendor to compare),
	// "model" (a close name the model confirmed), "model_recheck" (confirmed
	// on the recheck after the first yes named the package only as a word),
	// "osv" or "govulncheck".
	LinkedBy string `json:"linked_by,omitempty"`
	// Ecosystem is the package manager of a scanned asset; Fixed is the
	// fixed version a scanner named for this asset.
	Ecosystem string `json:"ecosystem,omitempty"`
	Fixed     string `json:"fixed,omitempty"`
	// MatchedBy is MatchedByNameOnly when the product name matched but the
	// vendor named with it differs from the inventory's. Such a result is
	// sent to review; its priority is not changed.
	MatchedBy string `json:"matched_by,omitempty"`
	// OpenEnded says why the asset is affected only through a range with no
	// upper bound that release notes did not close; "" when a range closes
	// it. Such a result is sent to review. Not stored: the review reason
	// names the assets and the why.
	OpenEnded string `json:"-"`
	// NotesFix is the release whose notes fix the CVE on this asset's line,
	// or the nearest release above it when its line has none: the fix that
	// closed a range with no upper bound for this asset.
	NotesFix string `json:"notes_fix,omitempty"`
	// Dev: the manifest lists the package for development only (see
	// match.Asset.Dev).
	Dev bool `json:"dev,omitempty"`
	// VersionFloor: Version is only the least the build may use (see
	// match.Asset.VersionFloor), so it is never judged not affected.
	VersionFloor bool `json:"version_floor,omitempty"`
}

// NameCheck is one question "is this scanned package the advisory's
// product?" asked because the names are close but not equal.
type NameCheck struct {
	Product   string `json:"product"` // the advisory's name
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Verdict   string `json:"verdict"` // yes, no or unclear; unclear needs a person, as does a model no kept for a KEV CVE
	By        string `json:"by"`      // model, model_recheck (a yes on the recheck after a word-only first yes), osv, or rule (a scan ties the CVE to another ecosystem)
	Quote     string `json:"quote,omitempty"`
	Note      string `json:"note,omitempty"`
	FirstWord bool   `json:"first_word,omitempty"` // found only because the package's first word is a word of Product (spring-core for Spring Framework)
}

// Holder is one place an affected package version is held: a manifest of a
// repository, or an image, with the services built from or running it.
type Holder struct {
	Repo     string   `json:"repo,omitempty"`
	Owner    string   `json:"owner,omitempty"`
	Services []string `json:"services,omitempty"`
	Image    string   `json:"image,omitempty"`
	Asset    string   `json:"asset"`
	Package  string   `json:"package"`
	Version  string   `json:"version"`
	// Reachable is this holder's own verdict; the result's "not reachable"
	// review uses the worst one across holders.
	Reachable Tri    `json:"reachable"`
	Fixed     string `json:"fixed,omitempty"`
	LinkedBy  string `json:"linked_by,omitempty"`
	// Stale: the repository's last scan failed; this is from the one before.
	Stale     bool      `json:"stale,omitempty"`
	ScannedAt time.Time `json:"scanned_at"`
	// Path is the chain of graph nodes that ties the CVE to the holder.
	Path []string `json:"path"`
}

// MatchedByNameOnly marks an asset matched by product name under another vendor name.
const MatchedByNameOnly = "name_only"

// Match is the answer to "does this affect us?".
type Match struct {
	InInventory bool       `json:"in_inventory"`
	Assets      []AssetHit `json:"assets"`
	// Affected and PreconditionMet summarise Assets: yes if any asset is,
	// unknown if none is but one could not be decided, otherwise no.
	Affected        Tri `json:"affected"`
	PreconditionMet Tri `json:"precondition_met"`
	// Reachable summarises the assets a code scan covered: yes if our code
	// calls the vulnerable function in any of them, no only if every asset
	// that may be affected was scanned and none does. Empty means no scan
	// covered this CVE, which is not the same as "no".
	Reachable    Tri      `json:"reachable,omitempty"`
	ReachSymbols []string `json:"reach_symbols,omitempty"` // vulnerable functions our code reaches
	ReachRepo    string   `json:"reach_repo,omitempty"`    // the repository that was scanned
	// NameChecks records every close-name candidate and how it was settled.
	NameChecks []NameCheck `json:"name_checks,omitempty"`
	// NameChecksDropped counts the names past the cap on model questions
	// for one CVE: dropped unasked, with no review.
	NameChecksDropped int `json:"name_checks_dropped,omitempty"`
	// BlastRadius lists every repository, service and image the dependency
	// graph says holds an affected package version (`scan all`); empty when
	// no graph is loaded.
	BlastRadius []Holder `json:"blast_radius,omitempty"`
}

// Breaking says whether moving to the fixed version breaks the code that
// uses the package: "no", "likely", "yes" or "unknown". It informs the
// action only and never changes a priority.
type Breaking string

const (
	BreakNo      Breaking = "no"
	BreakLikely  Breaking = "likely"
	BreakYes     Breaking = "yes"
	BreakUnknown Breaking = "unknown"
)

// UnmarshalJSON also reads the true/false that results stored before the
// verdict had four values.
func (b *Breaking) UnmarshalJSON(data []byte) error {
	switch string(data) {
	case "true":
		*b = BreakYes
	case "false":
		*b = BreakNo
	default:
		return json.Unmarshal(data, (*string)(b))
	}
	return nil
}

// AssetFix is the fix for one affected asset and whether it is breaking.
type AssetFix struct {
	Asset   string `json:"asset"`
	Package string `json:"package,omitempty"`
	From    string `json:"from"`
	To      string `json:"to"`
	// Breaking, with the reasons and what decided it: "rules" (the version
	// numbers) or "model" (release notes read by the model).
	Breaking          Breaking `json:"breaking"`
	BreakingReasons   []string `json:"breaking_reasons,omitempty"`
	BreakingDecidedBy string   `json:"breaking_decided_by,omitempty"`
	// File and Diff are the proposed manifest change in this asset's own
	// repository, when a checkout of it was given and the manifest pins From.
	File string `json:"file,omitempty"`
	Diff string `json:"diff,omitempty"`
	// PullRequest is the pull request opened in this asset's repository,
	// when FIX_REPO names one per scanned repository.
	PullRequest string `json:"pull_request,omitempty"`
	// PullRequestError says why opening that pull request failed.
	PullRequestError string `json:"pull_request_error,omitempty"`
}

// Remediation is a fix suggestion. The version to move to is computed
// without a model; see AssetFix for the breaking verdict.
type Remediation struct {
	Action Action `json:"action"`
	From   string `json:"from,omitempty"`
	To     string `json:"to,omitempty"`
	// Breaking is the verdict for the From-to-To step; Assets has one per
	// affected asset. Empty when there is no version to move to.
	Breaking          Breaking   `json:"breaking,omitempty"`
	BreakingReasons   []string   `json:"breaking_reasons,omitempty"`
	BreakingDecidedBy string     `json:"breaking_decided_by,omitempty"`
	Assets            []AssetFix `json:"assets,omitempty"`
	Workaround        string     `json:"workaround,omitempty"`
}

// Fix is a proposed manifest change for a non-breaking bump. It is a
// proposal only: nothing is changed unless a person applies the diff or
// merges the pull request.
type Fix struct {
	File    string `json:"file"`
	Package string `json:"package"`
	From    string `json:"from"`
	To      string `json:"to"`
	Diff    string `json:"diff"`
	// Breaking is the verdict the diff was proposed under: "no" or "likely".
	Breaking Breaking `json:"breaking,omitempty"`
	// PullRequest is set only when opening real pull requests was switched on.
	PullRequest string `json:"pull_request,omitempty"`
	// PullRequestError says why opening the pull request failed.
	PullRequestError string `json:"pull_request_error,omitempty"`
}

// Decision is the final call on one CVE.
type Decision struct {
	Priority  Priority `json:"priority"`
	Rationale string   `json:"rationale"`
	// DecidedBy is "model" when the model's proposal was used as it was,
	// "classifier" when the Decide option stood in for the model (clamped to the
	// bounds), and "rules" when the rules decided: the model failed or its
	// proposal fell outside the bounds.
	DecidedBy string `json:"decided_by"`
}

// Result is the record written to triage.results.
type Result struct {
	CVEID       string       `json:"cve_id"`
	AssetClass  AssetClass   `json:"asset_class"`
	Extraction  Extraction   `json:"extraction"`
	Match       Match        `json:"match"`
	Remediation *Remediation `json:"remediation"`
	Fix         *Fix         `json:"fix,omitempty"`
	Signals     Signals      `json:"signals"`
	Decision    Decision     `json:"decision"`
	Status      Status       `json:"status"`
	Sources     []Document   `json:"sources"`
	Reason      string       `json:"reason,omitempty"`
	// ReviewReason says why a result with status review was not published.
	ReviewReason string `json:"review_reason,omitempty"`
	// FailedChecks are the reasons of the confidence checks that failed,
	// empty when all passed or the checks did not run. A published result
	// with failed checks was published after a second extraction agreed.
	FailedChecks []string `json:"failed_checks,omitempty"`
	// Guards lists the checks the single-call mode ran on the model's
	// answer, in order, so a reader can see which one changed the outcome.
	Guards []Guard `json:"guards,omitempty"`
	// PreviousPriority is the priority stored before this triage, empty for
	// a first triage. An alert is raised only when a CVE becomes P1.
	PreviousPriority Priority `json:"previous_priority,omitempty"`
	// ModelCalls and ModelSeconds are what this triage cost: every model
	// call made for the record, failed ones included, and their total time
	// as the worker saw it (so it includes any wait for a free model slot).
	ModelCalls    int       `json:"model_calls"`
	ModelSeconds  float64   `json:"model_seconds"`
	Model         string    `json:"model"`
	PromptVersion string    `json:"prompt_version"`
	InputHash     string    `json:"input_hash"`
	TriagedAt     time.Time `json:"triaged_at"`
	Version       int64     `json:"version"`
	// Input is the record this result was triaged from. retriage sends it
	// back to the worker when the CVE is added to KEV, so that needs no NVD call.
	Input Record `json:"input"`
	// InputRef is the lane record this triage came from, "topic/partition/offset";
	// the alert key uses it so a replay of the same record dedupes.
	InputRef string `json:"input_ref,omitempty"`
	// Answers are the model answers this triage added to the answer cache. The
	// worker sends them to triage.answers, so other replicas reuse them; they are
	// not part of the stored result.
	Answers []Answer `json:"-"`
}

// Answer is one cached model answer, as triage.answers carries it into the
// answer_cache table. Key already holds the model and prompt version; they are
// stored beside it so a retired model's rows can be found.
type Answer struct {
	Kind          string          `json:"kind"` // link, breaking or notes
	Key           string          `json:"key"`
	Model         string          `json:"model"`
	PromptVersion string          `json:"prompt_version"`
	Value         json.RawMessage `json:"value"`
}

// Guard is one check and what it found.
type Guard struct {
	Name    string `json:"name"`
	Outcome string `json:"outcome"`
	Detail  string `json:"detail,omitempty"`
}

// normalizeLabel trims and lowercases a label and joins words with
// underscores, so "Vendor Product " and "vendor-product" both match.
func normalizeLabel(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.NewReplacer(" ", "_", "-", "_").Replace(s)
}
