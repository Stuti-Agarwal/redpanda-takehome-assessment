// The model: typed nodes, typed edges that say where they came from, and questions answered by walking edges. The idea is borrowed from graphify (a codebase as a queryable graph, every edge tagged with its origin); nothing of it is used or run.
// Snapshot and Result are what `scan all` writes; Build turns a Result into nodes and edges; Inventory, Findings and Vulns read the worker's three inputs back out of the same data.
// Everything here is pure and deterministic. Postgres is in store.go.

package graph

import (
	"encoding/json"
	"path"
	"sort"
	"strings"
	"time"

	"cvetriage/internal/osv"
	"cvetriage/internal/reach"
	"cvetriage/internal/scan"
)

// Snapshot is the last scan of one source. Stale means that scan failed
// and this is the previous one, kept so a broken source does not blank
// what was known about it; Error says why.
type Snapshot struct {
	Name      string    `json:"name"`
	Owner     string    `json:"owner,omitempty"`
	Service   string    `json:"service,omitempty"`
	Commit    string    `json:"commit,omitempty"` // of a cloned source
	Images    []string  `json:"images,omitempty"`
	ScannedAt time.Time `json:"scanned_at"`
	Stale     bool      `json:"stale,omitempty"`
	Error     string    `json:"error,omitempty"`
	// VulnsChecked is false when OSV was not asked (offline): no entry
	// then means "not checked", never "nothing found".
	VulnsChecked bool `json:"vulns_checked"`
	ReachScanned bool `json:"reach_scanned"`
	// Unread lists the manifests found that no parser reads: their packages
	// are missing from Assets, so the inventory of this source is short.
	Unread   []string        `json:"unread,omitempty"`
	Assets   []scan.Asset    `json:"assets"`
	Deps     []scan.Dep      `json:"deps,omitempty"`
	Findings []reach.Finding `json:"findings,omitempty"`
	Vulns    []osv.Vuln      `json:"vulns,omitempty"`
}

// Result is one run of `scan all`: every source, sorted by name.
type Result struct {
	Sources []Snapshot `json:"sources"`
}

// Node kinds and edge kinds.
const (
	KindRepo, KindService, KindManifest, KindPackage, KindImage, KindVuln, KindSymbol = "repo", "service", "manifest", "package", "image", "vulnerability", "symbol"

	Contains  = "CONTAINS"   // repo -> manifest
	Declares  = "DECLARES"   // manifest -> package it pins (attrs: the asset; direct true, false or absent)
	DependsOn = "DEPENDS_ON" // package -> package, from a lockfile
	Includes  = "INCLUDES"   // image -> package installed in it
	Affects   = "AFFECTS"    // vulnerability -> package version
	Calls     = "CALLS"      // repo -> vulnerable function its code reaches
	Runs      = "RUNS"       // service -> image
	BuiltFrom = "BUILT_FROM" // service -> repo
)

// Node is one thing. Key is "<kind prefix>:<identity>" and is unique.
type Node struct {
	Key   string          `json:"key"`
	Kind  string          `json:"kind"`
	Name  string          `json:"name"`
	Attrs json.RawMessage `json:"attrs,omitempty"`
}

// Edge is one typed link. By says what established it (a manifest's file
// name, the lockfile's full path for DEPENDS_ON, "syft", "osv:<id>",
// "govulncheck", "config"); ScannedAt says when.
type Edge struct {
	Src       string          `json:"src"`
	Dst       string          `json:"dst"`
	Kind      string          `json:"kind"`
	By        string          `json:"by"`
	ScannedAt time.Time       `json:"scanned_at"`
	Attrs     json.RawMessage `json:"attrs,omitempty"`
}

// PackageKey is the key of a package version: a package URL without qualifiers.
func PackageKey(ecosystem, pkg, version string) string {
	return "pkg:" + strings.ToLower(ecosystem) + "/" + pkg + "@" + version
}

// VulnKey is the key of a vulnerability: its CVE id, or the database's own
// id when it has no CVE.
func VulnKey(id string) string { return "vuln:" + id }

// Build turns scan results into the graph. The same Result always gives the
// same nodes and edges, in the same order.
func Build(r Result) ([]Node, []Edge) {
	nodes := map[string]Node{}
	edges := map[string]Edge{}
	node := func(key, kind, name string, attrs any) {
		if _, ok := nodes[key]; ok {
			return
		}
		n := Node{Key: key, Kind: kind, Name: name}
		if attrs != nil {
			n.Attrs, _ = json.Marshal(attrs)
		}
		nodes[key] = n
	}
	edge := func(at time.Time, src, dst, kind, by string, attrs any) {
		e := Edge{Src: src, Dst: dst, Kind: kind, By: by, ScannedAt: at.UTC()}
		if attrs != nil {
			e.Attrs, _ = json.Marshal(attrs)
		}
		// One edge per pair, kind and origin; the first one found is kept.
		if _, ok := edges[src+"\x00"+dst+"\x00"+kind+"\x00"+by]; !ok {
			edges[src+"\x00"+dst+"\x00"+kind+"\x00"+by] = e
		}
	}
	for _, s := range r.Sources {
		repo := "repo:" + s.Name
		node(repo, KindRepo, s.Name, map[string]any{"owner": s.Owner, "commit": s.Commit, "stale": s.Stale, "error": s.Error})
		service := ""
		if s.Service != "" {
			service = "service:" + s.Service
			node(service, KindService, s.Service, map[string]string{"owner": s.Owner})
			edge(s.ScannedAt, service, repo, BuiltFrom, "config", nil)
		}
		// version of each package name per manifest, and per folder, to resolve dependency names
		pinned, inDir := map[string][]scan.Asset{}, map[string][]scan.Asset{}
		// name is a package name in the form its registry compares names in
		name := func(eco, n string) string {
			if eco == "pypi" {
				return scan.PEP503(n)
			}
			return strings.ToLower(n)
		}
		for _, a := range s.Assets {
			pkg := PackageKey(a.Ecosystem, a.Package, a.Version)
			node(pkg, KindPackage, a.Package+"@"+a.Version, map[string]string{"ecosystem": a.Ecosystem, "package": a.Package, "version": a.Version})
			if image, ok := strings.CutPrefix(a.Source, "image:"); ok {
				key := "image:" + image
				node(key, KindImage, image, nil)
				edge(s.ScannedAt, key, pkg, Includes, "syft", a)
				if service != "" {
					edge(s.ScannedAt, service, key, Runs, "config", nil)
				}
				continue
			}
			manifest := "manifest:" + s.Name + "/" + a.Source
			node(manifest, KindManifest, s.Name+"/"+a.Source, nil)
			edge(s.ScannedAt, repo, manifest, Contains, "scan", nil)
			edge(s.ScannedAt, manifest, pkg, Declares, lastSegment(a.Source), a)
			n := name(a.Ecosystem, a.Package)
			pinned[a.Source+"\x00"+n] = append(pinned[a.Source+"\x00"+n], a)
			inDir[path.Dir(a.Source)+"\x00"+n] = append(inDir[path.Dir(a.Source)+"\x00"+n], a)
		}
		// A name the pair's own lockfile no longer pins was merged by Scan
		// into another lockfile of the folder (one install, two files).
		// A dep names no ecosystem, so look in the bucket of each form and keep
		// the assets whose own ecosystem puts the dep name in that form.
		find := func(m map[string][]scan.Asset, prefix, dep string) (out []scan.Asset) {
			forms := []string{strings.ToLower(dep)}
			if p := scan.PEP503(dep); p != forms[0] {
				forms = append(forms, p)
			}
			for _, f := range forms {
				for _, a := range m[prefix+f] {
					if name(a.Ecosystem, dep) == f {
						out = append(out, a)
					}
				}
			}
			return out
		}
		resolve := func(source, dep string) []scan.Asset {
			if as := find(pinned, source+"\x00", dep); as != nil {
				return as
			}
			return find(inDir, path.Dir(source)+"\x00", dep)
		}
		for _, d := range s.Deps {
			for _, from := range resolve(d.Source, d.From) {
				for _, to := range resolve(d.Source, d.To) {
					if from.Ecosystem != to.Ecosystem {
						continue // the folder fallback can meet another ecosystem's package of that name
					}
					edge(s.ScannedAt, PackageKey(from.Ecosystem, from.Package, from.Version), PackageKey(to.Ecosystem, to.Package, to.Version), DependsOn, s.Name+"/"+d.Source, nil)
				}
			}
		}
		eco := map[string]string{} // package version -> ecosystem, for this source
		for _, a := range s.Assets {
			eco[a.Source+"\x00"+a.Package+"\x00"+a.Version] = a.Ecosystem
		}
		for _, v := range s.Vulns {
			e, ok := eco[v.Source+"\x00"+v.Package+"\x00"+v.Version]
			if !ok {
				continue // an entry for a package this snapshot does not hold
			}
			for _, id := range vulnIDs(v) {
				node(VulnKey(id), KindVuln, id, nil)
				edge(s.ScannedAt, VulnKey(id), PackageKey(e, v.Package, v.Version), Affects, "osv:"+v.ID, map[string]string{"fixed": v.Fixed})
			}
		}
		for _, f := range s.Findings {
			found := strings.TrimPrefix(f.FoundVersion, "v")
			if _, ok := eco[f.Source+"\x00"+f.Module+"\x00"+found]; ok {
				node(VulnKey(f.CVE), KindVuln, f.CVE, nil)
				edge(s.ScannedAt, VulnKey(f.CVE), PackageKey("go", f.Module, found), Affects, "govulncheck", map[string]string{"fixed": strings.TrimPrefix(f.FixedVersion, "v")})
			}
			for _, sym := range f.Symbols {
				key := "symbol:" + f.Module + "#" + sym
				node(key, KindSymbol, sym, map[string]string{"module": f.Module})
				edge(s.ScannedAt, repo, key, Calls, "govulncheck", map[string]string{"cve": f.CVE})
			}
		}
	}
	ns := make([]Node, 0, len(nodes))
	for _, n := range nodes {
		ns = append(ns, n)
	}
	sort.Slice(ns, func(i, j int) bool { return ns[i].Key < ns[j].Key })
	es := make([]Edge, 0, len(edges))
	for _, e := range edges {
		es = append(es, e)
	}
	sort.Slice(es, func(i, j int) bool {
		a, b := es[i], es[j]
		return a.Src+"\x00"+a.Dst+"\x00"+a.Kind+"\x00"+a.By < b.Src+"\x00"+b.Dst+"\x00"+b.Kind+"\x00"+b.By
	})
	return ns, es
}

// vulnIDs are the CVE ids of an OSV entry, or its own id when it has none.
func vulnIDs(v osv.Vuln) []string {
	if len(v.CVEs) > 0 {
		return v.CVEs
	}
	return []string{v.ID}
}

func lastSegment(path string) string { return path[strings.LastIndex(path, "/")+1:] }

// Inventory reads the scanned assets back out of the graph: one per
// DECLARES or INCLUDES edge, sorted by name. It is the worker's inventory.
func Inventory(edges []Edge) ([]scan.Asset, error) {
	var out []scan.Asset
	seen := map[string]bool{}
	for _, e := range edges {
		if e.Kind != Declares && e.Kind != Includes {
			continue
		}
		var a scan.Asset
		if err := json.Unmarshal(e.Attrs, &a); err != nil {
			return nil, err
		}
		if !seen[a.Name] {
			seen[a.Name] = true
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Reports gathers every source's code-scan findings and OSV entries into
// the two reports the worker loads.
func Reports(r Result) (reach.Report, osv.Report) {
	findings := reach.Report{Scanner: "scan all", Findings: []reach.Finding{}}
	vulns := osv.Report{Database: osv.Host, Vulns: []osv.Vuln{}}
	for _, s := range r.Sources {
		findings.Findings = append(findings.Findings, s.Findings...)
		vulns.Vulns = append(vulns.Vulns, s.Vulns...)
	}
	return findings, vulns
}
