package graph

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"cvetriage/db"
	"cvetriage/internal/cve"
	"cvetriage/internal/match"
	"cvetriage/internal/osv"
	"cvetriage/internal/reach"
	"cvetriage/internal/scan"
)

var at = time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)

func asset(repo, source, eco, pkg, version string, direct bool) scan.Asset {
	return scan.Asset{Asset: match.Asset{Name: repo + "/" + source + ":" + pkg + "@" + version, Product: pkg, Version: version,
		Ecosystem: eco, Package: pkg, Source: source, Repo: repo}, Direct: &direct}
}

// Two repositories pin x/text at different versions, one calls the
// vulnerable function; a third holds a Python lockfile with a diamond and a
// cycle; one service also runs an image.
func fixture() Result {
	img := scan.Asset{Asset: match.Asset{Name: "image:alpine:3.14.0@sha256:aa:apk-tools@2.12.5-r1", Product: "apk-tools", Version: "2.12.5-r1",
		Ecosystem: "apk", Package: "apk-tools", Source: "image:alpine:3.14.0@sha256:aa", Repo: "payments"}}
	return Result{Sources: []Snapshot{
		{Name: "payments", Owner: "team-pay", Service: "checkout", ScannedAt: at, ReachScanned: true, VulnsChecked: true,
			Assets: []scan.Asset{asset("payments", "go.mod", "go", "golang.org/x/text", "0.3.5", true), img},
			Findings: []reach.Finding{{CVE: "CVE-2021-38561", Repo: "payments", Source: "go.mod", Module: "golang.org/x/text",
				FoundVersion: "v0.3.5", FixedVersion: "v0.3.7", Reachable: cve.Yes, Symbols: []string{"language.Parse"}}},
			Vulns: []osv.Vuln{
				{Repo: "payments", Source: "go.mod", Package: "golang.org/x/text", Version: "0.3.5", ID: "GO-2021-0113", CVEs: []string{"CVE-2021-38561"}, Fixed: "0.3.7"},
				{Repo: "payments", Source: "image:alpine:3.14.0@sha256:aa", Package: "apk-tools", Version: "2.12.5-r1", ID: "ALPINE-CVE-2021-36159", CVEs: []string{"CVE-2021-36159"}, Fixed: "2.12.6-r0"},
			}},
		{Name: "reports", Owner: "team-data", ScannedAt: at, VulnsChecked: true,
			Assets: []scan.Asset{
				asset("reports", "app/poetry.lock", "pypi", "flask", "3.0.0", true),
				asset("reports", "app/poetry.lock", "pypi", "jinja2", "3.1.2", false),
				asset("reports", "app/poetry.lock", "pypi", "markupsafe", "2.1.3", false),
				asset("reports", "app/poetry.lock", "pypi", "werkzeug", "3.0.1", false),
			},
			Deps: []scan.Dep{
				{Source: "app/poetry.lock", From: "flask", To: "jinja2"}, {Source: "app/poetry.lock", From: "flask", To: "werkzeug"},
				{Source: "app/poetry.lock", From: "jinja2", To: "markupsafe"}, {Source: "app/poetry.lock", From: "werkzeug", To: "markupsafe"},
				{Source: "app/poetry.lock", From: "markupsafe", To: "jinja2"}, // a cycle
				{Source: "app/poetry.lock", From: "flask", To: "not-in-the-lockfile"},
			},
			Vulns: []osv.Vuln{{Repo: "reports", Source: "app/poetry.lock", Package: "jinja2", Version: "3.1.2", ID: "GHSA-h5c8-rqwp-cp95", CVEs: []string{"CVE-2024-22195"}, Fixed: "3.1.3"}}},
		{Name: "search", Owner: "team-find", Service: "search-api", ScannedAt: at, ReachScanned: true, VulnsChecked: true, Stale: true, Error: "clone failed",
			Assets: []scan.Asset{asset("search", "go.mod", "go", "golang.org/x/text", "0.3.6", true)},
			Findings: []reach.Finding{{CVE: "CVE-2021-38561", Repo: "search", Source: "go.mod", Module: "golang.org/x/text",
				FoundVersion: "v0.3.6", FixedVersion: "v0.3.7", Reachable: cve.No}}},
	}}
}

func TestBuild(t *testing.T) {
	nodes, edges := Build(fixture())
	got := map[string]string{}
	for _, e := range edges {
		got[e.Src+" "+e.Kind+" "+e.Dst+" by "+e.By] = "seen"
		if !e.ScannedAt.Equal(at) {
			t.Errorf("%v: scan time %v", e, e.ScannedAt)
		}
	}
	for edge, by := range map[string]string{
		"repo:payments CONTAINS manifest:payments/go.mod":                     "scan",
		"manifest:payments/go.mod DECLARES pkg:go/golang.org/x/text@0.3.5":    "go.mod",
		"pkg:pypi/flask@3.0.0 DEPENDS_ON pkg:pypi/jinja2@3.1.2":               "reports/app/poetry.lock",
		"image:alpine:3.14.0@sha256:aa INCLUDES pkg:apk/apk-tools@2.12.5-r1":  "syft",
		"vuln:CVE-2021-38561 AFFECTS pkg:go/golang.org/x/text@0.3.5":          "govulncheck",
		"vuln:CVE-2021-38561 AFFECTS pkg:go/golang.org/x/text@0.3.6":          "govulncheck",
		"vuln:CVE-2024-22195 AFFECTS pkg:pypi/jinja2@3.1.2":                   "osv:GHSA-h5c8-rqwp-cp95",
		"repo:payments CALLS symbol:golang.org/x/text#language.Parse":         "govulncheck",
		"service:checkout RUNS image:alpine:3.14.0@sha256:aa":                 "config",
		"service:checkout BUILT_FROM repo:payments":                           "config",
		"vuln:CVE-2021-36159 AFFECTS pkg:apk/apk-tools@2.12.5-r1":             "osv:ALPINE-CVE-2021-36159",
		"manifest:reports/app/poetry.lock DECLARES pkg:pypi/markupsafe@2.1.3": "poetry.lock",
		"pkg:pypi/markupsafe@2.1.3 DEPENDS_ON pkg:pypi/jinja2@3.1.2":          "reports/app/poetry.lock",
		"repo:reports CONTAINS manifest:reports/app/poetry.lock":              "scan",
		"service:search-api BUILT_FROM repo:search":                           "config",
		"manifest:search/go.mod DECLARES pkg:go/golang.org/x/text@0.3.6":      "go.mod",
		"repo:search CONTAINS manifest:search/go.mod":                         "scan",
		"pkg:pypi/werkzeug@3.0.1 DEPENDS_ON pkg:pypi/markupsafe@2.1.3":        "reports/app/poetry.lock",
		"pkg:pypi/jinja2@3.1.2 DEPENDS_ON pkg:pypi/markupsafe@2.1.3":          "reports/app/poetry.lock",
		"pkg:pypi/flask@3.0.0 DEPENDS_ON pkg:pypi/werkzeug@3.0.1":             "reports/app/poetry.lock",
		"manifest:reports/app/poetry.lock DECLARES pkg:pypi/flask@3.0.0":      "poetry.lock",
		"manifest:reports/app/poetry.lock DECLARES pkg:pypi/jinja2@3.1.2":     "poetry.lock",
		"manifest:reports/app/poetry.lock DECLARES pkg:pypi/werkzeug@3.0.1":   "poetry.lock",
		"vuln:CVE-2021-38561 AFFECTS pkg:go/golang.org/x/text@0.3.5\x00":      "osv:GO-2021-0113",
	} {
		if edge = strings.TrimSuffix(edge, "\x00"); got[edge+" by "+by] == "" {
			t.Errorf("no edge %q by %q", edge, by)
		}
	}
	if len(edges) != 24 {
		t.Errorf("%d edges, want 24 (a dependency on a package the lockfile does not pin makes none)", len(edges))
	}
	kinds := map[string]int{}
	for _, n := range nodes {
		kinds[n.Kind]++
	}
	if want := map[string]int{"repo": 3, "service": 2, "manifest": 3, "package": 7, "image": 1, "vulnerability": 3, "symbol": 1}; !reflect.DeepEqual(kinds, want) {
		t.Errorf("nodes by kind: %v, want %v", kinds, want)
	}
	// Same input, same output; and the order of sources does not matter.
	r := fixture()
	r.Sources[0], r.Sources[2] = r.Sources[2], r.Sources[0]
	n2, e2 := Build(r)
	if !reflect.DeepEqual(nodes, n2) || !reflect.DeepEqual(edges, e2) {
		t.Error("Build depends on the order of sources")
	}

	inv, err := Inventory(edges)
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, s := range fixture().Sources {
		for _, a := range s.Assets {
			want = append(want, a.Name)
		}
	}
	var names []string
	for _, a := range inv {
		names = append(names, a.Name)
	}
	if len(names) != len(want) || names[0] != "image:alpine:3.14.0@sha256:aa:apk-tools@2.12.5-r1" || inv[1].Repo != "payments" || inv[1].Direct == nil {
		t.Errorf("inventory from the graph: %v", names)
	}
}

func open(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("TEST_DSN")
	if dsn == "" {
		t.Skip("TEST_DSN is not set")
	}
	ctx := context.Background()
	// A schema of its own, as in internal/store: the tests never touch real tables.
	const schema = "cvetriage_graph_test"
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, `DROP SCHEMA IF EXISTS `+schema+` CASCADE; CREATE SCHEMA `+schema+`;
DO $$ DECLARE r text; BEGIN
  FOREACH r IN ARRAY ARRAY['connect_rw', 'worker_ro', 'api_ro'] LOOP
    -- The store and graph test binaries run at the same time and can both create a role between the check and the create.
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = r) THEN
      BEGIN EXECUTE format('CREATE ROLE %I', r); EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END;
    END IF;
  END LOOP;
END $$;`); err != nil {
		t.Fatal(err)
	}
	files, _ := fs.Sub(db.Migrations, "migrations")
	conn := stdlib.OpenDBFromPool(pool)
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	})
	p, err := goose.NewProvider(goose.DialectPostgres, conn, files)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Up(ctx); err != nil {
		t.Fatal(err)
	}
	return &Store{Pool: pool}
}

func load(t *testing.T, s *Store, r Result) {
	t.Helper()
	if err := s.Load(context.Background(), r, [][2]string{{"product", "text"}}); err != nil {
		t.Fatal(err)
	}
}

func TestQueries(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	load(t, s, fixture())
	load(t, s, fixture()) // a second load replaces the first

	got, err := s.BlastRadius(ctx, "CVE-2021-38561")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("blast radius: %+v", got)
	}
	pay, search := got[0], got[1]
	if pay.Repo != "payments" || pay.Version != "0.3.5" || pay.Owner != "team-pay" || !reflect.DeepEqual(pay.Services, []string{"checkout"}) ||
		pay.Fixed != "0.3.7" || pay.Stale || !pay.ScannedAt.Equal(at) || pay.Direct == nil || !*pay.Direct ||
		!reflect.DeepEqual(pay.Path, []string{"vuln:CVE-2021-38561", "pkg:go/golang.org/x/text@0.3.5", "manifest:payments/go.mod", "repo:payments"}) {
		t.Errorf("payments: %+v", pay)
	}
	if search.Repo != "search" || search.Version != "0.3.6" || !search.Stale || search.LinkedBy != "govulncheck" || search.Asset != "search/go.mod:golang.org/x/text@0.3.6" {
		t.Errorf("search: %+v", search)
	}
	// An image has no repository of its own; the service that runs it is named.
	img, err := s.BlastRadius(ctx, "CVE-2021-36159")
	if err != nil || len(img) != 1 || img[0].Image != "alpine:3.14.0@sha256:aa" || !reflect.DeepEqual(img[0].Services, []string{"checkout"}) || img[0].Repo != "payments" {
		t.Errorf("image: %+v %v", img, err)
	}
	// service -> repository -> service is a loop over BUILT_FROM: no path goes round it.
	steps, err := s.walk(ctx, VulnKey("CVE-2021-36159"), []string{Affects, BuiltFrom}, []string{Declares, Includes, Contains, Runs, BuiltFrom}, MaxDepth)
	if err != nil || len(steps) != 4 {
		t.Errorf("walk: %d steps (%v), want 4: package, image, service, repository", len(steps), err)
	}
	if none, err := s.BlastRadius(ctx, "CVE-1999-0001"); err != nil || len(none) != 0 {
		t.Errorf("unknown CVE: %v %v", none, err)
	}

	open, err := s.OpenCVEs(ctx, "payments")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(ids(open)) != "[CVE-2021-36159 apk-tools@2.12.5-r1 CVE-2021-38561 golang.org/x/text@0.3.5]" || open[0].Fixed != "2.12.6-r0" {
		t.Errorf("open CVEs of payments: %+v", open)
	}
	if open, _ := s.OpenCVEs(ctx, "reports"); fmt.Sprint(ids(open)) != "[CVE-2024-22195 jinja2@3.1.2]" {
		t.Errorf("open CVEs of reports: %+v", open)
	}

	// Diamond (flask needs markupsafe through jinja2 and through werkzeug)
	// and cycle (markupsafe <-> jinja2): each dependent once, shortest path.
	deps, err := s.Dependents(ctx, "pkg:pypi/markupsafe@2.1.3", "")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(deps)
	want := `[{"package":"pkg:pypi/jinja2@3.1.2","depth":1,"path":["pkg:pypi/jinja2@3.1.2","pkg:pypi/markupsafe@2.1.3"]},` +
		`{"package":"pkg:pypi/werkzeug@3.0.1","depth":1,"path":["pkg:pypi/werkzeug@3.0.1","pkg:pypi/markupsafe@2.1.3"]},` +
		`{"package":"pkg:pypi/flask@3.0.0","depth":2,"path":["pkg:pypi/flask@3.0.0","pkg:pypi/jinja2@3.1.2","pkg:pypi/markupsafe@2.1.3"]}]`
	if string(b) != want {
		t.Errorf("dependents:\n got %s\nwant %s", b, want)
	}
	if scoped, _ := s.Dependents(ctx, "pkg:pypi/markupsafe@2.1.3", "another/poetry.lock"); len(scoped) != 0 {
		t.Errorf("another lockfile's edges were followed: %v", scoped)
	}
}

// A stored row whose attrs do not decode is an error, not an answer with "no
// fix" or "no owner" in it.
func TestCorruptAttrs(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	for _, c := range []struct{ name, update string }{
		{"fix on the AFFECTS edge", `UPDATE edges SET attrs = '{"fixed": 1}' WHERE kind = 'AFFECTS'`},
		{"repository owner", `UPDATE nodes SET attrs = '{"owner": 1}' WHERE key = 'repo:payments'`},
	} {
		load(t, s, fixture())
		if _, err := s.Pool.Exec(ctx, c.update); err != nil {
			t.Fatal(err)
		}
		if got, err := s.BlastRadius(ctx, "CVE-2021-38561"); err == nil {
			t.Errorf("%s: blast radius gave %+v, want an error", c.name, got)
		}
	}
	// The first case's edge, as OpenCVEs reads it.
	load(t, s, fixture())
	if _, err := s.Pool.Exec(ctx, `UPDATE edges SET attrs = '{"fixed": 1}' WHERE kind = 'AFFECTS'`); err != nil {
		t.Fatal(err)
	}
	if got, err := s.OpenCVEs(ctx, "payments"); err == nil {
		t.Errorf("open CVEs gave %+v, want an error", got)
	}
}

// A load replaces each source's rows and deletes the rows of a source it no
// longer lists; an edge two sources hold is walked once.
func TestLoadFollowsTheConfig(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	full := fixture()
	// web runs the same image as payments: the image's edges are held twice.
	img := full.Sources[0].Assets[1]
	img.Repo = "web"
	full.Sources = append(full.Sources, Snapshot{Name: "web", Owner: "team-web", Service: "web-api", ScannedAt: at, VulnsChecked: true,
		Assets: []scan.Asset{img}, Vulns: []osv.Vuln{{Repo: "web", Source: img.Source, Package: "apk-tools", Version: "2.12.5-r1",
			ID: "ALPINE-CVE-2021-36159", CVEs: []string{"CVE-2021-36159"}, Fixed: "2.12.6-r0"}}})
	load(t, s, full)
	if v, err := s.Version(ctx); err != nil || v != 1 {
		t.Fatalf("version after one load: %d %v", v, err)
	}
	steps, err := s.walk(ctx, VulnKey("CVE-2021-36159"), []string{Affects}, []string{Includes}, MaxDepth)
	if err != nil || len(steps) != 2 {
		t.Errorf("a shared edge was walked more than once: %d steps (%v), want package and image", len(steps), err)
	}

	// payments now pins no Go module: only its rows change.
	full.Sources[0].Assets, full.Sources[0].Findings, full.Sources[0].Vulns = full.Sources[0].Assets[1:], nil, full.Sources[0].Vulns[1:]
	load(t, s, full)
	if v, _ := s.Version(ctx); v != 2 {
		t.Errorf("version after two loads: %d", v)
	}
	if got, err := s.BlastRadius(ctx, "CVE-2021-38561"); err != nil || len(got) != 1 || got[0].Repo != "search" {
		t.Errorf("x/text after payments dropped it: %+v %v", got, err)
	}
	if open, _ := s.OpenCVEs(ctx, "reports"); fmt.Sprint(ids(open)) != "[CVE-2024-22195 jinja2@3.1.2]" {
		t.Errorf("reports must keep its rows: %+v", open)
	}
	if img, err := s.BlastRadius(ctx, "CVE-2021-36159"); err != nil || len(img) != 1 || !reflect.DeepEqual(img[0].Services, []string{"checkout", "web-api"}) {
		t.Errorf("the image both run: %+v %v", img, err)
	}
	var orphan bool
	if err := s.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM nodes WHERE key = 'pkg:go/golang.org/x/text@0.3.5')`).Scan(&orphan); err != nil || orphan {
		t.Errorf("a node no edge touches was kept: %v %v", orphan, err)
	}

	// web is taken out of the config: its rows go, the image's other holder stays.
	load(t, s, Result{Sources: full.Sources[:len(full.Sources)-1]})
	if img, err := s.BlastRadius(ctx, "CVE-2021-36159"); err != nil || len(img) != 1 || !reflect.DeepEqual(img[0].Services, []string{"checkout"}) {
		t.Errorf("the image after web was dropped: %+v %v", img, err)
	}
	var left int
	if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM edges WHERE source = 'web'`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d edges of the dropped source left (%v)", left, err)
	}
	// A load with no graph (no -graph) keeps every source.
	load(t, s, Result{})
	if open, _ := s.OpenCVEs(ctx, "reports"); fmt.Sprint(ids(open)) != "[CVE-2024-22195 jinja2@3.1.2]" {
		t.Errorf("a keys-only load changed the graph: %+v", open)
	}
}

func ids(open []OpenCVE) (out []string) {
	for _, o := range open {
		out = append(out, o.ID, o.Package+"@"+o.Version)
	}
	return out
}

// The lookup exactly as enrich_route runs it, against keys built the way
// `scan load` builds them.
func TestConnectLookup(t *testing.T) {
	raw, err := os.ReadFile("../../connect/streams/enrich_route.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, after, found := strings.Cut(string(raw), "query: |\n")
	query, _, end := strings.Cut(after, "args_mapping:")
	if !found || !end || !strings.Contains(query, "inventory_keys") {
		t.Fatal("could not find the lookup query in enrich_route.yaml")
	}
	s := open(t)
	ctx := context.Background()
	lookup := func(vendors, products, stems, id, words, prefixes string) (loaded, vendor, product bool) {
		t.Helper()
		if err := s.Pool.QueryRow(ctx, query, vendors, products, stems, id, words, prefixes).Scan(&loaded, &vendor, &product); err != nil {
			t.Fatal(err)
		}
		return
	}
	if loaded, _, _ := lookup(`[]`, `[]`, `[]`, "", `[]`, `[]`); loaded {
		t.Error("an empty table reads as loaded")
	}
	keys := Keys([]match.Asset{
		{Name: "fw", Vendor: "Fortinet", Product: "FortiOS"},
		{Name: "r/package-lock.json:protobufjs@7.0.0", Product: "protobufjs", Package: "protobufjs"},
		{Name: "r/go.mod:x@1", Product: "text", Package: "golang.org/x/text"},
		{Name: "r/pom.xml:org.springframework:spring-core@6.1.0", Product: "spring-core", Package: "org.springframework:spring-core"},
		{Name: "vc", Vendor: "VMware", Product: "vCenter Server"},
	}, nil, []string{"CVE-2021-38561"})
	if err := s.Load(ctx, Result{}, keys); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name                                          string
		vendors, products, stems, id, words, prefixes string
		vendor, product                               bool
	}{
		{"product we run", `["fortinet"]`, `["fortios"]`, `["fortio"]`, "CVE-1", `[]`, `[]`, true, true},
		{"vendor only", `["fortinet"]`, `["fortiweb"]`, `["fortiweb"]`, "CVE-1", `[]`, `[]`, true, false},
		{"another spelling of a scanned package", `["protobufjsproject"]`, `["protobufjsx"]`, `["protobuf"]`, "CVE-1", `[]`, `[]`, false, true},
		{"a common word is no stem", `[]`, `["x"]`, `["text"]`, "CVE-1", `[]`, `[]`, false, false},
		{"found by a scan", `[]`, `["na"]`, `[]`, "CVE-2021-38561", `[]`, `[]`, false, true},
		{"not ours", `["initech"]`, `["tps"]`, `["tpsreport"]`, "CVE-1", `[]`, `[]`, false, false},
		{"no product entries", `[]`, `[]`, `[]`, "CVE-1", `[]`, `[]`, false, false},
		{"a package's first word is a word of the product", `["spring"]`, `["springframework"]`, `["springframework"]`, "CVE-1", `["spring/spring", "spring/framework"]`, `["spring/springframework"]`, false, true},
		{"the same words under a vendor that does not own the package", `["initech"]`, `["springframework"]`, `["springframework"]`, "CVE-1", `["initech/spring", "initech/framework"]`, `["initech/springframework"]`, false, false},
		{"the product is a product's leading words, same vendor", `["vmware"]`, `["vcenter"]`, `["vcenter"]`, "CVE-1", `["vmware/vcenter"]`, `["vmware/vcenter"]`, true, true},
		{"the leading words under another vendor", `["initech"]`, `["vcenter"]`, `["vcenter"]`, "CVE-1", `["initech/vcenter"]`, `["initech/vcenter"]`, false, false},
	} {
		loaded, vendor, product := lookup(c.vendors, c.products, c.stems, c.id, c.words, c.prefixes)
		if !loaded || vendor != c.vendor || product != c.product {
			t.Errorf("%s: loaded %v vendor %v product %v", c.name, loaded, vendor, product)
		}
	}
}

// The worker (match.Inventory.Candidates) and the router (the word keys,
// looked up with the words enrich_route builds: vendor/word for each word of
// the product) must reach the same first-word candidates.
func TestWordKeysAgree(t *testing.T) {
	pkg := func(name, eco string) match.Asset {
		return match.Asset{Name: "r/lock:" + name, Product: name, Package: name, Ecosystem: eco}
	}
	assets := []match.Asset{pkg("org.springframework:spring-core", "maven"), pkg("com.github.docker-java:docker-java", "maven"),
		pkg("com.vaadin.external.google:android-json", "maven"), pkg("io.micronaut.grpc:micronaut-protobuff-json-support", "maven"),
		pkg("org.apache.tomcat.embed:tomcat-embed-core", "maven"), pkg("github.com/spf13/cobra", "go"), pkg("express", "npm")}
	aliases := map[string]string{"apache": "apachesoftwarefoundation"}
	inv, err := match.New(assets, aliases)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[[2]string]bool{}
	for _, k := range Keys(assets, aliases, nil) {
		keys[k] = true
	}
	words := regexp.MustCompile(`[\p{L}\p{Nd}]+`) // as enrich_route splits a product into words
	for _, c := range []struct {
		vendor, product string
		want            bool
	}{
		{"Spring", "Spring Framework", true},                  // through ownerAliases: springframework is spring
		{"VMware", "Spring Framework", false},                 // not the owner
		{"Docker", "Docker Desktop", false},                   // docker is not the whole segment dockerjava
		{"Apache Software Foundation", "Apache Tomcat", true}, // through the inventory's alias apache
		{"Google", "Android", true},                           // a known wrong agreement: google is a segment of the vaadin group; the model is asked
		{"micronaut-projects", "micronaut-grpc", false},       // a known loss (CVE-2026-81191): the GitHub organisation is not the group
		{"spf13", "Cobra CLI", true},                          // a Go owner, the host github.com dropped
		{"github", "Cobra CLI", false},                        // the host is no owner
		{"OpenJS Foundation", "Express Gateway", false},       // an unscoped npm package has no owner
		{"n/a", "Spring Framework", false},
	} {
		cands, _ := inv.Candidates([]string{c.vendor}, c.product)
		router := false
		for _, w := range words.FindAllString(strings.ToLower(c.product), -1) {
			router = router || keys[[2]string{"word", routerKey(c.vendor) + "/" + w}]
		}
		if (len(cands) > 0) != c.want || router != c.want {
			t.Errorf("%s / %s: worker %d candidates, router %v, want %v", c.vendor, c.product, len(cands), router, c.want)
		}
	}
}

// The router (the vendor, product and prefix keys, looked up with the names
// enrich_route cleans) and the worker (match.Inventory.Normalize and Lookup)
// must read every spelling in the alias table of seed/infrastructure.json
// alike: "Red Hat, Inc." is a vendor we buy from, and "Grafana OSS" a
// product we run, on both sides.
func TestAliasKeysAgree(t *testing.T) {
	b, err := os.ReadFile("../../seed/infrastructure.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Assets  []match.Asset     `json:"assets"`
		Aliases map[string]string `json:"aliases"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	// Names with letters outside ASCII, as CNAs write them in NVD's affected
	// data (Wärtsilä, in the 5 to 12 December 2026 change files): an asset
	// named so, and an alias so spelled for an asset named in ASCII.
	f.Assets = append(f.Assets, match.Asset{Name: "zurich-suite", Vendor: "Zürich Soft", Product: "Zürich Suite Server"},
		match.Asset{Name: "npl", Vendor: "Wartsila", Product: "Navi-Planner"})
	f.Aliases["wärtsilä"] = "wartsila"
	f.Aliases["zürichsoftag"] = "zürichsoft"
	inv, err := match.New(f.Assets, f.Aliases)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[[2]string]bool{}
	for _, k := range Keys(f.Assets, f.Aliases, nil) {
		keys[k] = true
	}
	// The rows the Connect test "names outside ASCII are cleaned as the
	// worker cleans them" finds enrich_route asking for.
	for _, k := range [][2]string{{"vendor", "wärtsilä"}, {"prefix", "wärtsilä/navi"}, {"prefix", "zürichsoft/zürichsuite"}} {
		if !keys[k] {
			t.Errorf("Keys has no row %v", k)
		}
	}
	// Every name a record could carry that either side might know, as the
	// record writes it: each alias and what it leads to, and each asset's
	// vendor, product and runs of leading words. The router looks a name up
	// as routerKey cleans it; the worker reads it as written.
	names := map[string]bool{}
	for from, to := range f.Aliases {
		names[from], names[to] = true, true
	}
	for _, a := range f.Assets {
		names[a.Vendor], names[a.Product] = true, true
		for _, w := range match.LeadingWords(a.Product) {
			names[w] = true
		}
	}
	delete(names, "")
	for v := range names {
		ours := false
		for _, a := range f.Assets {
			ours = ours || inv.Normalize(a.Vendor) == inv.Normalize(v)
		}
		if keys[[2]string{"vendor", routerKey(v)}] != ours {
			t.Errorf("vendor %s: router %v, worker %v", v, !ours, ours)
		}
		for p := range names {
			worker := len(inv.Lookup(v, p)) > 0
			if router := keys[[2]string{"product", routerKey(p)}] || keys[[2]string{"prefix", routerKey(v) + "/" + routerKey(p)}]; router != worker {
				t.Errorf("%s / %s: router %v, worker %v", v, p, router, worker)
			}
		}
	}
}

// A synthetic graph of 100 repositories with 1,000 packages each, to time
// the load and the three queries. Run with GRAPH_SCALE=1 and TEST_DSN set;
// the numbers are logged, and each query must stay under a second.
func TestScale(t *testing.T) {
	if os.Getenv("GRAPH_SCALE") == "" {
		t.Skip("GRAPH_SCALE is not set")
	}
	s := open(t)
	ctx := context.Background()
	const repos, perRepo, pool = 100, 1000, 5000
	var r Result
	for i := 0; i < repos; i++ {
		name := fmt.Sprintf("repo-%03d", i)
		snap := Snapshot{Name: name, Owner: "team", Service: "svc-" + name, ScannedAt: at, VulnsChecked: true}
		pkg := func(j int) string { return fmt.Sprintf("lib-%04d", (i*37+j)%pool) }
		for j := 0; j < perRepo-1; j++ {
			snap.Assets = append(snap.Assets, asset(name, "package-lock.json", "npm", pkg(j), "1.0.0", j < 20))
			// A chain (j needs j+1), a cross link (j needs j+7), and a cycle every 100.
			snap.Deps = append(snap.Deps, scan.Dep{Source: "package-lock.json", From: pkg(j), To: pkg(j + 1)}, scan.Dep{Source: "package-lock.json", From: pkg(j), To: pkg(j + 7)})
			if j%100 == 99 {
				snap.Deps = append(snap.Deps, scan.Dep{Source: "package-lock.json", From: pkg(j), To: pkg(j - 50)})
			}
			if j%20 == 0 {
				snap.Deps = append(snap.Deps, scan.Dep{Source: "package-lock.json", From: pkg(j), To: "hub"})
			}
		}
		// Every repository holds the hub package; one CVE affects it.
		snap.Assets = append(snap.Assets, asset(name, "package-lock.json", "npm", "hub", "1.0.0", false))
		snap.Vulns = []osv.Vuln{{Repo: name, Source: "package-lock.json", Package: "hub", Version: "1.0.0", ID: "GHSA-hub", CVEs: []string{"CVE-2026-0001"}, Fixed: "1.0.1"}}
		if i%10 == 0 {
			snap.Vulns = append(snap.Vulns, osv.Vuln{Repo: name, Source: "package-lock.json", Package: pkg(5), Version: "1.0.0", ID: "GHSA-rare", CVEs: []string{fmt.Sprintf("CVE-2026-1%03d", i)}})
		}
		r.Sources = append(r.Sources, snap)
	}
	start := time.Now()
	nodes, edges := Build(r)
	t.Logf("build: %d nodes, %d edges in %v", len(nodes), len(edges), time.Since(start).Round(time.Millisecond))
	start = time.Now()
	if err := s.Load(ctx, r, nil); err != nil {
		t.Fatal(err)
	}
	t.Logf("load: %v", time.Since(start).Round(time.Millisecond))
	if _, err := s.Pool.Exec(ctx, "ANALYZE nodes; ANALYZE edges"); err != nil {
		t.Fatal(err)
	}

	timed := func(name string, f func() (int, error)) {
		t.Helper()
		var worst time.Duration
		var n int
		for i := 0; i < 5; i++ {
			start := time.Now()
			var err error
			if n, err = f(); err != nil {
				t.Fatal(err)
			}
			worst = max(worst, time.Since(start))
		}
		t.Logf("%s: %d rows, slowest of 5 runs %v", name, n, worst.Round(100*time.Microsecond))
		if worst > time.Second {
			t.Errorf("%s took %v", name, worst)
		}
	}
	timed("blast radius of a CVE in a package every repository holds", func() (int, error) {
		got, err := s.BlastRadius(ctx, "CVE-2026-0001")
		if err == nil && len(got) != repos {
			err = fmt.Errorf("%d holders, want %d", len(got), repos)
		}
		return len(got), err
	})
	timed("blast radius of a CVE in one repository", func() (int, error) {
		got, err := s.BlastRadius(ctx, "CVE-2026-1010")
		return len(got), err
	})
	timed("open CVEs of one repository", func() (int, error) {
		got, err := s.OpenCVEs(ctx, "repo-010")
		if err == nil && len(got) < 2 {
			err = fmt.Errorf("open CVEs: %v", got)
		}
		return len(got), err
	})
	timed("dependents of the hub package, any lockfile", func() (int, error) {
		got, err := s.Dependents(ctx, "pkg:npm/hub@1.0.0", "")
		return len(got), err
	})
	timed("dependents of the hub package, one lockfile", func() (int, error) {
		got, err := s.Dependents(ctx, "pkg:npm/hub@1.0.0", "repo-010/package-lock.json")
		return len(got), err
	})
}

// routerKey cleans a name as enrich_route's request_map does; the Connect
// test "names outside ASCII are cleaned as the worker cleans them" checks
// that the YAML gives the keys this test expects.
func routerKey(s string) string { return notRouterKey.ReplaceAllString(strings.ToLower(s), "") }

var notRouterKey = regexp.MustCompile(`[^\p{L}\p{Nd}]`)

// A folder with poetry.lock and uv.lock: Scan keeps one asset per version
// both pin, from poetry.lock, so uv.lock's pairs must still reach it.
func TestBuildKeepsPairsOfAMergedLockfile(t *testing.T) {
	root := t.TempDir()
	for name, body := range map[string]string{
		"poetry.lock": "[[package]]\nname = \"rich\"\nversion = \"13.0.0\"\n\n[package.dependencies]\npygments = \">=2\"\n\n" +
			"[[package]]\nname = \"pygments\"\nversion = \"2.18.0\"\n",
		"uv.lock": "version = 1\n[[package]]\nname = \"rich\"\nversion = \"13.0.0\"\ndependencies = [\n    { name = \"markdown-it-py\" },\n    { name = \"pygments\" },\n]\n\n" +
			"[[package]]\nname = \"pygments\"\nversion = \"2.18.0\"\n\n" +
			"[[package]]\nname = \"markdown-it-py\"\nversion = \"3.0.0\"\ndependencies = [{ name = \"mdurl\" }]\n\n" +
			"[[package]]\nname = \"mdurl\"\nversion = \"0.1.2\"\n",
	} {
		if err := os.WriteFile(root+"/"+name, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	assets, deps, _, err := scan.ScanWithDeps(root, "r")
	if err != nil {
		t.Fatal(err)
	}
	_, edges := Build(Result{Sources: []Snapshot{{Name: "r", ScannedAt: at, Assets: assets, Deps: deps}}})
	got := map[string]bool{}
	for _, e := range edges {
		if e.Kind == DependsOn {
			got[e.Src+" > "+e.Dst] = true
		}
	}
	for _, want := range []string{
		"pkg:pypi/rich@13.0.0 > pkg:pypi/pygments@2.18.0",
		"pkg:pypi/rich@13.0.0 > pkg:pypi/markdown-it-py@3.0.0", // rich's asset is poetry.lock's, the pair uv.lock's
		"pkg:pypi/markdown-it-py@3.0.0 > pkg:pypi/mdurl@0.1.2",
	} {
		if !got[want] {
			t.Errorf("no edge %s in %v", want, got)
		}
	}
}

// PyPI compares names in PEP 503 form, so a pair naming typing-extensions
// reaches the asset written typing_extensions; npm names stay exact either way.
func TestBuildMatchesPyPINamesInPEP503Form(t *testing.T) {
	assets := []scan.Asset{
		asset("r", "poetry.lock", "pypi", "Pydantic", "2.0.0", true),
		asset("r", "poetry.lock", "pypi", "typing_extensions", "4.12.0", false),
		asset("r", "package-lock.json", "npm", "app", "1.0.0", true),
		asset("r", "package-lock.json", "npm", "a_b", "1.0.0", false),
		asset("r", "package-lock.json", "npm", "c-d", "1.0.0", false),
	}
	deps := []scan.Dep{
		{Source: "poetry.lock", From: "pydantic", To: "typing-extensions"},
		{Source: "package-lock.json", From: "app", To: "a-b"},
		{Source: "package-lock.json", From: "app", To: "c_d"},
	}
	_, edges := Build(Result{Sources: []Snapshot{{Name: "r", ScannedAt: at, Assets: assets, Deps: deps}}})
	got := map[string]bool{}
	for _, e := range edges {
		if e.Kind == DependsOn {
			got[e.Src+" > "+e.Dst] = true
		}
	}
	want := map[string]bool{"pkg:pypi/Pydantic@2.0.0 > pkg:pypi/typing_extensions@4.12.0": true}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("DEPENDS_ON edges %v, want %v", got, want)
	}
}
