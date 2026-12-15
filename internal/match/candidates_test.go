package match

import (
	"encoding/json"
	"os"
	"testing"
)

// The rows are shared with Connect's copy of the rule (enrich_route's stem
// map, tested in connect/tests/enrich_route_test.yaml), so the two agree.
func TestStem(t *testing.T) {
	raw, err := os.ReadFile("../../connect/tests/stem_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		Affected []struct{ Product, Want string }
	}
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases.Affected) == 0 {
		t.Fatalf("stem_cases.json: %v", err)
	}
	for _, c := range cases.Affected {
		if got := Stem(c.Product); got != c.Want {
			t.Errorf("Stem(%q) = %q, want %q", c.Product, got, c.Want)
		}
	}
}

func TestCandidates(t *testing.T) {
	pkg := func(name, eco string) Asset {
		return Asset{Name: "repo/lock:" + name, Product: name, Package: name, Ecosystem: eco, Repo: "repo", Source: "lock"}
	}
	inv, err := New([]Asset{pkg("protobufjs", "npm"), pkg("next", "npm"), pkg("requests", "pypi"), pkg("google.golang.org/protobuf", "go"),
		pkg("core", "npm"), {Name: "fw", Product: "nextjs"}, pkg("org.springframework:spring-core", "maven"),
		pkg("org.apache.tomcat.embed:tomcat-embed-core", "maven"), pkg("Django", "pypi"), pkg("django-cms", "pypi")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The vendor a CVE record names with each product; the others have none.
	vendors := map[string]string{"Spring Framework": "Spring", "Apache Tomcat": "Apache"}
	for product, want := range map[string]string{
		"protobuf.js": "protobufjs google.golang.org/protobuf",
		"Next.js":     "next", // the hand-written asset has no package and is never a candidate
		"request":     "requests",
		"Requests":    "", // spelled the same: a name match already
		"core.js":     "",
		"left-pad":    "",
		// No stem and no asset of that name: the packages whose first word is a word of it.
		"Spring Framework": "org.springframework:spring-core",
		"Apache Tomcat":    "org.apache.tomcat.embed:tomcat-embed-core",
		"Django":           "", // a name match already, so django-cms is not asked
	} {
		got := ""
		cands, byWord := inv.Candidates([]string{vendors[product]}, product)
		if wantWord := product == "Spring Framework" || product == "Apache Tomcat"; byWord != wantWord {
			t.Errorf("Candidates(%q): byWord %v", product, byWord)
		}
		for i, a := range cands {
			if i > 0 {
				got += " "
			}
			got += a.Package
		}
		if got != want {
			t.Errorf("Candidates(%q) = %q, want %q", product, got, want)
		}
	}
}
