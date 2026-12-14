package match

import "testing"

func TestStem(t *testing.T) {
	for name, want := range map[string]string{
		// one row per rule
		"protobuf.js":                "protobuf", // punctuation, suffix js
		"protobufjs":                 "protobuf",
		"Next.js":                    "next",
		"next":                       "next",
		"requests":                   "request", // suffix s
		"node-fetch":                 "fetch",   // prefix node
		"python-dateutil":            "dateutil",
		"pyyaml":                     "yaml",
		"go-redis":                   "redi", // prefix go, then suffix s: a stem is a key, not a name
		"libxml2":                    "xml2",
		"@angular/compiler":          "compiler", // scope dropped
		"guzzlehttp/guzzle":          "guzzle",   // owner dropped
		"org.apache.commons:commons": "",         // Maven group dropped; what is left is a common word
		"Lodash_Template":            "lodashtemplate",
		// at least four characters must remain after an affix
		"vuejs": "vuej", // "vue" would be too short, so only the s goes
		"pyjwt": "pyjwt",
		"glass": "glas",
		// no candidates from short names or common words
		"vue":             "",
		"S3":              "",
		"server":          "",
		"@babel/core":     "",
		"utils":           "",
		"clients":         "",
		"golang.org/x/v2": "",
	} {
		if got := Stem(name); got != want {
			t.Errorf("Stem(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestCandidates(t *testing.T) {
	pkg := func(name, eco string) Asset {
		return Asset{Name: "repo/lock:" + name, Product: name, Package: name, Ecosystem: eco, Repo: "repo", Source: "lock"}
	}
	inv, err := New([]Asset{
		pkg("protobufjs", "npm"), pkg("next", "npm"), pkg("requests", "pypi"), pkg("google.golang.org/protobuf", "go"),
		pkg("core", "npm"),
		{Name: "fw", Product: "nextjs"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for product, want := range map[string]string{
		"protobuf.js": "protobufjs google.golang.org/protobuf",
		"Next.js":     "next", // the hand-written asset has no package and is never a candidate
		"request":     "requests",
		"Requests":    "", // spelled the same: a name match already
		"core.js":     "",
		"left-pad":    "",
	} {
		got := ""
		for i, a := range inv.Candidates(product) {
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
