// Tests for the bun.lock reader. The fixture's npm entries are copied from Redpanda Console's frontend/bun.lock (integrity hashes shortened); the workspace entry is added, that file has none.

package scan

import "testing"

func TestParseBunLock(t *testing.T) {
	got, err := parseBunLock([]byte(`{
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "dependencies": {
        "clsx": "^2.1.1",
        "string-width-cjs": "npm:string-width@^4.2.0",
      },
      "devDependencies": {
        "@babel/core": "^7.29.7",
      },
    },
  },
  "packages": {
    "@adobe/css-tools": ["@adobe/css-tools@4.4.4", "", {}, "sha512-Elp+"],

    "@babel/core": ["@babel/core@7.29.7", "", { "dependencies": { "semver": "^6.3.1", } }, "sha512-RgHB"],

    "clsx": ["clsx@2.1.1", "", {}, "sha512-eYm0"],

    "semver": ["semver@7.8.5", "", { "bin": { "semver": "bin/semver.js" } }, "sha512-Y7/K"],

    "string-width-cjs": ["string-width@4.2.3", "", {}, "sha512-wKyQ"],

    "@babel/core/semver": ["semver@6.3.1", "", { "bin": { "semver": "bin/semver.js" } }, "sha512-BR7V"],

    "ui-kit": ["ui-kit@workspace:packages/ui-kit"],

    "local-thing": ["local-thing@link:../local-thing"],

    "from-git": ["from-git@git+ssh://git@github.com/o/r.git#abc", {}, "o-r-abc"],
  }
}`))
	if err != nil {
		t.Fatal(err)
	}
	check(t, got, []want{
		{"adobe", "css-tools", "@adobe/css-tools", "4.4.4", "false"},
		{"babel", "core", "@babel/core", "7.29.7", "true"},
		{"", "clsx", "clsx", "2.1.1", "true"},
		// Two versions of one package: the nested copy is kept too.
		{"", "semver", "semver", "7.8.5", "false"},
		{"", "semver", "semver", "6.3.1", "false"},
		// Installed under an alias: listed under its real name.
		{"", "string-width", "string-width", "4.2.3", "true"},
	})

	for name, bad := range map[string]string{
		"not JSON":     `{"packages": `,
		"no packages":  `{"lockfileVersion": 1}`,
		"empty entry":  `{"packages": {"a": []}}`,
		"no version":   `{"packages": {"a": ["a@"]}}`,
		"scope only":   `{"packages": {"@s/a": ["@s/a"]}}`,
		"not a string": `{"packages": {"a": [1]}}`,
		"double comma": `{"packages": {"a": ["a@1.0.0"],,}}`,
	} {
		if _, err := parseBunLock([]byte(bad)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestStripTrailingCommasLeavesStringsAlone(t *testing.T) {
	in := `{"a": ["x, ]", "y\", }",], }`
	if got, want := string(stripTrailingCommas([]byte(in))), `{"a": ["x, ]", "y\", }"] }`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}
