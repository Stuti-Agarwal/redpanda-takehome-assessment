package match

import (
	"testing"

	"cvetriage/internal/cve"
)

// The rows are the records where the advisory text and the publisher's ranges
// disagreed, with the text ranges a saved run extracted and the publisher's
// ranges as publisherRanges passes them on. The comment after each want is the
// label.
func TestAffected(t *testing.T) {
	x := func(from, to string) cve.Range { return cve.Range{From: from, ToExcl: to} }
	i := func(from, to string) cve.Range { return cve.Range{From: from, ToIncl: to} }
	fortios := []cve.Range{i("7.4.0", "7.4.2"), i("7.2.0", "7.2.6"), i("7.0.0", "7.0.13"), i("6.4.0", "6.4.14"), i("6.2.0", "6.2.15"), i("6.0.0", "6.0.18"),
		x("6.0.0", "6.2.16"), x("6.4.0", "6.4.15"), x("7.0.0", "7.0.14"), x("7.2.0", "7.2.7"), x("7.4.0", "7.4.3")}
	var atlassian []cve.Range
	for _, v := range []string{"8.0.0", "8.1.0", "8.2.0", "8.3.0", "8.4.0", "8.5.0", "8.5.1", "8.5.2", "8.5.3"} {
		atlassian = append(atlassian, cve.Range{From: ">= " + v})
	}
	atlassian = append(atlassian, x("8.0.0", "8.5.4"))
	grafana := []cve.Range{i("11.6.0", "11.6.17"), i("12.0.0", "12.0.0"), i("12.4.0", "12.4.10"), i("13.0.0", "13.0.8")}
	for name, c := range map[string]struct {
		v         string
		text, pub []cve.Range
		fix       string
		want      cve.Tri
		openEnded bool
	}{
		"CVE-2024-21762 FortiOS 7.4.4: both sides close the 7.4 line below it": {"7.4.4",
			append(fortios[:5:5], cve.Range{From: "6.0"}), fortios, "", cve.No, false}, // no
		"CVE-2023-22527 Confluence 8.5.9: \">= 8.x\" branch starts set aside, the ADP range ends at 8.5.4": {"8.5.9",
			nil, atlassian, "", cve.No, false}, // no
		"CVE-2023-4966 Citrix: build numbers run backwards, the publisher says nothing": {"14.1.25",
			nil, []cve.Range{x("14.1", "8.50"), x("13.1", "49.15"), x("13.0", "92.19")}, "", cve.Unknown, false}, // no, unknown accepted
		"CVE-2021-26855 Exchange 2019: past the range": {"15.2.1544",
			nil, []cve.Range{x("15.02.0", "15.02.0221.018")}, "", cve.No, false}, // no
		"CVE-2026-112212 GitLab 17.3.2: text upper bounds only, the publisher's ranges start at 18.3": {"17.3.2",
			[]cve.Range{{ToExcl: "18.3"}, {ToExcl: "19.3.6"}}, []cve.Range{x("18.3", "19.3.6"), x("19.4", "19.4.3"), x("19.5", "19.5.1")}, "", cve.No, false}, // no
		"CVE-2026-15307 Django 4.2.11: the publisher lists only 5.2 and 6.0": {"4.2.11",
			[]cve.Range{{ToExcl: "5.2.17"}, {ToExcl: "6.0.8"}}, []cve.Range{x("6.0", "6.0.8"), x("5.2", "5.2.17")}, "", cve.Unknown, false}, // unknown
		"CVE-2026-15815 Grafana 11.1.4: the publisher starts at 11.6": {"11.1.4",
			nil, grafana, "", cve.Unknown, false}, // unknown
		"CVE-2025-4123 Grafana 11.1.4: \"going back to at least Grafana 8\"; the publisher's ranges start at its fixed builds": {"11.1.4",
			[]cve.Range{{From: "8"}}, []cve.Range{x("10.4.18+security-01", "10.4.19"), x("11.2.9+security-01", "11.2.10"), x("12.0.0+security-01", "12.0.1")}, "", cve.Yes, true}, // yes
		"CVE-2026-42530 nginx 1.26.2: the publisher lists only 1.31": {"1.26.2",
			nil, []cve.Range{x("1.31.0", "1.31.2")}, "", cve.Unknown, false}, // no, unknown accepted
		"CVE-2026-103004 next.js 14.1.0: the text bounds both ends, the publisher only the upper": {"14.1.0",
			[]cve.Range{i("16.3.0", "16.3.7")}, []cve.Range{{From: "< 16.3.8"}}, "", cve.No, false}, // no
		"CVE-2025-69223 aiohttp 3.9.3: \"3.13.2 and below\" read as a lower bound; the publisher's bound wins": {"3.9.3",
			[]cve.Range{{From: "3.13.2"}}, []cve.Range{{From: "< 3.13.3"}}, "", cve.Yes, false}, // yes
		"CVE-2026-21589 Confluence: \"All other versions\" does not compare, the text decides": {"8.5.9",
			[]cve.Range{{ToExcl: "5.10.0"}, {From: "9.2.26"}}, []cve.Range{{From: "All other versions"}}, "", cve.No, false}, // yes, unknown accepted
		"text \"2.0 and later\", the publisher lists only 1.x: its no is about another branch": {"2.4",
			[]cve.Range{{From: "2.0"}}, []cve.Range{x("1.0", "1.5")}, "", cve.Yes, true},
		"publisher \">= 2.0\", the text gives only 1.x": {"2.4",
			[]cve.Range{x("1.0", "1.5")}, []cve.Range{{From: ">= 2.0"}}, "", cve.Yes, true},
		"text \"2.0 and later\" closed by the fix 2.5 above v, the publisher lists only 1.x": {"2.4",
			[]cve.Range{{From: "2.0"}}, []cve.Range{x("1.0", "1.5")}, "2.5", cve.Yes, false},
		"text \"2.0 and later\" closed by the fix 2.4.1 below v on its line, the publisher lists only 1.x": {"2.4.3",
			[]cve.Range{{From: "2.0"}}, []cve.Range{x("1.0", "1.5")}, "2.4.1", cve.No, false},
		"Red Hat NEVRA: no ranges on either side": {"9.4", nil, nil, "", cve.Unknown, false},
		"Red Hat NEVRA bound does not compare":    {"1.20.1-10.el9", nil, []cve.Range{x("0", "2:1.20.1-28.el9_8.4")}, "", cve.Unknown, false},

		"lower bound only: affected to this day, no fix known": {"2.4", []cve.Range{{From: "2.0"}}, nil, "", cve.Yes, true},
		"lower bound only, release notes name 2.5":             {"2.4", []cve.Range{{From: "2.0"}}, nil, "2.5", cve.Yes, false},
		"lower bound only, at the fix release notes name":      {"2.5", []cve.Range{{From: "2.0"}}, nil, "2.5", cve.No, false},
		"release notes name a fix on an older line only":       {"3.1.0", []cve.Range{{From: "2.0"}}, nil, "2.9.5", cve.Yes, true},
		"release notes name a fix below v on its line":         {"2.9.7", []cve.Range{{From: "2.0"}}, nil, "2.9.5", cve.No, false},
		"open range above every closed one stays":              {"3.1", []cve.Range{x("1.0", "1.4"), {From: "3.0"}}, nil, "", cve.Yes, true},
		"open range and a closed one holding v: not open-ended": {"1.2",
			[]cve.Range{{From: "1.0"}}, []cve.Range{x("1.0", "1.4"), {From: "3.0"}}, "", cve.Yes, false},
		"open on both sides":                                  {"5.0", []cve.Range{{From: "4.0"}}, []cve.Range{{From: ">= 4.1"}}, "", cve.Yes, true},
		"text silent, the publisher says no":                  {"2.0", nil, []cve.Range{x("1.0", "1.5")}, "", cve.No, false},
		"text silent, the publisher says yes":                 {"1.2", nil, []cve.Range{x("1.0", "1.5")}, "", cve.Yes, false},
		"disagree, both bounded: the publisher":               {"1.2", []cve.Range{x("2.0", "2.5")}, []cve.Range{x("1.0", "1.5")}, "", cve.Yes, false},
		"disagree, only the text bounded: the text":           {"1.2", []cve.Range{x("2.0", "2.5")}, []cve.Range{{ToExcl: "1.5"}}, "", cve.No, false},
		"disagree, neither bounded at both ends: unknown":     {"1.2", []cve.Range{{ToExcl: "1.0"}}, []cve.Range{{ToExcl: "1.5"}}, "", cve.Unknown, false},
		"unlisted branch, text bounded at both ends says yes": {"4.2.11", []cve.Range{x("4.2.0", "4.2.20")}, []cve.Range{x("5.2", "5.2.17")}, "", cve.Yes, false},
		"publisher lists v's line from above it: no stands":   {"4.2.11", nil, []cve.Range{x("4.2.20", "4.2.25")}, "", cve.No, false},
		"build numbers in the text: the publisher decides":    {"14.1.25", []cve.Range{x("14.1", "8.50")}, []cve.Range{x("14.0", "14.2")}, "", cve.Yes, false},
	} {
		got, open := Affected(c.v, c.text, c.pub, c.fix)
		if got != c.want || open != c.openEnded {
			t.Errorf("%s: got %s open-ended %v, want %s %v", name, got, open, c.want, c.openEnded)
		}
	}
}

func TestFixFor(t *testing.T) {
	for _, c := range []struct {
		v     string
		fixes []string
		want  string
	}{
		{"5.3.10", []string{"5.4.1", "5.3.8"}, "5.3.8"},           // a backport on v's line decides
		{"5.3.10", []string{"5.3.12", "5.3.14"}, "5.3.14"},        // two fixes on v's line: the later one
		{"5.3.10", []string{"5.2.9", "5.5.0", "5.4.1"}, "5.4.1"},  // none on v's line: the lowest above v
		{"5.3.10", []string{"5.2.9"}, ""},                         // only below v on another line
		{"5.3.10", []string{"nightly", "5.4.1"}, "5.4.1"},         // a fix that does not compare is skipped
		{"5.3.10", []string{"5.3.10-rc1", "5.4.1"}, "5.3.10-rc1"}, // v's own line wins even unordered; Affected then says not known
		{"5.3.10", []string{"5.4.1-rc1", "5.4.1"}, "5.4.1"},       // above v: the release, not its candidate
		{"5.3.10", nil, ""},
	} {
		if got := FixFor(c.v, c.fixes); got != c.want {
			t.Errorf("FixFor(%s, %v) = %q, want %q", c.v, c.fixes, got, c.want)
		}
	}
}

func TestUnaffected(t *testing.T) {
	rs := []cve.Range{{From: "0", ToExcl: "6.10"}, {From: "6.12.93", ToIncl: "6.12.*"}, {From: "7.1", ToIncl: "*"}, {From: "6.11.2"}}
	for v, want := range map[string]bool{"6.9": true, "6.10": false, "6.12.92": false, "6.12.93": true, "6.12.200": true, "6.13.1": false, "6.120.1": false, "7.1": true, "8.0": true, "abc": false, "6.11.2": true, "6.11.3": false} {
		if got := Unaffected(v, rs); got != want {
			t.Errorf("Unaffected(%q) = %v, want %v", v, got, want)
		}
	}
}
