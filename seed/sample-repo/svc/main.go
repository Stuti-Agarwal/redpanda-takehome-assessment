// A small service of the sample repository: it reads a language tag from its first argument and prints the canonical form.
// It pins an old golang.org/x/text on purpose and calls language.Parse, the function CVE-2021-38561 is in, so `scan reach` has a call path to find.
// It does not call language.ParseAcceptLanguage, so CVE-2022-32149 (same module) is reported as present but not reachable.

package main

import (
	"fmt"
	"os"

	"golang.org/x/text/language"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: svc <language-tag>")
		os.Exit(2)
	}
	tag, err := language.Parse(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(tag)
}
