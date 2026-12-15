// Fixture repository "payments": parses a language tag with golang.org/x/text v0.3.5.
// It calls language.Parse, the function CVE-2021-38561 is in, so a code scan finds a call path.

package main

import (
	"fmt"
	"os"

	"golang.org/x/text/language"
)

func main() {
	tag, err := language.Parse(os.Args[len(os.Args)-1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(tag)
}
