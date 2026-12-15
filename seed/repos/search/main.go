// Fixture repository "search": normalises a query with golang.org/x/text v0.3.6.
// The module version is affected by CVE-2021-38561, but nothing here calls language.Parse: a code scan finds the module and no call path.

package main

import (
	"fmt"
	"os"

	"golang.org/x/text/unicode/norm"
)

func main() {
	fmt.Println(norm.NFC.String(os.Args[len(os.Args)-1]))
}
