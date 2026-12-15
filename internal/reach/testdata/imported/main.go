// Fixture: imports golang.org/x/text/language at a vulnerable version but never calls a vulnerable function.
package main

import (
	"fmt"

	"golang.org/x/text/language"
)

func main() {
	fmt.Println(language.English)
}
