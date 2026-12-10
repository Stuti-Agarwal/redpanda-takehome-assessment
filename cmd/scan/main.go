// Repository checks, run by hand or in CI: `scan inventory` builds the inventory file from a repository's dependency manifests.
// main only picks the subcommand; each subcommand lives in its own file and parses its own flags.
// Reads files only; never runs anything from the repository it scans.

package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

// commands maps a subcommand to its implementation. Add one line per command.
var commands = map[string]func(args []string) error{
	"inventory": inventory,
}

func main() {
	if len(os.Args) < 2 || commands[os.Args[1]] == nil {
		names := make([]string, 0, len(commands))
		for n := range commands {
			names = append(names, n)
		}
		sort.Strings(names)
		fmt.Fprintf(os.Stderr, "usage: scan <%s> [flags]\n", strings.Join(names, "|"))
		os.Exit(2)
	}
	if err := commands[os.Args[1]](os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "scan:", err)
		os.Exit(1)
	}
}
