// Repository checks, run by hand or in CI: `scan inventory` builds the inventory from dependency manifests, `scan reach` records which CVEs the code can call into, `scan image` lists an image's packages, `scan vulns` asks OSV about the exact versions found.
// main only picks the subcommand; each subcommand lives in its own file and parses its own flags.
// `inventory` only reads files; `reach` builds the repository with the Go toolchain, so run it on trusted code only.

package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

// commands maps a subcommand to its implementation. Add one line per command.
var commands = map[string]func(args []string) error{
	"all":       all,
	"inventory": inventory,
	"keys":      keys,
	"load":      load,
	"query":     query,
	"reach":     runReach,
	"image":     image,
	"vulns":     vulns,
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
