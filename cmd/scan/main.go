// Entry point for the repository scanner: `scan <command> [flags]`.
// Each command lives in its own file and exposes run<Command>(args) error; this file only dispatches.
// Commands write a file for the pipeline to read; none of them talks to the broker or the database.

package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: scan reach -repo <path> [-out reach.json]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "reach":
		err = runReach(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "scan:", err)
		os.Exit(1)
	}
}
