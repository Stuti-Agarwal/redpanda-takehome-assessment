// `scan inventory -repo <path> [-merge seed/sbom.json] -out <file>`: write an inventory file from a repository's manifests.
// The output has the shape of seed/sbom.json, so INVENTORY_PATH can point at it for Connect and the worker alike.
// A manifest that cannot be read fails the command and writes nothing: a short inventory would hide exposure silently.

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	"cvetriage/internal/match"
	"cvetriage/internal/scan"
)

func inventory(args []string) error {
	fs := flag.NewFlagSet("inventory", flag.ContinueOnError)
	repo := fs.String("repo", "", "repository to scan (required)")
	merge := fs.String("merge", "", "existing inventory to keep: its assets and aliases come first")
	out := fs.String("out", "", "file to write (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *repo == "" || *out == "" {
		return errors.New("inventory: -repo and -out are required")
	}
	assets, err := scan.Scan(*repo)
	if err != nil {
		return err
	}
	b, err := build(assets, *merge)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, b, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "scan: %d assets from %s written to %s\n", len(assets), *repo, *out)
	return nil
}

// build returns the inventory file: the merged file's assets in their
// original order, then the scanned ones, which Scan already sorted.
func build(assets []scan.Asset, mergePath string) ([]byte, error) {
	// RawMessage keeps every field of the merged assets, known or not.
	file := struct {
		Assets  []json.RawMessage `json:"assets"`
		Aliases map[string]string `json:"aliases,omitempty"`
	}{Assets: []json.RawMessage{}}
	if mergePath != "" {
		b, err := os.ReadFile(mergePath)
		if err != nil {
			return nil, fmt.Errorf("read -merge file: %w", err)
		}
		if err := json.Unmarshal(b, &file); err != nil {
			return nil, fmt.Errorf("decode %s: %w", mergePath, err)
		}
	}
	for _, a := range assets {
		b, err := json.Marshal(a)
		if err != nil {
			return nil, err
		}
		file.Assets = append(file.Assets, b)
	}
	out, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return nil, err
	}
	out = append(out, '\n')
	// The worker refuses a file it cannot load, so refuse to write one.
	var check struct {
		Assets  []match.Asset     `json:"assets"`
		Aliases map[string]string `json:"aliases"`
	}
	if err := json.Unmarshal(out, &check); err != nil {
		return nil, err
	}
	if _, err := match.New(check.Assets, check.Aliases); err != nil {
		return nil, fmt.Errorf("inventory would not load: %w", err)
	}
	return out, nil
}
