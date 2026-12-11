// `scan image -ref <image-or-tarball> -out <bom.cdx.json>`: list the packages inside a container image as CycloneDX JSON, for `scan inventory -sbom`.
// Runs syft, pinned by digest, as a container with no network. The image is read from the local Docker daemon or from a `docker save` tarball; nothing is pushed or pulled.
// The output names the image by reference and image id, which is how its assets are told apart from the same package in another image.

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"cvetriage/internal/scan"
)

// syft v1.57.2, by digest so the tag cannot be moved under us. The flags
// used are the ones `syft scan --help` of this version lists.
const syftImage = "anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a"

func image(args []string) error {
	fs := flag.NewFlagSet("image", flag.ContinueOnError)
	ref := fs.String("ref", "", "image in the local Docker daemon, or path to a `docker save` tarball (required)")
	out := fs.String("out", "", "CycloneDX file to write (required)")
	timeout := fs.Duration("timeout", 10*time.Minute, "give up after this long")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *ref == "" || *out == "" {
		return errors.New("image: -ref and -out are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	sbom, assets, err := imageSBOM(ctx, *ref)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, sbom, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "scan: %d packages in %s written to %s\n", len(assets), *ref, *out)
	return nil
}

// imageSBOM runs syft on an image of the local Docker daemon, or on a
// `docker save` tarball, and returns the CycloneDX document and its assets.
func imageSBOM(ctx context.Context, ref string) ([]byte, []scan.Asset, error) {
	if strings.HasPrefix(ref, "-") || strings.ContainsAny(ref, " \t\n") {
		return nil, nil, fmt.Errorf("image: %q is not an image reference or a file", ref)
	}
	var id string
	tarball := ""
	if info, err := os.Stat(ref); err == nil && info.Mode().IsRegular() {
		if tarball, err = filepath.Abs(ref); err != nil {
			return nil, nil, err
		}
	} else {
		b, err := exec.CommandContext(ctx, "docker", "image", "inspect", "--format", "{{.Id}}", ref).Output()
		if err != nil {
			return nil, nil, fmt.Errorf("image %s is not in the local Docker daemon (it is never pulled for you): %w", ref, err)
		}
		id = strings.TrimSpace(string(b))
	}
	cmd := exec.CommandContext(ctx, "docker", syftArgs(ref, id, tarball)...)
	var stdout bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, nil, fmt.Errorf("syft did not finish: %w", err)
	}
	// Refuse what the inventory step could not read.
	assets, err := scan.CycloneDX(stdout.Bytes(), "", ref)
	return stdout.Bytes(), assets, err
}

// syftArgs is the `docker run` command line. The scanner gets no network,
// and either the daemon socket or the one tarball, read-only.
func syftArgs(ref, id, tarball string) []string {
	args := []string{"run", "--rm", "--network", "none"}
	if tarball != "" {
		// Named by the file; syft supplies the image's digest as version.
		return append(args, "-v", tarball+":/in/image.tar:ro", syftImage,
			"scan", "docker-archive:/in/image.tar", "-q", "-o", "cyclonedx-json", "--source-name", filepath.Base(tarball))
	}
	return append(args, "-v", "/var/run/docker.sock:/var/run/docker.sock:ro", syftImage,
		"scan", "docker:"+ref, "-q", "-o", "cyclonedx-json", "--source-name", ref, "--source-version", id)
}
