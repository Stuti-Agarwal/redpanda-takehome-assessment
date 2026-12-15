// `scan image -ref <image-or-tarball> -out <bom.cdx.json>`: list the packages inside a container image as CycloneDX JSON, for `scan inventory -sbom`.
// Runs syft, pinned by digest, as a container with no network and no Docker socket, on a `docker save` tarball: the one given, or one saved from the local Docker daemon. Nothing is pushed or pulled.
// The output names the image by reference and image id, which is how its assets are told apart from the same package in another image.

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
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
	// Ctrl-C cancels instead of exiting, so the saved image is removed.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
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
	var tarball, name, id string
	if info, err := os.Stat(ref); err == nil && info.Mode().IsRegular() {
		if tarball, err = filepath.Abs(ref); err != nil {
			return nil, nil, err
		}
		name = filepath.Base(tarball)
	} else {
		b, err := exec.CommandContext(ctx, "docker", "image", "inspect", "--format", "{{.Id}}", ref).Output()
		if err != nil {
			return nil, nil, fmt.Errorf("image %s is not in the local Docker daemon (it is never pulled for you): %w", ref, err)
		}
		name, id = ref, strings.TrimSpace(string(b))
		// The scanner gets the image as a file, saved here by the id just
		// inspected, never the daemon socket. Under the user's cache
		// directory: a Docker VM (colima) shares the home directory, and
		// macOS's TMPDIR is outside it.
		cache, err := os.UserCacheDir()
		if err != nil {
			return nil, nil, err
		}
		dir, err := os.MkdirTemp(cache, "cvetriage-image-")
		if err != nil {
			return nil, nil, err
		}
		defer func() { _ = os.RemoveAll(dir) }() // a tarball left in the cache dir costs disk only; the scan does not read it again
		tarball = filepath.Join(dir, "image.tar")
		if out, err := exec.CommandContext(ctx, "docker", "image", "save", "-o", tarball, id).CombinedOutput(); err != nil {
			return nil, nil, fmt.Errorf("docker image save %s: %w: %s", ref, err, lastLine(string(out)))
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", syftArgs(tarball, name, id)...)
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, fmt.Errorf("syft did not start: %w", err)
	}
	// Under the cap a manifest is read with: an image nobody here built
	// could make syft write more than memory holds.
	sbom, err := scan.ReadCapped(stdout)
	if err != nil {
		cancel()       // docker would otherwise block writing to a pipe nobody reads
		_ = cmd.Wait() // reaps the cancelled syft; the read error is the one returned
		return nil, nil, fmt.Errorf("syft output: %w", err)
	}
	if err := cmd.Wait(); err != nil {
		return nil, nil, fmt.Errorf("syft did not finish: %w", err)
	}
	// Refuse what the inventory step could not read.
	assets, err := scan.CycloneDX(sbom, "", ref)
	return sbom, assets, err
}

// syftArgs is the `docker run` command line. The scanner gets no network and
// only the one tarball, read-only; never the daemon socket, which accepts
// every API call even when mounted read-only. An empty version: syft
// supplies the image's digest.
func syftArgs(tarball, name, version string) []string {
	args := []string{"run", "--rm", "--network", "none", "-v", tarball + ":/in/image.tar:ro", syftImage,
		"scan", "docker-archive:/in/image.tar", "-q", "-o", "cyclonedx-json", "--source-name", name}
	if version != "" {
		args = append(args, "--source-version", version)
	}
	return args
}
