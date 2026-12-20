#!/bin/sh
# Run by `make up` and `make up-offline` before compose: stops on a Docker VM too small for the stack.
# need_mib is the sum of the services' memory caps, listed in README "Quickstart". It is not the 11 GiB the README asks
# the VM for: Docker reports what the VM gives it, and colima set to 11 GiB reports about 10.7 GiB.

set -eu
need_mib=10588
bytes=$(docker info --format '{{.MemTotal}}')
have_mib=$((bytes / 1048576))
if [ "$have_mib" -lt "$need_mib" ]; then
  echo "docker reports $have_mib MiB, the stack needs $need_mib MiB: colima start --memory 11 (Docker Desktop: Settings, Resources)" >&2
  exit 1
fi
