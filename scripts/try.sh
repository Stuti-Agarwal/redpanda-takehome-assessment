#!/bin/sh
# One command to try the system on a fresh clone: start the offline demo (the eleven recorded CVEs in seed/nvd_demo.json),
# wait until every CVE the lanes sent to a worker has a row, then check the README's headline result. `make try` runs it.
# The stack keeps running afterwards; `make down` stops it.
set -eu
cd "$(dirname "$0")/.."
make up-offline
exec scripts/drills.sh demo
