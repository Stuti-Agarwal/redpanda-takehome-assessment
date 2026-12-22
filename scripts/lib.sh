# Helpers shared by scripts/drills.sh: talk to the running compose stack from the host.
# Nothing here needs tools on the host beyond docker-compose; rpk, psql and wget run inside the stack's own containers.
# Source it; it defines functions only.

COMPOSE="${COMPOSE:-docker-compose}"

rp()  { $COMPOSE exec -T redpanda rpk "$@"; }
pg()  { $COMPOSE exec -T postgres psql -U postgres -d triage -At -c "$1"; }
# GET a URL from inside the compose network (the ops ports are not published).
net() { $COMPOSE exec -T connect wget -q -T 25 -O - "$1"; }

# Number of records ever written to a topic (sum of partition high watermarks).
count() { rp topic describe "$1" -p | awk 'NR>1 {s+=$NF} END {print s+0}'; }
# Unprocessed records of a consumer group.
lag()   { rp group describe "$1" | awk '/^TOTAL-LAG/ {print $2}'; }
# One metric value from a worker: metric <service> <name-with-labels>
metric() { net "http://$1:9100/metrics" | awk -v m="$2" '$1==m {print $2; f=1} END {if(!f) print 0}'; }
# Write one record: produce <topic> <key> <value>
produce() { printf '%s\n' "$3" | rp topic produce "$1" -k "$2" >/dev/null; }
# Offset of the newest cve.raw record for one CVE (empty if none): raw_offset <cve-id>
raw_offset() { rp topic consume cve.raw -o :end -f '%o %k\n' 2>/dev/null | awk -v k="$1" '$2 == k {o = $1} END {print o}'; }

counts() {
  for t in cve.raw cve.priority cve.standard cve.ignored kev.events triage.results triage.answers triage.alerts triage.dlq; do
    printf '%-16s %s\n' "$t" "$(count "$t")"
  done
}

# wait_for <seconds> <description> <command...>: poll until the command succeeds.
# The limit is wall-clock time: each check (a docker-compose exec) can itself take seconds on a busy host.
wait_for() {
  secs=$1; what=$2; shift 2
  start=$(date +%s)
  until "$@" >/dev/null 2>&1; do
    [ $(($(date +%s) - start)) -ge "$secs" ] && { echo "TIMEOUT after $(($(date +%s) - start))s waiting for: $what"; return 1; }
    sleep 2
  done
  echo "ok after $(($(date +%s) - start))s: $what"
}
