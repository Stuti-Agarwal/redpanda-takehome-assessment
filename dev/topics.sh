#!/bin/sh
# Creates every topic with its partition count and cleanup policy before anything produces,
# so none is auto-created with one partition and default retention.
# Safe to re-run: an existing topic is reported and left as it is.
# No replication factor: the dev stack has one broker, so every topic has one copy and
# acks=all waits for that copy alone. Production needs -r 3 on three or more brokers
# (Redpanda production-readiness checklist): a majority of 3 still acknowledges, and
# keeps every acknowledged record, when one broker is lost.
set -u

brokers="${REDPANDA_BROKERS:-redpanda:9092}"
day=86400000

# rpk exits 1 when a topic already exists, as on every re-run. That one
# status is fine; any other (INVALID_CONFIG, no broker) stops topic-init, so
# the stack does not start on topics that lack their settings.
create() {
  out=$(rpk -X brokers="$brokers" topic create "$@" 2>&1)
  rc=$?
  printf '%s\n' "$out"
  if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -Evq '^TOPIC +STATUS$|^[^ ]+ +(OK|TOPIC_ALREADY_EXISTS: .*)$'; then
    exit 1
  fi
  verify "$@"
}

# verify reads each topic's configs back and stops topic-init on any -c key
# the topic lacks or holds with another value. The broker takes a misspelt
# key (retention.msx) without an error, and an existing topic keeps the
# configs it was first made with, so neither shows in create's answer.
verify() {
  topics=""
  want=""
  while [ $# -gt 0 ]; do
    case "$1" in
      -p) shift ;;
      -c) want="$want $2"; shift ;;
      *) topics="$topics $1" ;;
    esac
    shift
  done
  # Unquoted on purpose: topic names and key=value configs hold no spaces.
  for t in $topics; do
    got=$(rpk -X brokers="$brokers" topic describe -c "$t") || exit 1
    for kv in $want; do
      # rpk prints one KEY VALUE SOURCE row per config.
      if ! printf '%s\n' "$got" | awk -v k="${kv%%=*}" -v v="${kv#*=}" '$1 == k && $2 == v { ok = 1 } END { exit !ok }'; then
        echo "topic $t: ${kv%%=*} is not ${kv#*=}" >&2
        exit 1
      fi
    done
  done
}

# Compacted: the latest record per CVE is the state.
# cve.raw is stamped by the broker (LogAppendTime): enrich_route uses that
# time as the version the results sink guards on, so it comes from one clock
# whichever producer wrote the record.
create cve.raw -p 12 -c cleanup.policy=compact -c message.timestamp.type=LogAppendTime
create kev.events triage.results -p 12 -c cleanup.policy=compact
# The lanes are compacted too: every producer (enrich_route, retriage,
# resend) keys a lane record by its CVE id, and a newer record for the same
# CVE supersedes the older one, so the worker needs only the latest. Nothing
# expires a record a worker has not read yet: compaction drops an unread one
# only once a newer record for the same CVE follows it, and the worker reads that.
# The lanes feed the model, which is the bottleneck: three partitions are
# three workers' worth of parallelism, and LLM_MAX_CONCURRENCY bounds the
# calls below that. Partitions can be added later, never removed.
create cve.priority cve.standard -p 3 -c cleanup.policy=compact
# Audit trails: kept for a fixed time.
create cve.ignored -p 12 -c retention.ms=$((30 * day))
create triage.alerts -p 12 -c retention.ms=$((3 * day))
create triage.dlq -p 12 -c retention.ms=$((14 * day))
# Proposed version bumps; written only when FIX_MANIFEST_DIR is set.
create fix.proposals -p 3 -c retention.ms=$((14 * day))

rpk -X brokers="$brokers" topic list
