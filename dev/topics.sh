#!/bin/sh
# Creates every topic with its partition count and cleanup policy before anything produces,
# so none is auto-created with one partition and default retention.
# Safe to re-run: an existing topic keeps its partitions and gets the configs below again.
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

# ensure creates the topics, then sets every -c config on them, so a stack
# started before a config changed here gets the new value too. create alone
# leaves an existing topic's config as it was.
ensure() {
  create "$@"
  topics=""
  sets=""
  cfgs=""
  while [ $# -gt 0 ]; do
    case "$1" in
      -p) shift ;;
      -c) sets="$sets --set $2"; cfgs="$cfgs -c $2"; shift ;;
      *) topics="$topics $1" ;;
    esac
    shift
  done
  # Unquoted on purpose: topic names and key=value configs hold no spaces.
  # shellcheck disable=SC2086
  out=$(rpk -X brokers="$brokers" topic alter-config $topics $sets 2>&1)
  rc=$?
  printf '%s\n' "$out"
  # rpk v26.3.2 exits 0 on INVALID_CONFIG, so every topic's status must be OK.
  if [ "$rc" -ne 0 ] || printf '%s\n' "$out" | grep -Evq '^TOPIC +STATUS$|^[^ ]+ +OK$'; then
    exit 1
  fi
  # shellcheck disable=SC2086
  verify $topics $cfgs
}

# Compacted: the latest record per CVE is the state (per cache key for triage.answers,
# which the worker writes beside triage.results, so it gets the same partitions).
# cve.raw is stamped by the broker (LogAppendTime): enrich_route uses that
# time as the version the results sink guards on, so it comes from one clock
# whichever producer wrote the record.
ensure cve.raw -p 12 -c cleanup.policy=compact -c message.timestamp.type=LogAppendTime
ensure kev.events triage.results triage.answers -p 12 -c cleanup.policy=compact
# The lanes feed the model, which is the bottleneck: three partitions are
# three workers' worth of parallelism, and LLM_MAX_CONCURRENCY bounds the
# calls below that. Partitions can be added later, never removed.
# The lanes never expire (eval M1): at the design's CPU capacity the backlog
# can outgrow any fixed window, and expiry would then delete untriaged CVEs
# with no error. A record must never vanish before a worker reads it.
# No byte cap either: that is expiry by size. retention.bytes=-1 is explicit
# so a cluster-wide retention_bytes cannot add one. Cost: the lanes are
# never trimmed, so broker disk grows by every routed CVE.
# Not compacted: compaction keeps the last record written per CVE, and the KEV
# rerun and make retriage-all write an older stored record, which could replace
# a newer unread NVD record with no count of the loss.
ensure cve.priority cve.standard -p 3 -c cleanup.policy=delete -c retention.ms=-1 -c retention.bytes=-1
# Audit trails: kept for a fixed time.
ensure cve.ignored -p 12 -c retention.ms=$((30 * day))
# 14 days, as triage.dlq: 3 days could expire P1 alerts before a long webhook outage ends.
ensure triage.alerts -p 12 -c retention.ms=$((14 * day))
ensure triage.dlq -p 12 -c retention.ms=$((14 * day))
# Proposed version bumps; written only when FIX_MANIFEST_DIR is set.
ensure fix.proposals -p 3 -c retention.ms=$((14 * day))

rpk -X brokers="$brokers" topic list
