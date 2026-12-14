#!/bin/sh
# Creates every topic with its partition count and cleanup policy before anything produces,
# so none is auto-created with one partition and default retention.
# Safe to re-run: an existing topic keeps its partitions and gets the configs below again.
set -u

brokers="${REDPANDA_BROKERS:-redpanda:9092}"
day=86400000

create() {
  rpk -X brokers="$brokers" topic create "$@" || true
}

# ensure creates the topics, then sets every -c config on them, so a stack
# started before a config changed here gets the new value too. create alone
# leaves an existing topic's config as it was.
ensure() {
  create "$@"
  topics=""
  sets=""
  while [ $# -gt 0 ]; do
    case "$1" in
      -p) shift ;;
      -c) sets="$sets --set $2"; shift ;;
      *) topics="$topics $1" ;;
    esac
    shift
  done
  # Unquoted on purpose: topic names and key=value configs hold no spaces.
  # shellcheck disable=SC2086
  rpk -X brokers="$brokers" topic alter-config $topics $sets || exit 1
}

# Compacted: the latest record per CVE is the state.
# cve.raw is stamped by the broker (LogAppendTime): enrich_route uses that
# time as the version the results sink guards on, so it comes from one clock
# whichever producer wrote the record.
ensure cve.raw -p 12 -c cleanup.policy=compact -c message.timestamp.type=LogAppendTime
ensure kev.events triage.results -p 12 -c cleanup.policy=compact
# Work queues, never expired, and audit trails, kept for a fixed time.
# The lanes feed the model, which is the bottleneck: three partitions are
# three workers' worth of parallelism, and LLM_MAX_CONCURRENCY bounds the
# calls below that. Partitions can be added later, never removed.
# The lanes never expire (eval M1): at the design's CPU capacity the backlog
# can outgrow any fixed window, and expiry would then delete untriaged CVEs
# with no error. A record must never vanish before a worker reads it.
# No byte cap either: that is expiry by size. Cost: the lanes are never
# trimmed, so broker disk grows by every routed CVE.
ensure cve.priority cve.standard -p 3 -c retention.ms=-1
ensure cve.ignored -p 12 -c retention.ms=$((30 * day))
# 14 days, as triage.dlq: 3 days could expire P1 alerts before a long webhook outage ends.
ensure triage.alerts -p 12 -c retention.ms=$((14 * day))
ensure triage.dlq -p 12 -c retention.ms=$((14 * day))
# Proposed version bumps; written only when FIX_MANIFEST_DIR is set.
ensure fix.proposals -p 3 -c retention.ms=$((14 * day))

rpk -X brokers="$brokers" topic list
