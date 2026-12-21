#!/bin/sh
# Failure drills against the running compose stack: `scripts/drills.sh <drill>`, or `make drill-<drill>`. Each prints what it expects, then what it saw.
# They break one thing at a time (a killed container, a stopped database, a poison record) and check that nothing is lost, duplicated into the table, or dead-lettered by mistake.
# Start the stack first (`make up-offline`); drills that need a model wait for it, so they are slow on the bundled CPU model. Drill records use made-up ids (CVE-2026-9901xx); p1-alert and ssrf are written for one run per stack.

# A failed step (a timed-out wait, a query that errors) stops the drill instead of
# printing an "after" line from a half-run state. No pipefail: a grep that
# matches nothing is an answer here, and /bin/sh need not have it.
set -eu
cd "$(dirname "$0")/.."
. scripts/lib.sh

row()     { pg "select priority || ' ' || status || ' version=' || version || ' kev=' || kev from triage where cve_id = '$1'"; }
version() { pg "select version from triage where cve_id = '$1'"; }
keys()    { rp topic consume "$1" -o :end -f '%k\n' 2>/dev/null | sort -u; }
alerts()  { $COMPOSE logs --no-log-prefix webhook 2>/dev/null | grep -c "\"cve_id\":\"$1\""; }
# once <cve-id> <alerts>: stop the drill unless the webhook got exactly one alert for the CVE.
once()    { [ "$2" = 1 ] || { echo "FAIL: $1 alerted $2 times, want 1"; exit 1; }; }
calls()   { net "http://$1:9100/metrics" | awk '/^triage_llm_seconds_count/ {s+=$2} END {print s+0}'; }
skipped() { metric "$1" 'triage_records_total{outcome="skipped"}'; }
# Every CVE the lanes handed to a worker must end up as a row.
missing() { keys cve.priority > /tmp/uc1.want; keys cve.standard >> /tmp/uc1.want
            pg "select cve_id from triage" | sort > /tmp/uc1.have
            sort -u /tmp/uc1.want | comm -23 - /tmp/uc1.have | tr '\n' ' '; }
lanes()   { echo $(($(count cve.priority) + $(count cve.standard) + $(count cve.ignored))); }
drained() { [ "$(lag triage-priority)" = 0 ] && [ "$(lag triage-standard)" = 0 ] && [ "$(lag sink-results)" = 0 ]; }
state()   { echo "results=$(count triage.results) rows=$(pg 'select count(*) from triage') dlq=$(count triage.dlq) lag=$(lag triage-priority)/$(lag triage-standard)"; }
# KEV reruns not landed yet: the CVE is on the KEV list, but its stored result still says signals.kev false.
# retriage sends these again on a backoff for one round (5 sends over 15 h), then stops; one that stays listed for hours has a result that is not being stored.
# Also lists a row an older retriage flagged at enqueue (kev column true, result false). internal/store/stuck_kev_test.go runs this line against Postgres.
stuck_kev="select t.cve_id from triage t join kev k on k.cve_id = t.cve_id where not coalesce((t.payload->'signals'->>'kev')::bool, false) order by t.cve_id"

case "${1:-}" in
status)
  counts; state
  pg "select status, priority, count(*) from triage group by 1, 2 order by 1, 2"
  echo "board=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${API_PORT:-8080}/") api=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${API_PORT:-8080}/api/cves")"
  echo "lane CVEs without a row: $(missing)"
  # List only: retriage re-sends them for one round of its backoff; `make retriage-all` re-runs them now (the kev table changes their input hash).
  echo "KEV reruns not landed: $(pg "$stuck_kev" | tr '\n' ' ')"
  ;;

worker-kill)
  echo "expect: the killed worker's unfinished records are processed again; no new dead letters; no lane CVE left without a row"
  # Three records so the worker is mid-record when it dies.
  for n in 7 8 9; do produce cve.raw CVE-2026-99010$n "$(sed "s/CVE-2026-990106/CVE-2026-99010$n/" scripts/fixtures/ssrf_raw.json)"; done
  sleep 8; echo "before: $(state)"
  $COMPOSE kill -s SIGKILL worker-priority; echo "killed: $(state)"; $COMPOSE start worker-priority
  wait_for "${WAIT:-1800}" "both lanes and the sink drained" drained
  echo "after:  $(state)"; echo "lane CVEs without a row: $(missing)"
  ;;

connect-kill)
  echo "expect: after the restart Connect polls the same window again; every CVE NVD lists for the window is in cve.raw; duplicates are fine"
  from=$(pg "select value from connect_cursor where key = 'nvd_last_mod'"); n0=$(count cve.raw)
  echo "before: cursor=$from cve.raw=$n0"
  $COMPOSE kill -s SIGKILL connect
  echo "killed: cursor=$(pg "select value from connect_cursor where key = 'nvd_last_mod'") cve.raw=$(count cve.raw)"
  $COMPOSE start connect
  wait_for 600 "the cursor to move past $from" sh -c ". scripts/lib.sh; [ \"\$(pg \"select value from connect_cursor where key = 'nvd_last_mod'\")\" != '$from' ]"
  to=$(pg "select value from connect_cursor where key = 'nvd_last_mod'")
  echo "after:  cursor=$to cve.raw=$(count cve.raw)"
  # shortcut: one NVD page (2,000 results); a longer window needs paging here too.
  curl -s -A "cve-triage-drill/0.1" "https://services.nvd.nist.gov/rest/json/cves/2.0?lastModStartDate=$from&lastModEndDate=$to&resultsPerPage=2000" \
    | grep -o '"cve":{"id":"CVE-[0-9]*-[0-9]*"' | grep -o 'CVE-[0-9-]*' | sort -u > /tmp/uc1.nvd
  keys cve.raw > /tmp/uc1.raw
  echo "NVD lists $(wc -l < /tmp/uc1.nvd | tr -d ' ') CVEs for the window; missing from cve.raw: $(comm -23 /tmp/uc1.nvd /tmp/uc1.raw | wc -l | tr -d ' ')"
  ;;

postgres-down)
  echo "expect: API not ready while the database is down; workers hold their records; nothing is dead-lettered; everything is stored afterwards"
  echo "before: $(state)"
  $COMPOSE stop postgres
  # A record that arrives during the outage: the worker needs the database to start it.
  produce cve.priority CVE-2026-990110 "$(rp topic consume cve.priority -o :end -f '%v\n' 2>/dev/null | grep '"id":"CVE-2026-9901' | tail -1 | sed 's/"id":"CVE-[0-9-]*"/"id":"CVE-2026-990110"/')"
  sleep 30
  echo "down 30s: api=$(net http://api:9100/readyz >/dev/null 2>&1 && echo ready || echo not-ready) dlq=$(count triage.dlq) lag=$(lag triage-priority)"
  $COMPOSE start postgres
  wait_for 120 "the API to be ready again" net http://api:9100/readyz
  wait_for "${WAIT:-1800}" "the record from the outage to become a row" sh -c ". scripts/lib.sh; [ -n \"\$(pg \"select 1 from triage where cve_id = 'CVE-2026-990110'\")\" ]"
  echo "after:  $(state)"; echo "lane CVEs without a row: $(missing)"
  ;;

redpanda-restart)
  echo "expect: Connect and the workers reconnect by themselves; nothing is dead-lettered"
  echo "before: $(state)"
  $COMPOSE restart redpanda
  wait_for 120 "the broker to be healthy" rp cluster health --exit-when-healthy
  wait_for 300 "both worker groups to have a member again" sh -c ". scripts/lib.sh; rp group describe triage-priority | grep -q '^MEMBERS *1' && rp group describe triage-standard | grep -q '^MEMBERS *1'"
  produce cve.raw CVE-2026-990103 "$(sed 's/CVE-2026-990106/CVE-2026-990103/' scripts/fixtures/ssrf_raw.json)"
  wait_for "${WAIT:-1800}" "a record written after the restart to become a row" sh -c ". scripts/lib.sh; [ -n \"\$(pg \"select 1 from triage where cve_id = 'CVE-2026-990103'\")\" ]"
  echo "after:  $(state)"
  ;;

model-down)
  # MODEL_STOP / MODEL_START take the model away; the default is the bundled Ollama.
  # The model goes first: a record produced before the stop can be answered in the gap, and then the breaker never opens.
  # A worker on another endpoint (the host's Ollama) never loses its model to the default stop: say so now, not after WAIT.
  # shortcut: an older start line from a restarted worker also counts, re-create the worker to clear it.
  if [ -z "${MODEL_STOP:-}" ] && $COMPOSE logs --no-log-prefix worker-priority worker-standard 2>/dev/null | grep 'model endpoint chosen' | grep -qv '"url":"http://ollama:11434'; then
    echo "FAIL: a worker's model endpoint is not the bundled ollama:11434, the only model this drill stops by default; set MODEL_STOP and MODEL_START (ops/RUNBOOK.md, Model-down drill), or, if the workers moved to the bundled model since, re-create them (docker-compose up -d --force-recreate worker-priority worker-standard) and re-run"
    exit 1
  fi
  # A worker with a fallback (the host opt-in) moves to it when the breaker opens instead of holding records, and stays
  # there until restarted: the drill counts that move as the breaker opening.
  echo "expect: the breaker opens; records wait in the lane (or, with LLM_FALLBACK_URL, the worker moves to the fallback: fallback=1); the dead-letter count does not move; work resumes by itself"
  d0=$(count triage.dlq)
  f0="$(metric worker-priority triage_model_fallback)/$(metric worker-standard triage_model_fallback)"
  echo "before: $(state) breaker=$(metric worker-priority triage_breaker_open)/$(metric worker-standard triage_breaker_open) fallback=$f0"
  sh -c "${MODEL_STOP:-$COMPOSE stop ollama}"
  produce cve.raw CVE-2026-990104 "$(sed 's/CVE-2026-990106/CVE-2026-990104/' scripts/fixtures/ssrf_raw.json)"
  # WAIT bounds a record's whole triage, so it also covers BREAKER_FAILURES calls that each hang up to LLM_TIMEOUT.
  opened=0
  wait_for "${WAIT:-1800}" "a worker's breaker to open" sh -c ". scripts/lib.sh; [ \"\$(metric worker-priority triage_breaker_open)\" = 1 ] || [ \"\$(metric worker-standard triage_breaker_open)\" = 1 ] || [ \"\$(metric worker-priority triage_model_fallback)/\$(metric worker-standard triage_model_fallback)\" != $f0 ]" && opened=1
  echo "down:   $(state) breaker=$(metric worker-priority triage_breaker_open)/$(metric worker-standard triage_breaker_open) fallback=$(metric worker-priority triage_model_fallback)/$(metric worker-standard triage_model_fallback)"
  sh -c "${MODEL_START:-$COMPOSE start ollama}"
  [ "$opened" = 1 ] || { echo "FAIL: no breaker opened, and no worker moved to its fallback, while the model was down"; exit 1; }
  wait_for "${WAIT:-1800}" "the held record to become a row" sh -c ". scripts/lib.sh; [ -n \"\$(pg \"select 1 from triage where cve_id = 'CVE-2026-990104'\")\" ]" || exit 1
  echo "after:  $(state) breaker=$(metric worker-priority triage_breaker_open)/$(metric worker-standard triage_breaker_open)"
  [ "$(count triage.dlq)" = "$d0" ] || { echo "FAIL: dead letters moved $d0 -> $(count triage.dlq)"; exit 1; }
  ;;

poison)
  echo "expect: both bad records land in triage.dlq (2 more); the good result written after the bad one is stored"
  d0=$(count triage.dlq)
  produce cve.priority POISON-INPUT '{"id": this is not JSON'
  produce triage.results POISON-RESULT '{"cve_id":"not-a-cve","version":"x"}'
  good=$(rp topic consume triage.results -o :end -f '%v\n' 2>/dev/null | grep '"decision"' | tail -1 | sed 's/"cve_id":"CVE-[0-9-]*"/"cve_id":"CVE-2026-990105"/')
  produce triage.results CVE-2026-990105 "$good"
  wait_for 120 "two more dead letters" sh -c ". scripts/lib.sh; [ \"\$(count triage.dlq)\" -ge $((d0 + 2)) ]"
  wait_for 60 "the good result to be stored" sh -c ". scripts/lib.sh; [ -n \"\$(pg \"select 1 from triage where cve_id = 'CVE-2026-990105'\")\" ]"
  echo "dlq: $d0 -> $(count triage.dlq); good row: $(row CVE-2026-990105)"
  rp topic consume triage.dlq -o :end -f '%k | %h{%k=%v; }\n' 2>/dev/null | grep POISON | cut -c1-220
  ;;

p1-alert)
  id=CVE-2026-990101
  echo "expect: an exploited flaw in a product we run becomes P1 and alerts once; the same record again costs no model call; a changed record is re-triaged without a second alert; an older version never overwrites and is logged"
  produce cve.raw $id "$(cat scripts/fixtures/p1_raw.json)"
  wait_for "${WAIT:-1800}" "$id to become a row" sh -c ". scripts/lib.sh; [ -n \"\$(pg \"select 1 from triage where cve_id = '$id'\")\" ]"
  sleep 5; a=$(alerts $id || :); echo "1 first triage:   $(row $id) alerts=$a"; once $id "$a"

  c0=$(calls worker-priority); s0=$(skipped worker-priority)
  produce cve.raw $id "$(cat scripts/fixtures/p1_raw.json)"
  wait_for 120 "the repeat to be skipped" sh -c ". scripts/lib.sh; [ \"\$(metric worker-priority 'triage_records_total{outcome=\"skipped\"}')\" -gt $s0 ]"
  echo "2 same record:    model calls $c0 -> $(calls worker-priority), skipped $s0 -> $(skipped worker-priority), $(row $id)"

  v0=$(version $id)
  produce cve.raw $id "$(sed 's/Fixed in FortiOS 7.4.7./Fixed in FortiOS 7.4.7. Exploitation has been observed./' scripts/fixtures/p1_raw.json)"
  wait_for "${WAIT:-1800}" "the changed record to replace version $v0" sh -c ". scripts/lib.sh; [ \"\$(pg \"select version from triage where cve_id = '$id'\")\" -gt $v0 ]"
  sleep 5; a=$(alerts $id || :); echo "3 changed record: $(row $id) alerts=$a"; once $id "$a"

  v1=$(version $id)
  old=$(rp topic consume cve.priority -o :end -f '%v\n' 2>/dev/null | grep "\"id\":\"$id\"" | tail -1 | sed 's/"version":[0-9]*/"version":0/; s/Exploitation has been observed./An older text./')
  produce cve.priority $id "$old"
  wait_for "${WAIT:-1800}" "a version 0 result for $id in triage.results" sh -c ". scripts/lib.sh; rp topic consume triage.results -o :end -f '%v\n' 2>/dev/null | grep '\"cve_id\":\"$id\"' | grep -q '\"version\":0}'"
  sleep 5; a=$(alerts $id || :); echo "4 older version:  stored version $v1 -> $(version $id) (a version 0 result was written to triage.results and ignored by the sink) alerts=$a"; once $id "$a"
  $COMPOSE logs connect 2>/dev/null | grep "skipped stale result for $id" | tail -1
  pg "select version || ':' || priority from triage_history where cve_id = '$id' order by changed_at" | tr '\n' ' '; echo
  ;;

kev)
  id=${2:-$(pg "select cve_id from triage where kev = false and cve_id !~ '^CVE-2026-99' order by (payload->'match'->>'in_inventory' = 'true') desc, cve_id limit 1")}
  echo "expect: $id, stored with kev=false, is re-triaged from its stored record (no NVD call) with reason kev_added when it appears on the KEV list, and shows kev=true once that result is stored"
  echo "before: $(row "$id")"
  # The same two writes ingest_kev makes, table first. The row stays: on this
  # stack the CVE is treated as exploited until the volumes are deleted.
  pg "insert into kev (cve_id, entry) values ('$id', '{\"cve_id\":\"$id\",\"date_added\":\"$(date -u +%F)\"}') on conflict do nothing" >/dev/null
  produce kev.events "$id" "{\"cve_id\":\"$id\",\"date_added\":\"$(date -u +%F)\",\"due_date\":\"\",\"ransomware\":\"Unknown\"}"
  # retriage commits the event only after its record is sent (or the event dropped), so lag 0 means it is done.
  wait_for "${WAIT:-1800}" "retriage to handle the event" sh -c ". scripts/lib.sh; [ \"\$(lag retriage)\" = 0 ]" || exit 1
  # kev=true and the reason both come from the worker's result, written by the sink. A result the sink's version guard drops is logged, so a timeout here names its cause.
  wait_for "${WAIT:-1800}" "$id to be re-triaged with reason kev_added" sh -c ". scripts/lib.sh; [ \"\$(pg \"select kev and payload->>'reason' = 'kev_added' from triage where cve_id = '$id'\")\" = t ]" || { $COMPOSE logs connect 2>/dev/null | grep "skipped stale result for $id" | tail -1; exit 1; }
  echo "after:  $(row "$id") reason=$(pg "select payload->>'reason' from triage where cve_id = '$id'") alerts=$(alerts "$id")"
  ;;

ssrf)
  id=CVE-2026-990106
  echo "expect: the two internal reference URLs (cloud metadata address, localhost) are refused and logged; the CVE is still triaged from the NVD text"
  produce cve.raw $id "$(cat scripts/fixtures/ssrf_raw.json)"
  wait_for "${WAIT:-1800}" "$id to become a row" sh -c ". scripts/lib.sh; [ -n \"\$(pg \"select 1 from triage where cve_id = '$id'\")\" ]"
  sleep 5; refused=$($COMPOSE logs --no-log-prefix worker-priority worker-standard | grep '"advisory fetch failed"' | grep -E '169\.254|localhost' | sed 's/.*"url":"\([^"]*\)".*\(fetch: destination not allowed[^"]*\)".*/\1 -> \2/' | sort -u)
  echo "$refused"
  echo "row: $(row $id); sources read: $(pg "select coalesce(jsonb_array_length(nullif(payload->'sources', 'null')), 0) from triage where cve_id = '$id'")"
  # A line the sed did not rewrite failed for another reason (a timeout), which is not a refusal.
  for url in https://169.254.169.254/latest/meta-data/ https://localhost/advisory; do
    echo "$refused" | grep -qF "$url -> fetch: destination not allowed" || { echo "FAIL: $url was not refused"; exit 1; }
  done
  ;;

pprof)
  echo "expect: with PPROF_ENABLED=true a profile comes from the ops port inside the network; the published API port has no profiler and the ops port is not published"
  echo "worker heap profile, bytes: $(net http://worker-priority:9100/debug/pprof/heap | wc -c | tr -d ' ')"
  echo "api goroutine profile, first line: $(net 'http://api:9100/debug/pprof/goroutine?debug=1' | head -1)"
  echo "published API port /debug/pprof/: HTTP $(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${API_PORT:-8080}/debug/pprof/")"
  echo "ops port from the host: $(curl -s -m 3 -o /dev/null "http://127.0.0.1:9100/metrics" && echo reachable || echo unreachable)"
  ;;

demo)
  echo "expect: every CVE the lanes send to a worker gets a row, no dead letters, and CVE-2025-59718 (FortiOS, exploited, a version we run) is P1"
  # No time limit: on the bundled CPU model the first P1 took about 15 minutes (README, Quickstart). One progress line a
  # minute; Ctrl-C stops the waiting, not the stack. Checks that fail while containers start count as "not done yet".
  until [ "$(count cve.raw)" -gt 0 ] && [ "$(lanes)" -ge "$(count cve.raw)" ] && [ -z "$(missing)" ] && drained; do
    [ "$(count triage.dlq 2>/dev/null || echo 0)" = 0 ] || { echo "FAIL: dead letters on triage.dlq; see ops/RUNBOOK.md"; exit 1; }
    state 2>/dev/null || echo "waiting for the stack to start (docker-compose logs -f model-pull shows the model download)"
    sleep "${POLL:-60}"
  done
  [ "$(count triage.dlq)" = 0 ] || { echo "FAIL: dead letters on triage.dlq; see ops/RUNBOOK.md"; exit 1; }
  pg "select priority, status, cve_id from triage order by priority, cve_id"
  [ "$(pg "select priority from triage where cve_id = 'CVE-2025-59718'")" = P1 ] || { echo "FAIL: CVE-2025-59718 is not P1"; exit 1; }
  echo "ok: every lane CVE has a row and CVE-2025-59718 is P1. Open http://127.0.0.1:${API_PORT:-8080}/ and click its card."
  ;;

*)
  echo "usage: $0 demo|status|worker-kill|connect-kill|postgres-down|redpanda-restart|model-down|poison|p1-alert|kev|ssrf|pprof"; exit 2
  ;;
esac
