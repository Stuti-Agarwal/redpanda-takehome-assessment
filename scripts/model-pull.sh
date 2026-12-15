#!/bin/sh
# Pulls LLM_MODEL, and VERIFY_MODEL when it runs there, into the Ollama at OLLAMA_HOST: run by the compose model-pull service, and by `make model-text` on the host.
# A name ending in -text is built from the same name without -text, keeping only the language model: the published
# tag also carries an image/audio projector and a draft model, which UC1's text-only prompts never use but which cost memory.

set -eu

# get VAR NAME puts model NAME, read from setting VAR, on this server.
get() {
  # `ollama pull` fetches the registry manifest even for a model already here, which fails a start with no network.
  # shortcut: a tag moved upstream is not refreshed; `ollama rm` the model, then re-run model-pull, to update it.
  if ollama show "$2" >/dev/null 2>&1; then
    echo "$2 is already here, nothing to pull"
    return
  fi
  case "$2" in
  *-text)
    src=${2%-text}
    ollama show "$src" >/dev/null 2>&1 || pull "$1" "$2" "$src"
    # The first FROM is the language model file; a later FROM is the projector, DRAFT and draft_* the draft model.
    # The FROM paths are the server's, so the caller must be able to read the server's model directory.
    ollama show --modelfile "$src" | awk '/^FROM /{if (n++) next} /^DRAFT |^PARAMETER draft_/{next} 1' > /tmp/uc1-text.Modelfile
    ollama create "$2" -f /tmp/uc1-text.Modelfile
    ;;
  *) pull "$1" "$2" "$2" ;;
  esac
}
# Ollama's error names only the tag: say which setting it came from, so a typo there is obvious.
pull() {
  ollama pull "$3" || { echo "model-pull: could not pull $3 for $1=$2: check $1 (Ollama's error is above)" >&2; exit 1; }
}

# This server (OLLAMA_HOST) gets the model it serves: LLM_MODEL when it is LLM_BASE_URL (the compose default), else
# LLM_FALLBACK_MODEL when it is LLM_FALLBACK_URL (the host opt-in, README). A worker uses LLM_BASE_URL if it lists
# LLM_MODEL at start, else the fallback unchecked (cmd/worker/endpoint.go), so the fallback is stocked whatever
# LLM_BASE_URL serves now: that server can go away before a worker starts or restarts. Neither: nothing to pull.
here=
if [ -z "${LLM_BASE_URL:-}" ] || [ "${LLM_BASE_URL%/v1}" = "${OLLAMA_HOST:-}" ]; then
  here=1
  get LLM_MODEL "$LLM_MODEL"
elif [ -n "${LLM_FALLBACK_URL:-}" ] && [ "${LLM_FALLBACK_URL%/v1}" = "${OLLAMA_HOST:-}" ]; then
  here=1
  get LLM_FALLBACK_MODEL "$LLM_FALLBACK_MODEL"
fi
# VERIFY_MODEL runs on VERIFY_BASE_URL, or with that empty on the endpoint the worker chose (cmd/worker/main.go,
# verifierFor), which can be this server whenever a main model is stocked here. Unset: nothing more is pulled.
verify_url=${VERIFY_BASE_URL:-}
if [ -n "${VERIFY_MODEL:-}" ] && { [ "${verify_url%/v1}" = "${OLLAMA_HOST:-}" ] || { [ -z "$verify_url" ] && [ -n "$here" ]; }; }; then
  here=1
  get VERIFY_MODEL "$VERIFY_MODEL"
fi
[ -n "$here" ] || echo "no model endpoint is ${OLLAMA_HOST:-}, nothing to pull"
