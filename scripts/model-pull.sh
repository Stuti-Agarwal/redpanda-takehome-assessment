#!/bin/sh
# Pulls LLM_MODEL into the Ollama at OLLAMA_HOST: run by the compose model-pull service, and by `make model-text` on the host.
# A name ending in -text is built from the same name without -text, keeping only the language model: the published
# tag also carries an image/audio projector and a draft model, which UC1's text-only prompts never use but which cost memory.

set -eu
var=LLM_MODEL
# This server (OLLAMA_HOST) gets the model it serves: LLM_MODEL when it is LLM_BASE_URL (the compose default), else
# LLM_FALLBACK_MODEL when it is LLM_FALLBACK_URL (the host opt-in, README). A worker uses LLM_BASE_URL if it lists
# LLM_MODEL at start, else the fallback unchecked (cmd/worker/endpoint.go), so the fallback is stocked whatever
# LLM_BASE_URL serves now: that server can go away before a worker starts or restarts. Neither: nothing to pull.
if [ -n "${LLM_BASE_URL:-}" ] && [ "${LLM_BASE_URL%/v1}" != "${OLLAMA_HOST:-}" ]; then
  [ -n "${LLM_FALLBACK_URL:-}" ] && [ "${LLM_FALLBACK_URL%/v1}" = "${OLLAMA_HOST:-}" ] || { echo "no model endpoint is ${OLLAMA_HOST:-}, nothing to pull"; exit 0; }
  LLM_MODEL=$LLM_FALLBACK_MODEL var=LLM_FALLBACK_MODEL
fi
# Ollama's error names only the tag: say which setting it came from, so a typo there is obvious.
pull() {
  ollama pull "$1" || { echo "model-pull: could not pull $1 for $var=$LLM_MODEL: check $var (Ollama's error is above)" >&2; exit 1; }
}
# `ollama pull` fetches the registry manifest even for a model already here, which fails a start with no network.
# shortcut: a tag moved upstream is not refreshed; `ollama rm` the model, then re-run model-pull, to update it.
if ollama show "$LLM_MODEL" >/dev/null 2>&1; then
  echo "$LLM_MODEL is already here, nothing to pull"
  exit 0
fi
case "$LLM_MODEL" in
*-text)
  src=${LLM_MODEL%-text}
  ollama show "$src" >/dev/null 2>&1 || pull "$src"
  # The first FROM is the language model file; a later FROM is the projector, DRAFT and draft_* the draft model.
  # The FROM paths are the server's, so the caller must be able to read the server's model directory.
  ollama show --modelfile "$src" | awk '/^FROM /{if (n++) next} /^DRAFT |^PARAMETER draft_/{next} 1' > /tmp/uc1-text.Modelfile
  ollama create "$LLM_MODEL" -f /tmp/uc1-text.Modelfile
  ;;
*) pull "$LLM_MODEL" ;;
esac
