#!/bin/sh
# Pulls LLM_MODEL into the Ollama at OLLAMA_HOST: run by the compose model-pull service, and by `make model-text` on the host.
# A name ending in -text is built from the same name without -text, keeping only the language model: the published
# tag also carries an image/audio projector and a draft model, which UC1's text-only prompts never use but which cost memory.

set -eu
# Compose sets LLM_FALLBACK_URL: each worker uses LLM_BASE_URL if it lists LLM_MODEL at start, else the fallback with
# LLM_FALLBACK_MODEL, unchecked (cmd/worker/endpoint.go). So when this server (OLLAMA_HOST) is the fallback it gets
# LLM_FALLBACK_MODEL whatever LLM_BASE_URL serves now: that server can go away before a worker starts or restarts.
if [ -n "${LLM_FALLBACK_URL:-}" ] && [ "${LLM_BASE_URL%/v1}" != "$OLLAMA_HOST" ]; then
  [ "${LLM_FALLBACK_URL%/v1}" = "$OLLAMA_HOST" ] || { echo "no model endpoint is $OLLAMA_HOST, nothing to pull"; exit 0; }
  LLM_MODEL=$LLM_FALLBACK_MODEL
fi
# `ollama pull` fetches the registry manifest even for a model already here, which fails a start with no network.
# shortcut: a tag moved upstream is not refreshed; `ollama rm` the model, then re-run model-pull, to update it.
if ollama show "$LLM_MODEL" >/dev/null 2>&1; then
  echo "$LLM_MODEL is already here, nothing to pull"
  exit 0
fi
case "$LLM_MODEL" in
*-text)
  src=${LLM_MODEL%-text}
  ollama show "$src" >/dev/null 2>&1 || ollama pull "$src"
  # The first FROM is the language model file; a later FROM is the projector, DRAFT and draft_* the draft model.
  # The FROM paths are the server's, so the caller must be able to read the server's model directory.
  ollama show --modelfile "$src" | awk '/^FROM /{if (n++) next} /^DRAFT |^PARAMETER draft_/{next} 1' > /tmp/uc1-text.Modelfile
  ollama create "$LLM_MODEL" -f /tmp/uc1-text.Modelfile
  ;;
*) exec ollama pull "$LLM_MODEL" ;;
esac
