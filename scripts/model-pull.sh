#!/bin/sh
# Pulls LLM_MODEL into the Ollama at OLLAMA_HOST: run by the compose model-pull service, and by `make model-text` on the host.
# A name ending in -text is built from the same name without -text, keeping only the language model: the published
# tag also carries an image/audio projector and a draft model, which UC1's text-only prompts never use but which cost memory.

set -eu
# Compose sets LLM_FALLBACK_URL: each worker uses LLM_BASE_URL if it lists LLM_MODEL at start, else the fallback with
# LLM_FALLBACK_MODEL (cmd/worker/endpoint.go). This server (OLLAMA_HOST) gets only the model it will be asked for.
if [ -n "${LLM_FALLBACK_URL:-}" ] && [ "${LLM_BASE_URL%/v1}" != "$OLLAMA_HOST" ]; then
  [ "${LLM_FALLBACK_URL%/v1}" = "$OLLAMA_HOST" ] || { echo "no model endpoint is $OLLAMA_HOST, nothing to pull"; exit 0; }
  # 5 s: the worker's pingTimeout for the same question.
  if timeout 5 env OLLAMA_HOST="${LLM_BASE_URL%/v1}" ollama show "$LLM_MODEL" >/dev/null 2>&1; then
    echo "$LLM_BASE_URL serves $LLM_MODEL, nothing to pull"
    exit 0
  fi
  echo "$LLM_BASE_URL does not serve $LLM_MODEL: pulling the fallback, $LLM_FALLBACK_MODEL"
  LLM_MODEL=$LLM_FALLBACK_MODEL
fi
case "$LLM_MODEL" in
*-text)
  src=${LLM_MODEL%-text}
  ollama pull "$src"
  # The first FROM is the language model file; a later FROM is the projector, DRAFT and draft_* the draft model.
  # The FROM paths are the server's, so the caller must be able to read the server's model directory.
  ollama show --modelfile "$src" | awk '/^FROM /{if (n++) next} /^DRAFT |^PARAMETER draft_/{next} 1' > /tmp/uc1-text.Modelfile
  ollama create "$LLM_MODEL" -f /tmp/uc1-text.Modelfile
  ;;
*) exec ollama pull "$LLM_MODEL" ;;
esac
