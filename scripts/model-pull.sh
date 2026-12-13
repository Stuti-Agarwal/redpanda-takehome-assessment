#!/bin/sh
# Pulls LLM_MODEL into the Ollama at OLLAMA_HOST: run by the compose model-pull service, and by `make model-text` on the host.
# A name ending in -text is built from the same name without -text, keeping only the language model: the published
# tag also carries an image/audio projector and a draft model, which UC1's text-only prompts never use but which cost memory.

set -eu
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
