# internal/triage/prompts/README.md

- Holds route.json, extract.json and decide.json: the JSON schemas sent to the model.
- Each schema mirrors a Go struct in internal/cve; a test checks they stay in step.
- Changing a schema or prompt requires bumping PromptVersion.
