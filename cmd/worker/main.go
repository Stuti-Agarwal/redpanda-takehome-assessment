// Entry point for the triage worker; one binary serves either lane via LANE_TOPIC and GROUP_ID.
// run(): load and validate config, build adapters (kafka, llm, fetch, store), the pipeline and the handler, then start the ops server and consumer.
// On SIGTERM: stop polling, finish in-flight records, commit, close clients, exit non-zero only on error.

package main

// main is filled in with the LLM workflow in the next phase.
func main() {}
