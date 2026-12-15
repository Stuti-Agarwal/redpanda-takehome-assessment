// Package graph is the dependency graph of the scanned repositories: typed nodes, typed edges that say what established them, and three questions answered by walking edges.
// graph.go builds it from scan results (pure, deterministic); store.go keeps it in two Postgres tables and queries it with recursive SQL; keys.go builds the lookup keys Connect routes by.
// It decides nothing about a CVE: the triage package reads the blast radius and applies the rules.
package graph
