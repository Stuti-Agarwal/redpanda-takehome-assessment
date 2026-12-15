// Package reach answers "does our code actually call the vulnerable function?" for Go repositories.
// It reads the JSON that govulncheck prints and reduces it to one finding per CVE and module: reachable yes, no or unknown.
// It runs nothing itself; cmd/scan runs the scanner and the triage pipeline only reads the result file.
package reach
