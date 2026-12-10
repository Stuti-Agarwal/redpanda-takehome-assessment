# Recorded govulncheck output

`called.json` and `imported.json` are real output of
`go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 -format json ./...`, run on 10 December 2026
in `called/` and `imported/` (Go 1.27.5, database https://vuln.go.dev).

Both modules require `golang.org/x/text v0.3.5`. `called` calls `language.Parse`, which is
vulnerable in that version (GO-2021-0113, CVE-2021-38561). `imported` imports the same package
and calls nothing vulnerable.

The files were trimmed after recording: the roughly 200 `osv` messages that no finding refers to
(standard-library entries, 600 KB) were removed. Every message that is left is what govulncheck
printed. To record again, run the command above in each directory.
