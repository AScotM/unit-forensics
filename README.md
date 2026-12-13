# unit-forensics

Read-only systemd inspection and forensic snapshot comparison for Linux. Go 1.27; standard library only. GPL-3.0-or-later.

```sh
go build -o unit-forensics .
./unit-forensics -command scan
./unit-forensics -command inspect -unit httpd.service -deep
./unit-forensics -command failed -deep
./unit-forensics -command snapshot -all -snapshot baseline.json
./unit-forensics -command snapshot -all -snapshot current.json
./unit-forensics -command diff -baseline baseline.json -snapshot current.json
```

Use `-user` for the user manager, `-format json` for machine-readable reports, and `-strict` to fail on high risk or incomplete collection. Snapshots automatically collect deep evidence. Compare snapshots from the same host, scope and selection. `-all` covers loaded inactive services, not every installed unit file. Default redaction omits journal messages, process arguments and selected sensitive properties; `-sensitive` restores them. Redaction is not an anonymity guarantee: paths, descriptions and other metadata may still be sensitive. Output files use mode 0600. Risk scores are heuristics, not vulnerability verdicts. Recursive process enumeration targets cgroup v2; MainPID is retained as a fallback. Process and file evidence can change during collection. No service state is modified.

Tests: `go test ./...` and `go vet ./...`.
