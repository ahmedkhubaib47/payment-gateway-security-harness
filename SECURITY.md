# Security

This harness attacks payment flows on purpose, so its own safety
rules come first: sandbox builds only, test cards only, no real
funds. The HTTP adapter refuses live keys and non-sandbox hosts in
code. If you find a way around that guard — a config or URL shape
that points the scenarios at a real gateway — report it privately
to ahmedkhubaibss34@gmail.com before anything else, and do not run
it against a system you do not own.

Bugs in the scenarios themselves (a check that passes when the
ledger is actually broken) are ordinary issues; a public issue with
the scenario ID and the fake target you ran is the fastest route.
Never attach real card numbers, keys, or customer data to a report.
