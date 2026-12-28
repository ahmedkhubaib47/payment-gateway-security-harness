# Contributing

Thanks for your interest in the Payment Gateway Security Harness.

## Safety rules (non-negotiable)

- Sandbox and test environments only. Never run this harness against a
  production gateway, a third-party system you do not own, or with real
  funds or real payment cards.
- Use documentation-grade test values only. Never commit real
  credentials, API keys, card data, personal data, or proprietary
  material.
- The harness safety guard refusing non-sandbox targets and live keys
  must not be weakened. Changes that bypass it will not be merged.

## Workflow

1. Open an issue describing the scenario or fix before large changes.
2. Fork the repository and create a branch.
3. Add or update scenarios with the ledger-invariant oracle in mind:
   every scenario must pass against the secure reference fake and be
   caught against the vulnerable fake, or the difference must be
   explained in the pull request.
4. Run the full test suite:

   ```bash
   python3 -m unittest discover -s tests -v
   ```

5. Open a pull request describing what changed, why, and the test
   output.

## Reporting security issues

See [SECURITY.md](SECURITY.md). Do not open a public issue for a
suspected vulnerability.
