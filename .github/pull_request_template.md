## What and why

<!-- One topic per pull request. What changes, and why. Link the issue if there is one. -->

## Opened by

- [ ] A person
- [ ] An AI agent (name it): ______ — a person must review every line before merging

## Where it goes

- [ ] Into the open `release/vX.Y.Z` branch: ships in the next test build (rc)
- [ ] Into `main` directly: docs, CI or process only, or a `hotfix/` (ships as a patch release)

## Security impact

- [ ] None
- [ ] Touches encryption, keys, pairing, networking, storage, CI, dependencies or agent rules.
      Explain the risk and what protects against it:

## Checks run (paste real output, not a summary)

```
cargo test -p movv
cargo clippy -p movv --all-targets -- -D warnings
cargo audit
```

## Reviewer checklist

- [ ] I read every changed line, including tests and CI.
- [ ] No secrets, keys, personal data or unrelated files.
- [ ] No new dependency, or its need is explained and `cargo audit` is clean.
- [ ] No weakened checks: no skipped, deleted or loosened tests or lints to make things pass.
- [ ] Existing vaults and files still open (format changes are versioned and tested).
