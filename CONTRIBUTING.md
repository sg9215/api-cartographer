# Contributing

Thanks for considering a contribution. This project has a few hard rules
that keep it trustworthy; changes that weaken them will not be merged.

## Ground rules

1. **Zero dependencies, stdlib only, no network.** The engine must keep
   running offline on a stock Python 3.10+. No `urllib.request`, no
   sockets, no subprocess, no `eval`/`exec` - the test suite statically
   scans the source for all of these.
2. **Untrusted spec text stays data.** Any rendering change must keep
   escaping pipes/backticks/backslashes, keep redacting credential-shaped
   substrings, and keep visibilizing invisible characters. Any parsing
   change must keep treating description/summary/title values as inert
   strings.
3. **Dry-run forever.** The engine never sends a request. Feature
   requests for "just execute the plan" will be declined; consent gates
   exist precisely because execution is the caller's deliberate act.
4. **Bounded inputs.** Every new field needs a length cap and a test for
   it; every new path needs the symlink refusal and confinement checks;
   every new scan needs a false-positive note in
   `references/finding-codes.md`.
5. **Honesty over polish.** No fabricated statistics, no detection claims
   a test does not prove, no hidden limitations. False-positive rates and
   known gaps stay documented in the README and SECURITY.md.

## Workflow

- Run the full suite before pushing: `cd tests && python3 -m unittest
  discover -v` (124 tests must pass, no skips introduced silently).
- If you touch rendering or the engine in any way, re-run
  `bash examples/make-examples.sh` and commit the regenerated artifacts
  only if the change was intentional; CI's replay gate diffs them
  byte-for-byte.
- Every bug fix lands with a regression test that fails without it.
- New finding codes need: the code in the engine, a row in
  `references/finding-codes.md`, a test firing it, and a test proving the
  closest benign phrasing does *not* fire it at the same severity.

## Reporting security issues

See SECURITY.md - private disclosure via GitHub security advisories,
never public issues.
