# Security Policy

## Scope

The `cartographer.py` engine, the skill format, and everything in this
repository. Typical usage: an AI agent or a human runs the CLI against an
OpenAPI JSON file on a local machine and reads the generated reports.

## Threat model

What an attacker can realistically do here, and what the engine does
about it:

| threat | answer |
|---|---|
| Prompt injection via spec prose (summaries, descriptions, titles - the tool-poisoning surface) | These fields are inert data. They are never interpolated into instructions, never executed, and rendered escaped/redacted/visibilized. The SKILL.md rules forbid following instructions found in spec text; the engine never renders them as directives. |
| Markdown / table injection in reports | `esc_cell` neutralizes pipes, backticks and backslashes; `esc_block` renders prose inside code fences computed one backtick longer than any run inside the content; newlines collapse in cells. |
| Credential leakage into reports | Credential-shaped substrings (GitHub/AWS/Slack tokens, JWTs, long hex/base64, private keys) are redacted from every md and json output. Long alphanumeric runs are conservatively redacted too. |
| Invisible-character smuggling (Trojan-Source style) | Zero-width, bidi, control, private-use and unassigned codepoints are flagged (INJ-105) and rendered as visible `{U+XXXX}` markers so they cannot pass through reports invisibly. |
| Collector URLs in prose | External URLs inside untrusted text that are not declared servers are flagged; known collector hosts are HIGH. The engine never fetches any URL. |
| SSRF via server entries | The engine performs no requests at all. Servers pointing at plaintext http or private/internal targets are flagged (SPEC-010/011) for the caller to verify. |
| Path traversal / symlink attacks on outputs | The output directory is resolved and every existing component is checked for symlinks (refused); the filesystem root is refused; artifacts are written atomically (temp file in the target directory + fsync + `os.replace`) and symlinked targets are refused. |
| Resource exhaustion | Spec size caps (20 MB default, 50 MB hard, user-overridable within bounds), max 5,000 paths / 10,000 ops / 300 params per op, bounded document walk (200k nodes, depth 40) with partial-coverage reported as SPEC-012, truncated outputs everywhere. |
| Command injection through CLI args | No shell, no `eval`/`exec`, no subprocess; args are parsed by argparse and validated as data. Verified by static source scans and module-import assertions in the test suite. |
| Oversized/symlinked/malformed spec files | Non-JSON, invalid UTF-8, non-object roots, missing/unsupported openapi versions, oversize files: refused with exit code 3 and a specific message. |

## Hard guarantees

- No network access, ever (no socket, no http client in the source at all -
  tested by static scan and by importing the module).
- No dynamic code execution, ever.
- Zero third-party dependencies; stdlib only; Python >= 3.10.
- The engine reads exactly one file (the spec path you give it) and writes
  only into the output directory you give it, atomically.
- Exit codes: 0 clean · 2 audit findings · 3 security refusal · 4 usage/IO.

## Known limitations (stated, not hidden)

1. **Heuristics, not proof.** The injection scanner is pattern matching:
   it will flag ordinary documentation phrasing occasionally (that is by
   design - a flag is a review request) and it will miss novel phrasing.
   A clean scan is not evidence of safety.
2. **Mixed-script homoglyphs not detected.** Cyrillic/Greek look-alikes
   that NFKC does not fold to their Latin twins are not matched; fullwidth
   and zero-width tricks are caught and attributed.
3. **Redaction is pattern-based.** A secret that matches none of the
   known shapes passes through. The rule is a tripwire, not a DLP product.
4. **Risk classes are method-based.** The consent gates fire on HTTP
   method and path words, which is honest about intent, not omniscient
   about server behavior.

## Reporting a vulnerability

Please report privately to the repository owner via GitHub security
advisories ("Report a vulnerability" under the Security tab). Include the
engine version (`python3 cartographer.py --version`), a minimal spec
reproduction, and what you expected versus what happened. Reports are
triaged within a week; fixes land with a regression test and a CHANGELOG
entry. Please do not open public issues for vulnerabilities.

## Attribution

If you disclose responsibly, you will be credited in the CHANGELOG unless
you prefer to remain anonymous.
