# Verification after integration

Run what applies to the ecosystem and tier. Wrap heavy commands in the project's usual limits. Record each command and
its result in the report.

## 1. Exact resolution

| Ecosystem | Check the pinned version and digest | Confirm the right package resolved |
|---|---|---|
| npm/pnpm/yarn | `npm ls <pkg>`; `jq '.packages["node_modules/<pkg>"] \| {version, integrity, resolved}' package-lock.json` | `resolved` URL is the expected registry; `npm explain <pkg>` |
| PyPI (uv/pip) | `uv pip show <pkg>` / `pip show`; the lockfile entry's `hash`/`sha256` matches the record | `python -c "import <mod>, sys; print(<mod>.__file__)"` inside the project env |
| Cargo | `cargo tree -i <crate>`; `Cargo.lock` `checksum` matches | `cargo metadata --format-version 1 \| jq '.packages[] \| select(.name=="<crate>") \| .source'` |
| Go | `go list -m <module>`; `go.sum` lines for the version | `go mod why <module>` |
| Maven/Gradle | `mvn dependency:tree -Dincludes=<g>:<a>` / `gradle dependencyInsight --dependency <a>` | group id matches the record |

Typosquatting check: the installed name, scope/group and registry exactly match `selected_candidate.package`. A
near-miss (`lodahs`, a different npm scope, a different Maven group) is a stop.

## 2. Vulnerabilities and licenses on the installed graph

- `python3 -I "$CLI" package-audit <eco>:<name>@<version> --tier <tier>`: must show no advisory beyond those the record
  accepted.
- The ecosystem's audit against the lockfile: `npm audit --omit=dev` (or `pnpm audit`), `uv run pip-audit` /
  `pip-audit -r requirements.txt`, `cargo audit`, `govulncheck ./...`, OWASP dependency-check or
  `mvn org.owasp:dependency-check-maven:check`.
- New transitive packages: compare the lockfile diff; audit any newly added package that is not trivially low risk.
- License check of new transitive packages if the project has a tool for it (`license-checker`, `pip-licenses`,
  `cargo deny check licenses`).

## 3. Provenance and signatures (T2/T3, where supported)

- npm: `npm audit signatures`.
- PyPI: verify PEP 740 attestations (`pypi-attestations verify pypi ...`) where the record relied on them.
- GitHub release artifacts: `gh attestation verify <file> --repo owner/repo`; or compare the published checksum.
- Unverified provenance stays a recorded risk; it is not a pass.

## 4. Tests

- **Contract tests** on the boundary you created: inputs and outputs in the project's types, error mapping, and the
  edge cases from the acceptance criteria.
- **Regression tests** for behaviour that existed before the integration.
- **Robustness** as the tier requires: malformed and hostile input (T2+), size and resource limits, timeouts and
  cancellation, concurrency, and the compatibility boundary (minimum and maximum supported versions).
- **Upstream tests** only now, after approval, in the normal sandbox. Run them from the pinned source, not a newer
  checkout.
- Then the project's full relevant suite.

## 5. Honest reporting

List each check as passed, failed, or not run (with the reason). A skipped, unavailable or inconclusive check is
residual risk and goes in the report; it never counts as success.
