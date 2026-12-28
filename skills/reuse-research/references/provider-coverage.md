# Provider coverage and limits

What `reuse_intel.py` actually checks, per provider. Anything not listed is **not** checked: do it by hand or
record it in `unknowns`.

| Provider | Used by | Gives | Does not give |
|---|---|---|---|
| GitHub REST (`github-rest`) | `repo-audit` | canonical identity and redirects, archived/disabled/fork, stars, age, push and commit activity, bot share, contributors, releases and tags, detected license, SECURITY.md | code search; anything about published packages |
| OpenSSF Scorecard (`scorecard`) | `repo-audit` | individual checks with score, reason, scan date and commit | projects it has not scanned (`SCORECARD_NOT_PUBLISHED`); results older than `scorecard_stale_days` are flagged stale |
| deps.dev (`deps.dev`) | `package-*` | versions, licenses, advisory keys, source-repo mapping and its provenance status, SLSA provenance/attestations, resolved dependency graph | graphs for some ecosystems (`DEPENDENCY_GRAPH_UNAVAILABLE`) |
| OSV (`osv`) | `package-audit` | advisories for the exact version, direct and transitive (batch query), severity (CVSS v3/v4 computed locally), fixed versions, withdrawn status, aliases merged | advisories nobody has published; relevance to your code path |
| CISA KEV (`cisa-kev`) | `package-audit` | whether an advisory's CVE is known exploited | non-CVE advisories; if the feed is unavailable or stale the result is `EXPLOITATION_STATUS_UNKNOWN` |
| npm registry | `package-*` | exact version, dist integrity (sha512), install scripts (`preinstall`/`install`/`postinstall`/`prepare`), deprecation, attestation presence | signature verification (use `npm audit signatures` after install) |
| PyPI JSON + Integrity API | `package-*` | release files and sha256 digests, yanked status, trove license classifiers, PEP 740 attestation presence | build-backend behaviour of sdists (inspect `setup.py` / `pyproject.toml` statically) |
| crates.io | `package-*` | version checksum, yanked status, license | `build.rs` presence (inspect the `.crate` archive) |
| Go, Maven, NuGet, RubyGems | `package-*` via deps.dev + OSV only | versions, licenses, advisories, graph where deps.dev has it | integrity digests, install hooks: check manually (`INTEGRITY_DIGEST_MISSING`, coverage limitation) |

## Authentication and rate limits

- GitHub without a token allows 60 requests/hour, enough for about 6-10 `repo-audit` runs. Set
  `REUSE_INTEL_GITHUB_TOKEN` (or `GITHUB_TOKEN`) to a fine-grained token with **public repository read-only**
  access. The CLI never reads `gh`'s stored credentials and never prints or caches the token.
- On a rate limit the CLI waits at most `max_rate_limit_wait_seconds`, then reports the provider `rate_limited`
  and the affected fields `missing`. Use cached data (`--offline`) or wait; never treat missing fields as clean.

## Search

`find` asks these sources. A source that fails is listed in the output, and the others still answer.

| Source | Search used | Limits |
|---|---|---|
| npm, crates.io, NuGet, RubyGems | the registry's own search | crates.io: one request per second |
| Go | pkg.go.dev | |
| PyPI, Maven | [ecosyste.ms](https://ecosyste.ms) (data under CC BY-SA 4.0); PyPI has no search API of its own | returns only packages that mention every word, so the tool also searches with fewer words |
| GitHub | repository search | 10 per minute without a token, 30 with one |

Results are candidates, not recommendations: the order follows matching words and use. `find` does not search code, vendor
documentation or standards. For those use `gh search code` (needs a login), a web search, and the standard's own list of
implementations. Record where you looked in `search_scope`.

## Cache and offline use

Responses are cached under `$REUSE_INTEL_CACHE_DIR` (default `~/.cache/reuse-intel`) with per-source TTLs from the
policy. `--offline` reads only the cache; `--refresh` ignores fresh entries. Every result says whether data came from
cache and how old it is (`stale_fields`). Vulnerability data has a 1-hour TTL: re-run `package-audit` right before
adoption.
