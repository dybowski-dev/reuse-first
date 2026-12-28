# Evaluation policy

How to judge candidates once they are on the shortlist. Gates come first ([security-policy.md](security-policy.md));
this file covers everything that is compared *after* the gates. Thresholds live in `reuse-policy.yaml` and are
heuristics, never rejection rules.

## Independent dimensions

Assess each candidate on every dimension separately. Do not collapse them into one score, and never let a strong
dimension compensate for a failed gate.

| Dimension | Question | Evidence |
|---|---|---|
| Functional fit | Does it implement the required behaviour and edge cases? | source, API docs, tests, examples, standard conformance |
| Architectural fit | Does its interface and execution model fit ours? | runtime, language, API surface, extension points, dependency graph |
| Correctness/quality | Is the behaviour tested and sound? | test suite, CI, fuzzing, static analysis, issue history |
| Maintenance | Can it be consumed and upgraded safely? | meaningful releases, maintainer activity, release notes, responsiveness |
| Adoption | Is there independent use? | stars, downloads, dependents, known production use |
| Integration cost | What code, configuration and operations work does it take? | footprint, adapters, build changes, migration |
| Lifecycle cost | What is the ongoing burden and the exit cost? | versioning stability, compatibility policy, upgrade path, lock-in |
| Security | Is source and artifact trustworthy enough for this tier? | Scorecard checks, advisories, provenance, workflow review |
| Licensing | Is the intended consumption permitted? | SPDX id, license text, notices, package metadata |

Optional compact scale per technical dimension, always with a one-line evidence rationale:
`0` incompatible, `1` materially deficient, `2` partial with significant adaptation, `3` acceptable, `4` strong,
`5` excellent with direct evidence. Do not sum the numbers.

## Popularity (stars)

Default bands (`research.star_bands`): `<200` limited evidence, look for corroboration; `200-999` moderate;
`>=1000` stronger community interest. None of these is proof of adoption, quality or safety, and none is a minimum.
Niche, new or enterprise projects can be excellent with few stars; famous projects can be abandoned or compromised.
Corroborate with downloads, reverse dependencies (deps.dev dependents) or known integrations. Download counts are
noisy and ecosystem-specific.

## Maturity

Use age, commit history, releases, release recency and maintainer activity together.

| Signal | Default | Meaning |
|---|---|---|
| Repository age | `<90` days | new project: elevated verification (`NEW_PROJECT`) |
| | `90-364` days | developing: check releases and maintainers (`DEVELOPING_PROJECT`) |
| | `>=365` days | established age: a signal, not a quality finding |
| No meaningful activity | `>=365` days | maintenance warning (`STALE_ACTIVITY`), not a rejection for stable low-churn software |
| No releases or tags | | missing release discipline (`NO_RELEASES_OR_TAGS`): decide whether a pinned commit is acceptable |
| Bot-dominated commits | | dependency bumps and formatting are not maintenance (`BOT_DOMINATED_ACTIVITY`) |
| One author dominates | `>=80%` | bus-factor concern (`SINGLE_MAINTAINER_CONCENTRATION`) |

## Choosing the strategy

After the gates, compare these options for the surviving candidates. Prefer the earliest option that satisfies the
acceptance criteria at an acceptable lifecycle cost:

1. **REUSE_INTERNAL**: existing project code or an already-shipped dependency does it.
2. **ADOPT_EXTERNAL**: an official SDK or a maintained package, consumed unchanged.
3. **ADAPT_EXISTING**: a package behind a project-owned adapter, wrapper, plugin or extension point, or with a
   small documented patch.
4. **PORT_COMPONENT**: reimplement one component in our language or runtime from a permissively licensed source,
   keeping attribution. Requires a license that permits it and an internal owner.
5. **FORK_UPSTREAM**: only when upstream changes are required, no extension path exists, and someone will own
   the fork (upstream tracking, security patches).
6. **BUILD_FROM_SCRATCH**: reuse options are inferior or unavailable. Record what was searched (`search_scope`)
   and why each candidate lost.
7. **NO_GO**: no option passes the gates within the risk tolerance. Name the blocking conditions.

Vendoring (copying a release into the tree) is a form of ADOPT_EXTERNAL or ADAPT_EXISTING: record it in the
`implementation_plan` with the exact commit and the license files that must travel with the code.

## Lifecycle-cost questions

- How often does upstream release breaking changes? Is there a compatibility policy or semver discipline?
- How large is the transitive dependency footprint we inherit, and is any of it already in our lockfile?
- What does it cost to remove it later? An adapter boundary keeps that cost low.
- Who on our side watches its advisories and upgrades it?
