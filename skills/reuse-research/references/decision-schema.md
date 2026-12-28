# Decision record contract (schema 1.1.0)

The research result. `save-decision` validates it at the **research stage** and stores it as
`<project>/.reuse-decisions/<feature_id>.json` (`.claude/reuse-decisions/` in projects that already have that folder;
the `output.report_directory` policy setting overrides both). The directory is git-ignored by default. A changed record for the
same `feature_id` is kept as `<feature_id>.<timestamp>.json`. Full valid example:
[decision-example.json](decision-example.json).

Validation has two stages:

| Stage | Who runs it | Approvals, exceptions, deferred checks | Result |
|---|---|---|---|
| `research` | the researcher, through `save-decision` | must be absent: listed in `pending` instead | `FINAL`, `PENDING_APPROVAL`, `PENDING_VERIFICATION`, or a draft |
| `adoption` (default of `validate-decision`) | the main session, in `adopt-and-adapt` and `recheck-decision` | must be present and well formed; anything still pending is an error | exit 0, or stop |

The CLI stamps two fields on every stored record; do not write them yourself:

- `status`: `FINAL` (nothing pending), `PENDING_APPROVAL` (the user must approve the tier or accept an `UNKNOWN`
  gate), `PENDING_VERIFICATION` (only an adoption-time check is left), `BLOCKED` (a recorded verification failed).
- `pending`: `[{kind: approval|exception|verification, gate, todo}]`, each `todo` a plain-language next step.

An invalid record is not lost: `save-decision` writes it to `<feature_id>.draft.json` and exits 3. Fix it with
`patch-decision` (below) instead of sending the whole record again. Drafts are never accepted by `adopt-and-adapt`.

Fields that do not apply are `null` or omitted. Never invent a value (a digest, a SHA, a license) to fill a field.

## Starting a record: `draft`

`draft [ECO:NAME@VERSION] [--repo OWNER/REPO] --feature-id ID --decision D [--tier T] [--depth quick]` audits the choice
and writes `<feature_id>.draft.json` with the evidence, the candidate and every gate the audit can settle. Whatever needs
judgement is a value starting with `TODO`; the output lists each one with its path. A record with a `TODO` left cannot be
saved.

## Feature brief (`feature_brief`)

```yaml
feature_id: csv-export-2026-12          # stable id; becomes the file name
objective: <capability to implement>
acceptance_criteria:
  - <observable requirement>
constraints:
  language: <language/runtime or unknown>
  platform: <target environment or unknown>
  architecture: <relevant constraints or unknown>
  performance: <latency/throughput/memory, or null>
  security: <data sensitivity, trust boundaries, privilege context>
  licensing: <project policy, or null>
existing_context:
  relevant_paths: []
  existing_dependencies: []
  conventions: []
nonfunctional_requirements: []
security_sensitive: false    # required for quick research; true or unsure means full research
# added by the researcher:
user_requirements: []        # what the brief states
inferred_assumptions: []     # what the researcher concluded; each one must be checkable
```

## Record fields

| Field | Required | Content |
|---|---|---|
| `schema_version` | yes | `"1.1.0"` (`"1.0.0"` records stay valid) |
| `depth` | no | `quick` or `full`. `quick` is accepted only for `T0`/`T1` with `feature_brief.security_sensitive: false` |
| `feature_id` | yes | from the brief |
| `created_at` | yes | ISO 8601 UTC |
| `feature_brief` | yes | object above; needs at least `objective`, `acceptance_criteria`, `constraints` |
| `risk_tier` | yes | `T0`-`T3` |
| `decision` | yes | `REUSE_INTERNAL`, `ADOPT_EXTERNAL`, `ADAPT_EXISTING`, `PORT_COMPONENT`, `FORK_UPSTREAM`, `BUILD_FROM_SCRATCH`, `NO_GO` |
| `selected_candidate` | external decisions | see below; for `REUSE_INTERNAL` give `internal_paths` |
| `technical_assessment` | recommended | per dimension `{score 0-5, rationale}`; never summed |
| `gate_results` | yes (all 8 gates for external decisions) | `[{gate, result, evidence[], exception?, non_waivable_condition?}]` |
| `evidence` | yes | evidence items (below) |
| `risks` | yes | residual risks with mitigation |
| `unknowns` | yes | what could not be established, and why (provider unavailable, not supported, not inspected) |
| `rejected_candidates` | yes | `[{name, reason}]`; every entry needs a reason |
| `search_scope` | for `BUILD_FROM_SCRATCH` with no candidates | `{internal: [...], external: [...], unavailable: [...]}` |
| `blocking_conditions` | `NO_GO` (or failed/unknown gates) | what would have to change |
| `implementation_plan` | yes | ordered steps for `adopt-and-adapt` or the bespoke implementation |
| `verification_plan` | yes (T2/T3 external: non-empty) | tests, audits and checks to run after integration |
| `human_approval` | T3 external, written by `approve-decision` (never by the researcher) | `{approver, approved_at}`; `approved_at` ISO 8601, not before `created_at` |
| `decision_rationale` | yes | why this option beats the others |

### `selected_candidate`

```json
{
  "name": "owner/project",
  "repository_url": "https://github.com/owner/project",
  "source_commit": "<full 40/64-hex SHA or null>",
  "package": {"ecosystem": "npm", "name": "example", "version": "1.2.3", "integrity": "sha512-... or null"},
  "license": "MIT",
  "source_mapping": "verified | unverified"
}
```

External decisions need an immutable reference: a full commit SHA, an exact version (no `^ ~ < > = *` or spaces),
or both. `license` is the identified SPDX id or expression.

### Gate result

```json
{
  "gate": "high_severity_vulnerability",
  "result": "UNKNOWN",
  "evidence": ["E4"],
  "exception": {"approver": "j.doe", "rationale": "affected function unused; see E5", "scope": "lib 2.3.1 only",
                "expiry": "2027-03-31T00:00:00Z", "approved_at": "2026-12-15T10:30:00Z"}
}
```

Gates: `functional_compatibility`, `runtime_architecture`, `licensing_policy`, `known_vulnerability`,
`high_severity_vulnerability`, `artifact_integrity`, `malicious_behavior`, `maintenance_viability`.
Results: `PASS`, `FAIL`, `UNKNOWN`, `NOT_APPLICABLE`, `PENDING_VERIFICATION`. `PASS`/`FAIL` need evidence. Any
`FAIL` forbids an external decision.

- `UNKNOWN` on an external decision needs an exception before adoption. The researcher leaves it out (the record
  becomes `PENDING_APPROVAL`); the main session adds it with `approve-decision --gate` once the user accepts the
  risk. An exception has `approver`, `rationale`, `scope`, `expiry` and `approved_at`; an expired one is invalid.
- On the non-waivable gates (`malicious_behavior`, `licensing_policy`, `known_vulnerability`) `UNKNOWN` is an error
  unless `"non_waivable_condition": false` asserts, with evidence, that the condition is ruled out
  ([security-policy.md](security-policy.md)). `approve-decision` never writes an exception for them.
- `PENDING_VERIFICATION` is allowed only on `artifact_integrity` of an external decision: a check that needs the
  artifact installed (for example `npm audit signatures`). `adopt-and-adapt` runs it in a scratch folder and records
  the result with `record-verification`.

### Evidence item

```json
{
  "id": "E1",
  "claim": "The repository is not archived",
  "source_url": "https://api.github.com/repos/owner/project",
  "provider": "github-rest",
  "observed_at": "2026-12-15T10:00:00Z",
  "subject_version": "<commit or package version>",
  "result": true,
  "confidence": "high"
}
```

One claim per item, at most 200 characters, with the `source_url` that supports it; do not paste API responses
or file contents. The whole record should stay under about 12,000 characters (larger records get a warning).

`confidence` (`low`, `medium`, `high`, `max`) is about this claim, not about the project. Contradictory evidence is
kept and reconciled in `decision_rationale`, never dropped.

## Validator exit codes

`0` valid, `3` invalid (errors listed; `save-decision` keeps a draft, `approve-decision` and `record-verification`
leave a `BLOCKED` record), `2` unreadable input. Warnings do not fail validation but should be addressed.
`save-decision` exits 0 for `PENDING_APPROVAL` and `PENDING_VERIFICATION`: those are valid research results.

## Fixing a draft: `patch-decision PATH -`

Send only the change, as JSON on stdin, in one of two forms:

- a JSON Merge Patch (RFC 7386), an object merged into the record; `null` deletes a key:
  `{"selected_candidate": {"license": "MIT"}, "warnings": null}`;
- a list of JSON Patch operations (RFC 6902 subset: `add`, `remove`, `replace`; `-` appends to a list):
  `[{"op": "replace", "path": "/gate_results/3/result", "value": "PASS"}]`.

The patched record is validated and saved like `save-decision` (research stage, so a patch cannot add an approval).
`PATH` must be a `.json` file inside the project's decision folder.

## Recording approvals and checks (main session only)

The research agent's guard refuses both commands.

| Command | Writes | Refuses |
|---|---|---|
| `approve-decision PATH --approver NAME` | `human_approval {approver, approved_at: now}` | non-external decisions |
| `approve-decision PATH --approver NAME --gate G --rationale R --scope S --expiry ISO` | an exception on gate `G` | a gate that is not `UNKNOWN`, a non-waivable gate, a past expiry |
| `record-verification PATH --gate G --result PASS\|FAIL --evidence TEXT [--source-url URL]` | evidence `V<n>` and the gate result | a gate that is not `PENDING_VERIFICATION` or `UNKNOWN` |

Each command re-validates at the adoption stage and writes the new `status`. Run `approve-decision` only after the
user said yes in the conversation: the command records consent, it cannot check that consent was given.

## Rechecking a stored decision

`recheck-decision PATH` re-audits the selected candidate before integration. Each check reports `same`, `changed` or `unknown`:

| Check | Compares |
|---|---|
| `record_valid` | the record still validates today (exceptions not expired) |
| `package_version_resolves`, `package_yanked`, `package_deprecated` | the exact version still exists and is not withdrawn |
| `artifact_integrity` | the recorded digest still matches the registry |
| `package_license` / `repository_license` | normalized license unchanged |
| `vulnerabilities` | advisories not mentioned anywhere in the record are new |
| `known_exploited` | no advisory entered CISA KEV |
| `repository_identity`, `repository_archived`, `repository_disabled` | repository not renamed, transferred, archived or disabled |
| `source_commit_exists` | the recorded commit SHA still exists in the repository |

Verdict `PROCEED`, `PROCEED_WITH_UNKNOWNS` (provider gaps, never a pass) or `STOP_RERUN_RESEARCH` with exit code `4`:
re-run research and save a superseding record.
