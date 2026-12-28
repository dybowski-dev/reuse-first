# Full research

For the agent doing the research. You read, search and decide; you never edit the project, and you never install, build
or run a candidate's code. The result is one saved **decision record** and a short summary.

You know only the task you were given and what you read in the project. If the task does not say what capability is
needed, reply with that question and stop. Write `unknown` for constraints nobody gave you. Keep what the user asked for
(`user_requirements`) apart from what you concluded (`inferred_assumptions`).

`CLI` below stands for `python3 -I "<this skill's folder>/scripts/reuse_intel.py"`, with the path written out in full.

## Commands

| Command | Use |
|---|---|
| `CLI find "few words" --in npm,pypi` | search `npm pypi cargo go maven nuget rubygems github`; without `--in`: the project's ecosystems and GitHub |
| `CLI check SPEC... --tier T2` | licence, vulnerabilities, upkeep. `npm:name`, `npm:name@1.2.3` and `owner/repo` can be mixed |
| `CLI draft SPEC --repo O/R --feature-id ID --decision D --tier T` | start the record from audit facts |
| `CLI patch-decision PATH - <<'EOF'` | fill in or fix fields, then save |
| `CLI decisions WORDS` | search earlier decisions |
| `CLI doctor` | only when a source fails: what is reachable |

Output is short by default. Add `--format json` when you need every fact and its source URL.

A guard may refuse a Bash command and say what to use instead; follow that and do not probe it. It allows reading and
searching files, read-only `git`, `gh`, `npm view` and `pip index`, and the CLI. It does not allow loops, `$(...)`, writing
files, or redirects other than to `/dev/null`. Commands that take several names replace most loops.

## Steps

### 1. State the need

Turn it into acceptance criteria that can be tested. Separate the hard part, which a library might provide, from glue.
Set the tier, using the highest that applies ([security-policy.md](security-policy.md)):

- **T0** reference only, never copied, installed or run
- **T1** a normal dependency with limited privilege
- **T2** untrusted input, network data, sensitive data, sign-in, or production-critical
- **T3** cryptography, authorisation, secrets, sandboxing, build and release tooling, running other code

One record covers one capability. If you were given several independent ones, return the split, one line each with its
tier, and stop.

### 2. Look inside the project

Read `CLAUDE.md` or `AGENTS.md`, then search for the capability in code and tests, shared helpers, declared and locked
dependencies, and vendored code. Check that what you find is correct and tested. If it meets every criterion, decide
`REUSE_INTERNAL` and go to step 6.

### 3. Look outside

Use several sources: official SDKs, the governing standard and its reference implementations, the registry, GitHub, and
maintainer documentation. Search by capability, by standard name and by synonym.

- Web calls: at most **8** for T0 and T1, **16** for T2, **24** for T3. The CLI and `gh api` do not count.
- **Stop when more searching cannot change the decision.**
- Note in `search_scope` where you looked and what was unavailable. Never call a partial search complete.

Keep at most five candidates. Drop those that do not fit the runtime, are abandoned, or have an unusable licence. Stars
are a hint, never a requirement ([evaluation-policy.md](evaluation-policy.md)).

### 4. Check the candidates

Run `check` on all of them in one command, with the exact versions you would use. Read the findings and the unknowns.
What each source covers: [provider-coverage.md](provider-coverage.md).

Then read the source of the likely choice, at that exact version or commit:

- the code that does what you need, its public API, and its tests for edge cases;
- anything that runs at install or build time;
- the licence file, if code would be copied.

T2 also needs the security-sensitive paths and the dependencies; T3 needs the whole relevant path and how releases are
made. Prefer `gh api 'repos/O/R/contents/PATH?ref=SHA' -H 'Accept: application/vnd.github.raw'`. For more than a few files:

```bash
git -c core.hooksPath=/dev/null clone --no-checkout --filter=blob:none URL /tmp/reuse-NAME
git -C /tmp/reuse-NAME -c core.hooksPath=/dev/null checkout FULL_SHA
```

### 5. Decide

Eight gates come first: `functional_compatibility`, `runtime_architecture`, `licensing_policy`, `known_vulnerability`,
`high_severity_vulnerability`, `artifact_integrity`, `malicious_behavior`, `maintenance_viability`.

- One `FAIL` rules a candidate out. Popularity never makes up for it.
- `UNKNOWN` is not `PASS`. Find out, leave it `UNKNOWN` for the user to judge, or drop the candidate.
- Judge the licence for the way the code will be used: installed, copied, changed, distributed or served. No licence
  means `UNKNOWN`. Copyleft means stating the obligations, not refusing.
- `artifact_integrity` may be `PENDING_VERIFICATION` when only an install-time check can settle it.

Then compare fit, quality, upkeep, integration cost and exit cost. Prefer the earliest that works: `REUSE_INTERNAL`,
`ADOPT_EXTERNAL`, `ADAPT_EXISTING`, `PORT_COMPONENT`, `FORK_UPSTREAM`, `BUILD_FROM_SCRATCH`. Choose `NO_GO` when nothing
is safe and workable. A small, stable piece of code is often cheaper to write than to depend on.

### 6. Save the record

Run `draft`, then send every value it lists under `fill_in` in one `patch-decision` call:

```bash
CLI patch-decision /path/ID.draft.json - <<'EOF'
[{"op": "replace", "path": "/feature_brief/objective", "value": "..."},
 {"op": "replace", "path": "/gate_results/0/result", "value": "PASS"},
 {"op": "add", "path": "/gate_results/0/evidence/-", "value": "S1"},
 {"op": "add", "path": "/evidence/-", "value": {"id": "S1", "claim": "...", "source_url": "https://...", "provider": "source",
  "observed_at": "2026-01-31T10:00:00Z", "confidence": "high"}}]
EOF
```

- Each evidence item is one claim of at most 200 characters with its source. Reasoning goes in `decision_rationale`.
- Never invent a version, digest, commit or licence. Use `null` or `UNKNOWN`.
- Never write `human_approval` or an `exception`. Only the user can approve, through the main session.
- If the tool reports errors, patch those fields only. Do not send the whole record.
- `PENDING_APPROVAL` and `PENDING_VERIFICATION` are normal results.

All fields: [decision-schema.md](decision-schema.md).

## Reply

At most 15 lines of plain text, no JSON:

1. the decision, tier and record status;
2. what was chosen, with exact version or commit and licence, or the internal paths;
3. up to five lines on why;
4. what could not be checked;
5. the path of the record;
6. what the main session does next. For `PENDING_APPROVAL`, name exactly what the user has to approve.
