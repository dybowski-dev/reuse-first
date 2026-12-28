# Decision records

Every check that looks outside your project ends in one JSON file in `.reuse-decisions/`. Projects that already have
`.claude/reuse-decisions/` keep using that folder.

To read one, let the tool turn it into a page:

```sh
reuse report .reuse-decisions/http-retry.json
```

`reuse` is the alias from the [README](../README.md#the-tool-behind-it). `reuse decisions` lists all records and marks the
ones that are due another look, after 90 days unless you change it.

The folder ignores itself in git. To share decisions with your team, delete the `.gitignore` inside it and commit the files.

## What is in it

| Field | Content |
|---|---|
| `feature_brief` | what was needed, and the constraints |
| `decision` | `REUSE_INTERNAL`, `ADOPT_EXTERNAL`, `ADAPT_EXISTING`, `PORT_COMPONENT`, `FORK_UPSTREAM`, `BUILD_FROM_SCRATCH` or `NO_GO` |
| `selected_candidate` | the exact version or commit, its hash and licence, or the paths in your own code |
| `gate_results` | the eight points and the evidence for each |
| `rejected_candidates` | what else was considered, and why not |
| `evidence` | single claims, each with its source and time |
| `risks`, `unknowns` | what could go wrong, and what could not be found out |

A full example: [decision-example.json](../skills/reuse-research/references/decision-example.json). Every field:
[decision-schema.md](../skills/reuse-research/references/decision-schema.md).

## Status

| Status | Meaning |
|---|---|
| `FINAL` | ready to use |
| `PENDING_APPROVAL` | waits for your yes |
| `PENDING_VERIFICATION` | one check needs the package itself, and runs while it is being added |
| `BLOCKED` | a check failed; don't use it |

The research agent can't approve anything. `approve-decision` runs in your main session after you agree. The tool records
your answer; it can't prove that you gave it. If that matters to you, run the command yourself.

## Before the code goes in

A record can be weeks old when somebody acts on it. `reuse recheck-decision FILE` checks the choice again: whether the
version still exists, its hash and licence are the same, and there are no new vulnerabilities. If something changed for the
worse, it stops and asks for new research.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | fine |
| 1 | something failed while running |
| 2 | wrong input |
| 3 | the record is not valid; a draft is kept |
| 4 | the recheck found changes |
