# How it works

## The parts

| Part | File | What it does |
|---|---|---|
| Reminder | `policy/reuse-first.md` | A short text added when a session starts. Says when a check is needed. |
| Research skill | `skills/reuse-research/` | The steps the agent follows, and the command-line tool. |
| Research agent | `agents/reuse-researcher.md` | Does the longer checks in its own context, with tools for reading only. |
| Guard | `skills/reuse-research/hooks/readonly_bash.py` | Checks every command the research agent wants to run. |
| Install check | `hooks/install_check.py` | Looks up the packages a command names before it installs or runs them. |
| Integration skill | `skills/adopt-and-adapt/` | Adds the chosen package or code, pinned to the exact version that was checked. |

## A check, step by step

1. **Earlier decisions.** If this was decided before and still fits, that is the answer.
2. **Your project.** Code, helpers, and the dependencies it already declares. Often the search ends here.
3. **How deep?** Quick for a formatter or a UI helper. Full for anything with untrusted input, sign-in, personal data,
   cryptography, secrets or production use. The tool refuses a quick record for the second kind.
4. **Search.** Registries and GitHub with `find`, plus official documentation. The full check compares up to five
   options and reads the source of up to three.
5. **Audit.** `check` looks at the exact version, not at the project in general.
6. **Decide.** Use your own code, adopt, adapt, port, fork, build it, or stop. "Build it yourself" is a normal answer: a few
   stable lines are often better than a dependency.

## How much checking

The amount of checking follows from what the code will be exposed to:

| Tier | Meaning | Extra steps |
|---|---|---|
| T0 | For reference, never installed or copied | |
| T1 | A normal dependency with few privileges | |
| T2 | Untrusted input, sensitive data, sign-in, or critical in production | reads the security-relevant source |
| T3 | Cryptography, permissions, secrets, sandboxing, build tools, running other code | reads the whole path and how releases are made; needs your approval |

## What can stop a choice

Each outside candidate has to pass eight points: it does the job, it fits your runtime, its licence allows your use, it
has no actively exploited vulnerability, no serious unfixed one, the download is the genuine file, there is no sign of
harmful code, and somebody still looks after it.

A point that could not be checked counts as unknown, never as passed. For some of them you can accept the risk, for a
limited time and in writing. For the licence, exploited vulnerabilities and harmful code you can't.

Popularity is shown but never replaces a check.

## Where the facts come from

| Source | Used for |
|---|---|
| npm, PyPI, crates.io, NuGet, RubyGems, pkg.go.dev | search, versions, licences, file hashes, install scripts |
| ecosyste.ms | search for PyPI and Maven |
| GitHub | repository search, activity, releases, licence |
| deps.dev | dependencies, licences, link between package and source |
| OSV | known vulnerabilities and the versions that fix them |
| CISA KEV | which of those are being exploited |
| npm and ecosyste.ms download counts | install check: whether a look-alike is hardly used |
| OpenSSF Scorecard | how the project protects its code |

What each source does not tell you is listed in
[provider-coverage.md](../skills/reuse-research/references/provider-coverage.md). If one of them fails, the answer says so.

## The guard

The research agent reads code written by strangers, and that code may contain instructions meant for it. In Claude Code, a
hook therefore checks each of its commands against a list of allowed ones before it runs. Writing files, installing,
building, running downloaded code and reading credentials are refused. If the hook itself can't run, the command is
refused too.

It is one layer, not a sandbox. [SECURITY.md](../SECURITY.md) lists what it covers.

## The install check

It reads each shell command for npm, pnpm, yarn, bun, pip, pipx, uv, poetry and cargo, and for npx, pnpm dlx, bunx and uvx.
It never runs or expands the command.

1. **Where would the package come from?** It reads the registry settings of these tools: options, environment variables, and
   files such as `.npmrc`, `pip.conf`, `uv.toml` and `.cargo/config.toml`, in the project, above it and in your home folder. If
   a name may belong to another registry, a local path or a git repository, it isn't looked up. Tokens in these files are
   not kept or sent.
2. **Does it exist?** Only the public registry is asked. An unknown name goes no further.
3. **Is it known to be bad?** OSV is asked about the version that would be installed. If it lists CVEs, they are compared
   with the CISA list of exploited vulnerabilities.
4. **Is it a look-alike?** The name is compared with the 5,000 most used names on npm or PyPI: one letter added, missing,
   changed, or two swapped, or other separators. That alone isn't enough; it must also have under 10,000 downloads
   a week on npm, or 40,000 a month on PyPI. Of 8,000 random names from each registry, 0.2% on npm and 1% on PyPI
   were close to a popular one. crates.io has no such list here.

All lookups together get 8 seconds. After that the install goes on, and the agent is told what wasn't checked.

Claude Code shows you the question. In a run without a person (`claude -p`) the command is refused. Codex can't show a
question from a hook, so there and in other agents a missing, malicious or exploited package is blocked, and a look-alike
only gives a warning. That part has unit tests but hasn't been tried in those agents.

A name taken from a variable, a list fed through `xargs`, or an install inside a script or container isn't seen.
Known vulnerabilities that nobody is known to exploit don't raise a question; `check` lists them.

## Settings

Copy [`reuse-policy.yaml`](../skills/reuse-research/config/reuse-policy.yaml) to `.claude/config/reuse-policy.yaml` in a
project, or to `~/.claude/config/reuse-policy.yaml` for all of them, and edit it. It holds the thresholds, how long
answers are cached, and the folder for decisions.

| Variable | Effect |
|---|---|
| `REUSE_FIRST_POLICY=off` | no reminder at session start |
| `REUSE_FIRST_INSTALL_CHECK=off` | no lookup before installs |
| `REUSE_POLICY` | path of a settings file |
| `REUSE_INTEL_GITHUB_TOKEN` | higher GitHub limits; read-only access to public repositories is enough |
| `REUSE_INTEL_CACHE_DIR` | where answers are cached |
