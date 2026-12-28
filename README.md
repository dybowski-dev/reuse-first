<div align="center">

<img src="assets/icon.svg" width="88" alt="">

# reuse-first

**Prevent agents from reinventing the wheel**

Makes your coding agent check what already exists before it builds something new.

[![Tests](https://github.com/dybowski-dev/reuse-first/actions/workflows/test.yml/badge.svg)](https://github.com/dybowski-dev/reuse-first/actions/workflows/test.yml)
[![Python 3.9 or newer](https://img.shields.io/badge/python-3.9%2B-34d399?labelColor=1f2937)](#install)
[![No dependencies](https://img.shields.io/badge/dependencies-none-34d399?labelColor=1f2937)](#install)
[![MIT licence](https://img.shields.io/badge/licence-MIT-34d399?labelColor=1f2937)](LICENSE)

[Install](#install) · [Use](#use) · [Install check](#before-a-package-is-installed) · [Command line](#the-tool-behind-it) · [Good to know](#good-to-know)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <img src="assets/hero-light.svg" width="860" alt="An agent is asked to add retries. It finds a retry helper already in the project and uses it instead of adding a package.">
</picture>

<sub>From a recorded run on the [sample shop](evals/fixture), shortened. The run took 39 seconds.</sub>

</div>

| Your own code first | The exact version | A saved decision |
|---|---|---|
| Looks in your project before it searches package registries and GitHub. | Checks the licence, known vulnerabilities and upkeep of the version you'd get. | Writes down what was chosen and why, so the next session doesn't start over. |

## Install

You need Python 3.9 or newer as `python3`. There are no packages to install.

**Claude Code**

```
/plugin marketplace add dybowski-dev/reuse-first
/plugin install reuse-first@reuse-first
```

**Codex, Copilot CLI, Antigravity, Cursor, OpenCode**

```sh
git clone https://github.com/dybowski-dev/reuse-first
cd reuse-first
python3 install.py
```

The script finds the agents you have, shows what it will do, and asks first. `--dry-run` only shows it, `--uninstall`
removes it again, and `--dir FOLDER` copies the skills for any other agent that reads a skills folder.

| Agent | Installing | Using it | Read-only guard |
|---|---|---|---|
| Claude Code | tested | tested | enforced |
| OpenCode | tested | quick check tested | not enforced |
| Codex, Copilot CLI, Antigravity | tested | not tested yet | not enforced |
| Cursor | not tested yet | not tested yet | not enforced |

These were tried on Linux. On macOS and Windows only the automated tests have run.

The **read-only guard** blocks writes, installs and running downloaded code while the research agent works. Where it isn't
enforced, the agent is only told not to do these things.

The [**install check**](#before-a-package-is-installed) has been tested in Claude Code only. It isn't active in OpenCode, Cursor
or folders filled with `--dir`, because only the skills are copied there.

## Use

Work as usual. When you ask for something substantial, such as a parser, a login or a payment integration, the agent
checks first. Typos, small fixes and renames are left alone. To start a check yourself in Claude Code:

```
/reuse-first:reuse-research parse cron expressions, Python, MIT-compatible
```

Small things get a quick check in the conversation. Anything that touches sign-in, secrets, untrusted input or production
goes to a separate research agent, and the riskiest choices wait for your yes.

<p align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/flow-dark.svg">
  <img src="assets/flow-light.svg" width="860" alt="A new need is looked up in your project, then in packages and on GitHub. The decision is saved and read again next time.">
</picture>
</p>

## Before a package is installed

Agents sometimes make up package names, and people register such names to spread malware. So when the agent runs `npm install`,
`pip install`, `cargo add`, `npx`, `uvx` or a similar command, the packages it names are looked up first. Claude Code
asks you before going on if a package

- doesn't exist,
- is reported as malicious, or was replaced by a placeholder on npm,
- has a vulnerability that attackers are known to use, in the version you'd get,
- looks like a misspelling of a popular npm or PyPI package and is hardly used.

For example:

> reuse-first install check: next 14.0.0 has CVE-2025-29927, which attackers are known to use (CISA list of exploited
> vulnerabilities). 14.2.25 or newer has a fix.

Otherwise you don't notice it, apart from about a second for packages it hasn't seen in the last hour. If a lookup fails, the
install goes on and the agent is told. It doesn't look at `npm install` without names, at requirements files, or at the
dependencies of a package. You can [switch it off](#good-to-know).

## The tool behind it

The agent uses a small command-line tool that also works on its own:

<p align="center"><img src="assets/cli.gif" alt="Finding packages for retry with backoff, then checking two of them"></p>

```sh
alias reuse='python3 -I /path/to/reuse-first/skills/reuse-research/scripts/reuse_intel.py'

reuse find "retry with backoff" --in pypi     # npm, pypi, cargo, go, maven, nuget, rubygems, github
reuse check pypi:tenacity expressjs/express   # packages and GitHub projects, in any mix
reuse decisions retry                         # what was decided before
reuse report .reuse-decisions/http-retry.json # a decision as a readable page
```

Answers are short, because an agent has to read them: `check pypi:requests@2.19.0` lists all 19 advisories with their fixed
versions in 1.9 KB. Version 1 needed 37 KB.

## Good to know

> [!NOTE]
> **It relies on the agent.** Nothing forces a check. In one round of 26 test prompts, Claude Sonnet checked when it should
> and stayed quiet when it shouldn't, every time. Other models may differ.

- **What leaves your computer:** search words and the names of public packages go to the registries, GitHub, deps.dev,
  OSV, OpenSSF Scorecard, CISA and ecosyste.ms. The agent may also search the web. It is told to keep private names and code out of searches.
- **Private packages:** if your settings name another registry, the install check looks nothing up there. A name the public
  registry doesn't know is sent nowhere else.
- **What it saves:** decisions in `.reuse-decisions/` in your project, ignored by git unless you change that, and a cache
  in `~/.cache/reuse-intel`.
- **It isn't a malware scanner.** "No advisories" means none were published.

| Setting | What it does |
|---|---|
| `REUSE_FIRST_INSTALL_CHECK=off` | Switches the install check off |
| `REUSE_FIRST_POLICY=off` | Keeps the skills but drops the reminder at session start |
| `REUSE_INTEL_GITHUB_TOKEN` | Raises GitHub's limits. A token with read-only access to public repositories is enough |

---

<div align="center">

[How it works](docs/how-it-works.md) · [Decision records](docs/decision-records.md) · [Changes](CHANGELOG.md) ·
[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [MIT licence](LICENSE)

</div>

<sub>PyPI and Maven search uses data from [ecosyste.ms](https://ecosyste.ms), licensed CC BY-SA 4.0. The lists of popular names
come from [npm-high-impact](https://github.com/wooorm/npm-high-impact) (MIT) and
[Top PyPI Packages](https://hugovk.dev/top-pypi-packages/) by Hugo van Kemenade (CC BY 4.0, shortened).</sub>
