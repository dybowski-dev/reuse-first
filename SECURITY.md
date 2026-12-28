# Security policy

reuse-first runs inside your coding agent with your permissions, and part of its job is reading untrusted code. Please
report anything that weakens that boundary, for example:

- a way for the research agent to write files, run candidate code, or read credentials despite the read-only guard
  (`skills/reuse-research/hooks/readonly_bash.py`);
- a way for the research agent to record an approval, an exception or a verification result, or to save a record
  that `adopt-and-adapt` then accepts without the user's consent;
- a way for repository or registry content to steer the research or the decision (prompt injection);
- a way to make the install check send a private package name, a token or a path to a public service, or run
  something (`hooks/install_check.py`);
- a way for `adopt-and-adapt` to install something other than the exact artifact the decision record names.

Report privately through GitHub: **Security → Report a vulnerability** on this repository. Please do not open a
public issue for these. Include the agent and its version, the command or prompt, and what happened. Only the latest release gets fixes.

The install check is a help against mistakes, not a barrier: a command written to avoid it will, and that is not a
vulnerability.

The guard is enforced in Claude Code only. In other agents its rules are instructions, so a way around it there is not a
vulnerability. It is one layer of defence, not a sandbox: for untrusted work, also use your agent's own sandbox and
permission rules.

## What the guard enforces

- **Allowlist, not denylist.** Each permitted command has its own list of permitted flags and argument counts; an
  unknown command, flag or shell construct (substitution, process substitution, unlisted variables, redirection to
  a file, backgrounding) is denied. Interactive pagers and tools whose flags can execute or write (`less`, `more`,
  `tree`, `xxd`, `fd`, `ugrep`) are not on the list.
- **Paths.** Reads of credential files are denied after resolving symlinks and globs. `git` writes (`clone`,
  `fetch`, `checkout`, `worktree add`) are allowed only into `/tmp`, clones only from `https://` URLs, and `git -c`
  only for settings that cannot run commands. Under `/tmp`, `git` must point at the root of a checkout: a
  candidate's subfolder could be a bare repository whose config runs commands.
- **Audit CLI.** The agent may run only the research subcommands (`find`, `check`, `draft`, `decisions`, `report`,
  the four audit commands, `validate-decision`, `save-decision`, `patch-decision`, `recheck-decision`, `doctor`), without
  `--policy` or `--dir`.
- **Approvals are not the agent's to give.** `save-decision` refuses records carrying `human_approval` or a gate
  exception. Only the main session can run `approve-decision`, and `adopt-and-adapt` tells it to do so only after
  the user says yes. That last step is a model-level instruction: a user who wants mechanical assurance can run
  `approve-decision` themselves.
