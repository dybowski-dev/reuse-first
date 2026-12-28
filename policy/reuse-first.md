## Reuse first

Before you design or build a materially new capability (a subsystem, reusable abstraction, protocol, algorithm, external
integration, security-sensitive mechanism or substantial dependency), use the `reuse-research` skill, one capability at a
time. It looks in the project's own code first, then at existing packages and projects, checks licence, vulnerabilities
and upkeep, and saves a decision. Do not start substantial work before that decision exists.

- If a decision is `PENDING_APPROVAL`, wait for the user's clear yes in the conversation before running
  `approve-decision`.
- Use `adopt-and-adapt` only when the decision is to adopt, adapt, port or fork something external.
- Typos, docs, narrow bug fixes and mechanical changes need no research, unless they add a new capability or trust
  boundary.
