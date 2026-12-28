# Integration patterns

One section per mechanism from the preference order. Each says when it fits, how to do it, and what to leave behind
so the next person can maintain or remove it.

## Package or SDK dependency (ADOPT_EXTERNAL)

Fits when the package does the job unchanged.

- Add it with the standard tool and an exact pin: `npm install --save-exact pkg@1.2.3`, `pnpm add -E`,
  `uv add 'pkg==1.2.3'`, `poetry add pkg==1.2.3`, `cargo add pkg@=1.2.3`, `go get example.com/pkg@v1.2.3`,
  `dotnet add package Pkg --version 1.2.3`, Maven/Gradle with a fixed version (no `+`, no `LATEST`).
- Commit the manifest and lockfile together.
- Call it from one place first (a service or module), not from everywhere: it keeps a later swap cheap.

## Adapter or wrapper (ADAPT_EXISTING)

Fits when the library is right but its API, errors or types do not match the project.

- One module owns the dependency: `app/integrations/<lib>.py`, `src/adapters/<lib>.ts`, `internal/<lib>adapter`.
  Nothing else imports the library directly (add a lint rule or a note in `CLAUDE.md` if the project has one).
- The adapter exposes the project's types and error model, not the library's.
- Contract tests target the adapter interface, so the library can be replaced without rewriting callers.

## Extension, plugin or hook (ADAPT_EXISTING)

Fits when upstream offers a documented extension point.

- Use only documented, versioned interfaces. Note the upstream version range the extension point exists in.
- Keep the extension in project code; do not patch upstream to add hooks.

## Limited patch (ADAPT_EXISTING)

Fits when a small upstream change is unavoidable and a fork is overkill.

- Use the ecosystem's patch mechanism (`patch-package`, `pnpm patch`, `[patch]` in Cargo, a `replace` in `go.mod`
  pointing at a pinned commit, `uv` sources with a pinned git rev).
- Each patch gets a header: why, upstream issue/PR link, removal condition.
- Send the change upstream when possible.

## Vendoring (ADOPT_EXTERNAL or ADAPT_EXISTING)

Fits for small, stable, license-compatible components where a dependency is not appropriate (no registry release,
single file, or build constraints).

- Copy from the exact commit in the record into `third_party/<name>/` (or the project's equivalent).
- Copy the LICENSE and NOTICE files with it. Keep original headers. Add a `README` or `VENDORED.md` with: source URL,
  commit SHA, date, license, local modifications (ideally none), how to update.
- Do not mix project code into the vendored directory.

## Port (PORT_COMPONENT)

Fits when the algorithm is right but the language or runtime is not.

- The license must allow derivative works; keep attribution (a header naming the original project, commit and
  license, plus the license text if the license requires it).
- Port the upstream tests too (as test vectors where possible): they are the best evidence the port is faithful.
- Name an internal owner: a port gets no upstream fixes automatically. Note the upstream commit so later fixes can be
  compared.

## Fork (FORK_UPSTREAM)

Fits only when upstream changes are required, no extension path exists, and someone will maintain the fork.

- Fork under the organisation, branch from the exact commit in the record, and keep changes in small, rebased commits.
- Document: why a fork, the divergence list, the sync cadence with upstream, security-advisory watching, and the exit
  plan (upstreaming or replacement).
- Consume the fork by commit SHA or by a release you publish from it with its own version scheme, never a moving
  branch.

## Custom code for the gap

Whatever the record did not cover is ordinary implementation: keep it outside the adapter or vendored directory, and
follow the project's own guidelines.
