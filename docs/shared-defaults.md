# Shared defaults for multiple Node installations

Use one JSON file as the authoritative policy for several repositories. Each
installation inherits toolchain constraints, release cooldown, maintenance
options, and schedules, while keeping its own project settings and credentials.

To monitor the installations following that policy, keep an optional repository
inventory beside the defaults and run the separate [fleet setup checker](node-fleet-setup.md).
It reports broken setup centrally without running dependency maintenance.

A source can be a regular file in **any public GitHub.com repository**. It needs
no service, App, or registration to read these defaults. The consuming repository may be private.
Optional [interactive repairs](node-maintenance.md#install-interactive-repairs)
require the shared App and fixed caller; they do not change defaults inheritance.
Use integration version **6** and the [setup guide](node-maintenance.md#set-it-up)
for local project verification, the caller workflow, and publication permissions.

## 1. Choose an authoritative defaults file

You can follow the [recommended defaults in this repository](../defaults/node-maintenance.json)
or publish an equivalent file in your own public configuration repository:

```json
{
  "toolchain": {
    "node": "24",
    "npm": "11.21.0",
    "pnpm": "11.28.5"
  },
  "minimumReleaseAgeDays": 10,
  "maintenance": {
    "mode": "security-and-maintenance",
    "upgradeScope": "major"
  },
  "schedule": {
    "security": ["0 2 * * 1"],
    "upgrades": ["0 2 1 */3 *"]
  }
}
```

This policy checks security weekly and proposes routine upgrades quarterly.
It requires Node 24 and selects the listed target for the project's existing
package manager. Security proposals can align an older supported manager pin to
that target through a reviewed PR; they do not migrate the manager. A shared file cannot
add support for toolchain versions outside the [supported matrix](node-maintenance.md#supported-projects).

## 2. Point each installation at the source

Use this as the configuration in step 2 of the setup guide, replacing `website`
and `build` with your project directory and validation script:

```json
{
  "directory": "website",
  "defaults": {
    "repository": "hydra-ecosystem/github-actions",
    "path": "defaults/node-maintenance.json",
    "ref": "main"
  },
  "validationScript": "build"
}
```

All three source fields are required. Change `repository` and `path` to use your
own file. `ref` can be a branch, tag, or full commit SHA. Defaults files are
downloaded anonymously; private defaults repositories are not supported.

The planning and configuration-preflight steps use the job's read-only token
for GitHub API commit lookup, avoiding the shared anonymous API quota. The
token is scoped to those steps through `NODE_DEFAULTS_API_TOKEN`; it is sent
only to the GitHub.com commit-metadata endpoint. Defaults content, other hosts,
and redirects never receive it. Dependency commands and project builds do not
inherit it. Without that dedicated token, commit lookup remains anonymous.

Fetching each source allows up to three attempts within a 90-second retry
budget, with a socket inactivity timeout of at most 15 seconds. The budget
limits retries, not total transfer time; a slowly arriving response body can
exceed it. Only HTTP 429, identified
HTTP 403 throttling, and HTTP 500/502/503/504 are retried. Retries honor
`Retry-After` and exhausted-quota reset times. Without a server delay,
throttling waits 60 seconds and server errors wait one second. A delay beyond
the remaining budget stops immediately with a retry-later diagnostic.
Other access errors and redirects stop without retry or a source fallback.

HTTP failures retain a bounded GitHub JSON error message, rate-limit headers,
`Retry-After`, and the GitHub request ID for diagnosis. Other response headers
and non-JSON response bodies are not copied into reports. A fetch failure
does not by itself show that the project's declarations are invalid.

**Replace the basic setup's explicit policy fields rather than appending this
source to them.** Local fields keep overriding the source. In particular, the
basic `security-only` mode conflicts with inherited nonempty upgrade schedules.
Keep explicit local values only when you intend to override shared policy.

## 3. Match the caller and run an audit

Continue with [step 3 of the setup guide](node-maintenance.md#3-add-the-caller-workflow).
For the recommended defaults, the caller must contain both cron entries:

```yaml
schedule:
- cron: '0 2 * * 1'
- cron: '0 2 1 */3 *'
```

Place this under `on` in the caller. Keep both reusable workflow calls at `@v2`, or use the same reviewed full
version-6 SHA for immutable pinning. Enable repository issues and publication as
shown in [step 4](node-maintenance.md#4-enable-publication-and-run-the-first-audit),
then run a manual security audit. Preflight checks the resolved tools, cooldown,
and schedules before dependency changes.

A defaults edit does not rewrite local workflow triggers. When shared schedules
change, update affected callers too. A mismatch fails preflight, including manual
runs, and updates the single configuration issue. See the
[scheduling guide](audit-schedules.md) for disabling or changing a cadence.

## Local overrides

Local fields override inherited values independently. For example:

```json
{
  "directory": "website",
  "defaults": {
    "repository": "hydra-ecosystem/github-actions",
    "path": "defaults/node-maintenance.json",
    "ref": "main"
  },
  "toolchain": {"node": "22"},
  "minimumReleaseAgeDays": 14,
  "maintenance": {"upgradeScope": "patch"}
}
```

This project requires Node 22 and a fourteen-day minimum cooldown. It inherits
the package-manager constraint, maintenance mode, and both schedules, while
limiting routine direct upgrades to patches. Its local declarations and pnpm
policy, if used, must satisfy those settings.

| Setting | Override behavior |
| --- | --- |
| `toolchain.node`, `toolchain.npm`, `toolchain.pnpm` | Each local value replaces that inherited constraint. Use `"project"` to follow the consuming project's declaration. An empty object erases nothing. |
| `minimumReleaseAgeDays` | A local integer replaces the inherited minimum; stricter pnpm workspace policy remains valid. |
| `maintenance.mode`, `maintenance.upgradeScope` | Each local value replaces that inherited field. |
| `schedule.security`, `schedule.upgrades` | Each local list replaces that cadence. Omitted lists inherit; `[]` disables a cadence. An empty object inherits both lists. |

Directory, validation script, dependency declarations, security exceptions,
deployment, and credentials remain local. They are not inherited. Shared
constraints are checked against declarations. A security proposal can align an
older supported Node, npm, or pnpm declaration through a reviewed PR; other runs
never rewrite those declarations.
`localPatches` declarations are also project-local and never inherited; see
[local security patches](node-maintenance.md#local-security-patches).

## Use another project as the authoritative source

Point `repository` at that project's public repository and `path` at its
`.github/node-maintenance.json`. Only its shared fields are inherited; its
directory and validation script are ignored.

The source can itself inherit defaults. Its inherited values apply first, then
its explicit shared values, then the consuming project's explicit values.
This is live inheritance, not a one-time copy. Versions are not inferred from
another project's `.nvmrc` or `package.json`. `"project"` always refers to the
consuming project.

Cycles, chains longer than eight sources, unknown settings, invalid JSON,
unreadable sources, and oversized files fail validation. Source files are limited
to 64 KiB; each source reference field is limited to 2048 characters. Sources are
treated only as JSON data.

## Manage shared updates

- Follow a **branch** to apply shared changes on each installation's next audit.
- Use a **full commit SHA** when each policy update needs a local adoption PR.
- A tag can move; use a full SHA for an immutable source.

The defaults ref is independent of the workflow pin. A pinned workflow that
follows defaults at `main` still receives future defaults changes. Each audit
resolves references to full commits and freezes its configuration for that run;
source changes apply to later runs. Configuration reports retain source identities.

Before changing shared policy, verify a representative project's declarations
and validation script against the proposed values. Keep pnpm cooldowns and caller
triggers aligned. A newer supported npm/pnpm target can produce a normal security
proposal; local overrides retain precedence. Committed validation and repairs
remain strict until that PR is merged. Unsupported values, downgrades and other
conflicts fail preflight. No package-manager migration is generated.

Failures reuse one **Node audit configuration** issue per repository. Fix the
named declaration or override, then rerun. Successful preflight closes the issue;
recurrence reopens it. See [configuration issue behavior](../node/maintenance.md#configuration-issues)
for reporting permissions and failure cases.
