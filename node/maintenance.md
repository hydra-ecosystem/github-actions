# Node maintenance behavior

Use the [setup guide](../docs/node-maintenance.md) to install the workflows.
This reference explains how dependency proposals, validation, reports, and
publication work. The project owns its dependency declarations, validation
script, build prerequisites, deployment, and package-manager policy.

## Toolchain and validation

Preflight checks the selected standalone project, declared tools, supported
lockfile, validation script, and release cooldown before dependency changes.
Explicit or inherited toolchain constraints must agree with project declarations.
A mismatch fails the run. Security proposals can update local Node declarations
within their existing major and validate the candidate with that runtime. They
do not migrate the Node major or package manager, rewrite shared defaults, or
merge changes automatically.
See [supported projects](../docs/node-maintenance.md#supported-projects) and
[toolchain selection](../docs/node-maintenance.md#toolchain-selection).

`validationScript` defaults to `build` and must name an existing, nonempty package
script. Each proposal is validated with a frozen install and that script. Put
required setup, tests, lint, or build commands in the script. Passing it proves
only that those selected checks passed, not that every vulnerability was fixed.

## Maintenance behavior

Security audits attempt compatible fixes at all severities. Security-only runs
keep a proposal only when before/after audit evidence confirms at least one
security fix. A new package version can enter the lockfile only if it belongs to
one of these groups:

- a package that the first audit reported, including one that is only partly fixed
- a direct or indirect parent of a confirmed fix
- a dependency of a changed package in the first two groups

`package.json` can change only for a confirmed fix or its parent. Any other new
version discards the whole proposal. So does an installed version whose integrity
changes, and a reported package without a confirmed fix that becomes older for a
parent that did not change. Removed packages and new links between installed
versions are allowed. The engine does not force incompatible upgrades
or remove project overrides automatically.

When pnpm's initial security fix leaves findings, the engine keeps the lockfile
and refreshes named packages with verified compatible patches. It does not
regenerate every dependency. It rebuilds only verified vulnerable package and
snapshot records, retaining parent references and all other locked records.
This prevents a shared parent's stale snapshot from replacing a resolved patch.
A package name with both safe and vulnerable locked
versions is not targeted. The final audit and unrelated-change guard still decide
whether the proposal can be retained.

If a security-only pnpm proposal has confirmed fixes and an unrelated change, the
engine restores the original files and tries once more. The second attempt
updates only the packages with confirmed fixes. The engine discards the proposal
if the second attempt also has an unrelated change.

Node runtime updates use Node's official release index, independently of package
advisory counts. A Node-only security update can therefore open a PR when no npm
or pnpm dependency fix is available. Reports show the original declaration, the
proposed exact security release, and validation. Failed project validation leaves
a draft proposal. The publisher accepts only verified same-major Node declaration
edits against the audited base, and rejects arbitrary or stale artifact edits.
The coordinated security channel owns Node updates; the routine-upgrades channel
does not duplicate them. Legacy combined callers also include Node updates.

New coordinated callers watch `.nvmrc` and `.node-version` changes so merging a
Node update validates main and refreshes open proposals. Existing callers with
only the older dependency path filters remain supported; adopt the current
caller template to enable automatic refresh after a Node-only merge.

For npm, audits include production, development, optional, and peer dependencies,
even when `.npmrc`, user configuration, or the environment omits a dependency
type. Security repairs explicitly disable force mode, including inherited
`force=true` settings. These overrides apply to audit and repair commands;
project validation still uses the project's install settings.

For pnpm, audit commands override advisory-ignore lists without rewriting them.
This keeps registry evidence complete while preserving project policy. A
`localPatches` entry records a maintainer's assertion about an advisory, with
an optional comment. Affected packages and versions come from audit and lockfile
evidence. It does not prove patch application or security effectiveness, remove
raw findings, or count as a confirmed security fix. See
[declaring local patches](../docs/node-maintenance.md#local-security-patches).

For decisions such as deferring an advisory, use project-local `advisoryNotes`
instead of declaring a patch. These plain-text notes accompany matching current
findings without changing evidence, severity, counts or repair eligibility. They
are not inherited or duplicated into repair history. See
[advisory notes](../docs/node-maintenance.md#advisory-notes).

Upgrade audits attempt security fixes first, then routine stable upgrades.
`maintenance.upgradeScope` limits routine **direct** upgrades to `patch`, `minor`
(including patches), or `major` (the default, including both). Restricted scopes
check the actual resolved proposal against the accepted security snapshot. A
violation restores that snapshot. Transitive changes can accompany an allowed
direct upgrade. Security-fix compatibility is independent of the routine limit.

The [scheduling guide](../docs/audit-schedules.md) explains automatic opt-in and
manual audit choices. A manual upgrades run requests routine work once without
changing automatic policy. See [shared defaults](../docs/shared-defaults.md) to
apply policy across several repositories.

## Release cooldown

`minimumReleaseAgeDays` is a nonnegative integer and defaults to ten.

For **pnpm**, the standalone workspace's `minimumReleaseAge` must be an integer
at least that many days in minutes (`days * 1440`). Stricter workspace policy is
preserved. The engine can retain exact security-related release-age exceptions
and reports them. Existing overrides and script approvals remain project policy.

For **npm**, the engine supplies a publication cutoff using `--before` during
security and routine resolution. Routine direct candidates also use release-time
metadata. There is no npm release-age exception mechanism in this version;
recent fixes can remain blocked until the cutoff permits them. Existing locked
versions are not downgraded just because they are younger than the cutoff.

## Reports and PRs

This section describes the legacy two-job caller. The opt-in
[coordinated caller](../docs/node-coordination.md) uses separate security and
upgrade branches and can close obsolete proposals after successful refreshes.

All audit kinds use the same `maintenance/dependency-audit` branch and open PR.
Only the project manifest, lockfile, and required pnpm security exceptions enter
that PR. Reports remain in the PR body, run summary, and artifacts; they are not
committed. After a PR is merged or closed, a later qualifying proposal can open
the next PR. Nothing merges automatically.

The title describes dependency updates and confirmed security fixes. For example,
**Node: 9 routine dependency updates, no security fixes** identifies routine work.
If initial or final audit evidence is unavailable or incomplete, the run fails
and skips publication. The report identifies the cause and retains the separate
frozen-install and project-check results. Its summary and report artifact remain
available after failure; passing project checks do not make the audit complete.
The report leads with separate counts for platform security updates and confirmed
package security fixes. Platform and package findings have separate sections and
share the same validation results. Package tables keep severity separate from
action: a high-severity package can have a validated fix, while orange means a
specific decision needs review, such as a retained pin blocking a patch.
The full dependency version list is expandable. Existing blocked findings with unchanged
audit evidence appear as neutral background, with severity and constraints in
expandable details during routine-only upgrades. New findings and evidence that
needs review remain visible.
The original findings are repeated only where they differ from the remaining
findings.

GitHub limits a PR description to 65,536 characters. If the report is longer, the
publisher shortens only the PR copy and says so at the top:

1. The full audit becomes one line per affected package, with every direct
   advisory link and its severity. Remaining advisories and advisories that are no
   longer reported have separate lists.
2. If that is still too long, the audit is left out, then the dependency version
   list, then the run details. The package table stays complete.
3. If the table itself is too long, it keeps new findings first, then proposed
   fixes, then the most severe packages. The report states how many packages of
   each severity are not shown.

The run summary and report artifact keep the complete report. Selected-repair
controls are never removed. If the remaining text still does not fit, publication
stops before pushing.

Security-fix rows link to one primary reported advisory, and count additional
advisories with a pointer to the full audit details. The full audit details
retain every advisory link, including the underlying advisory for an indirectly
affected package. When npm newly lists an unchanged
parent package through an existing advisory, and the affected package versions
and installed paths are unchanged, the report explains this in the details.
This also requires unchanged parent lock records and previously reported
advisory sources through its immediate dependencies.
It does not flag that entry as a newly introduced vulnerability. Other newly
reported findings remain visible for review; an audit difference alone does not
prove that the proposal introduced a vulnerability.

Platform reports list each security release after an exact starting Node version
and up to the proposed target in the same major. Each row shows the highest
severity and number of named CVEs read from that version's official Node release
notes, with links to the CVE list and release notes. These are release-level
counts, not proof that every CVE affects the starting runtime, and are not summed
across releases as unique vulnerabilities. Bundled dependency updates may fix
additional vulnerabilities. A major-only declaration has no known starting patch,
so the report says so and shows only the target release.

Release-note reads use fixed official sources, bounded responses, no redirects,
and no credentials. Missing or unreadable CVE metadata is shown as unavailable,
with the release-note link; it is never represented as zero CVEs. An unavailable
history lookup explicitly limits coverage to the target release. These display
lookups do not replace the required runtime security verification or change
proposal selection, validation, or merge behavior.

For reproducible layout previews generated by the production report functions:

```bash
python node/tests/security_report_examples.py --output-directory /tmp/node-security-previews
```

Add `--live-platform` to read the official release history and notes instead of
using offline fixtures. Package and validation evidence in these previews is
illustrative; the generated footer identifies that limitation.

Routine-upgrade proposals also show a table of selected direct upgrades that
remain in the final proposal. Current and proposed values are the declared
`package.json` requirements. Development and optional dependencies are marked.
Transitive changes stay in the expandable full version list. Release-note links
open the GitHub releases page identified by published package metadata. If that
metadata is unavailable or names another host, the row links to the proposed
version's npm package details instead.

Reports retain unresolved findings, pin decisions, validation failures, changed
locked version sets, and candidate dependency-file SHA-256 hashes. Grouped logs
retain successful and failed command output, including warnings.

For declared local patches, reports also retain the advisory, inferred package/version,
optional maintainer comment, and verified official-fix availability in the
`node-audit-local-patches` artifact. A separate reporter updates one bot-owned
**Node local patches: official fixes available** issue when a newer stable fixed
release is verified. It never removes a patch or claims the release is compatible
with project constraints. Missing evidence cannot close that notification.
When a complete check clears the notification, the reporter preserves the issue
body, adds a resolution comment linking to the verification run, and closes it.
Further healthy runs leave the closed issue unchanged.

| Rerun result | Publisher behavior |
| --- | --- |
| Changed dependency proposal | Updates the existing PR and branch. |
| Same files, report, base branch, validation, and title | No commit, push, or PR edit. Run timestamps and workflow links alone do not count as changes. |
| Same proposal with new report findings | Updates the body without another dependency commit. |
| Same proposal with an outdated title | Corrects the title without rewriting the report or pushing a commit. |
| Retained proposal with failed installation or checks | Publishes or updates a draft and fails the workflow. |
| Initial or final security audit unavailable or incomplete | Fails the audit and skips publication; retains the diagnostic summary and report artifact. |
| Successful rerun of an existing draft | Leaves it as a draft for human review. |
| No qualifying dependency changes | Creates no PR and leaves an existing branch and report unchanged. Read the new run summary or artifacts. |

Publisher jobs are serialized per repository. Publication is refused if the
default branch's repository inputs changed since the audit; rerun from the current
default branch in that case.

The workflow does not change Dependabot settings or dismiss alerts. If you choose
to suppress other update PRs or dismiss alerts, scope those repository controls
to the selected project's lockfile and verify them separately.

## Configuration issues

Preflight failures update one marked, bot-owned **Node audit configuration** issue
per repository. Repeated failures update its body without per-run comments.
Successful configuration and runtime checks close it, even if a later dependency
command or validation script fails. A later configuration failure reopens the
same issue. Interrupted preflight does not close it.

Enable repository issues and grant the caller's audit job `issues: write`.
Ambiguous duplicate marked issues, disabled issues, or insufficient permission
produce a reporting error instead of another issue. Dependency or validation
failures do not create configuration issues. No automatic repair PR is generated.

## Publication and credentials

The dependency-execution job has only `contents: read` and checkout credentials
are not persisted. A separate serialized reporter has `issues: write` and
`contents: read` to reject stale coordinated reports,
reads the current run's configuration artifact, and never checks out project code.
The publisher has Contents and Pull requests write access. Only it can push the
maintenance branch and open the PR.

Publication uses `GITHUB_TOKEN` unless an optional App is configured. The App key
and publisher token never reach the dependency job or configuration reporter.
An App token is limited to the consumer repository and revoked at job completion.
A configured App that cannot authenticate stops publication without falling back
to the built-in token. See [credential setup and PR CI behavior](../docs/node-maintenance.md#optional-publish-with-a-github-app).

The workflow does not add CI-skip markers. Consumer CI follows its configured
triggers and token rules. Neither authentication mode waits for additional PR CI
or merges the PR. Consumers call both shared workflows at the same major release
tag, such as `@v2`, or the same full commit SHA. Change both references together
using the [update instructions](../docs/node-maintenance.md#update-or-migrate-an-installation).
