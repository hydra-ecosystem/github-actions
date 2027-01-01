# Workflow releases

Use `@v2` on the reusable workflow calls to receive compatible updates without
an installation PR for every fix. This applies to maintenance and fleet setup
checks. Keep the audit and publisher calls on the same reference.

`v2` is a moving release tag maintained in this repository. Advancing it changes
the code that installations trust on their next run. Compatible fixes are
reviewed, tested, and merged before the tag advances. The tag does not track
every push to `main`. Changes that require an incompatible caller or
configuration use a new major tag, such as `v3`, and require a local adoption PR.
Defaults files and local schedules are separate; a workflow release does not
rewrite them.

The older `v1` tag stays at an earlier release. It does not support pnpm 11.28.5
or npm 11.21.0, so runs on `v1` that follow this repository's shared defaults
fail preflight. To move to `v2`, replace the caller with the current
[audit caller](../node/caller.yml) or
[coordinated caller](../node/coordinated-caller.yml), and keep your schedules and
project values. Changing only the references is not enough: `v2` also needs
`actions: read` and `checks: read` on the job that publishes PRs, and the same two
permissions on the [publisher App](node-maintenance.md#optional-publish-with-a-github-app)
if you use one.

The [coordinated caller](node-coordination.md) adds an opt-in interface while
retaining the existing audit/publisher calls. Its push triggers and separate
proposal channels require a caller adoption PR; advancing `v2` alone does not
install them. Release the additive interface before installing a caller that
references it through `@v2`.

For immutable code, replace both `@v2` references with the same reviewed full
40-character commit SHA. This gives you control over each code update and
requires an installation PR to adopt each fix. Read `node/contract.json` and
the caller template at that commit. Both reference styles are supported by the
fleet checker; arbitrary branches and version strings are not.

The fleet checker resolves a major tag once per scan, then inspects files from
that commit's immutable tree. Its static verdict describes that observed
release, not every future value of the tag. The audit's internal actions load
from the called workflow's revision. Avoid moving the tag while a release is
being validated across installations.

## Publish a compatible release

Maintainers first obtain approval and passing checks for the exact proposed
change, squash-merge it, and verify the resulting commit has the reviewed file
tree. Then create or advance `refs/tags/v2` through GitHub's Git references API
to that full merged commit SHA. Verify the tag's resolved commit afterward.
Do this once centrally, without editing each installation. Never move `v2` to
an unreviewed commit or publish an incompatible interface through it. Retain
the previous release SHA so a faulty compatible release can be rolled back.

`v2` exposes the Node integration version 6 interface. The major release number
is independent of the integration contract's version.
