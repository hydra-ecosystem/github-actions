"""Same-manager proposals retain strict validation and sealed source authority."""

import base64
import copy
import http.client
import json
import os
import runpy
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).parents[2]
PROJECT = runpy.run_path(str(ROOT / "node/runtime/project.py"))
PROPOSAL = PROJECT["NODE_PROPOSAL"]
MANAGER = PROPOSAL["MANAGER"]
ENGINE = runpy.run_path(str(ROOT / "node/runtime/templates/dependency_audit.py"))
MANAGER_TARGET_CHECK = runpy.run_path(
    str(ROOT / "node/tests/verify_manager_targets.py")
)


@pytest.fixture(autouse=True)
def security_release(monkeypatch):
    monkeypatch.setitem(
        PROPOSAL["SECURITY"], "latest_security_release", lambda _: "24.22.1"
    )


def site(root, kind="pnpm", target="11.28.5", node="24.22.1"):
    directory = root / "app"
    directory.mkdir()
    (root / ".github").mkdir()
    (root / ".github/node-maintenance.json").write_text(
        json.dumps(
            {
                "directory": "app",
                "toolchain": {kind: target},
                "validationScript": "build",
            }
        )
    )
    (directory / ".nvmrc").write_text(node + "\n")
    version = "11.9.0" if kind == "npm" else "11.21.0"
    manifest = {
        "name": "manager-fixture",
        "private": True,
        "packageManager": f"{kind}@{version}",
        "scripts": {"build": "node --test"},
        "engines": {"node": ">=24"},
    }
    (directory / "package.json").write_text(json.dumps(manifest))
    if kind == "npm":
        (directory / "package-lock.json").write_text(
            json.dumps(
                {"lockfileVersion": 3, "packages": {"": {"name": "manager-fixture"}}}
            )
        )
    else:
        (directory / "pnpm-lock.yaml").write_text(
            "lockfileVersion: '9.0'\nimporters:\n  .: {}\npackages: {}\n"
        )
        (directory / "pnpm-workspace.yaml").write_bytes(
            (ROOT / "node/runtime/templates/pnpm-workspace.yaml").read_bytes()
        )
    return directory


def git(root, *args):
    return subprocess.check_output(["git", *args], cwd=root, text=True).strip()


def commit(root):
    git(root, "init", "-q")
    git(root, "add", ".")
    git(
        root,
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.org",
        "commit",
        "-qm",
        "base",
    )


def resolve(root):
    path = root / "plan.json"
    PROJECT["resolve_for_run"](
        root, root / "resolved.json", [], node_update_path=path, propose_node=True
    )
    return PROPOSAL["read_plan"](path)


@pytest.mark.parametrize("kind,target", [("npm", "11.21.0"), ("pnpm", "11.28.5")])
def test_configured_target_proposal_preserves_package_files_and_freezes(
    tmp_path, kind, target
):
    directory = site(tmp_path, kind, target)
    before = ENGINE["valid_snapshot"](directory)
    snapshot, path = tmp_path / "resolved.json", tmp_path / "plan.json"
    _, selected = PROJECT["resolve_for_run"](
        tmp_path, snapshot, [], node_update_path=path, propose_node=True
    )
    plan = PROPOSAL["read_plan"](path)
    assert not plan["changes"]
    assert plan["manager"]["after"] == f"{kind}@{target}"
    assert selected[kind] == target
    assert PROJECT["resolve_for_run"](tmp_path, snapshot, [])[1] == selected
    after = ENGINE["valid_snapshot"](directory)
    assert before[1] == after[1]
    expected = dict(before[2], packageManager=f"{kind}@{target}")
    assert after[2] == expected


def test_failed_snapshot_write_restores_manager_and_node_declarations(tmp_path):
    directory = site(tmp_path, node="24.21.0")
    before = {
        path: path.read_bytes()
        for path in (directory / "package.json", directory / ".nvmrc")
    }
    plan = tmp_path / "plan.json"
    with pytest.raises(OSError):
        PROJECT["resolve_for_run"](
            tmp_path,
            tmp_path / "missing/resolved.json",
            [],
            node_update_path=plan,
            propose_node=True,
        )
    # The plan proves both declarations were edited before the snapshot failed.
    proposed = PROPOSAL["read_plan"](plan)
    assert proposed["manager"] and proposed["changes"]
    assert {path: path.read_bytes() for path in before} == before


def test_failed_node_rollback_still_restores_manager_declaration(tmp_path):
    directory = site(tmp_path, node="24.21.0")
    manifest, node = directory / "package.json", directory / ".nvmrc"
    before = manifest.read_bytes(), node.read_bytes()
    node.chmod(0o444)
    with pytest.raises(PermissionError):
        resolve(tmp_path)
    assert (manifest.read_bytes(), node.read_bytes()) == before


@pytest.mark.parametrize(
    "error", [http.client.IncompleteRead(b""), subprocess.SubprocessError("failed")]
)
def test_any_failure_restores_manager_declaration(tmp_path, monkeypatch, error):
    manifest = site(tmp_path) / "package.json"
    before = manifest.read_bytes()

    def interrupted(_):
        assert manifest.read_bytes() != before
        raise error

    monkeypatch.setitem(PROPOSAL["SECURITY"], "latest_security_release", interrupted)
    with pytest.raises(type(error)):
        resolve(tmp_path)
    assert manifest.read_bytes() == before


@pytest.mark.parametrize("target", ["project", "11.21.0"])
def test_project_and_matching_targets_do_not_change_pin(tmp_path, target):
    directory = site(tmp_path, target=target)
    before = (directory / "package.json").read_bytes()
    assert "manager" not in resolve(tmp_path)
    assert (directory / "package.json").read_bytes() == before


@pytest.mark.parametrize("enabled", [False, True])
def test_strict_paths_and_downgrades_never_rewrite(tmp_path, enabled):
    directory = site(tmp_path, target="11.20.0")
    before = (directory / "package.json").read_bytes()
    with pytest.raises(ValueError, match="downgrade|conflicts"):
        PROJECT["resolve_for_run"](
            tmp_path,
            tmp_path / "resolved.json",
            [],
            node_update_path=tmp_path / "plan.json",
            propose_node=enabled,
        )
    assert (directory / "package.json").read_bytes() == before
    assert not (tmp_path / "plan.json").exists()


def test_project_override_wins_over_shared_target(tmp_path, monkeypatch):
    directory = site(tmp_path, target="project")
    local = PROJECT["CONFIGURATION"]["local_configuration"](tmp_path)
    inherited = {"toolchain": {"node": "24", "pnpm": "11.28.5"}}
    effective = PROJECT["CONFIGURATION"]["merge_shared"](inherited, local)
    effective.update(directory="app", validationScript="build")
    monkeypatch.setitem(
        PROJECT["CONFIGURATION"], "load_configuration", lambda *_: effective
    )
    assert "manager" not in resolve(tmp_path)
    assert (
        json.loads((directory / "package.json").read_bytes())["packageManager"]
        == "pnpm@11.21.0"
    )


def test_manager_and_node_preparation_roll_back_together(tmp_path, monkeypatch):
    directory = site(tmp_path, node="24")
    original = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    monkeypatch.setitem(
        PROJECT["CONFIGURATION"],
        "merge_shared",
        lambda *_: {"directory": "app", "toolchain": {"node": "22"}},
    )
    with pytest.raises(ValueError, match="Conflicting Node"):
        resolve(tmp_path)
    assert all(p.read_bytes() == data for p, data in original.items())
    assert (directory / ".nvmrc").read_text() == "24\n"


@pytest.mark.parametrize(
    "before,target",
    [
        ("pnpm@11.19.0", "11.28.5"),
        ("pnpm@11.21.0", "12.0.0"),
        ("npm@11.9.0+sha512." + "a" * 128, "11.21.0"),
        ("pnpm@11.21.0+sha512.ab", "11.28.5"),
    ],
)
def test_unsupported_or_malformed_pins_fail(before, target):
    with pytest.raises(ValueError):
        MANAGER["target_pin"](before, target)


def test_hashed_pnpm_pin_uses_verified_target_identity(monkeypatch):
    before = "pnpm@11.21.0+sha224." + "a" * 56
    calls = []

    def read(url, **kwargs):
        calls.append(url)
        return json.dumps(
            {
                "name": "pnpm",
                "version": "11.28.5",
                "dist": {"integrity": "sha512-" + base64.b64encode(b"b" * 64).decode()},
            }
        ).encode()

    monkeypatch.setitem(MANAGER["PUBLIC"], "read_public", read)
    assert (
        MANAGER["target_pin"](before, "11.28.5") == "pnpm@11.28.5+sha512." + "62" * 64
    )
    assert calls == ["https://registry.npmjs.org/pnpm/11.28.5"]
    assert MANAGER["target_pin"](before, "11.21.0") == before
    monkeypatch.setitem(
        MANAGER["PUBLIC"],
        "read_public",
        lambda *a, **k: b'{"name":"npm","version":"11.28.5"}',
    )
    with pytest.raises(ValueError, match="different manager"):
        MANAGER["target_pin"](before, "11.28.5")


@pytest.mark.parametrize(
    "problem", [None, "target", "source", "candidate", "provenance"]
)
def test_publisher_rederives_original_git_source_and_effective_target(
    tmp_path, problem
):
    directory = site(tmp_path)
    commit(tmp_path)
    plan = resolve(tmp_path)
    candidate = json.loads((directory / "package.json").read_bytes())
    candidate["dependencies"] = {"semver": "^7.7.3"}
    (directory / "package.json").write_text(json.dumps(candidate))
    if problem == "target":
        path = tmp_path / ".github/node-maintenance.json"
        config = json.loads(path.read_bytes())
        config["toolchain"]["pnpm"] = "11.21.0"
        path.write_text(json.dumps(config))
    elif problem == "source":
        (directory / ".nvmrc").write_text("24.23.0\n")
        git(tmp_path, "add", "app/.nvmrc")
        git(
            tmp_path,
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.org",
            "commit",
            "-qm",
            "new source",
        )
    elif problem == "candidate":
        candidate["packageManager"] = "pnpm@11.21.0"
        (directory / "package.json").write_text(json.dumps(candidate))
    elif problem == "provenance":
        plan["manager"]["sources"] = [{"repository": "other/source"}]
    if problem:
        with pytest.raises(ValueError):
            PROPOSAL["publish"](tmp_path, plan)
    else:
        assert PROPOSAL["publish"](tmp_path, plan) == ""
        assert json.loads((directory / "package.json").read_bytes()) == candidate


@pytest.mark.parametrize("problem", [None, "install", "lock", "manifest", "policy"])
def test_manager_transition_rejects_and_restores_install_or_metadata_drift(
    tmp_path, monkeypatch, problem
):
    directory = site(tmp_path)
    before = ENGINE["valid_snapshot"](directory)

    def run(*args, **kwargs):
        if problem in {"lock", "policy", "manifest"}:
            name = {
                "lock": "pnpm-lock.yaml",
                "policy": "pnpm-workspace.yaml",
                "manifest": "package.json",
            }[problem]
            path = directory / name
            path.write_bytes(path.read_bytes() + b"\n")
        return subprocess.CompletedProcess(args, int(problem == "install"), "", "")

    monkeypatch.setitem(ENGINE["check_manager_transition"].__globals__, "run", run)
    if problem:
        with pytest.raises(ValueError, match="frozen installation"):
            ENGINE["check_manager_transition"](directory, {"after": "pnpm@11.28.5"})
    else:
        ENGINE["check_manager_transition"](directory, {"after": "pnpm@11.28.5"})
    assert ENGINE["valid_snapshot"](directory) == before


@pytest.mark.parametrize(
    "kind,target",
    [("npm", "11.21.0"), ("pnpm", "11.28.5")],
)
def test_manager_transition_disables_metadata_only_flags_for_frozen_install(
    tmp_path, monkeypatch, kind, target
):
    directory = site(tmp_path, kind=kind, target=target)
    for name in (
        "npm_config_package_lock_only",
        "npm_config_lockfile_only",
        "pnpm_config_lockfile_only",
        "npm_config_ignore_scripts",
        "pnpm_config_ignore_scripts",
        "npm_config_ignore_pnpmfile",
        "pnpm_config_ignore_pnpmfile",
    ):
        monkeypatch.setenv(name, "true")

    calls = []

    def run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setitem(
        ENGINE["run"].__globals__,
        "subprocess",
        SimpleNamespace(run=run, SubprocessError=subprocess.SubprocessError),
    )
    ENGINE["check_manager_transition"](directory, {"after": f"{kind}@{target}"})

    transition_command, transition_options = calls[0]
    transition_env = transition_options["env"]
    assert {
        name: transition_env[name]
        for name in (
            "npm_config_package_lock_only",
            "npm_config_lockfile_only",
            "pnpm_config_lockfile_only",
        )
    } == {
        "npm_config_package_lock_only": "false",
        "npm_config_lockfile_only": "false",
        "pnpm_config_lockfile_only": "false",
    }
    assert transition_env["npm_config_ignore_scripts"] == "true"
    assert transition_env["pnpm_config_ignore_scripts"] == "true"
    assert transition_env["npm_config_ignore_pnpmfile"] == "true"
    assert transition_env["pnpm_config_ignore_pnpmfile"] == "true"
    assert os.environ["npm_config_package_lock_only"] == "true"
    assert os.environ["npm_config_lockfile_only"] == "true"
    assert os.environ["pnpm_config_lockfile_only"] == "true"
    expected = (
        (
            "corepack",
            "pnpm",
            "install",
            "--frozen-lockfile",
            "--ignore-scripts",
            "--ignore-pnpmfile",
        )
        if kind == "pnpm"
        else ("npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund")
    )
    assert tuple(transition_command[-len(expected) :]) == expected

    ENGINE["run"](directory, "install", "--lockfile-only")
    _, ordinary_options = calls[1]
    assert "env" not in ordinary_options
    assert os.environ["npm_config_package_lock_only"] == "true"
    assert os.environ["npm_config_lockfile_only"] == "true"
    assert os.environ["pnpm_config_lockfile_only"] == "true"


@pytest.mark.parametrize("has_node_modules", [False, True])
def test_manager_target_check_cleans_optional_source_install(
    tmp_path, has_node_modules
):
    directory = tmp_path / "app"
    directory.mkdir()
    node_modules = directory / "node_modules"
    if has_node_modules:
        dependency = node_modules / "source-dependency"
        dependency.mkdir(parents=True)
        (dependency / "package.json").write_text("{}\n")

    MANAGER_TARGET_CHECK["remove_source_node_modules"](directory)

    assert not node_modules.exists()


def test_manager_plan_requires_exact_sealed_evidence(tmp_path):
    site(tmp_path)
    plan = resolve(tmp_path)
    record = {"toolchain_plan_sha256": PROPOSAL["plan_digest"](plan)}
    PROPOSAL["verify_seal"](plan, record)
    changed = copy.deepcopy(plan)
    changed["manager"]["configuration"]["minimumReleaseAgeDays"] = 0
    for invalid, seal in [(changed, record), (plan, {})]:
        with pytest.raises(ValueError, match="sealed evidence"):
            PROPOSAL["verify_seal"](invalid, seal)
    with pytest.raises(ValueError, match="missing"):
        ENGINE["check_toolchain_plan"](record, None)
    # Historical Node-only plans still read, but cannot authorize a manager edit.
    PROPOSAL["verify_seal"]({k: v for k, v in plan.items() if k != "manager"}, {})


def test_coordinated_planning_admits_target_without_mutation(tmp_path):
    directory = site(tmp_path)
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    _, selected = PROJECT["project"](tmp_path, planning=True)
    assert selected["pnpm"] == "11.28.5"
    assert all(p.read_bytes() == data for p, data in before.items())
    with pytest.raises(ValueError, match="conflicts"):
        PROJECT["project"](tmp_path)
    assert (
        json.loads((directory / "package.json").read_bytes())["packageManager"]
        == "pnpm@11.21.0"
    )


@pytest.mark.parametrize(
    "problem",
    [None, "tampered-plan", "unsealed-plan", "target-drift", "candidate-drift"],
)
def test_prepared_runner_checks_manager_authority_before_export(
    tmp_path, monkeypatch, problem
):
    directory = site(tmp_path)
    commit(tmp_path)
    plan = resolve(tmp_path)
    record = {
        "version": 1,
        "repository": "owner/repo",
        "source": git(tmp_path, "rev-parse", "HEAD"),
        "project": "app",
        "candidate_state": ENGINE["dependency_state"](
            ENGINE["valid_snapshot"](directory)
        ),
        "manager": "pnpm",
        "node": "24.22.1",
        "manager_version": "11.28.5",
        "validation_script": "build",
        "toolchain_plan_sha256": PROPOSAL["plan_digest"](plan),
    }
    if problem == "tampered-plan":
        plan["manager"]["after"] = "pnpm@11.21.0"
        (tmp_path / "plan.json").write_text(json.dumps(plan))
    elif problem == "unsealed-plan":
        del record["toolchain_plan_sha256"]
    elif problem == "target-drift":
        path = tmp_path / ".github/node-maintenance.json"
        config = json.loads(path.read_bytes())
        config["toolchain"]["pnpm"] = "11.21.0"
        path.write_text(json.dumps(config))
    elif problem == "candidate-drift":
        path = directory / "package.json"
        config = json.loads(path.read_bytes())
        config["packageManager"] = "pnpm@11.21.0"
        path.write_text(json.dumps(config))
    report = tmp_path / "report.md"
    report.write_text("Report\n" + ENGINE["history_marker"](record) + "\n")
    environment = tmp_path / "environment"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "audit",
            "--directory",
            "app",
            "--report",
            str(report),
            "--check-prepared",
            "--node-update",
            str(tmp_path / "plan.json"),
            "--github-env",
            str(environment),
        ],
    )
    if problem:
        with pytest.raises(ValueError):
            ENGINE["main"]()
        assert not environment.exists()
    else:
        ENGINE["main"]()
        assert (
            environment.read_text()
            == "NODE_AUDIT_NODE_VERSION=24.22.1\nNODE_AUDIT_MANAGER=pnpm\nNODE_AUDIT_MANAGER_VERSION=11.28.5\n"
        )
