"""Qualify a real source-to-target manager transition without dependency drift."""

import argparse
import json
import os
import runpy
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).parents[2]
PROJECT = runpy.run_path(str(ROOT / "node/runtime/project.py"))
ENGINE = runpy.run_path(str(ROOT / "node/runtime/templates/dependency_audit.py"))


def remove_source_node_modules(directory):
    node_modules = directory / "node_modules"
    if node_modules.exists():
        shutil.rmtree(node_modules)


def check(kind, target):
    source = "11.9.0" if kind == "npm" else "11.21.0"
    node = (
        subprocess.check_output(["node", "--version"], text=True)
        .strip()
        .removeprefix("v")
    )
    with tempfile.TemporaryDirectory(prefix="manager-target-") as temporary:
        root = Path(temporary)
        directory = root / "app"
        directory.mkdir()
        (root / ".github").mkdir()
        (root / ".gitignore").write_text("node_modules/\n")
        (root / ".github/node-maintenance.json").write_text(
            json.dumps(
                {
                    "directory": "app",
                    "toolchain": {kind: target},
                    "validationScript": "check",
                }
            )
        )
        (directory / ".nvmrc").write_text(node + "\n")
        (directory / "package.json").write_text(
            json.dumps(
                {
                    "name": "manager-transition-test",
                    "version": "1.0.0",
                    "private": True,
                    "packageManager": f"{kind}@{source}",
                    "engines": {"node": ">=22.13.0"},
                    "dependencies": {"semver": "7.7.3"},
                    "scripts": {"check": "node --test check.cjs"},
                }
            )
        )
        (directory / "check.cjs").write_text(
            "const {test}=require('node:test'); const assert=require('node:assert/strict');\n"
            "test('dependency executable remains usable',()=>{assert.equal(require('semver').valid('1.2.3'),'1.2.3');});\n"
        )
        if kind == "pnpm":
            (directory / "pnpm-workspace.yaml").write_bytes(
                (ROOT / "node/runtime/templates/pnpm-workspace.yaml").read_bytes()
            )
        subprocess.run(
            ["corepack", f"{kind}@{source}", "install", "--ignore-scripts", "--no-fund"]
            if kind == "npm"
            else ["corepack", f"pnpm@{source}", "install", "--ignore-scripts"],
            cwd=directory,
            check=True,
            timeout=180,
        )
        source_snapshot = ENGINE["valid_snapshot"](directory)
        assert source_snapshot is not None
        for args in [
            ["init", "-q"],
            ["add", "."],
            [
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.org",
                "commit",
                "-qm",
                "source",
            ],
        ]:
            subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)
        # No source dependency installation is carried into the target check.
        remove_source_node_modules(directory)
        (root / "plan.json").unlink(missing_ok=True)
        _, selected = PROJECT["resolve_for_run"](
            root,
            root / "resolved.json",
            [],
            node_update_path=root / "plan.json",
            propose_node=True,
        )
        assert selected[kind] == target
        plan = PROJECT["NODE_PROPOSAL"]["read_plan"](root / "plan.json")
        assert plan["manager"]["before"] == f"{kind}@{source}"
        assert plan["manager"]["after"] == f"{kind}@{target}"
        PROJECT["verify_runtime"](directory, selected)
        before = ENGINE["valid_snapshot"](directory)
        assert before[1] == source_snapshot[1]
        assert dict(source_snapshot[2], packageManager=f"{kind}@{target}") == before[2]
        ENGINE["check_manager_transition"](directory, plan["manager"])
        assert ENGINE["valid_snapshot"](directory) == before
        assert (directory / "node_modules/semver/package.json").is_file()
        command = ["corepack", "pnpm"] if kind == "pnpm" else ["npm"]
        installed = subprocess.check_output(
            [*command, "--version"], cwd=directory, text=True
        ).strip()
        assert installed == target
        subprocess.run(
            [*command, "run", "check"], cwd=directory, check=True, timeout=60
        )
        assert ENGINE["valid_snapshot"](directory) == before
        PROJECT["NODE_PROPOSAL"]["publish"](root, plan)
        assert ENGINE["valid_snapshot"](directory) == before
        return {
            "node": node,
            "manager": kind,
            "source": source,
            "target": installed,
            "frozen_transition": "passed",
            "dependency_files_unchanged": True,
            "project_checks": "passed",
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manager", choices=("npm", "pnpm"), required=True)
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    os.environ["COREPACK_ENABLE_DOWNLOAD_PROMPT"] = "0"
    print(json.dumps(check(args.manager, args.version), indent=2))
