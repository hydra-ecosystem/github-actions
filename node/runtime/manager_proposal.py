"""Propose configured targets for the existing, explicitly supported manager."""

import base64
import hashlib
import json
import re
import runpy
import subprocess
from pathlib import Path

CONFIGURATION = runpy.run_path(str(Path(__file__).with_name("configuration.py")))
PUBLIC = runpy.run_path(str(Path(__file__).with_name("node_security.py")))
PIN = re.compile(
    r"(npm|pnpm)@((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))"
    r"(?:\+sha(224|256|384|512)\.([0-9a-f]+))?"
)


def validate_target(before, target):
    match = PIN.fullmatch(before) if isinstance(before, str) else None
    if not match or (match[1] == "npm" and match[3]):
        raise ValueError("Manager proposals require an exact supported npm or pnpm pin")
    kind, current, algorithm, digest = match.groups()
    supported = json.loads(Path(__file__).with_name("toolchain.json").read_bytes())[
        "supported"
    ][kind]
    if current not in supported or target not in supported:
        raise ValueError("Manager proposal source and target must both be supported")
    if algorithm and len(digest) != int(algorithm) // 4:
        raise ValueError("Invalid packageManager integrity pin length")
    if tuple(map(int, target.split("."))) < tuple(map(int, current.split("."))):
        raise ValueError("Configured manager target would downgrade the project")
    return kind, current, algorithm


def target_pin(before, target):
    kind, current, algorithm = validate_target(before, target)
    if target == current:
        return before
    result = f"{kind}@{target}"
    if algorithm:
        # Registry metadata is public data; never invoke project code to obtain it.
        metadata = CONFIGURATION["json_object"](
            PUBLIC["read_public"](
                f"https://registry.npmjs.org/{kind}/{target}", max_bytes=65536
            ),
            "manager registry metadata",
        )
        if metadata.get("name") != kind or metadata.get("version") != target:
            raise ValueError("Registry metadata identifies a different manager release")
        dist = metadata.get("dist")
        integrity = dist.get("integrity") if isinstance(dist, dict) else None
        if not isinstance(integrity, str):
            raise ValueError("Target manager metadata must provide SHA-512 integrity")
        try:
            digest_bytes = base64.b64decode(
                integrity.removeprefix("sha512-"), validate=True
            )
        except (ValueError, TypeError) as error:
            raise ValueError("Invalid target manager integrity metadata") from error
        if not integrity.startswith("sha512-") or len(digest_bytes) != 64:
            raise ValueError("Target manager metadata must provide SHA-512 integrity")
        result += "+sha512." + digest_bytes.hex()
    return result


def prepare(manifest, config, sources, inputs):
    before = manifest.get("packageManager", "")
    match = PIN.fullmatch(before) if isinstance(before, str) else None
    if not match:
        raise ValueError("Manager proposals require an exact supported npm or pnpm pin")
    target = config.get("toolchain", {}).get(match[1], "project")
    if target == "project":
        return None
    after = target_pin(before, target)
    if after == before:
        return None
    return {
        "before": before,
        "after": after,
        "configuration": config,
        "sources": sources,
        "inputs": inputs,
    }


def apply(directory, proposal):
    if proposal is None:
        return
    path = directory / "package.json"
    manifest = CONFIGURATION["json_object"](
        path.read_bytes(), "package.json", max_bytes=1_048_576
    )
    if manifest.get("packageManager") != proposal["before"]:
        raise ValueError("Manager source pin changed before preparation")
    manifest["packageManager"] = proposal["after"]
    path.write_text(json.dumps(manifest, indent=2) + "\n")


def verify_candidate(directory, proposal):
    if proposal is not None:
        path = directory / "package.json"
        if (
            path.is_symlink()
            or CONFIGURATION["json_object"](
                path.read_bytes(), "package.json", max_bytes=1_048_576
            ).get("packageManager")
            != proposal["after"]
        ):
            raise ValueError("Candidate differs from the proposed manager target")


def verify_source(root, directory, proposal):
    """Re-derive authority from Git source and effective defaults, not artifact paths."""
    if proposal is None:
        return
    project = runpy.run_path(str(Path(__file__).with_name("project.py")))
    sources = []
    config = CONFIGURATION["load_configuration"](root, sources)
    actual, _ = project["project_directory"](root, config)
    if actual != directory:
        raise ValueError("Manager proposal project directory changed")

    def original(path):
        return subprocess.check_output(
            ["git", "show", f"HEAD:{path}"], cwd=root, timeout=30
        )

    paths = project["configuration_inputs"](root, directory)
    inputs = {name: hashlib.sha256(original(name)).hexdigest() for name in paths}
    manifest = CONFIGURATION["json_object"](
        original((directory / "package.json").relative_to(root).as_posix()),
        "original package.json",
        max_bytes=1_048_576,
    )
    expected = prepare(manifest, config, sources, inputs)
    if expected is None or expected != proposal:
        raise ValueError(
            "Manager proposal source or effective target changed; rerun maintenance"
        )
    verify_candidate(directory, proposal)


def describe(proposal):
    if proposal is None:
        return ""
    before, after = (proposal[key].split("+", 1)[0] for key in ("before", "after"))
    return (
        "## Package-manager target alignment\n\n"
        f"`{before}` → `{after}`. Uses the configured target for the existing manager. "
        "This alignment is separate from package security-fix counts. "
        "See the project validation result below.\n\n"
    )
