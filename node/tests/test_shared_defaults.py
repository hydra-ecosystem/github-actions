import io
import http.client
import json
import re
import runpy
import subprocess
import sys
import urllib.error
from pathlib import Path
from types import SimpleNamespace

import pytest

RUNTIME = Path(__file__).parents[1] / "runtime"
module = runpy.run_path(str(RUNTIME / "project.py"))
configuration = module["CONFIGURATION"]
SHA = "a" * 40
SOURCE = {"repository": "owner/settings", "path": "defaults.json", "ref": "main"}


@pytest.fixture(autouse=True)
def node_release_index(monkeypatch):
    monkeypatch.setitem(
        module["NODE_SECURITY"]["verify_node_security"].__globals__,
        "read_release_index",
        lambda: '[{"version":"v24.22.1","security":true}]',
    )


@pytest.fixture
def site(tmp_path):
    (tmp_path / ".github").mkdir()
    (tmp_path / ".github/node-maintenance.json").write_text(
        json.dumps(
            {
                "directory": "website",
                "defaults": SOURCE,
                "validationScript": "check",
            }
        )
    )
    website = tmp_path / "website"
    website.mkdir()
    (website / ".nvmrc").write_text("24\n")
    (website / "package.json").write_text(
        json.dumps(
            {
                "packageManager": "pnpm@11.21.0",
                "engines": {"node": ">=24"},
                "dependencies": {"@docusaurus/core": "3.10.2"},
                "scripts": {"check": "site-owned check"},
            }
        )
    )
    (website / "pnpm-workspace.yaml").write_text(
        "packages: ['.']\nminimumReleaseAge: 14400\n"
    )
    return tmp_path, website


def configure(root, **overrides):
    path = root / ".github/node-maintenance.json"
    config = json.loads(path.read_text())
    config.update(overrides)
    path.write_text(json.dumps(config))


def public_sources(monkeypatch, files):
    calls = []

    def read(url, accept="application/json"):
        calls.append((url, accept))
        if url.startswith("https://api.github.com/repos/"):
            assert accept == "application/vnd.github.sha"
            return SHA.encode()
        prefix = "https://raw.githubusercontent.com/"
        assert url.startswith(prefix)
        repo, name, commit, path = url[len(prefix) :].split("/", 3)
        assert commit == SHA
        value = files[(f"{repo}/{name}", path)]
        return value if isinstance(value, bytes) else json.dumps(value).encode()

    monkeypatch.setitem(
        configuration["load_configuration"].__globals__, "public_read", read
    )
    return calls


def test_live_defaults_merge_per_field_without_inheriting_site_specific_fields(
    site, monkeypatch
):
    root, website = site
    remote = {
        "directory": "some/other/site",
        "validationScript": "remote-build",
        "schedule": ["0 2 * * 1"],
        "toolchain": {"node": "24", "pnpm": "11.21.0"},
        "minimumReleaseAgeDays": 10,
        "maintenance": {"mode": "security-only", "upgradeScope": "patch"},
    }
    calls = public_sources(monkeypatch, {("owner/settings", "defaults.json"): remote})
    configure(root, maintenance={"upgradeScope": "minor"})
    before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    sources = []
    directory, selected = module["project"](root, sources=sources)
    assert directory == website and selected["validationScript"] == "check"
    assert selected["maintenance"] == {"mode": "security-only", "upgradeScope": "minor"}
    assert selected["minimumReleaseAge"] == 14400
    assert sources == [{**SOURCE, "commit": SHA}]
    assert len(calls) == 2
    remote["minimumReleaseAgeDays"] = 14
    assert module["project"](root)[1]["minimumReleaseAge"] == 20160
    assert all(p.read_bytes() == data for p, data in before.items())


def test_shared_default_schedule_is_inherited_and_frozen_for_the_run(
    site, monkeypatch, tmp_path
):
    root, _ = site
    defaults = {
        "maintenance": {"mode": "security-and-maintenance"},
        "schedule": {"security": ["0 2 * * 1"], "upgrades": ["0 2 1 */3 *"]},
    }
    public_sources(monkeypatch, {("owner/settings", "defaults.json"): defaults})
    snapshot = tmp_path / "resolved.json"
    module["resolve_for_run"](root, snapshot, [])
    assert (
        json.loads(snapshot.read_text())["configuration"]["schedule"]
        == defaults["schedule"]
    )
    defaults["schedule"]["security"] = ["0 2 * * 2"]
    module["resolve_for_run"](root, snapshot, [])
    assert json.loads(snapshot.read_text())["configuration"]["schedule"][
        "security"
    ] == ["0 2 * * 1"]
    assert configuration["load_configuration"](root)["schedule"]["security"] == [
        "0 2 * * 2"
    ]


@pytest.mark.parametrize(
    "override,expected",
    [
        ({"upgrades": []}, {"security": ["0 2 * * 1"], "upgrades": []}),
        (
            {"security": ["0 2 * * 2"]},
            {"security": ["0 2 * * 2"], "upgrades": ["0 2 1 */3 *"]},
        ),
        ({}, {"security": ["0 2 * * 1"], "upgrades": ["0 2 1 */3 *"]}),
        (["0 2 * * 3"], ["0 2 * * 3"]),
    ],
)
def test_local_schedule_fields_override_inherited_cadences(
    site, monkeypatch, override, expected
):
    root, _ = site
    public_sources(
        monkeypatch,
        {
            ("owner/settings", "defaults.json"): {
                "schedule": {"security": ["0 2 * * 1"], "upgrades": ["0 2 1 */3 *"]}
            }
        },
    )
    configure(root, schedule=override)
    assert configuration["load_configuration"](root)["schedule"] == expected


def test_nested_schedule_defaults_merge_per_kind_without_combining_cron_lists(
    site, monkeypatch
):
    root, _ = site
    public_sources(
        monkeypatch,
        {
            ("owner/settings", "defaults.json"): {
                "defaults": {**SOURCE, "path": "base.json"},
                "schedule": {"security": ["0 2 * * 2"]},
            },
            ("owner/settings", "base.json"): {
                "schedule": {"security": ["0 2 * * 1"], "upgrades": ["0 2 1 */3 *"]}
            },
        },
    )
    assert configuration["load_configuration"](root)["schedule"] == {
        "security": ["0 2 * * 2"],
        "upgrades": ["0 2 1 */3 *"],
    }


def test_inherited_schedule_drift_reports_the_required_caller_entries(
    site, monkeypatch
):
    root, _ = site
    public_sources(
        monkeypatch,
        {
            ("owner/settings", "defaults.json"): {
                "maintenance": {"mode": "security-and-maintenance"},
                "schedule": {"security": ["0 2 * * 1"], "upgrades": ["0 2 1 */3 *"]},
            }
        },
    )
    (root / ".github/workflows").mkdir()
    (root / ".github/workflows/dependency-audit.yml").write_text(
        "'on':\n  schedule:\n  - cron: '0 2 * * 1'\n"
    )
    config = configuration["load_configuration"](root)
    with pytest.raises(ValueError, match=r"resolved schedule.*0 2 1 \*/3 \*"):
        module["SCHEDULING"]["select_mode"](
            root,
            config,
            "security-and-maintenance",
            "auto",
            "schedule",
            {"schedule": "0 2 * * 1"},
        )


def test_legacy_resolver_for_private_v4_installations_ignores_shared_schedule(
    site, monkeypatch
):
    root, _ = site
    public_sources(
        monkeypatch,
        {
            ("owner/settings", "defaults.json"): {
                "schedule": {"security": ["0 2 * * 1"], "upgrades": ["0 2 1 */3 *"]}
            }
        },
    )
    assert "schedule" not in configuration["load_configuration"](
        root, inherit_schedule=False
    )
    configure(root, schedule=["0 2 * * 4"])
    assert configuration["load_configuration"](root, inherit_schedule=False)[
        "schedule"
    ] == ["0 2 * * 4"]


def test_local_explicit_values_override_shared_values(site, monkeypatch):
    root, _ = site
    public_sources(
        monkeypatch,
        {
            ("owner/settings", "defaults.json"): {
                "toolchain": {"node": "22", "pnpm": "11.20.0"},
                "minimumReleaseAgeDays": 14,
            }
        },
    )
    configure(
        root, toolchain={"node": "24", "pnpm": "11.21.0"}, minimumReleaseAgeDays=10
    )
    selected = module["project"](root)[1]
    assert (selected["node"], selected["pnpm"], selected["minimumReleaseAge"]) == (
        "24",
        "11.21.0",
        14400,
    )


def test_inherited_constraint_rejects_project_drift_without_rewriting(
    site, monkeypatch
):
    root, website = site
    public_sources(
        monkeypatch,
        {
            ("owner/settings", "defaults.json"): {
                "toolchain": {"node": "24", "pnpm": "11.21.0"},
            }
        },
    )
    (website / ".nvmrc").write_text("22\n")
    with pytest.raises(ValueError, match="Conflicting Node declarations"):
        module["project"](root)
    assert (website / ".nvmrc").read_text() == "22\n"


def test_patched_pnpm_requires_matching_local_override_of_shared_pin(site, monkeypatch):
    root, website = site
    defaults = json.loads(
        (RUNTIME.parents[1] / "defaults/node-maintenance.json").read_text()
    )
    defaults["toolchain"]["pnpm"] = "11.21.0"
    public_sources(monkeypatch, {("owner/settings", "defaults.json"): defaults})
    manifest_path = website / "package.json"
    manifest = json.loads(manifest_path.read_text())
    manifest["packageManager"] = "pnpm@11.28.5"
    manifest_path.write_text(json.dumps(manifest))
    before = manifest_path.read_bytes()

    with pytest.raises(ValueError, match="conflicts with.*toolchain.pnpm"):
        module["project"](root)
    configure(root, toolchain={"pnpm": "11.28.5"})
    directory, selected = module["project"](root)

    assert directory == website
    assert selected["pnpm"] == "11.28.5"
    assert selected["node"] == defaults["toolchain"]["node"]
    assert selected["minimumReleaseAge"] == defaults["minimumReleaseAgeDays"] * 1440
    assert selected["maintenance"] == defaults["maintenance"]
    assert manifest_path.read_bytes() == before


def test_nested_defaults_and_commit_cache(site, monkeypatch):
    root, _ = site
    calls = public_sources(
        monkeypatch,
        {
            ("owner/settings", "defaults.json"): {
                "defaults": {**SOURCE, "path": "base.json"},
                "maintenance": {"mode": "security-only"},
            },
            ("owner/settings", "base.json"): {
                "toolchain": {"node": "24", "pnpm": "11.21.0"},
                "maintenance": {
                    "mode": "security-and-maintenance",
                    "upgradeScope": "patch",
                },
            },
        },
    )
    assert module["project"](root)[1]["maintenance"] == {
        "mode": "security-only",
        "upgradeScope": "patch",
    }
    assert sum(url.startswith("https://api.github.com/") for url, _ in calls) == 1


def test_cycles_use_resolved_identity_and_fail_closed(site, monkeypatch):
    root, _ = site
    public_sources(
        monkeypatch,
        {
            ("owner/settings", "defaults.json"): {
                "defaults": {**SOURCE, "ref": "another-branch"},
            }
        },
    )
    with pytest.raises(ValueError, match="cycle"):
        module["project"](root)


def test_depth_is_bounded(site, monkeypatch):
    root, _ = site
    public_sources(
        monkeypatch,
        {
            ("owner/settings", path): {"defaults": {**SOURCE, "path": str(i + 1)}}
            for i, path in enumerate(["defaults.json", *map(str, range(1, 9))])
        },
    )
    with pytest.raises(ValueError, match="exceeds 8"):
        module["project"](root)


@pytest.mark.parametrize(
    "bad",
    [
        {"repository": "https://evil.example/repo", "path": "x", "ref": "main"},
        {**SOURCE, "path": "../private"},
        {**SOURCE, "path": "/etc/passwd"},
        {**SOURCE, "path": "a//b"},
        {**SOURCE, "ref": ""},
        {**SOURCE, "ref": "main\nTOKEN=x"},
        {**SOURCE, "path": "x" * 2049},
        {"repository": "owner/repo", "path": "x"},
        None,
    ],
)
def test_invalid_source_is_rejected_without_network(site, monkeypatch, bad):
    root, _ = site
    configure(root, defaults=bad)
    public_sources(monkeypatch, {})
    with pytest.raises(ValueError, match="defaults"):
        module["project"](root)


@pytest.mark.parametrize(
    "data",
    [
        b"[]",
        b'{"toolchain":null}',
        b'{"maintenance":{"typo":"x"}}',
        b'{"minimumReleaseAgeDays":true}',
        b'{"minimumReleaseAgeDays":-1}',
        b'{"minimumReleaseAgeDays":1.5}',
        b'{"toolchain":{"node":"$(evil)"}}',
        b'{"toolchain":{"pnpm":"latest"}}',
        b'{"minimumReleaseAgeDays":10,"minimumReleaseAgeDays":0}',
        b'{"minimumReleaseAgeDays":NaN}',
        b'{"credentials":"not inherited"}',
        b" " * 65537,
    ],
)
def test_malformed_defaults_are_not_silently_ignored(site, monkeypatch, data):
    root, _ = site
    public_sources(monkeypatch, {("owner/settings", "defaults.json"): data})
    with pytest.raises(ValueError):
        module["project"](root)


@pytest.mark.parametrize(
    "minutes,passes",
    [
        (14400, True),
        (20160, True),
        (14399, False),
        (None, False),
        (True, False),
        (-1, False),
    ],
)
def test_cooldown_is_a_minimum_and_does_not_rewrite(site, minutes, passes):
    _, website = site
    path = website / "pnpm-workspace.yaml"
    before = "minimumReleaseAge: " + json.dumps(minutes) + "\n"
    path.write_text(before)
    if passes:
        module["verify_release_age"](
            website, {"manager": "pnpm", "minimumReleaseAge": 14400}
        )
    else:
        with pytest.raises(ValueError, match="required at least 14400"):
            module["verify_release_age"](
                website, {"manager": "pnpm", "minimumReleaseAge": 14400}
            )
    assert path.read_text() == before


def test_resolution_is_frozen_for_the_audit_and_bound_to_local_inputs(
    site, monkeypatch, tmp_path
):
    root, website = site
    remote = {
        "toolchain": {"node": "24", "pnpm": "11.21.0"},
        "minimumReleaseAgeDays": 10,
    }
    calls = public_sources(monkeypatch, {("owner/settings", "defaults.json"): remote})
    snapshot = tmp_path / "snapshot.json"
    first = module["resolve_for_run"](root, snapshot, [])
    remote["minimumReleaseAgeDays"] = 14
    second = module["resolve_for_run"](root, snapshot, [])
    assert first == second and len(calls) == 2
    (website / ".nvmrc").write_text("24.14.0\n")
    with pytest.raises(ValueError, match="changed after defaults resolution"):
        module["resolve_for_run"](root, snapshot, [])


def test_cli_fails_loudly_with_structured_report_and_no_commands(site, tmp_path):
    root, _ = site
    configure(root, defaults=None)
    report = tmp_path / "configuration-report.json"
    result = subprocess.run(
        [
            sys.executable,
            str(RUNTIME / "project.py"),
            "--root",
            str(root),
            "--configuration-report",
            str(report),
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 2
    assert "::error title=Node audit configuration::" in result.stdout
    data = json.loads(report.read_text())
    assert data["status"] == "error" and "defaults" in data["message"]


def test_publisher_reads_only_local_directory_without_following_defaults(site):
    root, _ = site
    configure(root, defaults={**SOURCE, "repository": "does-not-exist/does-not-exist"})
    result = subprocess.run(
        [
            sys.executable,
            str(RUNTIME / "project.py"),
            "--root",
            str(root),
            "--directory-only",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout == "NPM_PROJECT=website\n"


@pytest.mark.parametrize(
    "field", ["dependencies", "devDependencies", "scripts", "engines"]
)
@pytest.mark.parametrize("value", [None, [], 1])
def test_malformed_manifest_sections_produce_a_configuration_report(
    site, tmp_path, field, value
):
    root, website = site
    (root / ".github/node-maintenance.json").write_text(
        json.dumps(
            {"directory": "website", "toolchain": {"node": "24", "pnpm": "11.21.0"}}
        )
    )
    path = website / "package.json"
    manifest = json.loads(path.read_text())
    manifest[field] = value
    before = json.dumps(manifest)
    path.write_text(before)
    report = tmp_path / "malformed-report.json"
    result = subprocess.run(
        [
            sys.executable,
            str(RUNTIME / "project.py"),
            "--root",
            str(root),
            "--configuration-report",
            str(report),
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 2
    assert "::error title=Node audit configuration::" in result.stdout
    data = json.loads(report.read_text())
    assert data["status"] == "error"
    assert f"package.json {field} must be an object" in data["message"]
    assert path.read_text() == before


def test_defaults_authenticate_commit_lookup_but_download_content_anonymously(
    site, monkeypatch
):
    client = runpy.run_path(str(RUNTIME / "configuration.py"))
    requests = []

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def read(self, limit):
            assert limit == 65537
            return SHA.encode() if len(requests) == 1 else b"{}"

    class Opener:
        def open(self, request, timeout):
            requests.append(request)
            assert timeout == 15
            return Response()

    def opener(handler):
        assert isinstance(handler, client["NoRedirect"])
        return Opener()

    monkeypatch.setenv("NODE_DEFAULTS_API_TOKEN", "job-read-token")
    monkeypatch.setenv("GITHUB_TOKEN", "must-not-be-sent")
    monkeypatch.setattr(client["urllib"].request, "build_opener", opener)
    resolved = client["load_configuration"](site[0])
    assert requests[0].full_url == (
        "https://api.github.com/repos/owner/settings/commits/main"
    )
    assert requests[0].get_header("Authorization") == "Bearer job-read-token"
    assert requests[1].full_url == (
        f"https://raw.githubusercontent.com/owner/settings/{SHA}/defaults.json"
    )
    assert requests[1].get_header("Authorization") is None
    assert "job-read-token" not in json.dumps(resolved)


@pytest.mark.parametrize(
    "url,accept",
    [
        (
            "https://api.github.com.example/repos/owner/settings/commits/main",
            "application/vnd.github.sha",
        ),
        (
            "https://api.github.com/repos/owner/settings/contents/defaults.json",
            "application/vnd.github.sha",
        ),
        (
            "https://api.github.com/repos/owner/settings/commits/main",
            "application/json",
        ),
    ],
)
def test_defaults_token_is_not_sent_outside_commit_metadata(monkeypatch, url, accept):
    client = runpy.run_path(str(RUNTIME / "configuration.py"))

    class Opener:
        def open(self, request, timeout):
            assert request.get_header("Authorization") is None
            return io.BytesIO(b"{}")

    monkeypatch.setenv("NODE_DEFAULTS_API_TOKEN", "job-read-token")
    monkeypatch.setattr(
        client["urllib"].request, "build_opener", lambda handler: Opener()
    )
    assert client["public_read"](url, accept) == b"{}"


def test_authenticated_metadata_does_not_authorize_private_defaults(site, monkeypatch):
    client = runpy.run_path(str(RUNTIME / "configuration.py"))

    class Opener:
        def open(self, request, timeout):
            if request.full_url.startswith("https://api.github.com/"):
                assert request.get_header("Authorization") == "Bearer job-read-token"
                return io.BytesIO(SHA.encode())
            assert request.get_header("Authorization") is None
            raise urllib.error.HTTPError(request.full_url, 404, "private", {}, None)

    monkeypatch.setenv("NODE_DEFAULTS_API_TOKEN", "job-read-token")
    monkeypatch.setattr(
        client["urllib"].request, "build_opener", lambda handler: Opener()
    )
    with pytest.raises(ValueError, match="HTTP 404"):
        client["load_configuration"](site[0])


@pytest.mark.parametrize("status", [302, 401, 403, 404, 501])
def test_http_failure_is_actionable_without_a_fallback(monkeypatch, status):
    client = runpy.run_path(str(RUNTIME / "configuration.py"))
    calls = []

    class Opener:
        def open(self, request, timeout):
            calls.append(request.full_url)
            raise urllib.error.HTTPError(request.full_url, status, "denied", {}, None)

    monkeypatch.setattr(
        client["urllib"].request, "build_opener", lambda handler: Opener()
    )
    with pytest.raises(ValueError, match=rf"HTTP {status}.*public access"):
        client["public_read"]("https://api.github.com/example")
    assert calls == ["https://api.github.com/example"]


@pytest.fixture
def fetch_clock(monkeypatch):
    client = runpy.run_path(str(RUNTIME / "configuration.py"))
    clock, sleeps = [1000.0], []

    def sleep(seconds):
        sleeps.append(seconds)
        clock[0] += seconds

    monkeypatch.setitem(
        client["public_read"].__globals__,
        "time",
        SimpleNamespace(time=lambda: clock[0], monotonic=lambda: clock[0], sleep=sleep),
    )
    return client, clock, sleeps


@pytest.mark.parametrize(
    "status,headers,message,delay",
    [
        (500, {}, "", 1),
        (502, {}, "", 1),
        (503, {"Retry-After": "2"}, "", 2),
        (504, {}, "", 1),
        (429, {}, "", 60),
        (429, {"Retry-After": "invalid"}, "", 60),
        (403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1004"}, "", 5),
        (403, {"Retry-After": "4"}, "", 4),
        (403, {}, "You have exceeded a secondary rate limit", 60),
        (503, {"Retry-After": "Thu, 01 Jan 1970 00:16:44 GMT"}, "", 4),
    ],
)
def test_public_fetch_recovers_without_credentials_or_source_fallback(
    monkeypatch, fetch_clock, status, headers, message, delay
):
    client, _, sleeps = fetch_clock
    requests = []
    failure_body = io.BytesIO(json.dumps({"message": message}).encode())

    class Opener:
        def open(self, request, timeout):
            assert 0 < timeout <= 15
            requests.append(request)
            if len(requests) == 1:
                raise urllib.error.HTTPError(
                    request.full_url, status, "failed", headers, failure_body
                )
            return io.BytesIO(b"{}")

    def opener(handler):
        assert isinstance(handler, client["NoRedirect"])
        return Opener()

    monkeypatch.setenv("GITHUB_TOKEN", "must-not-be-sent")
    monkeypatch.setattr(client["urllib"].request, "build_opener", opener)
    assert client["public_read"]("https://api.github.com/example") == b"{}"
    assert sleeps == [delay]
    assert len(requests) == 2
    assert all(
        request.full_url == "https://api.github.com/example" for request in requests
    )
    assert all(request.get_header("Authorization") is None for request in requests)
    assert failure_body.closed


def truncated_error_response(status, headers):
    reasons = {404: "Not Found", 503: "Service Unavailable"}
    header_lines = "".join(f"{key}: {value}\r\n" for key, value in headers.items())
    payload = (
        f"HTTP/1.1 {status} {reasons[status]}\r\n"
        f"Transfer-Encoding: chunked\r\n{header_lines}\r\n4\r\noo"
    ).encode()

    class InMemorySocket:
        def makefile(self, mode):
            assert mode == "rb"
            return io.BytesIO(payload)

    response = http.client.HTTPResponse(InMemorySocket())
    response.begin()
    return response


def test_public_fetch_recovers_after_truncated_chunked_error(monkeypatch, fetch_clock):
    client, _, sleeps = fetch_clock
    calls = []
    failed_responses = []

    class Opener:
        def open(self, request, timeout):
            calls.append(request.full_url)
            if len(calls) == 1:
                response = truncated_error_response(503, {"Retry-After": "1"})
                failed_responses.append(response)
                raise urllib.error.HTTPError(
                    request.full_url, 503, "failed", response.headers, response
                )
            return io.BytesIO(b"{}")

    monkeypatch.setattr(
        client["urllib"].request, "build_opener", lambda handler: Opener()
    )
    assert client["public_read"]("https://api.github.com/example") == b"{}"
    assert calls == ["https://api.github.com/example"] * 2
    assert sleeps == [1]
    assert failed_responses[0].closed


def test_public_fetch_caps_retries_after_persistent_truncated_chunked_error(
    monkeypatch, fetch_clock
):
    client, _, sleeps = fetch_clock
    calls = []
    failed_responses = []

    class Opener:
        def open(self, request, timeout):
            calls.append(request.full_url)
            response = truncated_error_response(
                503,
                {"Retry-After": "2", "X-GitHub-Request-Id": "request-id"},
            )
            failed_responses.append(response)
            raise urllib.error.HTTPError(
                request.full_url, 503, "failed", response.headers, response
            )

    monkeypatch.setattr(
        client["urllib"].request, "build_opener", lambda handler: Opener()
    )
    with pytest.raises(ValueError, match=r"HTTP 503.*retry-after=2.*3 attempts.*90s"):
        client["public_read"]("https://api.github.com/example")
    assert len(calls) == 3
    assert sleeps == [2, 2]
    assert all(response.closed for response in failed_responses)


def test_public_fetch_reports_nonretryable_truncated_chunked_error(
    monkeypatch, fetch_clock
):
    client, _, sleeps = fetch_clock
    calls = []
    failed_responses = []

    class Opener:
        def open(self, request, timeout):
            calls.append(request.full_url)
            response = truncated_error_response(
                404, {"X-GitHub-Request-Id": "request-id"}
            )
            failed_responses.append(response)
            raise urllib.error.HTTPError(
                request.full_url, 404, "failed", response.headers, response
            )

    monkeypatch.setattr(
        client["urllib"].request, "build_opener", lambda handler: Opener()
    )
    with pytest.raises(
        ValueError, match=r"HTTP 404.*x-github-request-id=request-id.*public access"
    ):
        client["public_read"]("https://api.github.com/example")
    assert calls == ["https://api.github.com/example"]
    assert sleeps == []
    assert failed_responses[0].closed


@pytest.mark.parametrize(
    "status,headers,oversleep,attempts,waits",
    [
        (503, {}, 0, 3, [1, 1]),
        (429, {"Retry-After": "91"}, 0, 1, []),
        (403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "4600"}, 0, 1, []),
        (503, {"Retry-After": "50"}, 0, 2, [50]),
        (503, {"Retry-After": "1"}, 90, 1, [1]),
    ],
)
def test_public_fetch_stops_at_attempt_or_time_budget(
    monkeypatch, fetch_clock, status, headers, oversleep, attempts, waits
):
    client, clock, sleeps = fetch_clock
    calls = []
    real_sleep = client["public_read"].__globals__["time"].sleep

    def delayed_sleep(seconds):
        real_sleep(seconds)
        clock[0] += oversleep

    client["public_read"].__globals__["time"].sleep = delayed_sleep

    class Opener:
        def open(self, request, timeout):
            calls.append(request.full_url)
            raise urllib.error.HTTPError(
                request.full_url, status, "failed", headers, None
            )

    monkeypatch.setattr(
        client["urllib"].request, "build_opener", lambda handler: Opener()
    )
    with pytest.raises(
        ValueError, match=rf"HTTP {status}.*retry later.*{attempts} attempts.*90s"
    ):
        client["public_read"]("https://api.github.com/example")
    assert len(calls) == attempts
    assert sleeps == waits


def test_public_failure_retains_only_bounded_sanitized_diagnostics(monkeypatch):
    client = runpy.run_path(str(RUNTIME / "configuration.py"))
    reads = []

    class Body(io.BytesIO):
        def read(self, size):
            reads.append(size)
            return super().read(size)

    body = Body(json.dumps({"message": "denied\n\x1b" + "x" * 600}).encode())
    headers = {
        "X-GitHub-Request-Id": "request\n\x1b-id",
        "X-RateLimit-Limit": "60",
        "X-RateLimit-Remaining": "38",
        "X-RateLimit-Reset": "2000",
        "X-RateLimit-Resource": "core",
        "Set-Cookie": "must-not-be-retained",
    }

    class Opener:
        def open(self, request, timeout):
            raise urllib.error.HTTPError(request.full_url, 403, "failed", headers, body)

    monkeypatch.setattr(
        client["urllib"].request, "build_opener", lambda handler: Opener()
    )
    with pytest.raises(ValueError) as result:
        client["public_read"]("https://api.github.com/example")
    diagnostic = str(result.value)
    assert "GitHub message: denied  " in diagnostic
    assert "x" * 513 not in diagnostic
    assert "x-github-request-id=request  -id" in diagnostic
    for key in ("limit", "remaining", "reset", "resource"):
        assert f"x-ratelimit-{key}=" in diagnostic
    assert "must-not-be-retained" not in diagnostic
    assert "\n" not in diagnostic and "\x1b" not in diagnostic
    assert reads == [4096] and body.closed


def test_pinned_source_uses_the_exact_commit_without_resolving_a_branch(
    site, monkeypatch
):
    root, _ = site
    configure(root, defaults={**SOURCE, "ref": SHA})
    calls = public_sources(
        monkeypatch,
        {("owner/settings", "defaults.json"): {"minimumReleaseAgeDays": 12}},
    )
    assert module["project"](root)[1]["minimumReleaseAge"] == 17280
    assert len(calls) == 1 and SHA in calls[0][0]


def test_documented_examples_resolve_against_the_actual_recommended_defaults(
    site, monkeypatch
):
    root, website = site
    defaults = json.loads(
        (RUNTIME.parents[1] / "defaults/node-maintenance.json").read_text()
    )
    assert defaults["toolchain"] == {"node": "24", "npm": "11.21.0", "pnpm": "11.28.5"}
    assert defaults["minimumReleaseAgeDays"] == 10
    document = (RUNTIME.parents[1] / "docs/shared-defaults.md").read_text()
    examples = [
        json.loads(block)
        for block in re.findall(r"```json\n(.*?)\n```", document, re.S)
    ]
    assert examples[0] == defaults
    public_sources(
        monkeypatch,
        {
            (
                "hydra-ecosystem/github-actions",
                "defaults/node-maintenance.json",
            ): defaults
        },
    )
    manifest = json.loads((website / "package.json").read_text())
    manifest["packageManager"] = f"pnpm@{defaults['toolchain']['pnpm']}"
    manifest["scripts"]["build"] = "site-owned build"
    manifest["engines"]["node"] = ">=22.13.0"
    (website / "package.json").write_text(json.dumps(manifest))
    for example in examples[1:]:
        (root / ".github/node-maintenance.json").write_text(json.dumps(example))
        (website / ".nvmrc").write_text(example.get("toolchain", {}).get("node", "24"))
        days = example.get("minimumReleaseAgeDays", 10)
        (website / "pnpm-workspace.yaml").write_text(
            f"minimumReleaseAge: {days * 1440}\n"
        )
        directory, selected = module["project"](root)
        module["verify_release_age"](directory, selected)
        assert selected["node"] == example.get("toolchain", {}).get("node", "24")
        assert selected["pnpm"] == defaults["toolchain"]["pnpm"]
        assert selected["minimumReleaseAge"] == days * 1440


def test_scheduling_guide_examples_match_effective_shared_schedule(site, monkeypatch):
    root, website = site
    public_root = RUNTIME.parents[1]
    defaults = json.loads((public_root / "defaults/node-maintenance.json").read_text())
    examples = [
        json.loads(block)
        for block in re.findall(
            r"```json\n(.*?)\n```",
            (public_root / "docs/audit-schedules.md").read_text(),
            re.S,
        )
    ]
    assert (
        examples[0]["schedule"]
        == defaults["schedule"]
        == {"security": ["0 2 * * 1"], "upgrades": ["0 2 1 */3 *"]}
    )
    assert (
        examples[0]["maintenance"]["mode"]
        == defaults["maintenance"]["mode"]
        == "security-and-maintenance"
    )
    public_sources(monkeypatch, {("owner/settings", "defaults.json"): defaults})
    manifest = json.loads((website / "package.json").read_text())
    manifest["packageManager"] = f"pnpm@{defaults['toolchain']['pnpm']}"
    (website / "package.json").write_text(json.dumps(manifest))
    configure(root, **examples[1])
    resolved = configuration["load_configuration"](root)
    assert resolved["schedule"] == {"security": ["0 2 * * 1"], "upgrades": []}
    assert (
        module["project"](root, config=resolved)[1]["maintenance"]["mode"]
        == "security-only"
    )


def test_actual_preflight_report_only_becomes_healthy_after_runtime_validation(
    site, monkeypatch, tmp_path
):
    root, website = site
    (website / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\nimporters: {'.': {}}\npackages: {}\n"
    )
    public_sources(
        monkeypatch,
        {
            ("owner/settings", "defaults.json"): {
                "toolchain": {"node": "24", "pnpm": "11.21.0"}
            }
        },
    )
    report = tmp_path / "status.json"
    snapshot = tmp_path / "resolved.json"
    args = [
        "project",
        "--root",
        str(root),
        "--resolved-config",
        str(snapshot),
        "--configuration-report",
        str(report),
    ]
    monkeypatch.setattr(sys, "argv", args)
    module["main"]()
    assert json.loads(report.read_text())["status"] == "pending"

    def runtime(command, **kwargs):
        value = "v24.22.1" if command[0] == "node" else "11.21.0"
        return subprocess.CompletedProcess(command, 0, value, "")

    monkeypatch.setattr(subprocess, "run", runtime)
    monkeypatch.setattr(sys, "argv", [*args, "--verify-runtime"])
    module["main"]()
    healthy = json.loads(report.read_text())
    assert healthy["status"] == "ok" and healthy["sources"][0]["commit"] == SHA
    (website / "pnpm-workspace.yaml").write_text("minimumReleaseAge: 1\n")
    with pytest.raises(SystemExit):
        module["main"]()
    failure = json.loads(report.read_text())
    assert failure["status"] == "error" and failure["sources"][0]["commit"] == SHA
    assert (website / "pnpm-workspace.yaml").read_text() == "minimumReleaseAge: 1\n"


def test_malformed_lockfile_changes_pending_to_error_with_provenance(
    site, monkeypatch, tmp_path
):
    root, website = site
    public_sources(
        monkeypatch,
        {
            ("owner/settings", "defaults.json"): {
                "toolchain": {"node": "24", "pnpm": "11.21.0"}
            }
        },
    )
    report = tmp_path / "status.json"
    snapshot = tmp_path / "resolved.json"
    args = [
        "project",
        "--root",
        str(root),
        "--resolved-config",
        str(snapshot),
        "--configuration-report",
        str(report),
    ]
    monkeypatch.setattr(sys, "argv", args)
    module["main"]()
    assert json.loads(report.read_text())["status"] == "pending"

    (website / "pnpm-lock.yaml").write_text("lockfileVersion: [\n")

    def runtime(command, **kwargs):
        value = "v24.22.1" if command[0] == "node" else "11.21.0"
        return subprocess.CompletedProcess(command, 0, value, "")

    monkeypatch.setattr(subprocess, "run", runtime)
    monkeypatch.setattr(sys, "argv", [*args, "--verify-runtime"])
    with pytest.raises(SystemExit) as error:
        module["main"]()

    assert error.value.code == 2
    failure = json.loads(report.read_text())
    assert failure["status"] == "error"
    assert "pnpm-lock.yaml: invalid lockfile YAML" in failure["message"]
    assert "expected the node content" in failure["message"]
    assert failure["sources"] == [{**SOURCE, "commit": SHA}]
