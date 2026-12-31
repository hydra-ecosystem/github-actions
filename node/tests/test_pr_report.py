import re
import runpy
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[2]
REPORT = runpy.run_path(str(ROOT / "node/runtime/pr_report.py"))
AUDIT = runpy.run_path(str(ROOT / "node/runtime/templates/dependency_audit.py"))
LIMIT = REPORT["LIMIT"]


def finding(name, severity, *, count=1, title="Detailed advisory title"):
    return {
        "severity": severity,
        "range": "<2",
        "fixAvailable": True,
        "via": [
            {
                "url": f"https://github.com/advisories/GHSA-{name}-{index}",
                "title": title,
                "severity": severity,
                "range": "<2",
                "fixStatus": f"Published patch: `{name}@2.0.0`.",
            }
            for index in range(count)
        ],
    }


def audit(findings, manager="pnpm"):
    levels = [item["severity"] for item in findings.values()]
    return {
        "package_manager": manager,
        "metadata": {
            "vulnerabilities": {
                level: levels.count(level)
                for level in ("info", "low", "moderate", "high", "critical")
            }
        },
        "vulnerabilities": findings,
    }


def report(
    data,
    *,
    package_report=None,
    changes="No dependency version changes.",
    blocked="",
):
    """Use the engine's own renderers so section labels cannot drift unnoticed."""
    manager = data["package_manager"]
    lock = {"packages": {}} if manager == "npm" else {"snapshots": {}, "packages": {}}
    package_report = package_report or AUDIT["format_audit_summary"](
        data, data, manager
    )
    text = (
        "**0 dependency updates · 0 security fixes · Validation passed**\n\n"
        "## Platform security\n\nNo platform upgrade is proposed.\n\n"
        f"## Package security\n\n{package_report}\n\n"
        + AUDIT["format_validation"]("Passed.", "Passed.")
        + AUDIT["format_change_report"](changes, "")
        + blocked
        + f"<details>\n<summary>Full before/after {manager} audit</summary>\n\n"
        + AUDIT["format_audit"](data, lock)
        + "\n\n</details>\n\n<details>\n"
        "<summary>Run configuration and audit evidence</summary>\n\n"
        "Fingerprints.\n\n</details>\n"
    )
    return text, package_report


def fit(text, data, package_report, *, before=None, added=0):
    return REPORT["fit"](
        text,
        before=before or data,
        after=data,
        package_report=package_report,
        artifact="node-security-report",
        published_length=lambda body: len(body) + added,
    )


def test_report_that_fits_is_unchanged():
    data = audit({"child": finding("child", "high")})
    text, package_report = report(data)
    assert fit(text, data, package_report) == text


def test_limit_counts_what_publication_adds():
    data = audit({"child": finding("child", "high")})
    text, package_report = report(data)
    assert fit(text, data, package_report, added=LIMIT - len(text)) == text
    shortened = fit(text, data, package_report, added=LIMIT - len(text) + 1)
    assert "**Shortened report.**" in shortened


@pytest.mark.parametrize("manager", ["pnpm", "npm"])
def test_economy_report_keeps_every_package_and_advisory_link(manager):
    findings = {
        "critical-child": finding(
            "critical-child", "critical", count=40, title="t" * 900
        ),
        "low-child": finding("low-child", "low", count=40, title="t" * 900),
    }
    if manager == "npm":
        findings["parent"] = {
            "severity": "high",
            "range": "<2",
            "fixAvailable": False,
            "via": ["critical-child"],
        }
    data = audit(findings, manager)
    text, package_report = report(data)
    assert len(text) > LIMIT

    short = fit(text, data, package_report)

    assert len(short) <= LIMIT
    pointer = ("see full audit details", "see the complete report")
    assert package_report.replace(*pointer) in short
    assert "t" * 900 not in short
    assert (
        f"Compact {manager} audit: {len(findings)} packages with remaining findings"
        in short
    )
    for item in findings.values():
        for via in item["via"]:
            if isinstance(via, dict):
                assert via["url"] in short
    if manager == "npm":
        assert "- `parent` (high) — through `critical-child`" in short
    assert short.index("- `critical-child`") < short.index("- `low-child`")
    # Publication reads the title from line one; repairs reuse adjacent sections.
    assert short.partition("\n")[0] == text.partition("\n")[0]
    assert (
        re.search(r"(?ms)^## Platform security\n.*?(?=^## )", short).group()
        + "## Package security\n"
        in short
    )
    assert "`node-security-report` artifact" in short
    assert "Left out: advisory titles, ranges and patch evidence." in short
    assert "see full audit details" not in short
    assert "Run configuration and audit evidence" in short


@pytest.mark.parametrize("html_table", [False, True])
def test_summary_keeps_urgent_packages_and_counts_the_rest(html_table):
    findings = {
        f"{level}-{index:03}": finding(f"{level}-{index:03}", level, count=3)
        for level, number in (("moderate", 700), ("high", 60), ("critical", 5))
        for index in range(number)
    }
    data = audit(findings)
    choices = (
        [{"name": "high-000", "from": "1.0.0", "to": "1.0.1"}] if html_table else None
    )
    package_report = AUDIT["format_audit_summary"](
        data, data, "pnpm", repair_options=choices
    )
    assert ("<table>" in package_report) == html_table
    text, package_report = report(data, package_report=package_report)

    short = fit(text, data, package_report)

    # Almost all available space is used, but never more.
    assert LIMIT - 1000 < len(short) <= LIMIT
    shown = set(
        re.findall(
            r"^<tr><td><code>([^<]+)</code>" if html_table else r"^\| `([^`]+)`",
            short,
            re.M,
        )
    )
    omitted = findings.keys() - shown
    assert {name for name in findings if not name.startswith("moderate")} <= shown
    assert omitted
    assert (
        f"**{len(omitted)} more packages are not shown** ({len(omitted)} moderate)."
        in short
    )
    assert short.count("</table>") == int(html_table)
    assert "Pin repair assessment" not in short


def test_kept_rows_are_ordered_by_new_findings_fixes_then_severity():
    header = (
        "headline\n\n| Package | Update | Severity | Advisories | Action | Evidence |\n"
        "| --- | --- | --- | --- | --- | --- |\n"
    )
    rows = (
        [
            f"| `low-{index}` | `1` | Low | 1 pending | 🟡 Needs review. {'x' * 200} | link |"
            for index in range(20)
        ]
        + ["| `critical` | `1` | Critical | 1 pending | 🔴 Blocked. | link |"]
        + [
            "| `fixed` | `1` → `2` | Low | 1 fixed | ✅ Fix proposed. Resolved. | link |"
        ]
        + ["| `new` | `1` | Low | 1 pending | 🔴 New findings. | link |"]
    )
    table = REPORT["shorten_table"](
        header + "\n".join(rows), lambda text: len(text) <= 900
    )
    assert re.findall(r"^\| `([^`]+)`", table, re.M)[:3] == ["new", "fixed", "critical"]
    omitted = 20 - table.count("| `low-")
    assert f"**{omitted} more packages are not shown** ({omitted} low)." in table


def test_change_list_is_left_out_before_any_package():
    findings = {
        f"critical-{index}": finding(f"critical-{index}", "critical")
        for index in range(60)
    }
    data = audit(findings)
    text, package_report = report(data, changes="- package: `1` → `2`\n" * 2700)
    short = fit(text, data, package_report)
    assert len(short) <= LIMIT
    assert all(f"| `{name}` |" in short for name in findings)
    assert "more packages" not in short and "ordered by" not in short
    assert "All dependency changes" not in short
    assert "Left out: the full audit, the dependency version list." in short
    assert "Run configuration and audit evidence" in short


@pytest.mark.parametrize("remaining", [0, 1])
def test_economy_report_links_advisories_that_are_no_longer_reported(remaining):
    before = audit(
        {
            f"fixed-{index}": finding(
                f"fixed-{index}", "high", count=9, title="t" * 400
            )
            for index in range(30)
        }
        | {"kept": finding("kept", "low", count=2)}
    )
    after = audit({"kept": finding("kept", "low")} if remaining else {})
    text, package_report = report(after)
    text = text.replace(
        "</details>\n\n<details>\n<summary>Run",
        "x" * LIMIT + "</details>\n\n<details>\n<summary>Run",
    )
    short = fit(text, after, package_report, before=before)
    assert len(short) <= LIMIT
    for item in before["vulnerabilities"].values():
        for via in item["via"]:
            assert short.count(f"({via['url']})") >= 1
    assert "**Advisories no longer reported**" in short
    assert ("**Remaining findings**" in short) == bool(remaining)
    # The remaining package must not look as if its own severity was cleared.
    assert "- `kept` — low: " in short


@pytest.mark.parametrize("manager", ["pnpm", "npm"])
def test_shared_advisory_follows_each_managers_finding_identity(manager):
    shared = finding("shared", "high")
    before = audit({"lodash": shared, "lodash-es": shared}, manager)
    after = audit({"lodash-es": shared}, manager)
    gone = REPORT["no_longer_reported"](
        before["vulnerabilities"], after["vulnerabilities"], manager
    )
    assert set(gone) == ({"lodash"} if manager == "npm" else set())


@pytest.mark.parametrize("manager", ["pnpm", "npm"])
def test_partial_fix_of_a_shared_advisory_follows_the_manager(manager):
    partly = finding("partly", "high", count=2)
    shared, kept = partly["via"]
    other = {**finding("other", "high"), "via": [shared]}
    gone = REPORT["no_longer_reported"](
        {"partly": partly, "other": other},
        {"partly": {**partly, "via": [kept]}, "other": other},
        manager,
    )
    assert {name: item["via"] for name, item in gone.items()} == (
        {"partly": [shared]} if manager == "npm" else {}
    )


def test_partly_fixed_package_is_kept_before_unrelated_critical_findings():
    before = audit(
        {
            f"critical-{index:03}": finding(f"critical-{index:03}", "critical")
            for index in range(700)
        }
        | {"partial": finding("partial", "moderate", count=3)}
    )
    after = audit(
        before["vulnerabilities"] | {"partial": finding("partial", "moderate")}
    )
    fixed = {via["url"] for via in before["vulnerabilities"]["partial"]["via"][1:]}
    package_report = AUDIT["format_audit_summary"](
        before, after, "pnpm", fixed_ids=fixed
    )
    text, _ = report(after, package_report=package_report)
    short = fit(text, after, package_report, before=before)
    assert re.findall(r"^\| `([^`]+)`", short, re.M)[0] == "partial"
    assert "2 fixed · 1 pending" in short


def test_routine_report_keeps_the_most_severe_blocked_packages():
    findings = {
        f"{level}-{index:03}": finding(f"{level}-{index:03}", level)
        for level, number in (("low", 900), ("critical", 5))
        for index in range(number)
    }
    data = audit(findings)
    sentence = f"{len(findings)} advisories are blocked, unchanged by this PR."
    rows = "\n".join(
        f"| `{name}` | 1 {item['severity']} | {'Parent constraint. ' * 6}|"
        for name, item in findings.items()
    )
    text, _ = report(
        data,
        package_report=sentence,
        blocked=(
            "<details>\n<summary>Blocked findings and constraints</summary>\n\n"
            "| Package | Blocked advisories | Reason |\n| --- | --- | --- |\n"
            f"{rows}\n\n</details>\n\n"
        ),
    )
    # The sentence also appears under the existing-findings heading.
    text = text.replace("## Validation", f"{sentence}\n\n## Validation")
    short = fit(text, data, sentence)
    assert LIMIT - 1000 < len(short) <= LIMIT
    shown = re.findall(r"^\| `([^`]+)`", short, re.M)
    assert shown[:5] == [f"critical-{index:03}" for index in range(5)]
    omitted = len(findings) - len(shown)
    assert f"**{omitted} more packages are not shown** ({omitted} low)." in short
    assert short.count("<details>") == short.count("</details>")


def test_unbounded_visible_text_stays_oversized_for_the_publisher_guard():
    data = audit({"child": finding("child", "high")})
    text, package_report = report(data)
    text = text.replace("No platform upgrade is proposed.", "x" * LIMIT)
    assert len(fit(text, data, package_report)) > LIMIT


def test_ambiguous_sections_are_refused():
    data = audit({"child": finding("child", "high")})
    text, package_report = report(data)
    opening = "<details>\n<summary>All dependency changes</summary>\n"
    with pytest.raises(ValueError, match="Ambiguous report section"):
        fit(text + opening + "x" * LIMIT, data, package_report)


def test_before_section_lists_only_changed_findings():
    before = audit({name: finding(name, "high") for name in ("same", "patched")})
    after = audit({name: finding(name, "high") for name in ("same", "patched")})
    lock = {"packages": {}, "snapshots": {}}
    after["vulnerabilities"]["patched"]["via"][0]["fixStatus"] = (
        "Published patch: `patched@1.9.0`."
    )
    original = AUDIT["format_changed_before"](before, after, lock, lock)
    assert original.startswith("info: 0, low: 0, moderate: 0, high: 2, critical: 0\n")
    assert "1 affected package entry is unchanged and listed above." in original
    assert "patched@2.0.0" in original
    assert "**same**" not in original


def test_before_section_reports_a_clean_original_audit():
    lock = {"packages": {}, "snapshots": {}}
    after = audit({"child": finding("child", "high")})
    original = AUDIT["format_changed_before"](audit({}), after, lock, lock)
    assert original.endswith("No known vulnerabilities reported by pnpm.")


@pytest.mark.parametrize("unavailable", ["before", "after"])
def test_before_section_keeps_all_evidence_when_an_audit_is_unavailable(unavailable):
    lock = {"packages": {}, "snapshots": {}}
    data = audit({"child": finding("child", "high")})
    before = "Audit unavailable." if unavailable == "before" else data
    after = "Audit unavailable." if unavailable == "after" else data
    assert AUDIT["format_changed_before"](before, after, lock, lock) == AUDIT[
        "format_audit"
    ](before, lock)
