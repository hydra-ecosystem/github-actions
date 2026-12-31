"""Fit a proposal's PR description within GitHub's body limit.

The sealed audit artifact always keeps the complete report. Only the published
copy is shortened, and it states what was left out.
"""

import re

LIMIT = 65536
SEVERITIES = ("critical", "high", "moderate", "low", "info")
FULL_AUDIT = "Full before/after {manager} audit"
CONFIGURATION = "Run configuration and audit evidence"
# These collapsed sections are adjacent and rendered in this order.
SECTIONS = (
    "All dependency changes",
    "Blocked findings and constraints",
    "Additional dependency change details",
    FULL_AUDIT,
    CONFIGURATION,
)
ROW = re.compile(r"<tr><td><code>|\| `")
ASSESSMENT = '<tr><td colspan="6">'


def split_sections(text, manager):
    """Return the visible report and its collapsed sections in order."""
    starts = []
    for title in SECTIONS:
        title = title.format(manager=manager)
        opening = f"<details>\n<summary>{title}</summary>\n"
        if text.count(opening) > 1:
            raise ValueError("Ambiguous report section; refusing to shorten it")
        if (start := text.find(opening)) >= 0:
            starts.append((start, title))
    if starts != sorted(starts):
        raise ValueError("Unexpected report section order; refusing to shorten it")
    if not starts:
        return text, {}
    ends = [start for start, _ in starts[1:]] + [len(text)]
    return text[: starts[0][0]], {
        title: text[start:end] for (start, title), end in zip(starts, ends)
    }


def counted(number, singular, plural):
    return f"{number} {singular if number == 1 else plural}"


def by_severity(values):
    values = [value if value in SEVERITIES else "unknown" for value in values]
    return ", ".join(
        f"{values.count(level)} {level}"
        for level in (*SEVERITIES, "unknown")
        if level in values
    )


def severity_rank(value):
    return SEVERITIES.index(value) if value in SEVERITIES else len(SEVERITIES)


def compact_findings(audit):
    """List each affected package once, with links instead of advisory prose."""
    lines = []
    for name, finding in sorted(
        audit["vulnerabilities"].items(),
        key=lambda item: (severity_rank(item[1]["severity"]), item[0]),
    ):
        links: dict = {}
        parents = []
        for via in finding.get("via", []):
            if isinstance(via, dict):
                link = f"[{via['url'].rstrip('/').rsplit('/', 1)[-1]}]({via['url']})"
                links.setdefault(via["severity"], {})[link] = None
            else:
                parents.append(f"`{via}`")
        evidence = [
            f"{level}: {', '.join(links[level])}"
            for level in sorted(links, key=severity_rank)
        ]
        if parents:
            evidence.append("through " + ", ".join(dict.fromkeys(parents)))
        lines.append(
            f"- `{name}` ({finding['severity']})"
            + (f" — {'; '.join(evidence)}" if evidence else "")
        )
    return "\n".join(lines)


def notice(text, message):
    """Keep the outcome line first; publication derives the PR title from it."""
    heading, _, tail = text.partition("\n")
    return f"{heading}\n\n> **Shortened report.** {message}\n\n{tail.lstrip(chr(10))}"


def row_priority(row):
    """Put this PR's new findings and fixes first, then unresolved severity."""
    columns = re.split(r"</td><td>| \| ", row)
    change = 0 if "🔴 New findings." in row else 1 if "✅ Fix proposed." in row else 2
    return change, severity_rank(columns[2].lower())


def shorten_table(package_report, fits):
    """Keep the most urgent rows that fit and count every omitted package."""
    lines = package_report.split("\n")
    rows = [index for index, line in enumerate(lines) if ROW.match(line)]
    dropped = {index for index, line in enumerate(lines) if line.startswith(ASSESSMENT)}

    def render(kept):
        omitted = [index for index in rows if index not in kept]
        text = "\n".join(
            line
            for index, line in enumerate(lines)
            if index not in dropped and index not in omitted
        ).rstrip()
        if omitted:
            levels = by_severity(
                re.split(r"</td><td>| \| ", lines[index])[2].lower()
                for index in omitted
            )
            text += (
                f"\n\n**{counted(len(omitted), 'more package is', 'more packages are')} "
                f"not shown** ({levels})."
            )
        return text

    if fits(render(set(rows))):
        return render(set(rows))
    order = sorted(rows, key=lambda index: (row_priority(lines[index]), index))
    low, high = 0, len(order) - 1
    while low < high:
        middle = (low + high + 1) // 2
        if fits(render(set(order[:middle]))):
            low = middle
        else:
            high = middle - 1
    return render(set(order[:low]))


def fit(text, *, audit, package_report, artifact, published_length):
    """Return the most detailed description that fits after publication adds to it."""

    def fits(candidate):
        return published_length(candidate) <= LIMIT

    if fits(text) or not isinstance(audit, dict):
        return text
    manager = audit.get("package_manager", "npm")
    source = (
        f"The complete report is in this workflow run's summary and its "
        f"`{artifact}` artifact."
    )
    visible, sections = split_sections(text, manager)
    full_audit = FULL_AUDIT.format(manager=manager)
    if full_audit not in sections:
        return text

    findings = audit.get("vulnerabilities", {})
    sections[full_audit] = (
        f"<details>\n<summary>Remaining {manager} findings: "
        f"{counted(len(findings), 'package', 'packages')}</summary>\n\n"
        f"{compact_findings(audit)}\n\n</details>\n\n"
    )
    economy = notice(
        visible + "".join(sections.values()),
        f"Advisory titles, ranges and patch evidence are left out. {source}",
    )
    if fits(economy):
        return economy

    message = (
        "The full report is too long for a PR description. "
        f"The most urgent packages are shown first. {source}"
    )
    for keep in (("All dependency changes", CONFIGURATION), (CONFIGURATION,), ()):
        tail = "".join(sections[title] for title in keep if title in sections)
        if visible.count(package_report) != 1 or not ROW.search(package_report):
            candidate = notice(visible + tail, message)
        else:
            before, after = visible.split(package_report)

            def summary(table):
                return notice(before + table + after + tail, message)

            candidate = summary(
                shorten_table(package_report, lambda table: fits(summary(table)))
            )
        if fits(candidate):
            return candidate
    # publish.sh still refuses a description that cannot be shortened safely.
    return candidate
