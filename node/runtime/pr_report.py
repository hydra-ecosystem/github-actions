"""Fit a proposal's PR description within GitHub's body limit.

The sealed audit artifact always keeps the complete report. Only the published
copy is shortened, and it states what was left out.
"""

import re

LIMIT = 65536
SEVERITIES = ("critical", "high", "moderate", "low", "info")
FULL_AUDIT = "Full before/after {manager} audit"
CONFIGURATION = "Run configuration and audit evidence"
CHANGES = "All dependency changes"
BLOCKED = "Blocked findings and constraints"
CHANGE_DETAILS = "Additional dependency change details"
# These collapsed sections are adjacent and rendered in this order.
SECTIONS = (CHANGES, BLOCKED, CHANGE_DETAILS, FULL_AUDIT, CONFIGURATION)
ROW = re.compile(r"<tr><td><code>|\| `")
CELL = re.compile(r"</td><td>| \| ")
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


def severity_rank(value):
    return SEVERITIES.index(value) if value in SEVERITIES else len(SEVERITIES)


def compact_findings(audit, *, severity=True):
    """List each package once, with links instead of advisory prose."""
    lines = []
    for name, finding in sorted(
        audit.items(),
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
            f"- `{name}`"
            + (f" ({finding['severity']})" if severity else "")
            + (f" — {'; '.join(evidence)}" if evidence else "")
        )
    return "\n".join(lines)


def advisory_urls(findings):
    return {
        via["url"]
        for finding in findings
        for via in finding.get("via", [])
        if isinstance(via, dict)
    }


def no_longer_reported(before, after, manager):
    """Keep original advisories that this audit no longer reports.

    npm results belong to a package. A pnpm advisory reported for another package
    is still open, as the security table explains.
    """
    current = {name: advisory_urls([finding]) for name, finding in after.items()}
    anywhere = advisory_urls(after.values())
    gone = {}
    for name, finding in before.items():
        remaining = current.get(name, set()) if manager == "npm" else anywhere
        via = [
            item
            for item in finding.get("via", [])
            if (
                item["url"] not in remaining
                if isinstance(item, dict)
                else name not in after
            )
        ]
        if via:
            gone[name] = {**finding, "via": via}
    return gone


def compact_audit(before, after, manager):
    before = before.get("vulnerabilities", {}) if isinstance(before, dict) else {}
    after = after.get("vulnerabilities", {})
    gone = no_longer_reported(before, after, manager)
    content = []
    if after:
        content.append(f"**Remaining findings**\n\n{compact_findings(after)}")
    if gone:
        # A listed package can still have other advisories, so omit its severity.
        content.append(
            "**Advisories no longer reported**\n\n"
            + compact_findings(gone, severity=False)
        )
    return (
        f"<details>\n<summary>Compact {manager} audit: "
        f"{counted(len(after), 'package', 'packages')} with remaining findings"
        "</summary>\n\n" + "\n\n".join(content) + "\n\n</details>\n\n"
    )


def notice(text, omitted, source, *, truncated=False):
    """Keep the outcome line first; publication derives the PR title from it."""
    heading, _, tail = text.partition("\n")
    message = f"**Shortened report.** Left out: {', '.join(omitted)}."
    if truncated:
        message += (
            " Packages are ordered by new findings, proposed fixes, then severity."
        )
    return f"{heading}\n\n> {message} {source}\n\n{tail.lstrip(chr(10))}"


def row_severity(row):
    """Read either the security table or the shorter blocked-findings table."""
    cells = CELL.split(row)
    text = (cells[2] if len(cells) == 6 else cells[1]).lower()
    return next((level for level in SEVERITIES if level in text), "unknown")


def row_priority(row):
    """Put this PR's new findings and fixes first, then unresolved severity."""
    cells = CELL.split(row)
    # A partly fixed package keeps the label of its remaining findings.
    fixed = len(cells) == 6 and re.match(r"[0-9]+ fixed\b", cells[3])
    change = 0 if "🔴 New findings." in row else 1 if fixed else 2
    return change, severity_rank(row_severity(row))


def shorten_table(table, fits):
    """Keep the most urgent rows that fit and count every omitted package."""
    lines = table.split("\n")
    rows = [line for line in lines if ROW.match(line)]
    ordered = sorted(rows, key=row_priority)
    first = lines.index(rows[0])
    last = max(index for index, line in enumerate(lines) if ROW.match(line))

    def render(number):
        omitted = ordered[number:]
        levels = [row_severity(row) for row in omitted]
        counts = ", ".join(
            f"{levels.count(level)} {level}"
            for level in (*SEVERITIES, "unknown")
            if level in levels
        )
        return (
            "\n".join([*lines[:first], *ordered[:number], *lines[last + 1 :]]).rstrip()
            + f"\n\n**{counted(len(omitted), 'more package is', 'more packages are')} "
            f"not shown** ({counts}).\n\n"
        )

    low, high = 0, len(rows) - 1
    while low < high:
        middle = (low + high + 1) // 2
        if fits(render(middle)):
            low = middle
        else:
            high = middle - 1
    return render(low)


def fit(text, *, before, after, package_report, artifact, published_length):
    """Return the most detailed description that fits after publication adds to it."""

    def fits(candidate):
        return published_length(candidate) <= LIMIT

    if fits(text) or not isinstance(after, dict):
        return text
    manager = after.get("package_manager", "npm")
    full_audit = FULL_AUDIT.format(manager=manager)
    visible, sections = split_sections(text, manager)
    if full_audit not in sections:
        return text
    source = (
        f"The complete report is in this workflow run's summary and its "
        f"`{artifact}` artifact."
    )
    # Rows point readers to a section that shortened copies no longer contain.
    pointer = ("see full audit details", "see the complete report")
    visible = visible.replace(*pointer)
    table = package_report.replace(*pointer)

    omitted = ["advisory titles, ranges and patch evidence"]
    sections[full_audit] = compact_audit(before, after, manager)
    candidate = notice(visible + "".join(sections.values()), omitted, source)
    if fits(candidate):
        return candidate

    # Everything below is repeated by the diff, the table or the complete report.
    omitted = ["the full audit"]
    del sections[full_audit]
    if sections.pop(CHANGE_DETAILS, None):
        omitted.append("additional change details")
    if ASSESSMENT in table and visible.count(table) == 1:
        plain = "\n".join(
            line for line in table.split("\n") if not line.startswith(ASSESSMENT)
        )
        visible, table = visible.replace(table, plain), plain
        omitted.append("pin repair assessments")
    for title, label in (
        (None, None),
        (CHANGES, "the dependency version list"),
        (CONFIGURATION, "run details"),
    ):
        if title in sections:
            del sections[title]
            omitted.append(label)
        candidate = notice(visible + "".join(sections.values()), omitted, source)
        if fits(candidate):
            return candidate

    # Routine upgrades keep their unchanged findings in the blocked section.
    body = visible + "".join(sections.values())
    if not ROW.search(table):
        table = sections.get(BLOCKED, "").removesuffix("\n\n</details>\n\n")
    if ROW.search(table) and body.count(table) == 1:
        start, end = body.split(table)

        def shortened(rows):
            return notice(
                start + rows + end.lstrip(chr(10)), omitted, source, truncated=True
            )

        omitted.append("less urgent packages")
        return shortened(shorten_table(table, lambda rows: fits(shortened(rows))))
    # publish.sh still refuses a description that cannot be shortened safely.
    return candidate
