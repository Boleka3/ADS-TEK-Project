"""The three report tiers (BUILD-SPEC §6.1 `core/reporting`, §24 P3).

The tiers follow the pentest capability's existing convention, read off `reporting.py` rather than
invented, so the two merge at Combine instead of colliding:

- **engineer** — full technical detail and the evidence behind every claim.
- **summary** — the concise executive view, with counts.
- **remediation** — prioritised actions: *fix now / fix next / fix later*.

Generic and capability-agnostic (§6.1): this module knows about sections, citations and coverage
gaps. It knows nothing about alerts, cases or vulnerabilities — the SOC supplies those, and the
pentest capability will supply its own.

Two rules every report obeys, enforced here rather than left to whoever writes the content:

- **A report states what it does not cover.** :meth:`Report.render` refuses to produce a report
  with no ``Not covered`` section. Every honest finding in this project came from noticing a gap,
  and a report that lists only what was found reads as though nothing else exists.
- **An empty result is never "clean".** :func:`check_language` scans the rendered text for the
  words that turn an absence into an all-clear, and the renderer refuses on a match. It is the
  same guard as the hunt library's, applied where it finally reaches a human.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable, Sequence

from security_agent.core.scoring import SEVERITIES, is_known

#: The three tiers, in the order the pentest code names them.
TIERS = ("engineer", "summary", "remediation")

#: Remediation buckets, matching `reporting.py`'s "Fix now / Fix next / Fix later".
FIX_BUCKETS = (
    ("fix_now", "Fix now — Critical & High", "These are the ones worth interrupting work for."),
    ("fix_next", "Fix next — Medium", "Schedule these; they are real but not urgent."),
    (
        "fix_later",
        "Fix later — Low & Informational",
        "Hardening and hygiene; batch these once the higher tiers are closed.",
    ),
)

#: Derived from `core.scoring.SEVERITIES` rather than written out again: this was the THIRD place
#: the severity ladder was spelled out, and the other two had already drifted into duplicates of
#: each other. The buckets follow the ladder's order -- the two worst interrupt work, the middle is
#: scheduled, the rest is batched -- so a new severity added to `SEVERITIES` lands somewhere
#: deliberate instead of silently defaulting.
SEVERITY_TO_BUCKET = {
    name: ("fix_now" if index <= 1 else "fix_next" if index == 2 else "fix_later")
    for index, name in enumerate(SEVERITIES)
}

#: Words that turn "we found nothing" into "there is nothing", which is the lie a report is most
#: likely to tell. Checked against the rendered text, not against the author's intent.
#: ONE list, used by the reports AND the Ask panel AND their measurements. There were briefly two
#: regexes for this rule -- the panel's guard omitted "benign", which its own measurement caught --
#: and two patterns for one rule will always drift apart. Anything that needs this check imports
#: `check_language`.
#: ONE ADVERB USED TO DEFEAT THIS WHOLE LIST. Found 2026-12-05, while reading the first batch of
#: general-knowledge answers (§18 amendment 2): "is definitely safe", "the host is probably safe",
#: "this is completely clean", "it appears entirely benign", "traffic was mostly normal", "the
#: address is now secure", "it is still safe" -- every one of them passed, because the pattern
#: required the judgement word to sit immediately after the verb. Eight of nine phrasings a model
#: would naturally write were invisible to it, and this is the guard the Ask panel's integrity bar
#: and every report's language check both rest on.
#:
#: So the gap is closed generically rather than by listing the adverbs that happened to come up:
#: `\w+ly` covers definitely, probably, completely, entirely, mostly, largely, perfectly,
#: apparently, clearly, and the rest of a class that has no end, and the handful of non-`-ly`
#: hedges are named. Negation is deliberately NOT in the list: "is not safe" is not a safety claim,
#: and neither is "is probably not safe", because `not` is not a hedge and stops the match.
_HEDGE = r"(?:\s+(?:\w+ly|still|now|quite|very|totally|all|pretty|indeed|already|again))*"

_FORBIDDEN_LANGUAGE = (
    (re.compile(
        rf"\b(?:is|are|was|were|looks?|seems?|appears?){_HEDGE}\s+(?:to\s+be\s+)?"
        r"(?:secure|safe|clean|benign|harmless|legitimate|normal|fine)\b"
        # ...but NOT when the safety word is one side of an uncertainty: "benign OR malicious",
        # "safe vs compromised", "legitimate or crafted". A disjunction with a threat word is the
        # opposite of an all-clear -- it is exactly what the Judge says when it hands a case to a
        # person ("is benign or malicious", "whether the request was legitimate or crafted"), and
        # flagging it refused whole engineer reports (cases 18/21 on "benign or malicious", case 5
        # on "legitimate or crafted", 2026-12-10). A bare "is benign." has no such disjunct and
        # still matches. The threat word is still REQUIRED after the disjunction, so "safe or
        # secure" (two safety words) is not let through -- it is still a safety claim.
        r"(?!\s+(?:or|vs\.?|versus)\s+(?:an?\s+)?"
        r"(?:malicious|suspicious|hostile|anomalous|compromised|attacks?|threats?|intrusions?"
        r"|crafted|forged|spoofed|fabricated|malformed))\b",
        re.I),
     "calls something safe/secure/clean/benign"),
    # The adjective slot here is a SHORT LIST and not `\w+`, because "no record of threats" and
    # "no evidence of an attack" are the honest phrasings this whole module exists to encourage.
    # A generic one-word gap would have flagged them: "record of" is two words, "sign of" is two,
    # and flagging a correct statement of absence as a safety claim would make the guard useless
    # in the exact case it is meant to permit.
    (re.compile(r"\bno\s+(?:\w+ly\s+|known\s+|real\s+|actual\s+|active\s+|further\s+|other\s+"
                r"|current\s+|remaining\s+)?"
                r"(?:threats?|attacks?|compromise|malicious|evidence\s+of\s+(?:any\s+)?"
                r"(?:threat|attack|compromise))\b", re.I),
     "claims there were no threats/attacks/compromise"),
    (re.compile(r"\ball\s+clear\b|\ball\s+(?:is|looks|seems|appears)\s+clear\b", re.I),
     "says all clear"),
    (re.compile(r"\bnothing\s+(?:\w+ly\s+)?(?:malicious|suspicious|untoward)\b", re.I),
     "says nothing malicious"),
    (re.compile(r"\b(?:fully|completely)\s+(?:protected|covered|secure)\b", re.I),
     "claims complete coverage"),
    (re.compile(r"\bnot\s+(?:\w+ly\s+)?(?:been\s+)?(?:compromised|breached|attacked)\b", re.I),
     "claims nothing was compromised"),
)


class ReportRefused(ValueError):
    """A report that would mislead. The message says how."""


def check_language(text: str) -> list[str]:
    """Every forbidden phrasing in the text, with what it does."""
    problems = []
    for pattern, what in _FORBIDDEN_LANGUAGE:
        for match in pattern.finditer(text):
            problems.append(f"{what}: {match.group(0)!r}")
    return problems


@dataclass(frozen=True)
class Citation:
    """What a claim rests on. A claim without one does not go in a report."""

    kind: str
    ref: str

    def render(self) -> str:
        return f"{self.kind}-{self.ref}" if not str(self.ref).startswith(self.kind) else str(self.ref)


@dataclass
class Claim:
    """One statement, and the evidence for it."""

    text: str
    citations: tuple[Citation, ...] = ()
    #: True when the claim is about an ABSENCE. Rendered with the caveat attached, always.
    is_absence: bool = False

    def render(self) -> str:
        line = self.text.rstrip(".")
        if self.citations:
            line += " [" + ", ".join(c.render() for c in self.citations) + "]"
        if self.is_absence:
            line += (
                ". This is a statement about what was logged and searched, not about what "
                "happened"
            )
        return line + "."


@dataclass
class Section:
    title: str
    claims: list[Claim] = field(default_factory=list)
    #: Free text that is not a claim: context, a table, a command to reproduce.
    body: list[str] = field(default_factory=list)

    def render(self) -> list[str]:
        out = [f"## {self.title}", ""]
        out.extend(self.body)
        if self.body and self.claims:
            out.append("")
        for claim in self.claims:
            out.append(f"- {claim.render()}")
        out.append("")
        return out


@dataclass
class Report:
    """One report, in one tier."""

    tier: str
    title: str
    generated_at: str
    scope: str
    sections: list[Section] = field(default_factory=list)
    #: What this report does NOT cover. Required: `render` refuses without it.
    not_covered: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.tier not in TIERS:
            raise ReportRefused(f"unknown tier {self.tier!r}; expected one of {TIERS}")

    @property
    def uncited_claims(self) -> list[Claim]:
        """Claims with no citation and which are not explicitly about an absence."""
        return [
            claim
            for section in self.sections
            for claim in section.claims
            if not claim.citations and not claim.is_absence
        ]

    def render(self, *, allow_uncited: bool = False) -> str:
        if not self.not_covered:
            raise ReportRefused(
                "a report must say what it does NOT cover. Every honest finding in this project "
                "came from noticing a gap, and a report listing only what was found reads as "
                "though nothing else exists."
            )
        if not allow_uncited and self.uncited_claims:
            raise ReportRefused(
                "these claims cite nothing and are not marked as statements about an absence: "
                + "; ".join(c.text[:60] for c in self.uncited_claims[:3])
            )

        lines = [
            f"# {self.title}",
            "",
            f"**Tier:** {self.tier} · **Generated:** {self.generated_at} · "
            f"**Scope:** {self.scope}",
            "",
        ]
        for section in self.sections:
            lines.extend(section.render())

        lines.extend(["## Not covered", ""])
        lines.extend(f"- {item}" for item in self.not_covered)
        lines.extend(
            [
                "",
                "---",
                "",
                "*Recommend-only: nothing in this report was carried out by the agent. "
                "Every action is a proposal for a person.*",
            ]
        )

        text = "\n".join(lines)
        problems = check_language(text)
        if problems:
            raise ReportRefused(
                "the report says an absence means safety, which no log search can support: "
                + "; ".join(problems[:3])
            )
        return text


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def severity_table(counts: dict[str, int]) -> list[str]:
    """A plain severity table. No graph: a report read in a terminal needs none."""
    if not counts:
        return ["No alerts in this window. That is a count, not a conclusion.", ""]
    rows = ["| severity | count |", "| --- | --- |"]
    for name in SEVERITIES:
        if counts.get(name):
            rows.append(f"| {name} | {counts[name]} |")
    for name, value in sorted(counts.items()):
        if name not in SEVERITIES and value:
            rows.append(f"| {name} | {value} |")
    rows.append("")
    return rows


def bucket_by_severity(items: Iterable[tuple[str, str]]) -> dict[str, list[str]]:
    """(severity, text) pairs into the three fix buckets.

    An unrecognised severity goes to **fix_now**, not fix_later, matching
    `core.scoring.rank`, which ranks an unknown name with Critical. The two disagreed: `rank` had
    been changed to treat an unclassified severity as serious and this still defaulted it to the
    bottom of the report, so the same finding was urgent when sorted and batched when bucketed.
    An unrecognised severity is one nobody has classified, and the safe reading is the same in
    both places.
    """
    buckets: dict[str, list[str]] = {key: [] for key, _t, _w in FIX_BUCKETS}
    for severity, text in items:
        bucket = SEVERITY_TO_BUCKET.get(severity) or ("fix_now" if not is_known(severity)
                                                      else "fix_later")
        buckets[bucket].append(text)
    return buckets


def remediation_sections(buckets: dict[str, list[str]]) -> list[Section]:
    """The fix-now / fix-next / fix-later sections, including the empty ones.

    An empty bucket is printed as "Nothing in this tier", exactly as the pentest code does it. A
    bucket silently omitted would read as though it had been considered and found clear.
    """
    sections = []
    for key, title, why in FIX_BUCKETS:
        items = buckets.get(key) or []
        body = [why, ""]
        if items:
            body.extend(f"{n}. {item}" for n, item in enumerate(items, 1))
        else:
            body.append("Nothing in this tier.")
        sections.append(Section(title=title, body=body))
    return sections
