"""Qwen3-driven autonomous pentest orchestrator for a local Juice Shop lab.

The agent uses a ReAct-style loop: Qwen selects a category, tool, and arguments
from a constrained list of prevalidated local actions; the wrapper executes the
tool; structured output is fed back into the next decision. All targets are
restricted to localhost in this project configuration.
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

try:
    ollama = importlib.import_module("ollama")
except ModuleNotFoundError as exc:
    if exc.name != "ollama":
        raise
    ollama = None

from memory import (
    make_finding_id, memory_counts, recall_similar, remember_observation,
    remember_verified_finding,
)
from reporting import aggregate_findings, extract_records, save_cvss_override, write_all_reports
from scoring import collect_cvss_vector, collect_dread_ratings, enrich_scoring
from tools_registry import (
    TOOL_CATEGORIES,
    TOOL_DESCRIPTIONS,
    TOOL_FUNCTIONS,
    ensure_local_url,
    is_valid_discovered_url,
    resolve_wordlist,
    tool_availability,
    validate_registry,
    validate_tool_arguments,
)

MODEL = "qwen3:8b"
DEFAULT_TARGET = "http://127.0.0.1:3000"
PROJECT_DIR = Path(__file__).resolve().parent
# All run artifacts (results JSON + the three reports) live in output/ so the
# project root stays limited to source. Override with PENTEST_AGENT_OUTPUT_DIR.
OUTPUT_DIR = Path(os.getenv("PENTEST_AGENT_OUTPUT_DIR", PROJECT_DIR / "output")).expanduser()
RESULTS_FILE = OUTPUT_DIR / "agent-results.json"

# This profile is intentionally limited to tools that make sense for a local
# Juice Shop URL. Domain/subdomain reconnaissance is registered, but disabled
# for loopback targets because localhost has no meaningful subdomain surface.
LOCAL_DISABLED_TOOLS = {"subfinder", "amass", "assetfinder"}
MAX_ACTION_OPTIONS = 50
MAX_CRAWLER_TARGETS_PER_TOOL = 5


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _chat_once(prompt: str) -> str:
    """Call the local model once, requesting strict JSON and no 'thinking' output.

    Qwen3 enables a chain-of-thought 'thinking' mode by default in Ollama. With
    format="json" that reasoning is either emitted before the JSON or consumes the
    whole response, so the model intermittently returns an empty or non-JSON body.
    We disable thinking explicitly and degrade gracefully for older Ollama clients
    that do not accept the `think`/`format`/`options` keyword arguments.
    """
    if ollama is None:
        raise RuntimeError("Ollama Python package missing. Run: python -m pip install ollama")
    messages = [{"role": "user", "content": prompt}]
    # Try the fully-constrained call first, then drop unsupported kwargs one tier
    # at a time rather than silently falling back to an unconstrained request.
    attempts = (
        {"format": "json", "think": False, "options": {"temperature": 0}},
        {"format": "json", "options": {"temperature": 0}},
        {"format": "json"},
        {},
    )
    last_error: Exception | None = None
    for kwargs in attempts:
        try:
            response = ollama.chat(model=MODEL, messages=messages, **kwargs)
            return response.get("message", {}).get("content", "") or ""
        except TypeError as exc:
            last_error = exc
            continue
    raise RuntimeError(f"Ollama client rejected all call signatures: {last_error}")


def _chat_json(prompt: str) -> dict[str, Any]:
    raw = _chat_once(prompt)
    # Strip any <think>...</think> block a thinking-enabled model may still emit.
    raw = re.sub(r"<think>.*?</think>", "", raw, flags=re.DOTALL).strip()
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", raw, flags=re.DOTALL)
        if not match:
            raise ValueError(f"Qwen did not return JSON: {raw[:500]!r}")
        parsed = json.loads(match.group(0))
    if not isinstance(parsed, dict):
        raise ValueError("Qwen response must be a JSON object.")
    return parsed


def _extract_query_params(url: str) -> list[str]:
    parsed = urlsplit(url)
    # Only server-side query parameters are eligible for SQLi/command-injection
    # tools. Query text inside an SPA fragment is not sent in the HTTP request.
    return sorted(parse_qs(parsed.query, keep_blank_values=True))


def _same_local_origin(url: str, target: str) -> bool:
    return is_valid_discovered_url(url, target)


def _scan_urls(target: str, discovered_urls: list[str]) -> list[str]:
    """Keep only clean same-origin application routes; ignore static assets."""
    candidates = [target]
    for url in discovered_urls:
        if not _same_local_origin(url, target):
            continue
        path = urlsplit(url).path.lower()
        if path.endswith((".js", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2", ".ico")):
            continue
        candidates.append(url)
    return list(dict.fromkeys(candidates))[:30]


def _proportional_action_cap(
    grouped_options: dict[str, list[dict[str, Any]]], limit: int
) -> list[dict[str, Any]]:
    """Cap candidates with proportional per-category quotas, not dict-order greed."""
    groups = [(name, items) for name, items in grouped_options.items() if items]
    total = sum(len(items) for _, items in groups)
    if total <= limit:
        return [item for _, items in groups for item in items]
    if limit <= 0 or not groups:
        return []

    # Give every category one slot when possible, then distribute remaining slots
    # in proportion to each category's remaining candidate count (Hamilton method).
    quotas = {name: 0 for name, _ in groups}
    if limit >= len(groups):
        for name, _ in groups:
            quotas[name] = 1
    remaining_slots = limit - sum(quotas.values())
    capacities = {name: max(0, len(items) - quotas[name]) for name, items in groups}
    capacity_total = sum(capacities.values())
    if remaining_slots > 0 and capacity_total:
        fractional: list[tuple[float, str]] = []
        allocated = 0
        for name, _items in groups:
            exact = remaining_slots * capacities[name] / capacity_total
            whole = min(capacities[name], int(exact))
            quotas[name] += whole
            allocated += whole
            fractional.append((exact - whole, name))
        left = remaining_slots - allocated
        for _fraction, name in sorted(fractional, key=lambda item: (-item[0], item[1])):
            if left <= 0:
                break
            if quotas[name] < len(grouped_options[name]):
                quotas[name] += 1
                left -= 1

    # Round-robin category order prevents the front of the prompt from being
    # dominated by the first category even after quotas have been calculated.
    selected: list[dict[str, Any]] = []
    for index in range(max(quotas.values(), default=0)):
        for name, items in groups:
            if index < quotas[name]:
                selected.append(items[index])
                if len(selected) >= limit:
                    return selected
    return selected


def build_action_options(
    target: str,
    discovered_urls: list[str],
    availability: dict[str, tuple[bool, str]],
    used_actions: set[str],
) -> list[dict[str, Any]]:
    """Create a bounded, category-balanced list of exact candidate actions."""
    parsed_target = urlsplit(target)
    host = parsed_target.hostname or "127.0.0.1"
    scan_urls = _scan_urls(target, discovered_urls)
    parameterized_urls = [(url, _extract_query_params(url)) for url in scan_urls]
    parameterized_urls = [(url, params) for url, params in parameterized_urls if params]
    options_by_category: dict[str, list[dict[str, Any]]] = {}

    def add(category: str, tool: str, arguments: dict[str, Any]) -> None:
        available, _ = availability.get(tool, (False, "availability not checked"))
        if not available or tool in LOCAL_DISABLED_TOOLS:
            return
        action = {"category": category, "tool": tool, "arguments": arguments}
        key = json.dumps(action, sort_keys=True, separators=(",", ":"))
        if key not in used_actions:
            options_by_category.setdefault(category, []).append(action)

    for category, config in TOOL_CATEGORIES.items():
        for tool in config.get("tools", []):
            if tool in LOCAL_DISABLED_TOOLS:
                continue
            if tool == "naabu":
                add(category, tool, {"hosts": [host]})
            elif tool == "nmap":
                add(category, tool, {"host": host})
            elif tool in {"katana", "hakrawler"}:
                # Re-crawl a bounded set of newly discovered same-origin routes,
                # rather than spending the crawler's only action on the root.
                for candidate_url in scan_urls[:MAX_CRAWLER_TARGETS_PER_TOOL]:
                    add(category, tool, {"url": candidate_url})
            elif tool == "arjun":
                # Hunt for hidden parameters on discovered app routes so the
                # injection tools gain concrete inputs to test on an API/SPA target.
                # The bare target root is excluded: on a single-page app it is a
                # static shell (index.html) with no server-side query handling,
                # so arjun can never find a parameter there (confirmed: a live
                # run against root found 0 params in ~10s; the same run against
                # a real route like /rest/products/search found "q" in seconds).
                # Routes that look like API endpoints are tried first, since
                # they are the ones most likely to accept a hidden parameter.
                non_root_urls = [url for url in scan_urls if url != target]
                api_like = [url for url in non_root_urls if "/rest/" in url or "/api/" in url]
                other = [url for url in non_root_urls if url not in api_like]
                for candidate_url in (api_like + other)[:MAX_CRAWLER_TARGETS_PER_TOOL]:
                    add(category, tool, {"url": candidate_url})
            elif tool in {"ffuf", "gobuster"}:
                try:
                    wordlist = resolve_wordlist()
                except FileNotFoundError:
                    continue
                add(category, tool, {"url": target, "wordlist": wordlist})
            elif tool in {"nuclei", "nikto", "zap"}:
                for candidate_url in scan_urls[:3]:
                    add(category, tool, {"url": candidate_url})
            elif tool in {"sqlmap", "ghauri", "commix"}:
                for candidate_url, params in parameterized_urls[:4]:
                    for parameter in params[:3]:
                        add(category, tool, {"url": candidate_url, "param": parameter})
            elif tool in {"dalfox", "xsstrike"}:
                for candidate_url, _params in parameterized_urls[:4]:
                    add(category, tool, {"url": candidate_url})

    return _proportional_action_cap(options_by_category, MAX_ACTION_OPTIONS)


def _action_key(action: dict[str, Any]) -> str:
    """Identity is category/tool/arguments; rationale is descriptive only."""
    identity = {key: action.get(key) for key in ("category", "tool", "arguments")}
    return json.dumps(identity, sort_keys=True, separators=(",", ":"))


MAX_SELECTION_ATTEMPTS = 3


def choose_action(
    context: str, options: list[dict[str, Any]], max_attempts: int = MAX_SELECTION_ATTEMPTS
) -> dict[str, Any]:
    """Ask Qwen to choose one exact prevalidated tool/argument candidate.

    Qwen chooses both the tool and its argument combination from endpoint-derived
    candidates. It cannot invent URLs, parameters, filesystem paths, or shell flags.
    The rationale is a concise decision summary, not hidden chain-of-thought.

    A local model (qwen3:8b) occasionally returns empty JSON or an out-of-list
    action, so we re-prompt a few times before surfacing the failure to the loop.
    """
    if not options:
        raise ValueError("No installed, in-scope tools have usable arguments for the current target/context.")
    last_error: Exception | None = None
    for attempt in range(1, max_attempts + 1):
        try:
            return _choose_action_once(context, options)
        except (ValueError, json.JSONDecodeError) as exc:
            last_error = exc
            if attempt < max_attempts:
                print(f"  -> Model returned an unusable action (attempt {attempt}/{max_attempts}): {exc}. Re-prompting.")
    raise ValueError(f"Model failed to return a valid allowed action after {max_attempts} attempts: {last_error}")


def _choose_action_once(context: str, options: list[dict[str, Any]]) -> dict[str, Any]:
    if not options:
        raise ValueError("No installed, in-scope tools have usable arguments for the current target/context.")
    category_descriptions = {
        name: config.get("description", "")
        for name, config in TOOL_CATEGORIES.items()
    }
    prompt = f"""You are the decision-making component of an authorized local OWASP Juice Shop penetration-testing agent.

Choose the SINGLE most useful next action based on the current context. Select one exact candidate from the allowed list. Prefer actions that use newly discovered endpoints or investigate a concrete observation. Avoid repeating equivalent coverage. Never invent tools, URLs, parameters, wordlists, arguments, or commands.

Category descriptions:
{json.dumps(category_descriptions, ensure_ascii=False)}

Tool descriptions:
{json.dumps(TOOL_DESCRIPTIONS, ensure_ascii=False)}

Current context (including relevant historical memory):
{context[-12000:]}

Allowed actions (each contains an exact category, tool, and argument object):
{json.dumps(options, ensure_ascii=False)}

Return strict JSON only, with this shape:
{{"category":"<allowed category>","tool":"<allowed tool>","arguments":{{}},"rationale":"<brief decision summary, maximum 300 characters>"}}
Copy category, tool, and arguments exactly from one allowed action. The rationale must briefly explain the test objective, not expose private chain-of-thought."""
    selected = _chat_json(prompt)
    category = selected.get("category")
    tool = selected.get("tool")
    arguments = selected.get("arguments")
    rationale = selected.get("rationale", "No decision summary supplied.")
    if not isinstance(category, str) or not isinstance(tool, str) or not isinstance(arguments, dict):
        raise ValueError(f"Qwen returned an invalid action object: {selected!r}")
    canonical = {"category": category, "tool": tool, "arguments": arguments}
    key = _action_key(canonical)
    allowed = {_action_key(option): option for option in options}
    if key not in allowed:
        raise ValueError("Qwen selected an action or arguments outside the allowed list. Refusing to execute it.")
    selected_action = dict(allowed[key])
    selected_action["rationale"] = str(rationale)[:300]
    return selected_action


def _result_items(result: Any) -> list[dict[str, Any]]:
    if isinstance(result, list):
        return [item for item in result if isinstance(item, dict)]
    if isinstance(result, dict):
        return [result]
    return []


def _finding_description(finding: dict[str, Any]) -> str:
    return " | ".join(str(finding.get(key) or "") for key in ("name", "url", "parameter", "root_cause", "evidence"))


def _memory_matches(
    description: str, exclude_ids: set[str] | None = None, n_results: int = 4
) -> list[dict[str, Any]]:
    """Retrieve relevant matches from both observed and verified collections."""
    try:
        result = recall_similar(
            description, n_results=n_results, exclude_ids=exclude_ids or set()
        )
    except Exception as exc:
        print(f"  -> Memory lookup warning: {exc}")
        return []
    documents = (result.get("documents") or [[]])[0]
    metadatas = (result.get("metadatas") or [[]])[0]
    ids = (result.get("ids") or [[]])[0]
    distances = (result.get("distances") or [[]])[0]
    matches = []
    for index, document in enumerate(documents):
        metadata = metadatas[index] if index < len(metadatas) and metadatas[index] else {}
        matches.append({
            "id": ids[index] if index < len(ids) else None,
            "description": document,
            "metadata": metadata,
            "distance": distances[index] if index < len(distances) else None,
            "memory_type": metadata.get("memory_type", "unknown"),
        })
    return matches


def _format_memory_context(matches: list[dict[str, Any]]) -> str:
    """Format high-relevance memory records so Qwen can use them next iteration."""
    if not matches:
        return "No sufficiently similar historical findings were retrieved."
    lines = []
    for match in matches[:4]:
        metadata = match.get("metadata") or {}
        lines.append(
            "- "
            f"[{match.get('memory_type', metadata.get('memory_type', 'unknown'))}; "
            f"status={metadata.get('verification_status', 'unknown')}; "
            f"distance={match.get('distance')}] "
            f"{str(match.get('description') or '')[:500]}"
        )
    return "\n".join(lines)


def _store_observed_finding(finding: dict[str, Any], target: str) -> str | None:
    """Automatically persist every scanner finding as unverified evidence."""
    description = _finding_description(finding).strip(" |")
    if not description:
        return None
    finding_id = make_finding_id(
        target=target,
        tool=str(finding.get("tool") or "unknown"),
        description=str(finding.get("name") or description),
        url=finding.get("url"),
        parameter=finding.get("parameter"),
    )
    metadata = {
        "target": target,
        "tool": str(finding.get("tool") or "unknown"),
        "url": str(finding.get("url") or ""),
        "parameter": str(finding.get("parameter") or ""),
        "method": str(finding.get("method") or ""),
        "confidence": str(finding.get("confidence") or "Not supplied"),
        "vulnerability_name": str(finding.get("name") or "Unknown"),
        "cvss_score": finding.get("cvss_score"),
        "cvss_vector": finding.get("cvss_vector"),
        "root_cause": str(finding.get("root_cause") or ""),
        "remediation": str(finding.get("remediation") or ""),
        "reference": str(finding.get("reference") or ""),
        "recorded_at": utc_now(),
    }
    finding["finding_id"] = finding_id
    finding["observed_memory_id"] = finding_id
    remember_observation(
        finding_id=finding_id,
        description=description,
        severity=str(finding.get("severity") or "Unclassified"),
        metadata=metadata,
    )
    finding["verification_status"] = finding.get("verification_status") or "scanner_detected"
    finding["verified"] = False
    return finding_id


def _human_verify_and_store(
    finding: dict[str, Any], target: str, matches: list[dict[str, Any]] | None = None
) -> None:
    """Promote an observed item only after operator reproduction and review."""
    description = _finding_description(finding)
    matches = matches if matches is not None else _memory_matches(description)
    if matches:
        finding["similar_past_findings"] = matches
        print(f"  -> Memory: found {len(matches)} relevant historical finding(s).")

    print("\nPotential exploit-confirmation result:")
    print(f"  Tool: {finding.get('tool')}")
    print(f"  Finding: {finding.get('name')}")
    print(f"  Severity: {finding.get('severity')}")
    print(f"  URL: {finding.get('url')}")
    print(f"  Evidence: {str(finding.get('evidence') or '')[:1000]}")
    try:
        answer = input("Did you manually reproduce this finding against your local Juice Shop? [y/N]: ").strip().lower()
    except EOFError:
        answer = ""

    if answer not in {"y", "yes"}:
        finding["verification_status"] = "not_human_verified"
        finding["verified"] = False
        print("  -> Remains an observed finding; it was not promoted to verified memory.")
        return

    finding["verified"] = True
    finding["verification_status"] = "human_reproduced"
    ratings = collect_dread_ratings()
    if ratings is not None:
        finding["dread_ratings"] = ratings
        enrich_scoring(finding)
    finding_id = make_finding_id(
        target=target,
        tool=str(finding.get("tool") or "unknown"),
        description=str(finding.get("name") or description),
        url=finding.get("url"),
        parameter=finding.get("parameter"),
    )
    metadata = {
        "target": target,
        "tool": str(finding.get("tool") or "unknown"),
        "url": str(finding.get("url") or ""),
        "parameter": str(finding.get("parameter") or ""),
        "method": str(finding.get("method") or ""),
        "verification_status": "human_reproduced",
        "cvss_score": finding.get("cvss_score"),
        "dread_score": finding.get("dread_score"),
        "dread_ratings_json": json.dumps(ratings, sort_keys=True) if ratings else "",
    }
    finding["finding_id"] = finding_id
    finding["verified_memory_id"] = finding_id
    remember_verified_finding(
        finding_id=finding_id,
        description=description,
        severity=str(finding.get("severity") or "Unclassified"),
        metadata=metadata,
    )
    print("  -> Human-verified finding saved to verified ChromaDB memory.")


def _summarise_step(tool: str, result: Any, error: str | None) -> str:
    if error:
        return f"{tool} failed: {error}"
    items = _result_items(result)
    findings = [item for item in items if item.get("kind") == "finding"]
    observations = [item for item in items if item.get("kind") == "observation"]
    summary = [f"{tool} returned {len(items)} structured item(s), including {len(findings)} finding(s) and {len(observations)} observation(s)."]
    for finding in findings[:12]:
        summary.append(
            f"- {finding.get('severity')}: {finding.get('name')} at {finding.get('url')} "
            f"(confidence: {finding.get('confidence')}); "
            f"parameter: {finding.get('parameter')}; "
            f"evidence: {str(finding.get('evidence') or '')[:300]}"
        )
    for observation in observations[:10]:
        if observation.get("url"):
            summary.append(f"- discovered: {observation['url']}")
    return "\n".join(summary)


def save_reports(payload: dict[str, Any]) -> None:
    """Persist the results JSON and regenerate all three reports in output/."""
    payload["updated_at"] = utc_now()
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_FILE.write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    write_all_reports(payload, OUTPUT_DIR)


def promote_finding_from_report(finding_id: str) -> None:
    """Promote one report finding after an explicit interactive operator sign-off."""
    if not re.fullmatch(r"[a-fA-F0-9]{32}", finding_id or ""):
        raise ValueError("Finding ID must be the 32-character hexadecimal ID shown in agent-report.md.")
    if not RESULTS_FILE.is_file():
        raise FileNotFoundError(f"Results file not found: {RESULTS_FILE}")
    payload = json.loads(RESULTS_FILE.read_text(encoding="utf-8"))
    target = ensure_local_url(str(payload.get("target") or ""))
    target_parts = urlsplit(target)
    if target_parts.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Promotion is restricted to findings from the local Juice Shop report.")

    selected: dict[str, Any] | None = None
    for step in payload.get("steps", []):
        for item in _result_items(step.get("result")):
            if item.get("kind") != "finding":
                continue
            computed_id = make_finding_id(
                target=target,
                tool=str(item.get("tool") or step.get("tool") or "unknown"),
                description=str(item.get("name") or _finding_description(item)),
                url=item.get("url"),
                parameter=item.get("parameter"),
            )
            stored_ids = {
                str(item.get("finding_id") or ""),
                str(item.get("observed_memory_id") or ""),
                str(item.get("verified_memory_id") or ""),
                computed_id,
            }
            if finding_id in stored_ids:
                selected = item
                break
        if selected is not None:
            break

    if selected is None:
        raise ValueError(
            "Finding ID was not found in agent-results.json. Use the ID from the current report generated from that results file."
        )
    if selected.get("verified") is True or selected.get("verification_status") == "human_reproduced":
        print("This finding is already marked human-verified.")
        return

    print("\nFinding selected for manual promotion:")
    print(f"  ID: {finding_id}")
    print(f"  Tool: {selected.get('tool')}")
    print(f"  Name: {selected.get('name')}")
    print(f"  Severity: {selected.get('severity')}")
    print(f"  URL: {selected.get('url')}")
    print(f"  Evidence: {str(selected.get('evidence') or '')[:1200]}")
    print("Review the report and reproduce the issue manually against the local Juice Shop target before proceeding.")
    try:
        answer = input("Type VERIFY only after independent reproduction and review: ").strip()
    except EOFError:
        answer = ""
    if answer != "VERIFY":
        print("Promotion cancelled. Finding remains an unverified observation.")
        return

    ratings = collect_dread_ratings()
    if ratings is not None:
        selected["dread_ratings"] = ratings
        enrich_scoring(selected)
    description = _finding_description(selected)
    metadata = {
        "target": target,
        "tool": str(selected.get("tool") or "unknown"),
        "url": str(selected.get("url") or ""),
        "parameter": str(selected.get("parameter") or ""),
        "method": str(selected.get("method") or ""),
        "verification_status": "human_reproduced",
        "cvss_score": selected.get("cvss_score"),
        "dread_score": selected.get("dread_score"),
        "dread_ratings_json": json.dumps(ratings, sort_keys=True) if ratings else "",
        "manually_promoted": True,
    }
    remember_verified_finding(
        finding_id=finding_id,
        description=description,
        severity=str(selected.get("severity") or "Unclassified"),
        metadata=metadata,
    )
    selected["finding_id"] = finding_id
    selected["verified_memory_id"] = finding_id
    selected["verified"] = True
    selected["verification_status"] = "human_reproduced"
    payload["memory_counts_at_end"] = memory_counts()
    save_reports(payload)
    print(f"Finding {finding_id} promoted to verified ChromaDB memory and report updated.")


def run_agent(target: str = DEFAULT_TARGET, max_steps: int = 10) -> dict[str, Any]:
    target = ensure_local_url(target)
    target_parts = urlsplit(target)
    if target_parts.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("This build is restricted to the local Juice Shop instance.")

    registry_issues = validate_registry()
    if registry_issues:
        raise RuntimeError("Tool registry problems:\n- " + "\n- ".join(registry_issues))

    availability = tool_availability()
    print("Tool availability:")
    for name, (available, detail) in availability.items():
        print(f"  [{'OK' if available else 'MISSING'}] {name}: {detail}")

    # Confirm the core target responds before running scanners.
    import requests
    response = requests.get(target, timeout=10)
    response.raise_for_status()

    started_at = utc_now()
    payload: dict[str, Any] = {
        "target": target,
        "model": MODEL,
        "started_at": started_at,
        "updated_at": started_at,
        "steps": [],
        "scope": "localhost only",
        "memory_counts_at_start": memory_counts(),
    }
    discovered_urls: list[str] = [target]
    used_actions: set[str] = set()
    context = f"Target: {target}. Authorized local OWASP Juice Shop test. No findings have been collected yet."

    print(f"\nStarting Qwen-driven autonomous test against: {target}")
    print(f"Model: {MODEL}; maximum actions: {max_steps}")
    print("Qwen selects the next category, tool, and validated arguments on each iteration.")
    print(f"Memory at start: {payload['memory_counts_at_start']}")
    print("Historical memory matches are added to Qwen's next decision context.\n")

    invalid_selection_count = 0
    for step_number in range(1, max_steps + 1):
        options = build_action_options(target, discovered_urls, availability, used_actions)
        if not options:
            print("No unused, installed, in-scope actions remain. Stopping.")
            break

        try:
            action = choose_action(context, options)
        except Exception as exc:
            invalid_selection_count += 1
            print(f"[Step {step_number}] Selection error: {exc}")
            if invalid_selection_count >= 3:
                print("Model failed to return a valid allowed action on 3 consecutive steps. Stopping safely.")
                break
            continue

        invalid_selection_count = 0
        used_actions.add(_action_key(action))
        category = action["category"]
        tool_name = action["tool"]
        arguments = action["arguments"]
        print(f"[Step {step_number}] Category: {category}")
        print(f"[Step {step_number}] Tool: {tool_name}")
        print(f"[Step {step_number}] Arguments: {json.dumps(arguments, ensure_ascii=False)}")
        print(f"[Step {step_number}] Decision summary: {action.get('rationale', 'Not supplied')}")

        error_message = None
        try:
            validate_tool_arguments(tool_name, arguments, target)
            result = TOOL_FUNCTIONS[tool_name](**arguments)
        except Exception as exc:
            result = None
            error_message = f"{type(exc).__name__}: {exc}"

        step_record = {
            "step": step_number,
            "category": category,
            "tool": tool_name,
            "arguments": arguments,
            "rationale": action.get("rationale", ""),
            "error": error_message,
            "result": result,
            "completed_at": utc_now(),
        }
        payload["steps"].append(step_record)

        if error_message:
            print(f"  -> ERROR: {error_message}")
        else:
            items = _result_items(result)
            memory_context_blocks: list[str] = []
            for item in items:
                enrich_scoring(item)
                # Keep same-origin routes available for subsequent actions.
                if item.get("url") and is_valid_discovered_url(item["url"], target):
                    discovered_urls.append(str(item["url"]))
                if item.get("kind") == "finding":
                    description = _finding_description(item)
                    finding_id = make_finding_id(
                        target=target,
                        tool=str(item.get("tool") or tool_name),
                        description=str(item.get("name") or description),
                        url=item.get("url"),
                        parameter=item.get("parameter"),
                    )
                    # Retrieve before upserting the current record, so the agent
                    # sees prior cases rather than immediately matching itself.
                    similar = _memory_matches(description, exclude_ids={finding_id})
                    if similar:
                        item["similar_past_findings"] = similar
                    try:
                        _store_observed_finding(item, target)
                    except Exception as memory_exc:
                        print(f"  -> Observed-memory write warning: {memory_exc}")

                    if category.startswith("exploit_confirm_"):
                        _human_verify_and_store(item, target, matches=similar)

                    if similar:
                        memory_context_blocks.append(
                            "Historical memory relevant to "
                            f"{item.get('name') or 'this finding'}:\n"
                            + _format_memory_context(similar)
                        )

            finding_count = sum(1 for item in items if item.get("kind") == "finding")
            print(f"  -> Returned {len(items)} structured item(s), {finding_count} finding(s).")
            if memory_context_blocks:
                print("  -> Relevant historical memory will inform Qwen's next decision.")

        context += "\n" + _summarise_step(tool_name, result, error_message)
        if not error_message and memory_context_blocks:
            context += "\n\nRELEVANT HISTORICAL MEMORY:\n" + "\n\n".join(memory_context_blocks)
        # Keep newly discovered routes available for later LLM decisions.
        discovered_urls = list(dict.fromkeys(discovered_urls))[:100]
        try:
            save_reports(payload)
            print(f"  -> Updated {RESULTS_FILE.name} and the three reports in {OUTPUT_DIR.name}/\n")
        except OSError as exc:
            print(f"  -> WARNING: report save failed: {exc}\n")

    payload["memory_counts_at_end"] = memory_counts()
    save_reports(payload)
    total_findings = sum(
        1 for step in payload["steps"] for item in _result_items(step.get("result"))
        if item.get("kind") == "finding"
    )
    print("Autonomous test finished.")
    print(f"Actions executed: {len(payload['steps'])}; scanner findings: {total_findings}")
    print(f"Reports written to: {OUTPUT_DIR}/")
    for filename in ("report-engineer.md", "report-summary.md", "report-remediation-plan.md"):
        print(f"  - {filename}")
    print(f"Full results: {RESULTS_FILE}")
    return payload


def assess_cvss_interactive() -> None:
    """Let an analyst assign a real, type-level CVSS v3.1 vector interactively.

    Lists every distinct finding TYPE from the latest results that currently has
    no scanner-supplied or human-assessed CVSS vector (baseline-reference Low/Info
    scores are shown too, but can still be overridden with a real assessment).
    The analyst picks one type and answers 8 metric prompts about THAT specific
    weakness; the resulting vector is stored in cvss_assessments.json and applies
    to every occurrence of that finding type the next time reports are built.
    """
    if not RESULTS_FILE.is_file():
        raise FileNotFoundError(f"Results file not found: {RESULTS_FILE}. Run a scan first.")
    payload = json.loads(RESULTS_FILE.read_text(encoding="utf-8"))
    records = extract_records(payload)
    aggregated = aggregate_findings(records["findings"])
    if not aggregated:
        print("No findings in the latest results to assess.")
        return

    print("\nDistinct finding types in the latest results:")
    for index, item in enumerate(aggregated, 1):
        source = item.get("cvss_source") or "unscored"
        score = item.get("cvss_score")
        score_text = f"{score} ({source})" if score is not None else "not scored"
        print(f"  {index}. [{item['severity_normalized'].title()}] {item.get('name')} "
              f"({item.get('tool')}, {item.get('occurrences', 1)} occurrence(s)) — current: {score_text}")

    try:
        raw_choice = input("\nEnter the number of the finding type to assess (blank to cancel): ").strip()
    except EOFError:
        raw_choice = ""
    if not raw_choice:
        print("Cancelled; no assessment recorded.")
        return
    try:
        choice_index = int(raw_choice)
        selected = aggregated[choice_index - 1]
    except (ValueError, IndexError):
        print("Invalid selection; no assessment recorded.")
        return

    print(f"\nAssessing: {selected.get('name')} (tool: {selected.get('tool')})")
    sample_url = (selected.get("affected_urls") or [None])[0]
    if sample_url:
        print(f"Example affected URL: {sample_url}")
    vector = collect_cvss_vector()
    if vector is None:
        return
    score = save_cvss_override(str(selected.get("tool")), str(selected.get("name")), vector)
    print(f"Saved human-assessed CVSS {score} for '{selected.get('name')}' to cvss_assessments.json.")
    print("Run `python agent.py --report-only` to apply it to the reports.")


def regenerate_reports() -> None:
    """Rebuild the three reports from an existing results JSON, without scanning."""
    if not RESULTS_FILE.is_file():
        raise FileNotFoundError(f"Results file not found: {RESULTS_FILE}. Run a scan first.")
    payload = json.loads(RESULTS_FILE.read_text(encoding="utf-8"))
    paths = write_all_reports(payload, OUTPUT_DIR)
    print("Regenerated reports from existing results:")
    for path in paths:
        print(f"  - {path}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Qwen3 local Juice Shop pentesting agent")
    parser.add_argument("--target", default=DEFAULT_TARGET, help="Local Juice Shop URL (loopback only)")
    parser.add_argument("--max-steps", type=int, default=10, help="Maximum tool actions (default: 10)")
    parser.add_argument(
        "--promote-finding",
        metavar="FINDING_ID",
        help="Interactively promote a finding from agent-results.json after manual reproduction.",
    )
    parser.add_argument(
        "--report-only",
        action="store_true",
        help="Regenerate the three reports from the existing results JSON without scanning.",
    )
    parser.add_argument(
        "--assess-cvss",
        action="store_true",
        help="Interactively assign a real, type-level CVSS v3.1 vector to a finding type.",
    )
    args = parser.parse_args()
    if args.promote_finding:
        promote_finding_from_report(args.promote_finding)
        return 0
    if args.assess_cvss:
        assess_cvss_interactive()
        return 0
    if args.report_only:
        regenerate_reports()
        return 0
    if not 1 <= args.max_steps <= 30:
        parser.error("--max-steps must be between 1 and 30")
    run_agent(args.target, args.max_steps)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\nInterrupted by user. Any completed stages have already been saved.", file=sys.stderr)
        raise SystemExit(130)
