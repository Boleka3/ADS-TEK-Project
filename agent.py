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
from typing import Any, Callable
from urllib.parse import parse_qs, parse_qsl, urlencode, urlsplit, urlunsplit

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
    build_json_body,
    discover_forms,
    discover_known_post_endpoints_juiceshop,
    ensure_local_url,
    form_login,
    is_valid_discovered_url,
    register_and_login_juiceshop,
    resolve_wordlist,
    set_auth_header,
    tool_availability,
    validate_registry,
    validate_tool_arguments,
)

MODEL = os.getenv("PENTEST_AGENT_MODEL", "qwen3:8b")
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


# Parameters consumed entirely by a transport-layer library (Engine.IO/Socket.IO)
# before any application code runs. Testing these for SQLi/XSS/CMDi is always a
# dead end, for any model: confirmed live — sqlmap's own verdict was "does not
# seem to be injectable" on every one, because there is no app code behind them
# to be injectable. Socket.IO also appends a fresh random `t=` value to every
# request, which defeats the step-level dedup guard and lets the same dead-end
# test look "new" indefinitely, burning the whole step budget on nothing.
_PROTOCOL_RESERVED_PARAMS = {"eio", "transport", "sid", "t", "b64", "j"}


def _extract_query_params(url: str) -> list[str]:
    parsed = urlsplit(url)
    # The entire /socket.io/ endpoint is Engine.IO/Socket.IO's own transport
    # handshake, not application code; no query parameter on it is ever a valid
    # SQLi/XSS/CMDi test target, so it is excluded outright rather than per-param.
    if parsed.path.rstrip("/").endswith("/socket.io"):
        return []
    # Only server-side query parameters are eligible for SQLi/command-injection
    # tools. Query text inside an SPA fragment is not sent in the HTTP request.
    params = sorted(parse_qs(parsed.query, keep_blank_values=True))
    return [param for param in params if param.lower() not in _PROTOCOL_RESERVED_PARAMS]


def _same_local_origin(url: str, target: str) -> bool:
    return is_valid_discovered_url(url, target)


# Substituted for any blank discovered query value before exploit-confirm tools
# run. Confirmed live: sqlmap's own log on an untouched blank value says
# "provided value for parameter 'q' is empty. Please, always use only valid
# parameter values so sqlmap could be able to run properly" and its own
# heuristic concluded "might not be SQL injectable" from that degenerate input
# — an app-breaking vulnerability can be missed purely because the discovered
# URL's value was blank, independent of which model is choosing actions.
_PROBE_VALUE = "ag3ntpr0b3"


def _fill_blank_query_values(url: str) -> str:
    """Replace every blank query-parameter value with a safe, non-empty probe.

    Parameter NAMES are untouched (so `validate_tool_arguments`'s "was this
    parameter actually observed" check still passes); only an empty VALUE is
    replaced, giving SQLi/XSS/CMDi tools a real baseline to test against
    instead of an empty one their own heuristics flag as unreliable.
    """
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    filled = [(key, value if value else _PROBE_VALUE) for key, value in pairs]
    if filled == pairs:
        return url
    new_query = urlencode(filled)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, new_query, parts.fragment))


def _scan_urls(target: str, discovered_urls: list[str], limit: int | None = 30) -> list[str]:
    """Keep only clean same-origin application routes; ignore static assets.

    `limit` bounds the exploratory (LLM-driven) mode's prompt size; full-scan
    passes `limit=None` for genuinely exhaustive coverage of every discovered
    route, not just the first 30.
    """
    candidates = [target]
    for url in discovered_urls:
        if not _same_local_origin(url, target):
            continue
        path = urlsplit(url).path.lower()
        if path.endswith((".js", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2", ".ico")):
            continue
        candidates.append(url)
    deduplicated = list(dict.fromkeys(candidates))
    return deduplicated[:limit] if limit is not None else deduplicated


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


# Cache of discover_forms() results per URL, since build_action_options runs
# once per step and would otherwise re-fetch and re-parse the same pages for
# forms on every single call. Cleared implicitly per process (a fresh run).
_FORM_DISCOVERY_CACHE: dict[str, list[dict[str, Any]]] = {}
MAX_FORM_DISCOVERY_PAGES_PER_CALL = 8


def _discover_post_endpoints(target: str, scan_urls: list[str], host: str) -> list[dict[str, Any]]:
    """POST endpoints + field names from two sources (see tools_registry.py's
    discover_forms/discover_known_post_endpoints_juiceshop docstrings for why
    both exist): real <form> parsing for any target, plus a small, explicitly
    Juice-Shop-only known-endpoint table, offered only for that exact target.
    """
    endpoints: list[dict[str, Any]] = []
    checked = 0
    for url in scan_urls:
        if url not in _FORM_DISCOVERY_CACHE:
            if checked >= MAX_FORM_DISCOVERY_PAGES_PER_CALL:
                continue
            checked += 1
            try:
                _FORM_DISCOVERY_CACHE[url] = discover_forms(url)
            except Exception:
                _FORM_DISCOVERY_CACHE[url] = []
        endpoints.extend(_FORM_DISCOVERY_CACHE[url])
    if host in LOOPBACK_HOSTS:
        endpoints.extend(discover_known_post_endpoints_juiceshop(target))
    # De-duplicate by (url, sorted field names).
    seen: set[tuple[str, tuple[str, ...]]] = set()
    unique: list[dict[str, Any]] = []
    for endpoint in endpoints:
        key = (endpoint["url"], tuple(sorted(endpoint["fields"])))
        if key not in seen:
            seen.add(key)
            unique.append(endpoint)
    return unique


def build_action_options(
    target: str,
    discovered_urls: list[str],
    availability: dict[str, tuple[bool, str]],
    used_actions: set[str],
) -> list[dict[str, Any]]:
    """Create a bounded, category-balanced list of exact candidate actions."""
    parsed_target = urlsplit(target)
    host = parsed_target.hostname or "127.0.0.1"
    # Subdomain recon is meaningless for a loopback target (no real subdomain
    # surface) but genuinely useful once the target is a real, authorized
    # company domain, so it is only disabled in the loopback case.
    disabled_tools = LOCAL_DISABLED_TOOLS if host in LOOPBACK_HOSTS else set()
    # limit=100 matches the cap already applied to discovered_urls upstream (see
    # run_agent), not the old default of 30 — see the per-tool loops below for
    # why: without this, and without removing their own [:N] head-slices, a
    # tool's candidates were capped to the SAME first few URLs/params on every
    # call forever once those were used, however many steps were given (used_
    # actions filtered them out, but the hardcoded slice never reached further
    # down the list) — confirmed live: sqlmap/dalfox kept retesting the same
    # couple of endpoints across entire runs while dozens of other discovered
    # routes were never offered at all. Removing the slices lets `add()`'s
    # existing used_actions check do the rotating naturally: each call's "first
    # K" of a category is automatically "first K of the NOT-YET-USED ones",
    # since a used candidate is simply absent from the list from then on. The
    # model still chooses and reasons over real options every step; it just now
    # actually gets shown the rest of them as earlier ones are tried.
    scan_urls = _scan_urls(target, discovered_urls, limit=100)
    parameterized_urls = [(url, _extract_query_params(url)) for url in scan_urls]
    parameterized_urls = [(url, params) for url, params in parameterized_urls if params]
    post_endpoints = _discover_post_endpoints(target, scan_urls, host)
    options_by_category: dict[str, list[dict[str, Any]]] = {}

    def add(category: str, tool: str, arguments: dict[str, Any]) -> None:
        available, _ = availability.get(tool, (False, "availability not checked"))
        if not available or tool in disabled_tools:
            return
        action = {"category": category, "tool": tool, "arguments": arguments}
        key = json.dumps(action, sort_keys=True, separators=(",", ":"))
        if key not in used_actions:
            options_by_category.setdefault(category, []).append(action)

    for category, config in TOOL_CATEGORIES.items():
        for tool in config.get("tools", []):
            if tool in disabled_tools:
                continue
            if tool in {"subfinder", "amass", "assetfinder"}:
                add(category, tool, {"domain": host})
            elif tool == "naabu":
                add(category, tool, {"hosts": [host]})
            elif tool == "nmap":
                add(category, tool, {"host": host})
            elif tool in {"katana", "hakrawler"}:
                # Offer every discovered route, not just the first few — see the
                # scan_urls comment above for why that head-slice was a bug, not
                # a feature. used_actions still prevents re-offering an exact
                # (tool, url) pair already tried.
                for candidate_url in scan_urls:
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
                for candidate_url in api_like + other:
                    add(category, tool, {"url": candidate_url})
            elif tool in {"ffuf", "gobuster"}:
                try:
                    wordlist = resolve_wordlist()
                except FileNotFoundError:
                    continue
                add(category, tool, {"url": target, "wordlist": wordlist})
            elif tool in {"nuclei", "nikto", "zap"}:
                for candidate_url in scan_urls:
                    add(category, tool, {"url": candidate_url})
            elif tool in {"sqlmap", "ghauri", "commix"}:
                for candidate_url, params in parameterized_urls:
                    probe_url = _fill_blank_query_values(candidate_url)
                    for parameter in params:
                        add(category, tool, {"url": probe_url, "param": parameter})
                # POST-body variant: anything a form submits is otherwise
                # completely invisible to these tools (they only ever tested
                # the URL query string) — this is the login/comment/registration
                # field case, not a GET parameter.
                for endpoint in post_endpoints:
                    body = build_json_body(endpoint["fields"])
                    for field in endpoint["fields"]:
                        add(category, tool, {"url": endpoint["url"], "param": field, "data": body})
            elif tool in {"dalfox", "xsstrike"}:
                for candidate_url, _params in parameterized_urls:
                    add(category, tool, {"url": _fill_blank_query_values(candidate_url)})
                for endpoint in post_endpoints:
                    add(category, tool, {"url": endpoint["url"], "data": build_json_body(endpoint["fields"])})
            elif tool in {"lfi", "ssti"}:
                # Built-in query-parameter probes: one action per discovered
                # (url, parameter). No POST-body variant (they inject a single
                # value into one query parameter).
                for candidate_url, params in parameterized_urls:
                    probe_url = _fill_blank_query_values(candidate_url)
                    for parameter in params:
                        add(category, tool, {"url": probe_url, "param": parameter})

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


def _coerce_choice_index(value: Any, option_count: int) -> int | None:
    """Parse a 1-based choice into a valid 0-based list index, or None.

    Accepts an int or a numeric string (the model occasionally quotes it).
    Anything out of range, non-numeric, or missing returns None so the caller
    can fall back to the legacy exact-echo path before failing the step.
    """
    if isinstance(value, bool):  # bool is an int subclass; never a valid choice
        return None
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and value.strip().lstrip("-").isdigit():
        number = int(value.strip())
    else:
        return None
    index = number - 1  # prompt presents a 1-based list
    return index if 0 <= index < option_count else None


def _choose_action_once(context: str, options: list[dict[str, Any]]) -> dict[str, Any]:
    if not options:
        raise ValueError("No installed, in-scope tools have usable arguments for the current target/context.")
    category_descriptions = {
        name: config.get("description", "")
        for name, config in TOOL_CATEGORIES.items()
    }
    # Present candidates as a NUMBERED menu and ask the model for just the
    # number. A local 8B model (qwen3:8b) cannot reliably re-emit a long URL or
    # a nested POST body verbatim, so the previous "copy the exact JSON back"
    # contract failed on 3 consecutive steps constantly and tripped the loop's
    # safe-stop at step 3-4 (confirmed in output/jobs/*/run.log). Choosing an
    # integer is trivial and lossless, and it is strictly SAFER: the executed
    # action is always options[choice] verbatim, so the model still cannot
    # invent a tool, URL, parameter, or argument — it can only point at one of
    # the pre-validated candidates this code built.
    numbered = [
        {"choice": position, **{key: option[key] for key in ("category", "tool", "arguments")}}
        for position, option in enumerate(options, start=1)
    ]
    prompt = f"""You are the decision-making component of an authorized local OWASP Juice Shop penetration-testing agent.

Choose the SINGLE most useful next action based on the current context. Pick exactly one candidate from the numbered list below by its "choice" number. Prefer actions that use newly discovered endpoints or investigate a concrete observation. Avoid repeating equivalent coverage. Never invent tools, URLs, parameters, wordlists, arguments, or commands — you may only select one of the numbered candidates.

Category descriptions:
{json.dumps(category_descriptions, ensure_ascii=False)}

Tool descriptions:
{json.dumps(TOOL_DESCRIPTIONS, ensure_ascii=False)}

Current context (including relevant historical memory):
{context[-12000:]}

Numbered candidate actions (choose one by its "choice" number):
{json.dumps(numbered, ensure_ascii=False)}

Return strict JSON only, with this exact shape:
{{"choice":<the integer of the chosen candidate>,"rationale":"<brief decision summary, maximum 300 characters>"}}
The rationale must briefly explain the test objective, not expose private chain-of-thought."""
    selected = _chat_json(prompt)
    rationale = str(selected.get("rationale", "No decision summary supplied."))[:300]

    # Primary path: an index into the pre-validated list.
    index = _coerce_choice_index(
        selected.get("choice", selected.get("index", selected.get("selection"))), len(options)
    )
    if index is not None:
        selected_action = dict(options[index])
        selected_action["rationale"] = rationale
        return selected_action

    # Backward-compatible fallback: the model echoed a full action object
    # instead of a number. Validate it against the allowed set exactly as before
    # so nothing that previously worked regresses.
    category = selected.get("category")
    tool = selected.get("tool")
    arguments = selected.get("arguments")
    if isinstance(category, str) and isinstance(tool, str) and isinstance(arguments, dict):
        key = _action_key({"category": category, "tool": tool, "arguments": arguments})
        allowed = {_action_key(option): option for option in options}
        if key in allowed:
            selected_action = dict(allowed[key])
            selected_action["rationale"] = rationale
            return selected_action

    raise ValueError(f"Qwen did not return a valid choice from the allowed list: {selected!r}")


# Category priority for the deterministic fallback used when the model cannot
# return a valid choice. Ordered so a fallback step still does something useful:
# first expand the surface (crawl/param/content discovery), then scan, then try
# the exploit-confirm tools, with cheap recon/port scans last. Any category not
# listed sorts after these.
_FALLBACK_CATEGORY_PRIORITY = (
    "crawl",
    "param_discovery",
    "directory_discovery",
    "vuln_scan",
    "deep_scan",
    "exploit_confirm_sqli",
    "exploit_confirm_xss",
    "exploit_confirm_cmdi",
    "exploit_confirm_lfi",
    "exploit_confirm_ssti",
    "port_scan",
    "recon",
)

# Agent-mode coverage floor: the essential phases a scan should not skip. Agent
# mode is LLM-driven, so the model can fixate on one category and leave whole
# phases untested (one run finds lots, the next finds nothing). This is the fix:
# when the remaining step budget is only just enough to still touch each uncovered
# essential phase that currently HAS candidate actions, the agent forces one
# deterministic action from the highest-priority uncovered phase instead of asking
# the model. Early steps are untouched — the model still drives while budget is
# ample — so this adds a floor without removing the model's freedom.
_COVERAGE_FLOOR_CATEGORIES = (
    "crawl",
    "param_discovery",
    "vuln_scan",
    "deep_scan",
    "exploit_confirm_sqli",
    "exploit_confirm_xss",
    "exploit_confirm_cmdi",
    "exploit_confirm_lfi",
    "exploit_confirm_ssti",
)


def _fallback_action(options: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Pick a deterministic, pre-validated action when the model will not choose.

    Every entry in `options` was built and validated by build_action_options, so
    any of them is safe to run; this just prefers the most useful untested one by
    category so a fallback step advances real coverage instead of stalling the
    whole scan. Returns None only when there is nothing to run at all.
    """
    if not options:
        return None

    def rank(option: dict[str, Any]) -> tuple[int, str, str]:
        category = str(option.get("category", ""))
        position = (
            _FALLBACK_CATEGORY_PRIORITY.index(category)
            if category in _FALLBACK_CATEGORY_PRIORITY
            else len(_FALLBACK_CATEGORY_PRIORITY)
        )
        return position, category, str(option.get("tool", ""))

    chosen = dict(min(options, key=rank))
    chosen["rationale"] = (
        "Deterministic fallback: the model did not return a valid choice, so the "
        "highest-priority untested in-scope action was selected to keep the scan "
        "making real progress rather than ending early with no findings."
    )
    return chosen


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


# Identifies the scan that produced a finding, stamped into memory metadata so
# the export can show which run each record came from. Set at the start of a run.
_CURRENT_RUN_ID: str = "unknown"


def _set_run_id(out_dir: Path, started_at: str) -> None:
    global _CURRENT_RUN_ID
    _CURRENT_RUN_ID = f"{out_dir.name} @ {started_at}"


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
        "source_run": _CURRENT_RUN_ID,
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
        "source_run": _CURRENT_RUN_ID,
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


def save_reports(payload: dict[str, Any], output_dir: Path | None = None) -> None:
    """Persist the results JSON and regenerate all three reports.

    `output_dir` defaults to the module-level OUTPUT_DIR (CLI behaviour). The API
    passes a per-job directory so concurrent/stored jobs never share one results
    file. The results file is always `<output_dir>/agent-results.json`.
    """
    directory = Path(output_dir) if output_dir is not None else OUTPUT_DIR
    results_file = directory / "agent-results.json"
    payload["updated_at"] = utc_now()
    directory.mkdir(parents=True, exist_ok=True)
    results_file.write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    write_all_reports(payload, directory)


def load_results_payload(output_dir: Path | None = None) -> dict[str, Any]:
    """Load a run's agent-results.json from the given (or default) output dir."""
    directory = Path(output_dir) if output_dir is not None else OUTPUT_DIR
    results_file = directory / "agent-results.json"
    if not results_file.is_file():
        raise FileNotFoundError(f"Results file not found: {results_file}")
    return json.loads(results_file.read_text(encoding="utf-8"))


def locate_finding(payload: dict[str, Any], finding_id: str, target: str) -> dict[str, Any] | None:
    """Find one finding record in a results payload by its 32-char finding ID.

    Pure lookup, no I/O or prompts — shared by the CLI promotion wrapper and the
    API verify endpoint.
    """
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
                return item
    return None


def promote_finding(
    payload: dict[str, Any],
    selected: dict[str, Any],
    finding_id: str,
    target: str,
    output_dir: Path | None = None,
    ratings: dict[str, float] | None = None,
) -> None:
    """Promote one located finding to verified memory and rewrite reports.

    Non-interactive core: callers (CLI after a typed confirmation, or the API
    verify endpoint) decide whether the operator approved and supply DREAD
    ratings directly. Never calls input().
    """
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
        "source_run": (str(selected.get("source_run")) if selected.get("source_run")
                       else (output_dir.name if output_dir is not None else _CURRENT_RUN_ID)),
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
    save_reports(payload, output_dir)


def promote_finding_from_report(finding_id: str, output_dir: Path | None = None) -> None:
    """Promote one report finding after an explicit interactive operator sign-off."""
    if not re.fullmatch(r"[a-fA-F0-9]{32}", finding_id or ""):
        raise ValueError("Finding ID must be the 32-character hexadecimal ID shown in agent-report.md.")
    payload = load_results_payload(output_dir)
    target = ensure_local_url(str(payload.get("target") or ""))

    selected = locate_finding(payload, finding_id, target)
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
    promote_finding(payload, selected, finding_id, target, output_dir=output_dir, ratings=ratings)
    print(f"Finding {finding_id} promoted to verified ChromaDB memory and report updated.")


LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


def _confirm_authorization(target: str, authorized: bool) -> None:
    """Require an explicit, typed authorization before attacking a real host.

    Juice Shop needs no confirmation: it is a deliberately vulnerable local lab
    with no real owner to harm. Any other host gets no such free pass, so this
    step exists specifically for a real, company-owned target. --authorized
    skips the interactive prompt for scripted/CI use, but the operator still
    had to explicitly pass it; nothing proceeds silently by default.
    """
    if authorized:
        print(f"Authorization confirmed via --authorized for target: {target}")
        return
    print(
        "\n*** NON-LOCAL TARGET — AUTHORIZATION REQUIRED ***\n"
        f"Target: {target}\n"
        "This will run active security tools (crawlers, fuzzers, and, if selected,\n"
        "SQLi/XSS/command-injection exploit attempts) against this host.\n"
        "Only proceed if you own this system or have explicit written authorization\n"
        "to test it. Unauthorized scanning/exploitation may be illegal.\n"
    )
    try:
        answer = input('Type "I CONFIRM AUTHORIZATION" exactly to proceed: ').strip()
    except EOFError:
        answer = ""
    if answer != "I CONFIRM AUTHORIZATION":
        raise PermissionError(
            "Authorization not confirmed; refusing to run against a non-local target. "
            "Re-run interactively and type the exact phrase, or pass --authorized "
            "once you have confirmed you are permitted to test this host."
        )


def _execute_tool_step(
    step_number: int,
    category: str,
    tool_name: str,
    arguments: dict[str, Any],
    target: str,
    discovered_urls: list[str],
    payload: dict[str, Any],
    rationale: str = "",
    interactive_verify: bool = True,
) -> list[str]:
    """Run one tool call, process its results into memory, and record the step.

    Shared by both run_agent (LLM-chosen steps) and run_full_scan (every step
    pre-decided deterministically), so memory writes, discovered-URL tracking,
    and the human-verification trigger behave identically in both modes.
    `interactive_verify=False` (full-scan) never blocks on input: a full sweep
    can run hundreds of exploit-confirm combinations unattended, and findings
    stay reviewable afterward via --promote-finding, exactly like any other
    unreviewed finding.
    Mutates `discovered_urls` and `payload["steps"]` in place; returns the
    memory-context blocks for this step (used by the LLM-driven caller only).
    """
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
        "rationale": rationale,
        "error": error_message,
        "result": result,
        "completed_at": utc_now(),
    }
    payload["steps"].append(step_record)

    memory_context_blocks: list[str] = []
    if error_message:
        print(f"  -> ERROR: {error_message}")
        return memory_context_blocks

    items = _result_items(result)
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

            if interactive_verify and category.startswith("exploit_confirm_"):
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
        print("  -> Relevant historical memory found for this step.")
    return memory_context_blocks


def _apply_authentication(
    target: str,
    *,
    auth_header: str | None,
    juiceshop_auto_login: bool,
    username: str | None = None,
    password: str | None = None,
    login_url: str | None = None,
    username_field: str | None = None,
    password_field: str | None = None,
    credential_role: str | None = None,
) -> None:
    """Resolve one credential for this run and apply it to every tool call.

    Precedence: an explicit username/password form-login (works on any real
    target) is tried first; if it cannot authenticate, a supplied auth token is
    the fallback, then Juice Shop auto-login. Nothing is sent on the operator's
    behalf unless they supplied one of these. The credential value itself
    (token / cookie / password) is never printed to the run log.
    """
    role = f" as {credential_role}" if credential_role else ""
    if username and password:
        header = form_login(target, login_url, username, password, username_field, password_field)
        if header:
            set_auth_header(header)
            print(f"Authentication: logged in{role} via form-login; "
                  "every tool call now carries that session.")
            return
        fallback = (
            "falling back to the supplied auth token." if auth_header
            else "falling back to Juice Shop auto-login." if juiceshop_auto_login
            else "continuing unauthenticated."
        )
        print(f"Authentication: form-login{role} could not authenticate; {fallback}")
    if auth_header:
        set_auth_header(auth_header)
        print("Authentication: using the supplied auth token for every tool call.")
        return
    if juiceshop_auto_login:
        token_header = register_and_login_juiceshop(target)
        if token_header:
            set_auth_header(token_header)
            print("Authentication: registered a throwaway Juice Shop account and logged in; "
                  "every tool call now carries that session.")
        else:
            print("Authentication: Juice Shop auto-login failed; continuing unauthenticated.")
        return
    if not (username and password):
        print("Authentication: none supplied; tools will only see the unauthenticated surface "
              "(supply credentials, an auth token, or Juice Shop auto-login to test behind a login).")


def run_agent(
    target: str = DEFAULT_TARGET,
    max_steps: int = 10,
    authorized: bool = False,
    auth_header: str | None = None,
    juiceshop_auto_login: bool = False,
    username: str | None = None,
    password: str | None = None,
    login_url: str | None = None,
    username_field: str | None = None,
    password_field: str | None = None,
    credential_role: str | None = None,
    output_dir: Path | None = None,
    interactive_verify: bool = True,
    should_stop: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    target = ensure_local_url(target)
    out_dir = Path(output_dir) if output_dir is not None else OUTPUT_DIR
    stopped = (lambda: bool(should_stop and should_stop()))
    results_file = out_dir / "agent-results.json"
    target_parts = urlsplit(target)
    if target_parts.hostname not in LOOPBACK_HOSTS:
        _confirm_authorization(target, authorized)

    registry_issues = validate_registry()
    if registry_issues:
        raise RuntimeError("Tool registry problems:\n- " + "\n- ".join(registry_issues))

    availability = tool_availability()
    print("Tool availability:")
    for name, (available, detail) in availability.items():
        print(f"  [{'OK' if available else 'MISSING'}] {name}: {detail}")

    # Confirm the core target is reachable before running scanners. Any HTTP
    # response at all (including 401/403/404/500 or a redirect) proves the host
    # is up and in-scope, so we deliberately do NOT raise_for_status() here: a
    # real site whose root is not a plain 200 (an app that 302s to a login, an
    # API that 404s "/", a host that 403s unauthenticated) must still be
    # scannable. Only a genuine connection failure — DNS/refused/timeout — means
    # there is nothing to test, and that is the sole reason to abort.
    import requests
    try:
        response = requests.get(target, timeout=10)
        print(f"Target reachable: HTTP {response.status_code} from {target}")
    except requests.RequestException as exc:
        raise RuntimeError(
            f"Target {target} is not reachable ({type(exc).__name__}: {exc}); "
            "nothing to scan. Confirm the host/port is up and the URL is correct."
        ) from exc

    # Authenticated testing: without this, every tool only ever sees the small,
    # unauthenticated surface of the app. Confirmed live on Juice Shop: GET
    # /rest/basket/6 returns 401 with no header, 200 with real data with one.
    _apply_authentication(
        target,
        auth_header=auth_header,
        juiceshop_auto_login=juiceshop_auto_login,
        username=username,
        password=password,
        login_url=login_url,
        username_field=username_field,
        password_field=password_field,
        credential_role=credential_role,
    )

    started_at = utc_now()
    _set_run_id(out_dir, started_at)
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

    exercised_categories: set[str] = set()
    for step_number in range(1, max_steps + 1):
        if stopped():
            print("Stop requested by the operator; ending the run after the completed steps.")
            payload["stopped_by_operator"] = True
            break
        options = build_action_options(target, discovered_urls, availability, used_actions)
        if not options:
            print("No unused, installed, in-scope actions remain. Stopping.")
            break

        # Coverage floor: once the remaining budget is only just enough to still
        # touch each uncovered essential phase that currently has candidates, force
        # a deterministic pick from the highest-priority uncovered phase so no
        # essential phase is left untested (see _COVERAGE_FLOOR_CATEGORIES).
        available_categories = {o["category"] for o in options}
        uncovered = [c for c in _COVERAGE_FLOOR_CATEGORIES
                     if c not in exercised_categories and c in available_categories]
        remaining_steps = max_steps - step_number + 1
        forced_action = None
        if uncovered and remaining_steps <= len(uncovered):
            forced_action = next((o for o in options if o["category"] == uncovered[0]), None)

        if forced_action is not None:
            action = forced_action
            action.setdefault(
                "rationale",
                f"Coverage floor: ensuring the {action['category']} phase runs before the step budget ends.",
            )
            print(f"[Step {step_number}] Coverage floor -> forcing {action['category']}/{action['tool']} "
                  f"({len(uncovered)} essential phase(s) still uncovered, {remaining_steps} step(s) left).")
        else:
            try:
                action = choose_action(context, options)
            except Exception as exc:
                # The model failed to return a valid choice. The old behavior burned
                # the step and, after 3 such failures in a row, stopped the whole
                # run "safely" — which in practice left a stale, empty, prematurely
                # "finished" scan (confirmed in output/jobs/*/run.log: real runs
                # ended at step 3-4 with few or no findings). Instead, fall back to a
                # deterministic, pre-validated, in-scope action so coverage keeps
                # advancing. `options` is non-empty here, so a fallback always exists.
                action = _fallback_action(options)
                if action is None:  # defensive; unreachable while options is non-empty
                    print(f"[Step {step_number}] Selection failed and no fallback action was available: {exc}. Stopping.")
                    break
                print(f"[Step {step_number}] Model selection failed ({exc}); using deterministic fallback: "
                      f"{action['category']}/{action['tool']}.")
        used_actions.add(_action_key(action))
        exercised_categories.add(action["category"])
        category = action["category"]
        tool_name = action["tool"]
        arguments = action["arguments"]
        print(f"[Step {step_number}] Category: {category}")
        print(f"[Step {step_number}] Tool: {tool_name}")
        print(f"[Step {step_number}] Arguments: {json.dumps(arguments, ensure_ascii=False)}")
        print(f"[Step {step_number}] Decision summary: {action.get('rationale', 'Not supplied')}")

        memory_context_blocks = _execute_tool_step(
            step_number, category, tool_name, arguments, target, discovered_urls, payload,
            rationale=action.get("rationale", ""), interactive_verify=interactive_verify,
        )
        error_message = payload["steps"][-1].get("error")
        result = payload["steps"][-1].get("result")

        context += "\n" + _summarise_step(tool_name, result, error_message)
        if not error_message and memory_context_blocks:
            context += "\n\nRELEVANT HISTORICAL MEMORY:\n" + "\n\n".join(memory_context_blocks)
        # Keep newly discovered routes available for later LLM decisions.
        discovered_urls[:] = list(dict.fromkeys(discovered_urls))[:100]
        try:
            save_reports(payload, out_dir)
            print(f"  -> Updated {results_file.name} and the three reports in {out_dir.name}/\n")
        except OSError as exc:
            print(f"  -> WARNING: report save failed: {exc}\n")

    payload["memory_counts_at_end"] = memory_counts()
    save_reports(payload, out_dir)
    total_findings = sum(
        1 for step in payload["steps"] for item in _result_items(step.get("result"))
        if item.get("kind") == "finding"
    )
    print("Autonomous test finished.")
    print(f"Actions executed: {len(payload['steps'])}; scanner findings: {total_findings}")
    print(f"Reports written to: {out_dir}/")
    for filename in ("report-engineer.md", "report-summary.md", "report-remediation-plan.md"):
        print(f"  - {filename}")
    print(f"Full results: {results_file}")
    return payload


MAX_CRAWL_ROUTES_SAFETY_CAP = 300  # hard ceiling against pathological crawl growth
MAX_CRAWL_ROUNDS = 8               # deeper crawl -> more routes/params -> more exploitable surface


def run_full_scan(
    target: str = DEFAULT_TARGET,
    authorized: bool = False,
    auth_header: str | None = None,
    juiceshop_auto_login: bool = False,
    username: str | None = None,
    password: str | None = None,
    login_url: str | None = None,
    username_field: str | None = None,
    password_field: str | None = None,
    credential_role: str | None = None,
    max_actions: int = 500,
    output_dir: Path | None = None,
    should_stop: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Deterministic, exhaustive pentest — no model chooses anything here.

    A real pentester given full scope systematically covers everything rather
    than hoping a single sampled action finds the right thing; this mirrors
    that discipline instead of depending on an LLM's step-by-step judgment
    (which repeatedly, confirmed live, wasted most of a small step budget on
    redundant re-crawls and never reached the tools that actually find things).

    Phases, each run to genuine completion, not a small sample:
      1. Recon         - port scan; subdomain enum if the target is a real domain.
      2. Crawl          - katana + hakrawler, repeated on newly discovered routes
                          until no new same-origin route appears (fixed point).
      3. Param/content  - arjun on every discovered non-root route; ffuf + gobuster.
      4. Vuln scan      - nuclei on every discovered route; nikto on the host.
      5. Deep scan      - ZAP spider + active scan (authenticated, if configured).
      6. Exploit confirm - sqlmap/ghauri/dalfox/xsstrike/commix against EVERY
                          discovered (url, parameter) pair, not a capped sample.

    `max_actions` is a hard safety ceiling against runaway crawling, not a
    budget this mode tries to live within: a small app finishes in well under
    it, and reports save after every single action, so stopping early (Ctrl+C)
    never loses anything already found. Exploit-confirm findings are never
    interactively blocked on — a full sweep can be hundreds of combinations —
    they stay reviewable afterward via `--promote-finding`, like any finding.
    """
    target = ensure_local_url(target)
    out_dir = Path(output_dir) if output_dir is not None else OUTPUT_DIR
    results_file = out_dir / "agent-results.json"
    stopped = (lambda: bool(should_stop and should_stop()))
    target_parts = urlsplit(target)
    if target_parts.hostname not in LOOPBACK_HOSTS:
        _confirm_authorization(target, authorized)

    registry_issues = validate_registry()
    if registry_issues:
        raise RuntimeError("Tool registry problems:\n- " + "\n- ".join(registry_issues))

    availability = tool_availability()
    print("Tool availability:")
    for name, (ok, detail) in availability.items():
        print(f"  [{'OK' if ok else 'MISSING'}] {name}: {detail}")

    def available(tool: str) -> bool:
        ok, _ = availability.get(tool, (False, ""))
        return ok

    # See run_agent for why this tolerates any HTTP status and only aborts on a
    # true connection failure: a non-200 root is still a scannable live host.
    import requests
    try:
        response = requests.get(target, timeout=10)
        print(f"Target reachable: HTTP {response.status_code} from {target}")
    except requests.RequestException as exc:
        raise RuntimeError(
            f"Target {target} is not reachable ({type(exc).__name__}: {exc}); "
            "nothing to scan. Confirm the host/port is up and the URL is correct."
        ) from exc

    _apply_authentication(
        target,
        auth_header=auth_header,
        juiceshop_auto_login=juiceshop_auto_login,
        username=username,
        password=password,
        login_url=login_url,
        username_field=username_field,
        password_field=password_field,
        credential_role=credential_role,
    )

    started_at = utc_now()
    _set_run_id(out_dir, started_at)
    payload: dict[str, Any] = {
        "target": target,
        "model": "deterministic-full-scan",
        "started_at": started_at,
        "updated_at": started_at,
        "steps": [],
        "scope": "full deterministic scan, single confirmed target",
        "memory_counts_at_start": memory_counts(),
    }
    discovered_urls: list[str] = [target]
    step_number = 0

    def run_step(category: str, tool: str, arguments: dict[str, Any]) -> None:
        nonlocal step_number
        if step_number >= max_actions or stopped():
            return
        step_number += 1
        print(f"\n[Action {step_number}] {category} / {tool}")
        print(f"[Action {step_number}] Arguments: {json.dumps(arguments, ensure_ascii=False)}")
        _execute_tool_step(
            step_number, category, tool, arguments, target, discovered_urls, payload,
            rationale="deterministic full scan", interactive_verify=False,
        )
        try:
            save_reports(payload, out_dir)
        except OSError as exc:
            print(f"  -> WARNING: report save failed: {exc}")

    host = target_parts.hostname or "127.0.0.1"

    print("\n=== PHASE 1/6: Reconnaissance ===")
    if available("naabu"):
        run_step("port_scan", "naabu", {"hosts": [host]})
    if available("nmap"):
        run_step("port_scan", "nmap", {"host": host})
    if host not in LOOPBACK_HOSTS:
        for recon_tool in ("subfinder", "amass", "assetfinder"):
            if available(recon_tool):
                run_step("recon", recon_tool, {"domain": host})

    print("\n=== PHASE 2/6: Crawl to exhaustion ===")
    crawled: set[str] = set()
    frontier = [target]
    round_number = 0
    while frontier and round_number < MAX_CRAWL_ROUNDS and step_number < max_actions and not stopped():
        round_number += 1
        print(f"  -- crawl round {round_number}: {len(frontier)} new route(s) --")
        for url in frontier:
            if url in crawled or step_number >= max_actions or stopped():
                continue
            crawled.add(url)
            if available("katana"):
                run_step("crawl", "katana", {"url": url})
            if available("hakrawler"):
                run_step("crawl", "hakrawler", {"url": url})
        current_routes = _scan_urls(target, discovered_urls, limit=None)
        frontier = [u for u in current_routes if u not in crawled]
        if len(crawled) >= MAX_CRAWL_ROUTES_SAFETY_CAP:
            print(f"  -- crawl safety cap reached ({MAX_CRAWL_ROUTES_SAFETY_CAP} routes); moving on --")
            break

    all_routes = _scan_urls(target, discovered_urls, limit=None)
    print(f"  Crawl complete: {len(all_routes)} distinct same-origin route(s) discovered "
          f"after {round_number} round(s).")

    print("\n=== PHASE 3/6: Parameter & content discovery ===")
    if available("arjun"):
        for url in (u for u in all_routes if u != target):
            if step_number >= max_actions or stopped():
                break
            run_step("param_discovery", "arjun", {"url": url})
    try:
        wordlist = resolve_wordlist()
        if available("ffuf"):
            run_step("directory_discovery", "ffuf", {"url": target, "wordlist": wordlist})
        if available("gobuster"):
            run_step("directory_discovery", "gobuster", {"url": target, "wordlist": wordlist})
    except FileNotFoundError as exc:
        print(f"  -> Directory discovery skipped: {exc}")

    # Recompute: arjun may have surfaced new parameterized routes.
    all_routes = _scan_urls(target, discovered_urls, limit=None)

    print("\n=== PHASE 4/6: Vulnerability scanning ===")
    if available("nuclei"):
        for url in all_routes:
            if step_number >= max_actions or stopped():
                break
            run_step("vuln_scan", "nuclei", {"url": url})
    if available("nikto"):
        run_step("vuln_scan", "nikto", {"url": target})

    print("\n=== PHASE 5/6: Deep scan (ZAP) ===")
    if available("zap"):
        run_step("deep_scan", "zap", {"url": target})

    print("\n=== PHASE 6/6: Exploit confirmation (every discovered parameter) ===")
    all_routes = _scan_urls(target, discovered_urls, limit=None)
    parameterized = [(url, _extract_query_params(url)) for url in all_routes]
    parameterized = [(url, params) for url, params in parameterized if params]
    total_combos = sum(len(params) for _, params in parameterized)
    print(f"  {len(parameterized)} parameterized URL(s), {total_combos} (url, parameter) "
          f"combination(s) to test against sqlmap/ghauri/commix; dalfox/xsstrike run once per URL.")
    for url, params in parameterized:
        if step_number >= max_actions or stopped():
            break
        probe_url = _fill_blank_query_values(url)
        for param in params:
            if step_number >= max_actions or stopped():
                break
            if available("sqlmap"):
                run_step("exploit_confirm_sqli", "sqlmap", {"url": probe_url, "param": param})
            if available("ghauri"):
                run_step("exploit_confirm_sqli", "ghauri", {"url": probe_url, "param": param})
            if available("commix"):
                run_step("exploit_confirm_cmdi", "commix", {"url": probe_url, "param": param})
            if available("lfi"):
                run_step("exploit_confirm_lfi", "lfi", {"url": probe_url, "param": param})
            if available("ssti"):
                run_step("exploit_confirm_ssti", "ssti", {"url": probe_url, "param": param})
        if available("dalfox"):
            run_step("exploit_confirm_xss", "dalfox", {"url": probe_url})
        if available("xsstrike"):
            run_step("exploit_confirm_xss", "xsstrike", {"url": probe_url})

    if stopped():
        payload["stopped_by_operator"] = True
        print("\nStop requested by the operator; ending the sweep after the completed actions.")
    payload["memory_counts_at_end"] = memory_counts()
    save_reports(payload, out_dir)
    total_findings = sum(
        1 for step in payload["steps"] for item in _result_items(step.get("result"))
        if item.get("kind") == "finding"
    )
    print("\nFull deterministic scan finished.")
    print(f"Actions executed: {len(payload['steps'])}; scanner findings: {total_findings}")
    print(f"Reports written to: {out_dir}/")
    for filename in ("report-engineer.md", "report-summary.md", "report-remediation-plan.md"):
        print(f"  - {filename}")
    print(f"Full results: {results_file}")
    print("Review findings and promote confirmed ones: python agent.py --promote-finding <FINDING_ID>")
    return payload


def assess_cvss_interactive(output_dir: Path | None = None) -> None:
    """Let an analyst assign a real, type-level CVSS v3.1 vector interactively.

    Lists every distinct finding TYPE from the latest results that currently has
    no scanner-supplied or human-assessed CVSS vector (baseline-reference Low/Info
    scores are shown too, but can still be overridden with a real assessment).
    The analyst picks one type and answers 8 metric prompts about THAT specific
    weakness; the resulting vector is stored in cvss_assessments.json and applies
    to every occurrence of that finding type the next time reports are built.
    """
    payload = load_results_payload(output_dir)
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


def regenerate_reports(output_dir: Path | None = None) -> None:
    """Rebuild the three reports from an existing results JSON, without scanning."""
    directory = Path(output_dir) if output_dir is not None else OUTPUT_DIR
    payload = load_results_payload(directory)
    paths = write_all_reports(payload, directory)
    print("Regenerated reports from existing results:")
    for path in paths:
        print(f"  - {path}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Qwen3 local Juice Shop pentesting agent")
    parser.add_argument(
        "--target", default=DEFAULT_TARGET,
        help="Target URL: localhost Juice Shop needs no confirmation; any other host "
             "(e.g. your own company's site) requires --authorized or an interactive "
             "typed confirmation, since every run is still locked to exactly this one host.",
    )
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Skip the interactive authorization prompt for a non-local --target. "
             "Pass this only once you have confirmed you own/are permitted to test that host.",
    )
    parser.add_argument("--max-steps", type=int, default=10, help="Maximum tool actions (default: 10)")
    parser.add_argument(
        "--auth-header",
        metavar='"Authorization: Bearer <token>"',
        help="Send this header on every tool call, so authenticated routes (anything "
             "behind a login) are reachable too. Works for any target. Obtain the token "
             "yourself (e.g. log in via the app's own API/browser); never guessed or invented.",
    )
    parser.add_argument(
        "--juiceshop-auto-login",
        action="store_true",
        help="Convenience for the default Juice Shop target only: register a throwaway "
             "test account and log in automatically, using that session for every tool call. "
             "Ignored if --auth-header is also supplied.",
    )
    parser.add_argument(
        "--full-scan",
        action="store_true",
        help="OPTIONAL alternative to the default reasoning loop: a deterministic, "
             "non-interactive sweep that runs every applicable tool against every "
             "discovered endpoint/parameter with no model involved, for a guaranteed-"
             "complete baseline (e.g. an unattended/overnight run). The default mode "
             "(no flag) keeps the model choosing and reacting step by step and is "
             "recommended for normal use; use this when you specifically want an "
             "exhaustive sweep without needing to budget steps.",
    )
    parser.add_argument(
        "--max-actions",
        type=int, default=500,
        help="Only with --full-scan: hard safety ceiling on total actions (default: 500). "
             "Not a budget the scan tries to use — a small app finishes well under it.",
    )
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
    if args.full_scan:
        if not 1 <= args.max_actions <= 5000:
            parser.error("--max-actions must be between 1 and 5000")
        run_full_scan(
            args.target, authorized=args.authorized, auth_header=args.auth_header,
            juiceshop_auto_login=args.juiceshop_auto_login, max_actions=args.max_actions,
        )
        return 0
    if not 1 <= args.max_steps <= 30:
        parser.error("--max-steps must be between 1 and 30")
    run_agent(
        args.target, args.max_steps, authorized=args.authorized,
        auth_header=args.auth_header, juiceshop_auto_login=args.juiceshop_auto_login,
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\nInterrupted by user. Any completed stages have already been saved.", file=sys.stderr)
        raise SystemExit(130)
