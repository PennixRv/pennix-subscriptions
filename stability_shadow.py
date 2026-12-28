"""Bounded path observations and reproducible ChatGPT ordering decisions."""

import json
from hashlib import sha256
import re
from math import isfinite
from statistics import median
from collections import Counter
from graphlib import CycleError, TopologicalSorter
from itertools import combinations, groupby
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from qualification import HOUR
from state import write_state

FILENAME = "chatgpt-stability-shadow.json"
MANUAL_FILENAME = "chatgpt-stability-manual.json"
MAX_BYTES = 2 * 1024 * 1024
MAX_SLOTS = 12
WINDOW = 7 * 24 * HOUR
SLOT_LENGTH = 6 * HOUR
RESULTS = ("pass", "fail", "unknown")
POLICY_VERSION = 1
PATH_ID = re.compile(r"[0-9a-f]{64}")
POLICY_ID = re.compile(r"h[0-9a-f]{64}")
MAX_PATHS = 512
MAX_PAIRS = 16_384
MAX_DETAILS = 32
RANKING_VERSION = 1
SOURCE_POLICY = 1
PERFORMANCE_FILENAME = "chatgpt-performance.json"
PERFORMANCE_POLICY = 1
PROMOTION_DEFAULTS = {"percent": 10.0, "min_ms": 40.0, "slots": 3}
LEGACY_PROMOTION = {"percent": 20.0, "min_ms": 50.0, "slots": 3}


def validate_promotion(settings):
    if (not isinstance(settings, dict) or set(settings) != {"percent", "min_ms", "slots"}
            or any(type(settings[key]) not in (int, float) or not isfinite(settings[key])
                   for key in ("percent", "min_ms"))
            or not 0 < settings["percent"] < 100 or settings["min_ms"] < 0
            or type(settings["slots"]) is not int or not 1 <= settings["slots"] <= MAX_SLOTS):
        raise ValueError("Invalid ChatGPT promotion policy")
    return settings


def observation_slot(stamp):
    local = datetime.fromtimestamp(stamp / 1000, ZoneInfo("Asia/Shanghai"))
    start = local.replace(hour=local.hour // 6 * 6, minute=5, second=0, microsecond=0)
    if start > local:
        start -= timedelta(hours=6)
    return start


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("invalid_state")
    return result


def read_slots(path):
    try:
        with path.open("rb") as stream:
            data = stream.read(MAX_BYTES + 1)
    except FileNotFoundError:
        return []
    if len(data) > MAX_BYTES:
        raise ValueError("state_limit")
    try:
        document = json.loads(data, object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        raise ValueError("invalid_state") from None
    if (not isinstance(document, dict) or set(document) != {"version", "slots"}
            or type(document["version"]) is not int or document["version"] != 1
            or not isinstance(document["slots"], list) or len(document["slots"]) > MAX_SLOTS):
        raise ValueError("invalid_state")
    prior = 0
    for row in document["slots"]:
        if (not isinstance(row, dict) or set(row) - {"round_group"} != {"slot_ms", "probe_policy", "results"}
                or ("round_group" in row and not PATH_ID.fullmatch(row["round_group"]))
                or type(row["slot_ms"]) is not int or row["slot_ms"] <= prior
                or not isinstance(row["probe_policy"], str) or not POLICY_ID.fullmatch(row["probe_policy"])
                or not isinstance(row["results"], dict)
                or any(not PATH_ID.fullmatch(key) or value not in RESULTS
                       for key, value in row["results"].items())):
            raise ValueError("invalid_state")
        prior = row["slot_ms"]
    return document["slots"]


def path_results(rounds, paths, health_urls):
    controlled = all(row["outage"] is False and row["health_urls"] == health_urls
                     and row["health_controls"] == health_urls for row in rounds)
    observations = [{item["identity"]: item["result"] for item in row["records"]} for row in rounds]
    results = {}
    for identity in sorted(set(paths)):
        votes = [row.get(identity, "unknown") for row in observations]
        results[identity] = ("unknown" if not controlled or "unknown" in votes
                             else "fail" if "failed" in votes else "pass")
    return results


def record_manual(path, confirmed, round_number, batch, rounds, paths, policy, health_urls):
    """Record the confirmed manual round in a separate file; rankings never read it."""
    if (len(rounds) != 3 or rounds[-1]["round"] != round_number
            or (confirmed["round"], confirmed["batch"]) != (round_number, batch)):
        raise ValueError("manual_confirmation_mismatch")
    record = {"version": 1, "round": round_number, "batch": batch, "probe_policy": policy,
              "results": path_results(rounds, paths, health_urls)}
    try:
        with path.open("rb") as stream:
            previous = json.loads(stream.read(MAX_BYTES + 1))
    except FileNotFoundError:
        previous = None
    if previous == record:
        return "already_recorded"
    if previous is not None and previous["round"] >= round_number:
        raise ValueError("manual_confirmation_conflict")
    if len(json.dumps(record, ensure_ascii=False, separators=(",", ":")).encode()) + 1 > MAX_BYTES:
        raise ValueError("state_limit")
    write_state(path, record)
    return "recorded"


def record_slot(path, slot, rounds, paths, policy, health_urls):
    if slot.utcoffset() is None:
        raise ValueError("incomparable_slot")
    slot_ms = int(slot.timestamp() * 1000)
    if slot_ms <= 0 or any(not slot_ms <= row["round"] <= row["finished"] <= slot_ms + SLOT_LENGTH
                           for row in rounds):
        raise ValueError("incomparable_slot")
    slots = read_slots(path)
    existing = next((row for row in slots if row["slot_ms"] == slot_ms), None)
    if existing is not None:
        if existing["probe_policy"] != policy:
            raise ValueError("incomparable_policy")
        if existing.get("round_group") != round_group(rounds):
            raise ValueError("incomparable_round_group")
        status = "already_recorded"
    else:
        if slots and slots[-1]["slot_ms"] > slot_ms:
            raise ValueError("incomparable_slot")
        slots = [*slots, {"slot_ms": slot_ms, "probe_policy": policy, "round_group": round_group(rounds),
                          "results": path_results(rounds, paths, health_urls)}]
        slots = [row for row in slots if slot_ms - WINDOW <= row["slot_ms"]][-MAX_SLOTS:]
        document = {"version": 1, "slots": slots}
        if len(json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode()) + 1 > MAX_BYTES:
            raise ValueError("state_limit")
        write_state(path, document)
        status = "recorded"
    history = [row["results"] for row in slots
               if slot_ms - WINDOW <= row["slot_ms"] <= slot_ms and row["probe_policy"] == policy]
    return slot_ms, status, history


def round_group(rounds):
    return sha256(json.dumps(rounds, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def read_performance(path):
    """Keep new timings separate from the recovery writer's binary history."""
    try:
        with path.open("rb") as stream:
            data = stream.read(MAX_BYTES + 1)
    except FileNotFoundError:
        return []
    if len(data) > MAX_BYTES:
        raise ValueError("state_limit")
    try:
        document = json.loads(data, object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        raise ValueError("invalid_performance_state") from None
    if (not isinstance(document, dict) or set(document) != {"version", "slots"}
            or type(document["version"]) is not int or document["version"] != 1
            or not isinstance(document["slots"], list) or len(document["slots"]) > MAX_SLOTS):
        raise ValueError("invalid_performance_state")
    prior = 0
    for row in document["slots"]:
        if (not isinstance(row, dict) or set(row) - {"round_group"} != {"slot_ms", "probe_policy", "milliseconds"}
                or ("round_group" in row and not PATH_ID.fullmatch(row["round_group"]))
                or type(row["slot_ms"]) is not int or row["slot_ms"] <= prior
                or not isinstance(row["probe_policy"], str) or not POLICY_ID.fullmatch(row["probe_policy"])
                or not isinstance(row["milliseconds"], dict) or len(row["milliseconds"]) > MAX_PATHS
                or any(not PATH_ID.fullmatch(identity) or type(value) not in (int, float)
                       or not isfinite(value) or not 0 < value < 5000
                       for identity, value in row["milliseconds"].items())):
            raise ValueError("invalid_performance_state")
        prior = row["slot_ms"]
    return document["slots"]


def record_performance(path, slot_ms, rounds, policy, target):
    slots = read_performance(path)
    existing = next((row for row in slots if row["slot_ms"] == slot_ms), None)
    if existing is not None:
        if existing["probe_policy"] != policy:
            raise ValueError("incomparable_policy")
        if existing.get("round_group") != round_group(rounds):
            raise ValueError("incomparable_round_group")
        return "already_recorded"
    if (type(slot_ms) is not int or slot_ms <= 0 or len(rounds) != 3
            or (slots and slots[-1]["slot_ms"] > slot_ms)
            or any(not slot_ms <= row["round"] <= row["finished"] <= slot_ms + SLOT_LENGTH
                   for row in rounds)):
        raise ValueError("incomparable_slot")
    milliseconds = {}
    probes = [row.get("primary", {}) for row in rounds]
    if all(row.get("url") == target and row.get("method") == "HEAD"
           and row.get("timeout") == 5 and row.get("controlled") is True
           and original["outage"] is False for row, original in zip(probes, rounds, strict=True)):
        identities = set.intersection(*(set(row["samples"]) for row in probes))
        if len(identities) > MAX_PATHS:
            raise ValueError("state_limit")
        for identity in sorted(identities):
            samples = [row["samples"][identity] for row in probes]
            if all(status == "success" and type(seconds) in (int, float)
                   and isfinite(seconds) and 0 < seconds < 5 for status, seconds in samples):
                milliseconds[identity] = median(seconds * 1000 for _, seconds in samples)
    slots = [row for row in [*slots, {"slot_ms": slot_ms, "probe_policy": policy, "round_group": round_group(rounds),
                                     "milliseconds": milliseconds}]
             if slot_ms - WINDOW <= row["slot_ms"]][-MAX_SLOTS:]
    document = {"version": 1, "slots": slots}
    if len(json.dumps(document, separators=(",", ":")).encode()) + 1 > MAX_BYTES:
        raise ValueError("state_limit")
    write_state(path, document)
    return "recorded"


def suggested_order(history, pools, groups, pokemon, routes, *, performance=None, windows=None, fallback=None,
                    promotion=PROMOTION_DEFAULTS):
    """Rank (report label, private identity, multiplier) rows without mutating formal pools."""
    required_slots = promotion["slots"]
    if performance is not None:
        performance = [{label: slot[identity] for members in pools.values()
                        for label, identity, _ in members if identity in slot} for slot in performance]
    active = [pool for pool in groups if pools[pool]]
    preferred = [pool for pool in active if pool != fallback]
    reserve = [pool for pool in active if pool == fallback]
    sizes = {pool: len(members) for pool, members in pools.items()}
    if sum(sizes.values()) > MAX_PATHS:
        return {"status": "comparison_budget_exceeded", "formal_groups": groups,
                "formal_group_sizes": sizes, "comparable_slots": len(history)}
    tiers = {pool: [[row[0] for row in tier] for _, tier in groupby(
        members, key=lambda row: row[2] if pool == pokemon else None)] for pool, members in pools.items()}
    pair_count = sum(len(tier) * (len(tier) - 1) // 2 for pool in tiers.values() for tier in pool)
    pair_count += len(preferred) * (len(preferred) - 1) // 2
    if (len(history) >= 6 or performance is not None) and pair_count > MAX_PAIRS:
        return {"status": "comparison_budget_exceeded", "formal_groups": groups,
                "formal_group_sizes": sizes, "comparable_slots": len(history), "planned_pairs": pair_count}

    counts, votes = {}, {}
    for members in pools.values():
        for label, identity, _ in members:
            series = [slot.get(identity, "unknown") for slot in history]
            count = Counter(series)
            votes[label] = tuple(sum(1 << i for i, vote in enumerate(series) if vote == result)
                                 for result in ("pass", "fail"))
            counts[label] = {state: count[state] for state in RESULTS}

    def compare(a, b):
        passed_a, failed_a = votes[a]
        passed_b, failed_b = votes[b]
        return (((passed_a | failed_a) & (passed_b | failed_b)).bit_count(),
                (passed_a & failed_b).bit_count(), (failed_a & passed_b).bit_count())

    decisions, head_comparisons = [], []
    reasons = Counter()
    details_used = 0
    retained_example = {}
    details_omitted = 0
    performance_comparisons = []

    def performance_advantage(a, b):
        if performance is None or len(history) < required_slots or len(performance) != len(history):
            return False
        if windows is not None and (len(windows) != len(history) or any(
                b - a != SLOT_LENGTH for a, b in zip(
                    windows[-required_slots:][:-1], windows[-required_slots:][1:], strict=True))):
            return False
        if counts[a]["fail"] > counts[b]["fail"]:
            return False
        recent = ((1 << required_slots) - 1) << (len(history) - required_slots)
        if votes[a][0] & recent != recent or votes[b][0] & recent != recent:
            return False
        for timings in performance[-required_slots:]:
            first, second = timings.get(a), timings.get(b)
            if (first is None or second is None
                    or second - first < max(promotion["min_ms"], second * promotion["percent"] / 100)):
                return False
        return True

    def explain(reason, pairs):
        nonlocal details_used, details_omitted
        remaining = MAX_DETAILS - details_used
        if remaining:
            decisions.append({"reason": reason, "pairs": [
                [a, b, *compare(a, b)] for a, b in pairs[:remaining]]})
        details_used += min(remaining, len(pairs))
        details_omitted += max(0, len(pairs) - remaining)

    def rank(original, label, *, heads=False):
        if (len(history) < 6 and performance is None) or len(original) < 2:
            return original
        edges = {item: set() for item in original}
        blockers = {item: i for i, item in enumerate(original)}
        for x, y in combinations(original, 2):
            a, b = label(x), label(y)
            overlap, wins, losses = compare(a, b)
            if overlap < (min(3, required_slots) if performance is not None else 3):
                reason = "insufficient_overlap"
            elif wins and losses:
                reason = "reverse_conflict"
            elif len(history) >= 6 and overlap >= 3 and wins >= 2:
                reason = "incumbent_strong_advantage"
                edges[y].add(x)
            elif len(history) >= 6 and overlap >= 3 and losses >= 2:
                reason = "challenger_strong_advantage"
                edges[x].add(y)
                blockers[y] -= 1
            elif losses == 0 and performance_advantage(a, b):
                reason = "incumbent_performance_advantage"
                edges[y].add(x)
            elif wins == 0 and performance_advantage(b, a):
                reason = "challenger_performance_advantage"
                edges[x].add(y)
                blockers[y] -= 1
            else:
                reason = "advantage_below_threshold"
            reasons[reason] += 1
            if "performance_advantage" in reason and len(performance_comparisons) < MAX_DETAILS:
                performance_comparisons.append({
                    "reason": reason, "pair": [a, b],
                    "milliseconds": [[row[a], row[b]] for row in performance[-required_slots:]],
                })
            if heads:
                head_comparisons.append({"reason": reason, "pairs": [[a, b, overlap, wins, losses]]})
            elif reason in {"reverse_conflict", "insufficient_overlap", "advantage_below_threshold"}:
                retained_example.setdefault(reason, [a, b, overlap, wins, losses])
        try:
            TopologicalSorter(edges).prepare()
        except CycleError as error:
            cycle = error.args[1]
            reasons["cycle"] += 1
            explain("cycle", [(label(a), label(b)) for a, b in zip(cycle, cycle[1:])])
            return original
        remaining, ranked = list(original), []
        while remaining:
            # The last unblocked member has beaten every preceding member, including any other challenger.
            index = next(i for i in range(len(remaining) - 1, -1, -1) if blockers[remaining[i]] == 0)
            selected = remaining.pop(index)
            if index:
                explain("strong_advantage", [(label(selected), label(a)) for a in remaining[:index]])
                reasons["promoted"] += 1
            for item in remaining[index:]:
                if item not in edges[selected]:
                    blockers[item] -= 1
            ranked.append(selected)
        return ranked

    formal = {pool: [label for label, _, _ in members] for pool, members in pools.items()}
    proposed = {pool: [label for tier in partitions for label in rank(tier, lambda name: name)]
                for pool, partitions in tiers.items()}

    def diversify(original, label, prefix=()):
        if len(history) < 6 or len(original) + len(prefix) < 3:
            return original
        result = list(prefix) if prefix else [original[0]]
        remaining = list(original) if prefix else original[1:]
        while remaining:
            first = label(remaining[0])
            signature = votes[first]
            count = (signature[0] | signature[1]).bit_count()
            end = 1
            if count >= 3:
                while (end < len(remaining) and votes[label(remaining[end])] == signature
                       and (performance is None or all(
                           row.get(first) == row.get(label(remaining[end]))
                           for row in performance[-required_slots:]))):
                    end += 1
            segment, remaining = remaining[:end], remaining[end:]
            selected = [routes.get(label(item), (None, None)) for item in result]
            if any(None in route for route in selected + [routes.get(label(item), (None, None))
                                                          for item in segment]):
                result.extend(segment)
                continue
            while segment:
                def shared(item):
                    route = routes[label(item)]
                    return sum(a == b for prior in selected for a, b in zip(prior, route, strict=True))
                item = min(segment, key=shared)
                result.append(item)
                selected.append(routes[label(item)])
                segment.remove(item)
        return result[len(prefix):] if prefix else result

    for pool, partitions in tiers.items():
        ordered = []
        for tier in partitions:
            members = [name for name in proposed[pool] if name in tier]
            # A multiplier boundary also bounds diversity tie-breaking.
            ordered.extend(diversify(members, lambda name: name, ordered))
        proposed[pool] = ordered
    group_order = [*diversify(rank(preferred, lambda pool: proposed[pool][0], heads=True),
                             lambda pool: proposed[pool][0]), *reserve]
    # Entry and exit evidence are separate; neither implies different operators.
    distinct = {}
    heads = [proposed[group][0] for group in active]
    pairs = [*combinations(heads, 2)]
    for members in proposed.values():
        pairs.extend((members[0], backup) for backup in members[1:])
    for a, b in pairs:
        distinct[f"{a}/{b}"] = [
            "unknown" if x is None or y is None else "shared" if x == y else "different"
            for x, y in zip(routes[a], routes[b], strict=True)]
    minimum = required_slots if performance is not None else 6
    status = ("no_eligible_candidate" if not group_order else "insufficient_slots" if len(history) < minimum
              else "evaluated" if reasons["promoted"] or reasons["cycle"]
              else "no_strong_advantage" if pair_count > reasons["insufficient_overlap"]
              else "insufficient_overlap")
    report = {"status": status, "comparable_slots": len(history), "formal_groups": groups,
            "suggested_groups": group_order, "formal_members": formal, "suggested_members": proposed,
            "counts": counts, "comparisons": decisions, "group_comparisons": head_comparisons,
            "pair_reasons": dict(reasons), "within_group_retained_examples": retained_example,
            "comparison_details_omitted": details_omitted, "backup_entry_exit": distinct}
    if performance is not None:
        report.update(performance_policy=PERFORMANCE_POLICY, performance_comparisons=performance_comparisons,
                      promotion=promotion)
    return report


def formal_decision(context, inputs, pokemon):
    """Pure replay of one frozen input; no eligibility or expiry is changed here."""
    groups = context["groups"]
    if len(groups) != 3 or len(set(groups)) != 3:
        raise ValueError("invalid_group_memory")
    fallback = context.get("fallback")
    if fallback is not None:
        if (fallback not in groups or type(context.get("source_policy")) is not int
                or context["source_policy"] != SOURCE_POLICY):
            raise ValueError("invalid_source_policy")
        groups = [*(group for group in groups if group != fallback), fallback]
    active_before = context["active"]
    if len(set(active_before)) != len(active_before) or not set(active_before) <= set(groups):
        raise ValueError("invalid_active_memory")
    pools = inputs["pools"]
    if set(pools) != set(groups):
        raise ValueError("invalid_ranking_pools")
    active = [group for group in active_before if pools[group]]
    active.extend(group for group in groups if pools[group] and group not in active)
    if fallback is not None:
        active = [*(group for group in active if group != fallback),
                  *(group for group in active if group == fallback)]
    baseline = [*active, *(group for group in groups if group not in active)]
    report = suggested_order(context["history"], pools, baseline, pokemon, inputs["routes"],
                             performance=context.get("performance"),
                             windows=context["windows"] if "performance" in context else None,
                             fallback=fallback, promotion=context.get("promotion", LEGACY_PROMOTION))
    members = report.get("suggested_members", {group: [row[0] for row in pools[group]] for group in groups})
    selected = report.get("suggested_groups", active)
    if context.get("retained"):
        members = {group: [row[0] for row in pools[group]] for group in groups}
        selected = [group for group in groups if pools[group]]
        report["status"] = "retained_qualification"
    # Dormant positions are memory only; a returning group cannot displace a survivor.
    iterator = iter(selected)
    memory = [next(iterator) if group in active else group for group in groups]
    decision = {"version": RANKING_VERSION, "at": context["at"], "baseline_round": context["baseline_round"],
            "probe_policy": context["probe_policy"], "history_stamp": context["history_stamp"],
            "windows": context["windows"], "order": memory, "active": selected,
            "members": members, "reason": report["status"],
            "counts": report.get("counts", {}), "comparisons": report.get("group_comparisons", []),
            "pair_reasons": report.get("pair_reasons", {}), "retained": bool(context.get("retained")),
            "backup_entry_exit": report.get("backup_entry_exit", {}),
            "inputs": inputs}
    if "performance" in context:
        decision.update(performance_policy=PERFORMANCE_POLICY, performance_stamp=context["performance_stamp"],
                        performance_comparisons=report.get("performance_comparisons", []))
    if fallback is not None:
        decision.update(source_policy=SOURCE_POLICY, fallback=fallback)
    if "promotion" in context:
        decision["promotion"] = context["promotion"]
    return decision
