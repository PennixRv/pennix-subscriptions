"""Bounded path observations and reproducible ChatGPT ordering decisions."""

import json
import re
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
        if (not isinstance(row, dict) or set(row) != {"slot_ms", "probe_policy", "results"}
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
        status = "already_recorded"
    else:
        if slots and slots[-1]["slot_ms"] > slot_ms:
            raise ValueError("incomparable_slot")
        slots = [*slots, {"slot_ms": slot_ms, "probe_policy": policy,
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


def suggested_order(history, pools, groups, pokemon, routes):
    """Rank (report label, private identity, multiplier) rows without mutating formal pools."""
    active = [pool for pool in groups if pools[pool]]
    sizes = {pool: len(members) for pool, members in pools.items()}
    if sum(sizes.values()) > MAX_PATHS:
        return {"status": "comparison_budget_exceeded", "formal_groups": groups,
                "formal_group_sizes": sizes, "comparable_slots": len(history)}
    tiers = {pool: [[row[0] for row in tier] for _, tier in groupby(
        members, key=lambda row: row[2] if pool == pokemon else None)] for pool, members in pools.items()}
    pair_count = sum(len(tier) * (len(tier) - 1) // 2 for pool in tiers.values() for tier in pool)
    pair_count += len(active) * (len(active) - 1) // 2
    if len(history) >= 6 and pair_count > MAX_PAIRS:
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

    def explain(reason, pairs):
        nonlocal details_used, details_omitted
        remaining = MAX_DETAILS - details_used
        if remaining:
            decisions.append({"reason": reason, "pairs": [
                [a, b, *compare(a, b)] for a, b in pairs[:remaining]]})
        details_used += min(remaining, len(pairs))
        details_omitted += max(0, len(pairs) - remaining)

    def rank(original, label, *, heads=False):
        if len(history) < 6 or len(original) < 2:
            return original
        edges = {item: set() for item in original}
        blockers = {item: i for i, item in enumerate(original)}
        for x, y in combinations(original, 2):
            a, b = label(x), label(y)
            overlap, wins, losses = compare(a, b)
            if overlap < 3:
                reason = "insufficient_overlap"
            elif wins and losses:
                reason = "reverse_conflict"
            elif wins >= 2:
                reason = "incumbent_strong_advantage"
                edges[y].add(x)
            elif losses >= 2:
                reason = "challenger_strong_advantage"
                edges[x].add(y)
                blockers[y] -= 1
            else:
                reason = "advantage_below_threshold"
            reasons[reason] += 1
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
                while end < len(remaining) and votes[label(remaining[end])] == signature:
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
    group_order = diversify(rank(active, lambda pool: proposed[pool][0], heads=True),
                            lambda pool: proposed[pool][0])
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
    status = ("no_eligible_candidate" if not group_order else "insufficient_slots" if len(history) < 6
              else "evaluated" if reasons["promoted"] or reasons["cycle"]
              else "no_strong_advantage" if pair_count > reasons["insufficient_overlap"]
              else "insufficient_overlap")
    return {"status": status, "comparable_slots": len(history), "formal_groups": groups,
            "suggested_groups": group_order, "formal_members": formal, "suggested_members": proposed,
            "counts": counts, "comparisons": decisions, "group_comparisons": head_comparisons,
            "pair_reasons": dict(reasons), "within_group_retained_examples": retained_example,
            "comparison_details_omitted": details_omitted, "backup_entry_exit": distinct}


def formal_decision(context, inputs, pokemon):
    """Pure replay of one frozen input; no eligibility or expiry is changed here."""
    groups = context["groups"]
    if len(groups) != 3 or len(set(groups)) != 3:
        raise ValueError("invalid_group_memory")
    active_before = context["active"]
    if len(set(active_before)) != len(active_before) or not set(active_before) <= set(groups):
        raise ValueError("invalid_active_memory")
    pools = inputs["pools"]
    if set(pools) != set(groups):
        raise ValueError("invalid_ranking_pools")
    active = [group for group in active_before if pools[group]]
    active.extend(group for group in groups if pools[group] and group not in active)
    baseline = [*active, *(group for group in groups if group not in active)]
    report = suggested_order(context["history"], pools, baseline, pokemon, inputs["routes"])
    members = report.get("suggested_members", {group: [row[0] for row in pools[group]] for group in groups})
    selected = report.get("suggested_groups", active)
    if context.get("retained"):
        members = {group: [row[0] for row in pools[group]] for group in groups}
        selected = [group for group in groups if pools[group]]
        report["status"] = "retained_qualification"
    # Dormant positions are memory only; a returning group cannot displace a survivor.
    iterator = iter(selected)
    memory = [next(iterator) if group in active else group for group in groups]
    return {"version": RANKING_VERSION, "at": context["at"], "baseline_round": context["baseline_round"],
            "probe_policy": context["probe_policy"], "history_stamp": context["history_stamp"],
            "windows": context["windows"], "order": memory, "active": selected,
            "members": members, "reason": report["status"],
            "counts": report.get("counts", {}), "comparisons": report.get("group_comparisons", []),
            "pair_reasons": report.get("pair_reasons", {}), "retained": bool(context.get("retained")),
            "backup_entry_exit": report.get("backup_entry_exit", {}),
            "inputs": inputs}
