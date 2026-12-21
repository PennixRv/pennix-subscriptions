"""Private natural-slot observations and read-only ChatGPT ordering suggestions."""

import json
import re
from collections import Counter
from graphlib import CycleError, TopologicalSorter
from itertools import combinations, groupby

from qualification import HOUR
from state import write_state

FILENAME = "chatgpt-stability-shadow.json"
MAX_BYTES = 2 * 1024 * 1024
MAX_SLOTS = 12
WINDOW = 7 * 24 * HOUR
SLOT_LENGTH = 6 * HOUR
RESULTS = ("pass", "fail", "unknown")
POLICY_VERSION = 1
PATH_ID = re.compile(r"[0-9a-f]{64}")
POLICY_ID = re.compile(r"h[0-9a-f]{64}")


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
        controlled = all(row["outage"] is False and row["health_urls"] == health_urls
                         and row["health_controls"] == health_urls for row in rounds)
        observations = [{item["identity"]: item["result"] for item in row["records"]} for row in rounds]
        results = {}
        for identity in sorted(set(paths)):
            votes = [row.get(identity, "unknown") for row in observations]
            results[identity] = ("unknown" if not controlled or "unknown" in votes
                                 else "fail" if "failed" in votes else "pass")
        slots = [*slots, {"slot_ms": slot_ms, "probe_policy": policy, "results": results}]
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

    decisions = []
    comparable_pairs = 0

    def explain(reason, pairs):
        decisions.append({"reason": reason, "pairs": [
            [a, b, *compare(a, b)] for a, b in pairs]})

    def rank(original, label):
        nonlocal comparable_pairs
        if len(history) < 6 or len(original) < 2:
            return original
        edges = {item: set() for item in original}
        for x, y in combinations(original, 2):
            a, b = label(x), label(y)
            overlap, wins, losses = compare(a, b)
            if overlap < 3:
                continue
            comparable_pairs += 1
            if wins >= 2 and not losses:
                edges[y].add(x)
            elif losses >= 2 and not wins:
                edges[x].add(y)
        try:
            TopologicalSorter(edges).prepare()
        except CycleError as error:
            cycle = error.args[1]
            explain("cycle", [(label(a), label(b)) for a, b in zip(cycle, cycle[1:])])
            return original
        remaining, ranked = list(original), []
        while remaining:
            challengers = [item for i, item in enumerate(remaining)
                           if i and all(item in edges[prior] for prior in remaining[:i])]
            if challengers:
                winners = [item for item in challengers if all(
                    other == item or item in edges[other] for other in challengers)]
                if len(winners) != 1:
                    explain("conflict", [(label(a), label(b)) for a, b in combinations(challengers, 2)])
                    return ranked + remaining
                selected = winners[0]
                explain("strong_advantage", [(label(selected), label(a))
                                             for a in remaining[:remaining.index(selected)]])
            else:
                selected = remaining[0]
            ranked.append(selected)
            remaining.remove(selected)
        return ranked

    formal = {pool: [label for label, _, _ in members] for pool, members in pools.items()}
    proposed = dict(formal)
    for pool, members in pools.items():
        proposed[pool] = [label for _, tier in groupby(members, key=lambda row: row[2] if pool == pokemon else None)
                          for label in rank([row[0] for row in tier], lambda name: name)]
    group_order = rank([pool for pool in groups if proposed[pool]], lambda pool: proposed[pool][0])
    # Entry and exit evidence are separate; neither implies different operators.
    distinct = {}
    heads = [proposed[group][0] for group in group_order]
    pairs = [*combinations(heads, 2)]
    for members in proposed.values():
        pairs.extend((members[0], backup) for backup in members[1:])
    for a, b in pairs:
        distinct[f"{a}/{b}"] = [
            "unknown" if x is None or y is None else "shared" if x == y else "different"
            for x, y in zip(routes[a], routes[b], strict=True)]
    status = ("no_eligible_candidate" if not group_order else "insufficient_slots" if len(history) < 6
              else "evaluated" if decisions else "no_strong_advantage" if comparable_pairs
              else "insufficient_overlap")
    return {"status": status, "comparable_slots": len(history), "formal_groups": groups,
            "suggested_groups": group_order, "formal_members": formal, "suggested_members": proposed,
            "counts": counts, "comparisons": decisions, "backup_entry_exit": distinct}
