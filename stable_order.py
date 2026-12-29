"""Confirmed path order, with conservative, common-hour shadow comparisons."""

from copy import deepcopy
from statistics import median

HOUR = 3_600_000
SLOT = 6 * HOUR
OFFSET = 8 * HOUR
VERSION = 1


def slot(at):
    return (at + OFFSET) // SLOT * SLOT - OFFSET


def validate(record):
    if (not isinstance(record, dict) or record.get("version") != VERSION
            or record.get("regions") != ["SG", "US"]
            or set(record.get("members", {})) != {"SG", "US"}
            or any(not isinstance(rows, list) or len(rows) != len(set(rows))
                   or any(not isinstance(value, str) for value in rows)
                   for rows in record["members"].values())
            or not isinstance(record.get("history"), list)
            or len(record["history"]) > 72):
        raise ValueError("Invalid confirmed regional order; restore the verified record")
    return record


def hours(events, region):
    """No cross-batch stitching; a failure needs a successful same-region control."""
    chosen = {}
    for event in sorted(events, key=lambda row: row["round"]):
        for at in {v["at"] // HOUR * HOUR for v in event["samples"].values()}:
            rows = {key: value for key, value in event["samples"].items()
                    if event["routes"].get(key) == region and value["at"] // HOUR * HOUR == at}
            if not any(v["status"] == "success" for v in rows.values()):
                chosen.setdefault(at, {"batch": event["batch"]})
                if chosen[at].get("batch") == event["batch"]:
                    for key in (set(rows) | set(chosen[at])) - {"batch"}:
                        chosen[at][key] = None
                continue
            chosen.setdefault(at, {})
            # Only the first scheduled batch in the hour may contribute.
            if chosen[at].get("batch", event["batch"]) != event["batch"]:
                continue
            chosen[at]["batch"] = event["batch"]
            expected = {key for key, country in event["routes"].items() if country == region}
            for key in (expected | (set(chosen[at]) - {"batch"})):
                value = rows.get(key)
                old = chosen[at].get(key)
                if old and old["status"] != "success":
                    continue
                if value and value["status"] in {"transport_error", "http_403", "http_404",
                                                  "http_500", "http_502", "http_503", "timeout"}:
                    chosen[at][key] = {"status": "failed", "ms": None}
                    continue
                if value is None:
                    chosen[at][key] = None
                    continue
                if value["status"] not in {"success", "transport_error", "http_403", "http_404",
                                           "http_500", "http_502", "http_503", "timeout"}:
                    chosen[at][key] = None
                elif key not in chosen[at]:
                    chosen[at][key] = value
                elif chosen[at][key] is not None:
                    old = chosen[at][key]
                    if old["status"] != "success" or value["status"] != "success":
                        chosen[at][key] = {"status": "failed", "ms": None}
                    else:
                        old.setdefault("values", [old["ms"]]).append(value["ms"])
                        old["ms"] = median(old["values"])
    return {at: {key: value for key, value in values.items() if key != "batch"}
            for at, values in chosen.items()}


def regional_advice(events, cutoff, regions=("SG", "US")):
    """Compare the published choices at observation time, never today's pool."""
    hourly = {}
    for event in sorted(events, key=lambda row: row["round"]):
        published = event.get("published")
        if not published or not all(published.values()):
            continue
        samples = event["samples"]
        for at in {v["at"] // HOUR * HOUR for v in samples.values()}:
            if not cutoff - 12 * SLOT <= at < cutoff:
                continue
            row = hourly.setdefault(at, {"batch": event["batch"], "valid": True, "scores": {}})
            if row["batch"] != event["batch"]:
                continue
            success = False
            scores = {}
            for region, members in published.items():
                states = []
                for key in members:
                    value = samples.get(key)
                    states.append(value["status"] if value and value["at"] // HOUR * HOUR == at else "unknown")
                success |= "success" in states
                failed = {"failed", "transport_error", "timeout", "http_403", "http_404",
                          "http_500", "http_502", "http_503"}
                if states[0] == "success":
                    scores[region] = (0, 0)
                elif states[0] in failed and ("success" in states or set(states) <= failed):
                    scores[region] = (int("success" not in states), 1)
                else:
                    row["valid"] = False
            if not success or len(scores) != 2:
                row["valid"] = False
            for region, score in scores.items():
                old = row["scores"].get(region, (0, 0))
                row["scores"][region] = tuple(max(a, b) for a, b in zip(old, score))
    comparable = {at: row["scores"] for at, row in hourly.items() if row["valid"]}

    def wins(times):
        sums = {r: tuple(sum(comparable[t][r][i] for t in times) for i in (0, 1)) for r in ("SG", "US")}
        front, back = regions
        return all(a <= b for a, b in zip(sums[back], sums[front])) and sums[back] != sums[front]

    latest = [{t for t in comparable if end - SLOT <= t < end}
              for end in (cutoff, cutoff - SLOT, cutoff - 2 * SLOT)]
    ready = sufficient(comparable) and all(latest)
    change = ready and wins(comparable) and wins(set().union(*latest)) and sum(wins(t) for t in latest) >= 2
    return {"regions": list(reversed(regions)) if change else list(regions), "common_hours": len(comparable),
            "reason": "shadow-superiority" if change else "insufficient-or-no-consistent-advantage"}


def sufficient(times):
    return len({slot(t) for t in times}) >= 8 and len({(t + OFFSET) // (24 * HOUR) for t in times}) >= 2


def promote(sequence, events, region, cutoff):
    data = hours(deepcopy(events), region)
    data = {at: row for at, row in data.items() if cutoff - 12 * SLOT <= at < cutoff}
    comparable, common = [], set(data)
    for identity in sequence:
        candidate = {at for at in common if data[at].get(identity) is not None}
        if sufficient(candidate):
            comparable.append(identity)
            common = candidate
    result = list(sequence)
    if len(comparable) < 2:
        return result, 0
    latest = {at for at in common if at >= cutoff - SLOT}
    if not latest:
        return result, len(common)

    def failures(identity, times):
        return sum(data[at][identity]["status"] != "success" for at in times)

    def better(back, front):
        total = failures(back, common), failures(front, common)
        recent = failures(back, latest), failures(front, latest)
        if total[0] < total[1] and recent[0] < recent[1]:
            return True
        if total[0] != total[1] or recent[0] != recent[1]:
            return False
        for end in (cutoff, cutoff - SLOT, cutoff - 2 * SLOT):
            good = [at for at in common if end - SLOT <= at < end
                    and all(data[at][key]["status"] == "success" for key in (back, front))]
            if not good:
                return False
            a, b = (median(data[at][key]["ms"] for at in good) for key in (back, front))
            if b - a < 40 or a > b * .9:
                return False
        return True

    ordered = list(comparable)
    for index in range(1, len(ordered)):
        while index > 0 and better(ordered[index], ordered[index - 1]):
            ordered[index - 1], ordered[index] = ordered[index], ordered[index - 1]
            index -= 1
    positions = [i for i, value in enumerate(sequence) if value in comparable]
    for i, value in zip(positions, ordered):
        result[i] = value
    return result, len(common)


def decide(pools, paths, rounds, baseline, *, at, batch, scheduled, policy, candidates=None, runtime=None):
    """Inputs and previous confirmed baseline are frozen by the publisher."""
    old = validate(baseline) if baseline is not None else None
    if old and old["policy"] != policy:
        old = None
    events = deepcopy(old["history"]) if old else []
    cutoff = slot(at)
    routes = candidates or {paths[name][1]: region for region, names in pools.items() for name in names}
    if scheduled:
        for row in rounds:
            primary = row["primary"]
            stamps = primary.get("observed_at", {})
            # Old evidence has no per-HEAD completion time and cannot vote.
            samples = {identity: {"at": stamps[identity], "status": value[0],
                                  "ms": int(value[1] * 1000) if value[0] == "success" else None}
                       for identity, value in primary["samples"].items()
                       if identity in routes and identity in stamps}
            published = None
            if old and old.get("confirmed_at", at) <= row["round"]:
                current = {region: [key for key in old["members"][region]
                                    if old.get("expires", {}).get(key, 0) > row["round"]]
                           for region in ("SG", "US")}
                if all(routes.get(key) == region and old["expires"][key] > row["finished"]
                       for region, members in current.items() for key in members):
                    published = current
            event = {"round": row["round"], "batch": batch, "routes": routes, "samples": samples,
                     "published": published}
            if samples and not any(e["round"] == event["round"] for e in events):
                events.append(event)
    events = [row for row in events if row["round"] >= cutoff - 12 * SLOT][-72:]
    members, suggestions, coverage = {}, {}, {}
    for region, names in pools.items():
        by_id = {paths[name][1]: name for name in names}
        retained = [key for key in (old["members"][region] if old else []) if key in by_id]

        def initial(identity):
            firsts = [row["primary"]["samples"].get(identity, ["unknown", None]) for row in rounds]
            success = [int(value * 1000) for status, value in firsts if status == "success"]
            if len(success) < 2:
                raise ValueError("Regional member lacks initial HEAD timing")
            number = by_id[identity].rsplit("|", 1)[-1]
            return (len(success) != 3, median(success), int(number) if number.isdecimal() else 0,
                    (runtime or {}).get(by_id[identity], 0), identity)

        added = sorted(set(by_id) - set(retained), key=initial)
        members[region] = retained + added
        suggestions[region], coverage[region] = promote(retained, events, region, cutoff)
        suggestions[region] += added
    # Promotion remains shadow-only until measured benefit is established.
    return {"version": VERSION, "policy": policy, "regions": ["SG", "US"], "members": members,
            "history": events, "slot": cutoff, "suggested_members": suggestions,
            "common_hours": coverage, "promotion": "shadow", "regional_advice": regional_advice(events, cutoff),
            "expires": {paths[name][1]: until for names in pools.values() for name, until in names.items()}}
