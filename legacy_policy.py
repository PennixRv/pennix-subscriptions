"""Source roles and retry rules for pre-regional publications."""

LABELS = {"D": "Dasho", "L": "Liangxin", "Pokemon": "Pokemon"}
ORDER_KEY = "🤖 ChatGPT · Pokemon|SG"


def pool_names(labels):
    dedicated, secondary, primary = (f"ChatGPT {labels[k]}" for k in ("Pokemon", "L", "D"))
    keys = {f"ChatGPT {labels[k]}": f"🤖 ChatGPT · {labels[k]}" for k in ("D", "L")}
    return dedicated, secondary, primary, (dedicated, secondary), keys


def pool_members(source, eligible, identities, paths, endpoints, exits, target, stable, head_ms, lifetime):
    def allowed(name):
        identity = identities[name]
        if source == "L":
            return stable is not None and identity in stable and len(paths[name][0]) == 1 and head_ms(name) is not None
        row = endpoints.get(identity, {})
        evidence = exits.get(identity)
        return (evidence and evidence.result == "success" and evidence.exit_country == "US"
                and len(row.get("states", {})) == 2 and set(row["states"].values()) == {"success"}
                and target in row.get("client_ready", ()))

    members = {name: expiry for name, expiry in eligible.items() if allowed(name)}
    for name in members:
        if first_exit := endpoints[identities[name]].get("first_exit"):
            members[name] = min(members[name], first_exit["observed_at"] + lifetime)
    return members


def ordered_members(members, identities, paths, exits, endpoints, head_ms, rates, released, previous, role):
    ranked = {identity: i for i, identity in enumerate(previous)}

    def stable_key(name):
        return (identities[name] in released, ranked.get(identities[name], len(ranked)),
                int(name.rsplit("|", 1)[-1]), name)

    if role == "dedicated":
        return sorted(members, key=lambda name: (rates[name][0], stable_key(name)))
    if role is None:
        return sorted(members, key=stable_key)
    ordered = sorted((name for name in members if identities[name] in ranked), key=stable_key)
    remaining = set(members) - set(ordered)
    entries, addresses = set(), set()

    def route(name):
        entry = paths[name][0][0]
        return (entry["server"], entry["port"]), exits[identities[name]].exit_ip

    def remember(name):
        entry, address = route(name)
        entries.add(entry)
        if address:
            addresses.add(address)

    def rank(name):
        entry, address = route(name)
        endpoint = endpoints[identities[name]]
        head = head_ms(name)
        return (identities[name] in released,
                (not address if role == "primary" else bool(endpoint.get("first_exit")))
                or endpoint.get("client_retested", False),
                -(int(entry not in entries) + int(bool(address) and address not in addresses)),
                head if head is not None else float("inf"), stable_key(name))

    for name in ordered:
        remember(name)
    while remaining:
        name = min(remaining, key=rank)
        ordered.append(name)
        remaining.remove(name)
        remember(name)
    return ordered


def native_region_limit(name, primary_limit):
    if name.startswith("D|"):
        return "US", primary_limit
    if name.startswith(("L|", "Pokemon|")):
        return "SG", 500
    return "US", None


def native_requirements(name, provider, dedicated, integrated, census, primary_limit):
    """Required region, latency ceiling, full census and permission for differing exit IPs."""
    if dedicated:
        return "SG", 500, True, False
    if provider == "openai":
        if integrated and name.startswith("D|"):
            return "US", primary_limit, census[0], True
        if census[1] and name.startswith("L|"):
            return "SG", 500, True, True
    return None, None, True, False


def priority(previous, comparison, pools):
    order = previous.get("order", pools)
    if tuple(order) not in (pools, pools[::-1]):
        raise ValueError("Invalid previous ChatGPT source priority")
    reason = "incomplete-evidence"
    if set(comparison) == set(pools):
        a, b = (comparison[pool] for pool in pools)
        differences = [b[k] - a[k] for k in ("native_ms", "head_ms")]
        if all(value >= 50 for value in differences):
            order, reason = pools, "pokemon-leads-both"
        elif all(value <= -50 for value in differences):
            order, reason = pools[::-1], "liangxin-leads-both"
        else:
            reason = "no-clear-lead"
    return {"order": list(order), "reason": reason, "comparison": comparison}


def retry_plan(ready, previous, keys, target):
    by_source = {}
    for source, key in keys.items():
        observed = {item.identity for item in ready if item.native_name.startswith(source + "|")}
        held = [identity for identity in previous.get(key, []) if identity in observed]
        by_source[source] = [*held, *sorted(observed - set(held))]
    if target:
        return target, set(by_source["D"]), set(by_source["L"])
    return by_source


def client_retries(paths, endpoints, exits, target, primary, secondary):
    eligible = {}
    for name, (path, identity) in paths.items():
        row, exit_check = endpoints.get(identity), exits.get(identity)
        if identity in eligible or (identity not in primary and identity not in secondary) or not row or not exit_check:
            continue
        head = row["client_checks"].get(target, (None, None))[0]
        if identity in secondary:
            checks = exit_check.exit_checks or {}
            confirmed = (exit_check.result == "success" and exit_check.exit_country == "SG"
                         and checks == {"trace": "SG", "json": "SG"})
            limited = (exit_check.result == "unknown" and set(checks.values()) <= {"SG", "http_429"}
                       and "http_429" in checks.values())
            if (head == "timeout" and confirmed) or (head in {"success", "timeout"} and limited):
                eligible[identity] = name, path, head == "timeout", limited
        elif (set(row["states"].values()) == {"success"} and exit_check.result != "failed"
              and exit_check.exit_country in {None, "US"} and head in {"timeout", "success"}
              and (head == "timeout" or exit_check.result == "unknown")):
            eligible[identity] = name, path, head == "timeout", exit_check.result == "unknown"
    return eligible


def supplement_kind(source, head, states, evidence):
    country = "US" if source == "D" else "SG"
    if evidence.result == "failed" or evidence.exit_country not in (None, country):
        return None
    if source == "D" and set(states.values()) != {"success"}:
        return None
    checks = evidence.exit_checks or {}
    if (evidence.result == "success" and head != "success"
            and (source != "L" or checks == {"trace": "SG", "json": "SG"})):
        return "head"
    if (head == "success" and evidence.result == "unknown"
            and (source != "L" or ("http_429" in checks.values()
                                   and set(checks.values()) <= {"SG", "http_429"}))):
        return "exit"
    return None


def business_country(name, business, country, item, evidence, secondary):
    if name.startswith("Pokemon|"):
        if (business != "openai" or item.exit_country != "SG"
                or not evidence or evidence.result != "success"):
            return False
        return "SG"
    if secondary and name.startswith("L|") and business == "openai":
        if (item.exit_country != "SG" or item.latency_ms is None
                or not 0 < item.latency_ms < 500 or not evidence
                or evidence.result != "success" or evidence.exit_country != "SG"
                or evidence.exit_checks != {"trace": "SG", "json": "SG"}):
            return False
        return "SG"
    return country
