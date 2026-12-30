import argparse
import fcntl
import hashlib
import http.client
import json
import logging
import os
import re
import sqlite3
from collections import Counter
from contextlib import ExitStack, closing, contextmanager, nullcontext
from contextvars import ContextVar
from copy import deepcopy
from dataclasses import asdict
from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal
from functools import partial
from ipaddress import ip_network
from math import isfinite
from pathlib import Path
from secrets import token_urlsafe
from shutil import copyfile
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time_ns
from unicodedata import normalize
from urllib.parse import urlencode, urlsplit
from urllib.error import HTTPError
from urllib.request import (
    HTTPHandler,
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)

import yaml
import legacy_policy
import stability_shadow
import stable_order

from node_probe import (
    ENTRY_IPV4_HOURS,
    ObservationCancelled,
    check_stop,
    collect_round,
    explicit_paths,
    server_ip,
    speed_evidence,
    validate_settings,
    verified_ipv4_proxies,
)
from qualification import HOUR, STABILITY_GAP, Observation, exit_region, qualified_deadlines, stability_deadlines
from source_fetch import bound_connection, download_source, source_tunnel
from state import sync_directory, write_state
from validation import GEO, check_core, validation_run

API = "http://sublinkpro:8000"
DB = Path("/app-data/db/sublink.db")
RULES = Path("/rule-state")
HOME = Path("/publisher-state")
SPOOL = Path("/validation")
PREFIX = ""
ROOTS = ("openclash", "flclash")
PHONE = "flclash-phone"
DOWNLOAD_PROFILES = (*ROOTS, PHONE)
DOWNLOAD_ADMISSION = "guarded-download.json"
DOWNLOAD_FENCE = ".guarded-download.lock"
DOWNLOAD_PROOF_HEADER = "X-Pennix-Publication-Proof"
DOWNLOAD_PROOF_MS = 120_000
GUARDED_TRANSACTION_VERSION = 5
DOWNLOAD_DYNAMIC = ("proxies", "proxy-groups")
DOWNLOAD_MAX_BODY = 16 * 1024 * 1024
DOWNLOAD_MAX_ADMISSION = 2 * 1024 * 1024
PHONE_DRAFT = {"mode": "rule", "proxies": [], "proxy-groups": [], "rules": ["MATCH,REJECT"]}
ROOT_DNS = {kind: {} for kind in ROOTS}
PC_TUN_MTU = None
SOURCES = ("source-a", "source-b")
SOURCE_MODEL = None
REGIONAL = False
REGIONAL_POOLS = {"SG": "ChatGPT SG", "US": "ChatGPT US"}
REGIONAL_LIMITS = {"SG": 500, "US": 1500}
POKEMON = None
SOURCE_LABELS = legacy_policy.LABELS
CHATGPT = "ChatGPT"
CHATGPT_SG, CHATGPT_LIANGXIN, CHATGPT_DASHO, CHATGPT_PRIORITY, CHATGPT_SOURCE_ORDER = legacy_policy.pool_names(SOURCE_LABELS)
CHATGPT_POLICY = 3
DASHO_NATIVE_MAX_MS = 1500
# Existing persisted order keys are not group names in the download format.
POKEMON_ORDER_KEY = legacy_policy.ORDER_KEY
WITHDRAWALS = "chatgpt-withdrawals.json"
INVENTORY_CIDR = ""
UPDATE_HOURS = 6
GUARDED_PROTOCOL = "__managed_snapshot_only__"
# Known original home-network renderer, before the Telegram placeholder was added.
ORIGINAL_SCRIPT_DIGEST = "aedc1dbc77b7c1f37cfb1eb5a934b158f31c0860abeab780cc4f89a4773f5cd5"
DEFAULT = "默认代理"
BASE = "家庭基础"
PREFERRED = "家庭优选"
MANUAL = "手动选择"
DIRECT_GROUP = "全球直连"
TELEGRAM_GROUP = "Telegram"
DOWNLOAD_GROUP = "代理下载"
APPLE_GROUP = "Apple"
AI_SERVICE = {CHATGPT: "openai"}
AI = set(AI_SERVICE)
LEGACY_DEFAULT = "🛡️ 默认代理"
LEGACY_DIRECT = "🎯 全球直连"
LEGACY_TELEGRAM = "💬 Telegram"
LEGACY_AI = {"🤖 ChatGPT", "🤖 Claude", "🤖 Gemini"}
# Confirmed older rule batches may still name the retired Gemini group.
ORDINARY_TARGETS = {APPLE_GROUP, "Gemini", "支付", "媒体", "游戏", "漏网之鱼", "即时通讯", "其他 AI"}
BUILTIN_TARGETS = {"DIRECT", "REJECT", "REJECT-DROP", "PASS"}
NUMBER_TEXT = str.maketrans("0123456789-", "零一二三四五六七八九负")
CLIENT_HEALTH_URL = "https://cp.cloudflare.com/generate_204"
UNMANAGED_FILTERS = ["ip_blacklist", "delay_time", "min_speed", "country_whitelist", "country_blacklist", "node_name_rule", "node_name_preprocess", "node_name_whitelist", "node_name_blacklist", "tag_whitelist", "tag_blacklist", "protocol_whitelist", "protocol_blacklist", "deduplication_rule", "max_fraud_score", "only_residential", "only_native", "residential_type", "ip_type", "quality_status", "unlock_provider", "unlock_status", "unlock_keyword", "unlock_rules"]


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class StabilityPending(RuntimeError):
    def __init__(self, retry_after):
        super().__init__("Waiting for separated stability rounds")
        self.retry_after = retry_after


class ConfirmedCleanupPending(RuntimeError):
    def __init__(self, candidate):
        super().__init__("Guarded release is confirmed; only local cleanup and readback remain")
        self.round = candidate["round"]
        self.batch = candidate["batch"]


def cleanup_confirmed(journal, candidate):
    try:
        (HOME / "guarded-bindings.json").unlink(missing_ok=True)
        journal.unlink(missing_ok=True)
        sync_directory(journal.parent)
    except OSError as error:
        raise ConfirmedCleanupPending(candidate) from error


REQUEST_BUDGET = ContextVar("request_budget")


def request_connection(factory, host, **kwargs):
    stack, deadline, stop_requested = REQUEST_BUDGET.get()
    check_stop(stop_requested)
    return bound_connection(factory(host, **kwargs), stack, deadline,
                            stop_requested=stop_requested, cancelled=ObservationCancelled)


class ManagedHTTPHandler(HTTPHandler):
    def http_open(self, request):
        return self.do_open(partial(request_connection, http.client.HTTPConnection), request)


class ManagedHTTPSHandler(HTTPSHandler):
    def https_open(self, request):
        return self.do_open(partial(request_connection, http.client.HTTPSConnection), request, context=self._context)


MANAGEMENT_HTTP = build_opener(ProxyHandler({}), NoRedirect(), ManagedHTTPHandler(), ManagedHTTPSHandler())
DOWNLOAD_HTTP = build_opener(ManagedHTTPHandler(), ManagedHTTPSHandler())
LOGGER = logging.getLogger(__name__)
SHADOW_LOGGER = LOGGER.getChild("shadow")
SOURCE_SETTINGS = (
    'url, user_agent, request_headers, download_with_proxy, proxy_link, skip_tls_verify, '
    '"group", node_name_whitelist, node_name_blacklist, protocol_whitelist, protocol_blacklist, '
    'node_name_preprocess, deduplication_rule, node_name_uniquify, node_name_prefix, '
    'node_name_intra_uniquify, auto_fill_country, backfill_existing_country'
)
SOURCE_COMPLETE = re.compile(r"订阅更新完成 \(新增: \d+, 更新: \d+, 已存在或跳过: \d+, 删除: \d+\)")
SOURCE_INCOMPLETE = "。本次获取或转换不完整，已保留未匹配的旧节点)"
NATIVE_MAX_AGE = timedelta(hours=7)


def promotion_environment():
    try:
        settings = {
            "percent": float(os.environ.get("CHATGPT_PROMOTION_MIN_PERCENT",
                                           stability_shadow.PROMOTION_DEFAULTS["percent"])),
            "min_ms": float(os.environ.get("CHATGPT_PROMOTION_MIN_MS",
                                          stability_shadow.PROMOTION_DEFAULTS["min_ms"])),
            "slots": int(os.environ.get("CHATGPT_PROMOTION_SLOTS",
                                       stability_shadow.PROMOTION_DEFAULTS["slots"])),
        }
        return stability_shadow.validate_promotion(settings)
    except (ValueError, OverflowError) as error:
        raise ValueError("Invalid CHATGPT_PROMOTION_MIN_PERCENT, CHATGPT_PROMOTION_MIN_MS or "
                         "CHATGPT_PROMOTION_SLOTS environment") from error


def load_configuration(path):
    global API, PREFIX, ROOT_DNS, PC_TUN_MTU, SOURCES, POKEMON, INVENTORY_CIDR, SOURCE_MODEL, REGIONAL
    global SOURCE_LABELS, CHATGPT_SG, CHATGPT_LIANGXIN, CHATGPT_DASHO, CHATGPT_PRIORITY, CHATGPT_SOURCE_ORDER
    config = json.loads(path.read_bytes())
    fields = {"api", "verify_origin", "geo_origin", "domain", "prefix", "sources",
              "inventory_cidr", "dns_overrides"}
    if not isinstance(config, dict) or set(config) - {"probes", "pc_tun_mtu", "native_unlock_job",
                                                       "guard_downloads", "pokemon", "version", "roles",
                                                       "policy_mode", "chatgpt_ordering"} != fields:
        raise ValueError("Invalid publisher configuration keys")

    for key in ("api", "verify_origin", "geo_origin"):
        url = urlsplit(config[key])
        if (url.scheme not in ({"http", "https"} if key == "api" else {"https"})
                or not url.hostname or url.username is not None or url.password is not None
                or url.query or url.fragment or (key != "geo_origin" and url.path not in {"", "/"})):
            raise ValueError(f"Invalid {key}")
        config[key] = config[key].rstrip("/")

    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*-", config["prefix"]):
        raise ValueError("Invalid subscription prefix")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", config["domain"]):
        raise ValueError("Invalid home DNS suffix")
    names = config["sources"]
    SOURCE_MODEL = None
    REGIONAL = False
    SOURCE_LABELS = legacy_policy.LABELS
    if isinstance(names, list):
        SOURCE_MODEL = load_source_model(config)
        REGIONAL = config["policy_mode"] == "regional"
    if REGIONAL:
        SOURCE_LABELS = {row["prefix"]: row["name"] for row in SOURCE_MODEL}
    elif SOURCE_MODEL is not None:
        names = {role: next(row["source"] for row in SOURCE_MODEL if row["prefix"] == role)
                 for role in ("D", "L")}
        dedicated = next((row for row in SOURCE_MODEL if row["prefix"] == "Pokemon"), None)
        if dedicated:
            config["pokemon"] = {"source": dedicated["source"], "job": dedicated["job"]}
        SOURCE_LABELS = {"D": "Primary", "L": "Secondary", "Pokemon": "Dedicated",
                         **{row["prefix"]: row["name"] for row in SOURCE_MODEL
                            if row["prefix"] not in {"D", "L", "Pokemon"}}}
    elif any(key in config for key in ("version", "roles", "policy_mode")):
        raise ValueError("Versioned source configuration requires a source list")
    if not REGIONAL:
        (CHATGPT_SG, CHATGPT_LIANGXIN, CHATGPT_DASHO, CHATGPT_PRIORITY,
         CHATGPT_SOURCE_ORDER) = legacy_policy.pool_names(SOURCE_LABELS)
    if not REGIONAL and (not isinstance(names, dict) or set(names) != {"D", "L"}
            or any(not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name)
                   for name in names.values()) or names["D"] == names["L"]):
        raise ValueError("Invalid D/L source mapping")
    INVENTORY_CIDR = str(ip_network(config["inventory_cidr"]))
    if not config["inventory_cidr"] == INVENTORY_CIDR or ip_network(INVENTORY_CIDR).num_addresses != 1:
        raise ValueError("Inventory whitelist must identify one host")
    API = config["api"]
    PREFIX = config["prefix"]
    SOURCES = tuple(row["source"] for row in SOURCE_MODEL if row["enabled"]) if REGIONAL else (names["D"], names["L"])
    if SOURCE_MODEL is not None and not REGIONAL:
        SOURCES += tuple(row["source"] for row in SOURCE_MODEL if row["enabled"]
                         and row["prefix"] not in {"D", "L", "Pokemon"})
    ROOT_DNS = config["dns_overrides"]
    PC_TUN_MTU = config.get("pc_tun_mtu")
    derive_profiles({"dns": {"fake-ip-filter": ["+.lan", "+.local", f'+.{config["domain"]}']}},
                    ROOT_DNS, PC_TUN_MTU)
    job = config.get("native_unlock_job")
    if job is not None and (not isinstance(job, str) or not job.strip() or len(job) > 128):
        raise ValueError("Invalid native unlock job name")
    guard_downloads = config.get("guard_downloads", False)
    if type(guard_downloads) is not bool or (guard_downloads and (
            API != "http://sublinkpro:8000" or set(ROOT_DNS) != set(DOWNLOAD_PROFILES))):
        raise ValueError("Download admission requires the private Compose origin and all three shares")
    if SOURCE_MODEL is not None and not guard_downloads:
        raise ValueError("Source-list compatibility publication requires guarded downloads")
    pokemon = config.get("pokemon")
    if pokemon is not None and (not guard_downloads or not job
            or not isinstance(pokemon, dict) or set(pokemon) != {"source", "job"}
            or not isinstance(pokemon["source"], str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", pokemon["source"])
            or pokemon["source"] in SOURCES
            or not isinstance(pokemon["job"], str) or not pokemon["job"].strip()
            or len(pokemon["job"]) > 128 or pokemon["job"] == job):
        raise ValueError("Invalid guarded Pokemon source and job")
    POKEMON = pokemon
    probes = validate_settings(config["probes"], regional=REGIONAL) if "probes" in config else None
    if REGIONAL and (not probes or not {"primary", "exit"} <= probes.keys()
                     or ("health" in probes and "chatgpt" not in probes)):
        raise ValueError("Invalid regional probe configuration")
    ordering = config.get("chatgpt_ordering")
    if ordering is not None and (ordering != "stable-v1" or not REGIONAL or "health" in probes):
        raise ValueError("Stable regional ordering requires the single-target regional policy")
    if probes and "chatgpt" in probes and not (POKEMON or REGIONAL):
        raise ValueError("ChatGPT dedicated probes require the guarded three-source publisher")
    return argparse.Namespace(domain=config["domain"], geo_origin=config["geo_origin"], native_unlock_job=job,
                              verify_origin=config["verify_origin"], guard_downloads=guard_downloads,
                              probes=probes, promotion=None if REGIONAL else promotion_environment(),
                              chatgpt_ordering=ordering)


def load_source_model(config):
    regional = config.get("version") == 3 and config.get("policy_mode") == "regional"
    legacy = config.get("version") == 2 and config.get("policy_mode") == "compatibility"
    if not (legacy or regional) or "pokemon" in config:
        raise ValueError("Source lists require version 2 compatibility or version 3 regional policy")
    if regional and ("roles" in config or "native_unlock_job" in config):
        raise ValueError("Regional policy binds jobs per source, not by legacy roles")
    roles = config.get("roles")
    if legacy and (not isinstance(roles, dict) or not {"primary", "secondary"} <= roles.keys()
            or roles.keys() - {"primary", "secondary", "dedicated"}
            or any(not isinstance(value, str) for value in roles.values())
            or len(set(roles.values())) != len(roles)):
        raise ValueError("Compatibility policy supports two ordinary roles and at most one dedicated role")
    prefixes = {value: {"primary": "D", "secondary": "L", "dedicated": "Pokemon"}[role]
                for role, value in (roles or {}).items()}
    result, ids, native, labels = [], set(), set(), set()
    for row in config["sources"]:
        fields = {"id", "name", "source", "job", "enabled", "required", "purposes"}
        optional = {"chatgpt", "multiplier_limit"} if regional else {"cost", "cost_limit"}
        if (not isinstance(row, dict) or set(row) - optional != fields
                or not isinstance(row["id"], str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,47}", row["id"])
                or row["id"] in ids or row["id"] in {"script", "version", "variants", "runtime"}
                or not isinstance(row["name"], str) or not plain_group_name(row["name"])
                or row["name"] in labels or (legacy and row["name"] in {"Primary", "Secondary", "Dedicated"})
                or not isinstance(row["source"], str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", row["source"])
                or row["source"] in native or type(row["enabled"]) is not bool
                or type(row["required"]) is not bool or not isinstance(row["job"], str)
                or not row["job"].strip() or len(row["job"]) > 128):
            raise ValueError("Invalid or duplicate source declaration")
        prefix = prefixes.get(row["id"], row["id"])
        dedicated = row["purposes"] == ["chatgpt"] if regional else prefix == "Pokemon"
        if regional:
            limit = row.get("multiplier_limit")
            if (row["purposes"] not in (["ordinary"], ["chatgpt"])
                    or type(row.get("chatgpt", True)) is not bool
                    or (dedicated and not row.get("chatgpt", True))
                    or ("multiplier_limit" in row and (type(limit) not in (int, float)
                                                      or not isfinite(limit) or limit <= 0))
                    or (dedicated and "multiplier_limit" not in row)):
                raise ValueError("Invalid regional source purpose or multiplier limit")
            row = {"chatgpt": True, **row}
        elif (row["purposes"] != (["chatgpt"] if dedicated else ["ordinary"])
                or (prefix in {"D", "L"} and not (row["enabled"] and row["required"]))
                or (dedicated and not row["enabled"])
                or (not dedicated and row["job"] != config.get("native_unlock_job"))):
            raise ValueError("Unsupported source purpose, census binding or compatibility role")
        if "cost_limit" in row:
            limit, cost = row["cost_limit"], row.get("cost")
            if (type(limit) not in (int, float) or not isfinite(limit) or limit <= 0
                    or type(cost) not in (int, float) or not isfinite(cost) or not 0 < cost <= limit):
                raise ValueError("Declared cost must be known and within its configured limit")
        elif "cost" in row:
            raise ValueError("A declared cost requires its explicit limit in the same unit")
        ids.add(row["id"])
        native.add(row["source"])
        labels.add(row["name"])
        result.append(row | {"prefix": prefix})
    if regional:
        if not any(row["enabled"] and row["purposes"] == ["ordinary"] for row in result):
            raise ValueError("Regional publication requires an enabled ordinary source")
        return result
    if not set(roles.values()) <= ids:
        raise ValueError("Compatibility role references an undeclared source")
    return sorted(result, key=lambda row: ({"D": 0, "L": 1, "Pokemon": 2}.get(row["prefix"], 3), row["id"]))


def source_model_stamp():
    return snapshot_stamp([{key: value for key, value in row.items() if key != "name"}
                           for row in SOURCE_MODEL]) if SOURCE_MODEL is not None else None


def applicable_release(record):
    if record.get("source_model") != source_model_stamp():
        return {key: value for key, value in record.items() if key in {
            "round", "batch", "script", "source_integrations", "chatgpt_withdrawals", "source_commits"}}
    return record


def source_prefix(source):
    if SOURCE_MODEL is not None:
        return next(row["prefix"] for row in SOURCE_MODEL if row["source"] == source)
    return ("D", "L")[SOURCES.index(source)] if source in SOURCES else "Pokemon"


def regional_source(name):
    prefix = name.split("|", 1)[0]
    return next(row for row in SOURCE_MODEL if row["enabled"] and row["prefix"] == prefix)


def source_binding(source):
    if SOURCE_MODEL is None:
        return None
    return {key: value for key, value in next(row for row in SOURCE_MODEL if row["source"] == source).items()
            if key not in {"name", "enabled", "required"}}


def required_source(source):
    return SOURCE_MODEL is None or next(row["required"] for row in SOURCE_MODEL if row["source"] == source)


def integrated_sources(record):
    stored = record.get("source_integrations")
    if isinstance(stored, dict):
        return stored
    return {source: row.get("binding") for source, row in record.get("sources", {}).items()}


def source_integrated(record, source):
    if SOURCE_MODEL is None:
        return bool(record.get("pokemon_integration")) if POKEMON and source == POKEMON["source"] else source in record.get("sources", {})
    return source in integrated_sources(record) and integrated_sources(record)[source] == source_binding(source)


def uses_withdrawals():
    release = HOME / "guarded-release.json"
    previous = json.loads(release.read_bytes()) if release.exists() else {}
    return bool(REGIONAL or POKEMON or (HOME / WITHDRAWALS).exists() or "chatgpt_withdrawals" in previous)


class SourceFieldsUnavailable(RuntimeError):
    def __init__(self, source):
        super().__init__(f"Cannot verify original proxy fields for {source}")
        self.source = source


@contextmanager
def open_with_budget(opener, request, *, seconds=30, stop_requested=None):
    check_stop(stop_requested)
    with ExitStack() as stack:
        token = REQUEST_BUDGET.set((stack, monotonic() + seconds, stop_requested))
        stack.callback(REQUEST_BUDGET.reset, token)
        yield stack.enter_context(opener.open(request, timeout=30))


def request(url, key=None, form=None, body=None, update_hours=None, *, direct=False, limit=None,
            publication_proof=None, stop_requested=None):
    headers = {"X-API-Key": key} if key else {}
    if publication_proof is not None:
        if not direct or urlsplit(url).scheme != "https":
            raise ValueError("Publication proof requires direct HTTPS")
        headers[DOWNLOAD_PROOF_HEADER] = publication_proof
    data = None
    if form is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        data = urlencode(form).encode()
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    opener = MANAGEMENT_HTTP if key or direct else DOWNLOAD_HTTP
    with open_with_budget(opener, Request(url, data, headers),
                          **({"stop_requested": stop_requested} if stop_requested else {})) as response:
        if update_hours is not None and (
            response.headers.get("profile-update-interval") != str(update_hours)
            or "subscription-userinfo" not in response.headers
        ):
            raise ValueError("Unexpected native subscription response headers")
        payload = response.read() if limit is None else response.read(limit + 1)
        if limit is not None and len(payload) > limit:
            raise RuntimeError("Native subscription exceeds the approved download size")
        return payload


def api(key, endpoint, form=None, body=None):
    response = json.loads(request(f"{API}/api/v1/{endpoint}", key, form, body))
    if response["code"] != 200:
        raise RuntimeError(f"SublinkPro rejected {endpoint}: {response['code']}")
    return response.get("data")


def read_native(phase, read):
    """Retry only a fenced read transaction, never the native write around it."""
    for attempt in range(2):
        try:
            with closing(sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True, timeout=4.9)) as db:
                db.row_factory = sqlite3.Row
                db.execute("BEGIN")
                result = read(db)
        except sqlite3.Error as error:
            code = getattr(error, "sqlite_errorcode", None)
            symbol = getattr(error, "sqlite_errorname", "")
            retry = (attempt == 0 and type(code) is int
                     and (code & 255) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED))
            LOGGER.warning("Native SQLite read phase=%s code=%s type=%s result=%s", phase,
                           code if type(code) is int else "unknown",
                           symbol if isinstance(symbol, str)
                           and re.fullmatch(r"SQLITE_[A-Z0-9_]+", symbol) else "unknown",
                           "retry" if retry else "stopped")
            if not retry:
                raise RuntimeError(f"Native SQLite read stopped at {phase}") from None
            sleep(0.05)
        else:
            if attempt:
                LOGGER.warning("Native SQLite read phase=%s result=recovered", phase)
            return result


def inventory_rows(db, *, allow_empty_source=False, include_pokemon=False, committed_fields=False):
    sources = (*SOURCES, POKEMON["source"]) if include_pokemon else SOURCES
    # Dasho eligibility still uses latency when Pokemon is absent or excluded.
    latency_column = ", n.delay_time" if POKEMON or SOURCE_MODEL is not None else ""
    field_columns = ", n.link_port, n.clash_extra" if committed_fields else ""
    records = db.execute(
        f"""SELECT n.id, n.link, n.link_name, n.link_country, n.delay_status, n.latency_check_at
                  {latency_column}{field_columns},
                  n.speed, n.speed_status, n.speed_check_at,
                  n.unlock_summary, n.unlock_check_at, n.landing_ip, n.content_hash, a.name AS source
           FROM nodes n JOIN airports a ON n.source_id=a.id
           JOIN subcription_airports sa ON sa.airport_id=a.id
           JOIN subcriptions s ON s.id=sa.subcription_id
           WHERE a.name IN ({','.join('?' for _ in sources)}) AND s.name=?
             AND s.deleted_at IS NULL ORDER BY n.id""",
        (*sources, PREFIX + "inventory"),
    ).fetchall()
    result = {row["link_name"]: dict(row) for row in records}
    if len(result) != len(records):
        if include_pokemon:
            required = [row for row in records if row["source"] in SOURCES]
            if len({row["link_name"] for row in required}) == len(required):
                raise PokemonFieldsPending("Optional inventory contains colliding original names")
        raise RuntimeError("Native inventory contains colliding original names")
    if not allow_empty_source and {row["source"] for row in records} != set(SOURCES):
        raise RuntimeError("Native inventory is missing nodes from an enabled source")
    return result


def snapshot(*, allow_empty_source=False, include_pokemon=False, committed_fields=False):
    return read_native("inventory", partial(inventory_rows, allow_empty_source=allow_empty_source,
                                            include_pokemon=include_pokemon, committed_fields=committed_fields))


def native_inventory(members):
    return {(name, row["id"], row["link"], row["content_hash"]) for name, row in members.items()}


def committed_field_inventory(members):
    return sorted((row["id"], row.get("link_port"), row.get("clash_extra")) for row in members.values())


def original_source_settings(source):
    settings = read_native("source-settings", lambda db: db.execute(
        """SELECT url, user_agent, request_headers, download_with_proxy, proxy_link,
                  skip_tls_verify, last_run_time FROM airports WHERE name=?""",
        (source,),
    ).fetchone())
    if settings is None:
        raise RuntimeError(f"Cannot verify original proxy fields for {source}")
    return tuple(settings)


def original_proxies(members, *, degraded=None, retain=(), updates=None, settings_seen=None, stop_requested=None):
    originals = {}
    for source in sorted({node["source"] for node in members.values()}):
        check_stop(stop_requested)
        source_members = {name: node for name, node in members.items() if node["source"] == source}
        settings = original_source_settings(source)
        if settings_seen is not None:
            settings_seen[source] = settings
        nodes = sorted(native_inventory(source_members))
        fields = committed_field_inventory(source_members)

        def revision(value):
            return hashlib.sha256(json.dumps(value, ensure_ascii=False).encode()).hexdigest()

        cache_id = revision([settings, nodes, fields])
        input_id = revision([settings[:-1], nodes, fields])
        path = HOME / f"source-fields-{source}.json"
        cache = json.loads(path.read_bytes()) if path.exists() else {}
        cached = cache.get("proxies")
        matches = (cache.get("verified") is True and isinstance(cached, dict)
                   and cached.keys() == source_members.keys())
        url, user_agent, custom_headers, via_proxy, proxy_link, skip_tls_verify, _ = settings
        if skip_tls_verify or (via_proxy and not proxy_link):
            raise RuntimeError(f"Cannot verify original proxy fields for {source}")
        if source in retain:
            if not matches or cache.get("input_revision") != input_id:
                raise SourceFieldsUnavailable(source)
            originals.update(cached)
            continue
        if not matches or cache.get("revision") != cache_id:
            try:
                with (source_tunnel(proxy_link) if via_proxy else nullcontext()) as port:
                    check_stop(stop_requested)
                    data = download_source(url, user_agent, custom_headers, port,
                        **({"stop_requested": stop_requested, "cancelled": ObservationCancelled}
                           if stop_requested else {}))
            except (OSError, http.client.HTTPException):
                if matches and cache.get("input_revision") == input_id:
                    LOGGER.warning("Original source unavailable; using verified unchanged cached fields: %s", source)
                    if degraded is not None:
                        degraded.append(source)
                    originals.update(cached)
                    continue
                raise SourceFieldsUnavailable(source) from None
            except (RuntimeError, KeyError, TypeError, ValueError):
                raise RuntimeError(f"Cannot verify original proxy fields for {source}") from None
            try:
                proxies = yaml.load(data, Loader=UniqueGuardedKeys)["proxies"]
                source_proxies = {}
                for node in proxies:
                    name = node["name"]
                    if name in source_members:
                        if name in source_proxies:
                            raise ValueError("Repeated original proxy name")
                        source_proxies[name] = node
            except (KeyError, TypeError, ValueError, yaml.YAMLError):
                raise RuntimeError(f"Cannot verify original proxy fields for {source}") from None
            if set(source_proxies) != set(source_members):
                raise RuntimeError(f"Original and native proxy inventories differ for {source}")
            cache = {"revision": cache_id, "input_revision": input_id, "proxies": source_proxies,
                     "verified": True}
            if updates is not None:
                updates[path] = cache
        originals.update(cache["proxies"])
    return originals


def read_subscription(name, template_name, airports, script_id=None, private=False, guarded=False, *,
                      phase="binding"):
    def require(condition, field):
        if not condition:
            raise RuntimeError(f"Unexpected native {field} for {name}")

    def read(db):
        rows = db.execute(
            "SELECT * FROM subcriptions WHERE name=? AND deleted_at IS NULL", (name,)
        ).fetchall()
        if not rows:
            return None
        require(len(rows) == 1, "subscription identity")
        row = rows[0]
        params = (row["id"],)
        require(json.loads(row["config"]) == {"clash": f"./template/{template_name}"}, "template config")
        metadata = db.execute(
            """SELECT category, COALESCE(rule_source,''), use_proxy, COALESCE(proxy_link,''),
                      enable_include_all FROM templates WHERE name=?""", (template_name,)
        ).fetchall()
        require([tuple(item) for item in metadata] == [("clash", "", 0, "", 0)], "template metadata")
        require((row["ip_whitelist"] or "") == (INVENTORY_CIDR if private else ""), "access whitelist")
        require(row["refresh_usage_on_request"] == 1 and row["update_interval"] == UPDATE_HOURS,
                "refresh settings")
        for field in UNMANAGED_FILTERS:
            if guarded and field == "protocol_whitelist":
                require(row[field] == GUARDED_PROTOCOL, field)
            else:
                require(not row[field], field)
        sources = db.execute(
            """SELECT a.id, a.enabled FROM subcription_airports sa
               JOIN airports a ON a.id=sa.airport_id WHERE sa.subcription_id=?
               ORDER BY sa.sort, a.id""", params
        ).fetchall()
        require([tuple(source) for source in sources] == [(source, 1) for source in airports],
                "ordered sources")
        scripts = db.execute(
            "SELECT script_id FROM subcription_scripts WHERE subcription_id=? ORDER BY sort, script_id", params
        ).fetchall()
        require([item[0] for item in scripts] == ([] if script_id is None else [script_id]), "scripts")
        for table in ("subcription_nodes", "subcription_groups"):
            require(not db.execute(f"SELECT 1 FROM {table} WHERE subcription_id=?", params).fetchone(), table)
        require(not db.execute(
            "SELECT 1 FROM subscription_chain_rules WHERE subscription_id=? AND enabled=1", params
        ).fetchone(), "enabled chain rules")
        shares = db.execute(
            "SELECT id, token, expire_type, expire_at FROM subscription_shares WHERE subscription_id=? AND enabled=1",
            params,
        ).fetchall()
        require(len(shares) == 1 and shares[0]["token"] and shares[0]["expire_type"] == 0
                and shares[0]["expire_at"] is None, "enabled long-term share")
        return {"subscription_id": row["id"], "share_id": shares[0]["id"], "script_id": script_id,
                "url": f"/c/?{urlencode({'token': shares[0]['token'], 'client': 'mihomo'})}"}
    return read_native(phase, read)


def template(key, name, content, exists=False):
    if not exists:
        raise RuntimeError("Refusing to create a template during publication")
    api(key, "template/update", form={
        "filename": name, "oldname": name, "text": content,
        "category": "clash", "enableIncludeAll": "false",
    })


def managed_script(key):
    name = PREFIX + "managed"
    records = [row for row in api(key, "script/list") if row.get("name", row.get("Name")) == name]
    if len(records) != 1:
        raise RuntimeError("Existing native managed script is missing or ambiguous")
    row = records[0]
    return (row.get("id", row.get("ID")), row.get("content", row.get("Content")))


def ensure_script(key):
    source = Path(__file__).with_name("home-managed.js").read_text()
    script_id, content = managed_script(key)
    if content != source:
        raise RuntimeError("Existing native managed script is missing, ambiguous or differs")
    return script_id


def native_time(stamp):
    if not isinstance(stamp, str) or not stamp:
        return None
    try:
        time = datetime.fromisoformat(stamp)
    except ValueError:
        return None
    return time if time.tzinfo else time.replace(tzinfo=timezone(timedelta(hours=8)))


def age_window(stamp, now):
    time = native_time(stamp)
    if time is None:
        return None
    seconds = (now - time).total_seconds()
    if 0 <= seconds <= 43200:
        return int((time + timedelta(hours=12)).timestamp() * 1000)
    return None


def proxy_identity(entry, *, variant=False):
    ignored = {"name"} if variant else {"name", "client-fingerprint"}
    identity = {k: v for k, v in entry.items() if k not in ignored}
    return hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()


class UnboundProxyField(RuntimeError):
    pass


def committed_proxy_fields(entry, original, node, source):
    try:
        extra = yaml.load(node["clash_extra"], Loader=UniqueGuardedKeys) if node["clash_extra"] else {}
    except (ValueError, yaml.YAMLError):
        raise UnboundProxyField(f"Invalid native retained fields for {source}") from None
    if not isinstance(extra, dict):
        raise UnboundProxyField(f"Unexpected native retained fields for {source}")
    bound = {}
    for field, value in original.items():
        if field in entry:
            continue
        if field in extra and value == extra[field]:
            bound[field] = extra[field]
        elif field == "port" and entry["type"] == "hysteria2" and str(value) == str(node["link_port"]):
            bound[field] = node["link_port"]
        elif field == "flow" and entry["type"] == "vless" and value == "":
            bound[field] = ""  # Omitted native flow and an explicit empty flow are equivalent.
        elif field == "skip-cert-verify" and value is False:
            bound[field] = False
        elif field == "udp" and type(value) is bool and entry["type"] in {"trojan", "vless"}:
            # The native link does not record this flag; the managed profile enables UDP for these protocols.
            bound[field] = True
        else:
            raise UnboundProxyField(f"Original proxy field is not bound to the native commit: {source}")
    return bound | entry


def allocate_numbering(groups, registry):
    variants = registry.setdefault("variants", {})
    previous_schema = registry.get("version", 1)
    for source, buckets in groups.items():
        numbered = registry.setdefault(source, {})
        bindings = variants.setdefault(source, {})
        secondary = (name for bucket in bindings.values() for name in bucket.values())
        next_id = 1 + max((int(name.rsplit("|", 1)[1]) for name in (*numbered.values(), *secondary)), default=0)
        for digest, entries in buckets.items():
            first = min(entries)
            region, legacy = entries[first]
            if digest not in numbered:
                if previous_schema == 1 and legacy in numbered:
                    numbered[digest] = numbered.pop(legacy)
                else:
                    numbered[digest] = f"{source}|{region}|{next_id}"
                    next_id += 1
            base = numbered[digest]
            known = bindings.setdefault(digest, {})
            # A lone path keeps its old number across a fingerprint change.
            # Once variants coexist, preserve their separate known numbers.
            if len(known) <= 1 and len(entries) == 1:
                known.clear()
                known[first] = base
                continue
            if base not in known.values():
                known[first] = base
            for identity, (region, _) in sorted(entries.items()):
                if identity not in known:
                    known[identity] = f"{source}|{region}|{next_id}"
                    next_id += 1
    registry["version"] = 2
    return variants


def managed_proxies(proxies, members, originals, registry, now=None):
    if len(proxies) != len(members) or {node["name"] for node in proxies} != set(members):
        raise RuntimeError("Native inventory differs from the two registered sources")
    now = now if now is not None else datetime.now(UTC)
    rename = {}
    preferred = {}
    telegram = []
    retained = []
    seen = {}
    groups = {}
    prepared = []
    for entry in proxies:
        old_name = entry["name"]
        node = members[old_name]
        source = source_prefix(node["source"])
        original = originals[old_name]
        if any(key in entry and entry[key] != value for key, value in original.items()):
            if POKEMON and node["source"] == POKEMON["source"]:
                raise PokemonFieldsPending("Native rendering disagrees with the original Pokemon proxy")
            raise RuntimeError(f"Native rendering disagrees with the original {source} proxy")
        try:
            enriched = (committed_proxy_fields(entry, original, node, source)
                        if "clash_extra" in node else original | entry)
        except UnboundProxyField as error:
            if POKEMON and node["source"] == POKEMON["source"]:
                raise PokemonFieldsPending("Optional source fields are not bound to the native commit") from error
            raise RuntimeError(str(error)) from error
        digest = proxy_identity(enriched)
        identity = proxy_identity(enriched, variant=True)
        region = (node["link_country"] or "").upper()
        region = region if re.fullmatch("[A-Z]{2}", region) else "ZZ"
        choices = groups.setdefault(source, {}).setdefault(digest, {})
        choice = (region, proxy_identity(entry) if registry.get("version", 1) == 1 else "")
        choices[identity] = min(choices.get(identity, choice), choice)
        prepared.append((old_name, node, enriched, source, digest, identity))
    bindings = allocate_numbering(groups, registry)
    for old_name, node, enriched, source, digest, identity in prepared:
        name = bindings[source][digest][identity]
        rename[old_name] = name
        renamed = enriched | {"name": name}
        if name in seen:
            if seen[name] != renamed:
                raise RuntimeError("Concurrent node variants share one numbering identity")
            continue
        seen[name] = renamed
        retained.append(renamed)
        expiry = age_window(node["latency_check_at"], now)
        if expiry is not None and node["delay_status"] == "success":
            preferred[name] = expiry
            speed_expiry = age_window(node["speed_check_at"], now)
            speed = node["speed"]
            if (node["speed_status"] == "success" and speed_expiry is not None
                    and speed is not None and isfinite(speed) and speed > 0):
                telegram.append((-speed, name, min(expiry, speed_expiry)))
    for node in retained:
        if node.get("dialer-proxy") in rename:
            node["dialer-proxy"] = rename[node["dialer-proxy"]]
    return retained, preferred, [(name, until) for _, name, until in sorted(telegram)], rename


class NativeUnlockPending(RuntimeError):
    def __init__(self, message, *, category="missing_evidence"):
        super().__init__(message)
        self.category = category


def native_unlock_batch(db, job, now, after=None, *, providers=None, count=None):
    """Read the configured census after a scheduled or explicit manual run."""
    if not job:
        raise RuntimeError("Guarded publication requires native_unlock_job")
    row = db.execute(
        """SELECT id,status,started_at,completed_at,result FROM tasks
           WHERE type='speed_test' AND trigger IN ('scheduled','manual') AND name=?
           ORDER BY created_at DESC,id DESC LIMIT 1""", (job,),
    ).fetchone()
    if row is None or row[1] != "completed":
        raise NativeUnlockPending("Waiting for completed native unlock census")
    task, _, start, end, result = row
    start, end = native_time(start), native_time(end)
    try:
        summary = json.loads(result or "{}")
    except json.JSONDecodeError:
        summary = {}
    if start and end and (start < now - NATIVE_MAX_AGE or (after is not None and start < after)):
        raise NativeUnlockPending("Waiting for a current full unlock census", category="expired")
    if (not start or not end or not start <= end <= now
            or not isinstance(summary, dict) or summary.get("unlockEnabled") is not True
            or not isinstance(summary.get("unlockProviders"), list)
            or not all(service in summary["unlockProviders"]
                       for service in (providers or AI_SERVICE.values()))
            or (count is not None and (summary.get("total") != count
                or db.execute("SELECT total FROM tasks WHERE id=?", (task,)).fetchone()[0] != count))):
        raise NativeUnlockPending("Waiting for a current full unlock census", category="incomplete_census")
    return task, start, end


def verify_native_census(db, job, batch, airport_ids, members, services, *, primary_url=None):
    task, start, end = batch
    rows = db.execute(
        """SELECT j.id, j.profile_id, j.scope, j.airport_ids, j.groups, j.tags,
                  j.update_before_check, j.updated_at AS job_at, p.updated_at AS profile_at,
                  p.mode, p.include_handshake, p.detect_country, p.detect_unlock,
                  p.unlock_providers, p.latency_url, p.landing_ip_url, p.test_url, p.timeout
           FROM node_check_jobs j JOIN node_check_profiles p ON j.profile_id=p.id
           WHERE j.name=? AND j.enabled=1""", (job,),
    ).fetchall()
    if len(rows) != 1:
        raise NativeUnlockPending("Native census job is not independently configured")
    row = rows[0]
    try:
        reported_ids = json.loads(row["airport_ids"])
        correct_scope = (row["scope"] == "filtered" and isinstance(reported_ids, list)
                         and len(reported_ids) == len(airport_ids) and set(reported_ids) == airport_ids
                         and not json.loads(row["groups"] or "[]") and not json.loads(row["tags"] or "[]"))
    except (ValueError, TypeError):
        correct_scope = False
    profile_at = native_time(row["profile_at"])
    job_at = native_time(row["job_at"])
    # Synchronous source updates precede the census; commit and node coverage still bind its inputs.
    if (not correct_scope or row["mode"] != "tcp"
            or (primary_url is not None and row["latency_url"] != primary_url)
            or any(row[k] != 1 for k in ("include_handshake", "detect_country", "detect_unlock"))
            or not set(services) <= set((row["unlock_providers"] or "").split(","))
            or profile_at is None or profile_at > start or job_at is None
            or job_at > end + timedelta(seconds=2)):
        raise NativeUnlockPending("Native census scope or settings do not match its receipt")
    # Native receipts have totals, not node IDs. Require the matching inventory and
    # per-node timestamps, and refuse attribution if another native check overlapped.
    floor = start.replace(microsecond=0)
    for node in members.values():
        stamps = [native_time(node[key]) for key in ("latency_check_at", "unlock_check_at")]
        if not all(stamp is not None and floor <= stamp <= end for stamp in stamps):
            raise NativeUnlockPending("Native census does not cover the current inventory", category="incomplete_census")
    for other_start, other_end in db.execute(
        "SELECT started_at,completed_at FROM tasks WHERE type='speed_test' AND id!=? AND started_at IS NOT NULL",
        (task,),
    ):
        began, finished = native_time(other_start), native_time(other_end)
        if began is not None and began <= end and (finished is None or finished >= floor):
            raise NativeUnlockPending("Overlapping native checks obscure census membership")
    return row


def pokemon_inputs(db, members, now, cycle, previous=None, *, primary_url=None):
    source, job = POKEMON["source"], POKEMON["job"]
    current = {name: row for name, row in members.items() if row["source"] == source}
    airport = db.execute(
        f"SELECT id,success_count,last_run_time,{SOURCE_SETTINGS} FROM airports WHERE name=? AND enabled=1",
        (source,),
    ).fetchall()
    if len(airport) != 1 or not current:
        raise NativeUnlockPending("No complete Pokemon inventory")
    airport_id, count, updated, *settings = airport[0]
    if (count != len(current) or {row["id"] for row in current.values()} !=
            {row[0] for row in db.execute("SELECT id FROM nodes WHERE source_id=?", (airport_id,))}):
        raise NativeUnlockPending("Pokemon inventory differs from its committed count")
    batch = native_unlock_batch(db, job, now, cycle - timedelta(hours=1),
                                providers=("openai",), count=count)
    task, start, end = batch
    row = verify_native_census(db, job, batch, {airport_id}, current, ("openai",), primary_url=primary_url)
    commit = db.execute(
        """SELECT id,status,started_at,completed_at,message,trigger FROM tasks
           WHERE type='sub_update' AND name=? ORDER BY created_at DESC,id DESC LIMIT 1""",
        (source,),
    ).fetchone()
    if commit is None:
        raise NativeUnlockPending("Waiting for Pokemon source commit")
    began, finished, observed = (native_time(stamp) for stamp in
                                 (commit["started_at"], commit["completed_at"], updated))
    if commit["status"] in ("error", "failed", "cancelled"):
        raise NativeUnlockPending("Pokemon source update failed", category="source_update_failed")
    if finished and finished < max(cycle - timedelta(hours=1), now - NATIVE_MAX_AGE):
        raise NativeUnlockPending("Pokemon source commit is not current", category="expired")
    if (commit["status"] != "completed" or not SOURCE_COMPLETE.fullmatch(commit["message"] or "")
            or not all((began, finished, observed))
            or not max(cycle - timedelta(hours=1), now - NATIVE_MAX_AGE) <= finished <= start
            or not began <= observed <= start or not began <= finished
            or (commit["trigger"] != "scheduled" and observed > finished)):
        raise NativeUnlockPending("Pokemon source commit is not current")
    source_inputs = [airport_id, settings, sorted(native_inventory(current))]
    source_settings = snapshot_stamp(source_inputs)
    if (previous and previous.get("task") == commit["id"]
            and previous.get("source_settings", source_settings) != source_settings):
        raise NativeUnlockPending("Pokemon inputs changed without a new native source commit")
    return ((task, start.replace(microsecond=0), end),
            {"input": snapshot_stamp([*source_inputs, tuple(row)]), "source_settings": source_settings,
             "at": finished.isoformat(), "task": commit["id"],
             "observed": snapshot_stamp(sorted(
                 (node["id"], *(node[k] for k in ("latency_check_at", "delay_time", "delay_status",
                                                  "landing_ip", "unlock_check_at", "unlock_summary")))
                 for node in current.values()))})


def guarded_inputs(job, phase, *, after=None, include_pokemon=None, diagnostics=None, primary_url=None,
                   excluded_sources=()):
    now = datetime.now(UTC)
    path = HOME / "guarded-release.json"
    previous_release = json.loads(path.read_bytes()) if path.is_file() else {}
    raw_previous = previous_release.get("sources", {})
    previous = {source: receipt for source, receipt in raw_previous.items()
                if source in {*SOURCES, *((POKEMON["source"],) if POKEMON else ())}
                and receipt.get("binding") == source_binding(source)}

    def read(db):
        try:
            members = inventory_rows(db, allow_empty_source=True, committed_fields=bool(POKEMON or SOURCE_MODEL is not None),
                                     include_pokemon=bool(POKEMON and include_pokemon is not False))
        except PokemonFieldsPending:
            if include_pokemon:
                raise
            if diagnostics is not None:
                diagnostics["optional_source"] = "inventory_conflict"
            members = inventory_rows(db, allow_empty_source=True, committed_fields=bool(POKEMON or SOURCE_MODEL is not None))
        jobs = {}
        for source in SOURCES:
            binding = source_binding(source)["job"] if REGIONAL else job
            jobs.setdefault(binding, []).append(source)
        batches = {}
        for binding, names in jobs.items():
            services = ("openai",) if REGIONAL else AI_SERVICE.values()
            try:
                receipt = native_unlock_batch(db, binding, now, after, providers=services)
            except NativeUnlockPending:
                if not REGIONAL or any(required_source(s) or not source_integrated(previous_release, s)
                                       for s in names):
                    raise
                if diagnostics is not None:
                    diagnostics.setdefault("absent_sources", []).extend(names)
                continue
            batches.update(dict.fromkeys(names, receipt))
        if not batches:
            raise NativeUnlockPending("No completed source census")
        batch = next(iter(batches.values()))
        start = batch[1]
        local = start.astimezone(timezone(timedelta(hours=8)))
        cycle = local.replace(hour=local.hour // 6 * 6, minute=0, second=0, microsecond=0)
        global_settings = [tuple(row) for row in db.execute(
            """SELECT key,value FROM system_settings WHERE key IN (
                   'global_node_name_whitelist','global_node_name_blacklist',
                   'global_protocol_whitelist','global_protocol_blacklist',
                   'global_node_name_preprocess','cross_airport_dedup_enabled') ORDER BY key"""
        )]
        if REGIONAL and any(row[1] < cycle or row[2] >= cycle + timedelta(hours=6)
                            for row in batches.values()):
            raise NativeUnlockPending("Source censuses belong to different publication cycles")
        sources, degraded, attempts, airport_ids = {}, [], [], {}
        census_members = dict(members)

        def read_source(source):
            start = batches[source][1]
            airports = db.execute(
                f"SELECT id, success_count, last_run_time, {SOURCE_SETTINGS} "
                "FROM airports WHERE name=? AND enabled=1", (source,)
            ).fetchall()
            if len(airports) != 1:
                raise RuntimeError("Expected exactly one enabled native source")
            airport, expected, stamp, *settings = airports[0]
            airport_ids[source] = airport
            current = {name: row for name, row in members.items() if row["source"] == source}
            actual = {row[0] for row in db.execute("SELECT id FROM nodes WHERE source_id=?", (airport,))}
            if len(actual) != expected or actual != {row["id"] for row in current.values()}:
                raise NativeUnlockPending("Native source committed count and inventory disagree")
            if SOURCE_MODEL is not None and not actual:
                raise NativeUnlockPending("Source has no committed paths")

            latest = db.execute(
                """SELECT id,status,started_at,completed_at,message,trigger FROM tasks
                   WHERE type='sub_update' AND name=? ORDER BY created_at DESC,id DESC LIMIT 1""",
                (source,),
            ).fetchone()
            if latest is None or latest["status"] not in ("completed", "error", "failed", "cancelled"):
                raise NativeUnlockPending("Waiting for source update terminal evidence")
            message = latest["message"] if isinstance(latest["message"], str) else ""
            began, ended = native_time(latest["started_at"]), native_time(latest["completed_at"])
            if began is None or ended is None or not began <= ended <= start:
                raise NativeUnlockPending("Waiting for source update completed before the unlock census")
            complete = latest["status"] == "completed" and SOURCE_COMPLETE.fullmatch(message)
            incomplete = (latest["status"] == "completed" and message.endswith(SOURCE_INCOMPLETE)
                          and SOURCE_COMPLETE.fullmatch(message.removesuffix(SOURCE_INCOMPLETE) + ")"))
            failed = latest["status"] in ("error", "failed", "cancelled")
            # The scheduler records its own run time after either success or failure and resets it
            # on re-registration. Only the exact successful task can establish freshness.
            stamp_time = native_time(stamp)
            observed = (stamp_time is not None and began <= stamp_time <= start
                        and (latest["trigger"] == "scheduled" or stamp_time <= ended))
            fingerprint = snapshot_stamp([airport, settings, global_settings, sorted(native_inventory(current))])
            receipt = previous.get(source) or {}
            if SOURCE_MODEL is not None:
                fingerprint = snapshot_stamp([fingerprint, source_binding(source)])
                prior_task = previous_release.get("source_commits", {}).get(
                    source, raw_previous.get(source, {}).get("task"))
                if source not in previous and latest["id"] == prior_task:
                    raise NativeUnlockPending("New source identity requires a new native source commit")
            if complete and observed and max(cycle, now - NATIVE_MAX_AGE) <= ended:
                if latest["id"] == receipt.get("task") and fingerprint != receipt.get("input"):
                    raise NativeUnlockPending("Source inputs changed without a new native source commit")
                sources[source] = {"input": fingerprint, "at": ended.isoformat(), "task": latest["id"]}
            else:
                verified = native_time(receipt.get("at"))
                if (not (complete or incomplete or failed) or receipt.get("input") != fingerprint
                        or verified is None or not now - NATIVE_MAX_AGE <= verified <= ended
                        or (complete and latest["id"] != receipt.get("task"))
                        or (not complete and verified > began)):
                    raise NativeUnlockPending("Native source completeness is not verified")
                sources[source] = receipt
                degraded.append(source)
            if SOURCE_MODEL is not None:
                sources[source] = sources[source] | {"binding": source_binding(source)}
            attempts.append([source, fingerprint, stamp, tuple(latest)])
        for source in SOURCES:
            if source not in batches:
                members = {name: row for name, row in members.items() if row["source"] != source}
                continue
            try:
                read_source(source)
            except NativeUnlockPending:
                if required_source(source) or not source_integrated(previous_release, source):
                    raise
                members = {name: row for name, row in members.items() if row["source"] != source}
                sources.pop(source, None)
                if source in degraded:
                    degraded.remove(source)
                if diagnostics is not None:
                    diagnostics.setdefault("absent_sources", []).append(source)
            if source in excluded_sources or (REGIONAL and source in degraded and not required_source(source)
                                              and source_integrated(previous_release, source)):
                if required_source(source) or not source_integrated(previous_release, source):
                    raise NativeUnlockPending("Cannot exclude a required or unintegrated source")
                members = {name: row for name, row in members.items() if row["source"] != source}
                sources.pop(source, None)
                if source in degraded:
                    degraded.remove(source)
        # Include the latest attempts/commits, even if using previously verified input.
        dl_batch = (batch[0], start.replace(microsecond=0), batch[2])
        if REGIONAL:
            dl_batch = {}
            for binding, names in jobs.items():
                if names[0] not in batches:
                    continue
                whole = {name: row for name, row in census_members.items() if row["source"] in names}
                try:
                    verified = native_unlock_batch(db, binding, now, after, providers=("openai",), count=len(whole))
                    if verified != batches[names[0]] or not set(names) <= airport_ids.keys():
                        raise NativeUnlockPending("Regional census binding changed")
                    scope = verify_native_census(db, binding, verified, {airport_ids[s] for s in names}, whole,
                                                 ("openai",), primary_url=primary_url)
                except NativeUnlockPending as error:
                    if (any(required_source(s) or not source_integrated(previous_release, s) for s in names)
                            or error.category not in {"expired", "incomplete_census"}):
                        raise
                    members = {name: row for name, row in members.items() if row["source"] not in names}
                    for source in names:
                        sources.pop(source, None)
                    if diagnostics is not None:
                        diagnostics.setdefault("absent_sources", []).extend(names)
                    continue
                task, began, ended = verified
                for source in names:
                    if source not in sources:
                        continue
                    dl_batch[source] = (task, began.replace(microsecond=0), ended)
                    sources[source].update(
                        census={"task": task, "start": began.isoformat(), "end": ended.isoformat()},
                        chatgpt_observed=snapshot_stamp([tuple(scope), sorted(
                            (row["id"], row["latency_check_at"], row["delay_time"], row["delay_status"],
                             row["unlock_check_at"], row["unlock_summary"], row["landing_ip"])
                            for row in whole.values() if row["source"] == source)]))
        elif POKEMON or SOURCE_MODEL is not None:
            required = {name: row for name, row in census_members.items() if row["source"] in SOURCES}
            verified = native_unlock_batch(db, job, now, after, count=len(required))
            scope = verify_native_census(db, job, verified, set(airport_ids.values()), required, AI_SERVICE.values(),
                                         primary_url=primary_url)
            for source in SOURCES:
                if source not in sources:
                    continue
                sources[source] = sources[source] | {
                    "chatgpt_full_census": True,
                    "chatgpt_observed": snapshot_stamp([
                        tuple(scope), [str(value) for value in dl_batch],
                        sorted((row["id"], row["latency_check_at"], row["delay_time"], row["delay_status"],
                                row["unlock_check_at"], row["unlock_summary"], row["landing_ip"])
                               for row in members.values() if row["source"] == source),
                    ]),
                }
        if POKEMON:
            source = POKEMON["source"]
            optional = None
            if include_pokemon is not False:
                try:
                    optional, receipt = pokemon_inputs(db, members, now, cycle, previous.get(source),
                                                       primary_url=primary_url)
                except NativeUnlockPending as error:
                    if include_pokemon:
                        raise
                    if diagnostics is not None:
                        diagnostics.setdefault("optional_source", error.category)
                else:
                    if (SOURCE_MODEL is not None and source not in previous
                            and receipt["task"] == raw_previous.get(source, {}).get("task")):
                        raise NativeUnlockPending("New dedicated identity requires a new native source commit")
                    if SOURCE_MODEL is not None:
                        receipt["binding"] = source_binding(source)
                    sources[source] = receipt
            if optional is None:
                members = {name: row for name, row in members.items() if row["source"] != source}
            dl_batch = {**dict.fromkeys(SOURCES, dl_batch), source: optional}
        evidence = [attempts, sources, degraded, [str(item) for item in batch]]
        if REGIONAL:
            evidence.extend([sorted(native_inventory(census_members)), committed_field_inventory(census_members)])
        if POKEMON:
            evidence.extend([dl_batch[source] and [str(item) for item in dl_batch[source]],
                             committed_field_inventory(members)])
        evidence.append(sorted(
            (row["id"], row["unlock_check_at"], row["unlock_summary"], row["landing_ip"])
            for row in members.values()
        ))
        revision = snapshot_stamp(evidence)
        return members, dl_batch, sources, degraded, revision

    return read_native(phase, read)


def native_ai_observations(proxies, aliases, members, now, *, batch=None, exits=None,
                           legacy_census=(True, False), diagnostics=None,
                           chatgpt_denied=None, prospective=False, path_diagnostics=None):
    paths = explicit_paths(proxies)
    exits = exits or {}
    latest = {}
    latest_details = {}
    verdicts = {}
    latency_verdicts = {}
    conflicts = set()
    for source, name in aliases.items():
        row = members[source]
        if REGIONAL and name not in paths:
            continue
        if REGIONAL and (row["source"] != regional_source(name)["source"] or not regional_source(name)["chatgpt"]):
            conflicts.add(name)
            continue
        if REGIONAL:
            qualified = False
        expiry = age_window(row["unlock_check_at"], now)
        detail = None
        if path_diagnostics is not None and name in paths and (
                name in path_diagnostics or len(path_diagnostics) < stability_shadow.MAX_PATHS):
            detail = {"identity": paths[name][1], "reason": "native_evidence_missing_or_expired",
                      "latency_ms": row.get("delay_time"), "latency_status": row.get("delay_status")}
            path_diagnostics[name] = detail
        if name not in paths or expiry is None:
            if REGIONAL:
                conflicts.add(name)
            continue
        path, identity = paths[name]
        receipt = batch.get(row["source"]) if isinstance(batch, dict) else batch
        optional = POKEMON and row.get("source") == POKEMON["source"]
        observed = None
        if receipt is not None:
            stamp_time = native_time(row["unlock_check_at"])
            if not receipt[1] <= stamp_time <= receipt[2] or len(path) != 1:
                # The native job tests a node link, not a publisher-defined multi-hop path.
                if REGIONAL:
                    conflicts.add(name)
                continue
            observed = exits.get(identity)
        if not REGIONAL:
            required, limit = legacy_policy.native_region_limit(name, DASHO_NATIVE_MAX_MS)
        if not REGIONAL and limit and chatgpt_denied is not None and receipt is not None:
            latency_at = native_time(row.get("latency_check_at"))
            latency = row.get("delay_time")
            if (latency_at is not None and receipt[1] <= latency_at <= receipt[2]
                    and (row.get("delay_status") == "failed" or
                         (row.get("delay_status") == "success" and type(latency) in (int, float)))):
                denied = row["delay_status"] == "failed" or not isfinite(latency) or not 0 < latency < limit
                verdict = (latency_at.timestamp(), denied)
                latency_verdicts[name] = max(latency_verdicts.get(name, (0, False)), verdict)
        try:
            payload = json.loads(row["unlock_summary"] or "{}")
        except json.JSONDecodeError:
            if REGIONAL:
                conflicts.add(name)
            continue
        results = payload.get("providers") if isinstance(payload, dict) else None
        for result in results if isinstance(results, list) else ():
            if not isinstance(result, dict):
                continue
            provider = result.get("provider")
            if provider not in AI_SERVICE.values() or (optional and provider != "openai"):
                continue
            status = result.get("status")
            if diagnostics is not None and status != "available":
                category = status if status in ("unknown", "error", "partial", "restricted", "unavailable") else "unknown"
                counts = diagnostics.setdefault(row.get("source", "unknown"), {}).setdefault(provider, {})
                counts[category] = counts.get(category, 0) + 1
            region = result.get("region")
            region = region.strip().upper() if isinstance(region, str) else None
            if REGIONAL:
                source_config = regional_source(name)
                if not source_config["chatgpt"] or receipt is None or provider != "openai":
                    continue
                latency = row.get("delay_time")
                measured = native_time(row.get("latency_check_at"))
                if (status != "available" or region not in REGIONAL_LIMITS
                        or row["delay_status"] != "success" or type(latency) not in (int, float)
                        or not 0 < latency < REGIONAL_LIMITS[region]
                        or not measured or not receipt[1] <= measured <= receipt[2]
                        or (source_config["purposes"] == ["chatgpt"]
                            and (not row["landing_ip"] or not prospective and observed != row["landing_ip"]))):
                    conflicts.add(name)
                    continue
                until = min(expiry, age_window(row["latency_check_at"], now) or 0)
                if not until:
                    conflicts.add(name)
                    continue
                item = Observation(identity, provider, until - 12 * HOUR, until - 12 * HOUR,
                                   "success", region, native_name=name, latency_ms=latency)
                key = name, provider
                if key in latest and latest[key].exit_country != region:
                    conflicts.add(name)
                if key not in latest or item.observed_at < latest[key].observed_at:
                    latest[key] = item
                qualified = True
                if detail is not None:
                    detail.update(reason="native_qualified", region=region)
                continue
            if chatgpt_denied is not None and provider == "openai" and receipt is not None:
                explicit = status in ("restricted", "unavailable")
                available = status == "available" and re.fullmatch(r"[A-Z]{2}", region or "")
                if explicit or available:
                    verdicts[name] = max(verdicts.get(name, (0, False)),
                                         (expiry, explicit or region != required))
            country, ceiling, full, allow_mismatch = legacy_policy.native_requirements(
                name, provider, optional, POKEMON, legacy_census, DASHO_NATIVE_MAX_MS)
            if ((optional and not prospective and (not observed or observed != row["landing_ip"]))
                    or (receipt is not None and observed and row["landing_ip"] and observed != row["landing_ip"]
                        and not allow_mismatch)):
                if detail is not None:
                    detail["reason"] = "native_exit_binding_rejected"
                continue
            if ceiling:
                latency_at = native_time(row["latency_check_at"])
                latency = row["delay_time"]
                if (not full or receipt is None or row["delay_status"] != "success"
                        or type(latency) not in (int, float)
                        or not 0 < latency < ceiling
                        or latency_at is None or not receipt[1] <= latency_at <= receipt[2]):
                    if detail is not None:
                        detail["reason"] = ("native_latency_or_path_binding_rejected" if optional
                                            else "native_latency_or_census_rejected")
                    continue
                stamp = min(expiry, age_window(row["latency_check_at"], now) or 0) - 12 * HOUR
                if stamp <= 0:
                    continue
            else:
                stamp = expiry - 12 * HOUR
            status = "success" if status == "available" and (not country or region == country) else "failed"
            if detail is not None and provider == "openai":
                detail["reason"] = "native_openai_qualified" if status == "success" else "native_openai_or_region_rejected"
            # The measured path can be shared, but native unlock belongs to this source alias.
            key = name, provider
            item = Observation(identity, provider, stamp, stamp, status, region, native_name=name,
                               latency_ms=row["delay_time"] if country == "SG" else None)
            prior = latest.get(key)
            if prior is None or stamp > prior.observed_at:
                latest[key] = item
                conflicts.discard(name)
                if detail is not None and provider == "openai":
                    latest_details[name] = dict(detail)
            elif stamp == prior.observed_at and item != prior:
                latest[key] = Observation(identity, provider, stamp, stamp, "failed", native_name=name)
                if provider == "openai":
                    conflicts.add(name)
                if detail is not None and provider == "openai":
                    latest_details[name] = dict(detail, reason="native_conflicting_results")
        if REGIONAL:
            if not qualified:
                conflicts.add(name)
            if detail is not None and name in conflicts:
                detail["reason"] = "native_not_qualified"
    if path_diagnostics is not None:
        path_diagnostics.update(latest_details)
    if chatgpt_denied is not None:
        chatgpt_denied.update(name for name, (_, denied) in verdicts.items() if denied)
        chatgpt_denied.update(name for name, (_, denied) in latency_verdicts.items() if denied)
        chatgpt_denied.update(conflicts)
    return [item for item in latest.values() if not REGIONAL or item.native_name not in conflicts]


def groups(targets, proxies, *, managed):
    names = [node["name"] for node in proxies]
    default = DEFAULT if managed else LEGACY_DEFAULT
    direct = DIRECT_GROUP if managed else LEGACY_DIRECT
    telegram = TELEGRAM_GROUP if managed else LEGACY_TELEGRAM
    ai = AI if managed else LEGACY_AI
    health = {"url": "https://www.gstatic.com/generate_204", "interval": 300, "lazy": False}
    options = [default, MANUAL]
    result = [
        {"name": default, "type": "fallback", "proxies": ["__HOME_PREFERRED_GROUP__", BASE], **health},
        {"name": PREFERRED, "type": "url-test", "proxies": ["__HOME_PREFERRED__"], **health},
        {"name": BASE, "type": "url-test", "proxies": names or ["REJECT"], **health},
        {"name": MANUAL, "type": "select", "proxies": names or ["REJECT"]},
    ]
    for name in sorted(targets - BUILTIN_TARGETS - {default}):
        members = options
        if name in ai:
            members = ["REJECT"]
        elif name == direct:
            members = ["DIRECT"]
        elif name == telegram:
            result.append({"name": name, "type": "fallback", "proxies": ["__HOME_TELEGRAM__", default],
                           **health})
            continue
        result.append({"name": name, "type": "select", "proxies": members})
    return result


def rule_target_index(fields):
    index = len(fields) - 1
    while index > 1 and fields[index] in {"no-resolve", "src"}:
        index -= 1
    return index


def rule_targets(rules):
    targets = set()
    for rule in rules:
        fields = rule.split(",")
        targets.add(fields[rule_target_index(fields)])
    return targets


def candidate(bundle, proxies, preferred, telegram, domain, geo_origin, *, managed=False):
    rules = bundle["rules"]
    if managed:
        rules = []
        for rule in bundle["rules"]:
            fields = rule.split(",")
            index = rule_target_index(fields)
            if fields[index] in ORDINARY_TARGETS:
                fields[index] = DEFAULT
            rules.append(",".join(fields))
    targets = rule_targets(rules)
    strict = AI | {TELEGRAM_GROUP} if managed else LEGACY_AI | {LEGACY_TELEGRAM}
    if not strict <= targets:
        raise ValueError("Missing protected subscription rule targets")
    if managed and ("Claude" in targets or any(not plain_group_name(name) for name in targets - BUILTIN_TARGETS)):
        raise ValueError("Managed rule targets require approved plain group names")
    return {
        "mode": "rule",
        "ipv6": False,
        "unified-delay": False,
        "dns": {
            "enable": True, "enhanced-mode": "fake-ip",
            "default-nameserver": ["223.5.5.5", "119.29.29.29"],
            "nameserver": ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
            "fake-ip-filter": ["+.lan", "+.local", f"+.{domain}"],
        },
        "profile": {"store-selected": True, "store-fake-ip": True},
        "geox-url": {kind: f"{geo_origin}/{filename}" for kind, filename in GEO.items()},
        "geodata-mode": False,
        "proxies": proxies,
        "proxy-groups": groups(targets, proxies, managed=managed),
        "rule-providers": bundle["rule-providers"],
        "rules": rules,
        "x-home-preferred": preferred,
        "x-home-telegram": ",".join(f"{name}|{until}" for name, until in telegram),
    }


def derive_profiles(common, dns_overrides, pc_tun_mtu=None):
    if not isinstance(dns_overrides, dict):
        raise TypeError("Expected OpenClash and FlClash target settings")
    roots = (*ROOTS, PHONE) if PHONE in dns_overrides else ROOTS
    if set(dns_overrides) != set(roots):
        raise ValueError("Expected OpenClash and FlClash target settings")
    if pc_tun_mtu is not None and (PHONE not in roots or type(pc_tun_mtu) is not int
                                  or not 1280 <= pc_tun_mtu <= 9000):
        raise ValueError("PC TUN MTU requires a separate phone target and an integer in 1280..9000")
    result = {}
    for kind in roots:
        profile = deepcopy(common)
        overrides = dns_overrides[kind]
        if not isinstance(overrides, dict) or set(overrides) - {"fake-ip-filter"}:
            raise ValueError(f"Unsupported DNS override for {kind}")
        if "fake-ip-filter" in overrides:
            exemptions = overrides["fake-ip-filter"]
            if (not isinstance(exemptions, list)
                    or not all(isinstance(item, str) and item for item in exemptions)
                    or not set(common["dns"]["fake-ip-filter"]) <= set(exemptions)):
                raise ValueError(f"Invalid or incomplete fake-IP exemptions for {kind}")
            profile["dns"]["fake-ip-filter"] = list(exemptions)
        if kind == "flclash" and pc_tun_mtu is not None:
            profile.setdefault("tun", {})["mtu"] = pc_tun_mtu
        result[kind] = profile
    return result


def rendered_profile(template, preferred, telegram=()):
    config = deepcopy(template)
    del config["x-home-preferred"]
    managed_telegram = "x-home-telegram" in config
    config.pop("x-home-telegram", None)
    for group in config["proxy-groups"]:
        if group["name"] == PREFERRED:
            group["proxies"] = preferred or ["REJECT"]
        elif group["name"] in {DEFAULT, LEGACY_DEFAULT}:
            group["proxies"] = [PREFERRED, BASE] if preferred else [BASE]
        elif group["name"] in {TELEGRAM_GROUP, LEGACY_TELEGRAM} and managed_telegram:
            group["proxies"] = [*telegram, DEFAULT if group["name"] == TELEGRAM_GROUP else LEGACY_DEFAULT]
    return config


def snapshot_stamp(wire):
    return "h" + hashlib.sha256(json.dumps(
        wire, ensure_ascii=True, separators=(",", ":"), sort_keys=True, allow_nan=False,
    ).encode("ascii")).hexdigest()


def native_json_numbers(value):
    # JavaScript serializes integral floats as integers; sign what it actually emits.
    if type(value) is float and value.is_integer():
        return int(value)
    if isinstance(value, list):
        return [native_json_numbers(item) for item in value]
    if isinstance(value, dict):
        return {key: native_json_numbers(item) for key, item in value.items()}
    return value


def plain_group_name(name):
    return name == name.strip() and all(part.isalpha() for part in name.split(" "))


def guarded_template(profile, node_until, group_until, *, pokemon_policy=False, chatgpt_priority=None,
                     chatgpt_groups=None):
    """Keep the unprocessed native YAML safe even when both scripts fail."""
    if any(key in profile for key in ("proxy-providers", "x-home-snapshot",
                                      "x-home-preferred", "x-home-telegram")):
        raise ValueError("Guarded profiles require explicit, resolved node and group lists")
    nodes = {node["name"] for node in profile["proxies"]}
    if len(nodes) != len(profile["proxies"]) or nodes != set(node_until):
        raise ValueError("Guarded profile requires one expiry per explicit node")
    groups_by_name = {group["name"]: group for group in profile["proxy-groups"]}
    if len(groups_by_name) != len(profile["proxy-groups"]) or nodes & set(groups_by_name):
        raise ValueError("Conflicting proxy and group names")
    if (nodes | set(groups_by_name)) & {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"}:
        raise ValueError("Reserved proxy name")
    if any(not plain_group_name(name) for name in groups_by_name):
        raise ValueError("Managed proxy group names must be plain words")
    if any(name not in groups_by_name or set(expiries) - nodes or
           not set(expiries) <= set(groups_by_name[name]["proxies"])
           for name, expiries in group_until.items()):
        raise ValueError("Unexpected group eligibility entry")
    for name in AI & set(groups_by_name):
        root = groups_by_name[name]
        members = root["proxies"]
        expiry = group_until.get(name, {})
        if REGIONAL and name == CHATGPT:
            if not set(REGIONAL_POOLS.values()) & groups_by_name.keys():
                if (root["type"] != "fallback" or
                        (set(members) != set(expiry) if expiry else members != ["REJECT"])
                        or len(members) != len(set(members))
                        or any(expiry[n] > node_until[n] for n in expiry)):
                    raise ValueError("Invalid direct regional membership")
                seen = set(expiry)
                continue
            if root["type"] != "fallback" or members != list(REGIONAL_POOLS.values()) or expiry:
                raise ValueError("Regional policy requires ordered SG and US pools")
            seen = set()
            for pool_name in members:
                pool = groups_by_name[pool_name]
                eligible = group_until[pool_name]
                leaves = pool["proxies"]
                if (pool["type"] != "url-test" or len(leaves) != len(set(leaves))
                        or (set(leaves) != set(eligible) if eligible else leaves != ["REJECT"])
                        or seen & eligible.keys() or any(eligible[n] > node_until[n] for n in eligible)):
                    raise ValueError("Invalid regional pool membership")
                seen.update(eligible)
        elif root["type"] == "fallback":
            full_names = f"{name} {SOURCE_LABELS['D']}" in groups_by_name
            expected = [(f"{name} {SOURCE_LABELS[src] if full_names else src}",
                         SOURCE_LABELS[src] if full_names else src,
                         "fallback" if pokemon_policy and name == CHATGPT and src == "D" else "url-test")
                        for src in ("D", "L")]
            if full_names and name == CHATGPT and CHATGPT_SG in groups_by_name:
                expected.insert(0, (CHATGPT_SG, SOURCE_LABELS["Pokemon"], "fallback"))
            if name == CHATGPT and chatgpt_priority is not None:
                order = [*chatgpt_priority, CHATGPT_DASHO]
                if (tuple(chatgpt_priority) not in (CHATGPT_PRIORITY, CHATGPT_PRIORITY[::-1])
                        or not full_names):
                    raise ValueError("Invalid confirmed ChatGPT source priority")
                if chatgpt_groups is not None:
                    if (len(chatgpt_groups) != 3 or set(chatgpt_groups) != {*CHATGPT_PRIORITY, CHATGPT_DASHO}):
                        raise ValueError("Invalid confirmed three-source ChatGPT ranking")
                    order = chatgpt_groups
                expected = sorted(((pool, source, "fallback") for pool, source, _ in expected),
                                  key=lambda row: order.index(row[0]))
            if members != [pool for pool, _, _ in expected] or expiry:
                raise ValueError("Strict groups require independent ordered source pools")
            for pool_name, source, kind in expected:
                pool = groups_by_name.get(pool_name, {})
                leaves = pool.get("proxies", [])
                eligible = group_until.get(pool_name, {})
                if (pool.get("type") != kind or not leaves
                        or len(set(leaves)) != len(leaves)
                        or (leaves != ["REJECT"] and (
                            set(leaves) != set(eligible) or
                            any(node not in nodes or not node.startswith(source + "|") for node in leaves)))
                        or (leaves == ["REJECT"] and eligible)):
                    raise ValueError("Strict source pools require individual eligible node members")
        elif (root["type"] != "select" or
              (members != ["REJECT"] and (not members or set(members) != set(expiry)))):
            raise ValueError("Strict groups require individual eligible node members")
    for group in groups_by_name.values():
        if not group["proxies"] or any(group.get(k) for k in ("use", "include-all", "include-all-proxies",
                                                             "include-all-providers")):
            raise ValueError("Guarded groups cannot use automatic membership")
    dependencies = {
        node["name"]: [node["dialer-proxy"]] if node.get("dialer-proxy") else []
        for node in profile["proxies"]
    }
    if any(set(members) - nodes for members in dependencies.values()):
        raise ValueError("Guarded dialers must reference explicit nodes")
    dependencies.update({name: group["proxies"] for name, group in groups_by_name.items()})
    if REGIONAL:
        if CHATGPT not in groups_by_name:
            raise ValueError("Missing regional ChatGPT group")
        labels = {row["name"] for row in SOURCE_MODEL if row["enabled"] and row["purposes"] == ["chatgpt"]}
        dedicated = {name for name in nodes if name.split("|", 1)[0] in labels}
        pools = set(REGIONAL_POOLS.values()) if set(REGIONAL_POOLS.values()) & groups_by_name.keys() else {CHATGPT}
        if (not dedicated <= seen or rule_targets(profile["rules"]) & (
                dedicated | set(REGIONAL_POOLS.values()) | {"GLOBAL"})
                or any((dedicated.intersection(refs) and name not in pools)
                       or (pools.intersection(refs) and name != CHATGPT)
                       or CHATGPT in refs or (name in dedicated and refs)
                       for name, refs in dependencies.items())):
            raise ValueError("Dedicated nodes may only serve ChatGPT")
    if pokemon_policy:
        pokemon = {name for name in nodes if name.startswith(SOURCE_LABELS["Pokemon"] + "|")}
        eligibility = group_until.get(CHATGPT_SG, {})
        if (pokemon != set(eligibility) or any(node_until[name] > eligibility[name] for name in pokemon)
                or POKEMON_ORDER_KEY in groups_by_name
                or any((pokemon & set(members) and name != CHATGPT_SG)
                       or (CHATGPT_SG in members and name != CHATGPT)
                       or CHATGPT in members
                       or SOURCE_LABELS["Pokemon"] + "|备用" in name for name, members in dependencies.items())
                or rule_targets(profile["rules"]) & (pokemon | {CHATGPT_SG, POKEMON_ORDER_KEY, "GLOBAL"})
                or any(node.get("dialer-proxy") for node in profile["proxies"] if node["name"] in pokemon)):
            raise ValueError("Pokemon must be exclusive to its ChatGPT pool")
    settled = {"DIRECT", "REJECT", "REJECT-DROP", "PASS"}
    while dependencies:
        ready = {name for name, members in dependencies.items() if set(members) <= settled}
        if not ready:
            raise ValueError("Guarded profile has unresolved proxy references")
        settled.update(ready)
        dependencies = {name: members for name, members in dependencies.items() if name not in ready}
    for expiry in (*node_until.values(), *(v for row in group_until.values() for v in row.values())):
        if type(expiry) is not int or not 0 < expiry < 2**53:
            raise ValueError("Invalid observed expiry")

    raw = {**profile, "proxies": [], "proxy-groups": [
        {"name": group["name"], "type": "select",
         "proxies": ["DIRECT"] if group["name"] == DIRECT_GROUP else ["REJECT"],
         **({"hidden": True} if group.get("hidden") else {})}
        for group in profile["proxy-groups"]
    ]}
    wire = [native_json_numbers(profile["proxies"]), native_json_numbers(profile["proxy-groups"]),
            node_until, group_until]
    raw["x-home-snapshot"] = snapshot_stamp(wire)
    return raw, wire


def guarded_script(snapshots):
    """Only the native script stores proxy credentials, never its fallback YAML."""
    if any(stamp != snapshot_stamp(wire) for stamp, wire in snapshots.items()):
        raise ValueError("Native snapshot marker does not match the payload")
    script = "\n".join(Path(__file__).with_name(name).read_text()
                       for name in ("home-managed.js", "guarded-profile.js"))
    return script + "\nguardedSnapshots = " + json.dumps(
        snapshots, ensure_ascii=True, separators=(",", ":"), allow_nan=False,
    ) + ";\n"


OPERATORS = {"移动": "移动", "联通": "联通", "电信": "电信",
             "CMCC": "移动", "CUCC": "联通", "CTCC": "电信"}
OPERATOR_TOKEN = re.compile(r"(?:中国)?(?:移动|联通|电信)|(?<![A-Z0-9])(?:CMCC|CUCC|CTCC)(?![A-Z0-9])")
OPERATOR_MARK = re.compile(rf"三网(?:通用|通)?|(?:{OPERATOR_TOKEN.pattern})(?:[\s+&/、,·_-]*(?:{OPERATOR_TOKEN.pattern}))*")
OPERATOR_SUFFIX = ("推荐", "适用", "通用", "优选", "优化", "专线", "直连", "线路", "可用", "友好", "家宽")
OPERATOR_NEGATIVE = ("不支持", "不适用", "不推荐", "不适合", "不可用", "不走", "禁止", "排除", "非")


def operator_hint(original_name):
    """Interpret only unambiguous positive annotations in the original name."""
    text = normalize("NFKC", original_name).upper().translate(str.maketrans("國動聯電網", "国动联电网"))
    hints = set()
    for mark in OPERATOR_MARK.finditer(text):
        prefix, suffix = text[:mark.start()], text[mark.end():]
        before, after = prefix.rstrip(), suffix.lstrip()
        if before.endswith(OPERATOR_NEGATIVE) or after.startswith(OPERATOR_NEGATIVE):
            return ""
        # An unqualified substring in prose (e.g. “适配移动端”) is not an operator annotation.
        if re.match(r"[\u3400-\u9fff]", suffix) and not after.startswith(OPERATOR_SUFFIX):
            continue
        if (re.search(r"[\u3400-\u9fff]$", prefix) and not after.startswith(OPERATOR_SUFFIX)
                and not before.endswith(("适用", "适合", "推荐", "支持", "仅", "仅限"))):
            continue
        carriers = {"移动", "联通", "电信"} if mark[0].startswith("三网") else {
            OPERATORS[token.removeprefix("中国")] for token in OPERATOR_TOKEN.findall(mark[0])}
        hints.add("三网" if len(carriers) == 3 else "".join(c for c in ("移动", "联通", "电信") if c in carriers))
    return next(iter(hints)) if len(hints) == 1 else ""


def source_operators(aliases):
    by_name = {}
    for original, name in aliases.items():
        hint = operator_hint(original) if not dedicated_name(name) else ""
        if hint:
            by_name.setdefault(name, set()).add(hint)
    return {name: next(iter(hints)) for name, hints in by_name.items() if len(hints) == 1}


def multiplier_rates(aliases):
    """Distinguish unmarked paths from conflicting or unparseable rate marks."""
    rates = {}
    invalid = set()
    marked = set()
    for original, name in aliases.items():
        if REGIONAL:
            if "multiplier_limit" not in regional_source(name):
                continue
        elif not dedicated_name(name):
            continue
        text = normalize("NFKC", original).replace("【", "[").replace("】", "]")
        marks = rates.setdefault(name, set())
        unmarked = True
        for match in re.finditer(r"\[\s*([0-9]+(?:\.[0-9]+)?)\s*[xX×]\s*\]", text):
            unmarked = False
            marked.add(name)
            number = Decimal(match[1])
            if number <= 0:
                invalid.add(name)
            else:
                marks.add(number)
        residual = re.sub(r"\[\s*[0-9]+(?:\.[0-9]+)?\s*[xX×]\s*\]", "", text)
        if re.search(r"(?i)(?:\d\s*[x×](?![a-z])|[×]\s*\d|\[\s*[x×](?:\s*\d|\s*\])|\d\s*倍"
                     r"|\[[^]\n]*(?:[x×]|倍)\s*\])", residual):
            invalid.add(name)
        if REGIONAL and unmarked:
            marks.add(Decimal(1))
        if REGIONAL and any(value > Decimal(str(regional_source(name)["multiplier_limit"])) for value in marks):
            invalid.add(name)
    return {name: (None if name in invalid or len(marks) > 1 else
                   (next(iter(marks)), name in marked) if marks else (Decimal(1), False))
            for name, marks in rates.items()}


REGION_TERMS = {
    "US": r"美国|美國|圣何塞|聖何塞|洛杉矶|洛杉磯|西雅图|西雅圖|纽约|紐約|United States|San Jose|Los Angeles|Seattle|New York|USA",
    "SG": r"新加坡|狮城|獅城|Singapore",
    "GB": r"英国|英國|伦敦|倫敦|United Kingdom|London|UK",
    "HK": r"香港|Hong Kong",
    "TW": r"台湾|台灣|臺灣|台北|臺北|Taiwan|Taipei",
    "JP": r"日本|东京|東京|大阪|Japan|Tokyo|Osaka",
    "KR": r"韩国|韓國|首尔|首爾|South Korea|Seoul",
    "DE": r"德国|德國|法兰克福|法蘭克福|Germany|Frankfurt",
    "FR": r"法国|法國|巴黎|France|Paris",
    "NL": r"荷兰|荷蘭|阿姆斯特丹|Netherlands|Amsterdam",
    "CA": r"加拿大|多伦多|多倫多|Canada|Toronto",
    "AU": r"澳大利亚|澳大利亞|澳洲|悉尼|Australia|Sydney",
    "MY": r"马来西亚|馬來西亞|Malaysia", "TH": r"泰国|泰國|Thailand",
    "VN": r"越南|Vietnam", "ID": r"印尼|印度尼西亚|印度尼西亞|Indonesia",
    "PH": r"菲律宾|菲律賓|Philippines", "IN": r"印度(?!尼)|India",
    "RU": r"俄罗斯|俄羅斯|Russia", "TR": r"土耳其|Turkey",
    "BR": r"巴西|Brazil", "MO": r"澳门|澳門|Macau|Macao", "CN": r"大陆|大陸|China",
}
REGION_PATTERN = {
    code: re.compile(rf"(?<![A-Za-z])(?:(?i:{terms})|{code})(?![A-Za-z])")
    for code, terms in REGION_TERMS.items()
}
REGION_FLAG = {''.join(chr(ord(letter) - ord('A') + 0x1F1E6) for letter in code): code
               for code in REGION_TERMS}


def source_regions(aliases):
    by_name = {}
    for original, name in aliases.items():
        text = normalize("NFKC", original)
        clues = {code for code, pattern in REGION_PATTERN.items() if pattern.search(text)}
        clues.update(REGION_FLAG[flag] for flag in re.findall(r"[\U0001f1e6-\U0001f1ff]{2}", text)
                     if flag in REGION_FLAG)
        by_name.setdefault(name, set()).update(clues)
    return {name: next(iter(clues)) for name, clues in by_name.items() if len(clues) == 1}


def display_labels(config, ordinary, deadlines, regions, operators, *, full_names=False, runtime=None):
    labels = {}
    for name in ordinary:
        match = re.fullmatch(r"([A-Za-z0-9-]+)\|(?:[A-Z]{2}\|)?([0-9]+)", name)
        if match:
            country, approximate = regions[name]
            region = country + ("*" if approximate else "") if country else "ZZ"
            hint = operators.get(name)
            source = SOURCE_LABELS.get(match[1], match[1]) if full_names else match[1]
            labels[name] = "|".join(part for part in (source, region, hint, match[2]) if part)
            if runtime is not None:
                labels[name] += f"|r{runtime[name]}"
    if len({labels.get(name, name) for name in ordinary}) != len(ordinary):
        raise ValueError("Exit labels collide with an existing stable number")
    for node in config["proxies"]:
        for key in ("name", "dialer-proxy"):
            if node.get(key) in labels:
                node[key] = labels[node[key]]
    for group in config["proxy-groups"]:
        group["proxies"] = [labels.get(member, member) for member in group["proxies"]]
    return ({labels.get(name, name): until for name, until in ordinary.items()},
            {group: {labels.get(name, name): until for name, until in members.items()}
             for group, members in deadlines.items()})


def dedicated_name(name):
    if REGIONAL:
        return regional_source(name)["purposes"] == ["chatgpt"]
    return name.startswith("Pokemon|")


def dedicated_path(path):
    return any(dedicated_name(hop["name"]) for hop in path)


def report_chatgpt_shadow(sample, order, service_deadlines, identities, rates, paths, exit_round):
    slot_ms, history = sample
    try:
        members, routes = {}, {}
        for pool in order:
            members[pool] = []
            for index, node in enumerate(service_deadlines.get(pool, {}), 1):
                label = f"{pool.removeprefix(CHATGPT + ' ')}:{index}"
                identity = identities[node]
                multiplier = rates[node][0] if pool == CHATGPT_SG else None
                members[pool].append((label, identity, multiplier))
                host = paths[node][0][0].get("server")
                observed = exit_round.get(identity)
                address = observed.exit_ip if observed and observed.result == "success" else None
                # DNS alone does not show which address the probe reached.
                routes[label] = (server_ip(host) if isinstance(host, str) else None, address)
        report = stability_shadow.suggested_order(history, members, order, CHATGPT_SG, routes,
                                                 fallback=CHATGPT_DASHO)
        payload = json.dumps(report)
    except (OSError, ValueError, TypeError):
        SHADOW_LOGGER.warning("ChatGPT stability shadow slot_ms=%s report_error", slot_ms)
    else:
        SHADOW_LOGGER.info("ChatGPT stability shadow slot_ms=%s report=%s", slot_ms, payload)


def regional_routes(paths, records, rates, blocked):
    """Apply the same native and price checks before spending the retry budget and before admission."""
    aliases = {}
    for name, (chain, identity) in paths.items():
        aliases.setdefault(identity, []).append(name)
    conflicting = {identity for identity, names in aliases.items()
                   if len({regional_source(n)["purposes"][0] for n in names}) > 1}
    native = {item.native_name: item for item in records if item.metric == "openai" and item.result == "success"}
    routes = {}
    for identity, names in aliases.items():
        if identity in conflicting or identity in blocked or not all(len(paths[n][0]) == 1 for n in names):
            continue
        configs = [regional_source(n) for n in names]
        if not all(row["chatgpt"] and n in native for n, row in zip(names, configs)):
            continue
        evidence = [native[n] for n in names]
        country = evidence[0].exit_country
        if (country not in REGIONAL_POOLS or any(item.exit_country != country or item.identity != identity
                or item.latency_ms is None or not 0 < item.latency_ms < REGIONAL_LIMITS[country]
                for item in evidence)):
            continue
        costs = {rates[n][0] if rates.get(n) else None for n in names}
        if (len(costs) != 1 or any("multiplier_limit" in row and not rates.get(n)
                                   for n, row in zip(names, configs))):
            continue
        routes[identity] = country, names
    return routes, conflicting


def regional_members(paths, ordinary, records, observations, rates, blocked, retained, target, now):
    pools = {name: {} for name in REGIONAL_POOLS.values()}
    single = observations.get("health_urls") == [target]
    routes, conflicting = regional_routes(paths, records, rates, blocked)
    for name, (chain, _) in paths.items():
        if any(paths[hop["name"]][1] in conflicting for hop in chain):
            ordinary.pop(name, None)
    native = {item.native_name: item for item in records if item.metric == "openai" and item.result == "success"}
    exits = {item.identity: item for item in records
             if item.metric == "exit" and item.round_started == observations["round"]}
    for identity, (country, names) in routes.items():
        if not all(n in ordinary for n in names):
            continue
        exit = exits.get(identity)
        if (not exit or exit.result != "success" or exit.exit_country != country
                or exit.exit_checks != ({"json": country} if single else {"trace": country, "json": country})):
            continue
        health = observations["health_endpoints"].get(identity, {})
        states = health.get("states", {})
        if single and states != {target: "success"}:
            continue
        if not single and (len(states) != 2 or set(states.values()) != {"success"}):
            continue
        pool = REGIONAL_POOLS[country]
        expiry = min(*(ordinary[n] for n in names), *(native[n].observed_at + 12 * HOUR for n in names),
                     exit.observed_at + 12 * HOUR)
        if "first_exit" in health:
            expiry = min(expiry, health["first_exit"]["observed_at"] + 12 * HOUR)
        status, seconds = health.get("client_checks", {}).get(target, ("unknown", None))
        if retained is not None:
            if status not in {"success", "unknown", "timeout", "transport_error", "http_429"}:
                continue
            expiry = min(expiry, retained.get(pool, {}).get(identity, 0))
        elif status != "success" or type(seconds) not in (float, int) or not 0 < seconds < 5:
            continue
        if expiry > now:
            member = min(names)
            pools[pool][member] = expiry
            if regional_source(member)["purposes"] == ["chatgpt"]:
                ordinary[member] = expiry
    selected = set().union(*(pool.keys() for pool in pools.values()))
    for name, (path, _) in paths.items():
        if dedicated_path(path) and name not in selected:
            ordinary.pop(name, None)
    return pools


def guarded_pair(bundle, proxies, observations, domain, geo_origin, now, *, operators=None,
                 region_hints=None, stable=None, full_names=False, withdrawals=None,
                 preferred_order=None, orders=None, rates=None, released=(),
                 priority=None, previous_priority=None, shadow_sample=None, chatgpt_health_url=None,
                 retain_chatgpt=None, denied_chatgpt=(), ranking_context=None, ranking=None,
                 primary_health_url=None, runtime=None, regional_context=None, regional_decision=None):
    ipv4 = observations["ipv4_verified"]
    all_paths = explicit_paths(proxies) if REGIONAL else None
    proxies = verified_ipv4_proxies(proxies, ipv4, now)
    paths = explicit_paths(proxies)
    identities = {name: value[1] for name, value in paths.items()}
    records = [Observation(**item) for item in observations["records"]]
    current_round = observations.get("round")
    dedicated_paths = {name for name, (path, _) in paths.items() if dedicated_path(path)}
    ordinary, fresh, businesses = qualified_deadlines(identities, records, now,
        census_outage=observations["outage"], current_round=current_round, region_hints=region_hints,
        legacy=not REGIONAL, secondary=priority is not None)
    ordinary = {name: min(expiry, ipv4[identities[name]] + ENTRY_IPV4_HOURS * HOUR)
                for name, expiry in ordinary.items()}
    if stable is not None:
        ordinary = {name: min(expiry, stable[identities[name]]) for name, expiry in ordinary.items()
                    if identities[name] in stable}
    ordinary = {name: expiry for name, expiry in ordinary.items()
                if all(hop["name"] in ordinary for hop in paths[name][0])}
    blocked = {identity for identity, row in (withdrawals or {}).items() if row["state"] == "withdrawn"}
    if REGIONAL:
        regional = regional_members(all_paths, ordinary, records, observations, rates or {}, blocked,
                                    retain_chatgpt, primary_health_url, now)
        if regional_context is not None:
            regional_decision.update(stable_order.decide(
                {country: regional[pool] for country, pool in REGIONAL_POOLS.items()}, paths,
                **regional_context, runtime=runtime, candidates={
                    identity: row[0] for identity, row in regional_routes(
                        all_paths, records, rates or {}, blocked)[0].items()}))
            regional = {
                pool: {name: regional[pool][name] for identity in regional_decision["members"][country]
                       for name in regional[pool] if identities[name] == identity}
                for country, pool in REGIONAL_POOLS.items()}
    elif full_names:
        retained_pokemon = (retain_chatgpt or {}).get(CHATGPT_SG, {})
        rates = rates or {}
        ordinary = {name: (min(expiry, businesses["openai"].get(name, retained_pokemon.get(identities[name])))
                           if dedicated_name(name) else expiry)
                    for name, expiry in ordinary.items()
                    if name not in dedicated_paths or (dedicated_name(name) and len(paths[name][0]) == 1
                        and (name in businesses["openai"] or identities[name] in retained_pokemon)
                        and name not in denied_chatgpt and identities[name] not in blocked
                        and rates.get(name) is not None)}
    nodes = [node for node in proxies if node["name"] in ordinary]
    fresh_nodes = set(ordinary) & set(fresh)
    exit_round = {}
    for item in records:
        if item.metric == "exit" and item.round_started == current_round:
            previous = exit_round.get(item.identity)
            if previous is None or item.observed_at > previous.observed_at:
                exit_round[item.identity] = item
    regions = {name: exit_region(exit_round.get(identities[name]), (region_hints or {}).get(name))
               for name in ordinary}
    health_endpoints = observations.get("health_endpoints", {})
    head_target = chatgpt_health_url or primary_health_url or CLIENT_HEALTH_URL

    def head_ms(name):
        row = health_endpoints.get(identities[name], {})
        status, seconds = row.get("client_checks", {}).get(head_target, (None, None))
        if chatgpt_health_url is None and status == "timeout":
            status, seconds = row.get("client_retry", (None, None))
        return seconds * 1000 if (status == "success" and type(seconds) in (int, float)
                                 and 0 < seconds and (not primary_health_url or seconds < 5)) else None

    native_latencies = {item.native_name: item.latency_ms for item in records
                        if item.metric == "openai" and item.result == "success" and item.latency_ms is not None}
    speeds = observations["speed"]
    download = []
    for name in fresh_nodes - dedicated_paths:
        if evidence := speed_evidence(speeds.get(identities[name]), now):
            source, band, rate, observed = evidence
            download.append((source, band, name, min(fresh[name], observed + 48 * HOUR), rate))
    download.sort(key=lambda row: (row[0], -row[1], row[2]))
    config = rendered_profile(candidate(bundle, nodes, {}, (), domain, geo_origin, managed=True), [])
    service_deadlines = {}
    shadow_inputs = None
    test = {"url": primary_health_url or CLIENT_HEALTH_URL,
            "interval": 300, "lazy": False, "expected-status": 204}
    if primary_health_url:
        test["timeout"] = 5000
    chatgpt_test = {**test, "url": head_target, "timeout": 5000}
    auto_groups = []

    def test_pool(name, members, kind="url-test", *, chatgpt=False):
        members = {node: min(expiry, ordinary[node]) for node, expiry in members.items()}
        service_deadlines[name] = members
        pool = {"name": name, "type": kind, "proxies": list(members) or ["REJECT"],
                **(chatgpt_test if chatgpt else test)}
        if kind == "url-test":
            pool["tolerance"] = 50
        auto_groups.append(pool)
        return name

    def chatgpt_order(pool, members):
        order_key = POKEMON_ORDER_KEY if pool == CHATGPT_SG else CHATGPT_SOURCE_ORDER.get(pool, pool)
        old = (preferred_order or {}).get(order_key, [])
        roles = {CHATGPT_SG: "dedicated", CHATGPT_DASHO: "primary"}
        if priority is not None:
            roles[CHATGPT_LIANGXIN] = "secondary"
        ordered = legacy_policy.ordered_members(members, identities, paths, exit_round, health_endpoints,
                                                head_ms, rates, released, old, roles.get(pool))
        if orders is not None:
            orders[order_key] = [identities[n] for n in ordered]
        return {n: members[n] for n in ordered}

    def source_pools(name, members):
        pools = []
        prefixes = ordinary_prefixes if REGIONAL else ("D", "L")
        if not REGIONAL and SOURCE_MODEL is not None and name != CHATGPT:
            prefixes += tuple(row["prefix"] for row in SOURCE_MODEL
                              if row["enabled"] and row["prefix"] not in {"D", "L", "Pokemon"})
        for source in prefixes:
            pool_name = f"{name} {SOURCE_LABELS[source] if full_names or SOURCE_MODEL is not None else source}"
            eligible = {node: members[node] for node in ordinary
                        if node in members and node not in dedicated_paths and node.startswith(source + "|")}
            strict = name == CHATGPT and ((full_names and source == "D") or (priority is not None and source == "L"))
            if retain_chatgpt is not None and name == CHATGPT:
                eligible = retained_members(pool_name, source + "|")
            elif strict:
                eligible = legacy_policy.pool_members(source, eligible, identities, paths, health_endpoints,
                                                      exit_round, head_target, stable, head_ms, 12 * HOUR)
            if name == CHATGPT and full_names and retain_chatgpt is None:
                eligible = chatgpt_order(pool_name, eligible)
            pools.append(test_pool(pool_name, eligible, "fallback" if strict else "url-test",
                                   chatgpt=name == CHATGPT))
            if not REGIONAL and source == "D":
                auto_groups[-1].update(interval=60, **{"max-failed-times": 2})
        return pools

    def retained_members(pool, prefix):
        names = {identity: name for name, identity in identities.items()
                 if name.startswith(prefix) and name in ordinary and identity not in blocked
                 and name not in denied_chatgpt
                 and not (exit_round.get(identity) and (
                     exit_round[identity].result == "failed" or
                     (exit_round[identity].exit_country is not None and
                      exit_round[identity].exit_country != ("US" if prefix == "D|" else "SG"))))}
        previous = retain_chatgpt.get(pool, {})
        members = {names[identity]: expiry for identity, expiry in previous.items()
                   if identity in names and expiry > now}
        if orders is not None:
            orders[POKEMON_ORDER_KEY if pool == CHATGPT_SG else CHATGPT_SOURCE_ORDER[pool]] = [
                identities[name] for name in members]
        return members

    roots = []
    ordinary_prefixes = (("D", "L") if SOURCE_MODEL is None else tuple(
        row["prefix"] for row in SOURCE_MODEL if row["enabled"] and row["purposes"] == ["ordinary"]))
    special_fallback = ([f"{DEFAULT} {SOURCE_LABELS[source]}" for source in ordinary_prefixes]
                        if full_names or SOURCE_MODEL is not None else [DEFAULT])
    for group in config["proxy-groups"]:
        name = group["name"]
        if name in {PREFERRED, BASE, MANUAL}:
            continue
        if name == DEFAULT:
            pools = source_pools(name, ordinary)
            group = {"name": name, "type": "fallback", "proxies": pools, **test}
        elif REGIONAL and name == CHATGPT:
            if regional_context is not None:
                direct = {n: expiry for members in regional.values() for n, expiry in members.items()}
                service_deadlines[CHATGPT] = direct
                group = {"name": name, "type": "fallback", "proxies": list(direct) or ["REJECT"], **chatgpt_test}
            else:
                pools = [test_pool(pool, members, chatgpt=True) for pool, members in regional.items()]
                group = {"name": name, "type": "fallback", "proxies": pools, **chatgpt_test}
        elif name in AI_SERVICE:
            members = {node: businesses[AI_SERVICE[name]][node]
                       for node in sorted(businesses[AI_SERVICE[name]],
                           key=lambda value: (value.split("|")[0], int(value.rsplit("|", 1)[-1])
                                              if value.rsplit("|", 1)[-1].isdigit() else 0, value))
                       if node in ordinary}
            if name == CHATGPT:
                members = {n: expiry for n, expiry in members.items() if identities[n] not in blocked
                           and n not in denied_chatgpt
                           and (chatgpt_health_url is None or head_ms(n) is not None)}
            pools = source_pools(name, members)
            if name == CHATGPT and any(dedicated_name(n) for n in identities):
                sg = (retained_members(CHATGPT_SG, "Pokemon|") if retain_chatgpt is not None else
                      chatgpt_order(CHATGPT_SG, {n: members[n] for n in members if dedicated_name(n)}))
                pools.insert(0, test_pool(CHATGPT_SG, sg, "fallback", chatgpt=True))
            if name == CHATGPT and priority is not None:
                comparison = {}
                for pool in () if chatgpt_health_url is not None else CHATGPT_PRIORITY:
                    first = next(iter(service_deadlines.get(pool, {})), None)
                    if first is not None and first in native_latencies and head_ms(first) is not None:
                        comparison[pool] = {"native_ms": native_latencies[first], "head_ms": head_ms(first)}
                priority.update(legacy_policy.priority(previous_priority or {}, comparison, CHATGPT_PRIORITY))
                order = [*priority["order"], CHATGPT_DASHO]
                if ranking_context is not None:
                    inputs = {"pools": {}, "routes": {},
                              "observations": snapshot_stamp(observations["ranking_observations"])}
                    for pool in ranking_context["groups"]:
                        names = service_deadlines.get(pool, {})
                        inputs["pools"][pool] = []
                        for node_name in names:
                            identity = identities[node_name]
                            inputs["pools"][pool].append(
                                [identity, identity, str(rates[node_name][0].normalize())
                                 if pool == CHATGPT_SG else None])
                            entry = paths[node_name][0][0]
                            address = server_ip(entry["server"])
                            observed = exit_round.get(identity)
                            inputs["routes"][identity] = [
                                f"{address}:{entry['port']}" if address is not None else None,
                                observed.exit_ip if observed and observed.result == "success" else None]
                    decision = stability_shadow.formal_decision(ranking_context, inputs, CHATGPT_SG)
                    ranking.update(decision)
                    order = decision["order"]
                    for pool, sequence in decision["members"].items():
                        old = service_deadlines.get(pool, {})
                        names_by_identity = {identities[node_name]: node_name for node_name in old}
                        reordered = {names_by_identity[identity]: old[names_by_identity[identity]]
                                     for identity in sequence}
                        if pool in service_deadlines:
                            service_deadlines[pool] = reordered
                        for group in auto_groups:
                            if group["name"] == pool:
                                group["proxies"] = list(reordered) or ["REJECT"]
                        if orders is not None:
                            key = POKEMON_ORDER_KEY if pool == CHATGPT_SG else CHATGPT_SOURCE_ORDER[pool]
                            if pool in service_deadlines:
                                orders[key] = list(sequence)
                pools.sort(key=order.index)
                if shadow_sample is not None:
                    shadow_inputs = order, service_deadlines
            group = {"name": name, "type": "fallback", "proxies": pools, **(chatgpt_test if name == CHATGPT else test)}
        elif name == TELEGRAM_GROUP:
            members = {node: expiry for _, _, node, expiry, rate in download if rate >= 2 * 1024**2}
            group = {"name": name, "type": "fallback",
                     "proxies": [*source_pools(name, members), *special_fallback], **test}
        elif name == DOWNLOAD_GROUP:
            targets = []
            # Speed bands only compare samples from the same target.
            for target in sorted({row[0] for row in download}):
                target_name = f"{name} 目标{str(target).translate(NUMBER_TEXT)}"
                bands = []
                for band in sorted({row[1] for row in download if row[0] == target}, reverse=True):
                    members = {node: expiry for source, level, node, expiry, _ in download
                               if source == target and level == band}
                    bands.append(test_pool(f"{target_name} 档{str(band).translate(NUMBER_TEXT)}", members))
                    auto_groups[-1]["hidden"] = True
                if len(bands) == 1:
                    targets.extend(bands)
                else:
                    auto_groups.append({"name": target_name, "type": "fallback", "proxies": bands, **test,
                                        "hidden": True})
                    targets.append(target_name)
            group = {"name": name, "type": "fallback", "proxies": [*targets, *special_fallback], **test}
        elif name != DIRECT_GROUP:
            group["proxies"] = [DEFAULT, *(n for n in ordinary if n not in dedicated_paths)]
        roots.append(group)
    config["proxy-groups"] = [*roots, *auto_groups]
    if regional_context is not None:
        config["proxy-groups"].append({"name": "GLOBAL", "type": "select", "proxies": [DEFAULT]})
    for group in config["proxy-groups"]:
        if group["type"] == "fallback" or (REGIONAL and group["name"] in REGIONAL_POOLS.values()):
            group["interval"] = 60
    if "round" in observations:
        rate_labels = {name: format(rate[0].normalize(), "f") + "×"
                       for name, rate in (rates or {}).items() if rate and rate[1]}
        ordinary, service_deadlines = display_labels(config, ordinary, service_deadlines, regions,
                                                    (operators or {}) | rate_labels,
                                                    full_names=full_names or SOURCE_MODEL is not None,
                                                    runtime=runtime)
    profiles = derive_profiles(config, ROOT_DNS, PC_TUN_MTU)
    if PHONE in profiles:
        for group in profiles[PHONE]["proxy-groups"]:
            if "interval" in group:
                group["interval"] = 120 if group["interval"] == 60 else 600
    result = {
        kind: guarded_template(profile, ordinary, service_deadlines, pokemon_policy=full_names and not REGIONAL,
                               chatgpt_priority=priority["order"] if priority is not None else None,
                               chatgpt_groups=ranking["order"] if ranking else None)
        for kind, profile in profiles.items()
    }
    if shadow_inputs is not None:
        report_chatgpt_shadow(shadow_sample, *shadow_inputs, identities, rates, paths, exit_round)
    return result


def epoch_ms():
    return time_ns() // 1_000_000


def guarded_at(raw, wire, stamp):
    """Independent native readback oracle for one point in the request window."""
    proxies, groups, node_until, group_until = wire
    active = {node["name"] for node in proxies if node_until[node["name"]] > stamp}
    while True:
        new = active - {node["name"] for node in proxies
                        if node.get("dialer-proxy") and node["dialer-proxy"] not in active}
        if new == active:
            break
        active = new
    result = []
    for group in groups:
        expiry = group_until.get(group["name"], {})
        names = [name for name in group["proxies"] if (name not in node_until or name in active)
                 and (name not in expiry or expiry[name] > stamp)]
        result.append({**group, "proxies": names or ["REJECT"]})
    while True:
        rejected = {group["name"] for group in result if group["proxies"] == ["REJECT"]}
        changed = False
        for group in result:
            names = [name for name in group["proxies"] if name not in rejected] or ["REJECT"]
            changed |= names != group["proxies"]
            group["proxies"] = names
        if not changed:
            break
    return {**{key: value for key, value in raw.items() if key != "x-home-snapshot"},
            "proxies": [node for node in proxies if node["name"] in active], "proxy-groups": result}


def ordinary_until(raw, wire):
    """Latest complete proxy path reachable from the ordinary root, never the AI pool."""
    groups = {group["name"]: group for group in wire[1]}
    root = DEFAULT if DEFAULT in groups else next(
        (rule.split(",")[1] for rule in raw.get("rules", ()) if rule.startswith("MATCH,")), None)
    if root is None and "MAIN" in groups:
        root = "MAIN"
    paths = explicit_paths(wire[0])

    def expiry(name, seen):
        if name in seen:
            return 0
        if name in paths:
            return min(wire[2][hop["name"]] for hop in paths[name][0])
        group = groups.get(name, {})
        return max((min(expiry(member, seen | {name}),
                        wire[3].get(name, {}).get(member, 2**53 - 1))
                    for member in group.get("proxies", ())), default=0)

    return expiry(root, set())


class UniqueGuardedKeys(yaml.CSafeLoader):
    def construct_mapping(self, node, deep=False):
        if len(node.value) != len({self.construct_object(k, deep=deep) for k, _ in node.value}):
            raise ValueError("Duplicate YAML key")
        return super().construct_mapping(node, deep)


def parse_guarded_payload(payload):
    if not payload or len(payload) > DOWNLOAD_MAX_BODY:
        raise ValueError("Invalid guarded body size")
    # Native output contains no aliases. Reject them before any canonical expansion.
    if any(isinstance(event, yaml.AliasEvent) for event in yaml.parse(payload, Loader=yaml.CSafeLoader)):
        raise ValueError("Unexpected YAML alias")
    return yaml.load(payload, Loader=UniqueGuardedKeys)


def guarded_readback(origin, share, raw, wire, *, direct=False, publication_proof=None):
    started = epoch_ms()
    bounded = {"direct": True, "limit": DOWNLOAD_MAX_BODY} if direct else {}
    if publication_proof is not None:
        bounded["publication_proof"] = publication_proof
    payload = request(origin + share, update_hours=UPDATE_HOURS, **bounded)
    finished = epoch_ms()
    deadlines = set(wire[2].values()) | {value for entries in wire[3].values() for value in entries.values()}
    stamps = {started, *(deadline for deadline in deadlines if started < deadline <= finished)}
    document = parse_guarded_payload(payload) if direct else yaml.safe_load(payload)
    compare = snapshot_stamp if direct else lambda config: config
    observed = compare(document)
    if finished < started or not any(observed == compare(guarded_at(raw, wire, stamp)) for stamp in stamps):
        raise RuntimeError("Native guarded subscription differs from verified observations")
    return payload


def download_admission(candidate, shares, *, qualified=True):
    """Seal only the three native identities and the independently checked wire."""
    if set(shares) != set(DOWNLOAD_PROFILES) or set(candidate["templates"]) != set(shares):
        raise RuntimeError("Download admission requires exactly the three native shares")
    profiles = {}
    for kind, share in shares.items():
        match = re.fullmatch(r"/c/\?token=([A-Za-z0-9_-]{32})&client=mihomo", share["url"])
        if not match:
            raise RuntimeError("Unsupported native share identity for download admission")
        token = digest_text(match[1].lower())
        if token in profiles:
            raise RuntimeError("Duplicate native share identity for download admission")
        raw = candidate["templates"][kind]
        stamp = raw["x-home-snapshot"]
        wire = candidate["snapshots"][stamp]
        if qualified and ordinary_until(raw, wire) <= epoch_ms():
            raise RuntimeError("Download admission has no currently qualified path")
        static = {k: v for k, v in raw.items() if k not in (*DOWNLOAD_DYNAMIC, "x-home-snapshot")}
        profiles[token] = {"kind": kind, "stamp": stamp, "static": snapshot_stamp(static), "wire": wire}
    admission = {"version": 1, "round": candidate["round"], "batch": candidate["batch"], "profiles": profiles}
    if len(json.dumps(admission, ensure_ascii=False, separators=(",", ":")).encode()) + 1 > DOWNLOAD_MAX_ADMISSION:
        raise RuntimeError("Download admission exceeds the approved state size")
    return admission


@contextmanager
def readback_stage(phase, target):
    started = monotonic()
    try:
        yield
    except Exception as error:
        reason = getattr(error, "reason", error)
        # Exception messages can contain private sharing URLs or credentials.
        LOGGER.error(
            "guarded_readback phase=%s target=%s error=%s reason=%s errno=%s status=%s elapsed_ms=%d",
            phase, target, type(error).__name__, type(reason).__name__,
            getattr(reason, "errno", None), getattr(error, "code", None),
            (monotonic() - started) * 1000,
        )
        raise


def verify_public_geo(origin, staging):
    for name in GEO.values():
        expected = (staging / name).read_bytes()
        with readback_stage("formal-geodata", name), open_with_budget(
            MANAGEMENT_HTTP, Request(f"{origin}/{name}", headers={"Accept-Encoding": "identity"}), seconds=90,
        ) as response:
            if (response.status != 200 or response.headers.get("Content-Encoding", "identity") != "identity"
                    or response.read(len(expected) + 1) != expected):
                raise RuntimeError("Public rule database differs from the staged batch")


def verify_active(members, expires, started, finished):
    required = {name for name, until in expires.items() if until >= finished}
    possible = {name for name, until in expires.items() if until >= started}
    actual = set(members)
    return (finished >= started and required <= actual <= possible and len(actual) == len(members)
            and max((expires[name] for name in possible - actual), default=started - 1)
            < min((expires[name] for name in actual), default=finished + 1))


def verify_profile(raw, expected, started, finished):
    config = yaml.safe_load(raw)
    if not isinstance(config, dict) or not isinstance(config.get("proxy-groups"), list):
        raise TypeError("Malformed native subscription document")
    groups = config["proxy-groups"]
    preferred_groups = [group for group in groups if group.get("name") == PREFERRED]
    if len(preferred_groups) != 1:
        raise ValueError("Missing or duplicate preferred group")
    members = preferred_groups[0].get("proxies")
    if not isinstance(members, list) or not members or not all(isinstance(name, str) for name in members):
        raise ValueError("Malformed native preferred group")
    active = [] if members == ["REJECT"] else members
    if not verify_active(active, expected["x-home-preferred"], started, finished):
        raise ValueError("Wrong members in native preferred group")
    telegram = []
    if "x-home-telegram" in expected:
        fields = [row.rsplit("|", 1) for row in expected["x-home-telegram"].split(",") if row]
        expiry = {name: int(until) for name, until in fields}
        members = next((group.get("proxies") for group in groups if group.get("name") == LEGACY_TELEGRAM), None)
        if not isinstance(members, list) or not members or not all(isinstance(name, str) for name in members):
            raise ValueError("Malformed native Telegram group")
        telegram = members[:-1]
        if (not set(telegram) <= set(active) or not verify_active(telegram, expiry, started, finished)
                or telegram != [name for name in expiry if name in telegram]):
            raise ValueError("Wrong members in native Telegram group")
    target = rendered_profile(expected, active, telegram)
    for field in sorted(config.keys() | target.keys()):
        if field not in config or field not in target or config[field] != target[field]:
            raise ValueError(f"Native subscription differs in {field}")


def template_path(name):
    return DB.parent.parent / "template" / name


def native_readback(origin, share, expected):
    started = epoch_ms()
    raw = request(origin + share, update_hours=UPDATE_HOURS)
    verify_profile(raw, expected, started, epoch_ms())
    return raw


def template_matches(name, expected):
    path = template_path(name)
    if not path.is_file():
        return False
    current = path.read_text()
    return current == expected or yaml.safe_load(current) == yaml.safe_load(expected)


def replace_template(key, journal, pending, targets, get_shares, kind, direction):
    record = pending["targets"][kind]
    name = targets[kind]
    pending["in_flight"] = {"target": kind, "direction": direction}
    write_state(journal, pending)
    template(key, name, record[direction], exists=True)
    if get_shares() != {target: row["share"] for target, row in pending["targets"].items()}:
        raise RuntimeError("Native binding or metadata changed during update")
    if not template_matches(name, record[direction]):
        raise RuntimeError("Native template update could not be confirmed")
    del pending["in_flight"]
    write_state(journal, pending)


def restore_pending(key, journal, targets, get_shares, origin, settled_digest=None):
    raw = journal.read_bytes()
    pending = json.loads(raw)
    if pending.get("version") != 3:
        raise RuntimeError("Legacy pending release requires the previous publisher")
    records = pending["targets"]
    if set(records) != set(targets):
        raise RuntimeError("Unexpected targets in pending release")
    if "in_flight" in pending:
        if settled_digest != hashlib.sha256(raw).hexdigest():
            raise RuntimeError("Unconfirmed native write; pending release retained")
    elif settled_digest is not None:
        raise RuntimeError("No unconfirmed native write matches this recovery request")
    shares = get_shares()
    if shares != {kind: record["share"] for kind, record in records.items()}:
        raise RuntimeError("Native subscriptions changed during pending release")
    for kind, name in targets.items():
        record = records[kind]
        if not (template_matches(name, record["before"]) or template_matches(name, record["candidate"])):
            raise RuntimeError(f"Unexpected external edit during recovery: {name}")
    if "in_flight" in pending:
        # The operator must first rule out a delayed write by the previous server.
        del pending["in_flight"]
        write_state(journal, pending)
    for kind, name in targets.items():
        record = records[kind]
        if not template_matches(name, record["before"]):
            if not template_matches(name, record["candidate"]):
                raise RuntimeError(f"Unexpected concurrent edit during recovery: {name}")
            replace_template(key, journal, pending, targets, get_shares, kind, "before")
    if get_shares() != shares:
        raise RuntimeError("Native subscriptions changed during rollback")
    for kind, share in shares.items():
        native_readback(origin, share["url"], yaml.safe_load(records[kind]["before"]))
    if get_shares() != shares or any(
        not template_matches(name, records[kind]["before"]) for kind, name in targets.items()
    ):
        raise RuntimeError("Native subscriptions changed during rollback readback")
    journal.unlink()
    sync_directory(journal.parent)


def main():
    parser = argparse.ArgumentParser()
    withdrawal_actions = {"chatgpt-init": "init", "chatgpt-withdraw": "withdraw", "chatgpt-release": "release"}
    parser.add_argument("action", nargs="?", choices=("publish", "recover", "pending-digest", "guarded-preview",
                                                     "guarded-bindings", "guarded-prepare-phone", "guarded-publish",
                                                     "guarded-recover", *withdrawal_actions),
                        default="publish")
    parser.add_argument("--config", type=Path, default=Path("/run/publisher/config.json"))
    parser.add_argument("--settled-digest")
    parser.add_argument("--refresh", action="store_true")
    parser.add_argument("--adopt-phone", action="store_true")
    parser.add_argument("--path-identity")
    parser.add_argument("--evidence")
    options = parser.parse_args()
    os.umask(0o077)
    if options.settled_digest and options.action not in {"recover", "guarded-recover"}:
        parser.error("--settled-digest is only valid for recovery")
    if options.refresh and options.action != "guarded-recover":
        parser.error("--refresh is only valid for guarded recovery")
    if options.adopt_phone and options.action != "guarded-publish":
        parser.error("--adopt-phone is only valid for guarded publication")
    if options.action == "pending-digest":
        print(hashlib.sha256((HOME / "pending-release.json").read_bytes()).hexdigest())
        return
    args = load_configuration(options.config)
    if options.action in withdrawal_actions:
        if not uses_withdrawals():
            parser.error("ChatGPT withdrawals require an initialized guarded withdrawal policy")
        with (HOME / ".publish.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            change_withdrawals(withdrawal_actions[options.action], options.path_identity, options.evidence)
        return
    if options.action == "guarded-preview":
        with (HOME / ".publish.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            preview(args)
        return
    key = Path("/run/publisher/maintenance.key").read_text().strip()
    if not key:
        raise RuntimeError("Maintenance key is empty")
    with (HOME / ".publish.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if options.action == "guarded-bindings":
            register_guarded_bindings(args.verify_origin, key)
        elif options.action == "guarded-prepare-phone":
            prepare_phone(args.verify_origin, key)
        elif options.action in {"guarded-publish", "guarded-recover"}:
            run_guarded(args, key, recover=options.action == "guarded-recover",
                        settled_digest=options.settled_digest, refresh=options.refresh,
                        adopt_phone=options.adopt_phone)
        else:
            run(args, key, recover_only=options.action == "recover", settled_digest=options.settled_digest)


def enabled_airports(*, inventory=False):
    def read(db):
        airports = []
        for source in (*SOURCES, POKEMON["source"]) if inventory and POKEMON else SOURCES:
            if REGIONAL and not inventory and source_binding(source)["purposes"] == ["chatgpt"]:
                continue
            rows = db.execute("SELECT id FROM airports WHERE name=? AND enabled=1", (source,)).fetchall()
            if len(rows) != 1:
                raise RuntimeError(f"Expected exactly one enabled source: {source}")
            airports.append(rows[0][0])
        return airports
    return read_native("enabled-sources", read)


def known_legacy_script(script):
    managed = Path(__file__).with_name("home-managed.js").read_text()
    return script == managed or digest_text(script) == ORIGINAL_SCRIPT_DIGEST


def register_guarded_bindings(origin, key):
    if any((HOME / name).exists() for name in ("pending-release.json", "guarded-release.json")):
        raise RuntimeError("Binding capture is only for settled legacy shares")
    script_id, script = managed_script(key)
    if not script_id or not known_legacy_script(script):
        raise RuntimeError("Native script is not a known legacy renderer")
    airports = enabled_airports()
    targets = {kind: PREFIX + kind + ".yaml" for kind in ROOTS}

    def read_roots():
        return {kind: read_subscription(PREFIX + kind, target, airports, script_id)
                for kind, target in targets.items()}

    roots = read_roots()
    registered = json.loads((HOME / "shares.json").read_bytes())
    if (set(registered) != set(targets) or any(
            not share or registered[kind] not in (share, share["url"]) for kind, share in roots.items())):
        raise RuntimeError("Legacy share URLs do not match the native roots")
    before = {kind: template_path(target).read_text() for kind, target in targets.items()}
    for kind, share in roots.items():
        native_readback(origin, share["url"], yaml.safe_load(before[kind]))
    if (read_roots() != roots or managed_script(key) != (script_id, script) or
            any(template_path(target).read_text() != before[kind] for kind, target in targets.items())):
        raise RuntimeError("Legacy native bindings changed during capture")
    write_state(HOME / "guarded-bindings.json", roots)


def prepare_inventory(airports, *, source_fields_degraded=None, retained_sources=(), field_digests=None,
                      include_pokemon=True, excluded_sources=(), stop_requested=None, revalidate=False):
    check_stop(stop_requested)
    raw_name = PREFIX + "inventory"
    raw_template = raw_name + ".yaml"
    raw_share = read_subscription(raw_name, raw_template, airports, private=True)
    if not raw_share or not template_path(raw_template).is_file():
        raise RuntimeError("Existing restricted native inventory is required")
    def read_inventory():
        return snapshot(allow_empty_source=source_fields_degraded is not None,
                        include_pokemon=bool(POKEMON and include_pokemon),
                        committed_fields=bool(POKEMON or SOURCE_MODEL is not None))

    members = read_inventory()
    inventory = yaml.load(request(API + raw_share["url"],
        **({"stop_requested": stop_requested} if stop_requested else {})), Loader=UniqueGuardedKeys)["proxies"] or []
    refreshed = read_inventory()
    if (native_inventory(members) != native_inventory(refreshed)
            or committed_field_inventory(members) != committed_field_inventory(refreshed)):
        raise RuntimeError("Source changed during native inventory read")
    complete = refreshed
    refreshed = {name: row for name, row in complete.items() if row["source"] not in excluded_sources}
    inventory_state = native_inventory(refreshed)
    if REGIONAL and excluded_sources:
        # Excluded sources have no verified original fields. Do not let their removal hide a possible collision.
        if len(inventory) != len(complete) or {node["name"] for node in inventory} != complete.keys():
            raise NativeUnlockPending("Unverified inventory before optional source exclusion")
        omitted = {(node["server"], str(node.get("port"))) for node in inventory if node["name"] not in refreshed}
        if any((node["server"], str(node.get("port"))) in omitted for node in inventory if node["name"] in refreshed):
            raise NativeUnlockPending("Excluded source shares an endpoint with a retained path")
    if (POKEMON and not include_pokemon) or excluded_sources:
        inventory = [node for node in inventory if node["name"] in refreshed]
    registry_path = HOME / "numbering.json"
    registry = json.loads(registry_path.read_bytes()) if registry_path.exists() else {"D": {}, "L": {}}
    if SOURCE_MODEL is not None:
        bindings = {row["prefix"]: [row["id"], row["source"]] for row in SOURCE_MODEL if row["enabled"]}
        for prefix, identity in bindings.items():
            if registry.get("source_bindings", {}).get(prefix) != identity:
                registry.pop(prefix, None)
                registry.get("variants", {}).pop(prefix, None)
        registry["source_bindings"] = bindings

    field_updates, settings_seen = {}, {}
    if POKEMON and include_pokemon:
        source = POKEMON["source"]
        try:
            originals = original_proxies({n: row for n, row in refreshed.items() if row["source"] == source},
                                         degraded=source_fields_degraded, updates=field_updates,
                                         settings_seen=settings_seen, stop_requested=stop_requested)
            if source_fields_degraded is not None and source in source_fields_degraded:
                raise NativeUnlockPending("Pokemon original fields are not fresh", category="source_download_failed")
        except NativeUnlockPending as error:
            raise PokemonFieldsPending("Waiting for verified Pokemon fields", category=error.category) from error
        except (RuntimeError, ValueError) as error:
            raise PokemonFieldsPending("Waiting for verified Pokemon fields", category="original_source_unverified") from error
        originals.update(original_proxies({n: row for n, row in refreshed.items() if row["source"] != source},
                                         degraded=source_fields_degraded, retain=retained_sources,
                                         updates=field_updates, settings_seen=settings_seen, stop_requested=stop_requested))
    else:
        originals = original_proxies(refreshed, degraded=source_fields_degraded, retain=retained_sources,
                                     updates=field_updates, settings_seen=settings_seen, stop_requested=stop_requested)
    assembled = managed_proxies(inventory, refreshed, originals, registry)
    if field_digests is not None:
        for source in {row["source"] for row in refreshed.values()} | set(SOURCES):
            field_digests[source] = snapshot_stamp({name: originals[name] for name, row in refreshed.items()
                                                    if row["source"] == source})
    if any(original_source_settings(source) != settings for source, settings in settings_seen.items()):
        raise NativeUnlockPending("Source download settings changed during field verification")
    current = read_inventory()
    if (native_inventory(complete) != native_inventory(current)
            or committed_field_inventory(complete) != committed_field_inventory(current)):
        raise RuntimeError("Source changed during original proxy field verification")
    if not revalidate:
        for path, fields in field_updates.items():
            write_state(path, fields)
    return assembled, registry, native_inventory(refreshed)


class PokemonFieldsPending(NativeUnlockPending):
    pass


@contextmanager
def settled_rule_batch():
    with (RULES / ".publish.lock").open("rb") as rule_lock:
        fcntl.flock(rule_lock, fcntl.LOCK_SH)
        if (RULES / "pending.json").exists() or (REGIONAL and (RULES / "pending-prm-config.json").exists()):
            raise RuntimeError("Rule publication is not settled")
        yield (RULES / "current").resolve(strict=True)


def rule_snapshot(staging):
    with settled_rule_batch() as rule_dir:
        bundle = yaml.safe_load((rule_dir / "rules.yaml").read_bytes())
        manifest = json.loads((rule_dir / "manifest.json").read_bytes())
        if manifest["version"] != rule_dir.name or not set(GEO.values()) <= set(manifest["files"]):
            raise RuntimeError("Invalid current rule batch manifest")
        if REGIONAL:
            files = {"rules.yaml", *(f"public/{name}" for name in manifest["files"])}
            if (set(manifest["assets"]) != files or set(manifest["rule_inputs"]) != set(bundle["rule-providers"])
                    or any(not (rule_dir / name).is_file() or (rule_dir / name).is_symlink()
                           or not (rule_dir / name).resolve().is_relative_to(rule_dir)
                           or hashlib.sha256((rule_dir / name).read_bytes()).hexdigest() != manifest["assets"][name]
                           for name in files)):
                raise RuntimeError("Rule batch differs from the original asset inventory")
        for filename in GEO.values():
            source = rule_dir / "public" / filename
            if not source.is_file() or source.is_symlink() or not source.stat().st_size:
                raise RuntimeError("Missing or empty Geo input")
            copyfile(source, staging / filename)
    return bundle, rule_dir.name


def preview(args, *, native_after=None, scheduled_slot=None, stop_requested=None):
    if (HOME / "pending-release.json").exists():
        raise RuntimeError("Settle the pending native release before guarded preview")
    return build_preview(args, native_after=native_after, scheduled_slot=scheduled_slot,
                         **({"stop_requested": stop_requested} if stop_requested else {}))


def stability_binding(paths, sources, probes):
    return snapshot_stamp({"policy": "regional" if REGIONAL else CHATGPT_POLICY if POKEMON else 2,
                           "paths": paths, "probes": probes,
                           **({"source_model": source_model_stamp()} if SOURCE_MODEL is not None else {}),
                           **({"source_labels": SOURCE_LABELS} if SOURCE_MODEL is not None else {}),
                           **({"dasho_native_max_ms": DASHO_NATIVE_MAX_MS} if POKEMON else {}),
                           **({"censuses": {name: source["census"] for name, source in sources.items()}}
                              if REGIONAL else {}),
                           "sources": [[name, source["input"], source.get("chatgpt_observed"), source.get("observed")]
                                       for name, source in sorted(sources.items())]})


def chatgpt_shadow_policy(probes):
    parts = [stability_shadow.POLICY_VERSION, probes["health"], probes["timeout"]]
    if "chatgpt" in probes:
        parts.extend([probes["chatgpt"], probes["exit"], "HEAD", 204])
    if "primary" in probes:
        parts.extend([probes["primary"], "HEAD", 204, 5000, stability_shadow.PERFORMANCE_POLICY])
    if SOURCE_MODEL is not None:
        parts.append(source_model_stamp())
    return snapshot_stamp(parts)


def ranking_context(previous, probes, at, *, retained=False, promotion=stability_shadow.PROMOTION_DEFAULTS):
    previous = applicable_release(previous)
    slots = stability_shadow.read_slots(HOME / stability_shadow.FILENAME)
    policy = chatgpt_shadow_policy(probes)
    comparable = [row for row in slots if at - stability_shadow.WINDOW <= row["slot_ms"] <= at
                  and row["probe_policy"] == policy]
    legacy = [*previous.get("chatgpt_priority", {}).get("order", CHATGPT_PRIORITY), CHATGPT_DASHO]
    old = previous.get("chatgpt_ranking")
    groups = {*CHATGPT_PRIORITY, CHATGPT_DASHO}
    if old is not None:
        if (not isinstance(old, dict) or type(old.get("version")) is not int
                or old["version"] != stability_shadow.RANKING_VERSION
                or ("source_policy" in old and (
                    type(old["source_policy"]) is not int
                    or old["source_policy"] != stability_shadow.SOURCE_POLICY
                    or old.get("fallback") != CHATGPT_DASHO))
                or not isinstance(old.get("order"), list) or len(old["order"]) != 3
                or set(old["order"]) != groups or not isinstance(old.get("active"), list)
                or len(set(old["active"])) != len(old["active"]) or not set(old["active"]) <= groups
                or not isinstance(old.get("members"), dict) or set(old["members"]) != groups
                or any(not isinstance(rows, list)
                       or any(not isinstance(identity, str) or not stability_shadow.PATH_ID.fullmatch(identity)
                              for identity in rows) or len(set(rows)) != len(rows)
                       for rows in old["members"].values())):
            raise RuntimeError("Invalid confirmed ChatGPT ranking; restore the verified private record")
        memory, active = old["order"], old["active"]
    else:
        memory = legacy
        _, members = confirmed_chatgpt(previous, at)
        active = [pool for pool in memory if members.get(pool)]
    context = {"groups": memory, "active": active, "at": at, "baseline_round": previous.get("round"),
            "probe_policy": policy, "history_stamp": snapshot_stamp(slots),
            "history": [row["results"] for row in comparable],
            "windows": [row["slot_ms"] for row in comparable], "retained": retained,
            "source_policy": stability_shadow.SOURCE_POLICY, "fallback": CHATGPT_DASHO}
    if promotion is not None:
        context["promotion"] = promotion
    if "primary" in probes:
        timings = stability_shadow.read_performance(HOME / stability_shadow.PERFORMANCE_FILENAME)
        by_slot = {(row["slot_ms"], row["round_group"]): row["milliseconds"]
                   for row in timings if row["probe_policy"] == policy and row.get("round_group")}
        context.update(performance=[by_slot.get((row["slot_ms"], row.get("round_group")), {}) for row in comparable],
                       performance_stamp=snapshot_stamp(timings))
    return context


def verify_ranking(candidate, args, *, rebuild=False, recover=False):
    if REGIONAL:
        if getattr(args, "chatgpt_ordering", None) == "stable-v1":
            decision = stable_order.validate(candidate["regional_order"])
            for wire in candidate["snapshots"].values():
                paths = explicit_paths(wire[0])
                group = next(g for g in wire[1] if g["name"] == CHATGPT)
                actual = [paths[name][1] for name in group["proxies"] if name != "REJECT"]
                if actual != [key for region in decision["regions"] for key in decision["members"][region]]:
                    raise RuntimeError("Regional direct members differ from the frozen order")
        if rebuild:
            slot = candidate["stability"].get("slot")
            rebuilt = build_preview(args, revalidate=True, native_after=datetime.fromisoformat(slot) if slot else None,
                                    frozen_exclusions=candidate["excluded_sources"])
            if {k: v for k, v in rebuilt.items() if k != "diagnostics"} != {
                    k: v for k, v in candidate.items() if k != "diagnostics"}:
                raise RuntimeError("Regional qualification differs from the frozen candidate")
        return
    decision = candidate.get("chatgpt_ranking")
    if decision is None:
        return  # Legacy pending transactions must remain recoverable.
    if recover:
        # A transaction replays its frozen policy, including pre-env records.
        args = argparse.Namespace(**(vars(args) | {"promotion": decision.get("promotion")}))
    promotion = getattr(args, "promotion", stability_shadow.PROMOTION_DEFAULTS)
    if promotion is not None:
        stability_shadow.validate_promotion(promotion)
    previous_path = HOME / "guarded-release.json"
    previous = json.loads(previous_path.read_bytes()) if previous_path.exists() else {}
    context = ranking_context(previous, args.probes, decision["at"], retained=decision["retained"],
                              promotion=promotion)
    observed = json.loads((HOME / "guarded-observations.json").read_bytes())
    if (type(decision.get("source_policy")) is not int
            or decision["source_policy"] != stability_shadow.SOURCE_POLICY
            or decision.get("fallback") != CHATGPT_DASHO
            or decision["baseline_round"] != previous.get("round")
            or decision["inputs"]["observations"] != snapshot_stamp(observed)
            or stability_shadow.formal_decision(context, decision["inputs"], CHATGPT_SG) != decision):
        raise RuntimeError("ChatGPT ranking inputs changed; rebuild the guarded candidate")
    for wire in candidate["snapshots"].values():
        paths = explicit_paths(wire[0])
        groups = {group["name"]: group for group in wire[1]}
        if groups[CHATGPT]["proxies"] != [pool for pool in decision["order"] if pool in groups]:
            raise RuntimeError("ChatGPT groups differ from the frozen ranking")
        for pool, sequence in decision["members"].items():
            names = groups.get(pool, {}).get("proxies", ["REJECT"])
            actual = [paths[name][1] for name in names if name != "REJECT"]
            if actual != sequence or set(actual) != {row[1] for row in decision["inputs"]["pools"][pool]}:
                raise RuntimeError("ChatGPT members differ from the frozen ranking")
    if rebuild:
        preparation = json.loads((HOME / "guarded-stability.json").read_bytes())
        original_slot = preparation.get("slot")
        rebuilt = build_preview(args, revalidate=True,
                                native_after=datetime.fromisoformat(original_slot) if original_slot else None)
        if any(rebuilt[key] != candidate[key]
               for key in ("round", "chatgpt_ranking", "chatgpt_order", "templates", "snapshots")):
            raise RuntimeError("ChatGPT ranking differs from independently rebuilt qualification")


def confirmed_chatgpt(release, now):
    """All three old shipments must agree before any old credentials can be retained."""
    old_url = release.get("chatgpt_health_url", CLIENT_HEALTH_URL)
    if release.get("source_model") != source_model_stamp():
        return old_url, {}
    try:
        admission = json.loads((HOME / DOWNLOAD_ADMISSION).read_bytes())
        if (admission["round"], admission["batch"]) != (release["round"], release["batch"]):
            # Our admission advances before confirmation; retain only the independently captured old deadlines.
            pending = json.loads((HOME / "pending-release.json").read_bytes())
            preparation = json.loads((HOME / "guarded-stability.json").read_bytes())
            baseline = preparation["chatgpt_baseline"]
            if (pending["admission_round"] != admission["round"]
                    or pending.get("admission_batch", pending["candidate"]["batch"]) != admission["batch"]
                    or pending["candidate"]["chatgpt_baseline_round"] != release["round"]
                    or baseline["release"] != snapshot_stamp(release) or baseline["url"] != old_url):
                return old_url, {}
            return old_url, {pool: {identity: until for identity, until in members.items() if until > now}
                             for pool, members in baseline["members"].items()}
        profiles = {(row["kind"]): row["wire"] for row in admission["profiles"].values()}
        if set(profiles) != set(DOWNLOAD_PROFILES):
            return old_url, {}
        retained = None
        for wire in profiles.values():
            identities = explicit_paths(wire[0])
            groups = {group["name"]: group for group in wire[1]}
            if groups[CHATGPT]["url"] != old_url or groups[CHATGPT]["expected-status"] != 204:
                return old_url, {}
            current = {}
            for pool in (REGIONAL_POOLS.values() if REGIONAL else (*CHATGPT_PRIORITY, CHATGPT_DASHO)):
                if pool not in groups:
                    continue
                if groups[pool]["url"] != old_url or groups[pool]["expected-status"] != 204:
                    return old_url, {}
                members = {}
                for name in groups[pool]["proxies"]:
                    if name == "REJECT":
                        continue
                    expiry = min(wire[2][name], wire[3][pool][name])
                    if expiry > now:
                        members[identities[name][1]] = expiry
                current[pool] = members
            if retained is not None and ({pool: list(members.items()) for pool, members in retained.items()} !=
                                         {pool: list(members.items()) for pool, members in current.items()}):
                return old_url, {}
            retained = current
        return old_url, retained or {}
    except (FileNotFoundError, KeyError, ValueError, TypeError, IndexError):
        return old_url, {}


def read_withdrawals():
    try:
        record = json.loads((HOME / WITHDRAWALS).read_bytes())
        if (set(record) != {"revision", "paths"} or type(record["revision"]) is not int
                or record["revision"] < 0 or not isinstance(record["paths"], dict)):
            raise ValueError
        for identity, row in record["paths"].items():
            if (not re.fullmatch(r"[0-9a-f]{64}", identity)
                    or set(row) != {"state", "at", "evidence", "revision"}
                    or row["state"] not in {"withdrawn", "released"} or not native_time(row["at"])
                    or not isinstance(row["evidence"], str) or not row["evidence"].strip()
                    or type(row["revision"]) is not int or not 0 < row["revision"] <= record["revision"]):
                raise ValueError
    except (OSError, ValueError, TypeError, KeyError):
        raise RuntimeError("ChatGPT withdrawal record missing or invalid") from None
    release = HOME / "guarded-release.json"
    if release.exists():
        accepted = json.loads(release.read_bytes()).get("chatgpt_withdrawals", 0)
        if record["revision"] < accepted:
            raise RuntimeError("ChatGPT withdrawal record predates the confirmed release")
    return record


def change_withdrawals(action, identity=None, evidence=None):
    if (HOME / "pending-release.json").exists():
        raise RuntimeError("Settle the pending release before changing ChatGPT withdrawals")
    path = HOME / WITHDRAWALS
    if action == "init":
        if path.exists():
            read_withdrawals()
        else:
            release = HOME / "guarded-release.json"
            previous = json.loads(release.read_bytes()) if release.exists() else {}
            if previous.get("pokemon_integration") or "chatgpt_withdrawals" in previous:
                raise RuntimeError("Restore the existing ChatGPT withdrawal record; initialization is not recovery")
            write_state(path, {"revision": 0, "paths": {}})
        return
    if not re.fullmatch(r"[0-9a-f]{64}", identity or "") or not (evidence or "").strip():
        raise RuntimeError("Withdrawal change requires a stable path identity and evidence reference")
    record = read_withdrawals()
    previous = record["paths"].get(identity)
    if action == "release" and (not previous or previous["state"] != "withdrawn"):
        raise RuntimeError("Path is not withdrawn")
    record["revision"] += 1
    record["paths"][identity] = {"state": "withdrawn" if action == "withdraw" else "released",
                                 "at": datetime.now(UTC).isoformat(), "evidence": evidence,
                                 "revision": record["revision"]}
    write_state(path, record)


def verify_stability(candidate, args):
    """Check the same private proof at promotion, not only when rendering."""
    if uses_withdrawals() and candidate.get("chatgpt_withdrawals") != read_withdrawals()["revision"]:
        raise RuntimeError("ChatGPT withdrawal policy changed; rebuild the guarded candidate")
    if REGIONAL and (candidate.get("chatgpt_policy") != "regional"
                     or candidate.get("chatgpt_health_url") != args.probes["primary"]
                     or not matches_regional_probes(candidate, args.probes)):
        raise RuntimeError("Regional policy or probe changed")
    if REGIONAL and ("regional_order" in candidate) != (getattr(args, "chatgpt_ordering", None) == "stable-v1"):
        raise RuntimeError("Regional ordering policy changed")
    if POKEMON and (candidate.get("chatgpt_policy") != CHATGPT_POLICY
                    or not isinstance(candidate.get("chatgpt_priority"), dict)):
        raise RuntimeError("Regenerate the guarded preview with ChatGPT source priority evidence")
    proof = candidate.get("stability")
    if (not isinstance(proof, dict) or proof.get("version") != 1
            or proof.get("input") != stability_binding(proof.get("paths"), candidate["sources"], args.probes)
            or proof.get("snapshots") != snapshot_stamp(candidate["snapshots"])):
        raise RuntimeError("Regenerate the guarded preview with bound stability evidence")
    single = "health" not in args.probes
    deadlines = stability_deadlines(proof["rounds"], epoch_ms(), args.probes.get("health", [args.probes.get("primary")]),
                                   single=single)
    if candidate["round"] != proof["rounds"][-1]["round"]:
        raise RuntimeError("Guarded preview has a different stability round")
    published = set()
    for wire in candidate["snapshots"].values():
        identities = {name: value[1] for name, value in explicit_paths(wire[0]).items()}
        if (set(identities) != set(wire[2]) or any(
                identity not in deadlines or identity not in proof["paths"].values()
                or wire[2][name] > deadlines[identity]
                for name, identity in identities.items())):
            raise RuntimeError("Guarded nodes lack current three-round stability")
        for members in wire[3].values():
            if any(until > deadlines[identities[name]] for name, until in members.items()):
                raise RuntimeError("Guarded group outlives its stability evidence")
        published.update(identities.values())
    path = HOME / "guarded-observations.json"
    latest = json.loads(path.read_bytes()) if path.exists() else {}
    if any(item["metric"] == "health" and item["identity"] in published
           and item["round_started"] >= candidate["round"] and item["result"] == "failed"
           for item in latest.get("records", [])):
        raise RuntimeError("A newer failed observation revoked guarded stability")
    verify_ranking(candidate, args)


def build_preview(args, *, native_after=None, scheduled_slot=None, stop_requested=None, revalidate=False,
                  frozen_exclusions=()):
    check_stop(stop_requested)
    if args.probes is None:
        raise RuntimeError("Guarded preview requires private probe configuration")
    release = HOME / "guarded-release.json"
    previous_release = json.loads(release.read_bytes()) if release.exists() else {}
    previous_release = applicable_release(previous_release)
    policy = args.probes.get("chatgpt")
    slot = native_after.isoformat() if native_after is not None else None
    preparation_path = HOME / "guarded-stability.json"
    preparation = json.loads(preparation_path.read_bytes()) if preparation_path.exists() else {}
    if preparation and (preparation.get("version") != 1
                        or not isinstance(preparation.get("rounds"), list)
                        or len(preparation["rounds"]) > 3):
        raise RuntimeError("Invalid private stability preparation")
    ordering_policy = getattr(args, "chatgpt_ordering", None)
    policy_version = ordering_policy or ("regional" if REGIONAL else CHATGPT_POLICY if POKEMON else 2)
    uncommitted = (preparation.get("policy") == policy_version
                   and preparation.get("slot") == slot and preparation.get("rounds")
                   and epoch_ms() < preparation["rounds"][0]["round"] + 12 * HOUR
                   and previous_release.get("round", 0) < preparation["rounds"][-1]["round"])
    choice = (False if POKEMON and uncommitted and len(preparation["rounds"]) < 3
              and preparation.get("pokemon") is False else None)
    withdrawals = read_withdrawals() if uses_withdrawals() else None
    excluded_sources = set(frozen_exclusions)
    field_fallbacks, field_digests = [], {}
    diagnostics = ({"optional_source": preparation.get("optional_source", "unconfirmed_source_or_census")}
                   if choice is False else {})

    def collect_inventory(include):
        extra = {"include_pokemon": include, "diagnostics": diagnostics} if POKEMON or REGIONAL else {}
        if "primary" in args.probes:
            extra["primary_url"] = args.probes["primary"]
        if excluded_sources:
            extra["excluded_sources"] = excluded_sources
        inputs = guarded_inputs(args.native_unlock_job, "preview-sources", after=native_after, **extra)
        members, _, sources, degraded, _ = inputs
        with_pokemon = POKEMON and POKEMON["source"] in sources
        prepared = prepare_inventory(
            enabled_airports(**({"inventory": True} if POKEMON or REGIONAL else {})),
            source_fields_degraded=field_fallbacks, retained_sources=degraded,
            field_digests=field_digests,
            **({"revalidate": True} if revalidate and REGIONAL else {}),
            **({"stop_requested": stop_requested} if stop_requested else {}),
            **({"excluded_sources": set(SOURCES) - sources.keys()} if SOURCE_MODEL is not None else {}),
            **({"include_pokemon": bool(with_pokemon)} if POKEMON else {}))
        if native_inventory(members) != prepared[2]:
            raise NativeUnlockPending("Native source inputs changed before observation")
        return inputs, prepared

    while True:
        try:
            inputs, prepared = collect_inventory(choice)
            break
        except PokemonFieldsPending as error:
            diagnostics["optional_source"] = (error.category if error.category != "missing_evidence"
                                              else "unverified_retained_fields")
            choice = False
        except SourceFieldsUnavailable as error:
            if (SOURCE_MODEL is None or required_source(error.source)
                    or not source_integrated(previous_release, error.source)):
                raise
            excluded_sources.add(error.source)
        field_fallbacks.clear()
        field_digests.clear()
    members, batch_receipt, sources, degraded, source_revision = inputs
    (proxies, _, _, aliases), registry, source_state = prepared
    with_pokemon = bool(POKEMON and POKEMON["source"] in sources)
    if POKEMON and not with_pokemon:
        diagnostics.setdefault("optional_source",
                               preparation.get("optional_source", "unconfirmed_source_or_census"))
        LOGGER.info("Excluded optional source=%s phase=preview source_revision=%s reason=%s",
                    POKEMON["source"], source_revision, diagnostics.get("optional_source", "missing_evidence"))
    if POKEMON and not with_pokemon and (not source_integrated(previous_release, POKEMON["source"])
                                       or (SOURCE_MODEL is not None and required_source(POKEMON["source"]))):
        raise NativeUnlockPending("First Pokemon publication requires its complete source and census")
    verified_sources = dict(sources)
    fallbacks = sorted(set(degraded) | set(field_fallbacks))
    for source in fallbacks:
        prior = previous_release.get("sources", {}).get(source, {})
        at = native_time(prior.get("at"))
        now = datetime.now(UTC)
        if (at is None or not now - NATIVE_MAX_AGE <= at <= now
                or prior.get("input") != sources[source]["input"]
                or previous_release.get("source_fields", {}).get(source) != field_digests[source]):
            raise NativeUnlockPending("Cached source fields lack current matching verified input")
        verified_sources[source] = prior
    path = HOME / "guarded-observations.json"
    previous = json.loads(path.read_bytes()) if path.exists() else {}
    # Dedicated HEAD results and exits do not carry between rounds or reset ordinary throughput rotation.
    comparable = {key: value for key, value in args.probes.items() if key not in {"exit", "chatgpt", "primary"}}
    if "speed" in comparable:
        comparable["speed"] = {key: value for key, value in comparable["speed"].items()
                               if key != "retest_block_sha256"}
    stamp = snapshot_stamp(comparable)
    if previous.get("probe_settings") != stamp or previous.get("source_model") != source_model_stamp():
        previous = {}
    explicit = explicit_paths(proxies)
    paths = {name: value[1] for name, value in explicit.items()}
    if REGIONAL:
        # The stable number can survive a replacement. Never reuse its old runtime name for another path.
        numbers = registry.setdefault("runtime", {})
        pending_path = HOME / "pending-release.json"
        if pending_path.exists():
            pending = json.loads(pending_path.read_bytes())["candidate"]["registry"]["runtime"]
            for identity, number in pending.items():
                if numbers.setdefault(identity, number) != number:
                    raise RuntimeError("Runtime numbering conflicts with the pending release")
        for identity in sorted(set(paths.values())):
            numbers.setdefault(identity, len(numbers) + 1)
        if set(numbers.values()) != set(range(1, len(numbers) + 1)):
            raise RuntimeError("Invalid regional runtime numbering")
    binding = stability_binding(paths, sources, args.probes)
    if not uncommitted or preparation.get("input") != binding:
        preparation = {"version": 1, "policy": policy_version, "input": binding,
                       "slot": slot, "paths": paths, "rounds": []}
        if ordering_policy:
            preparation["scheduled"] = scheduled_slot is not None
        if POKEMON:
            preparation["pokemon"] = with_pokemon
            if not with_pokemon:
                preparation["optional_source"] = diagnostics.get("optional_source", "unconfirmed_source_or_census")
    rounds = preparation["rounds"]
    if (POKEMON or REGIONAL) and policy and "chatgpt_baseline" not in preparation:
        old_url, old_members = confirmed_chatgpt(previous_release, epoch_ms())
        preparation["chatgpt_baseline"] = {"release": snapshot_stamp(previous_release),
                                          "url": old_url, "members": old_members}
    if revalidate and len(rounds) != 3:
        raise RuntimeError("Ranking revalidation requires the original complete preparation")
    if 0 < len(rounds) < 3 and epoch_ms() < rounds[-1]["finished"] + STABILITY_GAP:
        raise StabilityPending(rounds[-1]["finished"] + STABILITY_GAP)
    if len(rounds) < 3:
        speed_filter = ({"throughput_names": {n for n, (path, _) in explicit.items() if not dedicated_path(path)}}
                        if POKEMON or REGIONAL else {})
        if REGIONAL:
            speed_filter["client_target"] = args.probes["primary"]
            if len(rounds) == 2 and (policy or "health" not in args.probes) and not any(row["outage"] for row in rounds):
                prior = [set(item["identity"] for item in row["records"] if item["result"] == "success")
                         for row in rounds]
                ready = native_ai_observations(proxies, aliases, members, datetime.now(UTC),
                                               batch=batch_receipt, prospective=True)
                blocked = {identity for identity, row in withdrawals["paths"].items()
                           if row["state"] == "withdrawn"}
                routes, _ = regional_routes(explicit, ready, multiplier_rates(aliases), blocked)
                eligible = {country: sorted(identity for identity, (region, _) in routes.items()
                                            if region == country and identity in prior[0] & prior[1])
                            for country in REGIONAL_POOLS}
                until = min(rounds[0]["round"] + 12 * HOUR, *(
                    int((native_time(row["at"]) + NATIVE_MAX_AGE).timestamp() * 1000) for row in sources.values()))
                if scheduled_slot is not None:
                    until = min(until, int(scheduled_slot.timestamp() * 1000) + 6 * HOUR)
                speed_filter["chatgpt_retry"] = eligible, until
        if POKEMON and len(rounds) == 2 and all(not row["outage"] for row in rounds):
            passes = [{item["identity"] for item in row["records"] if item["result"] == "success"}
                      for row in rounds]
            observations = native_ai_observations(proxies, aliases, members, datetime.now(UTC),
                batch=batch_receipt, legacy_census=tuple(sources[s]["chatgpt_full_census"] for s in SOURCES[:2]),
                **({"prospective": True} if policy else {}))
            ready = [item for item in observations if item.metric == "openai" and item.result == "success"
                     and item.identity in passes[0] and item.identity in passes[1]
                     and withdrawals["paths"].get(item.identity, {}).get("state") != "withdrawn"]
            retry = legacy_policy.retry_plan(ready, previous_release.get("chatgpt_order", {}), {
                "D": CHATGPT_SOURCE_ORDER[CHATGPT_DASHO], "L": CHATGPT_SOURCE_ORDER[CHATGPT_LIANGXIN],
                "Pokemon": POKEMON_ORDER_KEY}, None if policy else CLIENT_HEALTH_URL)
            if policy:
                native_deadlines = [int((native_time(source["at"]) + NATIVE_MAX_AGE).timestamp() * 1000)
                                    for source in sources.values()]
                safe_until = min(rounds[0]["round"] + 12 * HOUR, *native_deadlines)
                if scheduled_slot is not None:
                    safe_until = min(safe_until, int(scheduled_slot.timestamp() * 1000) + 6 * HOUR)
                speed_filter["chatgpt_retry"] = retry, safe_until
            else:
                speed_filter["legacy_retry"] = retry
        if POKEMON:
            speed_filter["client_target"] = policy["primary"] if policy else CLIENT_HEALTH_URL
        check_stop(stop_requested)
        if stop_requested:
            speed_filter["stop_requested"] = stop_requested
        round_record = collect_round(proxies, args.probes, preparation.get("latest", previous),
                                     health_only=len(rounds) < 2, **speed_filter)
        check_stop(stop_requested)
        round_record["finished"] = epoch_ms()
    else:
        round_record = preparation["latest"]
    members, _, _, _, refreshed = guarded_inputs(args.native_unlock_job, "observed-sources", after=native_after,
        **({"excluded_sources": excluded_sources} if excluded_sources else {}),
        **({"primary_url": args.probes["primary"]} if "primary" in args.probes else {}),
        **({"include_pokemon": with_pokemon} if POKEMON else {}))
    if refreshed != source_revision:
        raise NativeUnlockPending("Native source or unlock evidence changed during observation")
    check_stop(stop_requested)
    round_record["probe_settings"] = stamp
    if SOURCE_MODEL is not None:
        round_record["source_model"] = source_model_stamp()
    if len(rounds) < 3:
        rounds.append({
            "round": round_record["round"], "finished": round_record["finished"],
            "outage": round_record["outage"],
            "health_urls": round_record.get("health_urls", []),
            "health_controls": round_record.get("health_controls", []),
            **({"primary": round_record["primary"]} if "primary" in round_record else {}),
            "records": [item for item in round_record["records"]
                        if item["metric"] == "health" and item["round_started"] == round_record["round"]],
        })
        preparation["latest"] = round_record
        # One atomic owner records the completed round before any auxiliary file.
        write_state(preparation_path, preparation)
        write_state(path, round_record)
    if len(rounds) < 3:
        raise StabilityPending(rounds[-1]["finished"] + STABILITY_GAP)
    stable = stability_deadlines(rounds, epoch_ms(), args.probes.get("health", [args.probes.get("primary")]),
                                 single="health" not in args.probes)
    shadow_sample = None
    if not revalidate and POKEMON and (scheduled_slot is not None or policy):
        try:
            slot_ms, status, history = stability_shadow.record_slot(
                HOME / stability_shadow.FILENAME,
                scheduled_slot or stability_shadow.observation_slot(rounds[0]["round"]), rounds, paths.values(),
                chatgpt_shadow_policy(args.probes), args.probes["health"])
            if "primary" in args.probes:
                stability_shadow.record_performance(
                    HOME / stability_shadow.PERFORMANCE_FILENAME, slot_ms, rounds,
                    chatgpt_shadow_policy(args.probes), args.probes["primary"])
        except OSError as error:
            if policy:
                raise RuntimeError("ChatGPT ranking history could not be recorded") from error
            SHADOW_LOGGER.warning("ChatGPT stability shadow state_io_error errno=%s", error.errno)
        except ValueError as error:
            reason = str(error)
            if policy and reason not in {"incomparable_slot", "incomparable_policy", "incomparable_round_group"}:
                raise RuntimeError("Invalid private ChatGPT ranking history") from error
            if reason not in {"incomparable_slot", "incomparable_policy", "incomparable_round_group",
                              "invalid_state", "state_limit"}:
                reason = "invalid_input"
            SHADOW_LOGGER.warning("ChatGPT stability shadow %s", reason)
        else:
            SHADOW_LOGGER.info("ChatGPT stability shadow slot_ms=%s %s", slot_ms, status)
            shadow_sample = slot_ms, history
    if not stable:
        if shadow_sample is not None:
            SHADOW_LOGGER.info("ChatGPT stability shadow slot_ms=%s no_eligible_candidate", shadow_sample[0])
        if not revalidate:
            preparation_path.unlink()
        raise NativeUnlockPending("Completed preparation has no stable path; begin a fresh set of rounds")
    with validation_run(SPOOL) as temporary:
        staging = Path(temporary)
        bundle, batch = rule_snapshot(staging)
        exits = {item["identity"]: item["exit_ip"] for item in round_record["records"]
                 if item["metric"] == "exit" and item["result"] == "success"}
        census = {"legacy_census": tuple(sources[s]["chatgpt_full_census"] for s in SOURCES[:2])} if POKEMON else {}
        diagnostics["native_ai_non_available"] = {}
        if "primary" in args.probes:
            diagnostics["chatgpt_native_paths"] = {}
        denied = set()
        native_ai = native_ai_observations(proxies, aliases, members, datetime.now(UTC),
                                           batch=batch_receipt, exits=exits,
                                           **({"chatgpt_denied": denied} if policy else {}),
                                           **({"path_diagnostics": diagnostics["chatgpt_native_paths"]}
                                              if "primary" in args.probes else {}),
                                           diagnostics=diagnostics["native_ai_non_available"], **census)
        eligibility = {**round_record, "records": [*round_record["records"], *(asdict(o) for o in native_ai)]}
        eligibility["ranking_observations"] = round_record
        ordering = {}
        rejoined = {}
        priority = {}
        ranking = {}
        previous_priority = previous_release.get("chatgpt_priority", {})
        extra = {"primary_health_url": args.probes["primary"]} if "primary" in args.probes else {}
        if withdrawals is not None:
            extra["withdrawals"] = withdrawals["paths"]
        if REGIONAL:
            extra.update(rates=multiplier_rates(aliases), runtime={n: numbers[path] for n, path in paths.items()})
            if ordering_policy:
                if "regional_context" not in preparation:
                    baseline = deepcopy(previous_release.get("regional_order"))
                    rejoined = {key for key, row in withdrawals["paths"].items()
                                if row["state"] == "released" and
                                row["revision"] > previous_release.get("chatgpt_withdrawals", 0)}
                    if baseline is not None and rejoined:
                        stable_order.validate(baseline)
                        baseline["members"] = {region: [key for key in keys if key not in rejoined]
                                               for region, keys in baseline["members"].items()}
                        for event in baseline["history"]:
                            for key in rejoined:
                                event["samples"].pop(key, None)
                    preparation["regional_context"] = {
                        "rounds": rounds, "baseline": baseline,
                        "at": rounds[-1]["finished"], "batch": slot or str(rounds[0]["round"]),
                        "scheduled": preparation["scheduled"],
                        "policy": snapshot_stamp([ordering_policy, args.probes["primary"], "HEAD", 204, 5000])}
                    write_state(preparation_path, preparation)
                extra.update(regional_context=preparation["regional_context"], regional_decision=ranking)
            if policy and args.probes["primary"] not in round_record.get("client_health_controls", ()):
                url, retained = confirmed_chatgpt(previous_release, epoch_ms())
                extra["retain_chatgpt"] = retained if url == args.probes["primary"] else {}
                diagnostics["chatgpt_probe"] = "retained"
        if POKEMON:
            previous_order = previous_release.get("chatgpt_order", {})
            previously_ranked = {identity for sequence in previous_order.values() for identity in sequence}
            consumed = previous_release.get("chatgpt_rejoined")
            release_rows = {identity: row["revision"] for identity, row in withdrawals["paths"].items()
                            if row["state"] == "released"}
            rejoined = {identity: revision for identity, revision in release_rows.items()
                        if ((consumed is not None and consumed.get(identity) == revision)
                            or (consumed is None and identity in previously_ranked
                                and revision <= previous_release.get("chatgpt_withdrawals", 0)))}
            released = release_rows.keys() - rejoined.keys()
            order = {pool: [identity for identity in sequence if identity not in released]
                     for pool, sequence in previous_order.items()}
            if previous_release.get("chatgpt_policy") not in (2, CHATGPT_POLICY):
                order.pop(CHATGPT_SOURCE_ORDER[CHATGPT_DASHO], None)
            if previous_release.get("chatgpt_policy") != CHATGPT_POLICY:
                order.pop(CHATGPT_SOURCE_ORDER[CHATGPT_LIANGXIN], None)
            if not with_pokemon and POKEMON_ORDER_KEY in order:
                ordering[POKEMON_ORDER_KEY] = order[POKEMON_ORDER_KEY]
            extra.update({"full_names": True, "withdrawals": withdrawals["paths"],
                     "preferred_order": order, "orders": ordering,
                     "rates": multiplier_rates(aliases), "released": released, "priority": priority,
                          "previous_priority": previous_priority})
            if policy:
                common_ready = policy["common"] in round_record.get("client_health_controls", ())
                effective_url = policy["common"]
                if not common_ready:
                    effective_url, extra["retain_chatgpt"] = confirmed_chatgpt(previous_release, epoch_ms())
                extra.update(chatgpt_health_url=effective_url, denied_chatgpt=denied)
                diagnostics["chatgpt_probe"] = "current" if common_ready else "retained"
                extra.update(ranking=ranking, ranking_context=ranking_context(
                    previous_release, args.probes, rounds[-1]["finished"], retained=not common_ready,
                    promotion=getattr(args, "promotion", stability_shadow.PROMOTION_DEFAULTS)))
            if shadow_sample is not None:
                extra["shadow_sample"] = shadow_sample
        configs = guarded_pair(bundle, proxies, eligibility, args.domain, args.geo_origin,
                               epoch_ms(), operators=source_operators(aliases),
                               region_hints=source_regions(aliases), stable=stable, **extra)
        if "primary" in args.probes and POKEMON:
            for name, detail in diagnostics["chatgpt_native_paths"].items():
                identity = detail["identity"]
                endpoint = round_record.get("health_endpoints", {}).get(identity, {})
                detail.update(stable=identity in stable, explicitly_denied=name in denied,
                              withdrawn=withdrawals["paths"].get(identity, {}).get("state") == "withdrawn",
                              primary_head=endpoint.get("client_checks", {}).get(
                                  args.probes["primary"], ("unknown", None))[0],
                              pools=[pool for pool, sequence in ranking.get("members", {}).items()
                                     if identity in sequence])
        if POKEMON:
            rejoined.update({identity: release_rows[identity]
                             for pool, sequence in ordering.items()
                             if pool != POKEMON_ORDER_KEY or with_pokemon
                             for identity in sequence if identity in released})
            if with_pokemon and not ordering.get(POKEMON_ORDER_KEY):
                diagnostics["optional_source"] = "no_qualified_paths"
        snapshots = {}
        for kind, (raw, wire) in configs.items():
            snapshots[raw["x-home-snapshot"]] = wire
            if not revalidate:
                check_core(staging, kind, "guarded-raw", dump_profile(raw).encode(),
                           **({"stop_requested": stop_requested} if stop_requested else {}))
                rendered = guarded_at(raw, wire, epoch_ms())
                check_core(staging, kind, "guarded-candidate", dump_profile(rendered).encode(),
                           **({"stop_requested": stop_requested} if stop_requested else {}))
    candidate = {
        "batch": batch, "round": round_record["round"], "outage": round_record["outage"],
        "entry_ipv4_policy": 1,
        "native_unlock_task": None if REGIONAL else (batch_receipt[SOURCES[0]] if POKEMON else batch_receipt)[0],
        "sources": sources, "source_revision": source_revision,
        "degraded_sources": fallbacks, "verified_sources": verified_sources, "source_fields": field_digests,
        "diagnostics": diagnostics,
        "inventory": snapshot_stamp(sorted(source_state)), "registry": registry,
        "templates": {kind: raw for kind, (raw, _) in configs.items()},
        "snapshots": snapshots,
    }
    if SOURCE_MODEL is not None:
        candidate["source_model"] = source_model_stamp()
        candidate["source_integrations"] = {
            source: source_binding(source) for source in (*SOURCES, *((POKEMON["source"],) if POKEMON else ()))
            if source in sources or source_integrated(previous_release, source)}
        candidate["excluded_sources"] = sorted(excluded_sources)
    if withdrawals is not None:
        candidate["chatgpt_withdrawals"] = withdrawals["revision"]
    if REGIONAL:
        candidate.update(chatgpt_policy="regional", chatgpt_health_url=args.probes["primary"],
                         probe_settings=snapshot_stamp(args.probes),
                         chatgpt_baseline_round=previous_release.get("round"))
        if ordering_policy:
            candidate["regional_order"] = ranking
        candidate["source_commits"] = (previous_release.get("source_commits", {}) |
                                       {name: row["task"] for name, row in sources.items() if "task" in row})
    if POKEMON:
        candidate.update(pokemon_integration=True, pokemon_present=with_pokemon, chatgpt_policy=CHATGPT_POLICY,
                         chatgpt_rejoined=rejoined,
                         chatgpt_withdrawals=withdrawals["revision"], chatgpt_order=ordering,
                         chatgpt_priority=priority)
        if policy:
            candidate.update(chatgpt_health_url=effective_url, chatgpt_baseline_round=previous_release.get("round"))
            candidate["chatgpt_ranking"] = ranking
            SHADOW_LOGGER.info("ChatGPT formal ranking reason=%s windows=%s groups=%s",
                              ranking["reason"], len(ranking["windows"]), ranking["active"])
    candidate["stability"] = {"version": 1, "input": binding, "paths": paths,
                              "rounds": rounds, "snapshots": snapshot_stamp(snapshots)}
    if REGIONAL:
        candidate["stability"]["slot"] = slot
    if revalidate:
        return candidate
    verify_stability(candidate, args)
    write_state(HOME / "guarded-preview.json", candidate)
    print("private guarded preview", batch, "outage", round_record["outage"],
          "healthy nodes", len(next(iter(configs.values()))[1][0]),
          "entry classes", round_record["entry_counts"],
          "formal download samples", sum(row["valid"] for row in round_record["speed"].values()))
    if POKEMON:
        print("Pokemon source", "present" if with_pokemon else "absent",
              "ChatGPT SG eligible", len(ordering.get(POKEMON_ORDER_KEY, ())) if with_pokemon else 0)
    return candidate


def matches_regional_probes(record, probes):
    # Before the single-target rollout every regional release required dual controls.
    if "probe_settings" not in record:
        return "health" in probes
    return record["probe_settings"] == snapshot_stamp(probes)


def verify_guarded_baseline(pending, targets, current_script):
    candidate = pending["candidate"]
    if candidate.get("source_model") != source_model_stamp():
        raise RuntimeError("Source configuration changed; settle the transaction with its original configuration")
    if digest_text(current_script) not in {
            pending["script_before"], digest_text(guarded_script(candidate["snapshots"]))}:
        raise RuntimeError("Unexpected native script edit during guarded publication")
    before = {}
    for kind, target in targets.items():
        current = template_path(target).read_text()
        before[kind] = digest_text(current)
        desired = dump_profile(candidate["templates"][kind])
        if before[kind] != pending["before"][kind] and not template_matches(target, desired):
            raise RuntimeError("Unexpected native template edit during guarded publication")
    return before


def phone_admission(registered, shares):
    return (set(registered) == set(ROOTS) and set(shares) == {*ROOTS, PHONE}
            and all(registered[kind] == shares[kind] for kind in ROOTS)
            and all(len({share[field] for share in shares.values()}) == len(shares)
                    for field in ("subscription_id", "share_id", "url")))


def prepare_phone(origin, key):
    """Create only the additional fail-closed native binding, never edit either old root."""
    if PHONE not in ROOT_DNS or (HOME / "pending-release.json").exists():
        raise RuntimeError("Phone preparation requires configured targets and a settled publisher")
    registered = json.loads((HOME / "shares.json").read_bytes())
    release = json.loads((HOME / "guarded-release.json").read_bytes())
    airports = enabled_airports()
    script_id, script = managed_script(key)

    def binding(kind):
        name = PREFIX + kind
        return read_subscription(name, name + ".yaml", airports, script_id, guarded=True)

    def confirm_original():
        if (not script_id or release["script"] != digest_text(script)
                or managed_script(key) != (script_id, script)
                or registered != {kind: binding(kind) for kind in ROOTS}):
            raise RuntimeError("Phone preparation requires both unchanged guarded bindings")

    confirm_original()
    name = PREFIX + PHONE
    filename = name + ".yaml"
    draft = dump_profile(PHONE_DRAFT)
    phone = binding(PHONE)
    if not template_path(filename).is_file():
        if phone:
            raise RuntimeError("Phone binding has no template")
        api(key, "template/add", form={"filename": filename, "text": draft, "category": "clash",
                                       "enableIncludeAll": "false"})
    if not template_matches(filename, draft):
        raise RuntimeError("Existing phone template does not match the protected draft")
    if not phone:
        confirm_original()
        api(key, "subcription/add", form={"name": name, "config": json.dumps({"clash": f"./template/{filename}"}),
                "airports": ",".join(map(str, airports)), "scripts": str(script_id),
                "RefreshUsageOnRequest": "true", "UpdateInterval": str(UPDATE_HOURS),
                "ProtocolWhitelist": GUARDED_PROTOCOL})
        phone = binding(PHONE)
    confirm_original()
    if (not phone or not phone_admission(registered, {**registered, PHONE: phone})
            or yaml.safe_load(request(origin + phone["url"], update_hours=UPDATE_HOURS)) != PHONE_DRAFT):
        raise RuntimeError("Native phone draft was not confirmed")
    print("verified protected native phone draft")


def run_guarded(args, key, *, recover=False, settled_digest=None, refresh=False, adopt_phone=False,
                expected_candidate=None, validate_candidate=None):
    """Advance guarded native targets without replaying earlier eligibility."""
    journal = HOME / "pending-release.json"
    read_only_cleanup = recover and not journal.exists()
    if journal.exists() and not recover:
        raise RuntimeError("Guarded release must either start clean or explicitly recover its pending transaction")
    targets = {kind: PREFIX + kind + ".yaml" for kind in (*ROOTS, PHONE) if kind in ROOT_DNS}
    airports = enabled_airports()
    script_id, initial_script = managed_script(key)
    if not script_id:
        raise RuntimeError("Native managed script ID is missing")

    def roots(phase="release-bindings"):
        shares = {kind: read_subscription(PREFIX + kind, target, airports, script_id, guarded=True, phase=phase)
                  for kind, target in targets.items()}
        if not all(shares.values()):
            raise RuntimeError("Existing protected native shares are required")
        return shares

    shares = roots()
    if refresh and not recover:
        raise RuntimeError("Guarded refresh requires a pending recovery")
    if recover:
        if read_only_cleanup:
            if refresh or settled_digest:
                raise RuntimeError("Confirmed cleanup without a journal permits only readback")
            if json.loads((HOME / "shares.json").read_bytes()) != shares:
                raise RuntimeError("Confirmed cleanup shares differ from the registered native identity")
            candidate = json.loads((HOME / "guarded-preview.json").read_bytes())
            confirmed = json.loads((HOME / "guarded-release.json").read_bytes())
            if any(confirmed.get(field) != value for field, value in {
                    "round": candidate["round"], "batch": candidate["batch"],
                    "script": digest_text(guarded_script(candidate["snapshots"])),
            }.items()):
                raise RuntimeError("No pending transaction or matching confirmed cleanup candidate")
            pending = {"version": GUARDED_TRANSACTION_VERSION, "shares": shares, "candidate": candidate}
            data = b""
        else:
            data = journal.read_bytes()
            pending = json.loads(data)
        if pending.get("version") != GUARDED_TRANSACTION_VERSION or pending["shares"] != shares:
            raise RuntimeError("Pending guarded transaction has a different native identity")
        if pending["candidate"].get("source_model") != source_model_stamp():
            raise RuntimeError("Recover with the original source configuration before migration")
        if REGIONAL and not matches_regional_probes(pending["candidate"], args.probes):
            raise RuntimeError("Recover with the original probe configuration before migration")
        if pending.get("in_flight") and hashlib.sha256(data).hexdigest() != settled_digest:
            raise RuntimeError("Unconfirmed native write; pending guarded release retained")
        if not pending.get("in_flight") and settled_digest:
            raise RuntimeError("No unconfirmed guarded write matches this recovery request")
        if refresh and not pending.get("in_flight"):
            release = HOME / "guarded-release.json"
            confirmed = json.loads(release.read_bytes()) if release.exists() else {}
            candidate = pending["candidate"]
            if all(confirmed.get(field) == value for field, value in {
                    "round": candidate["round"], "batch": candidate["batch"],
                    "script": digest_text(guarded_script(candidate["snapshots"])),
            }.items()):
                # Confirmation is the commit point; refresh cannot turn readback into another write.
                refresh = False
        if refresh:
            before = verify_guarded_baseline(pending, targets, initial_script)
            candidate = build_preview(args)
            if validate_candidate is not None:
                validate_candidate(candidate)
            if (roots() != shares or managed_script(key) != (script_id, initial_script)
                    or before != verify_guarded_baseline(pending, targets, initial_script)):
                raise RuntimeError("Native changes occurred during guarded recovery observation")
            prior_admission = pending.get("admission_round")
            if prior_admission is not None:
                admission = json.loads((HOME / DOWNLOAD_ADMISSION).read_bytes())
                if ((prior_admission, pending.get("admission_batch", pending["candidate"]["batch"])) !=
                        (admission["round"], admission["batch"])):
                    raise RuntimeError("Refresh cannot inherit an unrelated advanced admission")
            pending = {"version": GUARDED_TRANSACTION_VERSION, "shares": shares, "candidate": candidate, "before": before,
                       "script_before": digest_text(initial_script)}
            if prior_admission is not None:
                pending["admission_round"] = prior_admission
                pending["admission_batch"] = admission["batch"]
    else:
        release = HOME / "guarded-release.json"
        if release.exists():
            if json.loads(release.read_bytes())["script"] != digest_text(initial_script):
                raise RuntimeError("Native script differs from the verified guarded release")
        elif not known_legacy_script(initial_script):
            raise RuntimeError("Native script is not a known legacy renderer")
        published = HOME / "shares.json"
        captured = HOME / "guarded-bindings.json"
        if not published.is_file():
            raise RuntimeError("Previously registered shares are required")
        registered = json.loads(published.read_bytes())
        legacy = (PHONE not in shares and registered == {kind: share["url"] for kind, share in shares.items()}
                  and captured.is_file() and json.loads(captured.read_bytes()) == shares)
        if adopt_phone and (not release.is_file() or not phone_admission(registered, shares)):
            raise RuntimeError("Phone adoption requires two unchanged guarded shares and a distinct native share")
        if adopt_phone and (
            not template_matches(targets[PHONE], dump_profile(PHONE_DRAFT))
            or yaml.safe_load(request(args.verify_origin + shares[PHONE]["url"],
                                      update_hours=UPDATE_HOURS)) != PHONE_DRAFT
        ):
            raise RuntimeError("Phone adoption requires the protected native draft")
        if registered != shares and not legacy and not adopt_phone:
            raise RuntimeError("Guarded native identities must match the previously registered shares")
        artifact = HOME / "guarded-preview.json"
        if not artifact.is_file():
            raise RuntimeError("No verified private guarded preview")
        candidate = json.loads(artifact.read_bytes())
        if expected_candidate is not None and candidate != expected_candidate:
            raise RuntimeError("Guarded preview changed before scheduled publication")
        if validate_candidate is not None:
            validate_candidate(candidate)
        if candidate.get("entry_ipv4_policy") != 1:
            raise RuntimeError("Regenerate the guarded preview with IPv4 entry validation before publication")
        pending = {"version": GUARDED_TRANSACTION_VERSION, "shares": shares, "candidate": candidate,
                   "before": {kind: digest_text(template_path(target).read_text())
                              for kind, target in targets.items()},
                   "script_before": digest_text(initial_script)}
    candidate = pending["candidate"]
    if recover and not refresh and "chatgpt_ranking" in candidate:
        # Every recovery check, including stability, must use the transaction's policy.
        args = argparse.Namespace(**(vars(args) | {"promotion": candidate["chatgpt_ranking"].get("promotion")}))
    if set(candidate["templates"]) != set(targets):
        raise RuntimeError("Guarded preview differs from the configured targets")
    snapshots = candidate["snapshots"]
    script = guarded_script(snapshots)
    script_digest = digest_text(script)
    if set(snapshots) != {raw["x-home-snapshot"] for raw in candidate["templates"].values()}:
        raise RuntimeError("Guarded preview has unrelated snapshot payloads")
    download_guard = getattr(args, "guard_downloads", False)
    def confirm_downloads(*, cleanup=False):
        for kind, raw in candidate["templates"].items():
            with readback_stage("confirmed-subscription", kind):
                wire = snapshots[raw["x-home-snapshot"]]
                if cleanup and ordinary_until(raw, wire) <= epoch_ms():
                    # Expired confirmation is still committed; only its fail-closed response is valid.
                    try:
                        request(args.verify_origin + shares[kind]["url"], direct=True, limit=DOWNLOAD_MAX_BODY)
                    except HTTPError as error:
                        with error:
                            if error.code != 503:
                                raise
                    else:
                        raise RuntimeError("Expired confirmed subscription was not refused")
                else:
                    guarded_readback(args.verify_origin, shares[kind]["url"], raw, wire, direct=True)

    if recover and not refresh and not pending.get("in_flight"):
        record_path = HOME / "guarded-release.json"
        confirmed = json.loads(record_path.read_bytes()) if record_path.exists() else {}
        if all(confirmed.get(key) == value for key, value in {
                "round": candidate["round"], "batch": candidate["batch"], "script": script_digest,
        }.items()):
            if (initial_script != script or roots() != shares or any(
                    not template_matches(target, dump_profile(candidate["templates"][kind]))
                    for kind, target in targets.items())):
                raise RuntimeError("Already-confirmed release differs from its native state")
            if download_guard:
                admission = json.loads((HOME / DOWNLOAD_ADMISSION).read_bytes())
                if admission != download_admission(candidate, shares, qualified=False):
                    raise RuntimeError("Already-confirmed release differs from its download admission")
                confirm_downloads(cleanup=True)
            cleanup_confirmed(journal, candidate)
            return
    if read_only_cleanup:
        raise RuntimeError("Confirmed cleanup identity changed; native writes are forbidden")
    if download_guard:
        admission = download_admission(candidate, shares)
        largest = {**pending, "in_flight": max((*targets, "script"), key=len),
                   "admission_round": admission["round"], "admission_batch": admission["batch"],
                   "download_proof": {"expires": 2**53 - 1,
                                      "shares": dict.fromkeys(admission["profiles"], "0" * 64)}}
        if len(json.dumps(largest, ensure_ascii=False, separators=(",", ":")).encode()) + 1 > 4 * DOWNLOAD_MAX_BODY:
            raise RuntimeError("Pending guarded release exceeds the approved state size before native writes")

    def verify_inventory(phase):
        verify_stability(candidate, args)
        if POKEMON:
            release_file = HOME / "guarded-release.json"
            confirmed = applicable_release(json.loads(release_file.read_bytes())) if release_file.exists() else {}
            decision = candidate["chatgpt_priority"]
            if "chatgpt" in args.probes and (decision["comparison"]
                                           or candidate["chatgpt_baseline_round"] != confirmed.get("round")):
                raise RuntimeError("Confirmed ChatGPT baseline changed since the guarded preview")
            if legacy_policy.priority(confirmed.get("chatgpt_priority", {}), decision["comparison"], CHATGPT_PRIORITY) != decision:
                raise RuntimeError("Confirmed ChatGPT source priority changed since the guarded preview")
        if not candidate.get("source_revision"):
            raise RuntimeError("Native inventory changed or lacks source evidence; refresh the guarded candidate")
        members, _, sources, _, source_revision = guarded_inputs(args.native_unlock_job, phase,
            **({"excluded_sources": candidate["excluded_sources"]} if candidate.get("excluded_sources") else {}),
            **({"primary_url": args.probes["primary"]} if "primary" in args.probes else {}),
            **({"include_pokemon": candidate["pokemon_present"]} if POKEMON else {}))
        if snapshot_stamp(sorted(native_inventory(members))) != candidate["inventory"]:
            raise RuntimeError("Native node inventory changed after guarded preview")
        if source_revision != candidate["source_revision"] or sources != candidate["sources"]:
            raise NativeUnlockPending("Native source or unlock evidence changed after guarded preview")
        if SOURCE_MODEL is not None:
            inventory_name = PREFIX + "inventory"
            if not read_subscription(inventory_name, inventory_name + ".yaml",
                                     enabled_airports(inventory=True), private=True, phase=phase):
                raise RuntimeError("Restricted inventory binding changed after preview")
        if REGIONAL or "chatgpt_ranking" in candidate:
            verify_ranking(candidate, args, rebuild=True, recover=recover and not refresh)
        if candidate["degraded_sources"]:
            previous = json.loads((HOME / "guarded-release.json").read_bytes())
            now = datetime.now(UTC)
            for source in candidate["degraded_sources"]:
                prior = previous.get("sources", {}).get(source, {})
                at = native_time(prior.get("at"))
                if (at is None or not now - NATIVE_MAX_AGE <= at <= now
                        or prior != candidate["verified_sources"][source]
                        or previous.get("source_fields", {}).get(source) != candidate["source_fields"][source]):
                    raise NativeUnlockPending("Cached source field evidence expired before publication")

    def preflight(staging):
        _, batch = rule_snapshot(staging)
        if batch != candidate["batch"]:
            raise RuntimeError("Rule batch changed after guarded preview")
        for kind, raw in candidate["templates"].items():
            if PHONE in targets:
                expected_tun = {"mtu": PC_TUN_MTU} if kind == "flclash" and PC_TUN_MTU is not None else None
                if raw.get("tun") != expected_tun:
                    raise RuntimeError("Guarded preview differs from the configured PC TUN setting")
            wire = snapshots[raw["x-home-snapshot"]]
            profile = guarded_at(raw, wire, epoch_ms())
            # Independently reconstruct and verify the safe base and the wire in state.
            original = {**profile, "proxies": wire[0], "proxy-groups": wire[1]}
            priority = candidate["chatgpt_priority"]["order"] if POKEMON else None
            if guarded_template(original, wire[2], wire[3], pokemon_policy=bool(POKEMON),
                                chatgpt_priority=priority,
                                chatgpt_groups=candidate.get("chatgpt_ranking", {}).get("order")) != (raw, wire):
                raise RuntimeError("Guarded template is not a verified safe base")
            check_core(staging, kind, "guarded-preflight", dump_profile(profile).encode())

    def apply_step(name, operation, confirmed):
        pending["in_flight"] = name
        write_state(journal, pending)
        operation()
        if roots() != shares or not confirmed():
            raise RuntimeError("Guarded native write could not be confirmed")
        pending.pop("in_flight")
        write_state(journal, pending)

    verify_inventory("preflight-sources")
    with (validation_run(SPOOL) as temp, ExitStack() as rules_fence,
          ((HOME / DOWNLOAD_FENCE).open("a") if download_guard else nullcontext()) as download_fence):
        staging = Path(temp)
        preflight(staging)
        rule_dir = rules_fence.enter_context(settled_rule_batch())
        if rule_dir.name != candidate["batch"]:
            raise RuntimeError("Rule batch changed before native publication")
        if download_guard:
            verify_public_geo(args.geo_origin, staging)
        if managed_script(key) != (script_id, initial_script) or roots() != shares:
            raise RuntimeError("Guarded native identity changed before publication")
        verify_guarded_baseline(pending, targets, initial_script)
        pending.pop("in_flight", None)
        write_state(journal, pending)
        # Fallback templates are safe without the new script; apply the shared script last.
        for kind, target in targets.items():
            desired = dump_profile(candidate["templates"][kind])
            if not template_matches(target, desired):
                if digest_text(template_path(target).read_text()) != pending["before"][kind]:
                    raise RuntimeError("Concurrent native template edit during guarded publication")
                apply_step(kind, partial(template, key, target, desired, exists=True),
                           partial(template_matches, target, desired))
        verify_inventory("pre-script-sources")
        script_actual = managed_script(key)
        if script_actual != (script_id, script):
            if script_actual != (script_id, initial_script):
                raise RuntimeError("Concurrent native script edit during guarded publication")
            apply_step("script", lambda: api(key, "script/update", body={"id": script_id, "name": PREFIX + "managed",
                       "version": script_digest, "content": script}), lambda: managed_script(key) == (script_id, script))
        for kind, raw in candidate["templates"].items():
            origin = API if download_guard else args.verify_origin
            with readback_stage("native-subscription" if download_guard else "formal-subscription", kind):
                profile = guarded_readback(origin, shares[kind]["url"], raw,
                                           snapshots[raw["x-home-snapshot"]],
                                           **({"direct": True} if download_guard else {}))
            check_core(staging, kind, "guarded-native", profile)

        def confirm_native():
            verify_inventory("confirm-sources")
            if (roots("confirm-bindings") != shares or managed_script(key) != (script_id, script) or any(
                    not template_matches(target, dump_profile(candidate["templates"][kind]))
                    for kind, target in targets.items())):
                raise RuntimeError("Guarded native state drifted during readback")

        confirm_native()
        release_record = {"round": candidate["round"], "batch": candidate["batch"],
                          "native_unlock_task": candidate.get("native_unlock_task"),
                          "sources": candidate["verified_sources"], "source_fields": candidate["source_fields"],
                          "degraded_sources": candidate["degraded_sources"],
                          "script": script_digest}
        if "source_model" in candidate:
            release_record["source_model"] = candidate["source_model"]
            release_record["source_integrations"] = candidate["source_integrations"]
        if "chatgpt_withdrawals" in candidate:
            release_record["chatgpt_withdrawals"] = candidate["chatgpt_withdrawals"]
        if "diagnostics" in candidate:
            release_record["diagnostics"] = candidate["diagnostics"]
        if REGIONAL:
            release_record.update(chatgpt_policy=candidate["chatgpt_policy"],
                                  chatgpt_health_url=candidate["chatgpt_health_url"],
                                  source_commits=candidate["source_commits"])
            if "probe_settings" in candidate:
                release_record["probe_settings"] = candidate["probe_settings"]
            if "regional_order" in candidate:
                release_record["regional_order"] = deepcopy(candidate["regional_order"])
                release_record["regional_order"]["confirmed_at"] = epoch_ms()
        if POKEMON:
            release_record.update({key: candidate[key] for key in
                                   ("pokemon_integration", "pokemon_present", "chatgpt_withdrawals",
                                    "chatgpt_order", "chatgpt_policy", "chatgpt_rejoined", "chatgpt_priority")})
            if "chatgpt_health_url" in candidate:
                release_record["chatgpt_health_url"] = candidate["chatgpt_health_url"]
            if "chatgpt_ranking" in candidate:
                release_record["chatgpt_ranking"] = candidate["chatgpt_ranking"]
        if download_guard:
            if (RULES / "current").resolve(strict=True).name != candidate["batch"]:
                raise RuntimeError("Rule batch changed before download admission")
            admission = download_admission(candidate, shares)
            fcntl.flock(download_fence, fcntl.LOCK_EX)
            pending["admission_round"] = admission["round"]
            pending["admission_batch"] = admission["batch"]
            proofs = {name: token_urlsafe(32) for name in admission["profiles"]}
            pending["download_proof"] = {
                "expires": epoch_ms() + DOWNLOAD_PROOF_MS,
                "shares": {name: digest_text(secret) for name, secret in proofs.items()},
            }
            write_state(journal, pending)
            write_state(HOME / DOWNLOAD_ADMISSION, admission)
            for kind, raw in candidate["templates"].items():
                identity = next(name for name, profile in admission["profiles"].items() if profile["kind"] == kind)
                with readback_stage("formal-subscription", kind):
                    guarded_readback(args.verify_origin, shares[kind]["url"], raw,
                                     snapshots[raw["x-home-snapshot"]], direct=True,
                                     publication_proof=proofs[identity])
            verify_public_geo(args.geo_origin, staging)
            confirm_native()
            if (RULES / "current").resolve(strict=True).name != candidate["batch"]:
                raise RuntimeError("Rule batch changed during formal download readback")
        write_state(HOME / "numbering.json", candidate["registry"])
        write_state(HOME / "shares.json", shares)
        if POKEMON:
            release_record["published_at"] = datetime.now(UTC).isoformat()
        write_state(HOME / "guarded-release.json", release_record)
        if download_guard:
            confirm_downloads()
        cleanup_confirmed(journal, candidate)
    print("degraded" if candidate["degraded_sources"] or candidate.get("outage") else "verified",
          "guarded native publication", candidate["batch"])


def digest_text(text):
    return hashlib.sha256(text.encode()).hexdigest()


def run(args, key, recover_only=False, settled_digest=None):
    journal = HOME / "pending-release.json"
    if PHONE in ROOT_DNS:
        raise RuntimeError("Three targets require guarded publication")
    if (HOME / "guarded-release.json").exists():
        raise RuntimeError("The verified native release must use the guarded publisher")
    if journal.exists():
        pending = json.loads(journal.read_bytes())
        if pending.get("version") != 3:
            raise RuntimeError("Legacy pending release requires the previous publisher")
        if "in_flight" in pending and settled_digest is None:
            raise RuntimeError("Unconfirmed native write; pending release retained")
    elif recover_only:
        raise RuntimeError("No pending release to recover")
    targets = {kind: PREFIX + kind + ".yaml" for kind in ROOTS}
    airports = enabled_airports()
    script_id = ensure_script(key)
    if not script_id:
        raise RuntimeError("Native managed script ID is missing")

    def get_shares():
        if ensure_script(key) != script_id:
            raise RuntimeError("Native managed script identity changed")
        shares = {kind: read_subscription(PREFIX + kind, name, airports, script_id)
                  for kind, name in targets.items()}
        if not all(shares.values()):
            raise RuntimeError("Existing root subscriptions and shares are required")
        return shares

    if journal.exists():
        restore_pending(key, journal, targets, get_shares, args.verify_origin, settled_digest)
    if recover_only:
        return
    root_shares = get_shares()
    (proxies, preferred, telegram, _), registry, _ = prepare_inventory(airports)
    with validation_run(SPOOL) as temporary:
        staging = Path(temporary)
        bundle, batch = rule_snapshot(staging)
        configs = derive_profiles(candidate(bundle, proxies, preferred, telegram, args.domain, args.geo_origin),
                                 ROOT_DNS)
        write_state(HOME / "numbering.json", registry)
        publish_profiles(args.verify_origin, key, root_shares, get_shares, targets, configs, staging, journal)
    print("verified", batch, "nodes", dict(Counter(p["name"][0] for p in proxies)),
          "preferred", len(preferred), "Telegram candidates", len(telegram))


def dump_profile(config):
    return yaml.safe_dump(config, allow_unicode=True, sort_keys=False)


def publish_profiles(origin, key, shares, get_shares, targets, configs, staging, journal):
    if not all(shares.get(kind) for kind in targets):
        raise RuntimeError("Existing root subscriptions and shares are required")
    for kind, expected in configs.items():
        check_core(staging, kind, "preflight", dump_profile(rendered_profile(expected, [])).encode())
    if get_shares() != shares:
        raise RuntimeError("Native subscriptions changed before publication")
    records = {}
    old_shares = HOME / "shares.json"
    published = json.loads(old_shares.read_bytes()) if old_shares.exists() else {}
    for kind, name in targets.items():
        path = template_path(name)
        share = shares[kind]
        if kind in published and published[kind] not in (share, share["url"]):
            raise RuntimeError(f"Unexpected change to the published share for {kind}")
        if not path.is_file():
            raise RuntimeError(f"Missing native template for {kind}")
        previous = path.read_text()
        native_readback(origin, share["url"], yaml.safe_load(previous))
        records[kind] = {"share": share, "before": previous, "candidate": dump_profile(configs[kind])}
    shares = {kind: record["share"] for kind, record in records.items()}
    if get_shares() != shares:
        raise RuntimeError("Native subscriptions changed before template writes")
    pending = {"version": 3, "targets": records}
    write_state(journal, pending)
    try:
        for kind, name in targets.items():
            record = records[kind]
            if not template_matches(name, record["before"]):
                raise RuntimeError(f"Native template changed before write: {name}")
            if not template_matches(name, record["candidate"]):
                replace_template(key, journal, pending, targets, get_shares, kind, "candidate")
        for kind, share in shares.items():
            raw = native_readback(origin, share["url"], configs[kind])
            check_core(staging, kind, "native", raw)
        if get_shares() != shares or any(
            not template_matches(name, records[kind]["candidate"]) for kind, name in targets.items()
        ):
            raise RuntimeError("Native subscriptions changed during publication")
        write_state(old_shares, shares)
    except Exception:
        if "in_flight" not in json.loads(journal.read_bytes()):
            restore_pending(key, journal, targets, get_shares, origin)
        raise
    journal.unlink()
    sync_directory(journal.parent)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:  # noqa: BLE001 - sanitize all errors at the CLI boundary
        # Upstream HTTP errors and malformed input can embed private URLs or YAML.
        message = str(error) if type(error) is RuntimeError else type(error).__name__
        raise SystemExit(f"Publication stopped: {message}") from None
