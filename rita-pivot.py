#!/usr/bin/env python3
"""rita-pivot: who on the client network talked to this IP or domain, and with what program.

Usage (on a RITA box, as an admin user):
    sudo rita-pivot 203.0.113.10
    sudo rita-pivot -d 7 -H workstation-01 203.0.113.10 198.51.100.20
    sudo rita-pivot example.com
    sudo rita-pivot '*.example.net'

For each IP it prints the registered owner (RDAP), then the Elastic endpoint
network events to or from it, grouped host -> process -> user, with ports and
first/last seen. For a domain it searches endpoint DNS lookups instead.

Scope: by default only this client's endpoint data is searched, using
data_stream.namespace = client.id from the bridge config (the client slug).
Use -N NAMESPACE when a client's Elastic namespace differs from its slug, or
--all-clients to search every client. Use -H to narrow to one host.
Read-only: it only runs searches. Elastic URL and credentials currently come
from a RITA Alert Bridge config (/opt/rita-bridge/config.yaml by default, or
--config PATH), so it needs sudo and never puts the password on the command
line. A standalone config file and a no-SIEM Zeek mode are planned.

Install:
    sudo cp rita-pivot.py /usr/local/bin/rita-pivot && sudo chmod 755 /usr/local/bin/rita-pivot
"""
import argparse
import base64
import ipaddress
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.request

CONFIG = "/opt/rita-bridge/config.yaml"
NET_INDEX = "logs-endpoint.events.network-*"
TIMEOUT = 30


def die(msg, code=1):
    print(f"rita-pivot: {msg}", file=sys.stderr)
    sys.exit(code)


def unquote(v):
    """YAML scalar value: quoted (keep everything inside, even ' #') or bare (drop a trailing comment)."""
    v = v.strip()
    if v[:1] in ("\"", "'"):
        end = v.find(v[0], 1)
        return v[1:end] if end > 0 else v[1:]
    return v.split(" #")[0].strip()


def read_es_config(path):
    """Minimal parser for the elasticsearch block of the bridge config (no PyYAML needed)."""
    try:
        with open(path) as f:
            lines = f.readlines()
    except PermissionError:
        die(f"cannot read {path}: run with sudo")
    except FileNotFoundError:
        die(f"{path} not found: is this a RITA bridge box?")
    url = user = pw = client_id = None
    in_es = in_urls = in_client = False
    for raw in lines:
        line = raw.rstrip("\n")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            in_es = line.startswith("elasticsearch:")
            in_client = line.startswith("client:")
            in_urls = False
            continue
        if in_client and line.strip().startswith("id:"):
            client_id = unquote(line.strip().split(":", 1)[1])
            continue
        if not in_es:
            continue
        s = line.strip()
        if s.startswith("urls:"):
            in_urls = True
            continue
        if in_urls and s.startswith("- "):
            url = url or unquote(s[2:])
            continue
        in_urls = False
        if s.startswith("username:"):
            user = unquote(s.split(":", 1)[1])
        elif s.startswith("password:"):
            pw = unquote(s.split(":", 1)[1])
    if not (url and user and pw) or pw.startswith("YOUR_"):
        die(f"elasticsearch url/username/password not set in {path}")
    if client_id and client_id.upper().startswith("CHANGEME"):
        client_id = None
    return url.rstrip("/"), user, pw, client_id


def http_json(url, body=None, auth=None):
    req = urllib.request.Request(url, method="POST" if body is not None else "GET")
    req.add_header("Accept", "application/json")
    if auth:
        tok = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
        req.add_header("Authorization", f"Basic {tok}")
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, data=data, timeout=TIMEOUT, context=ctx) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        detail = e.read().decode(errors="replace")[:300]
        raise RuntimeError(f"HTTP {e.code}: {detail}")
    except urllib.error.URLError as e:
        raise RuntimeError(f"connection failed: {e.reason}")


def rdap(ip):
    try:
        d = http_json(f"https://rdap.org/ip/{ip}")
    except RuntimeError as e:
        return f"(RDAP lookup failed: {e})"
    org = ""
    for ent in d.get("entities", []):
        try:
            for item in ent["vcardArray"][1]:
                if item[0] == "fn":
                    org = item[3]
                    break
        except (KeyError, IndexError, TypeError):
            continue
        if org:
            break
    rng = f"{d.get('startAddress', '?')} - {d.get('endAddress', '?')}"
    return f"{d.get('name', '?')} | {org or '?'} | {rng} | {d.get('country', '')}".rstrip(" |")


def group_aggs():
    return {
        "host": {
            "terms": {"field": "host.name", "size": 10},
            "aggs": {
                "proc": {
                    "terms": {"field": "process.executable", "size": 10, "missing": "(no process)"},
                    "aggs": {
                        "user": {"terms": {"field": "user.name", "size": 5, "missing": "(no user)"}},
                        "port": {"terms": {"field": "destination.port", "size": 6}},
                        "first": {"min": {"field": "@timestamp"}},
                        "last": {"max": {"field": "@timestamp"}},
                    },
                }
            },
        }
    }


def build_query(target, days, host, namespace=None):
    filters = [{"range": {"@timestamp": {"gte": f"now-{days}d"}}}]
    if namespace:
        filters.append({"term": {"data_stream.namespace": namespace}})
    if host:
        filters.append({"term": {"host.name": host.lower()}})
    try:
        ipaddress.ip_address(target)
        filters.append({"bool": {"should": [
            {"term": {"destination.ip": target}},
            {"term": {"source.ip": target}},
        ], "minimum_should_match": 1}})
        kind = "ip"
    except ValueError:
        if not re.fullmatch(r"[A-Za-z0-9*._-]+", target):
            die(f"not an IP or domain: {target}")
        if "*" in target:
            filters.append({"wildcard": {"dns.question.name": {"value": target.lower()}}})
        else:
            filters.append({"term": {"dns.question.name": target.lower()}})
        kind = "domain"
    return kind, {"size": 0, "track_total_hits": True,
                  "query": {"bool": {"filter": filters}}, "aggs": group_aggs()}


def print_result(res):
    total = res.get("hits", {}).get("total", {}).get("value", 0)
    print(f"  endpoint events: {total}")
    for h in res.get("aggregations", {}).get("host", {}).get("buckets", []):
        print(f"  host {h['key']}  ({h['doc_count']} events)")
        for p in h["proc"]["buckets"]:
            users = ", ".join(u["key"] for u in p["user"]["buckets"]) or "?"
            ports = ", ".join(str(x["key"]) for x in p["port"]["buckets"]) or "-"
            first = (p["first"].get("value_as_string") or "?")[:19]
            last = (p["last"].get("value_as_string") or "?")[:19]
            print(f"    {p['key']}")
            print(f"      user: {users} | ports: {ports} | {p['doc_count']} events | {first} .. {last} UTC")
    if total == 0:
        print("  (no endpoint events: the host may not run Elastic Agent with network events, "
              "nothing matched in the window (try -d 7), or the client's Elastic namespace "
              "differs from its slug (try -N NAME, or --all-clients))")


def main():
    ap = argparse.ArgumentParser(description="Pivot a RITA alert destination to host/process/user via Elastic endpoint data.")
    ap.add_argument("targets", nargs="+", help="IP address(es) or domain(s); domains may use * wildcards")
    ap.add_argument("-d", "--days", type=int, default=3, help="look back this many days (default 3)")
    ap.add_argument("-H", "--host", help="only this endpoint host.name")
    ap.add_argument("--config", default=CONFIG, help=f"bridge-style config with elasticsearch and client blocks (default {CONFIG})")
    ap.add_argument("-N", "--namespace", help="Elastic data_stream.namespace to search (default: client.id from the bridge config)")
    ap.add_argument("--all-clients", action="store_true", help="search every client's endpoint data, not just this one")
    ap.add_argument("--no-rdap", action="store_true", help="skip the RDAP owner lookup")
    a = ap.parse_args()
    if a.days < 1 or a.days > 90:
        die("--days must be 1..90")

    url, user, pw, client_id = read_es_config(a.config)
    if a.all_clients:
        ns = None
    else:
        ns = a.namespace or client_id
        if not ns:
            die("no client.id in the bridge config: pass -N NAMESPACE or --all-clients")
    scope = "all clients" if ns is None else f"namespace {ns}"
    for t in a.targets:
        kind, q = build_query(t, a.days, a.host, ns)
        print(f"=== {t}  (last {a.days}d, {scope}{', host ' + a.host if a.host else ''})")
        if kind == "ip" and not a.no_rdap:
            print(f"  owner: {rdap(t)}")
        try:
            res = http_json(f"{url}/{NET_INDEX}/_search", q, (user, pw))
        except RuntimeError as e:
            print(f"  Elastic search failed: {e}")
            continue
        print_result(res)
        print()


if __name__ == "__main__":
    main()
