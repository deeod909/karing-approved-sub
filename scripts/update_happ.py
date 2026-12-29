#!/usr/bin/env python3
"""Refresh ONLY the three Happ test subscriptions from the public RU-tested pool."""
import argparse
import base64
import ipaddress
import json
import re
import uuid
from pathlib import Path
from urllib.parse import unquote, urlsplit, parse_qs
from urllib.request import Request, urlopen

SOURCE = "https://raw.githubusercontent.com/splatedk-web/vless-splate-configs-country/main/subscriptions/vless.txt"
# Explicit allowlist of foreign exit countries. Unknown flags and Russia/CIS are not eligible.
COUNTRIES = set("AT AU BE BG BR CA CH CL CY CZ DE DK EE ES FI FR GB GR HK HR HU ID IE IL IN IS IT JP KR LT LU LV MY NL NO NZ PH PL PT RO RS SE SG SI SK TH TR TW US VN ZA".split())
NAMES = ("Happ-Test.txt", "Happ-Test-01.txt", "Happ-Test-02.txt")
APPROVED = ("Happ-Approved.txt", "Karing-Approved.txt")
MAX_BYTES = 4 * 1024 * 1024

def decode64(value):
    raw = unquote(value).encode("ascii")
    return base64.b64decode(raw + b"=" * (-len(raw) % 4), altchars=b"-_", validate=True)

def encode64(raw):
    return base64.b64encode(raw).decode("ascii")

def vmess_data(line):
    raw = decode64(line[8:].split("#", 1)[0])
    return json.loads(raw), raw

def endpoint(line):
    if line.startswith("vmess://"):
        obj, _ = vmess_data(line)
        host, port = str(obj["add"]), int(obj["port"])
    else:
        u = urlsplit(line)
        host, port = u.hostname, u.port
    if not host or not port or not 1 <= port <= 65535:
        raise ValueError("invalid endpoint")
    host = host.lower().rstrip(".")
    try:
        if not ipaddress.ip_address(host).is_global:
            raise ValueError("non-public endpoint")
    except ValueError as exc:
        # A non-IP hostname must look like a real public DNS name.
        if ":" in host or re.fullmatch(r"[0-9.]+", host) or not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z0-9-]+", host):
            raise ValueError("invalid host") from exc
        if host.endswith((".local", ".internal", ".localhost")):
            raise ValueError("local hostname")
    return (host, port)

def parse_node(line):
    if len(line) > 32768 or any(ord(c) < 32 for c in line):
        return None
    scheme = line.split(":", 1)[0]
    if scheme not in {"vless", "vmess", "ss", "trojan", "hysteria2"}:
        return None
    if scheme == "vmess":
        d, raw = vmess_data(line)
        uuid.UUID(str(d["id"]))
        name = str(d.get("ps", ""))
        line = "vmess://" + encode64(raw)
    else:
        u = urlsplit(line)
        name = unquote(u.fragment)
        if not u.username:
            return None
        q = parse_qs(u.query)
        if scheme == "vless":
            uuid.UUID(unquote(u.username))
            if q.get("encryption", ["none"])[0] != "none":
                return None
        elif scheme == "ss":
            # SIP002 format: either plain method:password or base64 of it.
            if u.password is not None:
                auth = unquote(u.username) + ":" + unquote(u.password)
            else:
                auth = decode64(u.username).decode("utf-8")
            method, sep, password = auth.partition(":")
            if not sep or not password or method not in {
                "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
                "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
                "2022-blake3-chacha20-poly1305"}:
                return None
    flag = re.match(r"^\s*([\U0001F1E6-\U0001F1FF]{2})", name)
    if not flag:
        return None
    country = "".join(chr(ord(c) - 0x1F1E6 + 65) for c in flag.group(1))
    ping = re.search(r"\b(\d+)\s*ms\b", name, re.I)
    if country not in COUNTRIES or not ping or not 0 < int(ping.group(1)) < 400:
        return None
    return int(ping.group(1)), endpoint(line), line

def extract(text, excluded):
    candidates = []
    for raw in text.splitlines():
        try:
            node = parse_node(raw.strip())
            if node:
                candidates.append(node)
        except (ValueError, TypeError, KeyError, UnicodeError, OverflowError):
            continue
    seen = set(excluded)
    selected = []
    for _, ep, line in sorted(candidates, key=lambda n: n[0]):
        if ep not in seen:
            selected.append(line)
            seen.add(ep)
    # Two small nonoverlapping batches (up to 20 each); combined profile contains both.
    return selected[:40]

def fetch_source():
    req = Request(SOURCE, headers={"User-Agent": "Happ-Test-Refresh/1.0"})
    with urlopen(req, timeout=40) as response:
        raw = response.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("source too large")
    return raw.decode("utf-8-sig")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-file", type=Path, help="offline test input")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    args = parser.parse_args()
    root = args.root
    excluded = set()
    for name in APPROVED:
        for line in (root / name).read_text(encoding="utf-8").splitlines():
            if "://" in line and not line.startswith("#"):
                try:
                    excluded.add(endpoint(line.strip()))
                except (ValueError, TypeError, KeyError, UnicodeError):
                    raise RuntimeError("Invalid approved profile; refusing to overwrite test files")
    data = args.source_file.read_text(encoding="utf-8-sig") if args.source_file else fetch_source()
    selected = extract(data, excluded)
    if not selected:
        raise RuntimeError("No eligible servers; previous subscriptions preserved")
    groups = (selected, selected[::2], selected[1::2])
    titles = ("Happ Test RU - All", "Happ Test RU - 01", "Happ Test RU - 02")
    for name, title, rows in zip(NAMES, titles, groups):
        body = "#profile-title: " + title + "\n#profile-update-interval: 2\n" + "\n".join(rows) + "\n"
        (root / name).write_text(body, encoding="utf-8")
        print(f"{name}: {len(rows)} configurations")
    print("Latency and availability are claims from the Russian monitoring source, not independently measured by this workflow.")

if __name__ == "__main__":
    main()
