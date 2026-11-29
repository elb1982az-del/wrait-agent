"""Minimal YAML scope loader for Wraith.

Only the simple ``allowed:`` list format is supported, which keeps the APK free
of third-party Python packages while still giving the safety layer a real
configuration file. Domain entries are resolved to IPv4 addresses at load time
so every downstream gate still checks a literal IP.
"""

from __future__ import annotations

import ipaddress
import os
import re
from typing import Callable, Iterable, List, Optional, Tuple

DOMAIN_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
DOMAIN_RE = re.compile(r"^" + DOMAIN_LABEL + r"(?:\." + DOMAIN_LABEL + r")*\.?$")
IP_CIDR_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?$")
_DNS_CACHE: dict[str, List[str]] = {}
_RESOLVER_HOOK: Optional[Callable[[str], Iterable[object]]] = None


def default_scope_text() -> str:
    path = os.path.join(os.path.dirname(__file__), "data", "default_scope.yaml")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read()
    except OSError:
        return "allowed:\n  - 192.168.0.0/24\n"


def clear_dns_cache() -> None:
    _DNS_CACHE.clear()


def set_resolver_hook(hook: Optional[Callable[[str], Iterable[object]]]) -> None:
    """Install an app-side resolver (used for the root bridge DNS relay)."""
    global _RESOLVER_HOOK
    _RESOLVER_HOOK = hook


def clear_resolver_hook() -> None:
    set_resolver_hook(None)


def normalize_host(value: str) -> str:
    """Strip URL/port decoration from a scope or command host token."""
    token = value.strip().strip("\"'[]").split("#", 1)[0].strip()
    if "://" in token:
        token = token.split("://", 1)[1]
    if "@" in token:
        token = token.rsplit("@", 1)[1]
    if not IP_CIDR_RE.match(token):
        token = token.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if token.startswith("[") and "]" in token:
        token = token[1:].split("]", 1)[0]
    elif ":" in token:
        host, _, port = token.rpartition(":")
        if port.isdigit():
            token = host
    return token.rstrip(".").lower()


def _looks_like_domain(value: str) -> bool:
    host = normalize_host(value)
    return "." in host and bool(DOMAIN_RE.match(host))


def _looks_like_network(token: str) -> bool:
    """Cheap pre-filter so prose in a scope field is not reported as an IP."""
    normalized = normalize_host(token)
    return any(ch.isdigit() for ch in normalized) and any(
        ch in normalized for ch in ".:/")


def _tokenize(value: str) -> List[str]:
    """Split an inline value on commas, semicolons, or whitespace."""
    cleaned = value.strip().strip("[]")
    return [item.strip("\"'[],;") for item in re.split(r"[\s,;]+", cleaned) if item.strip()]


def _collect_addresses(values: Iterable[object]) -> List[str]:
    addresses: List[str] = []
    for item in values:
        candidate = item[4][0] if isinstance(item, tuple) and len(item) > 4 else str(item)
        try:
            address = ipaddress.ip_address(str(candidate).strip())
        except ValueError:
            continue
        if address.version == 4 and str(address) not in addresses:
            addresses.append(str(address))
    return addresses


def resolve_host(name: str,
                 resolver: Optional[Callable[[str], Iterable[object]]] = None) -> List[str]:
    """Resolve a domain to unique IPv4 strings, with a small process cache."""
    host = normalize_host(name)
    if not DOMAIN_RE.match(host):
        raise ValueError("invalid domain: {}".format(name))
    if host in _DNS_CACHE:
        return list(_DNS_CACHE[host])

    if resolver is None and _RESOLVER_HOOK is not None:
        try:
            addresses = _collect_addresses(_RESOLVER_HOOK(host))
            if addresses:
                _DNS_CACHE[host] = list(addresses)
                return list(addresses)
        except Exception:
            pass

    if resolver is None:
        import socket

        def resolver(lookup: str) -> List[object]:
            return socket.getaddrinfo(lookup, None, socket.AF_INET,
                                      socket.SOCK_STREAM)

    try:
        addresses = _collect_addresses(resolver(host))
    except Exception as exc:
        raise ValueError("cannot resolve domain {}: {}".format(host, exc)) from exc
    if not addresses:
        raise ValueError("no IPv4 address for domain {}".format(host))
    _DNS_CACHE[host] = list(addresses)
    return list(addresses)


def parse_scope(text: str,
                resolver: Optional[Callable[[str], Iterable[object]]] = None
                ) -> Tuple[List[ipaddress._BaseNetwork], List[str]]:
    """Parse YAML lists, inline lists, or plain IPs/domains into networks."""
    networks: List[ipaddress._BaseNetwork] = []
    errors: List[str] = []
    section: str | None = None

    def add(value: str) -> None:
        value = normalize_host(value)
        if not value:
            return
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
            return
        except ValueError:
            pass
        if not _looks_like_domain(value):
            errors.append(f"invalid scope entry {value!r}: not an IP, CIDR or domain")
            return
        try:
            for address in resolve_host(value, resolver=resolver):
                networks.append(ipaddress.ip_network(address + "/32", strict=False))
        except Exception as exc:
            errors.append(f"cannot resolve scope domain {value!r}: {exc}")

    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        stripped = line.strip()
        if not stripped:
            continue

        header = re.match(r"^([A-Za-z_][\w-]*)\s*:\s*(.*)$", stripped)
        if header and not line.startswith((" ", "\t")):
            section = header.group(1).lower()
            if section == "allowed":
                inline = header.group(2).strip()
                if inline:
                    for token in _tokenize(inline):
                        add(token)
            continue

        if stripped.startswith("-"):
            if section in (None, "allowed"):
                for token in _tokenize(stripped[1:]):
                    add(token)
            continue

        # Plain scope fields: IPs, CIDRs or domains on one line.
        for token in _tokenize(stripped):
            if _looks_like_network(token) or _looks_like_domain(token):
                add(token)

    return networks, errors


def load_scope(path: str,
               resolver: Optional[Callable[[str], Iterable[object]]] = None
               ) -> Tuple[List[ipaddress._BaseNetwork], List[str]]:
    """Load a scope file from disk, falling back to the bundled default."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except OSError:
        text = default_scope_text()
    return parse_scope(text, resolver=resolver)


def target_from_scope(networks: Iterable[ipaddress._BaseNetwork]) -> str | None:
    """Pick a sensible first target from the allowed networks."""
    for network in networks:
        if network.version == 4:
            if network.num_addresses > 2:
                return str(network.network_address + 1)
            return str(network.network_address)
    for network in networks:
        return str(network.network_address)
    return None


def is_allowed(target: str,
               networks: Iterable[ipaddress._BaseNetwork],
               resolver: Optional[Callable[[str], Iterable[object]]] = None) -> bool:
    """Return True when the IP, or a domain resolving to it, is in scope."""
    try:
        address = ipaddress.ip_address(target.strip())
    except ValueError:
        if not _looks_like_domain(target):
            return False
        try:
            return any(is_allowed(ip, networks, resolver=resolver)
                       for ip in resolve_host(target, resolver=resolver))
        except Exception:
            return False
    return any(address in network for network in networks)
