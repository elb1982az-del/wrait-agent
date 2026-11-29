"""Command allowlist and scope validator.

Nothing here executes commands. Every generated command must pass this gate
before the subprocess bridge is allowed to run it.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shlex
from typing import Iterable, List, Optional, Tuple

from .scope import is_allowed, resolve_host, _looks_like_domain as looks_like_domain

ALLOWED_TOOLS = {
    "nmap", "nikto", "hydra", "chisel", "sqlmap", "responder-ng",
    "subfinder", "httpx", "nuclei", "ffuf", "katana", "ligolo-ng",
}
BLOCK_FRAGMENTS = (
    "rm -rf", "mkfs", "dd ", "sudo ", "su ", "chmod ", "chown ",
    "shutdown", "reboot", "curl ", "wget ", "python", "bash ", "sh ",
    "--os-shell", "--os-cmd", "--sql-shell", "--file-write", "--file-read",
    "--dump-all",
    ";", "|", "&", "`", "$(", "&&", "||", ">", "<", "\n", "../",
)
SAFE_PATH_PREFIXES = ("/usr/share/", "/usr/bin/", "/system/bin/", "/sdcard/Download/wraith/")
IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

# Responder-NG poisons name resolution on a local network. Keep it inside a
# single in-scope IPv4 interface and refuse modes that affect other hosts or
# weaken authentication. The IP itself is checked by the common scope gate.
RESPONDER_BLOCKED_FLAGS = {
    "-d", "--dhcp", "-D", "--dhcp-dns", "--dhcpv6", "--rdnss", "--dnssl",
    "-b", "--basic", "--lm", "--disable-ess", "-u", "--upstream-proxy",
    "-6", "--externalip6",
}
RESPONDER_IP_FLAGS = {"-i", "--ip", "-e", "--externalip"}
RESPONDER_INTERFACES = {
    "wlan0", "wlan1", "wlan2", "wlan3",
    "eth0", "eth1", "usb0", "usb1",
}


def _responder_ip_entries(argv: List[str]) -> List[Tuple[int, str]]:
    """Return ``(value_index, value)`` for every responder-ng IP flag."""
    entries: List[Tuple[int, str]] = []
    index = 1
    while index < len(argv):
        token = argv[index]
        name = token.split("=", 1)[0]
        if name in RESPONDER_IP_FLAGS:
            if "=" in token:
                value = token.split("=", 1)[1]
                value_index = index
            elif index + 1 < len(argv):
                value = argv[index + 1]
                value_index = index + 1
            else:
                value = ""
                value_index = index
            entries.append((value_index, value))
            index = value_index + 1
            continue
        index += 1
    return entries


def _validate_responder_flags(argv: List[str],
                              local_ip: Optional[str] = None) -> Tuple[bool, str]:
    """Constrain Responder-NG to non-disruptive, IPv4-only, scoped runs.

    ``-i/--ip`` is Responder-NG's *local* bind address, never a remote target.
    When ``local_ip`` is supplied, the bridge has verified that value belongs
    to the selected interface and the value must match exactly.
    """
    blocked = {flag.lower() for flag in RESPONDER_BLOCKED_FLAGS}
    ip_entries = _responder_ip_entries(argv)
    interface_count = 0
    for index, token in enumerate(argv[1:], 1):
        name = token.split("=", 1)[0]
        lowered = name.lower()
        if lowered in blocked:
            return False, "responder-ng unsafe flag: {}".format(token)
        if name in ("-I", "--interface") or lowered == "--interface":
            interface_count += 1
            value = token.split("=", 1)[1] if "=" in token else ""
            if not value and index + 1 < len(argv):
                value = argv[index + 1]
            if value.upper() == "ALL":
                return False, "responder-ng interface ALL is not allowed"
            if value.lower() not in RESPONDER_INTERFACES:
                return False, "responder-ng interface not allowed: {}".format(value)
    if not interface_count:
        return False, "responder-ng requires an interface (-I wlan0/wlan1/wlan2)"
    if interface_count > 1:
        return False, "responder-ng requires single-interface mode"
    if not ip_entries:
        message = ("responder-ng requires a verified local interface IPv4 via -i/-e"
                   if local_ip else
                   "responder-ng requires an in-scope IPv4 target via -i/-e")
        return False, message
    if len(ip_entries) > 1:
        return False, "responder-ng requires a single target IP"
    _, value = ip_entries[0]
    if not value or "://" in value or not IP_RE.match(value):
        return False, "responder-ng target must be a literal IPv4 address"
    if local_ip and value != local_ip:
        return False, "responder-ng bind IP must be the selected interface address"
    return True, "allowed"


def _host_parts(token: str) -> tuple:
    """Split a token into prefix, host and suffix around its host value."""
    prefix = ""
    value = token
    if "=" in token and token.startswith("-"):
        prefix, value = token.split("=", 1)
        prefix += "="

    scheme = ""
    if "://" in value:
        scheme, value = value.split("://", 1)
        scheme += "://"
    userinfo = ""
    if "@" in value:
        userinfo, value = value.rsplit("@", 1)
        userinfo += "@"
    path = ""
    for separator in ("/", "?", "#"):
        if separator in value:
            value, tail = value.split(separator, 1)
            path = separator + tail
            break

    port = ""
    if ":" in value and not value.startswith("["):
        host, _, tail = value.rpartition(":")
        if tail.isdigit():
            value, port = host, ":" + tail
    return prefix + scheme + userinfo, value, port + path


def _resolve_targets(argv: List[str], networks, resolver=None) -> tuple:
    """Resolve domain targets to IPv4 and rewrite argv to the checked IP."""
    targets: List[str] = []
    rewritten: List[str] = []
    for token in argv:
        prefix, host, suffix = _host_parts(token)
        try:
            ipaddress.ip_address(host)
            targets.append(host)
            rewritten.append(token)
            continue
        except ValueError:
            pass
        if not looks_like_domain(host):
            rewritten.append(token)
            continue
        try:
            addresses = resolve_host(host, resolver=resolver)
        except Exception as exc:
            raise ValueError("cannot resolve target {}: {}".format(host, exc)) from exc
        if not all(is_allowed(address, networks, resolver=resolver)
                   for address in addresses):
            raise ValueError("target outside scope: {}".format(host))
        targets.append(addresses[0])
        rewritten.append(prefix + addresses[0] + suffix)
    return rewritten, targets


def validate(command: str, networks: Iterable[ipaddress._BaseNetwork],
             resolver=None, responder_local_ip: Optional[str] = None,
             remote_target: Optional[str] = None
             ) -> Tuple[bool, str, List[str], List[str]]:
    """Validate a generated command.

    Domain targets are resolved to IPv4 and rewritten into ``argv``, so the
    subprocess executes the same address that passed the scope gate.

    Responder-NG is special: ``-i/-e`` is a *local* bind address verified by the
    root bridge, not the remote target. In that mode the remote target is still
    checked through ``remote_target`` before the local bind is allowed.
    Returns ``(ok, reason, argv, targets)``.
    """
    raw = command.strip()
    if not raw:
        return False, "empty command", [], []
    lowered = raw.lower()
    for fragment in BLOCK_FRAGMENTS:
        if fragment in lowered:
            return False, f"blocked pattern: {fragment.strip()}", [], []

    try:
        argv = shlex.split(raw)
    except ValueError as exc:
        return False, f"cannot parse command: {exc}", [], []
    if not argv:
        return False, "empty command", [], []

    tool = os.path.basename(argv[0])
    if tool not in ALLOWED_TOOLS:
        return False, f"tool not allowlisted: {tool}", [], []

    local_responder = tool == "responder-ng" and responder_local_ip is not None
    targets: List[str] = []
    if not local_responder:
        try:
            argv, targets = _resolve_targets(argv, networks, resolver)
        except Exception as exc:
            return False, str(exc), argv, []

    if tool == "responder-ng":
        flag_ok, flag_reason = _validate_responder_flags(
            argv, local_ip=responder_local_ip if local_responder else None)
        if not flag_ok:
            return False, flag_reason, argv, []

    for token in argv[1:]:
        if "/" in token and not token.startswith("-") and "://" not in token:
            if not any(token.startswith(prefix) for prefix in SAFE_PATH_PREFIXES):
                return False, f"unsafe path: {token}", [], []

    if local_responder:
        if not remote_target:
            return False, "responder-ng requires an in-scope remote target", argv, []
        try:
            _, checked = _resolve_targets([str(remote_target)], networks, resolver)
        except Exception as exc:
            return False, str(exc), argv, []
        if not checked:
            return False, "no in-scope remote target", argv, []
        for target in checked:
            if not is_allowed(target, networks, resolver=resolver):
                return False, f"target outside scope: {target}", argv, checked
        return True, "allowed (local interface bind)", argv, checked

    if not targets:
        return False, "no IP or resolvable domain target in scope format", argv, []
    for target in targets:
        if not is_allowed(target, networks, resolver=resolver):
            return False, f"target outside scope: {target}", argv, targets

    return True, "allowed", argv, targets


def shutil_which_missing(tool: str) -> bool:
    """Use shutil.which but keep this module easy to unit-test."""
    import shutil
    return shutil.which(tool) is None
