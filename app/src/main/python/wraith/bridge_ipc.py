"""Small file-relay client for read-only root-bridge facts.

The Android app cannot read interface addresses through Chaquopy's resolver,
but the rooted bridge can inspect them with fixed ``ip`` argv. These helpers
use the same atomic-JSON pattern as the DNS/model relays.
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Dict, List

INTERFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")


def _base_dir(base_dir: str = "") -> str:
    return (base_dir or os.environ.get("OPENCODE_RELAY_DIR")
            or os.environ.get("HOME") or os.getcwd())


def relay(kind: str, payload: Dict[str, object], base_dir: str = "",
          timeout: float = 12.0) -> Dict[str, object]:
    """Send a JSON request to the root bridge and wait for its matching reply."""
    if not re.fullmatch(r"[a-z_-]+", kind):
        raise ValueError("invalid relay kind")
    base = _base_dir(base_dir)
    request_path = os.path.join(base, "{}_request.json".format(kind))
    response_path = os.path.join(base, "{}_response.json".format(kind))
    rid = "{}-{}".format(os.getpid(), time.time())
    tmp_path = request_path + ".tmp"

    try:
        with open(tmp_path, "w", encoding="utf-8") as handle:
            json.dump(dict(payload, id=rid), handle, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, request_path)
    except Exception as exc:
        raise RuntimeError("cannot send {} request: {}".format(kind, exc)) from exc

    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with open(response_path, "r", encoding="utf-8") as handle:
                result = json.load(handle)
        except (OSError, ValueError):
            time.sleep(0.1)
            continue
        if result.get("id") != rid:
            time.sleep(0.1)
            continue
        if not result.get("ok"):
            raise RuntimeError(str(result.get("error") or "{} relay failed".format(kind)))
        return result
    raise RuntimeError("{} relay timed out".format(kind))


def interface_ip(interface: str, base_dir: str = "",
                 timeout: float = 12.0) -> Dict[str, object]:
    """Return the verified local IPv4 and network bound to one interface."""
    if not INTERFACE_RE.match(interface):
        raise ValueError("invalid interface name")
    result = relay("interface", {"interface": interface},
                   base_dir=base_dir, timeout=timeout)
    address = str(result.get("address") or "")
    if not address:
        raise RuntimeError("no local IPv4 on interface {}".format(interface))
    return result


def pivot_networks(base_dir: str = "", timeout: float = 12.0,
                   hint: str = "") -> List[Dict[str, object]]:
    """Ask the bridge for tunnel subnets discovered after a Ligolo connect."""
    if hint and not INTERFACE_RE.match(hint):
        raise ValueError("invalid pivot interface hint")
    result = relay("pivot", {"hint": hint}, base_dir=base_dir, timeout=timeout)
    return [dict(item) for item in result.get("networks", []) if isinstance(item, dict)]
