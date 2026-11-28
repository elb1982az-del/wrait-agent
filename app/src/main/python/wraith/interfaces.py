"""Interface discovery for single-interface Responder-NG runs.

The app uses the read-only sysfs view for previews. The root bridge repeats the
selection and adds a real SO_BINDTODEVICE test immediately before execution.
"""

from __future__ import annotations

import os
from typing import Callable, Dict, List, Optional, Tuple

SYS_NET_ROOT = "/sys/class/net"

# Ordered so wlan0 is preferred, then the external adapters, then wired/USB
# fallbacks. Only one interface is ever returned.
RESPONDER_INTERFACES = (
    "wlan0", "wlan1", "wlan2", "wlan3",
    "eth0", "eth1", "usb0", "usb1",
)


def _read(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return handle.read().strip()
    except (OSError, UnicodeError):
        return ""


def interface_state(name: str, root: str = SYS_NET_ROOT) -> Dict[str, object]:
    """Return sysfs state for one candidate interface."""
    base = os.path.join(root, name)
    if not os.path.isdir(base):
        return {
            "name": name, "present": False, "up": False, "carrier": "",
            "operstate": "", "flags": "", "usable": False, "reason": "absent",
        }

    operstate = _read(os.path.join(base, "operstate")).lower()
    carrier = _read(os.path.join(base, "carrier"))
    flags = _read(os.path.join(base, "flags"))
    try:
        is_up = bool(int(flags, 16) & 0x1) if flags else operstate == "up"
    except ValueError:
        is_up = operstate == "up"
    usable = is_up and (operstate == "up" or carrier == "1")

    if not is_up:
        reason = "down"
    elif not usable:
        reason = "no carrier"
    else:
        reason = "available"
    return {
        "name": name, "present": True, "up": is_up, "carrier": carrier,
        "operstate": operstate, "flags": flags, "usable": usable,
        "reason": reason,
    }


def interface_arg_index(argv: List[str]) -> Optional[int]:
    """Find the index of the single interface value in a responder-ng argv."""
    for index, token in enumerate(argv):
        if token in ("-I", "--interface") and index + 1 < len(argv):
            return index + 1
        if token.startswith("--interface="):
            return index
    return None


def with_interface(argv: List[str], name: str) -> List[str]:
    """Return argv using exactly one interface, preserving other arguments."""
    result = list(argv)
    if not result:
        return result
    index = interface_arg_index(result)
    if index is None:
        return [result[0], "-I", name] + result[1:]
    if result[index].startswith("--interface="):
        result[index] = "--interface=" + name
    else:
        result[index] = name
    return result


def describe(states: List[Dict[str, object]]) -> str:
    """Short reason string for logs, e.g. 'wlan0 down, wlan1 bind failed'."""
    parts = []
    for state in states:
        reason = state.get("bind_reason") or state.get("reason") or "unavailable"
        if state.get("usable") or reason != "absent":
            parts.append("{} {}".format(state.get("name", "?"), reason))
    return ", ".join(parts) or "no candidates"


def choose_interface(root: str = SYS_NET_ROOT,
                     bind: Optional[Callable[[str], object]] = None
                     ) -> Tuple[Optional[Dict[str, object]], List[Dict[str, object]]]:
    """Pick the first usable interface, optionally requiring a bind probe.

    ``bind`` may return ``bool`` or ``(bool, reason)``. Selection stops at the
    first interface that passes; all reasons are returned for diagnostics.
    """
    states = [interface_state(name, root) for name in RESPONDER_INTERFACES]
    for state in states:
        if not state.get("usable"):
            state["bindable"] = False
            state["bind_reason"] = str(state.get("reason") or "unusable")
            continue
        if bind is None:
            state["bindable"] = True
            state["bind_reason"] = "bind check deferred"
        else:
            try:
                result = bind(str(state["name"]))
                if isinstance(result, tuple):
                    ok, reason = result
                else:
                    ok, reason = bool(result), "bind ok"
            except Exception as exc:
                ok, reason = False, str(exc)
            state["bindable"] = bool(ok)
            state["bind_reason"] = str(reason)
        if state["bindable"]:
            return state, states
    return None, states
