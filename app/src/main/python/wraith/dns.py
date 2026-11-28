"""DNS relay from the Android app to the rooted Wraith bridge.

Chaquopy's socket resolver cannot use Android's netd in this build, so the app
asks the root bridge to resolve scope domains and reads the answer from a file.
"""

from __future__ import annotations

import json
import os
import time
from typing import List


def _base_dir(base_dir: str = "") -> str:
    return (base_dir or os.environ.get("OPENCODE_RELAY_DIR")
            or os.environ.get("HOME") or os.getcwd())


def resolve(host: str, base_dir: str = "", timeout: float = 12.0) -> List[str]:
    """Resolve a domain through the root bridge file relay."""
    base = _base_dir(base_dir)
    request_path = os.path.join(base, "dns_request.json")
    response_path = os.path.join(base, "dns_response.json")
    rid = "{}-{}".format(os.getpid(), time.time())
    tmp_path = request_path + ".tmp"

    try:
        with open(tmp_path, "w", encoding="utf-8") as handle:
            json.dump({"id": rid, "host": host}, handle, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, request_path)
    except Exception as exc:
        raise RuntimeError("cannot send DNS request: {}".format(exc)) from exc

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
            raise RuntimeError(str(result.get("error") or "DNS relay failed"))
        return [str(item) for item in result.get("addresses", [])]
    raise RuntimeError("DNS relay timed out")
