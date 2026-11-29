"""Wraith execution loop.

Flow: scope -> (playbook | free OpenCode model) -> hard validation -> optional
subprocess execution -> offline CVE hints -> feed output back -> repeat.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shlex
import shutil
import subprocess
import threading
from collections import deque
from typing import Callable, Dict, List, Optional

from . import (audit, bridge_ipc, cve, history, interfaces, playbooks, scope,
               tools, validator)
from .opencode_client import OpenCodeClient, OpenCodeError

TOOL_PATHS = (
    "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin",
    "/system/bin", "/system/xbin",
)
NH_TOOL_ROOT = "/data/local/nhsystem/kali-arm64/usr/bin"
BRIDGE_ONLY_TOOLS = {
    "responder-ng", "subfinder", "httpx", "nuclei", "ffuf", "katana", "ligolo-ng",
}
FULL_CHAIN = (
    "nmap -sV -T4 {target}",
    "nikto -h {target}",
    "nuclei -u http://{target}",
    "katana -u http://{target}",
    "subfinder -d {target}",
    "ffuf -u http://{target}/FUZZ -w /usr/share/wordlists/rockyou.txt "
    "-maxtime 45 -t 20 -mc 200,204,301,302,307,401,403,500",
    "ligolo-ng agent -connect {target}:11601",
    "responder-ng -I wlan0 -i {target} -A -v",
)
FULL_CHAIN_KEYWORDS = (
    "full chain", "all tools", "every tool", "complete chain", "run everything",
)

# The root commands are the deterministic starting nodes. Each branch below is
# selected from actual tool output, never from the model, and every generated
# command goes through the same validator as a root command.
FULL_CHAIN_TREE = {
    "root": FULL_CHAIN,
    "on_open_port": "service-specific nmap/httpx/nuclei/katana/ffuf follow-ups",
    "on_vulnerability": "sqlmap/nuclei validation of the reported finding",
    "on_ligolo_connect": "scope-gated nmap of the discovered tunnel subnet",
}
MAX_FOLLOWUPS = 12
MAX_CHAIN_STEPS = 24
WEB_PORTS = frozenset({80, 443, 8080, 8443, 8000, 8008, 8888, 3000, 5000,
                       7000, 9000, 9443})
HTTPS_PORTS = frozenset({443, 8443, 9443})
WEB_SERVICES = frozenset({"http", "https", "www", "apache", "nginx", "iis"})
PORT_RE = re.compile(r"(?mi)^\s*(\d{1,5})/(tcp|udp)\s+open(?:\s+(\S+))?")
GENERIC_PORT_RE = re.compile(r"(?i)\bport\s+(\d{1,5})\b")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s<>\"'\x00-\x1f]+")
DOMAIN_RE = re.compile(r"\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b")
LIGOLO_OK_MARKERS = (
    "connection established", "connected", "interface tun", "tun0",
    "agent connected", "authenticated", "listening on",
)
LIGOLO_BAD_MARKERS = (
    "connection error", "connection refused", "connect: connection refused",
    "failed to connect", "initial connection failed", "level=fatal",
)

PLAN_PROMPT = """Wraith authorized-planning mode. Target IP: {target}. Scope: {scope}.
Tools available: {schemas}
Return a short numbered list of 1-4 commands using ONLY nmap, nikto, hydra, chisel, sqlmap, responder-ng, subfinder, httpx, nuclei, ffuf, katana or ligolo-ng.
Use the literal target IP. No pipes, redirects, shell operators, wildcards or filenames.
No prose, no markdown fences. One command per line."""

NEXT_PROMPT = """Wraith authorized-planning mode. Objective: {objective}
Target IP: {target}. Scope: {scope}. Tools: {schemas}
Previous steps:
{history}
Reply with EXACTLY ONE command from (nmap, nikto, hydra, chisel, sqlmap, responder-ng, subfinder, httpx, nuclei, ffuf, katana, ligolo-ng) using the literal target IP.
For responder-ng use -I <interface> -i <local interface IP> -A -v; the bridge verifies and rewrites that local bind address.
No prose, no fences, no pipes/redirects/shell operators. If the objective is done, reply DONE."""

COMMAND_RE = re.compile(
    r"^(nmap|nikto|hydra|chisel|sqlmap|responder-ng|subfinder|httpx|nuclei|ffuf|katana|ligolo-ng)\s+.+$",
    re.MULTILINE,
)


def extract_commands(text: str, limit: int = 4) -> List[str]:
    """Pull allowlisted commands out of a model reply."""
    found: List[str] = []
    for raw in text.splitlines():
        line = raw.strip().lstrip("-").strip()
        line = line.split(".", 1)[-1].strip() if re.match(r"^\d+[\.\)]", line) else line
        line = line.strip("` ").strip()
        if re.match(r"^(nmap|nikto|hydra|chisel|sqlmap|responder-ng|subfinder|httpx|nuclei|ffuf|katana|ligolo-ng)\s+", line):
            found.append(line)
        if len(found) >= limit:
            break
    if not found:
        match = COMMAND_RE.search(text)
        if match:
            found.append(match.group(0).strip())
    return found


class Agent:
    def __init__(self,
                 objective: str,
                 networks,
                 base_dir: str,
                 dry_run: bool = True,
                 log: Optional[Callable[[str], None]] = None,
                 stop_event: Optional[threading.Event] = None,
                 max_steps: int = 8,
                 client: Optional[OpenCodeClient] = None):
        self.objective = objective.strip()
        self.networks = networks
        self.base_dir = base_dir
        self.dry_run = dry_run
        self.log = log
        self.stop_event = stop_event or threading.Event()
        self.max_steps = max_steps
        self.client = client or OpenCodeClient(relay_dir=base_dir)
        self.history_lines: List[str] = []
        self.executed: List[str] = []
        self.followups_seen: set = set()
        self.followup_count = 0
        self.chain_steps = 0

    def emit(self, level: str, message: str, silent: bool = False, **detail) -> None:
        line = "[{}] {}".format(level.upper(), message)
        if not silent and self.log:
            try:
                self.log(line)
            except Exception:
                pass
        audit.log({
            "level": level,
            "command": detail.get("command"),
            "output": detail.get("output"),
            "allowed": detail.get("allowed"),
            "dry_run": self.dry_run,
            "target": detail.get("target"),
            "detail": detail,
        })

    def run(self) -> None:
        audit.init_db()
        target = scope.target_from_scope(self.networks)
        self.emit("info", "objective: {}".format(self.objective))
        self.emit("info", "scope: {}".format(", ".join(str(n) for n in self.networks)))
        self.emit("info", "dry_run: {}".format(self.dry_run))
        if not target:
            self.emit("error", "scope has no usable IPv4 target")
            return

        playbook_name, steps = playbooks.match(self.objective)
        lowered = self.objective.lower()
        wants_full_chain = any(token in lowered for token in FULL_CHAIN_KEYWORDS)
        # Web objectives and explicit "full chain" objectives must complete the
        # whole chain locally through the bridge, never depend on model turns.
        if wants_full_chain or playbook_name == "quick_web":
            self.emit("info", "full chain selected (dynamic decision tree; no LLM tokens)")
            commands = self._full_chain(target)
            if self.dry_run:
                self._preview(commands, target)
            else:
                self._run_chain(commands, target)
            return

        if steps:
            self.emit("info", "playbook {} selected (no LLM tokens)".format(playbook_name))
            commands = [step.format(target=target) for step in steps]
            if self.dry_run:
                self._preview(commands, target)
            else:
                self._sequential(commands, target)
            return

        if self.dry_run:
            self._llm_plan(target)
        else:
            self._llm_loop(target)

    def _llm_plan(self, target: str) -> None:
        prompt = PLAN_PROMPT.format(
            target=target,
            scope=", ".join(str(n) for n in self.networks),
            schemas=tools.prune(self.objective, step=0),
        )
        try:
            reply = self.client.prompt(self.client.create_session("wraith-dry-run"), prompt)
        except OpenCodeError as exc:
            self.emit("error", "model unavailable: {}".format(exc))
            return
        commands = extract_commands(reply)
        self.emit("info", "model supplied {} planned command(s)".format(len(commands)))
        if not commands:
            self.emit("warn", "no allowlisted command in model reply")
            return
        self._preview(commands, target)

    @staticmethod
    def _chroot_argv(argv: List[str]) -> List[str]:
        if not argv:
            return argv
        return [os.path.join(NH_TOOL_ROOT, os.path.basename(argv[0]))] + argv[1:]

    @staticmethod
    def _full_chain(target: str) -> List[str]:
        return [step.format(target=target) for step in FULL_CHAIN]

    def _responder_command(self, command: str) -> Optional[tuple]:
        """Return ``(command, interface, info)`` for a safe local bind.

        ``-i/-e`` is Responder-NG's local address. The root bridge supplies the
        real IPv4 of the selected interface; the remote target is never bound.
        ``None`` means the step must be skipped without failing the chain.
        """
        try:
            argv = shlex.split(command)
        except ValueError:
            return (command, "", {})
        if not argv or os.path.basename(argv[0]) != "responder-ng":
            return (command, "", {})
        chosen, _ = interfaces.choose_interface()
        if not chosen:
            self.emit("warn", "responder-ng skipped: no usable interface",
                      command=command, allowed=False)
            return None
        name = str(chosen["name"])
        try:
            info = bridge_ipc.interface_ip(name, base_dir=self.base_dir)
        except Exception as exc:
            self.emit("warn", "responder-ng skipped: {}".format(exc),
                      command=command, allowed=False)
            return None
        prepared = interfaces.with_interface(argv, name)
        prepared = interfaces.with_responder_ip(prepared, str(info["address"]))
        return " ".join(shlex.quote(part) for part in prepared), name, info

    def _remaining_chain(self, target: str) -> List[str]:
        """Chain tools that have not run yet, identified by executable name."""
        done = {command.split()[0] for command in self.executed if command.split()}
        return [command for command in self._full_chain(target)
                if command.split()[0] not in done]

    def _finish_chain(self, target: str, step: int, reason: str) -> None:
        """Complete the local chain when the model cannot supply further steps."""
        remaining = self._remaining_chain(target)
        if not remaining:
            return
        self.emit("warn", "{}; continuing full chain locally".format(reason))
        self._run_chain(remaining, target, start_step=step + 1)

    def _run_chain(self, commands: List[str], target: str,
                   start_step: int = 1) -> None:
        """Run root commands and their immediate, bounded decision branches."""
        pending = deque((command, 0) for command in commands)
        self.followups_seen.update(commands)
        step = start_step
        while pending:
            if self.stop_event.is_set():
                self.emit("info", "stop requested")
                return
            if self.chain_steps >= MAX_CHAIN_STEPS:
                self.emit("warn", "chain step limit reached; stopping branches")
                return
            command, depth = pending.popleft()
            if command in self.executed:
                continue
            self.chain_steps += 1
            output = self._execute_step(command, target, step)
            step += 1
            if output is None:
                return
            try:
                branches = self._followups_for(output, target, depth, command)
            except Exception as exc:
                self.emit("warn",
                          "follow-up analysis failed: {}; continuing chain".format(exc),
                          command=command, allowed=False, target=target)
                continue
            if not branches:
                continue
            tool = (command.split() or ["?"])[0]
            self.emit("decision",
                      "step {}: {} follow-up branch(es) from {}".format(
                          step - 1, len(branches), tool),
                      command=command, allowed=True, target=target)
            immediate: List[tuple] = []
            for branch in branches:
                if self.stop_event.is_set():
                    self.emit("info", "stop requested")
                    return
                if branch in self.followups_seen:
                    continue
                if self.followup_count >= MAX_FOLLOWUPS:
                    self.emit("warn", "follow-up limit reached; skipping {}".format(branch),
                              command=branch, allowed=False, target=target)
                    break
                self.followups_seen.add(branch)
                self.followup_count += 1
                immediate.append((branch, depth + 1))
            pending.extendleft(reversed(immediate))
        self.emit("info", "dynamic chain complete")

    @staticmethod
    def _ports_from_output(output: str) -> Dict[tuple, str]:
        ports: Dict[tuple, str] = {}
        for match in PORT_RE.finditer(output):
            port = int(match.group(1))
            protocol = match.group(2).lower()
            if 1 <= port <= 65535:
                ports[(port, protocol)] = (match.group(3) or "").lower()
        for match in GENERIC_PORT_RE.finditer(output):
            port = int(match.group(1))
            if 1 <= port <= 65535:
                ports.setdefault((port, "tcp"), "")
        return ports

    @staticmethod
    def _candidate_urls(output: str) -> List[str]:
        urls: List[str] = []
        for raw in URL_RE.findall(output):
            url = raw.rstrip(".,);:]'\"")
            if "FUZZ" in url or url in urls:
                continue
            urls.append(url)
        return urls

    @staticmethod
    def _ligolo_connected(output: str) -> bool:
        lowered = output.lower()
        if any(marker in lowered for marker in LIGOLO_BAD_MARKERS) and not any(
                marker in lowered for marker in ("connection established",
                                                 "agent connected",
                                                 "authenticated")):
            return False
        return any(marker in lowered for marker in LIGOLO_OK_MARKERS)

    def _pivot_target(self, item: Dict[str, object], target: str) -> Optional[str]:
        """Choose one internal host only when its subnet is explicitly in scope."""
        try:
            network = ipaddress.ip_network(str(item.get("network") or ""), strict=False)
        except ValueError:
            return None
        if network.version != 4:
            return None
        candidates: List[str] = []
        address = str(item.get("address") or "")
        if address:
            candidates.append(address)
        candidates.append(str(network.network_address + (1 if network.num_addresses > 2 else 0)))
        for allowed in self.networks:
            if allowed.version != 4 or not allowed.overlaps(network):
                continue
            start = max(allowed.network_address, network.network_address)
            candidates.append(str(start))
            if network.num_addresses > 2:
                candidates.append(str(start + 1))
        for candidate in candidates:
            try:
                ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if candidate == target:
                continue
            if not scope.is_allowed(candidate, self.networks):
                continue
            try:
                ok, _, _, _ = validator.validate("nmap -sV -T4 " + candidate, self.networks)
            except Exception:
                continue
            if ok:
                return candidate
        self.emit("decision",
                  "pivot subnet {} is outside authorized scope; skipped".format(network),
                  allowed=False, target=target)
        return None

    def _add_branch(self, branches: List[str], command: str, target: str) -> None:
        if not command or command in branches or command in self.followups_seen:
            return
        try:
            ok, reason, _, _ = validator.validate(command, self.networks)
        except Exception as exc:
            self.emit("decision", "follow-up skipped: {} :: {}".format(exc, command),
                      command=command, allowed=False, target=target)
            return
        if ok:
            branches.append(command)
            return
        self.emit("decision", "follow-up rejected: {} :: {}".format(reason, command),
                  command=command, allowed=False, target=target)

    def _followups_for(self, output: str, target: str, depth: int = 0,
                       command: str = "") -> List[str]:
        """Build deterministic follow-ups from actual tool output."""
        if self.stop_event.is_set() or not output:
            return []
        tool = (command.split() or [""])[0]
        branches: List[str] = []
        ports = self._ports_from_output(output)
        web_ports = sorted({port for (port, protocol), service in ports.items()
                            if protocol == "tcp" and
                            (port in WEB_PORTS or service in WEB_SERVICES or
                             "http" in service)})

        for port in web_ports[:2]:
            scheme = "https" if port in HTTPS_PORTS else "http"
            base = "{}://{}:{}".format(scheme, target, port)
            self._add_branch(branches, "httpx -u " + base, target)
            self._add_branch(branches, "nuclei -u {} -severity critical,high".format(base),
                             target)
            self._add_branch(branches, "katana -u " + base, target)
        if web_ports and depth == 0:
            port = web_ports[0]
            scheme = "https" if port in HTTPS_PORTS else "http"
            self._add_branch(
                branches,
                "ffuf -u {}://{}:{}/FUZZ -w /usr/share/wordlists/rockyou.txt "
                "-maxtime 45 -t 20".format(scheme, target, port),
                target,
            )

        for (port, protocol), service in ports.items():
            if protocol != "tcp":
                continue
            if port not in (21, 22) and service not in ("ssh", "ftp"):
                continue
            self._add_branch(branches, "nmap -sV -p {} {}".format(port, target), target)
            if port == 21 and re.search(r"anonymous|login", output, re.IGNORECASE):
                self._add_branch(
                    branches,
                    "hydra -l anonymous -p anonymous -t 4 {} ftp".format(target),
                    target,
                )
            if port == 22 and re.search(r"weak|default|CVE-", output, re.IGNORECASE):
                self._add_branch(
                    branches,
                    "hydra -l root -P /usr/share/wordlists/john.lst -t 4 {} ssh".format(target),
                    target,
                )

        sql_port = web_ports[0] if web_ports else 80
        sql_scheme = "https" if sql_port in HTTPS_PORTS else "http"
        if re.search(r"sql\s*injection|sqli|union\s+select|blind\s+sql",
                     output, re.IGNORECASE):
            self._add_branch(
                branches,
                "sqlmap -u {}://{}:{}/ --batch --level=1".format(
                    sql_scheme, target, sql_port),
                target,
            )
        if CVE_RE.search(output) or re.search(
                r"\b(vulnerable|vulnerability|exploit)\b", output, re.IGNORECASE):
            self._add_branch(
                branches,
                "nuclei -u http://{} -severity critical,high".format(target),
                target,
            )

        for url in self._candidate_urls(output)[:3]:
            self._add_branch(branches, "httpx -u " + url, target)
        if tool == "subfinder":
            for domain in DOMAIN_RE.findall(output)[:3]:
                self._add_branch(branches, "httpx -u http://" + domain, target)

        if tool == "ligolo-ng" and self._ligolo_connected(output):
            self.emit("decision", "ligolo connected; checking route-scoped pivot subnets",
                      command=command, allowed=True, target=target)
            try:
                networks = bridge_ipc.pivot_networks(base_dir=self.base_dir)
            except Exception as exc:
                self.emit("warn", "pivot discovery unavailable: {}".format(exc),
                          command=command, allowed=False, target=target)
                networks = []
            if not networks:
                self.emit("info", "ligolo connected but no tunnel subnet was discovered")
            for item in networks:
                pivot = self._pivot_target(item, target)
                if pivot:
                    self._add_branch(branches, "nmap -sV -T4 " + pivot, target)
        return branches

    def _preview(self, commands: List[str], target: str) -> None:
        self.emit("info", "dynamic follow-ups are selected from live tool output")
        for index, original in enumerate(commands, 1):
            prepared = self._responder_command(original)
            if prepared is None:
                self.emit(
                    "blocked",
                    "{}/{} {} -> responder-ng skipped: no usable local interface".format(
                        index, len(commands), original),
                    command=original, allowed=False, target=target,
                )
                continue
            command, interface, info = prepared
            local_ip = str(info.get("address") or "")
            if interface:
                self.emit(
                    "info",
                    "{}/{} responder-ng local bind: {} {} (remote target not bound)".format(
                        index, len(commands), interface, local_ip),
                    command=command, allowed=True, target=target,
                )
            try:
                ok, reason, argv, _ = validator.validate(
                    command, self.networks,
                    responder_local_ip=local_ip or None, remote_target=target)
            except Exception as exc:
                self.emit("blocked",
                          "{}/{} skipped: target resolution failed: {} :: {}".format(
                              index, len(commands), exc, command),
                          command=command, allowed=False, target=target)
                continue
            if ok and argv != shlex.split(command):
                self.emit(
                    "info",
                    "{}/{} target resolved: {}".format(index, len(commands), " ".join(argv)),
                    command=command, allowed=True, target=target,
                )
            note = self._tool_note(self._chroot_argv(argv)) if ok else ""
            self.emit(
                "dry-run" if ok else "blocked",
                "{}/{} {} -> {}{}".format(index, len(commands), command, reason, note),
                command=command, allowed=ok, target=target,
            )
        self.emit("info", "dry-run complete; nothing was executed")

    def _llm_loop(self, target: str) -> None:
        try:
            session = self.client.create_session("wraith-agent")
        except OpenCodeError as exc:
            self.emit("error", "model unavailable: {}".format(exc))
            self._finish_chain(target, 0, "model unavailable")
            return
        for step in range(1, self.max_steps + 1):
            if self.stop_event.is_set():
                self.emit("info", "stop requested")
                return
            prompt = NEXT_PROMPT.format(
                objective=self.objective,
                target=target,
                scope=", ".join(str(n) for n in self.networks),
                schemas=tools.prune(self.objective, self.history_lines[-1] if self.history_lines else "", step),
                history=history.compress(self.history_lines),
            )
            if step > 1:
                prompt += "\nStep {} of {}. Continue.\n".format(step, self.max_steps)
            try:
                reply = self.client.prompt(session, prompt)
            except OpenCodeError as exc:
                self.emit("error", "model error: {}".format(exc))
                self._finish_chain(target, step, "model error")
                return
            if reply.strip().upper() == "DONE":
                remaining = self._remaining_chain(target)
                if remaining:
                    self.emit("info", "model reported objective complete; finishing full chain")
                    self._sequential(remaining, target, start_step=step + 1)
                else:
                    self.emit("info", "model reported objective complete")
                return
            commands = extract_commands(reply, limit=1)
            if not commands:
                self.emit("warn", "no usable command at step {}".format(step))
                self._finish_chain(target, step, "no usable command")
                return
            output = self._execute_step(commands[0], target, step)
            if output is None:
                return
            self.history_lines.append("step {}: {}\noutput: {}".format(step, commands[0], output[:800]))
        self._finish_chain(target, self.max_steps, "model steps exhausted")

    def _sequential(self, commands: List[str], target: str,
                    from_playbook: bool = False, start_step: int = 1) -> None:
        for offset, command in enumerate(commands):
            step = start_step + offset
            if self.stop_event.is_set():
                self.emit("info", "stop requested")
                return
            if self._execute_step(command, target, step) is None:
                return

    def _execute_step(self, command: str, target: str, step: int) -> Optional[str]:
        original = command
        prepared = self._responder_command(command)
        if prepared is None:
            self.emit(
                "warn",
                "step {}: responder-ng skipped: no usable local interface; continuing chain".format(step),
                command=original, allowed=False, target=target,
            )
            return ""
        command, interface, info = prepared
        local_ip = str(info.get("address") or "")
        if interface:
            self.emit(
                "info",
                "step {}: responder-ng local bind: {} {} (remote target not bound)".format(
                    step, interface, local_ip),
                command=command, allowed=True, target=target,
            )
        try:
            ok, reason, argv, _ = validator.validate(
                command, self.networks,
                responder_local_ip=local_ip or None, remote_target=target)
        except Exception as exc:
            self.executed.append(original)
            self.emit("warn",
                      "step {}: skipped: validation error: {} :: {}".format(
                          step, exc, original),
                      command=original, allowed=False, target=target)
            return ""
        if not ok:
            self.emit("blocked", "step {} rejected: {} :: {}".format(step, reason, command),
                      command=command, allowed=False, target=target)
            return None
        if argv != shlex.split(command):
            self.emit("info", "step {}: target resolved: {}".format(step, " ".join(argv)),
                      command=command, allowed=True, target=target)
        runtime_argv = self._chroot_argv(argv)
        note = self._tool_note(runtime_argv)
        if note:
            self.emit("warn", "step {}:{}".format(step, note), command=command, allowed=True, target=target)
        self.emit("run", "step {}: {}".format(step, command), command=command, allowed=True, target=target)
        output = self._run(runtime_argv, line_callback=self._stream_line)
        if output.startswith("bridge rejected:") or output.startswith("error:"):
            self.emit("error", "step {} failed: {}".format(step, output),
                      command=command, allowed=False, target=target)
            return None
        if output.startswith("skipped:"):
            self.executed.append(command)
            self.emit("warn", "step {} {}".format(step, output),
                      command=command, allowed=True, target=target)
            self.emit("output", output, silent=True, command=command,
                      output=output, allowed=True, target=target)
            return output
        self.executed.append(command)
        self.emit("success", "step {} completed".format(step), command=command, allowed=True, target=target)
        self.emit("output", output[:4000], silent=True, command=command,
                  output=output, allowed=True, target=target)
        for hit in cve.match(output):
            self.emit("cve", "{}: {}".format(hit.get("cve", "?"), hit.get("hint", "")))
        return output

    def _tool_note(self, argv: List[str]) -> str:
        """Describe where the tool will be executed from (never blocks)."""
        if not argv:
            return ""
        executable = argv[0]
        if executable.startswith(NH_TOOL_ROOT):
            tool = os.path.basename(executable)
            if os.path.exists(executable):
                return " using Kali chroot tool {}".format(executable)
            if tool in BRIDGE_ONLY_TOOLS:
                return " using root bridge tool {}".format(tool)
            # The root bridge resolves every tool to /usr/bin inside the Kali
            # root filesystem. Devices without the NetHunter chroot directory
            # still have the binaries there, so check that path before saying
            # a tool is missing.
            bridge_executable = os.path.join("/usr/bin", tool)
            if os.path.isfile(bridge_executable) and os.access(bridge_executable, os.X_OK):
                return " using Kali chroot tool {}".format(bridge_executable)
            return " {} missing in Kali chroot".format(tool)
        tool = os.path.basename(executable)
        path = ":".join(TOOL_PATHS) + ":" + os.environ.get("PATH", "")
        if shutil.which(tool, path=path) is None:
            return " {} will run through the NetHunter tool bridge".format(tool)
        return ""

    def _stream_line(self, line: str) -> None:
        """Push one streamed bridge line straight to the UI log."""
        if self.log:
            try:
                self.log("[OUT] {}".format(line))
            except Exception:
                pass

    def _bridge_run(self, argv: List[str],
                    line_callback: Optional[Callable[[str], None]] = None) -> str:
        """Request a tool run and stream output lines from the root bridge file."""
        import json
        import time

        request_path = os.path.join(self.base_dir, "bridge_request.json")
        stream_path = os.path.join(self.base_dir, "bridge_stream.txt")
        rid = "{}-{}".format(os.getpid(), time.time())
        request = {"id": rid, "argv": argv}
        tmp_path = request_path + ".tmp"

        try:
            with open(tmp_path, "w", encoding="utf-8") as handle:
                json.dump(request, handle, separators=(",", ":"))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, request_path)
        except Exception as exc:
            return "error: cannot send bridge request: {}".format(exc)

        collected: List[str] = []
        seen = set()
        skipped = False
        deadline = time.time() + 900
        while time.time() < deadline:
            if self.stop_event.is_set():
                try:
                    with open(os.path.join(self.base_dir, "bridge_stop.json"), "w", encoding="utf-8") as handle:
                        handle.write('{"stop":true}')
                except OSError:
                    pass
                return "error: stopped"
            try:
                with open(stream_path, "r", encoding="utf-8") as handle:
                    for line in handle:
                        # Track raw records, not line numbers: the bridge truncates
                        # and rewrites this file for every request.
                        if line in seen:
                            continue
                        seen.add(line)
                        try:
                            item = json.loads(line)
                        except Exception:
                            continue
                        if item.get("id") != rid:
                            continue
                        if not item.get("ok", True):
                            return "bridge rejected: {}".format(item.get("reason", "unknown"))
                        if item.get("skipped"):
                            skipped = True
                        if "line" in item:
                            text = str(item["line"])
                            collected.append(text)
                            if line_callback:
                                line_callback(text)
                        elif item.get("done"):
                            result = "\n".join(collected).strip() or "(no output)"
                            return "skipped: " + result if skipped else result
            except FileNotFoundError:
                pass
            except Exception as exc:
                return "error: bridge stream failed: {}".format(exc)
            time.sleep(0.1)
        return "error: bridge timed out"

    def _run(self, argv: List[str],
             line_callback: Optional[Callable[[str], None]] = None) -> str:
        tool = os.path.basename(argv[0]) if argv else ""
        if argv and argv[0].startswith(NH_TOOL_ROOT):
            return self._bridge_run(argv, line_callback)
        path = ":".join(TOOL_PATHS) + ":" + os.environ.get("PATH", "")
        if tool and shutil.which(tool, path=path) is None:
            return self._bridge_run(argv)

        env = dict(os.environ)
        env["PATH"] = ":".join(TOOL_PATHS) + ":" + env.get("PATH", "")
        env["HOME"] = self.base_dir
        env["TERM"] = "xterm"
        try:
            completed = subprocess.run(
                argv, capture_output=True, text=True, timeout=240, env=env,
                cwd=self.base_dir, errors="replace",
            )
            output = (completed.stdout or "") + (("\n" + completed.stderr) if completed.stderr else "")
            return output.strip() or "(no output, exit {})".format(completed.returncode)
        except subprocess.TimeoutExpired:
            return "error: command timed out after 240s"
        except Exception as exc:
            return "error: {}".format(exc)
