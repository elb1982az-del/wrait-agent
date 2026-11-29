import importlib.util
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "app", "src", "main", "python"))

from wraith import (audit, bridge_ipc, core, cve, dns, history, interfaces,
                    playbooks, scope, tools, validator)
from wraith.core import extract_commands
from wraith.opencode_client import OpenCodeClient, OpenCodeError


class ScopeTests(unittest.TestCase):
    def setUp(self):
        scope.clear_dns_cache()
        scope.clear_resolver_hook()
        self.addCleanup(scope.clear_resolver_hook)

    def test_parse_scope(self):
        networks, errors = scope.parse_scope("# note\nallowed:\n  - 192.168.1.0/24\n  - 10.0.0.5\n")
        self.assertEqual(errors, [])
        self.assertEqual(len(networks), 2)
        self.assertTrue(scope.is_allowed("192.168.1.20", networks))
        self.assertTrue(scope.is_allowed("10.0.0.5", networks))
        self.assertFalse(scope.is_allowed("8.8.8.8", networks))

    def test_bad_entry(self):
        networks, errors = scope.parse_scope("allowed:\n  - not-an-ip\n")
        self.assertEqual(networks, [])
        self.assertEqual(len(errors), 1)

    def test_plain_ipv4(self):
        networks, errors = scope.parse_scope("45.33.32.156\n")
        self.assertEqual(errors, [])
        self.assertEqual([str(n) for n in networks], ["45.33.32.156/32"])
        self.assertTrue(scope.is_allowed("45.33.32.156", networks))
        self.assertEqual(scope.target_from_scope(networks), "45.33.32.156")

    def test_plain_ip_list_and_inline_yaml(self):
        networks, errors = scope.parse_scope("45.33.32.156, 45.33.32.157\n")
        self.assertEqual(errors, [])
        self.assertEqual(len(networks), 2)
        networks, errors = scope.parse_scope("allowed: [45.33.32.156, 10.0.0.0/24]\n")
        self.assertEqual(errors, [])
        self.assertEqual(len(networks), 2)

    def test_domain_scope_entry_resolves_to_ipv4(self):
        resolver = lambda name: ["45.33.32.156"]
        networks, errors = scope.parse_scope(
            "allowed:\n  - scanme.nmap.org\n", resolver=resolver)
        self.assertEqual(errors, [])
        self.assertEqual([str(n) for n in networks], ["45.33.32.156/32"])
        self.assertTrue(scope.is_allowed("45.33.32.156", networks))

    def test_domain_in_plain_scope_box(self):
        networks, errors = scope.parse_scope(
            "scanme.nmap.org", resolver=lambda name: ["45.33.32.156"])
        self.assertEqual(errors, [])
        self.assertEqual(scope.target_from_scope(networks), "45.33.32.156")

    def test_unresolvable_domain_is_reported(self):
        networks, errors = scope.parse_scope(
            "allowed:\n  - nope.example.invalid\n", resolver=lambda name: [])
        self.assertEqual(networks, [])
        self.assertTrue(any("cannot resolve" in error for error in errors))

    def test_resolver_hook_is_used_for_domain_scope(self):
        scope.set_resolver_hook(lambda host: ["45.33.32.156"])
        networks, errors = scope.parse_scope("scanme.nmap.org")
        self.assertEqual(errors, [])
        self.assertEqual(scope.target_from_scope(networks), "45.33.32.156")

    def test_resolver_failure_is_a_value_error(self):
        def fail(name):
            raise OSError(7, "No address associated with hostname")

        with self.assertRaises(ValueError) as raised:
            scope.resolve_host("projectdiscovery.io", resolver=fail)
        self.assertIn("cannot resolve domain", str(raised.exception))
        self.assertIn("No address associated with hostname", str(raised.exception))

    def test_is_allowed_resolves_domain_target(self):
        networks, _ = scope.parse_scope("45.33.32.156")
        with mock.patch.object(scope, "resolve_host", return_value=["45.33.32.156"]):
            self.assertTrue(scope.is_allowed("scanme.nmap.org", networks))


class ValidatorTests(unittest.TestCase):
    networks, _ = scope.parse_scope("allowed:\n  - 192.168.1.0/24\n")

    def check(self, command):
        with mock.patch.object(validator, "shutil_which_missing", return_value=False):
            return validator.validate(command, self.networks)

    def test_allowed(self):
        ok, reason, argv, targets = self.check("nmap -sV -T4 192.168.1.10")
        self.assertTrue(ok, reason)
        self.assertEqual(argv[0], "nmap")
        self.assertEqual(targets, ["192.168.1.10"])

    def test_out_of_scope(self):
        ok, reason, _, _ = self.check("nmap -sV 8.8.8.8")
        self.assertFalse(ok)
        self.assertIn("outside scope", reason)

    def test_domain_target_is_resolved_and_rewritten(self):
        networks, _ = scope.parse_scope("45.33.32.156")
        with mock.patch.object(validator, "resolve_host",
                               return_value=["45.33.32.156"]):
            ok, reason, argv, targets = validator.validate(
                "nmap -sV scanme.nmap.org", networks)
        self.assertTrue(ok, reason)
        self.assertEqual(argv[-1], "45.33.32.156")
        self.assertEqual(targets, ["45.33.32.156"])

    def test_domain_url_is_rewritten(self):
        networks, _ = scope.parse_scope("45.33.32.156")
        with mock.patch.object(validator, "resolve_host",
                               return_value=["45.33.32.156"]):
            ok, reason, argv, _ = validator.validate(
                "nuclei -u http://scanme.nmap.org", networks)
        self.assertTrue(ok, reason)
        self.assertEqual(argv[2], "http://45.33.32.156")

    def test_out_of_scope_domain_is_blocked(self):
        networks, _ = scope.parse_scope("45.33.32.156")
        with mock.patch.object(validator, "resolve_host", return_value=["8.8.8.8"]):
            ok, reason, _, _ = validator.validate("nmap -sV scanme.nmap.org", networks)
        self.assertFalse(ok)
        self.assertIn("outside scope", reason)

    def test_unresolvable_domain_is_rejected_not_raised(self):
        networks, _ = scope.parse_scope("45.33.32.156")

        def fail(name, resolver=None):
            raise OSError(7, "No address associated with hostname")

        with mock.patch.object(validator, "resolve_host", side_effect=fail):
            ok, reason, _, _ = validator.validate(
                "httpx -u https://projectdiscovery.io/path", networks)
        self.assertFalse(ok)
        self.assertIn("cannot resolve target projectdiscovery.io", reason)
        self.assertIn("No address associated with hostname", reason)

    def test_plain_ip_scope(self):
        networks, errors = scope.parse_scope("45.33.32.156")
        self.assertEqual(errors, [])
        with mock.patch.object(validator, "shutil_which_missing", return_value=False):
            ok, reason, _, targets = validator.validate("nmap -sV 45.33.32.156", networks)
        self.assertTrue(ok, reason)
        self.assertEqual(targets, ["45.33.32.156"])

    def test_destructive(self):
        for command in ("nmap rm -rf 192.168.1.1", "mkfs 192.168.1.1", "dd if=x 192.168.1.1"):
            ok, reason, _, _ = self.check(command)
            self.assertFalse(ok, command)
            self.assertIn("blocked pattern", reason)

    def test_tool_not_allowlisted(self):
        ok, reason, _, _ = self.check("masscan -p1-65535 192.168.1.1")
        self.assertFalse(ok)
        self.assertIn("tool not allowlisted", reason)

    def test_new_tools_allowed(self):
        commands = (
            "sqlmap -u http://192.168.1.10/ --batch --level=1",
            "chisel client 192.168.1.10:8080 R:1080:socks",
        )
        for command in commands:
            ok, reason, argv, targets = self.check(command)
            self.assertTrue(ok, reason)
            self.assertIn(argv[0], validator.ALLOWED_TOOLS)
            self.assertEqual(targets, ["192.168.1.10"])

    def test_sqlmap_dangerous_flags_blocked(self):
        for command in (
            "sqlmap -u http://192.168.1.10/ --os-shell",
            "sqlmap -u http://192.168.1.10/ --file-write=x y",
        ):
            ok, reason, _, _ = self.check(command)
            self.assertFalse(ok, command)
            self.assertIn("blocked pattern", reason)

    def test_new_web_tools_allowed(self):
        commands = (
            "subfinder -d 192.168.1.10",
            "httpx -u http://192.168.1.10",
            "nuclei -u http://192.168.1.10",
            "ffuf -u http://192.168.1.10/FUZZ -w /usr/share/wordlists/rockyou.txt",
        )
        for command in commands:
            ok, reason, argv, targets = self.check(command)
            self.assertTrue(ok, reason)
            self.assertEqual(argv[0], command.split()[0])
            self.assertEqual(targets, ["192.168.1.10"])

    def test_new_web_tools_out_of_scope(self):
        for command in (
            "subfinder -d 8.8.8.8",
            "httpx -u http://8.8.8.8",
            "nuclei -u http://8.8.8.8",
            "ffuf -u http://8.8.8.8/FUZZ -w /usr/share/wordlists/rockyou.txt",
        ):
            ok, reason, _, _ = self.check(command)
            self.assertFalse(ok, command)
            self.assertIn("outside scope", reason)

    def test_crawl_and_tunnel_tools_allowed(self):
        commands = (
            "katana -u http://192.168.1.10",
            "ligolo-ng agent -connect 192.168.1.10:11601",
            "ligolo-ng proxy -laddr 192.168.1.10:11601",
        )
        for command in commands:
            ok, reason, argv, targets = self.check(command)
            self.assertTrue(ok, reason)
            self.assertEqual(argv[0], "katana" if command.startswith("katana") else "ligolo-ng")
            self.assertEqual(targets, ["192.168.1.10"])

    def test_crawl_and_tunnel_tools_out_of_scope(self):
        for command in (
            "katana -u http://8.8.8.8",
            "ligolo-ng agent -connect 8.8.8.8:11601",
        ):
            ok, reason, _, _ = self.check(command)
            self.assertFalse(ok, command)
            self.assertIn("outside scope", reason)

    def test_responder_ng_allowed(self):
        for command in (
            "responder-ng -I wlan0 -i 192.168.1.10 -A -v",
            "responder-ng -I wlan0 -e 192.168.1.10 -v",
            "responder-ng --interface=wlan0 --ip=192.168.1.10 -A",
            "responder-ng -I wlan1 -i 192.168.1.10 -A -v",
            "responder-ng -I wlan2 -i 192.168.1.10 -A -v",
            "responder-ng -I usb0 -i 192.168.1.10 -A -v",
        ):
            ok, reason, argv, targets = self.check(command)
            self.assertTrue(ok, reason)
            self.assertEqual(argv[0], "responder-ng")
            self.assertEqual(targets, ["192.168.1.10"])

    def test_responder_ng_scope_and_flags(self):
        for command, fragment in (
            ("responder-ng -I wlan0 -i 8.8.8.8 -A", "outside scope"),
            ("responder-ng -I wlan0 -A -v", "requires an in-scope"),
            ("responder-ng -I ALL -i 192.168.1.10 -A", "interface ALL"),
            ("responder-ng -I wlan0 -i 192.168.1.10 -d", "unsafe flag"),
            ("responder-ng -I wlan0 -i 192.168.1.10 --dhcpv6", "unsafe flag"),
            ("responder-ng -I wlan0 -i 192.168.1.10 --disable-ess", "unsafe flag"),
            ("responder-ng -I wlan0 -i http://192.168.1.10", "literal IPv4"),
            ("responder-ng -I bogus0 -i 192.168.1.10 -A", "interface not allowed"),
            ("responder-ng -I wlan0 -I wlan1 -i 192.168.1.10 -A", "single-interface"),
            ("responder-ng -I wlan0 -i 192.168.1.10 -e 192.168.1.11", "single target IP"),
        ):
            ok, reason, _, _ = self.check(command)
            self.assertFalse(ok, command)
            self.assertIn(fragment, reason)

    def test_responder_local_bind_uses_remote_scope_gate(self):
        command = "responder-ng -I wlan0 -i 192.168.0.11 -A -v"
        ok, reason, argv, targets = validator.validate(
            command, self.networks, responder_local_ip="192.168.0.11",
            remote_target="192.168.1.10")
        self.assertTrue(ok, reason)
        self.assertEqual(argv[4], "192.168.0.11")
        self.assertEqual(targets, ["192.168.1.10"])

    def test_responder_local_bind_rejects_wrong_address(self):
        command = "responder-ng -I wlan0 -i 8.8.8.8 -A -v"
        ok, reason, _, _ = validator.validate(
            command, self.networks, responder_local_ip="192.168.0.11",
            remote_target="192.168.1.10")
        self.assertFalse(ok)
        self.assertIn("selected interface address", reason)

    def test_responder_local_bind_rejects_out_of_scope_remote(self):
        command = "responder-ng -I wlan0 -i 192.168.0.11 -A -v"
        ok, reason, _, _ = validator.validate(
            command, self.networks, responder_local_ip="192.168.0.11",
            remote_target="8.8.8.8")
        self.assertFalse(ok)
        self.assertIn("outside scope", reason)

    def test_responder_local_bind_requires_remote_target(self):
        command = "responder-ng -I wlan0 -i 192.168.0.11 -A -v"
        ok, reason, _, _ = validator.validate(
            command, self.networks, responder_local_ip="192.168.0.11")
        self.assertFalse(ok)
        self.assertIn("remote target", reason)

    def test_shell_operators(self):
        ok, reason, _, _ = self.check("nmap 192.168.1.1; id")
        self.assertFalse(ok)
        self.assertIn("blocked pattern", reason)


class HelperTests(unittest.TestCase):
    def test_playbook(self):
        name, steps = playbooks.match("quick web scan")
        self.assertEqual(name, "quick_web")
        self.assertEqual(len(steps), 2)

    def test_cve(self):
        hits = cve.match("Apache/2.4.49 server at port 80")
        self.assertTrue(hits)
        self.assertEqual(hits[0]["cve"], "CVE-2021-41773")

    def test_tools_prune(self):
        names = [item["name"] for item in tools.prune("scan")]
        self.assertIn("nmap", names)
        self.assertNotIn("hydra", names)
        names = [item["name"] for item in tools.prune("test login", "80/tcp open", 2)]
        self.assertIn("nikto", names)
        self.assertIn("hydra", names)
        names = [item["name"] for item in tools.prune("test sqli", ":8080 open", 2)]
        self.assertIn("sqlmap", names)
        names = [item["name"] for item in tools.prune("open a tunnel", "", 2)]
        self.assertIn("chisel", names)
        names = [item["name"] for item in tools.prune("llmnr test", "", 2)]
        self.assertIn("responder-ng", names)
        names = [item["name"] for item in tools.prune("find subdomains", "", 2)]
        self.assertIn("subfinder", names)
        names = [item["name"] for item in tools.prune("probe live http", "", 2)]
        self.assertIn("httpx", names)
        names = [item["name"] for item in tools.prune("run nuclei templates", "", 2)]
        self.assertIn("nuclei", names)
        names = [item["name"] for item in tools.prune("ffuf directory fuzz", "", 2)]
        self.assertIn("ffuf", names)
        names = [item["name"] for item in tools.prune("crawl the site", "", 2)]
        self.assertIn("katana", names)
        names = [item["name"] for item in tools.prune("ligolo tunnel", "", 2)]
        self.assertIn("ligolo-ng", names)

    def test_history_compress(self):
        compressed = history.compress(["a", "b", "c", "d", "e", "f"], keep=2)
        self.assertIn("SUMMARY OF EARLIER STEPS", compressed)
        self.assertIn("RECENT STEPS", compressed)

    def test_extract_commands(self):
        reply = "\n".join([
            "1. nmap -sV 192.168.1.1",
            "2. `nikto -h 192.168.1.1`",
            "3. sqlmap -u http://192.168.1.1/",
            "4. responder-ng -I wlan0 -i 192.168.1.1 -A -v",
            "5. subfinder -d 192.168.1.1",
            "6. httpx -u http://192.168.1.1",
            "7. nuclei -u http://192.168.1.1",
            "8. ffuf -u http://192.168.1.1/FUZZ -w /usr/share/wordlists/rockyou.txt",
            "9. katana -u http://192.168.1.1",
            "10. ligolo-ng agent -connect 192.168.1.1:11601",
            "Some prose",
        ])
        self.assertEqual(len(extract_commands(reply, limit=12)), 10)
        self.assertIn("subfinder -d 192.168.1.1", extract_commands(reply, limit=12))
        self.assertIn("httpx -u http://192.168.1.1", extract_commands(reply, limit=12))
        self.assertIn("nuclei -u http://192.168.1.1", extract_commands(reply, limit=12))
        self.assertIn("katana -u http://192.168.1.1", extract_commands(reply, limit=12))
        self.assertIn("ligolo-ng agent -connect 192.168.1.1:11601", extract_commands(reply, limit=12))


class AuditTests(unittest.TestCase):
    def test_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "audit.db")
            with mock.patch.object(audit, "db_path", return_value=path):
                audit.log({"level": "info", "command": "nmap -sV 192.168.1.1", "allowed": True})
                rows = audit.recent(10)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["command"], "nmap -sV 192.168.1.1")


class OpenCodeClientTests(unittest.TestCase):
    def test_relay_fallback(self):
        with tempfile.TemporaryDirectory() as base:
            request_path = os.path.join(base, "model_request.json")
            response_path = os.path.join(base, "model_response.json")

            def respond():
                rid = None
                deadline = time.time() + 5
                while time.time() < deadline:
                    try:
                        with open(request_path, "r", encoding="utf-8") as handle:
                            rid = json.load(handle)["id"]
                        break
                    except Exception:
                        time.sleep(0.02)
                with open(response_path, "w", encoding="utf-8") as handle:
                    json.dump({"id": rid, "ok": True, "data": {"data": {"id": "ses_test"}}}, handle)

            thread = threading.Thread(target=respond, daemon=True)
            thread.start()
            client = OpenCodeClient(relay_dir=base)
            with mock.patch.object(urllib.request, "urlopen", side_effect=OSError("refused")):
                session_id = client.create_session("test")
            thread.join(timeout=5)
            self.assertEqual(session_id, "ses_test")


class InterfaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _iface(self, name, operstate, carrier, flags):
        base = os.path.join(self.tmp.name, name)
        os.makedirs(base, exist_ok=True)
        for filename, value in (("operstate", operstate), ("carrier", carrier),
                                ("flags", flags)):
            with open(os.path.join(base, filename), "w", encoding="utf-8") as handle:
                handle.write(value + "\n")

    def test_prefers_wlan0_when_up(self):
        self._iface("wlan0", "up", "1", "0x1003")
        self._iface("wlan1", "up", "1", "0x1003")
        chosen, _ = interfaces.choose_interface(root=self.tmp.name)
        self.assertEqual(chosen["name"], "wlan0")

    def test_falls_back_to_external_adapter(self):
        self._iface("wlan0", "down", "", "0x1002")
        self._iface("wlan1", "unknown", "1", "0x1003")
        chosen, _ = interfaces.choose_interface(root=self.tmp.name)
        self.assertEqual(chosen["name"], "wlan1")

    def test_bind_failure_falls_through_then_skips(self):
        self._iface("wlan0", "up", "1", "0x1003")
        self._iface("wlan1", "up", "1", "0x1003")
        calls = []

        def bind(name):
            calls.append(name)
            return (False, "bind failed") if name == "wlan0" else (True, "bound")

        chosen, _ = interfaces.choose_interface(root=self.tmp.name, bind=bind)
        self.assertEqual(chosen["name"], "wlan1")
        self.assertEqual(calls, ["wlan0", "wlan1"])
        chosen, states = interfaces.choose_interface(
            root=self.tmp.name, bind=lambda name: (False, "bind failed"))
        self.assertIsNone(chosen)
        self.assertIn("bind failed", interfaces.describe(states))

    def test_with_interface_keeps_single_interface_mode(self):
        argv = interfaces.with_interface(
            ["responder-ng", "-I", "wlan0", "-i", "192.168.1.10", "-A"], "wlan1")
        self.assertEqual(argv[2], "wlan1")
        self.assertEqual(argv.count("-I"), 1)


class BridgeResponderTests(unittest.TestCase):
    def setUp(self):
        path = os.path.join(ROOT, "scripts", "wraith_bridge.py")
        spec = importlib.util.spec_from_file_location("wraith_bridge_test", path)
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)

    def test_bridge_rewrites_to_bindable_interface_and_local_ip(self):
        chosen = {"name": "wlan1"}
        info = {"name": "wlan1", "address": "192.168.5.20",
                "network": "192.168.5.0/24", "bindable": True}
        argv = ["responder-ng", "-I", "wlan0", "-i", "45.33.32.156", "-A", "-v"]
        with mock.patch.object(self.module.wiface, "choose_interface",
                               return_value=(chosen, [])), \
             mock.patch.object(self.module, "interface_info", return_value=info):
            prepared, selected, _, meta = self.module.prepare_responder_argv(argv)
        self.assertEqual(prepared[2], "wlan1")
        self.assertEqual(selected["name"], "wlan1")
        self.assertEqual(prepared[4], "192.168.5.20")
        self.assertEqual(meta["original_ip"], "45.33.32.156")
        self.assertEqual(len(self.module.wiface._responder_ip_positions(prepared)), 1)

    def test_bridge_skips_when_no_interface_binds(self):
        argv = ["responder-ng", "-I", "wlan0", "-i", "45.33.32.156", "-A", "-v"]
        with mock.patch.object(self.module.wiface, "choose_interface",
                               return_value=(None, [])):
            prepared, selected, _, meta = self.module.prepare_responder_argv(argv)
        self.assertIsNone(prepared)
        self.assertIsNone(selected)
        self.assertIsNone(meta)

    def test_interface_info_parses_local_ip(self):
        output = "19: wlan0 inet 192.168.0.11/24 brd 192.168.0.255 scope global wlan0\n"
        with mock.patch.object(self.module, "bind_interface",
                               return_value=(True, "bound")), \
             mock.patch.object(self.module, "_ip_output", return_value=output):
            info = self.module.interface_info("wlan0")
        self.assertEqual(info["address"], "192.168.0.11")
        self.assertEqual(info["network"], "192.168.0.0/24")
        self.assertTrue(info["bindable"])

    def test_pivot_discovery_reads_tunnel_routes(self):
        routes = "10.10.20.0/24 dev tun0 scope link\n"
        addr = "tun0 inet 198.18.0.1/32 scope global tun0\n"
        with mock.patch.object(self.module, "_ip_output",
                               side_effect=[routes, addr] + [""] * 20):
            networks = self.module.discover_pivot_networks("tun0")
        self.assertIn("10.10.20.0/24", [item["network"] for item in networks])

    def test_bridge_answers_dns_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            request = os.path.join(tmp, "dns_request.json")
            response = os.path.join(tmp, "dns_response.json")
            with mock.patch.object(self.module, "DNS_REQUEST", request), \
                 mock.patch.object(self.module, "DNS_RESPONSE", response), \
                 mock.patch.object(self.module.wscope, "resolve_host",
                                   return_value=["45.33.32.156"]):
                self.module.run_dns({"id": "dns1", "host": "scanme.nmap.org"}, "dns1")
            with open(response, "r", encoding="utf-8") as handle:
                result = json.load(handle)
        self.assertTrue(result["ok"])
        self.assertEqual(result["addresses"], ["45.33.32.156"])


class DnsRelayTests(unittest.TestCase):
    def test_app_reads_dns_reply(self):
        with tempfile.TemporaryDirectory() as tmp:
            response = os.path.join(tmp, "dns_response.json")
            with open(response, "w", encoding="utf-8") as handle:
                json.dump({"id": "123-1.5", "ok": True,
                           "addresses": ["45.33.32.156"]}, handle)
            with mock.patch.object(dns.os, "getpid", return_value=123), \
                 mock.patch.object(dns.time, "time", return_value=1.5):
                addresses = dns.resolve("scanme.nmap.org", base_dir=tmp)
        self.assertEqual(addresses, ["45.33.32.156"])


class BridgeRelayTests(unittest.TestCase):
    def test_app_reads_interface_reply(self):
        with tempfile.TemporaryDirectory() as tmp:
            response = os.path.join(tmp, "interface_response.json")
            with open(response, "w", encoding="utf-8") as handle:
                json.dump({"id": "123-1.5", "ok": True,
                           "address": "192.168.0.11",
                           "network": "192.168.0.0/24"}, handle)
            with mock.patch.object(bridge_ipc.os, "getpid", return_value=123), \
                 mock.patch.object(bridge_ipc.time, "time", return_value=1.5):
                info = bridge_ipc.interface_ip("wlan0", base_dir=tmp)
        self.assertEqual(info["address"], "192.168.0.11")

    def test_app_reads_pivot_reply(self):
        with tempfile.TemporaryDirectory() as tmp:
            response = os.path.join(tmp, "pivot_response.json")
            with open(response, "w", encoding="utf-8") as handle:
                json.dump({"id": "123-1.5", "ok": True,
                           "networks": [{"interface": "tun0",
                                         "network": "10.10.20.0/24"}]}, handle)
            with mock.patch.object(bridge_ipc.os, "getpid", return_value=123), \
                 mock.patch.object(bridge_ipc.time, "time", return_value=1.5):
                networks = bridge_ipc.pivot_networks(base_dir=tmp)
        self.assertEqual(networks[0]["network"], "10.10.20.0/24")

    def test_bridge_answers_interface_request(self):
        path = os.path.join(ROOT, "scripts", "wraith_bridge.py")
        spec = importlib.util.spec_from_file_location("wraith_bridge_relay_test", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as tmp:
            request = os.path.join(tmp, "interface_request.json")
            response = os.path.join(tmp, "interface_response.json")
            with mock.patch.object(module, "INTERFACE_REQUEST", request), \
                 mock.patch.object(module, "INTERFACE_RESPONSE", response), \
                 mock.patch.object(module, "interface_info",
                                   return_value={"address": "192.168.0.11"}):
                module.run_interface({"id": "r1", "interface": "wlan0"}, "r1")
            with open(response, "r", encoding="utf-8") as handle:
                result = json.load(handle)
        self.assertTrue(result["ok"])
        self.assertEqual(result["address"], "192.168.0.11")


class ToolNoteTests(unittest.TestCase):
    def setUp(self):
        self.agent = core.Agent(
            "authorized test", [], "/tmp", dry_run=True,
            log=lambda line: None, client=mock.Mock(),
        )

    @staticmethod
    def _argv(tool):
        return [os.path.join(core.NH_TOOL_ROOT, tool)]

    def test_usr_bin_tool_is_not_reported_missing(self):
        with mock.patch.object(core.os.path, "exists", return_value=False), \
             mock.patch.object(core.os.path, "isfile", return_value=True), \
             mock.patch.object(core.os, "access", return_value=True):
            note = self.agent._tool_note(self._argv("hydra"))
        self.assertIn("/usr/bin/hydra", note)
        self.assertNotIn("missing", note)

    def test_truly_missing_tool_still_reported(self):
        with mock.patch.object(core.os.path, "exists", return_value=False), \
             mock.patch.object(core.os.path, "isfile", return_value=False), \
             mock.patch.object(core.os, "access", return_value=False):
            note = self.agent._tool_note(self._argv("hydra"))
        self.assertIn("missing in Kali chroot", note)

    def test_bridge_only_note_unchanged(self):
        with mock.patch.object(core.os.path, "exists", return_value=False), \
             mock.patch.object(core.os.path, "isfile", return_value=True), \
             mock.patch.object(core.os, "access", return_value=True):
            note = self.agent._tool_note(self._argv("katana"))
        self.assertEqual(note, " using root bridge tool katana")


class ExecutionLoopTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.old_home = os.environ.get("HOME")
        os.environ["HOME"] = self.tmp.name
        self.addCleanup(self._restore_home)
        self.networks, _ = scope.parse_scope("45.33.32.156")

    def _restore_home(self):
        if self.old_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = self.old_home

    def test_full_chain_validates(self):
        commands = core.Agent._full_chain("45.33.32.156")
        self.assertEqual(len(commands), 8)
        for command in commands:
            ok, reason, _, _ = validator.validate(command, self.networks)
            self.assertTrue(ok, "{}: {}".format(command, reason))

    def test_web_objective_runs_chain_without_model(self):
        lines = []
        client = mock.Mock()
        client.create_session.side_effect = AssertionError("model must not be called")
        agent = core.Agent("http://scanme.nmap.org", self.networks, self.tmp.name,
                           dry_run=True, log=lines.append, client=client)
        info = {"address": "192.168.0.11", "network": "192.168.0.0/24"}
        with mock.patch.object(core.interfaces, "choose_interface",
                               return_value=({"name": "wlan1"}, [])), \
             mock.patch.object(core.bridge_ipc, "interface_ip", return_value=info):
            agent.run()
        joined = "\n".join(lines)
        self.assertIn("full chain selected", joined)
        self.assertIn("dynamic follow-ups", joined)
        self.assertIn("responder-ng local bind: wlan1 192.168.0.11", joined)
        for tool in ("nmap", "nikto", "nuclei", "katana", "subfinder", "ffuf",
                     "ligolo-ng", "responder-ng"):
            self.assertIn(tool, joined)
        client.create_session.assert_not_called()

    def test_responder_command_auto_selects_interface(self):
        agent = core.Agent("authorized test", self.networks, self.tmp.name,
                           dry_run=True, log=lambda line: None, client=mock.Mock())
        command = "responder-ng -I wlan0 -i 45.33.32.156 -A -v"
        info = {"address": "192.168.0.11", "network": "192.168.0.0/24"}
        with mock.patch.object(core.interfaces, "choose_interface",
                               return_value=({"name": "wlan1"}, [])), \
             mock.patch.object(core.bridge_ipc, "interface_ip", return_value=info):
            result = agent._responder_command(command)
        self.assertIsNotNone(result)
        prepared, interface, local = result
        self.assertEqual(interface, "wlan1")
        self.assertEqual(local["address"], "192.168.0.11")
        self.assertIn("-I wlan1", prepared)
        self.assertIn("-i 192.168.0.11", prepared)
        self.assertNotIn("45.33.32.156", prepared)
        self.assertNotIn("wlan0", prepared)

    def test_responder_command_skips_without_interface(self):
        agent = core.Agent("authorized test", self.networks, self.tmp.name,
                           dry_run=True, log=lambda line: None, client=mock.Mock())
        with mock.patch.object(core.interfaces, "choose_interface",
                               return_value=(None, [])):
            prepared = agent._responder_command(
                "responder-ng -I wlan0 -i 45.33.32.156 -A -v")
        self.assertIsNone(prepared)

    def test_responder_bind_skip_continues_chain(self):
        lines = []
        agent = core.Agent("authorized test", self.networks, self.tmp.name,
                           dry_run=False, log=lines.append, client=mock.Mock())
        command = "responder-ng -I wlan1 -i 192.168.0.11 -A -v"
        skip = "skipped: responder-ng skipped: no bindable interface (wlan0 down)"
        with mock.patch.object(agent, "_responder_command",
                               return_value=(command, "wlan1",
                                             {"address": "192.168.0.11"})), \
             mock.patch.object(agent, "_run", return_value=skip):
            output = agent._execute_step(command, "45.33.32.156", 8)
        self.assertEqual(output, skip)
        self.assertIn("step 8 skipped:", "\n".join(lines))
        self.assertIn(command, agent.executed)

    def test_model_timeout_falls_back_to_full_chain(self):
        lines = []
        client = mock.Mock()
        client.create_session.return_value = "s_test"
        client.prompt.side_effect = OpenCodeError("timed out waiting for assistant reply")
        agent = core.Agent("Follow-up authorized steps", self.networks, self.tmp.name,
                           dry_run=False, log=lines.append, client=client)
        with mock.patch.object(agent, "_execute_step", side_effect=lambda c, t, s: "ok") as execute:
            agent.run()
        commands = [call.args[0] for call in execute.call_args_list]
        self.assertEqual([command.split()[0] for command in commands],
                         ["nmap", "nikto", "nuclei", "katana", "subfinder", "ffuf",
                          "ligolo-ng", "responder-ng"])

    def test_followups_from_web_and_vulnerability_output(self):
        agent = core.Agent("authorized full chain", self.networks, self.tmp.name,
                           dry_run=False, log=lambda line: None, client=mock.Mock())
        output = "80/tcp open http Apache/2.4.49\nCVE-2021-41773 path traversal\n"
        branches = agent._followups_for(
            output, "45.33.32.156", 0, "nmap -sV -T4 45.33.32.156")
        self.assertTrue(any(item.startswith("httpx -u http://45.33.32.156:80")
                            for item in branches))
        self.assertTrue(any("nuclei -u http://45.33.32.156:80" in item
                            for item in branches))
        self.assertTrue(any("katana -u http://45.33.32.156:80" in item
                            for item in branches))
        self.assertTrue(any("nuclei -u http://45.33.32.156 -severity" in item
                            for item in branches))

    def test_sql_injection_finding_branches_to_sqlmap(self):
        agent = core.Agent("authorized full chain", self.networks, self.tmp.name,
                           dry_run=False, log=lambda line: None, client=mock.Mock())
        branches = agent._followups_for(
            "SQL injection detected at /login", "45.33.32.156", 0,
            "nuclei -u http://45.33.32.156")
        self.assertTrue(any("sqlmap -u http://45.33.32.156:80/" in item
                            for item in branches))

    def test_ligolo_failure_does_not_open_pivot_branch(self):
        agent = core.Agent("authorized full chain", self.networks, self.tmp.name,
                           dry_run=False, log=lambda line: None, client=mock.Mock())
        branches = agent._followups_for(
            "Connection error: dial tcp 45.33.32.156:11601: connect: connection refused",
            "45.33.32.156", 0, "ligolo-ng agent -connect 45.33.32.156:11601")
        self.assertEqual(branches, [])

    def test_ligolo_success_branches_to_scoped_internal_scan(self):
        networks, _ = scope.parse_scope("45.33.32.156, 10.10.20.0/24")
        agent = core.Agent("authorized full chain", networks, self.tmp.name,
                           dry_run=False, log=lambda line: None, client=mock.Mock())
        pivot = {"interface": "tun0", "network": "10.10.20.0/24",
                 "address": "198.18.0.1"}
        with mock.patch.object(core.bridge_ipc, "pivot_networks", return_value=[pivot]):
            branches = agent._followups_for(
                "Connection established: agent connected, interface tun0",
                "45.33.32.156", 0,
                "ligolo-ng agent -connect 45.33.32.156:11601")
        self.assertIn("nmap -sV -T4 10.10.20.1", branches)

    def test_pivot_subnet_outside_scope_is_skipped(self):
        agent = core.Agent("authorized full chain", self.networks, self.tmp.name,
                           dry_run=False, log=lambda line: None, client=mock.Mock())
        result = agent._pivot_target(
            {"interface": "tun0", "network": "10.10.20.0/24"}, "45.33.32.156")
        self.assertIsNone(result)

    def test_chain_executes_immediate_followups(self):
        agent = core.Agent("authorized full chain", self.networks, self.tmp.name,
                           dry_run=False, log=lambda line: None, client=mock.Mock())
        root = "nmap -sV -T4 45.33.32.156"

        def execute(command, target, step):
            return "80/tcp open http" if command == root else ""

        with mock.patch.object(agent, "_execute_step", side_effect=execute) as step:
            agent._run_chain([root], "45.33.32.156")
        commands = [call.args[0] for call in step.call_args_list]
        self.assertEqual(commands[0], root)
        self.assertTrue(any("httpx -u http://45.33.32.156:80" in item
                            for item in commands[1:]))

    def test_dns_failure_skips_branch_but_keeps_other_branches(self):
        scope.clear_dns_cache()
        lines = []
        agent = core.Agent("authorized full chain", self.networks, self.tmp.name,
                           dry_run=False, log=lines.append, client=mock.Mock())

        def fail(name, resolver=None):
            if "projectdiscovery.io" in name:
                raise OSError(7, "No address associated with hostname")
            return ["45.33.32.156"]

        output = "80/tcp open http\nhttps://projectdiscovery.io/path\n"
        command = "nmap -sV -T4 45.33.32.156"
        with mock.patch.object(validator, "resolve_host", side_effect=fail):
            branches = agent._followups_for(output, "45.33.32.156", 0, command)
        joined = "\n".join(lines)
        self.assertFalse(any("projectdiscovery.io" in item for item in branches))
        self.assertTrue(any("httpx -u http://45.33.32.156:80" in item
                            for item in branches))
        self.assertIn("cannot resolve target projectdiscovery.io", joined)
        self.assertIn("No address associated with hostname", joined)

    def test_chain_continues_when_branch_analysis_fails(self):
        lines = []
        agent = core.Agent("authorized full chain", self.networks, self.tmp.name,
                           dry_run=False, log=lines.append, client=mock.Mock())
        commands = ["nmap -sV -T4 45.33.32.156", "nikto -h 45.33.32.156"]
        with mock.patch.object(agent, "_execute_step",
                               side_effect=lambda c, t, s: "80/tcp open http") as step, \
             mock.patch.object(agent, "_followups_for",
                               side_effect=[RuntimeError("bad dns"), []]):
            agent._run_chain(commands, "45.33.32.156")
        self.assertEqual([call.args[0] for call in step.call_args_list], commands)
        joined = "\n".join(lines)
        self.assertIn("follow-up analysis failed: bad dns", joined)
        self.assertIn("continuing chain", joined)

    def test_validation_error_skips_step_instead_of_crashing(self):
        lines = []
        agent = core.Agent("authorized full chain", self.networks, self.tmp.name,
                           dry_run=False, log=lines.append, client=mock.Mock())
        command = "nmap -sV projectdiscovery.io"
        with mock.patch.object(validator, "validate",
                               side_effect=OSError(7, "No address associated with hostname")), \
             mock.patch.object(agent, "_run", return_value="unused") as run:
            output = agent._execute_step(command, "45.33.32.156", 1)
        self.assertEqual(output, "")
        run.assert_not_called()
        self.assertIn(command, agent.executed)
        self.assertIn("validation error", "\n".join(lines))

    def test_preview_skips_unresolvable_domain(self):
        lines = []
        agent = core.Agent("authorized full chain", self.networks, self.tmp.name,
                           dry_run=True, log=lines.append, client=mock.Mock())
        with mock.patch.object(validator, "validate",
                               side_effect=OSError(7, "No address associated with hostname")):
            agent._preview(["nmap -sV projectdiscovery.io"], "45.33.32.156")
        self.assertIn("target resolution failed", "\n".join(lines))

    def test_stop_event_prevents_fallback(self):
        lines = []
        client = mock.Mock()
        client.create_session.return_value = "s_test"
        client.prompt.side_effect = OpenCodeError("timed out")
        stop = threading.Event()
        stop.set()
        agent = core.Agent("Follow-up authorized steps", self.networks, self.tmp.name,
                           dry_run=False, log=lines.append, stop_event=stop, client=client)
        with mock.patch.object(agent, "_execute_step", side_effect=lambda c, t, s: "ok") as execute:
            agent.run()
        execute.assert_not_called()


if __name__ == "__main__":
    unittest.main()
