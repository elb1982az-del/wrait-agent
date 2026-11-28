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

from wraith import audit, core, cve, history, playbooks, scope, tools, validator
from wraith.core import extract_commands
from wraith.opencode_client import OpenCodeClient, OpenCodeError


class ScopeTests(unittest.TestCase):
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
        ):
            ok, reason, _, _ = self.check(command)
            self.assertFalse(ok, command)
            self.assertIn(fragment, reason)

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
        agent.run()
        joined = "\n".join(lines)
        self.assertIn("full chain selected", joined)
        for tool in ("nmap", "nikto", "nuclei", "katana", "subfinder", "ffuf",
                     "ligolo-ng", "responder-ng"):
            self.assertIn(tool, joined)
        client.create_session.assert_not_called()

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
