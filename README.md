# Wraith
WARNING: This tool is strictly for authorized security testing. You must only use it within the scope of systems you own or have explicit, written permission to test. Unauthorized use is illegal and strictly prohibited.
**Wraith** is a standalone autonomous penetration-testing agent shipped as a native Android APK.
It is built for **rooted Kali NetHunter devices** and embeds **Python 3.11** through Chaquopy,
so it runs **without Termux** and without installing any toolchain on the phone.

> **Authorized use only.** Wraith is a security-testing tool for networks and hosts you own or
> have explicit written permission to test. The safety layer is hard-coded: nothing leaves the
> configured scope, and destructive commands are rejected before execution.

## Architecture

```mermaid
flowchart TD
    UI[Compose-free native UI<br/>objective · scope · dry-run · live log]
    SVC[Android Foreground Service<br/>keeps the agent alive in background]
    BRIDGE[Chaquopy bridge<br/>wraith.bridge]
    CORE[Execution loop<br/>wraith.core]
    LLM[Free OpenCode model pool<br/>127.0.0.1:49374 · zero cost]
    PLAY[Pre-written playbooks]
    VAL[Hard safety gate<br/>scope + allowlist + destructive filter]
    EXEC[Python subprocess bridge<br/>NetHunter native tools]
    CVE[Offline CVE matcher]
    DB[(SQLite audit log)]
    TOOLS[nmap · nikto · hydra · chisel · sqlmap · responder-ng<br/>subfinder · httpx · nuclei · ffuf · katana · ligolo-ng<br/>from NetHunter, NOT bundled]

    UI -->|start / stop| SVC
    SVC --> BRIDGE --> CORE
    CORE -->|no tokens needed| PLAY
    CORE -->|complex objective| LLM
    PLAY --> VAL
    LLM --> VAL
    VAL -->|rejected| DB
    VAL -->|dry-run| DB
    VAL -->|allowed + live| EXEC
    EXEC --> TOOLS
    EXEC --> CVE
    EXEC --> DB
    CVE --> CORE
    DB --> UI
```

Execution loop:

1. Read scope from YAML (`allowed:` list of IPs / CIDRs / domains). Domains are resolved to IPv4 on
   load and on each validation, then rewritten to the checked IP before execution.
2. Use the local full-chain decision tree (`core.py`) for web/full-chain objectives — `nmap`,
   `nikto`, `nuclei`, `katana`, `subfinder`, `ffuf`, `ligolo-ng`, `responder-ng` are the root nodes.
   Open ports, vulnerabilities and tunnel routes spawn bounded, deduplicated follow-ups from real
   tool output. Other objectives ask the free OpenCode model for the next command; if it errors or
   stalls, the app finishes the remaining chain locally instead of stopping.
3. Validate: target inside scope, tool in allowlist, no shell operators, no destructive patterns.
   Every generated branch uses the same validator as a root command.
4. If **dry-run** is ON (default), preview the command on screen and execute nothing.
5. Otherwise run it through a plain `subprocess` call with `shell=False` and audit the output.
6. Match output against the offline CVE database, feed a compressed history back to the model,
   repeat until done or the step limit is reached.

### Dynamic full-chain branches

`FULL_CHAIN_TREE` in `wraith/core.py` defines the root tools and branch families:

- **Open web port** — `httpx`, severity-filtered `nuclei`, `katana`, and a bounded `ffuf` run on
  that port.
- **SSH/FTP** — service-specific `nmap -p` follow-up; credential checks only when the output shows
  anonymous/weak/default access hints.
- **SQL injection / CVE / vulnerability** — `sqlmap` against the in-scope web root or
  severity-filtered `nuclei` validation.
- **Discovered URLs / subdomains** — `httpx` probes that must still resolve inside the configured
  scope.
- **Ligolo connection** — the bridge reads tunnel routes with read-only `ip` argv; a target is
  scanned only if the discovered subnet overlaps an explicitly authorized network. Out-of-scope
  pivot subnets are skipped and logged.

Branches are limited (12 follow-ups / 24 total steps), deduplicated, audited as decisions, and
stop immediately when the Stop control is pressed. A domain that cannot be resolved is treated as
a rejected branch: it is logged and skipped, and the remaining chain continues.

## Hard safety controls

| Control | Where | Behaviour |
| --- | --- | --- |
| Scope validation | `wraith/scope.py`, `validator.py` | IPs/CIDRs and domains accepted; domains resolve to IPv4, must land inside configured scope, and are rewritten to that IP before execution. DNS failures reject only that target/branch. |
| Command allowlist | `wraith/validator.py` | Only `nmap`, `nikto`, `hydra`, `chisel`, `sqlmap`, `responder-ng`, `subfinder`, `httpx`, `nuclei`, `ffuf`, `katana`, `ligolo-ng`. |
| Responder-NG guardrails | `wraith/validator.py`, `wraith_bridge.py` | `-i`/`-e` is rewritten to the verified local IPv4 of one allowed interface (`wlan0`–`wlan3`, `eth0`, `eth1`, `usb0`, `usb1`); the remote target is never bound. Blocks `-I ALL`, DHCP/DHCPv6/RDNSS/DNSSL, IPv6, proxy and auth-downgrade flags. |
| Destructive filter | `wraith/validator.py` | Blocks `rm -rf`, `mkfs`, `dd`, `sudo`, `su`, pipes, redirects, command substitution, shells. |
| No shell injection | `wraith/core.py` | `subprocess.run(argv, shell=False)`. |
| Dry-run | UI toggle, default ON | Commands are shown but never executed. |
| Audit | `wraith/audit.py` | Every command, decision and output is written to local SQLite. |

## Token efficiency

- **Dynamic tool pruning** (`tools.py`) — only the schemas relevant to the current step are sent.
- **History compression** (`history.py`) — older steps are summarized, recent steps kept verbatim.
- **Local CVE matching** (`cve.py`) — known banners are handled offline, no model call.
- **Pre-written playbooks** (`playbooks.py`) — common chains skip LLM reasoning entirely.
- **Automatic full chain** (`core.py`) — the eight root tools run through the Python subprocess
  bridge without an external driver, spawn output-driven follow-ups, and resume locally on model
  timeout.

## Build

Requirements: Linux, JDK 17+, Android SDK 34, Gradle 8.9, Python 3.11 for Chaquopy's build step.

```sh
export JAVA_HOME=/usr/lib/jvm/java-21-openjdk-arm64
export ANDROID_HOME=/opt/android-sdk
/opt/gradle-8.9/bin/gradle :app:assembleDebug --no-daemon
```

Output: `app/build/outputs/apk/debug/app-debug.apk`

Python unit tests:

```sh
PYTHONPATH=app/src/main/python python3.11 -m unittest discover -s tests -v
```

## Runtime layout

- APK package: `com.wraith.agent`
- Internal files: `scope.yaml`, `wraith.log`, `wraith_audit.db`
- LLM endpoint: `http://127.0.0.1:49374` (OpenCode server already running on the device)
- Scope domains are resolved through the root bridge DNS relay (`wraith/dns.py`) because the
  Chaquopy resolver cannot reach Android's netd; results are cached and rewritten to IPv4.
- Default free model: `opencode/big-pickle`
- Tools are **not** bundled — Wraith calls NetHunter's own `nmap`, `nikto`, `hydra`, `chisel`, `sqlmap`,
  `responder-ng`, `subfinder`, `httpx`, `nuclei`, `ffuf`, `katana`, `ligolo-ng` binaries through the
  subprocess bridge.
- `ligolo-ng` is a dispatcher at `/usr/bin/ligolo-ng` for the packaged `ligolo-proxy` and
  `ligolo-agent` binaries.
- `httpx` is the ProjectDiscovery binary at `/usr/bin/httpx`; the Python HTTP client is kept at
  `/usr/bin/httpx-python`.
- Responder-NG is installed side-by-side from `Tantalum-Labs/Responder-NG` as `/usr/bin/responder-ng`;
  the distro `responder` command is left untouched.
- Responder-NG interface selection is automatic: Wraith prefers `wlan0`, falls back to `wlan1/wlan2/wlan3`
  (then wired/USB), uses exactly one interface, and verifies binding with `SO_BINDTODEVICE` before
  execution. If no interface binds, the step is skipped and the rest of the chain continues.

## Legal

Use only on systems you are authorized to test. The authors assume no liability for misuse.
Licensed under the MIT License — see [LICENSE](LICENSE).
