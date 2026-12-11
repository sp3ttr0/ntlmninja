# ntlmninja

NTLM Ninja uses NetExec to check whether SMB hosts require signing. Use explicit scan-only mode (`-s`) for a signing audit. Without `-s`, the script can modify the Responder configuration and start a tmux session when NetExec reports hosts that do not require signing.

## Scan-only usage

Install Bash, Python 3, and NetExec (`nxc`) and make them available on `PATH`. Scan-only mode does not require root or tmux.

```bash
./ntlmninja.sh -s -f targets.txt
./ntlmninja.sh -s -f targets.txt -o ./results
```

Use one IPv4 or IPv6 address or canonical CIDR network per line. Blank lines and comments beginning with `#` are supported, including inline comments. The script normalizes addresses and removes duplicate entries before launching NetExec. Invalid entries stop the run before scanning begins.

## Scan results

Each run gets its own `run.*` directory under `./ntlmninja-runs/` by default.

| File | Contents |
| --- | --- |
| `input-targets.txt` | Snapshot of the supplied target file. |
| `targets.txt` | Normalized target list passed to NetExec. |
| `vulnerable_smb_targets.txt` | Hosts NetExec reports as allowing SMB without required signing. |
| `attack.log` | Combined NetExec output, including any reported scanner errors. |
| `events.log` | Timestamped messages from NTLM Ninja. |
| `status` | Final run status and exit code. A successful scan-only run records `status=scan-complete` and `exit_code=0`. |

An empty host list means NetExec reported no hosts with signing optional. Unreachable hosts and per-host errors are inconclusive. Review `attack.log` alongside the host list and check `status` before relying on the results.

## Scan and recovery flags

| Flag | Purpose |
| --- | --- |
| `-s` | End the run after checking SMB signing. |
| `-f FILE` | Read targets from a file. Required for scans. |
| `-o DIR` | Set the parent directory for run output. |
| `-k` | Stop the existing tmux session. |
| `-r BACKUP_FILE` | Restore the Responder configuration from a saved backup. |
| `-C` | Disable colored output. Color is also disabled for redirected output or when `NO_COLOR` is set. |
| `-h` | Show command-line help. |

Recovery requires root and tmux. Stop the existing session with `-k`, then use `-r BACKUP_FILE` separately to restore the configuration. Keep `Responder.conf.backup` and `Responder.conf.updated` together.

## Offline checks

```bash
bash -n ntlmninja.sh
python3 -m unittest discover -s tests -v
```

With tmux installed, run the session cleanup smoke test separately.

```bash
python3 tests/tmux_smoke.py
```

## Disclaimer

Use this tool only on systems you own or have explicit permission to test. Stay within the agreed testing scope. You are responsible for how you use the tool and for any impact on the systems you test.
