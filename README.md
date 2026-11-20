# ntlmninja

Checks SMB signing with NetExec.

## Requirements

- Bash, Python 3, and NetExec (`nxc`)
- Recovery actions for older runs require root and tmux

## Usage

```bash
./ntlmninja.sh -f targets.txt
./ntlmninja.sh -h
```

Every scan ends after the SMB signing check, including when NetExec reports hosts that do not require signing. Use one IPv4 or IPv6 address or canonical CIDR per line. Blank lines and `#` comments are allowed. Results and logs are saved under `./ntlmninja-runs/`. See `scan-summary.tsv` for SMB signing observations and reported scanner errors. Missing observations are inconclusive.

To clean up an older run, stop its tmux session with `-k`, then restore its configuration with `-r BACKUP_FILE`. Keep `Responder.conf.backup` and `Responder.conf.updated` together.

## Flags

| Flag | Purpose |
| --- | --- |
| `-f FILE` | Read targets from a file. Required for scans. |
| `-o DIR` | Set the output directory. Defaults to `./ntlmninja-runs/`. |
| `-a` | Attach to the existing tmux session. |
| `-k` | Stop the existing tmux session. |
| `-r BACKUP_FILE` | Restore the Responder configuration from a saved backup. |
| `-C` | Disable colored output. |
| `-h` | Show command-line help. |

Use `-a`, `-k`, and `-r` as separate actions.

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
