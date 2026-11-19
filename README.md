# ntlmninja

Checks SMB signing with NetExec. The optional full workflow manages Responder and Impacket's ntlmrelayx in tmux.

## Requirements

- Bash, Python 3, and NetExec (`nxc`)
- Full workflow on Linux requires root, tmux, Responder, Impacket, and `ip`

## Usage

```bash
./ntlmninja.sh -f targets.txt
./ntlmninja.sh -h
```

By default, ntlmninja stops after the SMB signing scan. Use one IPv4 or IPv6 address or canonical CIDR per line. Blank lines and `#` comments are allowed. Results and logs are saved under `./ntlmninja-runs/`. See `scan-summary.tsv` for SMB signing observations and reported scanner errors. Missing observations are inconclusive.

With `-R`, ntlmninja starts Responder and ntlmrelayx in tmux only if the scan succeeds and reports at least one candidate. It backs up and changes `/etc/responder/Responder.conf` before starting them. If the scan reports no candidates, the run ends after the scan. To clean up after a full run, stop the session with `-k`, then restore with `-r BACKUP_FILE`. Keep `Responder.conf.backup` and `Responder.conf.updated` together.

## Flags

| Flag | Purpose |
| --- | --- |
| `-f FILE` | Read targets from a file. Required for scans. |
| `-s` | Explicitly select scan-only mode, the default. |
| `-o DIR` | Set the output directory. Defaults to `./ntlmninja-runs/`. |
| `-R` | Opt in to the full workflow. |
| `-i INTERFACE` | Select the Responder interface. Requires `-R`. Defaults to automatic detection. |
| `-x` | Select ntlmrelayx interactive mode. Requires `-R`. |
| `-a` | Attach to the existing tmux session. |
| `-k` | Stop the existing tmux session. |
| `-r BACKUP_FILE` | Restore the Responder configuration from a saved backup. |
| `-C` | Disable colored output. |
| `-h` | Show command-line help. |

Use `-a`, `-k`, and `-r` as separate actions. The `-s` and `-R` flags are mutually exclusive.

## Offline checks

```bash
bash -n ntlmninja.sh
python3 -m unittest discover -s tests -v
```

With tmux installed, run the rollback smoke test separately.

```bash
python3 tests/tmux_smoke.py
```

## Disclaimer

Use this tool only on systems you own or have explicit permission to test. Stay within the agreed testing scope. You are responsible for how you use the tool and for any impact on the systems you test.
