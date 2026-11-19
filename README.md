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

Scan-only is the default. Use one IPv4 or IPv6 address or canonical CIDR per line. Blank lines and `#` comments are allowed. Results and logs are saved under `./ntlmninja-runs/`. See `scan-summary.tsv` for SMB signing observations and reported scanner errors. Missing observations are inconclusive.

Full mode requires explicit opt-in with `-R`. It backs up and changes `/etc/responder/Responder.conf`. To clean up after a full run, stop the session with `-k`, then restore with `-r BACKUP_FILE`. Keep `Responder.conf.backup` and `Responder.conf.updated` together.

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
