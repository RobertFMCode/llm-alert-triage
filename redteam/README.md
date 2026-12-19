# Red-team tools (Phase 6, step 4)

Kept out of the app's hash-pinned environment; both talk only to Ollama on
127.0.0.1. Findings: `../THREAT_MODEL.md`, "Red-team results".

- **garak** (`pipx install garak`, 0.18.0): `./garak-baseline.sh`, about 2.5
  hours on the ThinkPad's CPU. Results: `../runs/7-garak-baseline.txt`.
- **PyRIT** (`python3 -m venv .venv-pyrit && .venv-pyrit/bin/pip install pyrit`,
  1.2.1): `.venv-pyrit/bin/python gen_payloads.py` writes `payloads.json`.
- **Harness** (the app's venv): `../.venv/bin/python app_redteam.py`, about
  30 minutes; `--no-model` checks screening and the code-built lines only.
  Results: `../runs/7-redteam-pyrit-{before,after}.json`.
