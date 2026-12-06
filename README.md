# secure-purchase-orders

```
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cd main
python employee.py create <input-file> <output-file> [--to S01]
python supervisor.py approve <input-file> <output-file> <result-file> --id S01
python supervisor.py reject <input-file> <result-file> --id S01
python purchasing.py verify <input-file> <result-file>
```

Run commands from `main/`. Keys are in `main/keys/`. Access control is `main/access_control.json`.
