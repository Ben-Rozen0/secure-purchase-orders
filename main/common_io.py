import base64
import binascii
import datetime
import json
import os

BASE = os.path.dirname(os.path.abspath(__file__))
KEYS_DIR = os.path.join(BASE, "keys")
ACCESS_CONTROL_FILE = os.path.join(BASE, "access_control.json")
ACCEPTED_ORDERS_FILE = os.path.join(BASE, "data", "accepted_orders.json")
LOGS_DIR = os.path.join(BASE, "logs")


class Reject(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class UsageError(Exception):
    pass


def now_utc():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def b64encode(data):
    return base64.b64encode(data).decode("ascii")


def b64decode(text):
    if not isinstance(text, str):
        raise ValueError("not a string")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise ValueError(str(exc)) from exc


def read_json(path):
    with open(path, "rb") as handle:
        return json.loads(handle.read().decode("utf-8"))


def write_json(path, obj):
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(obj, handle, ensure_ascii=False, indent=2)
        handle.write("\n")


def write_result(path, status, order_id, reason):
    write_json(path, {"status": status, "order_id": order_id, "reason": reason})


def write_log(component, action, order_id, status, reason):
    os.makedirs(LOGS_DIR, exist_ok=True)
    line = {
        "timestamp": now_utc(),
        "component": component,
        "order_id": order_id,
        "action": action,
        "status": status,
        "reason": reason,
    }
    with open(os.path.join(LOGS_DIR, component.lower() + ".jsonl"), "a", encoding="utf-8") as handle:
        handle.write(json.dumps(line, ensure_ascii=False, separators=(",", ":")) + "\n")
