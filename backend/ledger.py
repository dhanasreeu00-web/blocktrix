"""Append-only, hash-chained ledger (blockchain simulation).

Every event is a block that commits to the previous block's hash, so editing
any historical block breaks the chain and is detected by `verify_chain()`.
The same event schema is implemented by contracts/BlocktrixRegistry.sol, so
this module can be swapped for a Ganache/Web3 adapter.
"""
import hashlib
import json
import threading
import time


def _block_hash(block: dict) -> str:
    body = {k: block[k] for k in ("index", "timestamp", "prev_hash", "event")}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


class Ledger:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        open(path, "a").close()
        if not self.blocks():
            self._append_locked({"type": "GENESIS"})

    def blocks(self) -> list[dict]:
        with open(self.path) as f:
            return [json.loads(line) for line in f if line.strip()]

    def _append_locked(self, event: dict) -> dict:
        blocks = self.blocks()
        prev = blocks[-1]["hash"] if blocks else "0" * 64
        block = {"index": len(blocks), "timestamp": time.time(),
                 "prev_hash": prev, "event": event}
        block["hash"] = _block_hash(block)
        with open(self.path, "a") as f:
            f.write(json.dumps(block) + "\n")
        return block

    def append(self, event: dict) -> dict:
        with self._lock:
            return self._append_locked(event)

    def verify_chain(self) -> tuple[bool, int | None]:
        prev = "0" * 64
        for b in self.blocks():
            if b["prev_hash"] != prev or b["hash"] != _block_hash(b):
                return False, b["index"]
            prev = b["hash"]
        return True, None

    def events_for_file(self, file_id: int) -> list[dict]:
        return [b for b in self.blocks() if b["event"].get("file_id") == file_id]

    def recorded_hash(self, file_id: int) -> str | None:
        for b in self.events_for_file(file_id):
            if b["event"]["type"] == "UPLOAD":
                return b["event"]["sha256"]
        return None
