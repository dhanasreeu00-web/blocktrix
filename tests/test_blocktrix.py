import io
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
import crypto_utils as cu
from app import create_app
from ledger import Ledger


# ---------- crypto ----------
def test_aes_roundtrip_and_tamper():
    key = cu.generate_aes_key()
    blob = cu.aes_encrypt(key, b"secret")
    assert cu.aes_decrypt(key, blob) == b"secret"
    bad = bytearray(blob)
    bad[20] ^= 1
    with pytest.raises(Exception):
        cu.aes_decrypt(key, bytes(bad))


def test_rsa_wrap_and_private_key_protection():
    priv, pub = cu.generate_rsa_keypair()
    key = cu.generate_aes_key()
    assert cu.rsa_unwrap(priv, cu.rsa_wrap(pub, key)) == key
    salt, enc = cu.protect_private_key(priv, "pw-12345678")
    cu.unlock_private_key(enc, salt, "pw-12345678")
    with pytest.raises(Exception):
        cu.unlock_private_key(enc, salt, "wrong")


# ---------- ledger ----------
def test_ledger_detects_edit(tmp_path):
    lg = Ledger(str(tmp_path / "l.jsonl"))
    lg.append({"type": "UPLOAD", "file_id": 1, "sha256": "abc"})
    lg.append({"type": "SHARE", "file_id": 1})
    assert lg.verify_chain() == (True, None)
    lines = open(lg.path).read().splitlines()
    blk = json.loads(lines[1])
    blk["event"]["sha256"] = "evil"
    lines[1] = json.dumps(blk)
    open(lg.path, "w").write("\n".join(lines) + "\n")
    assert lg.verify_chain() == (False, 1)


# ---------- end-to-end ----------
@pytest.fixture()
def client(tmp_path):
    app = create_app(str(tmp_path))
    return app.test_client()


def reg_login(c, name):
    assert c.post("/api/register", json={"username": name, "password": "password123"}).status_code == 200
    t = c.post("/api/login", json={"username": name, "password": "password123"}).get_json()["token"]
    return {"Authorization": f"Bearer {t}"}


def upload(c, h, data=b"exam paper"):
    r = c.post("/api/upload", headers=h, data={"file": (io.BytesIO(data), "paper.txt")})
    return r.get_json()["file_id"]


def test_full_flow_verified(client):
    a, b = reg_login(client, "alice"), reg_login(client, "bob")
    fid = upload(client, a)
    sid = client.post("/api/share", headers=a, json={"file_id": fid, "receiver": "bob", "password": "password123"}).get_json()["share_id"]
    r = client.post(f"/api/download/{sid}", headers=b, json={"password": "password123"})
    assert r.status_code == 200 and r.data == b"exam paper"
    types = [e["type"] for e in client.get(f"/api/timeline/{fid}", headers=a).get_json()["events"]]
    assert types == ["UPLOAD", "SHARE", "DOWNLOAD", "VERIFY", "OPEN"]
    assert client.get("/api/ledger/verify", headers=a).get_json()["valid"]


def test_revocation_blocks_receiver(client):
    a, b = reg_login(client, "alice"), reg_login(client, "bob")
    fid = upload(client, a)
    sid = client.post("/api/share", headers=a, json={"file_id": fid, "receiver": "bob", "password": "password123"}).get_json()["share_id"]
    assert client.post("/api/revoke", headers=a, json={"share_id": sid}).status_code == 200
    r = client.post(f"/api/download/{sid}", headers=b, json={"password": "password123"})
    assert r.status_code == 403 and r.get_json()["error"] == "Access Revoked"


def test_cannot_revoke_after_open(client):
    a, b = reg_login(client, "alice"), reg_login(client, "bob")
    fid = upload(client, a)
    sid = client.post("/api/share", headers=a, json={"file_id": fid, "receiver": "bob", "password": "password123"}).get_json()["share_id"]
    client.post(f"/api/download/{sid}", headers=b, json={"password": "password123"})
    assert client.post("/api/revoke", headers=a, json={"share_id": sid}).status_code == 409


def test_tampering_detected(client):
    a, b = reg_login(client, "alice"), reg_login(client, "bob")
    fid = upload(client, a)
    sid = client.post("/api/share", headers=a, json={"file_id": fid, "receiver": "bob", "password": "password123"}).get_json()["share_id"]
    client.post(f"/api/demo/tamper/{fid}", headers=a)
    assert client.get(f"/api/verify/{fid}", headers=a).get_json()["status"] == "TAMPERED"
    r = client.post(f"/api/download/{sid}", headers=b, json={"password": "password123"})
    assert r.status_code == 409 and r.get_json()["error"] == "Tampering Detected"


def test_auth_required_and_wrong_receiver(client):
    assert client.get("/api/files").status_code == 401
    a, _ = reg_login(client, "alice"), reg_login(client, "bob")
    c = reg_login(client, "carol")
    fid = upload(client, a)
    sid = client.post("/api/share", headers=a, json={"file_id": fid, "receiver": "bob", "password": "password123"}).get_json()["share_id"]
    assert client.post(f"/api/download/{sid}", headers=c, json={"password": "password123"}).status_code == 404


def test_ledger_verification_requires_authentication(client):
    assert client.get("/api/ledger/verify").status_code == 401
    a = reg_login(client, "alice")
    response = client.get("/api/ledger/verify", headers=a)
    assert response.status_code == 200
    assert response.get_json()["valid"] is True


def test_empty_upload_is_rejected(client):
    a = reg_login(client, "alice")
    response = client.post(
        "/api/upload",
        headers=a,
        data={"file": (io.BytesIO(b""), "empty.txt")},
    )
    assert response.status_code == 400
    assert response.get_json()["error"] == "Empty files are not supported"
