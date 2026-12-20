"""Blocktrix Flask API."""
import os
import secrets
import sqlite3
import time

from flask import Flask, g, jsonify, request, send_file, send_from_directory
import io

import crypto_utils as cu
from ledger import Ledger

BASE = os.path.dirname(os.path.abspath(__file__))


def create_app(data_dir: str | None = None) -> Flask:
    data_dir = data_dir or os.environ.get("BLOCKTRIX_DATA", os.path.join(BASE, "..", "data"))
    os.makedirs(os.path.join(data_dir, "files"), exist_ok=True)
    app = Flask(__name__, static_folder=os.path.join(BASE, "..", "frontend"), static_url_path="")
    app.config["DATA"] = data_dir
    app.config["DEMO"] = os.environ.get("BLOCKTRIX_DEMO", "1") == "1"
    app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024
    ledger = Ledger(os.path.join(data_dir, "ledger.jsonl"))
    db_path = os.path.join(data_dir, "blocktrix.db")

    def db() -> sqlite3.Connection:
        if "db" not in g:
            g.db = sqlite3.connect(db_path)
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close_db(_):
        d = g.pop("db", None)
        if d:
            d.close()

    con = sqlite3.connect(db_path)
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE,
        pw_salt BLOB, pw_hash BLOB, pub_pem BLOB, priv_enc BLOB, priv_salt BLOB);
    CREATE TABLE IF NOT EXISTS tokens(token TEXT PRIMARY KEY, user_id INTEGER, created REAL);
    CREATE TABLE IF NOT EXISTS files(id INTEGER PRIMARY KEY, owner_id INTEGER, name TEXT,
        size INTEGER, sha256 TEXT, blob_path TEXT, created REAL);
    CREATE TABLE IF NOT EXISTS shares(id INTEGER PRIMARY KEY, file_id INTEGER,
        sender_id INTEGER, receiver_id INTEGER, wrapped_key BLOB,
        status TEXT, created REAL);
    """)
    con.commit()
    con.close()

    def auth():
        tok = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        row = db().execute("SELECT u.* FROM tokens t JOIN users u ON u.id=t.user_id WHERE t.token=?",
                           (tok,)).fetchone()
        return row

    def need_user():
        u = auth()
        if not u:
            return None, (jsonify(error="Authentication required"), 401)
        return u, None

    # ---------------- auth ----------------
    @app.post("/api/register")
    def register():
        d = request.get_json(force=True)
        name, pw = (d.get("username") or "").strip(), d.get("password") or ""
        if len(name) < 3 or len(pw) < 8:
            return jsonify(error="Username >= 3 chars and password >= 8 chars required"), 400
        priv, pub = cu.generate_rsa_keypair()
        priv_salt, priv_enc = cu.protect_private_key(priv, pw)
        salt, pwh = cu.hash_password(pw)
        try:
            db().execute("INSERT INTO users(username,pw_salt,pw_hash,pub_pem,priv_enc,priv_salt) VALUES(?,?,?,?,?,?)",
                         (name, salt, pwh, cu.public_key_to_pem(pub), priv_enc, priv_salt))
            db().commit()
        except sqlite3.IntegrityError:
            return jsonify(error="Username already taken"), 409
        return jsonify(ok=True)

    @app.post("/api/login")
    def login():
        d = request.get_json(force=True)
        u = db().execute("SELECT * FROM users WHERE username=?", (d.get("username"),)).fetchone()
        if not u or not secrets.compare_digest(cu.derive_key(d.get("password") or "", u["pw_salt"]), u["pw_hash"]):
            return jsonify(error="Invalid credentials"), 401
        tok = secrets.token_urlsafe(32)
        db().execute("INSERT INTO tokens VALUES(?,?,?)", (tok, u["id"], time.time()))
        db().commit()
        return jsonify(token=tok, username=u["username"])

    # ---------------- upload ----------------
    @app.post("/api/upload")
    def upload():
        u, err = need_user()
        if err:
            return err
        f = request.files.get("file")
        if not f or not f.filename:
            return jsonify(error="Choose a file to upload"), 400
        # Store only a display filename, never a user-supplied filesystem path.
        filename = os.path.basename(f.filename.replace("\\", "/"))
        if not filename:
            return jsonify(error="Invalid filename"), 400
        plain = f.read()
        if not plain:
            return jsonify(error="Empty files are not supported"), 400
        key = cu.generate_aes_key()
        cipher = cu.aes_encrypt(key, plain)
        digest = cu.sha256_hex(cipher)               # fingerprint of the stored ciphertext
        cur = db().execute("INSERT INTO files(owner_id,name,size,sha256,blob_path,created) VALUES(?,?,?,?,?,?)",
                           (u["id"], filename, len(plain), digest, "", time.time()))
        fid = cur.lastrowid
        # content-addressed storage (IPFS-style): file named by its hash
        path = os.path.join(app.config["DATA"], "files", digest)
        with open(path, "wb") as out:
            out.write(cipher)
        db().execute("UPDATE files SET blob_path=? WHERE id=?", (path, fid))
        # sender keeps an own wrapped key so the file can be re-shared later
        db().execute("INSERT INTO shares(file_id,sender_id,receiver_id,wrapped_key,status,created) VALUES(?,?,?,?,?,?)",
                     (fid, u["id"], u["id"], cu.rsa_wrap(cu.load_public_key(u["pub_pem"]), key), "owner", time.time()))
        db().commit()
        block = ledger.append({"type": "UPLOAD", "file_id": fid, "actor": u["username"],
                               "name": filename, "sha256": digest})
        return jsonify(file_id=fid, sha256=digest, block=block["index"])

    # ---------------- share / revoke ----------------
    @app.post("/api/share")
    def share():
        u, err = need_user()
        if err:
            return err
        d = request.get_json(force=True)
        pw = d.get("password") or ""
        own = db().execute("SELECT * FROM shares WHERE file_id=? AND sender_id=? AND status='owner'",
                           (d.get("file_id"), u["id"])).fetchone()
        rcv = db().execute("SELECT * FROM users WHERE username=?", (d.get("receiver"),)).fetchone()
        if not own:
            return jsonify(error="You do not own this file"), 403
        if not rcv or rcv["id"] == u["id"]:
            return jsonify(error="Receiver not found (or is yourself)"), 404
        try:
            priv = cu.unlock_private_key(u["priv_enc"], u["priv_salt"], pw)
        except Exception:
            return jsonify(error="Wrong password"), 403
        key = cu.rsa_unwrap(priv, own["wrapped_key"])
        wrapped = cu.rsa_wrap(cu.load_public_key(rcv["pub_pem"]), key)
        cur = db().execute("INSERT INTO shares(file_id,sender_id,receiver_id,wrapped_key,status,created) VALUES(?,?,?,?,?,?)",
                           (d["file_id"], u["id"], rcv["id"], wrapped, "pending", time.time()))
        db().commit()
        ledger.append({"type": "SHARE", "file_id": d["file_id"], "actor": u["username"],
                       "receiver": rcv["username"], "share_id": cur.lastrowid})
        return jsonify(share_id=cur.lastrowid)

    @app.post("/api/revoke")
    def revoke():
        u, err = need_user()
        if err:
            return err
        sid = request.get_json(force=True).get("share_id")
        s = db().execute("SELECT * FROM shares WHERE id=? AND sender_id=?", (sid, u["id"])).fetchone()
        if not s or s["status"] in ("owner",):
            return jsonify(error="Share not found"), 404
        if s["status"] != "pending":
            return jsonify(error=f"Cannot revoke: share is already '{s['status']}'"), 409
        # "AES key disabled": the wrapped key is destroyed, so it can never be unwrapped again
        db().execute("UPDATE shares SET status='revoked', wrapped_key=x'' WHERE id=?", (sid,))
        db().commit()
        ledger.append({"type": "REVOKE", "file_id": s["file_id"], "actor": u["username"], "share_id": sid})
        return jsonify(ok=True)

    # ---------------- verify / download ----------------
    def check_integrity(file_row):
        recorded = ledger.recorded_hash(file_row["id"])
        try:
            with open(file_row["blob_path"], "rb") as fh:
                actual = cu.sha256_hex(fh.read())
        except FileNotFoundError:
            actual = None
        return recorded, actual, (recorded is not None and recorded == actual)

    @app.get("/api/verify/<int:fid>")
    def verify(fid):
        u, err = need_user()
        if err:
            return err
        f = db().execute("SELECT * FROM files WHERE id=?", (fid,)).fetchone()
        if not f:
            return jsonify(error="File not found"), 404
        rec, act, ok = check_integrity(f)
        ledger.append({"type": "VERIFY", "file_id": fid, "actor": u["username"],
                       "result": "VERIFIED" if ok else "TAMPERED"})
        return jsonify(status="VERIFIED" if ok else "TAMPERED", recorded=rec, actual=act)

    @app.post("/api/download/<int:sid>")
    def download(sid):
        u, err = need_user()
        if err:
            return err
        s = db().execute("SELECT * FROM shares WHERE id=? AND receiver_id=?", (sid, u["id"])).fetchone()
        if not s:
            return jsonify(error="Share not found"), 404
        if s["status"] == "revoked":
            return jsonify(error="Access Revoked",
                           message="This document has been withdrawn by the sender. Contact the sender for further information."), 403
        f = db().execute("SELECT * FROM files WHERE id=?", (s["file_id"],)).fetchone()
        rec, act, ok = check_integrity(f)
        ledger.append({"type": "DOWNLOAD", "file_id": f["id"], "actor": u["username"], "share_id": sid})
        ledger.append({"type": "VERIFY", "file_id": f["id"], "actor": u["username"],
                       "result": "VERIFIED" if ok else "TAMPERED"})
        if not ok:
            return jsonify(error="Tampering Detected", recorded=rec, actual=act), 409
        try:
            priv = cu.unlock_private_key(u["priv_enc"], u["priv_salt"], (request.get_json(silent=True) or {}).get("password", ""))
        except Exception:
            return jsonify(error="Wrong password"), 403
        key = cu.rsa_unwrap(priv, s["wrapped_key"])
        with open(f["blob_path"], "rb") as fh:
            plain = cu.aes_decrypt(key, fh.read())
        db().execute("UPDATE shares SET status='opened' WHERE id=?", (sid,))
        db().commit()
        ledger.append({"type": "OPEN", "file_id": f["id"], "actor": u["username"], "share_id": sid})
        return send_file(io.BytesIO(plain), download_name=f["name"], as_attachment=True)

    # ---------------- listings, timeline, ledger ----------------
    @app.get("/api/files")
    def files():
        u, err = need_user()
        if err:
            return err
        q = db().execute("SELECT * FROM files WHERE owner_id=? ORDER BY id DESC", (u["id"],)).fetchall()
        sent = db().execute("""SELECT s.id, s.file_id, s.status, r.username receiver FROM shares s
                               JOIN users r ON r.id=s.receiver_id WHERE s.sender_id=? AND s.status!='owner'""",
                            (u["id"],)).fetchall()
        inbox = db().execute("""SELECT s.id, s.file_id, s.status, f.name, snd.username sender FROM shares s
                                JOIN files f ON f.id=s.file_id JOIN users snd ON snd.id=s.sender_id
                                WHERE s.receiver_id=? AND s.status!='owner' ORDER BY s.id DESC""", (u["id"],)).fetchall()
        return jsonify(owned=[dict(x) | {"blob_path": None} for x in q],
                       sent=[dict(x) for x in sent], inbox=[dict(x) for x in inbox])

    @app.get("/api/timeline/<int:fid>")
    def timeline(fid):
        u, err = need_user()
        if err:
            return err
        ok_access = db().execute("""SELECT 1 FROM files WHERE id=? AND owner_id=? UNION
                                    SELECT 1 FROM shares WHERE file_id=? AND receiver_id=?""",
                                 (fid, u["id"], fid, u["id"])).fetchone()
        if not ok_access:
            return jsonify(error="No access"), 403
        return jsonify(events=[{"index": b["index"], "time": b["timestamp"], "hash": b["hash"], **b["event"]}
                               for b in ledger.events_for_file(fid)])

    @app.get("/api/ledger/verify")
    def ledger_verify():
        u, err = need_user()
        if err:
            return err
        ok, bad = ledger.verify_chain()
        return jsonify(valid=ok, first_invalid_block=bad, blocks=len(ledger.blocks()))

    if app.config["DEMO"]:
        @app.post("/api/demo/tamper/<int:fid>")
        def demo_tamper(fid):
            """Demo only: flips one byte of the stored ciphertext to simulate an attacker."""
            u, err = need_user()
            if err:
                return err
            f = db().execute("SELECT * FROM files WHERE id=? AND owner_id=?", (fid, u["id"])).fetchone()
            if not f:
                return jsonify(error="File not found"), 404
            with open(f["blob_path"], "r+b") as fh:
                fh.seek(20)
                b = fh.read(1)
                fh.seek(20)
                fh.write(bytes([b[0] ^ 0xFF]))
            return jsonify(ok=True)

    @app.get("/")
    def index():
        return send_from_directory(app.static_folder, "index.html")

    return app


if __name__ == "__main__":
    create_app().run(debug=False, port=5000)
