# Blocktrix — Cryptography Meets Blockchain

**Secure file sharing with integrity verification, a Tamper Timeline, and Emergency Access Revocation.**

Blocktrix encrypts every file before storage, anchors its SHA-256 fingerprint in a tamper-evident, hash-chained local ledger, and lets senders **revoke access to a shared file before the receiver opens it**. Every action (upload, share, verify, download, open, revoke) is written to a per-file, chronological **Tamper Timeline**.

## Features

| Feature | Implementation |
|---|---|
| File encryption | AES-256-GCM (authenticated encryption) |
| Key exchange | RSA-2048 with OAEP/SHA-256 wraps the per-file AES key for each receiver |
| Password protection | PBKDF2-HMAC-SHA256 (310k iterations) for login hashes and for encrypting each user's RSA private key |
| Integrity | SHA-256 of the stored ciphertext, compared against the ledger record on every download |
| Tamper-evident audit log | Append-only hash-chained ledger; editing any past block is detected |
| Tamper Timeline | Per-file visual lifecycle: UPLOAD → SHARE → DOWNLOAD → VERIFY → OPEN |
| Emergency Access Revocation | Wrapped key is destroyed while the share is still unopened; receiver sees "Access Revoked" |
| Smart contract | `contracts/BlocktrixRegistry.sol` (Solidity, deployable on Ganache via Remix/MetaMask) |
| Storage | Content-addressed local store (IPFS-style, named by hash) |

## Architecture

```mermaid
flowchart LR
  S[Sender] -->|upload| API[Flask API]
  API -->|AES-256-GCM| ENC[Encrypted blob]
  ENC -->|SHA-256| H[Fingerprint]
  ENC --> ST[(Content-addressed storage)]
  H --> L[(Hash-chained ledger)]
  API -->|RSA-OAEP wrap key| SH[(Per-receiver wrapped key)]
  R[Receiver] -->|download| API
  API -->|recompute SHA-256 vs ledger| V{Match?}
  V -- yes --> OPEN[Decrypt and open + log]
  V -- no --> TAMPER[Tampering Detected + log]
  S -->|revoke while unopened| SH
```

## Quick start

```bash
git clone https://github.com/<your-username>/blocktrix.git
cd blocktrix
python -m venv venv && source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
python backend/app.py                             # open http://localhost:5000
pytest -q                                         # run the test suite
```

### 2-minute demo
1. Register `alice` and `bob` (use two browsers or a private window for the second user).
2. As **alice**: upload a file → **Share** with `bob`.
3. Click **Revoke access** while the share is pending → as **bob**, "Verify & open" shows *Access Revoked*.
4. Share again, then **Simulate tamper** → bob's open attempt shows *Tampering Detected*. This permanently corrupts that demo file; upload a fresh copy for later tests.
5. Open the **Timeline** to see every event, and click **Verify blockchain** to validate the chain.

## API

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/register`, `/api/login` | Account + RSA keypair creation, token login |
| POST | `/api/upload` | Encrypt, hash, store, record on ledger |
| POST | `/api/share` | Wrap AES key for receiver |
| POST | `/api/revoke` | Emergency Access Revocation |
| POST | `/api/download/<share_id>` | Verify integrity, decrypt, log |
| GET | `/api/verify/<file_id>` | Integrity check without download |
| GET | `/api/timeline/<file_id>` | Tamper Timeline events |
| GET | `/api/ledger/verify` | Validate the whole hash chain |

## Using the Solidity contract
1. Start Ganache, open [Remix](https://remix.ethereum.org), compile `contracts/BlocktrixRegistry.sol`.
2. Deploy with *Injected Provider (MetaMask)* pointed at Ganache.
3. Call `registerFile`, `shareFile`, `revokeAccess`, `verifyFile`, `getTimeline`.

The current Flask demo uses the local Python hash-chained ledger. The Solidity contract is included as a separate deployable extension; it is not automatically called by the Flask app.

## Security notes & limitations
This is an educational/portfolio project, not production-hardened.
- Decryption happens server-side after the receiver supplies their password; a production system would decrypt client-side (WebCrypto) so the server never sees keys or plaintext. The browser keeps the password only in page memory during the current session; it is not saved in local storage.
- The default ledger is a local hash chain (a tamper-evident simulation), not a distributed network. The included Solidity contract is a separate example and requires deployment plus a Web3 integration before Flask events are written on-chain.
- The `/api/demo/tamper` endpoint exists only for demos; disable with `BLOCKTRIX_DEMO=0`.
- Revocation only helps *before* a file is opened — once someone has the plaintext, no system can unsee it.

## Roadmap
React frontend · web3.py/Ganache adapter · real IPFS pinning · client-side encryption · time-locked access · multi-level approval workflows

## Tech stack
Python · Flask · SQLite · `cryptography` · Solidity · Vanilla JS · pytest

## License
MIT
