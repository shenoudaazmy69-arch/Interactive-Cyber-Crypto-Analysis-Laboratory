# Crypto Lab Website

Interactive educational cryptography workbench built with **Flask** (Python) and **Vanilla JS / CSS** with full **Arabic (RTL) & English (LTR)** bilingual support, dark cyber-lab theme, step-by-step mathematical visualizers, cryptographic output metrics, and an **Information Hiding (Steganography)** module.

## Implemented Algorithms (7)

1. **Classical**
   - **Caesar Cipher**: Shift encryption/decryption with per-character modular arithmetic trace.
   - **Playfair Cipher**: 5×5 key matrix (`I/J` merged), digraph preparation with filler letters (`X` / `Q`), and row/column/rectangle rules.
   - **Hill Cipher**: 2×2 & 3×3 matrix encryption/decryption with determinant mod 26, adjugate, inverse matrix, and `X` padding.
2. **Symmetric**
   - **DES**: 64-bit block encryption/decryption (ECB & CBC), Hex/Base64 output, and **real FIPS 46-3 16-round trace** (`PC-1`, shifts, `PC-2`, `IP`, `E`, 8 S-boxes, `P`, `FP`, CBC IV XOR before IP on encrypt / after FP on decrypt, reversed subkeys on decrypt).
   - **AES**: AES-128 / AES-192 / AES-256 (ECB & CBC), simultaneous Hex & Base64 outputs, and 4×4 state matrix inspection.
3. **Asymmetric**
   - **RSA**: Textbook RSA prime generation (`p, q`), modulus `n`, Euler totient `φ(n)`, public/private exponents `(e, d)`, and modular exponentiation steps.
4. **Hashing**
   - **SHA-256 & MD5**: One-way digest generation, Merkle-Damgård 512-bit block padding breakdown, binary preview, and digest verification.

## Information Hiding (Steganography)

Open `stego.html` from the home page to hide text or any file inside:
- **PNG / BMP** (RGB LSB; **JPEG** covers are accepted and converted to lossless **PNG** with a notice).
- **WAV** (uncompressed PCM LSB).
- **PDF** (embedded file stream via `pypdf`; the PDF remains valid and readable).
- **Append** (any other file type, with an explicit detectability/re-save warning).

Features:
- File-signature (magic-byte) detection — never switches method silently.
- Binary payload framing: `magic | version | flags | salt | nonce | length | body | tag`.
- Optional **AES-256-GCM + scrypt** encryption with fresh random salt & nonce per embed (separate from the educational AES module).
- In-memory processing only, 20 MB limit, sanitized download filenames, `X-Content-Type-Options: nosniff`.
- API endpoints: `POST /api/stego/capacity`, `POST /api/stego/embed`, `POST /api/stego/extract`.

## Security Notes (Educational Use)
- **DES, MD5, and ECB mode** are cryptographically weak/broken and must not be used for real data.
- **RSA** in this lab is textbook RSA without padding (unsafe for production).
- Default keys and IVs are for demonstration only.
- Debug mode defaults to **off** (`FLASK_DEBUG=0`), CORS is restricted to local dev origins (`http://127.0.0.1:5000`, `http://localhost:5000`), and request sizes are capped (`20 MB` upload / `512` chars for RSA / `10,000` chars for other algorithms).

## Quick Start

```bash
cd backend
pip install -r requirements.txt
python app.py
```

Then open **http://127.0.0.1:5000** in your browser.

## Running Tests

```bash
pytest backend/tests -v
```

## Project Structure

- `backend/app.py`: Flask app factory (CORS, limits, error handlers, blueprint registration)
- `backend/routes/`: Modular blueprints (`algorithms.py`, `crypto.py`, `metrics.py`, `hiding.py`, `frontend.py`)
- `backend/algorithms/`: Algorithm modules (`classical/`, `symmetric/` incl. `des_trace.py`, `asymmetric/`, `hashing/`, `hiding/`)
- `backend/utils/`: `math_helpers.py`, `crypto_metrics.py`, `encoding.py`, `validation.py`
- `backend/tests/`: Full `pytest` suite including `backend/tests/hiding/`
- `frontend/`: Dark-themed bilingual UI (`index.html`, `algorithm.html`, `stego.html`, `css/`, `js/algorithms/`, `locales/`)
