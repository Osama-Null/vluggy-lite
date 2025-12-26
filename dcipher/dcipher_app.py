# dcipher_app.py
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import base64, urllib.parse, binascii, string

app = FastAPI(title="D-CIPHER")

class Payload(BaseModel):
    op: str                  # "decode" or "brute"
    scheme: str | None = None
    text: str
    # optional params for brute
    max_shift: int | None = 25

def _rot13(s: str) -> str:
    return s.translate(str.maketrans(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm"
    ))

def _caesar(s: str, shift: int) -> str:
    out = []
    for ch in s:
        if ch.isalpha():
            base = 'A' if ch.isupper() else 'a'
            out.append(chr((ord(ch) - ord(base) + shift) % 26 + ord(base)))
        else:
            out.append(ch)
    return ''.join(out)

@app.post("/execute")
def execute(p: Payload):
    try:
        if p.op == "decode":
            if not p.scheme:
                raise HTTPException(400, "scheme required for op=decode")
            scheme = p.scheme.lower()

            if scheme == "base64":
                out = base64.b64decode(p.text).decode("utf-8", errors="replace")
                return {"ok": True, "result": out, "scheme": "base64"}

            if scheme == "hex":
                out = bytes.fromhex(p.text.strip()).decode("utf-8", errors="replace")
                return {"ok": True, "result": out, "scheme": "hex"}

            if scheme == "url":
                out = urllib.parse.unquote(p.text)
                return {"ok": True, "result": out, "scheme": "url"}

            if scheme == "rot13":
                return {"ok": True, "result": _rot13(p.text), "scheme": "rot13"}

            raise HTTPException(400, f"unsupported scheme: {p.scheme}")

        elif p.op == "brute":
            # very simple Caesar brute-force helper
            results = []
            max_shift = p.max_shift or 25
            for k in range(1, max_shift + 1):
                results.append({"shift": k, "text": _caesar(p.text, k)})
            return {"ok": True, "results": results, "scheme": "caesar"}

        else:
            raise HTTPException(400, f"unsupported op: {p.op}")

    except (binascii.Error, ValueError) as e:
        raise HTTPException(400, f"decode error: {e}")
