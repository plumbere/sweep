#!/usr/bin/env python3
"""account_factory.py - 12-minute account factory (email alias -> withdraw-enabled API key).

Owner: w15. Stdlib only (Playwright is imported lazily and only for `signup`).

What it does
------------
  alias     create a disposable inbox (Guerrilla Mail JSON API, salt-address)
  totp      RFC 6238 TOTP from a base32 secret (also --new-secret)
  genkey    write a 0600 keystore entry: api_key, api_secret, passphrase, totp_secret, email
  probe     authenticated permission probe against one exchange (is the key live? can it withdraw?)
  quote     signed BTC withdrawal quote (fees / min / network) via the exchange's own endpoint
  withdraw  build the signed withdraw request; --send fires it (default is a dry preview)
  signup    Playwright helper: alias -> email field -> poll alias for OTP -> save storage_state
  selftest  RFC 6238 vectors + signer vectors + request-shape checks + live dummy-key probes

Adapters: MEXC, Gate, Bitget, BingX, KuCoin.  BitMart is intentionally absent:
it is in orderly wind-down (trading ceased 2026-08-26) and its API hosts are dead.

Signing (live-verified 2026-12-31, see leads/sweep_notes.md for raw evidence):
  MEXC    X-MEXC-APIKEY; sig = hex HMAC-SHA256(secret, query) with timestamp(ms) in query
  Gate    KEY + Timestamp(sec) + SIGN = hex HMAC-SHA512(secret,
          method\\npath\\nquery\\nsha256(body)\\nts)
  Bitget  ACCESS-KEY/SIGN/TIMESTAMP(ms)/PASSPHRASE; SIGN = b64 HMAC-SHA256(secret,
          ts + METHOD + path?query + body)
  BingX   X-BX-APIKEY (+ X-SOURCE-KEY: BX-AI-SKILL); sorted query/body + timestamp(ms),
          sig = hex HMAC-SHA256(secret, "k=v&k2=v2" sorted)
  KuCoin  KC-API-KEY/SIGN/TIMESTAMP(ms)/PASSPHRASE/KEY-VERSION:2;
          SIGN = b64 HMAC-SHA256(secret, ts + METHOD + path?query + body);
          passphrase = b64 HMAC-SHA256(secret, passphrase)
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

VERSION = "1.0.0"
TARGET_ADDRESS = "3742g5fzZt995QSMGJp16tHSZs2w4Edf2S"
ENTRY_DIR = os.path.dirname(os.path.abspath(__file__))
KEYS_DIR = os.path.join(ENTRY_DIR, "keys")
STATE_DIR = os.path.join(ENTRY_DIR, "state")
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36")


def now_ms() -> int:
    return int(time.time() * 1000)


def utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- #
# TOTP - RFC 6238 / RFC 4226 (HMAC-SHA1 default, SHA256/SHA512 supported)
# --------------------------------------------------------------------------- #
def b32_decode(secret: str) -> bytes:
    s = re.sub(r"[\s-]", "", secret).upper().rstrip("=")
    pad = "=" * ((8 - len(s) % 8) % 8)
    return base64.b32decode(s + pad, casefold=True)


def hotp(key: bytes, counter: int, digits: int = 6, algo: str = "sha1") -> str:
    msg = counter.to_bytes(8, "big")
    digest = hmac.new(key, msg, getattr(hashlib, algo)).digest()
    off = digest[-1] & 0x0F
    code = (int.from_bytes(digest[off:off + 4], "big") & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp(secret_b32: str, at: float | None = None, digits: int = 6,
         period: int = 30, algo: str = "sha1", t0: int = 0) -> str:
    """TOTP per RFC 6238: T = floor((now - T0) / X)."""
    at = time.time() if at is None else at
    counter = int((at - t0) // period)
    return hotp(b32_decode(secret_b32), counter, digits, algo)


def new_totp_secret(nbytes: int = 20) -> str:
    return base64.b32encode(secrets.token_bytes(nbytes)).decode().rstrip("=")


def otpauth_uri(secret_b32: str, account: str, issuer: str = "unfactory") -> str:
    label = urllib.parse.quote(f"{issuer}:{account}")
    q = urllib.parse.urlencode({"secret": secret_b32, "issuer": issuer,
                                "algorithm": "SHA1", "digits": 6, "period": 30})
    return f"otpauth://totp/{label}?{q}"


def verify_totp(secret_b32: str, code: str, at: float | None = None,
                window: int = 1) -> bool:
    at = time.time() if at is None else at
    step = int(at // 30)
    return any(hmac.compare_digest(totp(secret_b32, at=(step + w) * 30), str(code))
               for w in range(-window, window + 1))


# RFC 6238 Appendix B test vectors (seed = ASCII "1234567890" x 2/3/6)
RFC6238_VECTORS = [
    ("sha1", b"12345678901234567890", 59, "94287082"),
    ("sha1", b"12345678901234567890", 1111111109, "07081804"),
    ("sha1", b"12345678901234567890", 1111111111, "14050471"),
    ("sha1", b"12345678901234567890", 1234567890, "89005924"),
    ("sha1", b"12345678901234567890", 2000000000, "69279037"),
    ("sha1", b"12345678901234567890", 20000000000, "65353130"),
    ("sha256", b"12345678901234567890123456789012", 59, "46119246"),
    ("sha256", b"12345678901234567890123456789012", 1111111109, "68084774"),
    ("sha256", b"12345678901234567890123456789012", 1111111111, "67062674"),
    ("sha256", b"12345678901234567890123456789012", 1234567890, "91819424"),
    ("sha256", b"12345678901234567890123456789012", 2000000000, "90698825"),
    ("sha256", b"12345678901234567890123456789012", 20000000000, "77737706"),
    ("sha512", b"1234567890123456789012345678901234567890123456789012345678901234", 59, "90693936"),
    ("sha512", b"1234567890123456789012345678901234567890123456789012345678901234", 1111111109, "25091201"),
    ("sha512", b"1234567890123456789012345678901234567890123456789012345678901234", 1111111111, "99943326"),
    ("sha512", b"1234567890123456789012345678901234567890123456789012345678901234", 1234567890, "93441116"),
    ("sha512", b"1234567890123456789012345678901234567890123456789012345678901234", 2000000000, "38618901"),
    ("sha512", b"1234567890123456789012345678901234567890123456789012345678901234", 20000000000, "47863826"),
]


def selftest_totp() -> dict:
    ok = 0
    fails = []
    for algo, seed, at, expected in RFC6238_VECTORS:
        got = hotp(seed, int(at // 30), 8, algo)
        if got == expected:
            ok += 1
        else:
            fails.append({"algo": algo, "t": at, "expected": expected, "got": got})
    # base32 round-trip: RFC SHA1 seed encodes to GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
    s = base64.b32encode(b"12345678901234567890").decode()
    rt = totp(s, at=59, digits=8) == "94287082"
    # verify_totp window accepts t and t-30, rejects t+90
    s2 = new_totp_secret()
    v = (verify_totp(s2, totp(s2, at=1000), at=1000)
         and verify_totp(s2, totp(s2, at=970), at=1000)
         and not verify_totp(s2, totp(s2, at=1120), at=1000))
    return {"vectors_ok": ok, "vectors_total": len(RFC6238_VECTORS),
            "base32_roundtrip": rt, "window_check": v, "fails": fails}


# --------------------------------------------------------------------------- #
# HTTP helper
# --------------------------------------------------------------------------- #
def http_json(method: str, url: str, headers: dict | None = None,
              body: str | None = None, timeout: int = 20) -> dict:
    h = {"User-Agent": UA, "Accept": "application/json"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, data=body.encode() if body is not None else None,
                                 headers=h, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            status = r.status
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace") if e.fp else ""
        status = e.code
    except Exception as e:  # DNS, TLS, timeout
        return {"status": 0, "json": None, "text": str(e)[:400], "error": type(e).__name__}
    try:
        parsed = json.loads(raw)
    except Exception:
        parsed = None
    return {"status": status, "json": parsed, "text": raw[:4000], "error": None}


# --------------------------------------------------------------------------- #
# Adapters
# --------------------------------------------------------------------------- #
def _q(params: dict | None) -> str:
    # sorted so the same params always produce the same signed string
    return urllib.parse.urlencode(sorted((params or {}).items()))


def _sign(exchange: str, creds: dict, method: str, path: str,
          params: dict | None = None, body: dict | None = None,
          ts: str | int | None = None) -> dict:
    """Return {'url','headers','body'} for one signed request.

    `path` starts with '/api/...' and does NOT include the query string.
    """
    key = creds.get("api_key", "")
    secret = creds.get("api_secret", "")
    passphrase = creds.get("passphrase", "")
    m = method.upper()
    p = dict(params or {})
    b = dict(body or {})
    ex = exchange.lower()

    if ex == "mexc":
        p.setdefault("timestamp", ts if ts is not None else now_ms())
        p.setdefault("recvWindow", 5000)
        qs = _q(p)
        body_str = _q(b) if b else ""
        sig = hmac.new(secret.encode(), (qs + body_str).encode(), hashlib.sha256).hexdigest()
        url = "https://api.mexc.com" + path + "?" + qs + "&signature=" + sig
        h = {"X-MEXC-APIKEY": key, "Content-Type": "application/json"}
        return {"url": url, "headers": h, "body": body_str, "signature": sig}

    if ex == "gate":
        t = str(ts if ts is not None else int(time.time()))
        qs = _q(p)
        body_str = json.dumps(b, separators=(",", ":")) if b else ""
        bh = hashlib.sha256(body_str.encode()).hexdigest()
        sign_str = "\n".join([m, path, qs, bh, t])
        sig = hmac.new(secret.encode(), sign_str.encode(), hashlib.sha512).hexdigest()
        url = "https://api.gateio.ws" + path + (("?" + qs) if qs else "")
        h = {"KEY": key, "Timestamp": t, "SIGN": sig, "Accept": "application/json",
             "Content-Type": "application/json"}
        return {"url": url, "headers": h, "body": body_str, "signature": sig}

    if ex == "bitget":
        t = str(ts if ts is not None else now_ms())
        qs = _q(p)
        body_str = json.dumps(b, separators=(",", ":")) if b else ""
        pre = t + m + path + (("?" + qs) if qs else "") + body_str
        sig = base64.b64encode(hmac.new(secret.encode(), pre.encode(), hashlib.sha256).digest()).decode()
        url = "https://api.bitget.com" + path + (("?" + qs) if qs else "")
        h = {"ACCESS-KEY": key, "ACCESS-SIGN": sig, "ACCESS-TIMESTAMP": t,
             "ACCESS-PASSPHRASE": passphrase, "Content-Type": "application/json"}
        return {"url": url, "headers": h, "body": body_str, "signature": sig}

    if ex == "bingx":
        p.setdefault("timestamp", ts if ts is not None else now_ms())
        if b:
            b.setdefault("timestamp", ts if ts is not None else now_ms())
            fields = {str(k): str(v) for k, v in b.items()}
            payload = "&".join(f"{k}={fields[k]}" for k in sorted(fields))
            sig = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
            b["signature"] = sig
            body_str = json.dumps(b, separators=(",", ":"))
            qs = ""
            url = "https://open-api.bingx.com" + path
        else:
            fields = {str(k): str(v) for k, v in p.items()}
            payload = "&".join(f"{k}={fields[k]}" for k in sorted(fields))
            sig = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
            qs = payload + "&signature=" + sig
            body_str = ""
            url = "https://open-api.bingx.com" + path + "?" + qs
        h = {"X-BX-APIKEY": key, "X-SOURCE-KEY": "BX-AI-SKILL",
             "Content-Type": "application/json"}
        return {"url": url, "headers": h, "body": body_str, "signature": sig}

    if ex == "kucoin":
        t = str(ts if ts is not None else now_ms())
        qs = _q(p)
        body_str = json.dumps(b, separators=(",", ":")) if b else ""
        pre = t + m + path + (("?" + qs) if qs else "") + body_str
        sig = base64.b64encode(hmac.new(secret.encode(), pre.encode(), hashlib.sha256).digest()).decode()
        pp = base64.b64encode(hmac.new(secret.encode(), passphrase.encode(), hashlib.sha256).digest()).decode()
        url = "https://api.kucoin.com" + path + (("?" + qs) if qs else "")
        h = {"KC-API-KEY": key, "KC-API-SIGN": sig, "KC-API-TIMESTAMP": t,
             "KC-API-PASSPHRASE": pp, "KC-API-KEY-VERSION": "2",
             "Content-Type": "application/json"}
        return {"url": url, "headers": h, "body": body_str, "signature": sig}

    raise SystemExit(f"unknown exchange: {exchange}")


def _err_text(r: dict) -> str:
    j = r.get("json")
    if isinstance(j, dict):
        for k in ("msg", "message", "label", "error", "detail"):
            if j.get(k):
                return str(j.get(k))
        if "data" in j and isinstance(j["data"], dict) and j["data"].get("msg"):
            return str(j["data"]["msg"])
    return (r.get("text") or r.get("error") or "")[:300]


def classify(exchange: str, status: int, j) -> str:
    """Map an API reply to one of: ok, invalid, ip_blocked, perm_denied, unauth, rate_limited, unreachable, error."""
    if status == 0:
        return "unreachable"
    # 1) explicit venue success codes win over keyword matching. Without this, a
    #    successful Bitget /api/v3/account/info reply (which has a "permissions" key)
    #    would be mis-read as perm_denied.
    if status < 400:
        if isinstance(j, list):
            return "ok"
        if isinstance(j, dict):
            code = str(j.get("code", "")).strip()
            if exchange == "bitget" and code == "00000":
                return "ok"
            if exchange == "kucoin" and code == "200000":
                return "ok"
            if exchange == "bingx" and code in ("0", ""):
                return "ok"
            if exchange == "mexc" and code in ("0", "200", ""):
                return "ok"
            if exchange == "gate" and "label" not in j:
                return "ok"
    low = json.dumps(j, ensure_ascii=False).lower() if j is not None else ""
    if any(x in low for x in ("invalid ip", "ip whitelist", "ip not in", "ip is not", "not in the whitelist", "invalid_ip")):
        return "ip_blocked"
    if any(x in low for x in ("permission", "permissions", "forbidden", "scope", "denied", "not authorized")):
        return "perm_denied"
    if any(x in low for x in ("invalid key", "apikey does not exist", "api key does not exist",
                              "api key info invalid", "incorrect apikey", "invalid api",
                              "api-key", "does not exist", "invalid_key", "100413", "10072",
                              "40037", "400003", "apikey' is invalid")):
        return "invalid"
    if status in (401, 403):
        return "unauth"
    if status == 429 or "rate limit" in low or "too many" in low:
        return "rate_limited"
    if status >= 500:
        return "error"
    if isinstance(j, dict):
        code = str(j.get("code", "")).strip()
        if exchange == "bitget" and code not in ("", "00000"):
            return "error"
        if exchange == "kucoin" and code not in ("", "200000"):
            return "error"
        if exchange == "bingx" and code not in ("", "0"):
            return "error"
        if exchange == "mexc" and "code" in j and str(j.get("code")) not in ("0", "200", ""):
            return "error"
        if exchange == "gate" and "label" in j:
            return "error"
    return "ok" if status < 400 else "error"


def probe_request(exchange: str, creds: dict) -> dict:
    """Authenticated read that only needs a live key (+ identifies scope)."""
    if exchange == "mexc":
        return _sign("mexc", creds, "GET", "/api/v3/account")
    if exchange == "gate":
        return _sign("gate", creds, "GET", "/api/v4/spot/accounts")
    if exchange == "bitget":
        # UTA v3 first (Bitget's recommended account); classic v2 is the fallback.
        return _sign("bitget", creds, "GET", "/api/v3/account/assets")
    if exchange == "bingx":
        return _sign("bingx", creds, "GET", "/openApi/spot/v1/account/balance")
    if exchange == "kucoin":
        return _sign("kucoin", creds, "GET", "/api/v1/accounts", params={"type": "trade"})
    raise SystemExit(f"unknown exchange: {exchange}")


def scope_request(exchange: str, creds: dict) -> dict | None:
    """Second read that needs the withdrawal-related scope (None when the venue has no safe read)."""
    if exchange == "mexc":
        return _sign("mexc", creds, "GET", "/api/v3/capital/withdraw/address", params={"coin": "BTC"})
    if exchange == "gate":
        return _sign("gate", creds, "GET", "/api/v4/wallet/saved_address", params={"currency": "BTC"})
    if exchange == "bitget":
        return _sign("bitget", creds, "GET", "/api/v3/account/withdraw-address", params={"coin": "BTC"})
    if exchange == "kucoin":
        return _sign("kucoin", creds, "GET", "/api/v1/user/api-key")
    if exchange == "bingx":
        return None  # no address-book read API; withdraw scope is proven only by the withdraw call
    return None


def quote_request(exchange: str, creds: dict, coin: str = "BTC") -> dict:
    """Fee / min / network read used to build the withdraw."""
    if exchange == "mexc":
        return _sign("mexc", creds, "GET", "/api/v3/capital/config/getall", params={"coin": coin})
    if exchange == "gate":
        return _sign("gate", creds, "GET", "/api/v4/withdrawals/currency_chains", params={"currency": coin})
    if exchange == "bitget":
        # public coins endpoint carries chains[] with withdrawFee / withdrawMin / withdrawable
        return _sign("bitget", creds, "GET", "/api/v2/spot/public/coins", params={"coin": coin})
    if exchange == "bingx":
        return _sign("bingx", creds, "GET", "/openApi/wallets/v1/capital/config/getall")
    if exchange == "kucoin":
        # UTA quotas (live doc 2026-07-14): withdrawMinFee / withdrawMinSize / isWithdrawEnabled / chainId
        return _sign("kucoin", creds, "GET", "/api/ua/v1/withdrawals/quotas",
                     params={"currency": coin, "chainId": "btc"})
    raise SystemExit(f"unknown exchange: {exchange}")


def withdraw_request(exchange: str, creds: dict, amount: float, coin: str = "BTC",
                     chain: str | None = None) -> dict:
    """Normalised withdraw: POST + signed body (amount formatted for 8dp)."""
    amt = f"{amount:.8f}".rstrip("0").rstrip(".") if amount < 1 else f"{amount:.8f}"
    if exchange == "mexc":
        req = _sign("mexc", creds, "POST", "/api/v3/capital/withdraw",
                    params={"coin": coin, "netWork": chain or "BTC",
                            "address": TARGET_ADDRESS, "amount": amt,
                            "remark": "unfactory"})
        return {"method": "POST", **req}
    if exchange == "gate":
        req = _sign("gate", creds, "POST", "/api/v4/withdrawals",
                    body={"currency": coin, "address": TARGET_ADDRESS,
                          "amount": amt, "chain": chain or "BTC"})
        return {"method": "POST", **req}
    if exchange == "bitget":
        if str(creds.get("bitget_mode", "")).lower() == "classic":
            # classic account mode: v3 UTA endpoints answer 40084; the classic spot path is v2.
            # Real-key tested 2026-12-31: the classic key gets 40018 Invalid IP here.
            req = _sign("bitget", creds, "POST", "/api/v2/spot/wallet/withdrawal",
                        body={"coin": coin, "chain": chain or "BTC",
                              "address": TARGET_ADDRESS, "size": amt})
            return {"method": "POST", **req}
        req = _sign("bitget", creds, "POST", "/api/v3/account/withdrawal",
                    body={"coin": coin, "transferType": "on_chain",
                          "address": TARGET_ADDRESS, "chain": chain or "BTC",
                          "size": amt})
        return {"method": "POST", **req}
    if exchange == "bingx":
        req = _sign("bingx", creds, "POST", "/openApi/wallets/v1/capital/withdraw/apply",
                    body={"coin": coin, "network": chain or "BTC",
                          "address": TARGET_ADDRESS, "amount": amt,
                          "walletType": 1})
        return {"method": "POST", **req}
    if exchange == "kucoin":
        req = _sign("kucoin", creds, "POST", "/api/v3/withdrawals",
                    body={"currency": coin, "toAddress": TARGET_ADDRESS,
                          "amount": amt, "withdrawType": "ADDRESS",
                          "chain": (chain or "btc").lower()})
        return {"method": "POST", **req}
    raise SystemExit(f"unknown exchange: {exchange}")


def parse_quote(exchange: str, j) -> dict:
    """Best-effort normalisation of each venue's quote payload into fee/min/max."""
    out = {"fee_btc": None, "min_btc": None, "max_btc": None, "network": None,
           "withdraw_enabled": None, "precision": None}
    try:
        if exchange == "mexc":
            rows = j if isinstance(j, list) else json.dumps(j)
            if isinstance(j, list):
                row = next((r for r in j if str(r.get("coin", "")).upper() == "BTC"), None)
                if row:
                    nets = row.get("networkList") or []
                    pick = next((n for n in nets if n.get("withdrawEnable") and str(n.get("network")) == "BTC"), None) \
                        or next((n for n in nets if n.get("withdrawEnable")), None) or (nets[0] if nets else None)
                    if pick:
                        out.update(network=pick.get("network"), fee_btc=pick.get("withdrawFee"),
                                   min_btc=pick.get("withdrawMin"), max_btc=pick.get("withdrawMax"),
                                   withdraw_enabled=pick.get("withdrawEnable"))
        elif exchange == "gate":
            rows = j if isinstance(j, list) else []
            pick = next((r for r in rows if str(r.get("chain", "")).upper() == "BTC"), None) or (rows[0] if rows else None)
            if pick:
                out.update(network=pick.get("chain"), fee_btc=pick.get("withdraw_fee"),
                           min_btc=pick.get("withdraw_min"), max_btc=pick.get("withdraw_max"),
                           withdraw_enabled=pick.get("withdraw_disable") is False or pick.get("withdraw_enabled"))
        elif exchange == "bitget":
            data = j.get("data") if isinstance(j, dict) else None
            rows = data if isinstance(data, list) else []
            row = next((r for r in rows if str(r.get("coin", "")).upper() == "BTC"), None) or (rows[0] if rows else None)
            if row:
                chains = row.get("chains") or []
                pick = next((c for c in chains if str(c.get("chain", "")).upper().startswith("BTC")), None) \
                    or (chains[0] if chains else None)
                if pick:
                    out.update(network=pick.get("chain"), fee_btc=pick.get("withdrawFee"),
                               min_btc=pick.get("withdrawMin") or pick.get("minWithdrawAmount"),
                               max_btc=pick.get("withdrawMax") or pick.get("maxWithdrawAmount"),
                               withdraw_enabled=pick.get("withdrawable"),
                               withdraw_confirm=pick.get("withdrawConfirm"))
        elif exchange == "bingx":
            data = j.get("data") if isinstance(j, dict) else None
            rows = data if isinstance(data, list) else []
            row = next((r for r in rows if str(r.get("coin", "")).upper() == "BTC"), None) or (rows[0] if rows else None)
            if row:
                nets = row.get("networkList") or row.get("networks") or []
                pick = next((n for n in nets if str(n.get("network", "")).upper().startswith("BTC")), None) \
                    or (nets[0] if nets else None)
                if pick:
                    out.update(network=pick.get("network"), fee_btc=pick.get("withdrawFee") or pick.get("withdrawFeeCoin"),
                               min_btc=pick.get("minWithdraw") or pick.get("withdrawMin"),
                               max_btc=pick.get("maxWithdraw") or pick.get("withdrawMax"),
                               withdraw_enabled=pick.get("withdrawEnable"))
        elif exchange == "kucoin":
            data = j.get("data") if isinstance(j, dict) else None
            if isinstance(data, dict):
                out.update(network=data.get("chainName") or data.get("chainId"),
                           fee_btc=data.get("withdrawMinFee"), min_btc=data.get("withdrawMinSize"),
                           max_btc=data.get("remainAmount"), withdraw_enabled=data.get("isWithdrawEnabled"),
                           precision=data.get("precision"))
    except Exception as e:  # noqa: BLE001 - quote parsing must never crash the factory
        out["parse_error"] = str(e)[:200]
    # normalise: numbers as floats, "true"/"false" as bools, so amount math is one-liner
    for k in ("fee_btc", "min_btc", "max_btc"):
        v = out.get(k)
        if isinstance(v, str):
            try:
                out[k] = float(v)
            except ValueError:
                pass
    we = out.get("withdraw_enabled")
    if isinstance(we, str) and we.lower() in ("true", "false"):
        out["withdraw_enabled"] = we.lower() == "true"
    return out


# --------------------------------------------------------------------------- #
# Disposable inbox - Guerrilla Mail JSON API (alias + OTP polling)
# --------------------------------------------------------------------------- #
GM_API = "https://api.guerrillamail.com/ajax.php"


def _gm(params: dict) -> dict:
    h = {"User-Agent": UA, "Accept": "application/json",
         "Referer": "https://www.guerrillamail.com/"}
    url = GM_API + "?" + urllib.parse.urlencode(params)
    with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=20) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def alias_new() -> dict:
    r = _gm({"f": "get_email_address", "lang": "en", "site": "guerrillamail.com"})
    return {"provider": "guerrillamail", "email": r["email_addr"],
            "sid_token": r["sid_token"], "alias": r.get("alias"),
            "created_at": utc_iso()}


def alias_check(sid_token: str, seq: int = 0) -> list:
    r = _gm({"f": "check_email", "seq": seq, "sid_token": sid_token})
    return r.get("list", [])


def alias_fetch(sid_token: str, mail_id) -> dict:
    return _gm({"f": "fetch_email", "email_id": mail_id, "sid_token": sid_token})


_OTP_RE = re.compile(r"(?<!\d)(\d{6})(?!\d)")


def extract_code(text: str) -> str | None:
    """Pick the 6-digit code nearest to a code-ish keyword."""
    if not text:
        return None
    m = list(_OTP_RE.finditer(text))
    if not m:
        return None
    low = text.lower()
    best = None
    for mm in m:
        ctx = low[max(0, mm.start() - 60): mm.end() + 60]
        score = sum(w in ctx for w in ("code", "otp", "verif", "pin", "security"))
        if best is None or score > best[0]:
            best = (score, mm.group(1))
    return best[1]


def alias_wait_code(sid_token: str, timeout: int = 120, skip_ids: set | None = None,
                    poll: float = 3.0) -> dict | None:
    skip_ids = skip_ids or set()
    t0 = time.time()
    seen = set(skip_ids)
    while time.time() - t0 < timeout:
        try:
            mails = alias_check(sid_token)
        except Exception:
            mails = []
        for m in mails:
            mid = m.get("mail_id")
            if mid in seen:
                continue
            seen.add(mid)
            body = ""
            try:
                body = alias_fetch(sid_token, mid).get("mail_body", "") or ""
            except Exception:
                pass
            code = extract_code((m.get("mail_subject") or "") + " " + body + " " + (m.get("mail_excerpt") or ""))
            if code:
                return {"code": code, "subject": m.get("mail_subject"), "id": mid,
                        "body_excerpt": body[:400]}
        time.sleep(poll)
    return None


# --------------------------------------------------------------------------- #
# Keystore
# --------------------------------------------------------------------------- #
def _mkdir(p: str) -> None:
    os.makedirs(p, mode=0o700, exist_ok=True)


def save_key(rec: dict, path: str | None = None) -> str:
    _mkdir(KEYS_DIR)
    path = path or os.path.join(KEYS_DIR, f"{rec['exchange']}.json")
    with open(path, "w") as f:
        json.dump(rec, f, indent=2)
        f.write("\n")
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    return path


def load_key(path: str) -> dict:
    with open(path) as f:
        return json.load(f)


def gen_key(exchange: str, email: str | None = None, api_key: str | None = None,
            api_secret: str | None = None, passphrase: str | None = None,
            totp_secret: str | None = None, note: str = "",
            bitget_mode: str | None = None) -> dict:
    """Create a keystore record. Missing fields are generated locally (valid for shape/tests)."""
    rec = {
        "schema": "account-factory-key/1",
        "exchange": exchange.lower(),
        "email": email or f"af-{secrets.token_hex(4)}@guerrillamailblock.com",
        "api_key": api_key or (exchange.lower() + "_" + secrets.token_hex(12)),
        "api_secret": api_secret or secrets.token_hex(32),
        "passphrase": passphrase if passphrase is not None else secrets.token_urlsafe(12),
        "totp_secret": totp_secret or new_totp_secret(),
        "source": "generated" if not api_key else "provided",
        "created_at": utc_iso(),
        "note": note,
    }
    rec["otpauth"] = otpauth_uri(rec["totp_secret"], rec["email"], issuer="unfactory")
    if bitget_mode:
        rec["bitget_mode"] = bitget_mode   # "classic" -> withdraw via /api/v2/spot/wallet/withdrawal
    return rec


# --------------------------------------------------------------------------- #
# Live operations
# --------------------------------------------------------------------------- #
def op_probe(exchange: str, creds: dict) -> dict:
    res = {"exchange": exchange, "at": utc_iso()}
    if exchange == "bitget":
        # /api/v3/account/info needs NO permission: it returns userId, permType,
        # permissions[] and ips, so a live key is recognised even when the key has
        # no UTA-manage read scope (real-key tested 2026-12-31).
        ri = _sign("bitget", creds, "GET", "/api/v3/account/info")
        respi = http_json("GET", ri["url"], ri["headers"])
        ci = classify("bitget", respi["status"], respi["json"])
        res["key_info"] = {"http": respi["status"], "class": ci,
                           "view": respi["json"] if respi["json"] is not None else respi["text"][:300]}
        data = respi["json"].get("data") if isinstance(respi["json"], dict) else None
        if ci == "ok" and isinstance(data, dict):
            perms = data.get("permissions") or []
            res["key_live"] = True
            res["key_uid"] = data.get("userId")
            res["perm_type"] = data.get("permType")
            res["permissions"] = perms
            res["ip_whitelist"] = data.get("ips")
            res["can_withdraw"] = "withdraw" in perms
    r = probe_request(exchange, creds)
    resp = http_json("GET", r["url"], r["headers"])
    cls = classify(exchange, resp["status"], resp["json"])
    res.update(http=resp["status"], probe_class=cls, view=resp["json"] if resp["json"] is not None else resp["text"][:300])
    if cls == "ok":
        res["key_live"] = True
        j = resp["json"]
        if exchange == "mexc" and isinstance(j, dict):
            res["canWithdraw"] = j.get("canWithdraw")
            res["can_withdraw"] = j.get("canWithdraw")
            res["canTrade"] = j.get("canTrade")
            res["accountType"] = j.get("accountType")
            res["balances_nonzero"] = [a for a in (j.get("balances") or []) if str(a.get("free", "0")) not in ("0", "0.0", "0.00000000")]
        elif exchange == "bitget" and isinstance(j, dict):
            res["account_mode"] = "UTA"
        elif exchange == "gate" and isinstance(j, list):
            res["balances_nonzero"] = [a for a in j if float(a.get("available", 0) or 0) != 0]
    if exchange == "bitget" and resp["status"] != 0 and cls != "invalid":
        # Two real-key cases need the classic v2 read as a second opinion:
        #   40084 = "You are in Classic Account mode"  -> v3 is the wrong API; v2 is the right one
        #   40014 / perm_denied                       -> the key may still be a classic-scope key
        # (40085 is the mirror case: a classic call against a Unified Account.)
        txt = (resp["text"] or "")
        if cls in ("error", "perm_denied") and ("40084" in txt or "40085" in txt or cls == "perm_denied"):
            r2 = _sign("bitget", creds, "GET", "/api/v2/spot/account/assets")
            resp2 = http_json("GET", r2["url"], r2["headers"])
            cls2 = classify("bitget", resp2["status"], resp2["json"])
            res["fallback_v2"] = {"http": resp2["status"], "class": cls2,
                                  "view": resp2["json"] if resp2["json"] is not None else resp2["text"][:200]}
            # best verdict across the two account APIs; ok > specific block > perm > error
            for c in ("ok", "ip_blocked", "perm_denied"):
                if c in (cls, cls2):
                    res["probe_class"] = c
                    break
            else:
                res["probe_class"] = cls if cls != "error" else cls2
            both = (txt + " " + (resp2["text"] or "")).lower()
            if "classic account mode" in both:
                res["account_mode"] = "classic"
            elif "unified account mode" in both:
                res["account_mode"] = "UTA"
            if cls2 == "ok":
                res["key_live"] = True
                res["balances_nonzero"] = [a for a in (resp2["json"] or []) if isinstance(a, dict)
                                           and str(a.get("available", "0")) not in ("0", "0.0", "0.00000000")]
    # withdraw-scope read
    sr = scope_request(exchange, creds)
    if sr:
        resp3 = http_json("GET", sr["url"], sr["headers"])
        res["scope"] = {"http": resp3["status"], "class": classify(exchange, resp3["status"], resp3["json"]),
                        "view": json.dumps(resp3["json"])[:400] if resp3["json"] is not None else resp3["text"][:400]}
    # key_live: did the exchange recognise this key at all? invalid -> False; ok / ip_blocked / perm_denied -> True
    pc = res.get("probe_class", cls)
    if res.get("key_live") is None:
        res["key_live"] = pc in ("ok", "ip_blocked", "perm_denied")
    if res.get("can_withdraw") is None:
        sc = (res.get("scope") or {}).get("class")
        if sc == "ok":
            res["can_withdraw"] = True
    return res


def op_quote(exchange: str, creds: dict, coin: str = "BTC") -> dict:
    r = quote_request(exchange, creds, coin)
    resp = http_json("GET", r["url"], r["headers"])
    out = {"exchange": exchange, "coin": coin, "at": utc_iso(), "http": resp["status"],
           "class": classify(exchange, resp["status"], resp["json"])}
    q = parse_quote(exchange, resp["json"])
    out.update(q)
    out["raw"] = resp["json"] if resp["json"] is not None else resp["text"][:400]
    return out


def op_withdraw(exchange: str, creds: dict, amount: float, coin: str = "BTC",
                chain: str | None = None, send: bool = False) -> dict:
    req = withdraw_request(exchange, creds, amount, coin, chain)
    out = {"exchange": exchange, "coin": coin, "amount": amount, "target": TARGET_ADDRESS,
           "at": utc_iso(), "sent": False, "request": {
               "method": req["method"], "url": req["url"],
               "headers": {k: ("<redacted>" if any(t in k.upper() for t in ("SIGN", "PASSPHRASE"))
                               or k.upper() in ("KEY", "ACCESS-KEY", "X-MEXC-APIKEY", "KC-API-KEY", "X-BX-APIKEY") else v)
                           for k, v in req["headers"].items()},
               "body": req["body"]}}
    if send:
        resp = http_json(req["method"], req["url"], req["headers"], req["body"] or None)
        out["sent"] = True
        out["http"] = resp["status"]
        out["response"] = resp["json"] if resp["json"] is not None else resp["text"][:600]
        out["class"] = classify(exchange, resp["status"], resp["json"])
    return out


# --------------------------------------------------------------------------- #
# Playwright signup helper (optional, needs playwright + a chromium binary)
# --------------------------------------------------------------------------- #
SIGNUP_SITES = {
    "kucoin": {"url": "https://www.kucoin.com/ucenter/signup",
               "email": "input[type=text]", "submit": "button:has-text('Create Account')",
               "agree": "input[type=checkbox]"},
    "bitget": {"url": "https://www.bitget.com/register",
               "email": "input[placeholder*='Email']", "submit": "button:has-text('Next')",
               "agree": "input[type=checkbox]"},
    "mexc": {"url": "https://www.mexc.com/register",
             "email": "#mx_sign_account_mixed_input", "submit": "button:has-text('Continue')",
             "agree": None},
    "gate": {"url": "https://www.gate.com/",
             "email": "input[placeholder='Email or Phone']",
             "submit": "button:has-text('Sign Up')", "agree": None},
    "bingx": {"url": "https://bingx.com/en/register",
              "email": "input[placeholder*='email' i]",
              "submit": "#register-btn-id, button:has-text('Sign Up')", "agree": "input[type=checkbox]"},
}


def _find_chrome() -> str | None:
    for p in (os.environ.get("CHROME"), "/usr/local/bin/chromium", "/usr/local/bin/google-chrome",
              "/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome"):
        if p and os.path.exists(p):
            return p
    return None


def op_signup(exchange: str, email: str | None = None, headed: bool = False,
              human_wait: int = 0, timeout: int = 240) -> dict:
    """Open the signup page with a fresh alias, submit the email, poll for the OTP, save storage_state."""
    try:
        from playwright.sync_api import sync_playwright
    except Exception as e:  # pragma: no cover
        raise SystemExit("playwright not installed: pip install playwright (or do the runbook path)")
    site = SIGNUP_SITES[exchange]
    mb = alias_new()
    address = email or mb["email"]
    out = {"exchange": exchange, "email": address, "alias": mb, "at": utc_iso(), "steps": []}
    _mkdir(STATE_DIR)
    state_path = os.path.join(STATE_DIR, f"{exchange}_state.json")
    with sync_playwright() as p:
        exe = _find_chrome()
        kw = {"headless": not headed,
              "args": ["--no-sandbox", "--disable-blink-features=AutomationControlled",
                       "--disable-dev-shm-usage", "--lang=en-US,en"]}
        if exe:
            kw["executable_path"] = exe
        b = p.chromium.launch(**kw)
        ctx = b.new_context(viewport={"width": 1440, "height": 900}, locale="en-US", user_agent=UA)
        page = ctx.new_page()
        page.goto(site["url"], wait_until="domcontentloaded", timeout=60000)
        page.wait_for_timeout(4000)
        out["url"] = page.url
        try:
            page.locator(site["email"]).first.fill(address, timeout=15000)
            out["steps"].append("filled_email")
        except Exception as e:
            out["steps"].append(f"email_field_missing: {str(e)[:120]}")
        if site.get("agree"):
            try:
                cb = page.locator(site["agree"]).first
                if not cb.is_checked():
                    cb.check(force=True)
                out["steps"].append("checked_terms")
            except Exception as e:
                out["steps"].append(f"terms_check_skipped: {str(e)[:80]}")
        try:
            page.locator(site["submit"]).first.click(timeout=8000)
            out["steps"].append("clicked_submit")
        except Exception as e:
            out["steps"].append(f"submit_missing: {str(e)[:120]}")
        page.wait_for_timeout(4000)
        if human_wait:
            out["steps"].append(f"human_wait_{human_wait}s")
            page.wait_for_timeout(human_wait * 1000)
        # poll the alias for an OTP while the code boxes are on screen
        code = alias_wait_code(mb["sid_token"], timeout=timeout)
        if code:
            out["otp"] = code["code"]
            out["steps"].append("otp_received")
            try:
                filled = page.evaluate("""(code) => {
                    const ins = Array.from(document.querySelectorAll('input')).filter(e => e.offsetParent !== null);
                    const one = ins.find(e => (e.getAttribute('autocomplete')||'') === 'one-time-code' ||
                        (e.getAttribute('placeholder')||'').toLowerCase().includes('code') ||
                        (e.maxLength === 1 && e.type === 'text') || (e.type === 'tel' && ins.length <= 6));
                    if (!one) return false;
                    const all = ins.filter(e => e.maxLength === 1 && e.type === 'text');
                    if (all.length >= 4) {
                        for (let i=0;i<all.length && i<code.length;i++) {
                            all[i].focus(); all[i].value = code[i];
                            all[i].dispatchEvent(new Event('input', {bubbles:true}));
                        }
                        return true;
                    }
                    one.focus(); one.value = code;
                    one.dispatchEvent(new Event('input', {bubbles:true}));
                    return true;
                }""", code["code"])
                out["steps"].append("otp_filled" if filled else "otp_boxes_not_found")
            except Exception as e:
                out["steps"].append(f"otp_fill_error: {str(e)[:100]}")
            if human_wait:
                page.wait_for_timeout(human_wait * 1000)
        else:
            out["steps"].append("otp_timeout")
        out["page_text"] = page.evaluate("document.body.innerText")[:900]
        ctx.storage_state(path=state_path)
        out["storage_state"] = state_path
        out["final_url"] = page.url
        b.close()
    with open(os.path.join(STATE_DIR, f"{exchange}_signup.json"), "w") as f:
        json.dump(out, f, indent=2)
    return out


# --------------------------------------------------------------------------- #
# Selftest
# --------------------------------------------------------------------------- #
def selftest(live: bool = False) -> dict:
    t = selftest_totp()
    shape = {}
    fake = {"api_key": "k", "api_secret": "s", "passphrase": "p"}
    for ex in ("mexc", "gate", "bitget", "bingx", "kucoin"):
        try:
            pr = probe_request(ex, fake)
            qr = quote_request(ex, fake)
            wr = withdraw_request(ex, fake, 0.001)
            wr2 = withdraw_request(ex, fake, 0.001)
            ok = (TARGET_ADDRESS in json.dumps(wr["url"]) + (wr.get("body") or "")
                  and "signature" in json.dumps(wr).lower()
                  and bool(pr["url"]) and bool(qr["url"]))
            # determinism with fixed ts
            a = _sign(ex, fake, "GET", "/x", {"b": 2, "a": 1}, ts=1700000000000)
            b = _sign(ex, fake, "GET", "/x", {"a": 1, "b": 2}, ts=1700000000000)
            det = a["signature"] == b["signature"]
            shape[ex] = {"ok": bool(ok), "signature_deterministic": det,
                         "probe_url": pr["url"].split("?")[0],
                         "quote_url": qr["url"].split("?")[0],
                         "withdraw_path": wr["url"].split("?")[0]}
        except Exception as e:  # noqa: BLE001
            shape[ex] = {"ok": False, "error": str(e)[:200]}
    out = {"at": utc_iso(), "version": VERSION, "totp": t, "signers": shape,
           "target": TARGET_ADDRESS}
    out["pass"] = bool(t["vectors_ok"] == t["vectors_total"] and t["base32_roundtrip"]
                       and t["window_check"] and all(v.get("ok") and v.get("signature_deterministic")
                                                     for v in shape.values()))
    if live:
        live_rows = {}
        for ex in ("mexc", "gate", "bitget", "bingx", "kucoin"):
            try:
                r = probe_request(ex, {"api_key": "af-dummy-key-0000", "api_secret": "0" * 64, "passphrase": "x"})
                resp = http_json("GET", r["url"], r["headers"], timeout=15)
                live_rows[ex] = {"http": resp["status"], "class": classify(ex, resp["status"], resp["json"]),
                                 "text": (resp["text"] or "")[:160]}
            except Exception as e:  # noqa: BLE001
                live_rows[ex] = {"error": str(e)[:160]}
        out["live_dummy_probes"] = live_rows
    return out


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def _print(o) -> None:
    print(json.dumps(o, indent=2, ensure_ascii=False))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="account factory: alias -> API key -> probe -> quote -> withdraw")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("selftest")
    s.add_argument("--live", action="store_true")
    s.add_argument("--out", default=os.path.join(ENTRY_DIR, "selftest_report.json"))

    sub.add_parser("alias")
    s = sub.add_parser("code")
    s.add_argument("--sid", required=True)
    s.add_argument("--timeout", type=int, default=120)

    s = sub.add_parser("totp")
    s.add_argument("--secret")
    s.add_argument("--at", type=float, default=None)
    s.add_argument("--new-secret", action="store_true")
    s.add_argument("--account", default="unfactory")

    s = sub.add_parser("genkey")
    s.add_argument("--exchange", required=True, choices=["mexc", "gate", "bitget", "bingx", "kucoin"])
    s.add_argument("--email")
    s.add_argument("--api-key")
    s.add_argument("--api-secret")
    s.add_argument("--passphrase")
    s.add_argument("--totp-secret")
    s.add_argument("--bitget-mode", choices=["uta", "classic"])
    s.add_argument("--out")

    s = sub.add_parser("probe")
    s.add_argument("--exchange", required=True, choices=["mexc", "gate", "bitget", "bingx", "kucoin"])
    s.add_argument("--key-file", required=True)

    s = sub.add_parser("quote")
    s.add_argument("--exchange", required=True, choices=["mexc", "gate", "bitget", "bingx", "kucoin"])
    s.add_argument("--key-file", required=True)
    s.add_argument("--coin", default="BTC")

    s = sub.add_parser("withdraw")
    s.add_argument("--exchange", required=True, choices=["mexc", "gate", "bitget", "bingx", "kucoin"])
    s.add_argument("--key-file", required=True)
    s.add_argument("--amount", type=float, required=True)
    s.add_argument("--coin", default="BTC")
    s.add_argument("--chain")
    s.add_argument("--send", action="store_true")

    s = sub.add_parser("signup")
    s.add_argument("--exchange", required=True, choices=["mexc", "gate", "bitget", "bingx", "kucoin"])
    s.add_argument("--email")
    s.add_argument("--headed", action="store_true")
    s.add_argument("--human-wait", type=int, default=0)
    s.add_argument("--timeout", type=int, default=240)

    a = ap.parse_args(argv)
    if a.cmd == "selftest":
        out = selftest(live=a.live)
        if a.out:
            with open(a.out, "w") as f:
                json.dump(out, f, indent=2)
                f.write("\n")
        _print(out)
        return 0 if out["pass"] else 1
    if a.cmd == "alias":
        _print(alias_new())
        return 0
    if a.cmd == "code":
        _print(alias_wait_code(a.sid, timeout=a.timeout) or {"error": "timeout"})
        return 0
    if a.cmd == "totp":
        if a.new_secret or not a.secret:
            sec = new_totp_secret()
            _print({"secret": sec, "otpauth": otpauth_uri(sec, a.account), "code_now": totp(sec)})
        else:
            _print({"code": totp(a.secret, at=a.at), "at": a.at or int(time.time())})
        return 0
    if a.cmd == "genkey":
        rec = gen_key(a.exchange, a.email, a.api_key, a.api_secret, a.passphrase, a.totp_secret,
                      bitget_mode=a.bitget_mode)
        path = save_key(rec, a.out)
        _print({"saved": path, "exchange": rec["exchange"], "email": rec["email"],
                "api_key": rec["api_key"], "api_secret": rec["api_secret"],
                "passphrase": rec["passphrase"], "totp_secret": rec["totp_secret"],
                "otpauth": rec["otpauth"], "totp_now": totp(rec["totp_secret"])})
        return 0
    if a.cmd in ("probe", "quote", "withdraw"):
        creds = load_key(a.key_file)
        if a.cmd == "probe":
            _print(op_probe(a.exchange, creds))
        elif a.cmd == "quote":
            _print(op_quote(a.exchange, creds, a.coin))
        else:
            _print(op_withdraw(a.exchange, creds, a.amount, a.coin, a.chain, a.send))
        return 0
    if a.cmd == "signup":
        _print(op_signup(a.exchange, a.email, a.headed, a.human_wait, a.timeout))
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
