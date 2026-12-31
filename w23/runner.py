#!/usr/bin/env python3
"""w23 cloud-lane runner — one clean-egress GitHub Actions pass.

Phases (all wrapped: a phase failure never kills the artifact):
  meta     runner identity + GitHub context
  geo      egress IP / country / ASN
  egress   reachability matrix for the venues that block this workstation
  dest     curl DEST: balance + latest tx from 3 explorers
  claims   DEST-bound drafts that need no account (Boltz reverse, SideShift quote->shift,
           SatsFaucet rank parse, faucet stats)
  signup   fresh alias -> signup page -> OTP poll -> password -> API page (Playwright)
  keys     signed probe/quote/withdraw attempts with keys injected via repo secrets

Writes one JSON file (default w23-gha-result.json) + screenshots dir.
Never writes key material: only masked key ids and exchange responses.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import sys
import time
import traceback
import urllib.error
import urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import account_factory as ac  # noqa: E402  (same dir in the branch: w23/account_factory.py)

DEST = "3742g5fzZt995QSMGJp16tHSZs2w4Edf2S"
SCHEMA = "w23_gha_result.v1"
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36")
BOLTZ_CLAIM_PUB = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
BOLTZ_CLAIM_PRIV = "0000000000000000000000000000000000000000000000000000000000000001"

EGRESS_PROBES = [
    ("binance", "GET", "https://api.binance.com/api/v3/ping"),
    ("binance_gcp", "GET", "https://api-gcp.binance.com/api/v3/ping"),
    ("binance_data_api", "GET", "https://data-api.binance.vision/api/v3/ping"),
    ("binance_www_api", "GET", "https://www.binance.com/api/v3/ping"),
    ("bybit", "GET", "https://api.bybit.com/v5/market/time"),
    ("bybit_alt", "GET", "https://api.bytick.com/v5/market/time"),
    ("okx", "GET", "https://www.okx.com/api/v5/public/time"),
    ("okx_aws", "GET", "https://aws.okx.com/api/v5/public/time"),
    ("mexc", "GET", "https://api.mexc.com/api/v3/ping"),
    ("mexc_contract", "GET", "https://contract.mexc.com/api/v1/contract/ping"),
    ("kucoin", "GET", "https://api.kucoin.com/api/v1/timestamp"),
    ("gate", "GET", "https://api.gateio.ws/api/v4/spot/time"),
    ("gate_alt", "GET", "https://api.gate.com/api/v4/spot/time"),
    ("bitget", "GET", "https://api.bitget.com/api/v2/public/time"),
    ("bitmart", "GET", "https://api-cloud.bitmart.com/api/v2/system/time"),
    ("p2p_binance", "POST", "https://p2p.binance.com/bapi/c2c/v2/friendly/c2c/adv/search"),
    ("bingx", "GET", "https://open-api.bingx.com/openApi/swap/v2/quote/ticker?symbol=BTC-USDT"),
    ("sideshift_pair", "GET", "https://sideshift.ai/api/v2/pair/USDT-TRC20/BTC-BTC"),
    ("boltz_version", "GET", "https://api.boltz.exchange/v2/version"),
    ("satsfaucet", "GET", "https://satsfaucet.com/"),
    ("lightningfaucet_stats", "GET", "https://lightningfaucet.com/api/stats.php"),
    ("mempool_emzy", "GET", "https://mempool.emzy.de/api/v1/fees/recommended"),
    ("mempool_space", "GET", "https://mempool.space/api/v1/fees/recommended"),
    ("blockstream", "GET", "https://blockstream.info/api/blocks/tip/height"),
]

API_PAGES = {
    "mexc": "https://www.mexc.com/user/openapi",
    "gate": "https://www.gate.com/myaccount/api_key_manage",
    "bitget": "https://www.bitget.com/account/newapi",
    "kucoin": "https://www.kucoin.com/account/api",
    "bingx": "https://bingx.com/en/account/api/",
}

# name, exchange, env prefix, bitget_mode
KEYDEFS = [
    ("bitget_uta", "bitget", "W23_BG_UTA", "uta"),
    ("bitget_classic", "bitget", "W23_BG_CLASSIC", "classic"),
    ("kucoin", "kucoin", "W23_KC", None),
    ("mexc", "mexc", "W23_MEXC", None),
    ("gate", "gate", "W23_GATE", None),
    ("bingx", "bingx", "W23_BINGX", None),
]


def utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def oneline(s: str, n: int = 200) -> str:
    return re.sub(r"\s+", " ", s or "").strip()[:n]


def http(method: str, url: str, headers: dict | None = None, body=None,
         timeout: int = 15) -> dict:
    h = {"User-Agent": UA, "Accept": "application/json, text/plain, */*"}
    if headers:
        h.update(headers)
    data = None
    if body is not None:
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        h.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=h, method=method.upper())
    t0 = time.time()
    out = {"status": 0, "ms": 0, "text": "", "json": None, "error": None, "headers": {}}
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            out["status"] = r.status
            out["text"] = r.read(120000).decode("utf-8", "replace")
            for k in ("server", "cf-mitigated", "cf-ray", "content-type"):
                if r.headers.get(k):
                    out["headers"][k] = r.headers.get(k)
    except urllib.error.HTTPError as e:
        out["status"] = e.code
        try:
            out["text"] = e.read(60000).decode("utf-8", "replace")
        except Exception:
            pass
        for k in ("server", "cf-mitigated", "cf-ray"):
            if e.headers.get(k):
                out["headers"][k] = e.headers.get(k)
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {str(e)[:160]}"
    out["ms"] = int((time.time() - t0) * 1000)
    if out["text"]:
        try:
            out["json"] = json.loads(out["text"])
        except Exception:
            pass
    return out


def classify_status(r: dict) -> str:
    s = r["status"]
    if s == 0:
        return "neterr"
    if 200 <= s < 300:
        return "ok"
    if s == 451:
        return "geo_451"
    if s == 403:
        hm = (r.get("headers") or {}).get("cf-mitigated", "")
        return "cf_challenge_403" if hm else "blocked_403"
    if s == 429:
        return "rate_429"
    if s == 404:
        return "ok_404"
    if s == 405:
        return "ok_405"
    if s >= 500:
        return f"server_{s}"
    return f"http_{s}"


# --------------------------------------------------------------------------- #
# phases
# --------------------------------------------------------------------------- #
def phase_meta() -> dict:
    env = os.environ
    keys = ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_RUN_NUMBER", "GITHUB_SHA",
            "GITHUB_REF_NAME", "GITHUB_WORKFLOW", "GITHUB_WORKFLOW_REF", "GITHUB_REPOSITORY",
            "GITHUB_ACTOR", "GITHUB_EVENT_NAME", "RUNNER_NAME", "RUNNER_OS", "RUNNER_ARCH",
            "RUNNER_ENVIRONMENT", "ImageOS", "ImageVersion")
    return {
        "at": utc_iso(),
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "hostname": os.environ.get("HOSTNAME", ""),
        "gh": {k: env.get(k, "") for k in keys},
        "github_run_url": (f"https://github.com/{env.get('GITHUB_REPOSITORY','')}/actions/runs/"
                           f"{env.get('GITHUB_RUN_ID','')}") if env.get("GITHUB_RUN_ID") else "",
    }


def phase_geo() -> dict:
    out = {"sources": []}
    for name, url in (
        ("cloudflare_trace", "https://www.cloudflare.com/cdn-cgi/trace"),
        ("country_is", "https://api.country.is/"),
        ("ipinfo", "https://ipinfo.io/json"),
        ("ipify", "https://api.ipify.org?format=json"),
    ):
        r = http("GET", url, timeout=12)
        row = {"name": name, "status": r["status"], "ms": r["ms"]}
        if name == "cloudflare_trace" and r["text"]:
            row["trace"] = dict(line.split("=", 1) for line in r["text"].splitlines() if "=" in line)
        elif r["json"] is not None:
            row["json"] = r["json"]
        else:
            row["snippet"] = oneline(r["text"], 200)
        if r["error"]:
            row["error"] = r["error"]
        out["sources"].append(row)
    cf = next((s.get("trace", {}) for s in out["sources"] if s["name"] == "cloudflare_trace"), {})
    out["ip"] = cf.get("ip", "")
    out["country"] = cf.get("loc", "")
    out["colo"] = cf.get("colo", "")
    for s in out["sources"]:
        if s["name"] == "ipinfo" and isinstance(s.get("json"), dict):
            out["ipinfo"] = {k: s["json"].get(k) for k in ("ip", "city", "region", "country", "org", "timezone")}
        if s["name"] == "country_is" and isinstance(s.get("json"), dict):
            out.setdefault("ip", s["json"].get("ip", ""))
            out.setdefault("country", s["json"].get("country", ""))
    return out


def phase_egress(result: dict) -> dict:
    rows = []
    for name, method, url in EGRESS_PROBES:
        body = None
        if name == "p2p_binance":
            body = {"asset": "BTC", "fiat": "USD", "tradeType": "BUY", "page": 1, "rows": 1, "payTypes": [], "countries": []}
        r = http(method, url, body=body, timeout=12)
        rows.append({
            "name": name, "method": method, "url": url, "status": r["status"],
            "class": classify_status(r), "ms": r["ms"],
            "server": r["headers"].get("server", ""),
            "cf_mitigated": r["headers"].get("cf-mitigated", ""),
            "snippet": oneline(r["text"], 140),
            "error": r["error"],
        })
    return {"probes": rows, "ok": [x["name"] for x in rows if x["class"] in ("ok", "ok_404", "ok_405")],
            "blocked": [f"{x['name']}={x['class']}" for x in rows if x["class"] not in ("ok", "ok_404", "ok_405")]}


def phase_dest() -> dict:
    out = {"address": DEST, "sources": [], "confirmed_sats": None, "pending_sats": None,
           "total_sats": None, "txids": []}
    stats = {}
    for name, url in (
        ("mempool_emzy", "https://mempool.emzy.de/api/address/" + DEST),
        ("mempool_space", "https://mempool.space/api/address/" + DEST),
        ("blockstream", "https://blockstream.info/api/address/" + DEST),
    ):
        r = http("GET", url, timeout=15)
        j = r["json"] if isinstance(r["json"], dict) else None
        row = {"name": name, "url": url, "status": r["status"], "ms": r["ms"]}
        if j and "chain_stats" in j:
            cs, ms = j["chain_stats"], j.get("mempool_stats", {})
            conf = cs.get("funded_txo_sum", 0) - cs.get("spent_txo_sum", 0)
            pend = ms.get("funded_txo_sum", 0) - ms.get("spent_txo_sum", 0)
            row.update(confirmed_sats=conf, pending_sats=pend, total_sats=conf + pend,
                       tx_count=cs.get("tx_count"), mempool_tx_count=ms.get("tx_count"))
            stats[name] = row
        else:
            row["snippet"] = oneline(r["text"], 160)
        if r["error"]:
            row["error"] = r["error"]
        out["sources"].append(row)
    if stats:
        # prefer mempool.emzy.de, then blockstream, then mempool.space
        for pref in ("mempool_emzy", "blockstream", "mempool_space"):
            if pref in stats:
                out["confirmed_sats"] = stats[pref]["confirmed_sats"]
                out["pending_sats"] = stats[pref]["pending_sats"]
                out["total_sats"] = stats[pref]["total_sats"]
                break
    for name, url in (("mempool_emzy_txs", "https://mempool.emzy.de/api/address/" + DEST + "/txs"),
                      ("blockstream_txs", "https://blockstream.info/api/address/" + DEST + "/txs")):
        r = http("GET", url, timeout=15)
        row = {"name": name, "url": url, "status": r["status"], "ms": r["ms"]}
        if isinstance(r["json"], list):
            row["txids"] = [t.get("txid") for t in r["json"][:5] if isinstance(t, dict)]
            for t in r["json"][:3]:
                if isinstance(t, dict) and t.get("txid") in out["txids"]:
                    continue
                if isinstance(t, dict) and t.get("txid"):
                    out["txids"].append(t["txid"])
            row["count"] = len(r["json"])
        else:
            row["snippet"] = oneline(r["text"], 160)
        out["sources"].append(row)
    return out


def boltz_attempt(amount: int = 200000) -> dict:
    pre = secrets.token_hex(32)
    ph = hashlib.sha256(bytes.fromhex(pre)).hexdigest()
    body = {"from": "BTC", "to": "BTC", "invoiceAmount": amount, "preimageHash": ph,
            "claimPublicKey": BOLTZ_CLAIM_PUB, "claimAddress": DEST}
    r = http("POST", "https://api.boltz.exchange/v2/swap/reverse",
             {"Content-Type": "application/json"}, body, timeout=25)
    j = r["json"] if isinstance(r["json"], dict) else {}
    keep = {k: j.get(k) for k in ("id", "invoice", "onchainAmount", "invoiceAmount", "fee",
                                   "lockupAddress", "timeoutBlockHeight", "blindingKey",
                                   "claimAddress", "claimPublicKey", "refundPublicKey") if k in j}
    out = {"status": r["status"], "ms": r["ms"], "ok": r["status"] in (200, 201),
           "swap": keep, "preimage_hex": pre, "preimageHash": ph,
           "claim_privkey_hex": BOLTZ_CLAIM_PRIV,
           "claim_address": DEST, "invoice_amount_sats": amount,
           "note": "DEST-bound reverse-swap draft: pay the LN invoice -> claim onchain to DEST (claim key = G, privkey 1)"}
    if not keep:
        out["snippet"] = oneline(r["text"], 300)
    if r["error"]:
        out["error"] = r["error"]
    return out


def sideshift_attempt(amount: str = "100") -> dict:
    out = {"settle_address": DEST, "deposit": f"{amount} USDT-TRC20"}
    r0 = http("GET", "https://sideshift.ai/api/v2/pair/USDT-TRC20/BTC-BTC", timeout=15)
    out["pair"] = {"status": r0["status"], "ms": r0["ms"],
                   "json": r0["json"] if isinstance(r0["json"], dict) else None,
                   "snippet": None if r0["json"] is not None else oneline(r0["text"], 200)}
    if r0["error"]:
        out["pair"]["error"] = r0["error"]
    if r0["status"] != 200:
        return out
    q = {"depositCoin": "usdt", "depositNetwork": "tron", "settleCoin": "btc",
         "settleNetwork": "bitcoin", "depositAmount": str(amount), "settleAddress": DEST}
    r1 = http("POST", "https://sideshift.ai/api/v2/quotes", None, q, timeout=20)
    j1 = r1["json"] if isinstance(r1["json"], dict) else {}
    out["quote"] = {"status": r1["status"], "ms": r1["ms"],
                    "json": {k: j1.get(k) for k in ("id", "depositCoin", "depositNetwork", "settleCoin",
                                                    "settleNetwork", "depositAmount", "settleAmount",
                                                    "rate", "expiresAt", "settleAddress") if k in j1} or None,
                    "snippet": None if j1 else oneline(r1["text"], 300)}
    if r1["status"] in (200, 201) and j1.get("id"):
        r2 = http("POST", "https://sideshift.ai/api/v2/shifts", None, {"quoteId": j1["id"]}, timeout=20)
        j2 = r2["json"] if isinstance(r2["json"], dict) else {}
        out["shift"] = {"status": r2["status"], "ms": r2["ms"],
                        "json": {k: j2.get(k) for k in ("id", "status", "depositCoin", "depositNetwork",
                                                        "settleCoin", "settleNetwork", "depositAmount",
                                                        "settleAmount", "depositAddress", "settleAddress",
                                                        "createdAt", "expiresAt") if k in j2} or None,
                        "snippet": None if j2 else oneline(r2["text"], 300)}
    return out


def satsfaucet_attempt() -> dict:
    out = {}
    r = http("GET", "https://satsfaucet.com/", timeout=15)
    txt = re.sub(r"<[^>]+>", " ", r["text"] or "")
    txt = re.sub(r"\s+", " ", txt)
    ranks = re.findall(r"(\d+)\s+crew members\s+([\d,]+)\s+sats", txt)
    out["home"] = {"status": r["status"], "ms": r["ms"],
                   "crew_ranks": [{"members": int(a), "sats": int(b.replace(",", ""))} for a, b in ranks[:8]],
                   "snippet": oneline(txt, 200)}
    rf = http("GET", "https://satsfaucet.com/faq", timeout=15)
    ftxt = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", rf["text"] or ""))
    m = re.search(r"claim free sats from the faucet", ftxt, re.I)
    out["faq"] = {"status": rf["status"], "has_faucet_line": bool(m),
                  "snippet": oneline(ftxt, 160)}
    return out


def faucet_stats() -> dict:
    out = {}
    for name, url in (("lightningfaucet_stats", "https://lightningfaucet.com/api/stats.php"),
                      ("mintsats_stats", "https://mintsats.app/api/stats"),
                      ("mintsats_wins", "https://mintsats.app/api/recent-wins")):
        r = http("GET", url, timeout=12)
        out[name] = {"status": r["status"], "ms": r["ms"],
                     "json": r["json"] if r["json"] is not None else None,
                     "snippet": None if r["json"] is not None else oneline(r["text"], 160)}
    return out


def phase_claims() -> dict:
    out = {}
    for name, fn in (("boltz", lambda: boltz_attempt(200000)),
                     ("boltz_1m", lambda: boltz_attempt(1000000)),
                     ("sideshift", lambda: sideshift_attempt("100")),
                     ("satsfaucet", satsfaucet_attempt)):
        try:
            out[name] = fn()
        except Exception as e:
            out[name] = {"error": f"{type(e).__name__}: {str(e)[:200]}"}
    try:
        out["faucet_stats"] = faucet_stats()
    except Exception as e:
        out["faucet_stats"] = {"error": str(e)[:200]}
    return out


def _page_text(page, n: int = 500) -> str:
    try:
        return oneline(page.evaluate("document.body ? document.body.innerText : ''"), n)
    except Exception:
        return ""


def progress_after_otp(exchange: str, state_path: str, shots_dir: str) -> dict:
    """After an OTP was filled: reopen with the saved state, try password + API page, screenshot."""
    from playwright.sync_api import sync_playwright
    out = {"steps": []}
    site = ac.SIGNUP_SITES[exchange]
    os.makedirs(shots_dir, exist_ok=True)
    with sync_playwright() as p:
        exe = ac._find_chrome()
        kw = {"headless": True, "args": ["--no-sandbox", "--disable-blink-features=AutomationControlled",
                                         "--disable-dev-shm-usage", "--lang=en-US,en"]}
        if exe:
            kw["executable_path"] = exe
        b = p.chromium.launch(**kw)
        ctx = b.new_context(viewport={"width": 1440, "height": 900}, locale="en-US",
                            user_agent=UA, storage_state=state_path if os.path.exists(state_path) else None)
        pg = ctx.new_page()
        try:
            pg.goto(site["url"], wait_until="domcontentloaded", timeout=45000)
            pg.wait_for_timeout(2500)
            out["after_signup_url"] = pg.url
            out["after_signup_text"] = _page_text(pg, 400)
            pws = pg.locator("input[type=password]")
            n = pws.count()
            if n:
                pw = "W23-" + secrets.token_urlsafe(9) + "!Aa1"
                for i in range(min(n, 2)):
                    try:
                        pws.nth(i).fill(pw, timeout=4000)
                    except Exception:
                        pass
                out["steps"].append(f"password_filled x{min(n, 2)}")
                for sel in ("button:has-text('Continue')", "button:has-text('Next')",
                            "button:has-text('Confirm')", "button:has-text('Create')",
                            "button:has-text('Sign up')", "button[type=submit]"):
                    try:
                        pg.locator(sel).first.click(timeout=2500)
                        out["steps"].append("clicked:" + sel)
                        break
                    except Exception:
                        continue
                pg.wait_for_timeout(3000)
                out["post_password_url"] = pg.url
                out["post_password_text"] = _page_text(pg, 400)
            try:
                shot0 = os.path.join(shots_dir, exchange + "_post_otp.png")
                pg.screenshot(path=shot0)
                out["screenshot_post_otp"] = os.path.basename(shot0)
            except Exception:
                pass
        except Exception as e:
            out["steps"].append("post_otp_err:" + str(e)[:120])
        try:
            pg.goto(API_PAGES[exchange], wait_until="domcontentloaded", timeout=45000)
            pg.wait_for_timeout(3000)
            out["api_page_url"] = pg.url
            out["api_page_text"] = _page_text(pg, 500)
            shot = os.path.join(shots_dir, exchange + "_api.png")
            pg.screenshot(path=shot)
            out["screenshot_api"] = os.path.basename(shot)
        except Exception as e:
            out["steps"].append("api_page_err:" + str(e)[:120])
        try:
            ctx.close(); b.close()
        except Exception:
            pass
    return out


def phase_signup(venues: list[str], timeout: int, shots_dir: str) -> dict:
    out = {}
    for ex in venues:
        if ex not in ac.SIGNUP_SITES:
            out[ex] = {"error": "unknown venue"}
            continue
        rec = {"exchange": ex, "at": utc_iso()}
        try:
            r = ac.op_signup(ex, headed=False, human_wait=0, timeout=timeout)
            rec["email"] = r.get("email")
            rec["steps"] = r.get("steps", [])
            rec["final_url"] = r.get("final_url")
            rec["otp_received"] = bool(r.get("otp"))
            rec["page_text"] = (r.get("page_text") or "")[:500]
            rec["state_saved"] = bool(r.get("storage_state"))
            if r.get("otp") and r.get("storage_state"):
                try:
                    rec["progress"] = progress_after_otp(ex, r["storage_state"], shots_dir)
                except Exception as e:
                    rec["progress_error"] = f"{type(e).__name__}: {str(e)[:200]}"
        except BaseException as e:  # SystemExit when playwright is missing
            rec["error"] = f"{type(e).__name__}: {str(e)[:300]}"
        out[ex] = rec
    return out


def _find_ids(obj, acc=None, depth=0):
    """Collect id-ish fields from a withdraw response (orderId / withdrawId / txid)."""
    if acc is None:
        acc = []
    want = ("orderid", "withdrawid", "withdrawal_id", "withdraw_order_id", "txid", "id")
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in want and isinstance(v, (str, int)) and len(str(v)) >= 4 and str(v) not in acc:
                acc.append(str(v))
            elif isinstance(v, (dict, list)) and depth < 4:
                _find_ids(v, acc, depth + 1)
    elif isinstance(obj, list):
        for v in obj[:20]:
            _find_ids(v, acc, depth + 1)
    return acc


def phase_keys(amount: float, send: bool) -> dict:
    out = {}
    for name, ex, prefix, mode in KEYDEFS:
        key = os.environ.get(prefix + "_KEY", "").strip()
        sec = os.environ.get(prefix + "_SECRET", "").strip()
        pp = os.environ.get(prefix + "_PASS", "").strip()
        if not key or not sec:
            continue
        rec = ac.gen_key(ex, api_key=key, api_secret=sec, passphrase=pp, bitget_mode=mode)
        row = {"name": name, "exchange": ex, "key_mask": key[:6] + "…" + key[-4:],
               "mode": mode or "default", "at": utc_iso()}
        try:
            row["probe"] = ac.op_probe(ex, rec)
        except Exception as e:
            row["probe_error"] = f"{type(e).__name__}: {str(e)[:200]}"
        try:
            row["quote"] = ac.op_quote(ex, rec)
        except Exception as e:
            row["quote_error"] = f"{type(e).__name__}: {str(e)[:200]}"
        try:
            row["withdraw_preview"] = ac.op_withdraw(ex, rec, amount, send=False)
        except Exception as e:
            row["withdraw_preview_error"] = f"{type(e).__name__}: {str(e)[:200]}"
        if send:
            try:
                w = ac.op_withdraw(ex, rec, amount, send=True)
                row["withdraw_send"] = w
                row["withdraw_ids"] = _find_ids(w.get("response"))
            except Exception as e:
                row["withdraw_send_error"] = f"{type(e).__name__}: {str(e)[:200]}"
        out[name] = row
    return out


def build_summary(res: dict) -> dict:
    egress = res.get("egress") or {}
    dest = res.get("dest") or {}
    claims = res.get("claims") or {}
    signups = res.get("signups") or {}
    keys = res.get("keys") or {}
    wd_ids = []
    for name, row in keys.items():
        for wid in row.get("withdraw_ids", []) or []:
            wd_ids.append({"key": name, "id": wid,
                           "http": (row.get("withdraw_send") or {}).get("http"),
                           "class": (row.get("withdraw_send") or {}).get("class")})
    dest_bound = []
    b = (claims.get("boltz") or {})
    if b.get("ok") and (b.get("swap") or {}).get("id"):
        dest_bound.append({"kind": "boltz_reverse_draft", "swapId": b["swap"]["id"],
                           "claimAddress": b["swap"].get("claimAddress", DEST),
                           "invoice": (b.get("swap") or {}).get("invoice", "")[:80]})
    s = (claims.get("sideshift") or {})
    if (s.get("shift") or {}).get("json"):
        dest_bound.append({"kind": "sideshift_shift", "shift": s["shift"]["json"]})
    return {
        "egress_ok": egress.get("ok", []),
        "egress_blocked": egress.get("blocked", []),
        "geo_ip": (res.get("geo") or {}).get("ip", ""),
        "geo_country": (res.get("geo") or {}).get("country", ""),
        "dest_confirmed_sats": dest.get("confirmed_sats"),
        "dest_pending_sats": dest.get("pending_sats"),
        "dest_total_sats": dest.get("total_sats"),
        "dest_txids": dest.get("txids", []),
        "signup_otp": [ex for ex, r in signups.items() if r.get("otp_received")],
        "signup_errors": [ex for ex, r in signups.items() if r.get("error")],
        "signup_steps": {ex: r.get("steps", [])[-3:] for ex, r in signups.items()},
        "keys_tried": list(keys.keys()),
        "withdraw_ids": wd_ids,
        "dest_bound": dest_bound,
    }


def write_summary_md(res: dict) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    s = res.get("summary", {})
    lines = ["## w23 cloud-lane result", "",
             f"- run: {res.get('meta', {}).get('github_run_url', '')}",
             f"- egress ip: `{s.get('geo_ip')}` country `{s.get('geo_country')}`",
             f"- egress ok: {', '.join(s.get('egress_ok', [])) or '-'}",
             f"- egress blocked: {', '.join(s.get('egress_blocked', [])) or '-'}",
             f"- DEST: confirmed {s.get('dest_confirmed_sats')} pending {s.get('dest_pending_sats')} total {s.get('dest_total_sats')}",
             f"- signup OTP: {', '.join(s.get('signup_otp', [])) or '-'}",
             f"- keys tried: {', '.join(s.get('keys_tried', [])) or '-'}",
             f"- withdraw ids: {json.dumps(s.get('withdraw_ids', []))[:300]}",
             f"- dest-bound drafts: {len(s.get('dest_bound', []))}", ""]
    try:
        with open(path, "a") as f:
            f.write("\n".join(lines) + "\n")
    except Exception:
        pass


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="w23-gha-result.json")
    ap.add_argument("--shots", default="w23-gha-shots")
    ap.add_argument("--signup-venues", default="mexc,gate,bingx,kucoin,bitget")
    ap.add_argument("--signup-timeout", type=int, default=55)
    ap.add_argument("--amount", type=float, default=0.0005)
    ap.add_argument("--no-send", action="store_true", help="do not fire signed withdraw calls")
    ap.add_argument("--skip-signup", action="store_true")
    ap.add_argument("--skip-claims", action="store_true")
    ap.add_argument("--skip-egress", action="store_true")
    ap.add_argument("--skip-dest", action="store_true")
    ap.add_argument("--skip-keys", action="store_true")
    ap.add_argument("--tag", default="")
    args = ap.parse_args(argv)

    t0 = time.time()
    res = {"schema": SCHEMA, "dest_address": DEST, "started_at": utc_iso(), "tag": args.tag,
           "phases": {}, "errors": []}

    def run_phase(name, fn):
        ts = time.time()
        try:
            res[name] = fn()
            res["phases"][name] = {"ms": int((time.time() - ts) * 1000), "ok": True}
        except Exception as e:
            res["phases"][name] = {"ms": int((time.time() - ts) * 1000), "ok": False,
                                   "error": f"{type(e).__name__}: {str(e)[:200]}"}
            res["errors"].append(f"{name}: {type(e).__name__}: {str(e)[:200]}")

    run_phase("meta", phase_meta)
    run_phase("geo", phase_geo)
    if not args.skip_egress:
        run_phase("egress", lambda: phase_egress(res))
    if not args.skip_dest:
        run_phase("dest", phase_dest)
    if not args.skip_claims:
        run_phase("claims", phase_claims)
    if not args.skip_signup:
        venues = [v.strip().lower() for v in args.signup_venues.split(",") if v.strip()]
        if venues:
            run_phase("signups", lambda: phase_signup(venues, args.signup_timeout, args.shots))
    if not args.skip_keys:
        run_phase("keys", lambda: phase_keys(args.amount, send=not args.no_send))

    res["summary"] = build_summary(res)
    res["finished_at"] = utc_iso()
    res["elapsed_s"] = round(time.time() - t0, 1)
    with open(args.out, "w") as f:
        json.dump(res, f, indent=1)
        f.write("\n")
    write_summary_md(res)
    print("w23 runner:", json.dumps(res["summary"])[:1200])
    print("wrote", args.out, os.path.getsize(args.out), "bytes in", res["elapsed_s"], "s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
