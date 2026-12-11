#!/usr/bin/env python3
"""LMS wallet v4 on Cardano preprod: the LMS path plus the canary-gated Ed25519 path.

cardano-lms-wallet's wallet_v4 (case-on-Bool build), applied to a seed UTxO, the BIKES quantum canary v2's
token policy (742cfbac..., the real canary, unclaimed) and an owner key hash (this directory's funding key).
Standard library only; pdata.py (cardano-falcon-wallet) and lmsw.py (cardano-lms-wallet) sit next to it.

  lms4run.py setup                 mint the wallet token, index UTxO (LMS key 0, index 0), reference script,
                                   100 tADA deposit
  lms4run.py classic               spend the deposit on the Ed25519 path: owner signs, canary as reference input
  lms4run.py refusals              the Ed25519 path without the canary and without the owner: both must fail
                                   in the node's evaluator (nothing submitted)
  lms4run.py lms                   spend the index UTxO and the wallet's change on the LMS path (one leaf)

Every transaction is evaluated by the node before it is signed. The LMS leaf is recorded in state.json
before it signs and is never used again.
"""
import hashlib, json, os, re, base64, secrets, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pdata import Constr, Map, encode, decode
import lmsw

os.environ.setdefault("CARDANO_NODE_SOCKET_PATH", os.path.expanduser("~/preprod/node.socket"))
MAGIC = ["--testnet-magic", "1"]
FUND = os.path.expanduser("~/preprod/pqv/payment")
FUND_ADDR = open(FUND + ".addr").read().strip()
SCRIPT = os.path.join(HERE, "wallet.plutus")
STATE = os.path.join(HERE, "state.json")
W = lambda n: os.path.join(HERE, "work", n)
DOMAIN = b"BIKES/lms-wallet/v4"
SEED_UTXO = "5f459b4e15e13ef8d2b16f335aa4d62309f71d106cf09cf35ff6606c3dfe0770#0"
FUND_UTXO = "4f668a7014c51b3d6de064677a5d917cd589beda928649253791f3e425523655#6"
COLLATERAL = "4384f0964c10f27198df220b88ebe0cec34f0d17a5ce65c3babc600c823bbf43#0"
CANARY = "1b057c2797508ae6794f9b7b1924f09b79d0c96694f4cabbc09ef185bacfb46c#0"
OWNER = "d2c23449bd554abfdbac85147a8538894c18b19ca2bbbeb2c5ccda9a"
LMS_EX, DEFER_EX = (700_000_000, 1_250_000), (40_000_000, 110_000)

def run(args, ok=(0,)):
    r = subprocess.run(args, capture_output=True, text=True)
    if r.returncode not in ok: raise SystemExit(f"{' '.join(args[:4])}...\n{r.stdout[-3000:]}\n{r.stderr[-3000:]}")
    return r
def cli(*a, ok=(0,)): return run(["cardano-cli", "conway", *a], ok)
def load(): return json.load(open(STATE)) if os.path.exists(STATE) else {}
def save(s): json.dump(s, open(STATE, "w"), indent=1)
def cbor_file(name, d): f = W(name); open(f, "wb").write(encode(d)); return f
def txid(tx): return json.loads(cli("transaction", "txid", "--tx-file", tx).stdout)["txhash"]
def tip(): return json.loads(cli("query", "tip", *MAGIC).stdout)["slot"]

def info():
    h = run(["cardano-cli", "hash", "script", "--script-file", SCRIPT]).stdout.strip()
    addr = W("wallet.addr")
    cli("address", "build", "--payment-script-file", SCRIPT, "--stake-script-file", SCRIPT, *MAGIC, "--out-file", addr)
    return h, open(addr).read().strip()

def master():
    f = os.path.join(HERE, "keys", "lms4.seed")
    if not os.path.exists(f):
        os.makedirs(os.path.dirname(f), exist_ok=True)
        fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600); os.write(fd, secrets.token_bytes(32)); os.close(fd)
    return open(f, "rb").read()

def lms_key(n=0):
    I, seed = lmsw.derive(master(), n); T = lmsw.build_tree(I, seed)
    return I, seed, T, lmsw.public_key(I, T[1])

def sign_submit(raw, name, keys=(FUND + ".skey",)):
    signed = W(name + ".signed")
    cli("transaction", "sign", "--tx-file", raw, *sum((["--signing-key-file", k] for k in keys), []), *MAGIC, "--out-file", signed)
    cli("transaction", "submit", "--tx-file", signed, *MAGIC)
    t = txid(signed); print(name, t); return t

def cost(raw):
    """The node's evaluator on a built transaction: (code, stdout, stderr)."""
    r = run(["cardano-cli", "conway", "transaction", "calculate-plutus-script-cost", "online", *MAGIC, "--tx-file", raw],
            ok=(0, 1))
    return r.returncode, r.stdout, r.stderr

# ---- setup ------------------------------------------------------------------------------------
def setup():
    s = load(); assert "setup" not in s, "already set up"
    h, addr = info()
    pk = lms_key(0)[3]
    datum = cbor_file("state0.cbor", Constr(0, [pk, 0]))
    mint_red = cbor_file("mint.cbor", Constr(0, []))
    raw = W("setup.raw")
    cli("transaction", "build", *MAGIC, "--tx-in", SEED_UTXO, "--tx-in", FUND_UTXO,
        "--tx-out", f"{FUND_ADDR}+20000000", "--tx-out-reference-script-file", SCRIPT,
        "--tx-out", f"{addr}+2000000+1 {h}", "--tx-out-inline-datum-cbor-file", datum,
        "--tx-out", f"{addr}+100000000",
        "--mint", f"1 {h}", "--mint-script-file", SCRIPT, "--mint-redeemer-cbor-file", mint_red,
        "--tx-in-collateral", COLLATERAL, "--change-address", FUND_ADDR, "--out-file", raw)
    code, out, err = cost(raw); assert code == 0, err[-2000:]
    t = sign_submit(raw, "setup")
    save(dict(script=h, address=addr, key0=pk.hex(), ref=f"{t}#0", index=[f"{t}#1", 0], deposit=f"{t}#2",
              setup=dict(txid=t, costs=json.loads(out)), leaves={}))

# ---- the Ed25519 path -------------------------------------------------------------------------
def classic_tx(name, with_canary=True, with_owner=True):
    s = load()
    red = cbor_file("classic.cbor", Constr(2, []))
    raw = W(name + ".raw")
    args = ["transaction", "build", *MAGIC, "--tx-in", s["deposit"], "--spending-tx-in-reference", s["ref"],
            "--spending-plutus-script-v3", "--spending-reference-tx-in-redeemer-cbor-file", red,
            "--tx-out", f"{FUND_ADDR}+10000000", "--tx-in-collateral", COLLATERAL,
            "--change-address", s["address"], "--invalid-hereafter", str(tip() + 7200), "--out-file", raw]
    if with_canary: args += ["--read-only-tx-in-reference", CANARY]
    if with_owner: args += ["--required-signer-hash", OWNER]
    r = run(["cardano-cli", "conway", *args], ok=(0, 1))
    return r, raw

def classic():
    s = load(); assert "classic" not in s
    r, raw = classic_tx("classic"); assert r.returncode == 0, r.stderr[-2000:]
    code, out, err = cost(raw); assert code == 0, err[-2000:]
    t = sign_submit(raw, "classic")
    s["classic"] = dict(txid=t, costs=json.loads(out), size=len(json.load(open(raw))["cborHex"]) // 2)
    s["change"] = f"{t}#1"; save(s)

def refusals():
    s = load(); res = {}
    for name, kw in [("no-canary", dict(with_canary=False)), ("no-owner", dict(with_owner=False))]:
        r, _ = classic_tx("refuse-" + name, **kw)
        res[name] = dict(refused=r.returncode != 0, error=re.sub(r"\s+", " ", r.stderr)[-400:])
        print(name, "refused" if r.returncode else "ACCEPTED (unexpected)")
    s["refusals"] = res; save(s)

# ---- the LMS path -----------------------------------------------------------------------------
SIGNED = [2, 3, 4, 5, 6, 7, 12, 13, 15]
def intent_v4(tx_info):
    f = tx_info.fields
    return hashlib.blake2b(DOMAIN + encode([[i.fields[0] for i in f[0]]] + [f[k] for k in SIGNED]), digest_size=32).digest()

def contexts(err):
    out = []
    for m in re.finditer(r"[A-Za-z0-9+/=]{200,}", err):
        try: d = decode(base64.b64decode(m.group(0)))
        except Exception: continue
        if isinstance(d, list) and d and isinstance(d[-1], Constr): d = d[-1]
        if isinstance(d, Constr) and d.tag == 0 and len(d.fields) == 3: out.append(d)
    return out

def lms():
    s = load(); assert "lms" not in s and "change" in s
    h, addr = s["script"], s["address"]
    idx_in, idx = s["index"]
    change_in = s["change"]
    change_val = int(json.loads(cli("query", "utxo", *MAGIC, "--tx-in", change_in, "--output-json").stdout)[change_in]["value"]["lovelace"])
    key = lms_key(0)
    ledger = sorted([idx_in, change_in], key=lambda r: (r.split("#")[0], int(r.split("#")[1])))
    datum = cbor_file("state1.cbor", Constr(0, [key[3], idx + 1]))
    defer = cbor_file("defer.cbor", Constr(1, []))
    validity = tip() + 7200
    def build(red, fee, out):
        args = ["transaction", "build-raw"]
        for r in ledger:
            rf, ex = (red, LMS_EX) if r == ledger[0] else (defer, DEFER_EX)
            args += ["--tx-in", r, "--spending-tx-in-reference", s["ref"], "--spending-plutus-script-v3",
                     "--spending-reference-tx-in-redeemer-cbor-file", rf,
                     "--spending-reference-tx-in-execution-units", f"({ex[0]},{ex[1]})"]
        args += ["--tx-out", f"{addr}+2000000+1 {h}", "--tx-out-inline-datum-cbor-file", datum,
                 "--tx-out", f"{FUND_ADDR}+10000000", "--tx-out", f"{addr}+{2_000_000 + change_val - 2_000_000 - 10_000_000 - fee}",
                 "--tx-in-collateral", COLLATERAL, "--tx-total-collateral", "4000000",
                 "--tx-out-return-collateral", f"{FUND_ADDR}+1000000",
                 "--invalid-hereafter", str(validity), "--fee", str(fee), "--protocol-params-file", W("pp.json"), "--out-file", out]
        cli(*args)
    cli("query", "protocol-parameters", *MAGIC, "--out-file", W("pp.json"))
    ph = cbor_file("placeholder.cbor", Constr(0, [bytes(2512)]))
    build(ph, 2_000_000, W("lms.draft"))
    ref_size = len(bytes.fromhex(json.load(open(SCRIPT))["cborHex"]))
    fee = json.loads(cli("transaction", "calculate-min-fee", "--tx-body-file", W("lms.draft"), "--protocol-params-file",
                         W("pp.json"), "--witness-count", "1", "--reference-script-size", str(ref_size)).stdout)["fee"]
    fee += 2000
    build(ph, fee, W("lms.draft"))
    code, out, err = cost(W("lms.draft")); assert code != 0, "the placeholder passed"
    ctxs = contexts(err)
    msg = intent_v4(ctxs[0].fields[0])
    # Record the leaf before it signs.
    q = max([int(k) for k in s["leaves"]] + [-1]) + 1
    s["leaves"][str(q)] = msg.hex(); save(s)
    sig = lmsw.lms_sign(key[0], key[1], key[2], q, msg)
    assert lmsw.lms_verify(key[3], msg, sig) == q
    red = cbor_file("sig.cbor", Constr(0, [sig]))
    build(red, fee, W("lms.raw"))
    code, out, err = cost(W("lms.raw")); assert code == 0, err[-2000:]
    t = sign_submit(W("lms.raw"), "lms")
    s["lms"] = dict(txid=t, leaf=q, fee=fee, costs=json.loads(out), size=len(json.load(open(W("lms.raw")))["cborHex"]) // 2,
                    first_input=ledger[0])
    s["index"] = [f"{t}#0", idx + 1]; save(s)

if __name__ == "__main__":
    os.makedirs(W(""), exist_ok=True)
    {"setup": setup, "classic": classic, "refusals": refusals, "lms": lms}.get(sys.argv[1] if len(sys.argv) > 1 else "", lambda: print(__doc__))()
