#!/usr/bin/env python3
"""SLH-DSA wallet v4 on Cardano preprod: the SLH-DSA path plus the canary-gated Ed25519 path.

cardano-slh-dsa-wallet's slh_dsa_wallet_v4, applied to the wallet's SLH-DSA key, the BIKES quantum canary v2's
token policy (742cfbac..., the real canary, unclaimed) and an owner key hash (the funding key in ~/preprod/pqv).
Standard library only; pdata.py (cardano-falcon-wallet) next to it, and the repo's signer built as a static binary
(slh-signer, key = a secret label in keys/slh4.label).

  slh4run.py pk           print the wallet's SLH-DSA public key (make the label first if missing)
  slh4run.py setup        100 tADA from the funding key to the wallet (no script runs)
  slh4run.py classic      pay 10 tADA on the Ed25519 path: owner signs, canary as reference input
  slh4run.py refusals     the Ed25519 path without the canary, and without the owner, on the remaining UTxO;
                          both must fail in the node's evaluator; a control with both must build (nothing submitted)
  slh4run.py slh          pay 10 tADA on the SLH-DSA path from the remaining UTxO

Every transaction is evaluated by the node before it is signed.
"""
import hashlib, json, os, re, base64, secrets, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pdata import Constr, encode, decode

os.environ.setdefault("CARDANO_NODE_SOCKET_PATH", os.path.expanduser("~/preprod/node.socket"))
MAGIC = ["--testnet-magic", "1"]
FUND = os.path.expanduser("~/preprod/pqv/payment")
FUND_ADDR = open(FUND + ".addr").read().strip()
SCRIPT = os.path.join(HERE, "slh_wallet.plutus")
STATE = os.path.join(HERE, "slh-state.json")
SIGNER = os.path.join(HERE, "slh-signer")
LABEL = os.path.join(HERE, "keys", "slh4.label")
W = lambda n: os.path.join(HERE, "work", n)
DOMAIN = b"BIKES/slh-dsa-wallet/v4"
COLLATERAL = "4384f0964c10f27198df220b88ebe0cec34f0d17a5ce65c3babc600c823bbf43#0"
CANARY = "1b057c2797508ae6794f9b7b1924f09b79d0c96694f4cabbc09ef185bacfb46c#0"
OWNER = "d2c23449bd554abfdbac85147a8538894c18b19ca2bbbeb2c5ccda9a"
SLH_EX = (2_200_000_000, 2_900_000)

def run(args, ok=(0,), input=None):
    r = subprocess.run(args, capture_output=True, text=True, input=input)
    if r.returncode not in ok: raise SystemExit(f"{' '.join(args[:4])}...\n{r.stdout[-3000:]}\n{r.stderr[-3000:]}")
    return r
def cli(*a, ok=(0,)): return run(["cardano-cli", "conway", *a], ok)
def load(): return json.load(open(STATE)) if os.path.exists(STATE) else {}
def save(s): json.dump(s, open(STATE, "w"), indent=1)
def cbor_file(name, d): f = W(name); open(f, "wb").write(encode(d)); return f
def txid(tx): return json.loads(cli("transaction", "txid", "--tx-file", tx).stdout)["txhash"]
def tip(): return json.loads(cli("query", "tip", *MAGIC).stdout)["slot"]
def size(tx): return len(json.load(open(tx))["cborHex"]) // 2

def label():
    if not os.path.exists(LABEL):
        os.makedirs(os.path.dirname(LABEL), exist_ok=True)
        fd = os.open(LABEL, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600); os.write(fd, secrets.token_hex(32).encode()); os.close(fd)
    return open(LABEL).read().strip()

def slh_sign(msg):
    out = run([SIGNER, "sign", label()], input=msg.hex() + "\n").stdout.split()
    return bytes.fromhex(out[0]), bytes.fromhex(out[1])

def info():
    h = run(["cardano-cli", "hash", "script", "--script-file", SCRIPT]).stdout.strip()
    addr = W("slh-wallet.addr")
    cli("address", "build", "--payment-script-file", SCRIPT, "--stake-script-file", SCRIPT, *MAGIC, "--out-file", addr)
    return h, open(addr).read().strip()

def fund_utxo(min_lovelace):
    u = json.loads(cli("query", "utxo", *MAGIC, "--address", FUND_ADDR, "--output-json").stdout)
    plain = [(k, v["value"]["lovelace"]) for k, v in u.items()
             if len(v["value"]) == 1 and not v.get("referenceScript") and k != COLLATERAL]
    k, val = max(plain, key=lambda kv: kv[1]); assert val >= min_lovelace; return k

def sign_submit(raw, name):
    signed = W(name + ".signed")
    cli("transaction", "sign", "--tx-file", raw, "--signing-key-file", FUND + ".skey", *MAGIC, "--out-file", signed)
    cli("transaction", "submit", "--tx-file", signed, *MAGIC)
    t = txid(signed); print(name, t); return t

def cost(raw):
    r = run(["cardano-cli", "conway", "transaction", "calculate-plutus-script-cost", "online", *MAGIC, "--tx-file", raw], ok=(0, 1))
    return r.returncode, r.stdout, r.stderr

def setup():
    s = load(); assert "setup" not in s
    h, addr = info()
    raw = W("slh-setup.raw")
    cli("transaction", "build", *MAGIC, "--tx-in", fund_utxo(200_000_000),
        "--tx-out", f"{FUND_ADDR}+25000000", "--tx-out-reference-script-file", SCRIPT,
        "--tx-out", f"{addr}+100000000", "--change-address", FUND_ADDR, "--out-file", raw)
    t = sign_submit(raw, "slh-setup")
    save(dict(script=h, address=addr, pk=slh_sign(b"")[0].hex(), ref=f"{t}#0", deposit=f"{t}#1", setup=dict(txid=t)))

def classic_tx(name, utxo, with_canary=True, with_owner=True):
    s = load()
    red = cbor_file("slh-classic.cbor", Constr(0, []))
    raw = W(name + ".raw")
    args = ["transaction", "build", *MAGIC, "--tx-in", utxo, "--spending-tx-in-reference", s["ref"],
            "--spending-plutus-script-v3", "--spending-reference-tx-in-redeemer-cbor-file", red,
            "--tx-out", f"{FUND_ADDR}+10000000", "--tx-in-collateral", COLLATERAL,
            "--change-address", s["address"], "--invalid-hereafter", str(tip() + 7200), "--out-file", raw]
    if with_canary: args += ["--read-only-tx-in-reference", CANARY]
    if with_owner: args += ["--required-signer-hash", OWNER]
    return run(["cardano-cli", "conway", *args], ok=(0, 1)), raw

def classic():
    s = load(); assert "classic" not in s
    r, raw = classic_tx("slh-classic", s["deposit"]); assert r.returncode == 0, r.stderr[-2000:]
    code, out, err = cost(raw); assert code == 0, err[-2000:]
    t = sign_submit(raw, "slh-classic")
    s["classic"] = dict(txid=t, costs=json.loads(out), size=size(raw)); s["change"] = f"{t}#1"; save(s)

def refusals():
    s = load(); res = {}
    for n, kw in [("control-both", {}), ("no-canary", dict(with_canary=False)), ("no-owner", dict(with_owner=False))]:
        r, _ = classic_tx("slh-refuse-" + n, s["change"], **kw)
        e = re.sub(r"\s+", " ", r.stderr); i = e.find("CallStack")
        res[n] = dict(built=r.returncode == 0, error=e[:i if i > 0 else 600][:600])
        print(n, "built" if r.returncode == 0 else "refused", res[n]["error"][:160])
    s["refusals"] = res; s["refusals_input"] = s["change"]; save(s)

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

def slh():
    s = load(); assert "slh" not in s and "change" in s
    addr, utxo = s["address"], s["change"]
    val = int(json.loads(cli("query", "utxo", *MAGIC, "--tx-in", utxo, "--output-json").stdout)[utxo]["value"]["lovelace"])
    validity = tip() + 7200
    cli("query", "protocol-parameters", *MAGIC, "--out-file", W("pp.json"))
    def build(red, fee, out):
        cli("transaction", "build-raw", "--tx-in", utxo, "--spending-tx-in-reference", s["ref"], "--spending-plutus-script-v3",
            "--spending-reference-tx-in-redeemer-cbor-file", red,
            "--spending-reference-tx-in-execution-units", f"({SLH_EX[0]},{SLH_EX[1]})",
            "--tx-out", f"{FUND_ADDR}+10000000", "--tx-out", f"{addr}+{val - 10_000_000 - fee}",
            "--tx-in-collateral", COLLATERAL, "--tx-total-collateral", "4000000", "--tx-out-return-collateral", f"{FUND_ADDR}+1000000",
            "--invalid-hereafter", str(validity), "--fee", str(fee), "--protocol-params-file", W("pp.json"), "--out-file", out)
    ph = cbor_file("slh-placeholder.cbor", bytes(7856))
    build(ph, 2_000_000, W("slh.draft"))
    ref_size = len(bytes.fromhex(json.load(open(SCRIPT))["cborHex"]))
    fee = json.loads(cli("transaction", "calculate-min-fee", "--tx-body-file", W("slh.draft"), "--protocol-params-file",
                         W("pp.json"), "--witness-count", "1", "--reference-script-size", str(ref_size)).stdout)["fee"] + 2000
    build(ph, fee, W("slh.draft"))
    code, out, err = cost(W("slh.draft")); assert code != 0, "the placeholder passed"
    msg = intent_v4(contexts(err)[0].fields[0])
    pk, sig = slh_sign(msg); assert pk.hex() == s["pk"]
    red = cbor_file("slh-sig.cbor", sig)
    build(red, fee, W("slh.raw"))
    code, out, err = cost(W("slh.raw")); assert code == 0, err[-2000:]
    t = sign_submit(W("slh.raw"), "slh-pay")
    s["slh"] = dict(txid=t, fee=fee, intent=msg.hex(), costs=json.loads(out), size=size(W("slh.raw"))); save(s)

if __name__ == "__main__":
    os.makedirs(W(""), exist_ok=True)
    cmds = {"pk": lambda: print(slh_sign(b"")[0].hex()), "setup": setup, "classic": classic, "refusals": refusals, "slh": slh}
    cmds.get(sys.argv[1] if len(sys.argv) > 1 else "", lambda: print(__doc__))()
