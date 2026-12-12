#!/usr/bin/env python3
"""Dual post-quantum wallet on Cardano preprod: every spend carries a Falcon-512 and an SLH-DSA signature.

cardano-dual-pq-wallet's dual_pq_wallet, applied to the wallet's packed Falcon-512 key (ETHFALCON variant) and
its SLH-DSA-SHA2-128s key. Beside it: pdata.py (cardano-falcon-wallet). Falcon signing uses the falw bundle in
~/preprod/falw (ETHFALCON's Python reference, polyntt, numpy and pycryptodome, and cardano-falcon-wallet's
tests/falcon_model.py); SLH-DSA signing uses cardano-slh-dsa-wallet's signer/ as a static binary (slh-signer, key =
a secret label). Keys: keys/dual-fal.json and keys/dual-slh.label (mode 600); public keys in keys/dual.pub.json.

  dualrun.py keygen    make both keys (never overwrites) and print the public keys
  dualrun.py setup     reference script to the funding address, 100 tADA to the wallet (no script runs)
  dualrun.py pay       pay 10 tADA, change back to the wallet: both signatures
  dualrun.py refusals  over the change UTxO, a payment with a tampered Falcon signature and one with a tampered
                       SLH-DSA signature: both must fail in the node's evaluator (nothing submitted)
  dualrun.py sweep     everything from the change UTxO back to the funding address: both signatures (address reuse)

Every transaction is evaluated by the node before it is signed.
"""
import base64, hashlib, json, os, re, secrets, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pdata import Constr, encode, decode

os.environ.setdefault("CARDANO_NODE_SOCKET_PATH", os.path.expanduser("~/preprod/node.socket"))
MAGIC = ["--testnet-magic", "1"]
FUND = os.path.expanduser("~/preprod/pqv/payment")
FUND_ADDR = open(FUND + ".addr").read().strip()
SCRIPT = os.path.join(HERE, "dual_wallet.plutus")
STATE = os.path.join(HERE, "dual-state.json")
FALW = os.path.expanduser("~/preprod/falw")
SIGNER = os.path.join(HERE, "slh-signer")
FKEY = os.path.join(HERE, "keys", "dual-fal.json")
LABEL = os.path.join(HERE, "keys", "dual-slh.label")
PUB = os.path.join(HERE, "keys", "dual.pub.json")
W = lambda n: os.path.join(HERE, "work", n)
DOMAIN = b"BIKES/dual-pq-wallet/v1"
COLLATERAL = "4384f0964c10f27198df220b88ebe0cec34f0d17a5ce65c3babc600c823bbf43#0"
EX = (6_300_000_000, 8_700_000)
FSIG_LEN, SSIG_LEN = 2600, 7856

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

# ---- keys and signatures ----
def falw():
    sys.path[:0] = [FALW, os.path.join(FALW, "ethfalcon"), os.path.join(FALW, "pylib")]

def label():
    return open(LABEL).read().strip()

def slh_pk():
    return bytes.fromhex(run([SIGNER, "sign", label()], input="").stdout.split()[0])

def keygen():
    falw()
    from falcon import SecretKey, PublicKey
    from falcon_model import enc_pk
    os.makedirs(os.path.dirname(FKEY), exist_ok=True)
    fd = os.open(FKEY, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)     # never overwrite a key
    sk = SecretKey(512)
    os.write(fd, json.dumps({"f": sk.f, "g": sk.g, "F": sk.F, "G": sk.G}).encode()); os.close(fd)
    fd = os.open(LABEL, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, secrets.token_hex(32).encode()); os.close(fd)
    pub = dict(falcon=enc_pk(list(PublicKey(512, sk.h).pk)).hex(), slh=slh_pk().hex())
    json.dump(pub, open(PUB, "w"), indent=1); print(json.dumps(pub))

def fal_sign(msg):
    falw()
    from falcon import SecretKey, PublicKey, HEAD_LEN, SALT_LEN, decompress
    from falcon_model import enc_pk, enc_sig, verify, keccak_stream
    from keccak_prng import KeccakPRNG
    k = json.load(open(FKEY))
    sk = SecretKey(512, polys=[k["f"], k["g"], k["F"], k["G"]]); pk = PublicKey(512, sk.h)
    sig = sk.sign(msg, xof=KeccakPRNG); assert pk.verify(msg, sig, xof=KeccakPRNG), "reference verify"
    s1 = decompress(sig[HEAD_LEN + SALT_LEN:], pk.sig_bytelen - HEAD_LEN - SALT_LEN, 512)
    red = enc_sig(sig[HEAD_LEN:HEAD_LEN + SALT_LEN].hex(), s1)
    pkp = enc_pk(list(pk.pk))
    assert len(red) == FSIG_LEN and verify(pkp, msg, red, keccak_stream), "model of the on-chain verifier"
    assert pkp.hex() == json.load(open(PUB))["falcon"]
    return red

def slh_sign(msg):
    out = run([SIGNER, "sign", label()], input=msg.hex() + "\n").stdout.split()
    assert out[0] == json.load(open(PUB))["slh"]
    sig = bytes.fromhex(out[1])
    assert run([SIGNER, "verify"], input=f"{out[0]} {msg.hex()} {out[1]}\n").stdout.split() == ["true"]
    assert len(sig) == SSIG_LEN
    return sig

SIGNED = [2, 3, 4, 5, 6, 7, 12, 13, 15]
def intent(tx_info):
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

# ---- chain ----
def info():
    h = run(["cardano-cli", "hash", "script", "--script-file", SCRIPT]).stdout.strip()
    addr = W("dual-wallet.addr")
    cli("address", "build", "--payment-script-file", SCRIPT, "--stake-script-file", SCRIPT, *MAGIC, "--out-file", addr)
    return h, open(addr).read().strip()

def fund_utxo(min_lovelace):
    u = json.loads(cli("query", "utxo", *MAGIC, "--address", FUND_ADDR, "--output-json").stdout)
    plain = [(k, v["value"]["lovelace"]) for k, v in u.items()
             if len(v["value"]) == 1 and not v.get("referenceScript") and k != COLLATERAL]
    k, val = max(plain, key=lambda kv: kv[1]); assert val >= min_lovelace; return k

def lovelace(utxo):
    return int(json.loads(cli("query", "utxo", *MAGIC, "--tx-in", utxo, "--output-json").stdout)[utxo]["value"]["lovelace"])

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
    raw = W("dual-setup.raw")
    cli("transaction", "build", *MAGIC, "--tx-in", fund_utxo(250_000_000),
        "--tx-out", f"{FUND_ADDR}+40000000", "--tx-out-reference-script-file", SCRIPT,
        "--tx-out", f"{addr}+100000000", "--change-address", FUND_ADDR, "--out-file", raw)
    t = sign_submit(raw, "dual-setup")
    save(dict(script=h, address=addr, pub=json.load(open(PUB)), ref=f"{t}#0", deposit=f"{t}#1", setup=dict(txid=t)))

def spend(name, utxo, outs, tamper=None, submit=True):
    """Build with a placeholder redeemer, read the context from the node's refusal, sign the intent with both
    keys, rebuild with the real redeemer, evaluate, sign the transaction and submit."""
    s = load(); validity = tip() + 7200
    cli("query", "protocol-parameters", *MAGIC, "--out-file", W("pp.json"))
    def build(red, fee, out):
        cli("transaction", "build-raw", "--tx-in", utxo, "--spending-tx-in-reference", s["ref"],
            "--spending-plutus-script-v3", "--spending-reference-tx-in-redeemer-cbor-file", red,
            "--spending-reference-tx-in-execution-units", f"({EX[0]},{EX[1]})",
            *sum((["--tx-out", o(fee)] for o in outs), []),
            "--tx-in-collateral", COLLATERAL, "--tx-total-collateral", "4000000",
            "--tx-out-return-collateral", f"{FUND_ADDR}+1000000",
            "--invalid-hereafter", str(validity), "--fee", str(fee), "--protocol-params-file", W("pp.json"),
            "--out-file", out)
    ph = cbor_file(name + "-placeholder.cbor", Constr(0, [bytes(FSIG_LEN), bytes(SSIG_LEN)]))
    build(ph, 2_500_000, W(name + ".draft"))
    ref_size = len(bytes.fromhex(json.load(open(SCRIPT))["cborHex"]))
    fee = json.loads(cli("transaction", "calculate-min-fee", "--tx-body-file", W(name + ".draft"), "--protocol-params-file",
                         W("pp.json"), "--witness-count", "1", "--reference-script-size", str(ref_size)).stdout)["fee"] + 3000
    build(ph, fee, W(name + ".draft"))
    code, out, err = cost(W(name + ".draft")); assert code != 0, "the placeholder passed"
    msg = intent(contexts(err)[0].fields[0])
    fsig, ssig = fal_sign(msg), slh_sign(msg)
    if tamper == "falcon": b = bytearray(fsig); b[1000] ^= 1; fsig = bytes(b)
    if tamper == "slh": b = bytearray(ssig); b[4000] ^= 1; ssig = bytes(b)
    red = cbor_file(name + "-red.cbor", Constr(0, [fsig, ssig]))
    build(red, fee, W(name + ".raw"))
    code, out, err = cost(W(name + ".raw"))
    res = dict(fee=fee, intent=msg.hex(), evaluated=code == 0, size=size(W(name + ".raw")))
    if code != 0:
        e = re.sub(r"\s+", " ", err); i = e.find("CallStack"); res["error"] = e[:i if i > 0 else 400][:400]
        return res
    res["costs"] = json.loads(out)
    if submit: res["txid"] = sign_submit(W(name + ".raw"), name)
    return res

def pay():
    s = load(); assert "pay" not in s
    val = lovelace(s["deposit"])
    outs = [lambda fee: f"{FUND_ADDR}+10000000", lambda fee: f"{s['address']}+{val - 10_000_000 - fee}"]
    res = spend("dual-pay", s["deposit"], outs); assert "txid" in res, res
    s["pay"] = res; s["change"] = f"{res['txid']}#1"; save(s)

def refusals():
    s = load(); val = lovelace(s["change"]); res = {}
    outs = [lambda fee: f"{FUND_ADDR}+10000000", lambda fee: f"{s['address']}+{val - 10_000_000 - fee}"]
    for t in ("falcon", "slh"):
        r = spend("dual-refuse-" + t, s["change"], outs, tamper=t, submit=False)
        res[t] = r; print(t, "evaluated" if r["evaluated"] else "refused", r.get("error", "")[:160])
    s["refusals"] = res; s["refusals_input"] = s["change"]; save(s)

def sweep():
    s = load(); assert "sweep" not in s and "change" in s
    val = lovelace(s["change"])
    res = spend("dual-sweep", s["change"], [lambda fee: f"{FUND_ADDR}+{val - fee}"]); assert "txid" in res, res
    s["sweep"] = res; save(s)

if __name__ == "__main__":
    os.makedirs(W(""), exist_ok=True)
    cmds = {"keygen": keygen, "setup": setup, "pay": pay, "refusals": refusals, "sweep": sweep}
    cmds.get(sys.argv[1] if len(sys.argv) > 1 else "", lambda: print(__doc__))()
