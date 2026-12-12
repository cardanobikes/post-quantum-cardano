#!/usr/bin/env python3
"""Passkey wallet v4 on Cardano preprod: the canary-gated passkey path and the WOTS+C recovery path.

cardano-passkey-wallet's wallet_v4, applied to the wallet's P-256 key (64 bytes, x || y), the BIKES quantum
canary v2's token policy (742cfbac..., the real canary, unclaimed) and the wallet's WOTS+C recovery key
(48 bytes). Beside it: pdata.py (cardano-falcon-wallet), p256_half.py and wotsc_ref.py (cardano-passkey-wallet
gen/). The P-256 key is a software TEST key standing in for a passkey (keys/pk4-p256.pem, mode 600); the
recovery key's seed is keys/pk4-wots.seed (mode 600). The public keys are keys/pk4.pub.json.

  pk4run.py keygen     make both keys (never overwrites) and print the public keys
  pk4run.py setup      reference script to the funding address, 100 tADA to the wallet (no script runs)
  pk4run.py pay        pay 10 tADA on the passkey path, canary as reference input, change back to the wallet
  pk4run.py refusals   the same assertion over the change UTxO's payment: built with the canary (control),
                       refused without it (nothing submitted)
  pk4run.py recover    sweep the change UTxO to the funding address with the recovery key (no canary)

Every transaction is evaluated by the node before it is signed.
"""
import base64, hashlib, json, os, re, secrets, subprocess, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from pdata import Constr, encode, decode
import p256_half, wotsc_ref

os.environ.setdefault("CARDANO_NODE_SOCKET_PATH", os.path.expanduser("~/preprod/node.socket"))
MAGIC = ["--testnet-magic", "1"]
FUND = os.path.expanduser("~/preprod/pqv/payment")
FUND_ADDR = open(FUND + ".addr").read().strip()
SCRIPT = os.path.join(HERE, "pk4_wallet.plutus")
STATE = os.path.join(HERE, "pk4-state.json")
P256_KEY = os.path.join(HERE, "keys", "pk4-p256.pem")
WOTS_SEED = os.path.join(HERE, "keys", "pk4-wots.seed")
PUB = os.path.join(HERE, "keys", "pk4.pub.json")
W = lambda n: os.path.join(HERE, "work", n)
DOMAIN = b"BIKES/passkey-wallet/v4"
COLLATERAL = "4384f0964c10f27198df220b88ebe0cec34f0d17a5ce65c3babc600c823bbf43#0"
CANARY = "1b057c2797508ae6794f9b7b1924f09b79d0c96694f4cabbc09ef185bacfb46c#0"
EX_PASSKEY = (2_000_000_000, 5_000_000)
EX_WOTS = (600_000_000, 1_400_000)
S = 640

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

# ---- keys ----
def wots_key():
    seed = open(WOTS_SEED, "rb").read()
    I = hashlib.sha256(seed + b"I").digest()[:16]
    xs = [hashlib.sha256(seed + bytes([i])).digest() for i in range(64)]
    ys = [wotsc_ref.chain(I, i, xs[i], 0, 15) for i in range(64)]
    return (I, xs), I + wotsc_ref.H(I + wotsc_ref.Q + wotsc_ref.D_PBLC + b"".join(ys))

def p256_key():
    from cryptography.hazmat.primitives import serialization
    sk = serialization.load_pem_private_key(open(P256_KEY, "rb").read(), None)
    n = sk.public_key().public_numbers()
    return sk, n.x.to_bytes(32, "big") + n.y.to_bytes(32, "big")

def keygen():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    os.makedirs(os.path.dirname(P256_KEY), exist_ok=True)
    for path, data in [(P256_KEY, ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())),
                       (WOTS_SEED, secrets.token_bytes(32))]:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)      # never overwrite a key
        os.write(fd, data); os.close(fd)
    pub = dict(passkey=p256_key()[1].hex(), recovery=wots_key()[1].hex())
    json.dump(pub, open(PUB, "w"), indent=1); print(json.dumps(pub))

# ---- signatures ----
def b64url(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def authorize(challenge):
    """Authorize(Assertion) as a browser and authenticator build it (UP and UV set), with the half-size hints."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    sk, pk = p256_key()
    auth = hashlib.sha256(b"wallet.cardanobikes.test").digest() + bytes([0x05]) + (0).to_bytes(4, "big")
    cdj = (f'{{"type":"webauthn.get","challenge":"{b64url(challenge)}",'
           f'"origin":"https://wallet.cardanobikes.test","crossOrigin":false}}').encode()
    signed = auth + hashlib.sha256(cdj).digest()
    r, s = decode_dss_signature(sk.sign(signed, ec.ECDSA(hashes.SHA256())))
    qx, qy = int.from_bytes(pk[:32], "big"), int.from_bytes(pk[32:], "big")
    e = int.from_bytes(hashlib.sha256(signed).digest(), "big")
    h = p256_half.hints(qx, qy, e, r, s)
    assert p256_half.verify_half(qx, qy, e, r, s, h), "half-size model"
    return Constr(0, [Constr(0, [auth, cdj, r.to_bytes(32, "big") + s.to_bytes(32, "big"), h["w"],
                                 h["rx"], h["ry"], h["v1"], h["v2"], *h["inv"]])])

def recover(msg):
    sk, pk = wots_key()
    sig = wotsc_ref.sign(sk, msg, S)[0]
    assert wotsc_ref.verify(pk, msg, sig, S), "WOTS+C model"
    return Constr(2, [sig])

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

# ---- chain ----
def info():
    h = run(["cardano-cli", "hash", "script", "--script-file", SCRIPT]).stdout.strip()
    addr = W("pk4-wallet.addr")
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
    raw = W("pk4-setup.raw")
    cli("transaction", "build", *MAGIC, "--tx-in", fund_utxo(200_000_000),
        "--tx-out", f"{FUND_ADDR}+30000000", "--tx-out-reference-script-file", SCRIPT,
        "--tx-out", f"{addr}+100000000", "--change-address", FUND_ADDR, "--out-file", raw)
    t = sign_submit(raw, "pk4-setup")
    save(dict(script=h, address=addr, pub=json.load(open(PUB)), ref=f"{t}#0", deposit=f"{t}#1", setup=dict(txid=t)))

def spend(name, utxo, outs, red_of, ex, canary, submit=True):
    """Build with a placeholder redeemer, read the context from the node's refusal, sign intent_v4, rebuild, evaluate."""
    s = load(); validity = tip() + 7200
    cli("query", "protocol-parameters", *MAGIC, "--out-file", W("pp.json"))
    def build(red, fee, out):
        args = ["transaction", "build-raw", "--tx-in", utxo, "--spending-tx-in-reference", s["ref"],
                "--spending-plutus-script-v3", "--spending-reference-tx-in-redeemer-cbor-file", red,
                "--spending-reference-tx-in-execution-units", f"({ex[0]},{ex[1]})",
                *sum((["--tx-out", o(fee)] for o in outs), []),
                "--tx-in-collateral", COLLATERAL, "--tx-total-collateral", "4000000",
                "--tx-out-return-collateral", f"{FUND_ADDR}+1000000",
                "--invalid-hereafter", str(validity), "--fee", str(fee), "--protocol-params-file", W("pp.json"),
                "--out-file", out]
        if canary: args += ["--read-only-tx-in-reference", CANARY]
        cli(*args)
    # Placeholder of the real one's size. Never a second WOTS+C signature: the recovery key is one-time.
    ph = cbor_file(name + "-placeholder.cbor", Constr(2, [bytes(2080)]) if red_of is recover else red_of(bytes(32)))
    build(ph, 2_000_000, W(name + ".draft"))
    ref_size = len(bytes.fromhex(json.load(open(SCRIPT))["cborHex"]))
    fee = json.loads(cli("transaction", "calculate-min-fee", "--tx-body-file", W(name + ".draft"), "--protocol-params-file",
                         W("pp.json"), "--witness-count", "1", "--reference-script-size", str(ref_size)).stdout)["fee"] + 3000
    build(ph, fee, W(name + ".draft"))
    code, out, err = cost(W(name + ".draft")); assert code != 0, "the placeholder passed"
    msg = intent_v4(contexts(err)[0].fields[0])
    red = cbor_file(name + "-red.cbor", red_of(msg))
    build(red, fee, W(name + ".raw"))
    code, out, err = cost(W(name + ".raw"))
    res = dict(fee=fee, intent=msg.hex(), evaluated=code == 0)
    if code != 0:
        e = re.sub(r"\s+", " ", err); i = e.find("CallStack"); res["error"] = e[:i if i > 0 else 600][:600]
        return res
    res.update(costs=json.loads(out), size=size(W(name + ".raw")))
    if submit: res["txid"] = sign_submit(W(name + ".raw"), name)
    return res

def pay():
    s = load(); assert "pay" not in s
    val = lovelace(s["deposit"])
    outs = [lambda fee: f"{FUND_ADDR}+10000000", lambda fee: f"{s['address']}+{val - 10_000_000 - fee}"]
    res = spend("pk4-pay", s["deposit"], outs, authorize, EX_PASSKEY, canary=True)
    assert "txid" in res, res; s["pay"] = res; s["change"] = f"{res['txid']}#1"; save(s)

def refusals():
    """One assertion over a payment from the change UTxO; ref inputs aren't signed, so it fits both builds."""
    s = load(); val = lovelace(s["change"]); res = {}
    outs = [lambda fee: f"{FUND_ADDR}+10000000", lambda fee: f"{s['address']}+{val - 10_000_000 - fee}"]
    for n, can in [("control-canary", True), ("no-canary", False)]:
        r = spend("pk4-refuse-" + n, s["change"], outs, authorize, EX_PASSKEY, canary=can, submit=False)
        res[n] = r; print(n, "evaluated" if r["evaluated"] else "refused", r.get("error", "")[:160])
    s["refusals"] = res; s["refusals_input"] = s["change"]; save(s)

def sweep():
    s = load(); assert "recover" not in s and "change" in s
    val = lovelace(s["change"])
    outs = [lambda fee: f"{FUND_ADDR}+{val - fee}"]
    res = spend("pk4-recover", s["change"], outs, recover, EX_WOTS, canary=False)
    assert "txid" in res, res; s["recover"] = res; save(s)

if __name__ == "__main__":
    os.makedirs(W(""), exist_ok=True)
    cmds = {"keygen": keygen, "setup": setup, "pay": pay, "refusals": refusals, "recover": sweep}
    cmds.get(sys.argv[1] if len(sys.argv) > 1 else "", lambda: print(__doc__))()
