#!/usr/bin/env python3
"""cardanochest wallets on Cardano preprod.

Builds the SLH-DSA, Falcon and passkey wallet scripts with their keys applied, then builds, signs
and checks spends with cardano-cli. The intent each wallet signs is read back from the real
transaction body, and every finished transaction goes through the ledger's own script evaluator
(cardano-cli transaction calculate-plutus-script-cost) before anything is submitted.

  cw.py scripts                                       keys (made once), scripts/<wallet>.plutus
  cw.py dry <wallet> <pay|consolidate> [tamper]       ledger dry run on made-up UTxOs

  cw.py live-setup <txin> <lovelace>                  reference scripts, collateral, two deposits per wallet
  cw.py live <wallet> <pay|consolidate>               build, check and sign a spend; submit the file in signed/
  cw.py touchid-setup <x||y hex>                      a wallet for a real passkey, and its deposit
  cw.py touchid-prepare                               the fee and the intent the passkey approves
  cw.py touchid-finish <assertion.json>               the approved spend, checked and signed

Wallets: slh, falcon, falcon-shake, passkey (a software P-256 key standing in for a passkey).
Keys live in keys/ (mode 600). They are preprod keys: never send real funds to these addresses.

Needs, in this directory: fund.addr and fund.skey (a preprod payment key from cardano-cli, for
deposits and collateral), pparams.json and era-history.cbor (cardano-cli conway query
protocol-parameters / era-history), and preprod's byron-genesis.json. Tools: cardano-cli 11.2
(CARDANO_CLI), uplc-judge from improve.blue (UPLC_JUDGE), Aiken v1.1.21 (AIKEN), Python 3 with
cbor2 and cryptography, and checkouts of cardano-slh-dsa-wallet (with signer/ built),
cardano-falcon-wallet and cardano-passkey-wallet next to post-quantum-cardano, plus ZKNox's
ETHFALCON (ETHFALCON_PYTHONREF). Environment variables override every location.
"""
import base64, hashlib, json, os, secrets, subprocess, sys
import cbor2

HERE = os.path.dirname(os.path.abspath(__file__))
def repo(env, name): return os.environ.get(env, os.path.join(HERE, "..", "..", name))
FALCON_REPO = repo("CARDANO_FALCON_WALLET", "cardano-falcon-wallet")
SLH_REPO = repo("CARDANO_SLH_DSA_WALLET", "cardano-slh-dsa-wallet")
PASSKEY_REPO = repo("CARDANO_PASSKEY_WALLET", "cardano-passkey-wallet")
sys.path[:0] = [os.path.join(FALCON_REPO, "offchain"), os.path.join(FALCON_REPO, "tests"),
                repo("ETHFALCON_PYTHONREF", "ETHFALCON/pythonref"), os.path.join(PASSKEY_REPO, "gen")]
from pdata import Constr, Map, encode, decode, intent
from context import NONE, NO_DATUM, some, lovelace, out_ref

CLI = os.environ.get("CARDANO_CLI", "cardano-cli")
JUDGE = os.environ.get("UPLC_JUDGE", "uplc-judge")
AIKEN = os.environ.get("AIKEN", "aiken")
SLH_SIGNER = os.path.join(SLH_REPO, "signer", "target", "release", "slh-signer")
KEYS, SCRIPTS, WORK = (os.path.join(HERE, d) for d in ("keys", "scripts", "work"))
PP, ERA, GENESIS = (os.path.join(HERE, f) for f in ("pparams.json", "era-history.cbor", "byron-genesis.json"))
MAGIC = ["--testnet-magic", "1"]

WALLETS = {
    "slh": dict(domain=b"cardanochest/slh-dsa-wallet/v1", sig_len=7856, ex=(2_300_000_000, 3_100_000),
                program=os.path.join(SLH_REPO, "onchain", "slh_dsa_wallet.uplc")),
    "falcon": dict(domain=b"cardanochest/falcon-wallet/v1", sig_len=2600, ex=(4_000_000_000, 5_700_000),
                   program=os.path.join(FALCON_REPO, "onchain", "falcon_wallet.uplc"), xof="keccak"),
    "falcon-shake": dict(domain=b"cardanochest/falcon-wallet/v1", sig_len=2600, ex=(7_600_000_000, 15_200_000),
                         program=os.path.join(FALCON_REPO, "onchain", "falcon_wallet_shake256.uplc"), xof="shake256"),
    # The passkey wallet's half-size P-256 check (cardano-passkey-wallet since 9 Dec, 15:00). The first
    # runs on 9 Dec used the full-size check, with s^-1 and G + Q hints and a (3.7B, 9.3M) budget.
    "passkey": dict(domain=b"cardanochest/passkey-wallet/v1", ex=(1_950_000_000, 5_000_000),
                    project=PASSKEY_REPO),
}
DEFER_EX = (40_000_000, 90_000)          # a wallet input that defers to the first one


def run(args, input=None, cwd=None, ok=(0,)):
    r = subprocess.run([str(a) for a in args], input=input, capture_output=True, text=True, cwd=cwd)
    if r.returncode not in ok:
        raise RuntimeError(f"{os.path.basename(str(args[0]))} {' '.join(map(str, args[1:3]))}: {r.stderr.strip()[-3000:]}")
    return r.stdout

def cli(*args): return run([CLI, "conway", *args])
def b2b(b, n): return hashlib.blake2b(b, digest_size=n).digest()
def secret_file(name, make):
    p = os.path.join(KEYS, name)
    if not os.path.exists(p):
        os.makedirs(KEYS, mode=0o700, exist_ok=True)
        with open(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f: f.write(make())
    return open(p).read()


# ---- signers ----------------------------------------------------------------------------------

def slh_sign(msgs):
    label = secret_file("slh.label", lambda: secrets.token_hex(32)).strip()
    out = run([SLH_SIGNER, "sign", label], input="".join(m.hex() + "\n" for m in msgs)).split()
    return bytes.fromhex(out[0]), [bytes.fromhex(s) for s in out[1:]]

def falcon_sk():
    from falcon import SecretKey
    def make():
        sk = SecretKey(512)
        return json.dumps([sk.f, sk.g, sk.F, sk.G])
    return SecretKey(512, json.loads(secret_file("falcon.json", make)))

def falcon_pk():
    from falcon import PublicKey
    from falcon_model import enc_pk
    return enc_pk(list(PublicKey(512, falcon_sk().h).pk))

def falcon_sign(msg, xof):
    from falcon import PublicKey, decompress, HEAD_LEN, SALT_LEN
    from keccak_prng import KeccakPRNG
    from shake import SHAKE
    from falcon_model import enc_pk, enc_sig, verify, keccak_stream, shake_stream
    X, stream = {"keccak": (KeccakPRNG, keccak_stream), "shake256": (SHAKE, shake_stream)}[xof]
    sk = falcon_sk(); pk = PublicKey(512, sk.h)
    sig = sk.sign(msg, xof=X)
    assert pk.verify(msg, sig, xof=X)
    s1 = decompress(sig[HEAD_LEN + SALT_LEN:], pk.sig_bytelen - HEAD_LEN - SALT_LEN, 512)
    enc = enc_sig(sig[HEAD_LEN:HEAD_LEN + SALT_LEN].hex(), s1)
    assert verify(enc_pk(list(pk.pk)), msg, enc, stream), "contract encoding verifies"
    return enc

P256_P = 2**256 - 2**224 + 2**192 + 2**96 - 1
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
          0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)

def affine_add(P, Q):
    lam = (Q[1] - P[1]) * pow(Q[0] - P[0], P256_P - 2, P256_P) % P256_P
    x = (lam * lam - P[0] - Q[0]) % P256_P
    return x, (lam * (P[0] - x) - P[1]) % P256_P

def b64url(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def passkey_software():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    pem = secret_file("passkey-software.pem", lambda: ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode())
    sk = serialization.load_pem_private_key(pem.encode(), None)
    n = sk.public_key().public_numbers()
    return sk, (n.x, n.y)

def authorize(auth, cdj, r, s, Q):
    """WalletRedeemer.Authorize(Assertion { .. }) with the half-size verifier's hints."""
    from p256_half import hints
    e = int.from_bytes(hashlib.sha256(auth + hashlib.sha256(cdj).digest()).digest(), "big")
    h = hints(Q[0], Q[1], e, r, s)
    return Constr(0, [Constr(0, [auth, cdj, r.to_bytes(32, "big") + s.to_bytes(32, "big"), h["w"],
                                 h["rx"], h["ry"], h["v1"], h["v2"], *h["inv"]])])
DELEGATE = Constr(1, [])

def passkey_sign(challenge):
    """An assertion as a browser and authenticator build it, from the software key."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    sk, Q = passkey_software()
    auth = hashlib.sha256(b"preprod.cardanochest.test").digest() + bytes([0x05]) + (0).to_bytes(4, "big")
    cdj = (f'{{"type":"webauthn.get","challenge":"{b64url(challenge)}",'
           f'"origin":"https://preprod.cardanochest.test","crossOrigin":false}}').encode()
    r, s = decode_dss_signature(sk.sign(auth + hashlib.sha256(cdj).digest(), ec.ECDSA(hashes.SHA256())))
    return authorize(auth, cdj, r, s, Q)

def signature_redeemer(name, msg):
    w = WALLETS[name]
    if name == "slh": return slh_sign([msg])[1][0]
    if name.startswith("falcon"): return falcon_sign(msg, w["xof"])
    return passkey_sign(msg)

def placeholder(name):
    """A redeemer the same size (or a few bytes bigger) as the real one, for fee estimates."""
    if name.startswith("passkey"):
        big = 2**256 - 1
        return Constr(0, [Constr(0, [bytes(37), bytes(len(passkey_sign(bytes(32)).fields[0].fields[1])),
                                     bytes(64)] + [big] * 8)])
    return bytes(WALLETS[name]["sig_len"])

def defer_redeemer(name): return DELEGATE if name.startswith("passkey") else b""

def tamper(name, red):
    if isinstance(red, bytes):
        b = bytearray(red); b[len(b) // 2] ^= 1; return bytes(b)
    f = red.fields[0].fields
    sig = bytearray(f[2]); sig[40] ^= 1                    # inside s
    return Constr(0, [Constr(0, [f[0], f[1], bytes(sig)] + f[3:])])


# ---- scripts ----------------------------------------------------------------------------------

def envelope(compiled): return {"type": "PlutusScriptV3", "description": "", "cborHex": cbor2.dumps(compiled).hex()}

def apply_uplc(name, pk):
    text = " ".join(open(WALLETS[name]["program"]).read().split())
    assert text.startswith("(program 1.1.0 ") and text.endswith(")")
    src, flat = os.path.join(SCRIPTS, name + ".uplc"), os.path.join(SCRIPTS, name + ".flat.hex")
    open(src, "w").write(f"(program 1.1.0 [{text[len('(program 1.1.0 '):-1]} (con data (B #{pk.hex()}))])")
    run([JUDGE, "import", src, "--out", flat])
    return cbor2.dumps(bytes.fromhex(open(flat).read().strip()))

def apply_aiken(pk, out_name):
    proj = WALLETS["passkey"]["project"]
    out = os.path.join(WORK, out_name + "-blueprint.json")
    run([AIKEN, "blueprint", "apply", "-i", "plutus.json", "-o", out, "-m", "wallet", "-v", "wallet",
         cbor2.dumps(pk).hex()], cwd=proj)
    bp = json.load(open(out))
    return bytes.fromhex(next(v for v in bp["validators"] if v["title"] == "wallet.wallet.spend")["compiledCode"])

def script_file(name): return os.path.join(SCRIPTS, name + ".plutus")
def script_info(name):
    env = json.load(open(script_file(name)))
    compiled = cbor2.loads(bytes.fromhex(env["cborHex"]))
    return dict(compiled=compiled, hash=b2b(b"\x03" + compiled, 28).hex(), size=len(compiled),
                address=open(os.path.join(SCRIPTS, name + ".addr")).read().strip())

def make_scripts():
    os.makedirs(SCRIPTS, exist_ok=True); os.makedirs(WORK, exist_ok=True)
    pks = {"slh": slh_sign([])[0], "falcon": falcon_pk()}
    pks["falcon-shake"] = pks["falcon"]
    x, y = passkey_software()[1]
    pks["passkey"] = x.to_bytes(32, "big") + y.to_bytes(32, "big")
    for name, pk in pks.items():
        compiled = apply_aiken(pk, name) if name == "passkey" else apply_uplc(name, pk)
        json.dump(envelope(compiled), open(script_file(name), "w"), indent=1)
        cli("address", "build", "--payment-script-file", script_file(name), *MAGIC,
            "--out-file", os.path.join(SCRIPTS, name + ".addr"))
        h = run([CLI, "hash", "script", "--script-file", script_file(name)]).strip()
        i = script_info(name)
        assert h == i["hash"], (h, i["hash"])
        print(f"{name:13} pk {len(pk):5} B  script {i['size']:5} B  hash {h}  {i['address']}")


# ---- transactions -----------------------------------------------------------------------------

def untag(x): return x.value if isinstance(x, cbor2.CBORTag) else x

def addr_data(b):
    h = b[0] >> 4
    pay = Constr(h & 1, [b[1:29]])
    if h < 4: return Constr(0, [pay, some(Constr(0, [Constr((h >> 1) & 1, [b[29:57]])]))])
    if h in (6, 7): return Constr(0, [pay, NONE])
    raise ValueError(f"address type {h} not handled")

def value_data(v):
    if isinstance(v, int): return lovelace(v)
    coin, assets = v
    return Map([(b"", Map([(b"", coin)]))] + [(p, Map(sorted(assets[p].items()))) for p in sorted(assets)])

def output_data(o):
    if isinstance(o, list):
        return Constr(0, [addr_data(o[0]), value_data(o[1]), Constr(1, [o[2]]) if len(o) > 2 else NO_DATUM, NONE])
    d, r = o.get(2), o.get(3)
    datum = NO_DATUM if d is None else Constr(1, [d[1]]) if d[0] == 0 else Constr(2, [decode(untag(d[1]))])
    ref = NONE
    if r is not None:
        lang, code = cbor2.loads(untag(r))
        assert lang in (1, 2, 3), "native reference scripts not handled"
        ref = some(b2b(bytes([lang]) + code, 28))
    return Constr(0, [addr_data(o[0]), value_data(o[1]), datum, ref])

def body_of(tx_file): return cbor2.loads(bytes.fromhex(json.load(open(tx_file))["cborHex"]))[0]

def tx_intent(domain, tx_file):
    """The intent, read from the transaction body the way the ledger shows it to the script."""
    body = body_of(tx_file)
    ins = sorted((bytes(t), int(i)) for t, i in untag(body[0]))
    return intent(domain, [out_ref(t, i) for t, i in ins], [output_data(o) for o in body[1]])

def tx_size(tx_file): return len(json.load(open(tx_file))["cborHex"]) // 2

def build(out, name, spends, outputs, fee, collateral, ref):
    """spends: [(txin, redeemer file, (cpu, mem))]; outputs: [(address, lovelace)];
    collateral: (txin, lovelace, return address); ref: txin holding the wallet script."""
    args = ["transaction", "build-raw"]
    for txin, red, (cpu, mem) in spends:
        args += ["--tx-in", txin, "--spending-tx-in-reference", ref, "--spending-plutus-script-v3",
                 "--spending-reference-tx-in-redeemer-cbor-file", red,
                 "--spending-reference-tx-in-execution-units", f"({cpu},{mem})"]
    ctxin, cval, caddr = collateral
    args += ["--tx-in-collateral", ctxin, "--tx-total-collateral", "5000000",
             "--tx-out-return-collateral", f"{caddr}+{cval - 5_000_000}"]
    for addr, amount in outputs: args += ["--tx-out", f"{addr}+{amount}"]
    args += ["--fee", fee, "--protocol-params-file", PP, "--out-file", out]
    cli(*args)

def min_fee(tx_file, ref_size):
    return json.loads(cli("transaction", "calculate-min-fee", "--tx-body-file", tx_file, "--protocol-params-file", PP,
                          "--witness-count", "1", "--reference-script-size", ref_size))["fee"]

def evaluate(tx_file, utxo_file):
    r = subprocess.run([CLI, "conway", "transaction", "calculate-plutus-script-cost", "offline", "--genesis-file", GENESIS,
                        "--era-history-file", ERA, "--utxo-file", utxo_file, "--protocol-params-file", PP,
                        "--tx-file", tx_file], capture_output=True, text=True)
    if r.returncode:
        err = r.stderr
        i = err.find("errored with")
        return None, (err[i:i + 300] if i >= 0 else err[-600:]).replace("\n", " ")
    return json.loads(r.stdout), None

def utxo_entry(addr, amount, ref_script=None):
    e = {"address": addr, "datum": None, "datumhash": None, "inlineDatum": None, "referenceScript": None,
         "value": {"lovelace": amount}}
    if ref_script:
        e["referenceScript"] = {"script": {"cborHex": json.load(open(ref_script))["cborHex"], "description": "",
                                           "type": "PlutusScriptV3"}, "scriptLanguage": "PlutusScriptLanguage PlutusScriptV3"}
    return e

def spend(name, tag, wallet_ins, fixed_outputs, change_addr, collateral, ref, utxo_file,
          tamper_sig=False, tight=True, fee_margin=None):
    """Spends wallet_ins ([(txin, lovelace)]) to fixed_outputs plus change; returns a report.
    The wallet's first input (ledger order) carries the signature, the rest defer to it."""
    w, info = WALLETS[name], script_info(name)
    os.makedirs(WORK, exist_ok=True)
    stem = os.path.join(WORK, f"{name}-{tag}")
    ins = sorted(wallet_ins, key=lambda t: (bytes.fromhex(t[0].split("#")[0]), int(t[0].split("#")[1])))
    total = sum(v for _, v in ins)
    margin = fee_margin if fee_margin is not None else (300 if name.startswith("passkey") else 0)
    first_ex = w["ex"]
    defer_file = stem + ".defer.cbor"; open(defer_file, "wb").write(encode(defer_redeemer(name)))
    ph_file = stem + ".placeholder.cbor"; open(ph_file, "wb").write(encode(placeholder(name)))
    for attempt in range(2):
        def spends(red_file, ex):
            return [(ins[0][0], red_file, ex)] + [(t, defer_file, DEFER_EX) for t, _ in ins[1:]]
        def outs(fee):
            fixed = sum(v for _, v in fixed_outputs)
            return list(fixed_outputs) + ([(change_addr, total - fixed - fee)] if change_addr else [])
        build(stem + ".draft", name, spends(ph_file, first_ex), outs(2_000_000), 2_000_000, collateral, ref)
        fee = min_fee(stem + ".draft", info["size"]) + margin
        build(stem + ".draft", name, spends(ph_file, first_ex), outs(fee), fee, collateral, ref)
        msg = tx_intent(w["domain"], stem + ".draft")
        red = signature_redeemer(name, msg)
        if tamper_sig: red = tamper(name, red)
        red_file = stem + ".sig.cbor"; open(red_file, "wb").write(encode(red))
        build(stem + ".tx", name, spends(red_file, first_ex), outs(fee), fee, collateral, ref)
        assert tx_intent(w["domain"], stem + ".tx") == msg
        need = min_fee(stem + ".tx", info["size"])
        assert need <= fee, f"fee {fee} below minimum {need}"
        costs, err = evaluate(stem + ".tx", utxo_file)
        if costs:
            # The evaluator's list isn't in input order. The signed input is the one that runs the
            # verifier, far costlier than any input that defers to it.
            costs = sorted((dict(cpu=c["executionUnits"]["steps"], mem=c["executionUnits"]["memory"],
                                 lovelace=c["lovelaceCost"]) for c in costs), key=lambda c: -c["cpu"])
            assert len(costs) == len(ins)
        if err or not tight or attempt: break
        first_ex = (int(costs[0]["cpu"] * 1.03), int(costs[0]["mem"] * 1.03))   # signatures vary a little: 3% headroom
    rep = dict(wallet=name, shape=tag, intent=msg.hex(), fee=fee, size=tx_size(stem + ".tx"),
               declared=list(first_ex), tx=stem + ".tx", error=err)
    if costs:
        rep["inputs"] = costs
        assert costs[0]["cpu"] <= first_ex[0] and costs[0]["mem"] <= first_ex[1], "signed input over its budget"
        assert all(c["cpu"] <= DEFER_EX[0] and c["mem"] <= DEFER_EX[1] for c in costs[1:]), "deferring input over budget"
    return rep


def dry(name, shape, tamper_sig=False):
    """Ledger dry run on made-up UTxOs: the wallet script sits in a reference input."""
    info = script_info(name)
    fund = open(os.path.join(HERE, "fund.addr")).read().strip()
    W, R, C = "a1" * 32, "b2" * 32, "c3" * 32
    utxo = {f"{W}#0": utxo_entry(info["address"], 100_000_000), f"{W}#1": utxo_entry(info["address"], 50_000_000),
            f"{R}#0": utxo_entry(fund, 40_000_000, script_file(name)), f"{C}#0": utxo_entry(fund, 9_000_000_000)}
    uf = os.path.join(WORK, f"{name}-dry-utxo.json"); json.dump(utxo, open(uf, "w"), indent=1)
    if shape == "pay":
        ins, fixed, change = [(f"{W}#0", 100_000_000)], [(fund, 10_000_000)], info["address"]
    else:
        ins, fixed, change = [(f"{W}#0", 100_000_000), (f"{W}#1", 50_000_000)], [], info["address"]
    tag = f"dry-{shape}" + ("-tampered" if tamper_sig else "")
    return spend(name, tag, ins, fixed, change, (f"{C}#0", 9_000_000_000, fund), f"{R}#0", uf,
                 tamper_sig=tamper_sig, tight=not tamper_sig)


# ---- live on preprod --------------------------------------------------------------------------

SKEY = os.path.join(HERE, "fund.skey")
STATE = os.path.join(HERE, "live.json")          # reference scripts, collateral, wallet UTxOs, spends
OUTBOX = os.environ.get("CW_OUTBOX", os.path.join(HERE, "signed"))   # signed transactions, to submit
NAMES = ["slh", "falcon", "falcon-shake", "passkey"]

def fund_addr(): return open(os.path.join(HERE, "fund.addr")).read().strip()
def txid_of(tx): return json.loads(cli("transaction", "txid", "--tx-file", tx))["txhash"]

def sign_out(tx, name):
    os.makedirs(OUTBOX, exist_ok=True)
    out = os.path.join(OUTBOX, name + ".signed")
    cli("transaction", "sign", "--tx-file", tx, "--signing-key-file", SKEY, *MAGIC, "--out-file", out)
    return out, txid_of(out)

def plain(tag, ins, outs, change):
    """A key-witnessed transaction: ins [(txin, lovelace)], outs [(address, lovelace, script file or None)],
    the rest to change (last output)."""
    stem = os.path.join(WORK, f"live-{tag}")
    total, fixed = sum(v for _, v in ins), sum(v for _, v, _ in outs)
    def b(fee, out):
        args = ["transaction", "build-raw"]
        for t, _ in ins: args += ["--tx-in", t]
        for a, v, s in outs: args += ["--tx-out", f"{a}+{v}"] + (["--tx-out-reference-script-file", s] if s else [])
        args += ["--tx-out", f"{change}+{total - fixed - fee}", "--fee", fee, "--protocol-params-file", PP, "--out-file", out]
        cli(*args)
    b(1_000_000, stem + ".draft")
    fee = json.loads(cli("transaction", "calculate-min-fee", "--tx-body-file", stem + ".draft",
                         "--protocol-params-file", PP, "--witness-count", "1"))["fee"]
    b(fee, stem + ".tx")
    return stem + ".tx", fee, total - fixed - fee

def live_setup(fund_in, fund_val):
    """Two transactions: reference scripts, then a collateral UTxO and two deposits per wallet."""
    fund = fund_addr()
    tx1, fee1, change1 = plain("setup1", [(fund_in, fund_val)], [(fund, 40_000_000, script_file(n)) for n in NAMES[:3]], fund)
    _, id1 = sign_out(tx1, "setup1")
    outs = [(fund, 40_000_000, script_file("passkey")), (fund, 20_000_000, None)]
    for n in NAMES:
        a = script_info(n)["address"]
        outs += [(a, 100_000_000, None), (a, 50_000_000, None)]
    tx2, fee2, change2 = plain("setup2", [(f"{id1}#3", change1)], outs, fund)
    _, id2 = sign_out(tx2, "setup2")
    st = dict(ref={"slh": f"{id1}#0", "falcon": f"{id1}#1", "falcon-shake": f"{id1}#2", "passkey": f"{id2}#0"},
              collateral=[f"{id2}#1", 20_000_000],
              deposits={n: [[f"{id2}#{2 + 2 * i}", 100_000_000], [f"{id2}#{3 + 2 * i}", 50_000_000]] for i, n in enumerate(NAMES)},
              change=[f"{id2}#{len(outs)}", change2], setup=dict(setup1=[id1, fee1], setup2=[id2, fee2]), spends={})
    json.dump(st, open(STATE, "w"), indent=1)
    return st

def live_spend(name, shape):
    st, fund, info = json.load(open(STATE)), fund_addr(), script_info(name)
    c, cv = st["collateral"]
    if shape == "pay":
        ins, fixed = [tuple(st["deposits"][name][0])], [(fund, 10_000_000)]
    else:                                        # pay's change and the 50 ADA deposit, into one UTxO
        ins, fixed = [tuple(st["spends"][f"{name}-pay"]["change"]), tuple(st["deposits"][name][1])], []
    u = {t: utxo_entry(info["address"], v) for t, v in ins}
    u[st["ref"][name]] = utxo_entry(fund, 40_000_000, script_file(name))
    u[c] = utxo_entry(fund, cv)
    uf = os.path.join(WORK, f"{name}-live-{shape}-utxo.json"); json.dump(u, open(uf, "w"), indent=1)
    rep = spend(name, f"live-{shape}", ins, fixed, info["address"], (c, cv, fund), st["ref"][name], uf)
    assert not rep["error"], rep["error"]
    _, tid = sign_out(rep["tx"], f"{name}-{shape}")
    total = sum(v for _, v in ins)
    rep.update(txid=tid, change=[f"{tid}#{len(fixed)}", total - sum(v for _, v in fixed) - rep["fee"]])
    st["spends"][f"{name}-{shape}"] = rep
    json.dump(st, open(STATE, "w"), indent=1)
    return rep


# ---- a spend approved with a real passkey (Touch ID) ------------------------------------------

TOUCHID = "passkey-touchid"
WALLETS[TOUCHID] = dict(domain=b"cardanochest/passkey-wallet/v1", ex=(1_950_000_000, 5_000_000), project=PASSKEY_REPO)

def touchid_setup(xy_hex):
    """The wallet script for the real passkey, then one transaction: its reference script and a deposit."""
    compiled = apply_aiken(bytes.fromhex(xy_hex), TOUCHID)
    json.dump(envelope(compiled), open(script_file(TOUCHID), "w"), indent=1)
    cli("address", "build", "--payment-script-file", script_file(TOUCHID), *MAGIC,
        "--out-file", os.path.join(SCRIPTS, TOUCHID + ".addr"))
    st, fund, info = json.load(open(STATE)), fund_addr(), script_info(TOUCHID)
    tx, fee, change = plain("touchid-fund", [tuple(st["change"])],
                            [(fund, 40_000_000, script_file(TOUCHID)), (info["address"], 100_000_000, None)], fund)
    _, tid = sign_out(tx, "touchid-fund")
    st["touchid"] = dict(xy=xy_hex, ref=f"{tid}#0", deposit=[f"{tid}#1", 100_000_000], fund_tx=[tid, fee])
    st["change"] = [f"{tid}#2", change]
    json.dump(st, open(STATE, "w"), indent=1)
    print(info["address"], info["hash"], tid)

def touchid_tx(red_file, fee, out):
    st, fund = json.load(open(STATE)), fund_addr()
    t, (c, cv) = st["touchid"], st["collateral"]
    dep, val = t["deposit"]
    build(out, TOUCHID, [(dep, red_file, WALLETS[TOUCHID]["ex"])],
          [(fund, 10_000_000), (script_info(TOUCHID)["address"], val - 10_000_000 - fee)], fee, (c, cv, fund), t["ref"])

def touchid_prepare():
    """Fixes the fee (sized for a long clientDataJSON) and the intent the passkey has to approve."""
    st = json.load(open(STATE)); stem = os.path.join(WORK, "touchid")
    big = 2**256 - 1
    open(stem + ".placeholder.cbor", "wb").write(encode(Constr(0, [Constr(0, [bytes(37), bytes(320), bytes(64)] + [big] * 8)])))
    touchid_tx(stem + ".placeholder.cbor", 2_000_000, stem + ".draft")
    fee = min_fee(stem + ".draft", script_info(TOUCHID)["size"])
    touchid_tx(stem + ".placeholder.cbor", fee, stem + ".draft")
    msg = tx_intent(WALLETS[TOUCHID]["domain"], stem + ".draft")
    st["touchid"].update(fee=fee, intent=msg.hex())
    json.dump(st, open(STATE, "w"), indent=1)
    print(msg.hex(), fee)

def touchid_finish(assertion_file):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    st = json.load(open(STATE)); t = st["touchid"]; stem = os.path.join(WORK, "touchid")
    a = json.load(open(assertion_file))
    d = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    auth, cdj, der = d(a["authenticatorData"]), d(a["clientDataJSON"]), d(a["signature"])
    assert json.loads(cdj)["challenge"] == b64url(bytes.fromhex(t["intent"])), "the passkey approved a different challenge"
    x, y = int(t["xy"][:64], 16), int(t["xy"][64:], 16)
    ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key().verify(
        der, auth + hashlib.sha256(cdj).digest(), ec.ECDSA(hashes.SHA256()))      # raises if it's another passkey
    r, s = decode_dss_signature(der)
    open(stem + ".sig.cbor", "wb").write(encode(authorize(auth, cdj, r, s, (x, y))))
    touchid_tx(stem + ".sig.cbor", t["fee"], stem + ".tx")
    assert tx_intent(WALLETS[TOUCHID]["domain"], stem + ".tx").hex() == t["intent"]
    need = min_fee(stem + ".tx", script_info(TOUCHID)["size"]); assert need <= t["fee"], (need, t["fee"])
    fund = fund_addr(); c, cv = st["collateral"]
    u = {t["deposit"][0]: utxo_entry(script_info(TOUCHID)["address"], t["deposit"][1]),
         t["ref"]: utxo_entry(fund, 40_000_000, script_file(TOUCHID)), c: utxo_entry(fund, cv)}
    uf = stem + "-utxo.json"; json.dump(u, open(uf, "w"), indent=1)
    costs, err = evaluate(stem + ".tx", uf)
    assert not err, err
    ex = costs[0]["executionUnits"]
    assert ex["steps"] <= WALLETS[TOUCHID]["ex"][0] and ex["memory"] <= WALLETS[TOUCHID]["ex"][1]
    _, tid = sign_out(stem + ".tx", "touchid-pay")
    t.update(txid=tid, size=tx_size(stem + ".tx"), min_fee=need,
             inputs=[dict(cpu=ex["steps"], mem=ex["memory"], lovelace=costs[0]["lovelaceCost"])],
             client_data_json=cdj.decode(), flags=auth[32])
    json.dump(st, open(STATE, "w"), indent=1)
    print(json.dumps({k: t[k] for k in ("txid", "fee", "min_fee", "size", "inputs", "flags")}))


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "touchid-setup": touchid_setup(sys.argv[2])
    if cmd == "touchid-prepare": touchid_prepare()
    if cmd == "touchid-finish": touchid_finish(sys.argv[2])
    if cmd == "scripts": make_scripts()
    elif cmd == "dry":
        rep = dry(sys.argv[2], sys.argv[3], len(sys.argv) > 4 and sys.argv[4] == "tamper")
        print(json.dumps(rep))
    elif cmd == "live-setup":
        print(json.dumps(live_setup(sys.argv[2], int(sys.argv[3])), indent=1))
    elif cmd == "live":
        rep = live_spend(sys.argv[2], sys.argv[3])
        print(json.dumps({k: rep[k] for k in ("wallet", "shape", "txid", "fee", "size", "inputs")}))
