#!/usr/bin/env python3
"""Wallet v2 on Cardano preprod: one post-quantum key for spending, stake and DRep.

Four wallets: slh2 (cardano-slh-dsa-wallet's v2), falcon2 (cardano-falcon-wallet's v2, ETHFALCON
variant), passkey2 (cardano-passkey-wallet's v2, with cw.py's software P-256 key) and touchid2 (the same
v2 script keyed to a real passkey, approved with Touch ID). The v2 script, with the wallet's key applied, is the wallet's payment credential, stake
credential and DRep credential. This harness builds transactions that register,
delegate, withdraw, vote and deregister with it, signs the v2 intent, and checks every transaction
with the ledger's own script evaluator before it's submitted.

The intent is read from the ledger itself: the transaction is first built with a placeholder
signature, the ledger's evaluator runs it and fails, and its failure report carries the exact
ScriptContext the script saw. The intent is computed from that TxInfo, signed, and the
transaction is rebuilt with the signature; only the redeemer changes, which the intent leaves out.

  cw2.py script [wallet]                 applies the key, writes scripts/<wallet>.{plutus,addr,stake,hash}
  cw2.py dry [wallet]                    every transaction shape on made-up UTxOs, through the evaluator
  cw2.py budget [wallet] [n]             the check's cost over n signatures, for the declared budget
  cw2.py live-build <tip slot>           slh2: six live transactions, chained, each valid for two hours
  cw2.py live-compact <wallet> <tip>     four: setup; register, delegate, DRep and vote delegation
                                         in one; withdraw and vote in one; spend while retiring the
                                         DRep and deregistering
  cw2.py stake-setup <wallet> <tip>      1,000 tADA to the wallet, register its stake credential,
                                         delegate it to REWARD_POOL and its votes to always-abstain
  cw2.py stake-withdraw <wallet> <lovelace> <tip> [submit]
                                         withdraw the reward (dry unless `submit`)
  cw2.py touchid2-setup                  the v2 script for the passkey in live.json, funded
  cw2.py touchid2-prepare                fixes fee and budget, prints the challenge
  cw2.py touchid2-finish <assertion.json>

The wallet defaults to slh2.

Setup and tools as for cw.py, which this imports; it uses the same keys (keys/slh.label,
keys/falcon.json) and reads the collateral and the funding key's change from live.json. live-build writes the signed
transactions to signed/slh2-*.signed; submit them in order: setup, reg-deleg, drep, withdraw, vote,
spend-dereg, each after the one before has confirmed. POOL and ACTION below are what the 9 December
run used: pick a registered pool and a live governance action.
"""
import base64, hashlib, json, os, re, subprocess, sys
import cbor2
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cw
from cw import (cli, run, encode, decode, Constr, Map, slh_sign, envelope, script_file, utxo_entry, fund_addr,
                txid_of, PP, ERA, GENESIS, MAGIC, CLI, SCRIPTS, WORK, OUTBOX, SKEY, WALLETS)

SLH_REPO, FALCON_REPO = cw.SLH_REPO, cw.FALCON_REPO
# The fee is signed, so the budget is declared before the signature exists. A signature that doesn't
# fit is redone with the fee 1 lovelace higher, which changes the intent and so the signature.
KINDS = {
    # Over 40 signatures the check took 1.89-2.13B steps (mean 2.01B, sd 64M) and 2.62-2.83M memory
    # (mean 2.72M, sd 56K): this budget covers about 99% of them.
    "slh2": dict(domain=b"cardanochest/slh-dsa-wallet/v2", sig_len=7856, ex=(2_200_000_000, 2_900_000),
                 program=os.path.join(SLH_REPO, "onchain", "slh_dsa_wallet_v2.uplc"), key="slh", ref_lovelace=20_000_000),
    # Falcon's check barely varies with the signature (see `budget falcon2`).
    "falcon2": dict(domain=b"cardanochest/falcon-wallet/v2", sig_len=2600, ex=(3_800_000_000, 5_350_000),
                    program=os.path.join(FALCON_REPO, "onchain", "falcon_wallet_v2.uplc"), key="falcon",
                    ref_lovelace=25_000_000),
    # The passkey wallet's v2 (Aiken, half-size P-256 check). Its redeemer is an assertion, not bytes;
    # runs that defer carry Delegate and cost more than the hand-written wallets' (18.8-35.1M steps).
    # Over 30 signatures the check took 1.66-1.73B steps (sd 15M) and 4.32-4.48M memory (sd 37K).
    "passkey2": dict(domain=b"cardanochest/passkey-wallet/v2", ex=(1_780_000_000, 4_600_000), key="passkey",
                     ref_lovelace=20_000_000, defer_ex=(45_000_000, 130_000)),
    # The same v2 script keyed to Nate's own passkey (Touch ID, created on localhost:8765). One tap, so no
    # retries: the budget has room over the software-key runs for a longer clientDataJSON.
    "touchid2": dict(domain=b"cardanochest/passkey-wallet/v2", ex=(2_000_000_000, 5_200_000), key="touchid",
                     ref_lovelace=20_000_000, defer_ex=(45_000_000, 130_000)),
}
NAME = DOMAIN = None
def use(kind):
    global NAME, DOMAIN
    NAME, DOMAIN = kind, KINDS[kind]["domain"]
    WALLETS[kind] = KINDS[kind]
use("slh2")
def wallet_pk():
    k = KINDS[NAME]["key"]
    if k == "slh": return slh_sign([])[0]
    if k == "falcon": return cw.falcon_pk()
    if k == "touchid": return bytes.fromhex(json.load(open(cw.STATE))["touchid"]["xy"])
    x, y = cw.passkey_software()[1]
    return x.to_bytes(32, "big") + y.to_bytes(32, "big")
def wallet_sign(msg):
    """The redeemer of the run that checks: a signature, or a passkey assertion."""
    k = KINDS[NAME]["key"]
    if k == "slh": return slh_sign([msg])[1][0]
    if k == "falcon": return cw.falcon_sign(msg, "keccak")
    return cw.passkey_sign(msg)
def placeholder_redeemer():
    if KINDS[NAME]["key"] == "touchid":                  # sized for Chrome's longest clientDataJSON
        return Constr(0, [Constr(0, [bytes(37), bytes(320), bytes(64)] + [2**256 - 1] * 8)])
    return cw.placeholder("passkey") if KINDS[NAME]["key"] == "passkey" else bytes(KINDS[NAME]["sig_len"])
def defer_ex(): return KINDS[NAME].get("defer_ex", DEFER_EX)
def tampered(red):
    if isinstance(red, bytes): return red[:100] + bytes([red[100] ^ 1]) + red[101:]
    a = list(red.fields[0].fields); sig = bytearray(a[2]); sig[40] ^= 1; a[2] = bytes(sig)
    return Constr(0, [Constr(0, a)])

def apply_script(pk):
    if KINDS[NAME]["key"] not in ("passkey", "touchid"): return cw.apply_uplc(NAME, pk)
    proj = cw.WALLETS["passkey"]["project"]
    out = os.path.join(WORK, NAME + "-blueprint.json")
    run([cw.AIKEN, "blueprint", "apply", "-i", "plutus.json", "-o", out, "-m", "wallet_v2", "-v", "wallet_v2",
         cbor2.dumps(pk).hex()], cwd=proj)
    bp = json.load(open(out))
    return bytes.fromhex(next(v for v in bp["validators"] if v["title"] == "wallet_v2.wallet_v2.else")["compiledCode"])
DEFER_EX = (20_000_000, 45_000)            # a run that defers: 6.8-13.2M steps, 18.5-31.6K memory measured
SIGNED_FIELDS = [2, 3, 4, 5, 6, 7, 12, 13, 15]       # TxInfo fields after the input refs, in order
STATE2 = os.path.join(os.path.dirname(os.path.abspath(__file__)), "live2.json")      # the slh2 run
def state_file(): return STATE2 if NAME == "slh2" else STATE2.replace("live2.json", f"live2-{NAME}.json")

def p(*a): return os.path.join(SCRIPTS, NAME + "".join(a))

# ---- the script ----------------------------------------------------------------------------------

def make_script():
    pk = wallet_pk()
    compiled = apply_script(pk)
    json.dump(envelope(compiled), open(p(".plutus"), "w"), indent=1)
    cli("address", "build", "--payment-script-file", p(".plutus"), "--stake-script-file", p(".plutus"), *MAGIC,
        "--out-file", p(".addr"))
    cli("stake-address", "build", "--stake-script-file", p(".plutus"), *MAGIC, "--out-file", p(".stake"))
    h = run([CLI, "hash", "script", "--script-file", p(".plutus")]).strip()
    assert h == hashlib.blake2b(b"\x03" + compiled, digest_size=28).hexdigest()
    open(p(".hash"), "w").write(h)
    print(f"pk {pk.hex()[:64]}... ({len(pk)} B)\nscript {len(compiled)} B, hash {h}\naddress {open(p('.addr')).read().strip()}\n"
          f"stake {open(p('.stake')).read().strip()}")

def info():
    env = json.load(open(p(".plutus")))
    compiled = cbor2.loads(bytes.fromhex(env["cborHex"]))
    return dict(size=len(compiled), hash=open(p(".hash")).read().strip(), address=open(p(".addr")).read().strip(),
                stake=open(p(".stake")).read().strip())

# ---- certificates and votes, made by cardano-cli -----------------------------------------------

def cert(kind, out, pool=None):
    s, h = ["--stake-script-file", p(".plutus")], info()["hash"]
    args = {
        "reg": ["stake-address", "registration-certificate", *s, "--key-reg-deposit-amt", "2000000"],
        "deleg": ["stake-address", "stake-delegation-certificate", *s, "--stake-pool-id", pool or ""],
        "drep-reg": ["governance", "drep", "registration-certificate", "--drep-script-hash", h,
                     "--key-reg-deposit-amt", "500000000"],
        "vote-deleg": ["stake-address", "vote-delegation-certificate", *s, "--drep-script-hash", h],
        "drep-unreg": ["governance", "drep", "retirement-certificate", "--drep-script-hash", h,
                       "--deposit-amt", "500000000"],
        "unreg": ["stake-address", "deregistration-certificate", *s, "--key-reg-deposit-amt", "2000000"],
        "abstain": ["stake-address", "vote-delegation-certificate", *s, "--always-abstain"],
    }[kind]
    cli(*args, "--out-file", out)
    return out

def vote_file(action, out, choice="--abstain"):
    txid, ix = action.split("#")
    cli("governance", "vote", "create", choice, "--governance-action-tx-id", txid, "--governance-action-index", ix,
        "--drep-script-hash", info()["hash"], "--out-file", out)
    return out

# ---- the intent, from the ledger's own ScriptContext -------------------------------------------

def intent_v2(tx_info):
    f = tx_info.fields
    return hashlib.blake2b(DOMAIN + encode([[i.fields[0] for i in f[0]]] + [f[k] for k in SIGNED_FIELDS]),
                           digest_size=32).digest()

def evaluate_raw(tx_file, utxo_file):
    r = subprocess.run([CLI, "conway", "transaction", "calculate-plutus-script-cost", "offline", "--genesis-file",
                        GENESIS, "--era-history-file", ERA, "--utxo-file", utxo_file, "--protocol-params-file", PP,
                        "--tx-file", tx_file], capture_output=True, text=True)
    return r.returncode, r.stdout, r.stderr

def contexts_from_failure(err):
    """The ScriptContexts in the evaluator's failure report (base64 CBOR of the script's arguments)."""
    out = []
    for m in re.finditer(r"[A-Za-z0-9+/=]{200,}", err):
        try: d = decode(base64.b64decode(m.group(0)))
        except Exception: continue
        if isinstance(d, list) and d and isinstance(d[-1], Constr): d = d[-1]
        if isinstance(d, Constr) and d.tag == 0 and len(d.fields) == 3: out.append(d)
    return out

# ---- building a transaction ------------------------------------------------------------------

def build(out, plan, sig_red, ex, fee):
    """plan: key_ins [txin], spends [txin], certs [file], wdrls [(stake address, lovelace)],
    votes [file], outputs [(address, lovelace)], collateral (txin, lovelace, return address), ref,
    signer ('spend', i) / ('cert', i) / ('wdrl', i) / ('vote', i), validity (slot or None).
    The signer's redeemer is sig_red with budget ex; every other wallet purpose defers."""
    defer = os.path.join(WORK, "v2.defer.cbor")
    open(defer, "wb").write(encode(cw.DELEGATE if KINDS[NAME]["key"] in ("passkey", "touchid", "lms") else b""))
    def red(kind, i): return (sig_red, ex) if plan["signer"] == (kind, i) else (defer, defer_ex())
    ref = plan["ref"]
    args = ["transaction", "build-raw"]
    for t in plan.get("key_ins", []): args += ["--tx-in", t]
    for i, t in enumerate(plan.get("spends", [])):
        r, (c, m) = red("spend", i)
        args += ["--tx-in", t, "--spending-tx-in-reference", ref, "--spending-plutus-script-v3",
                 "--spending-reference-tx-in-redeemer-cbor-file", r, "--spending-reference-tx-in-execution-units", f"({c},{m})"]
    for i, cf in enumerate(plan.get("certs", [])):
        r, (c, m) = red("cert", i)
        args += ["--certificate-file", cf, "--certificate-tx-in-reference", ref, "--certificate-plutus-script-v3",
                 "--certificate-reference-tx-in-redeemer-cbor-file", r, "--certificate-reference-tx-in-execution-units", f"({c},{m})"]
    for i, (sa, amt) in enumerate(plan.get("wdrls", [])):
        r, (c, m) = red("wdrl", i)
        args += ["--withdrawal", f"{sa}+{amt}", "--withdrawal-tx-in-reference", ref, "--withdrawal-plutus-script-v3",
                 "--withdrawal-reference-tx-in-redeemer-cbor-file", r, "--withdrawal-reference-tx-in-execution-units", f"({c},{m})"]
    for i, vf in enumerate(plan.get("votes", [])):
        r, (c, m) = red("vote", i)
        args += ["--vote-file", vf, "--vote-tx-in-reference", ref, "--vote-plutus-script-v3",
                 "--vote-reference-tx-in-redeemer-cbor-file", r, "--vote-reference-tx-in-execution-units", f"({c},{m})"]
    ct, cv, ca = plan["collateral"]
    args += ["--tx-in-collateral", ct, "--tx-total-collateral", "5000000", "--tx-out-return-collateral", f"{ca}+{cv - 5_000_000}"]
    outs = plan["outputs"](fee)
    for o in outs:
        args += ["--tx-out", f"{o[0]}+{o[1]}"] + (["--tx-out-inline-datum-cbor-file", o[2]] if len(o) > 2 else [])
    if plan.get("validity"): args += ["--invalid-hereafter", str(plan["validity"])]
    args += ["--fee", fee, "--protocol-params-file", PP, "--out-file", out]
    cli(*args)

def min_fee(tx_file):
    return json.loads(cli("transaction", "calculate-min-fee", "--tx-body-file", tx_file, "--protocol-params-file", PP,
                          "--witness-count", "1", "--reference-script-size", info()["size"]))["fee"]

def costs_of(stdout):
    return [dict(cpu=c["executionUnits"]["steps"], mem=c["executionUnits"]["memory"], lovelace=c["lovelaceCost"])
            for c in json.loads(stdout)]

def one_pass(stem, plan, utxo_file, ex, bump=0, tamper=False):
    """Fixes the fee for budget ex, reads the intent from the ledger, signs, rebuilds, evaluates."""
    ph = stem + ".placeholder.cbor"; open(ph, "wb").write(encode(placeholder_redeemer()))
    build(stem + ".draft", plan, ph, ex, 2_000_000)
    fee = min_fee(stem + ".draft") + bump
    build(stem + ".draft", plan, ph, ex, fee)
    code, out, err = evaluate_raw(stem + ".draft", utxo_file)
    assert code != 0, "the placeholder signature passed"
    ctxs = contexts_from_failure(err)
    assert len(ctxs) == 1, f"{len(ctxs)} contexts in the failure report: {err[-1500:]}"
    msg = intent_v2(ctxs[0].fields[0])
    sig = wallet_sign(msg)
    if tamper: sig = tampered(sig)
    sr = stem + ".sig.cbor"; open(sr, "wb").write(encode(sig))
    build(stem + ".tx", plan, sr, ex, fee)
    assert min_fee(stem + ".tx") <= fee
    code, out, err = evaluate_raw(stem + ".tx", utxo_file)
    rep = dict(intent=msg.hex(), fee=fee, bump=bump, declared=list(ex), tx=stem + ".tx", purpose=ctxs[0].fields[2].tag,
               size=len(json.load(open(stem + ".tx"))["cborHex"]) // 2, error=err[-2000:] if code else None)
    if not code:
        rep["costs"] = sorted(costs_of(out), key=lambda c: -c["cpu"])
        assert all(c["cpu"] <= defer_ex()[0] and c["mem"] <= defer_ex()[1] for c in rep["costs"][1:]), rep["costs"]
    return rep

def make_tx(tag, plan, utxo_file, tamper=False):
    stem = os.path.join(WORK, f"{NAME}-{tag}")
    ex = WALLETS[NAME]["ex"]
    for bump in range(20):
        rep = one_pass(stem, plan, utxo_file, ex, bump, tamper)
        if rep["error"]: return dict(rep, tag=tag)          # the script failed
        top = rep["costs"][0]                               # the evaluator reports the cost, not the overrun
        if top["cpu"] <= ex[0] and top["mem"] <= ex[1]: return dict(rep, tag=tag)
    raise RuntimeError("no signature fitted the budget in 20 tries")

# ---- dry runs on made-up UTxOs ---------------------------------------------------------------

def dry():
    i, fund = info(), fund_addr()
    W, R, C, F = "a1" * 32, "b2" * 32, "c3" * 32, "d4" * 32
    utxo = {f"{W}#0": utxo_entry(i["address"], 600_000_000), f"{W}#1": utxo_entry(i["address"], 50_000_000),
            f"{R}#0": utxo_entry(fund, 40_000_000, p(".plutus")), f"{C}#0": utxo_entry(fund, 20_000_000),
            f"{F}#0": utxo_entry(fund, 9_000_000_000)}
    uf = os.path.join(WORK, f"{NAME}-dry-utxo.json"); json.dump(utxo, open(uf, "w"), indent=1)
    pool = "pool1qp2xfc2eml6ut7xvy20rlvc7vwxej0a5c07emt4v3nr3xju7rw0"
    action = "c079a664e1a82176391a1a6480bfc0c6c2ef0617c0af00f3938335e57f4932e1#0"
    d = lambda n: os.path.join(WORK, f"{NAME}-dry-{n}")
    col = (f"{C}#0", 20_000_000, fund)
    base = dict(ref=f"{R}#0", collateral=col)
    def from_fund(total, deposits):
        return lambda fee: [(fund, total - deposits - fee)]
    plans = {
        "pay": dict(base, spends=[f"{W}#1"], signer=("spend", 0), validity=141_200_000,
                    outputs=lambda fee: [(fund, 10_000_000), (i["address"], 40_000_000 - fee)]),
        "reg-deleg": dict(base, key_ins=[f"{F}#0"], certs=[cert("reg", d("reg.cert")), cert("deleg", d("deleg.cert"), pool)],
                          signer=("cert", 0), outputs=from_fund(9_000_000_000, 2_000_000)),
        "drep": dict(base, key_ins=[f"{F}#0"], certs=[cert("drep-reg", d("drep.cert")), cert("vote-deleg", d("vdeleg.cert"))],
                     signer=("cert", 0), outputs=from_fund(9_000_000_000, 500_000_000)),
        "withdraw": dict(base, key_ins=[f"{F}#0"], wdrls=[(i["stake"], 0)], signer=("wdrl", 0),
                         outputs=from_fund(9_000_000_000, 0)),
        "vote": dict(base, key_ins=[f"{F}#0"], votes=[vote_file(action, d("abstain.vote"))], signer=("vote", 0),
                     outputs=from_fund(9_000_000_000, 0)),
        "spend-dereg": dict(base, spends=[f"{W}#0"], certs=[cert("drep-unreg", d("drep-unreg.cert")), cert("unreg", d("unreg.cert"))],
                            signer=("spend", 0), outputs=lambda fee: [(i["address"], 600_000_000 + 502_000_000 - fee)]),
    }
    reps = {}
    for tag, plan in plans.items():
        rep = make_tx("dry-" + tag, plan, uf)
        reps[tag] = rep
        if rep["error"]: print(tag, "ERROR", rep["error"][-800:]); continue
        print(f"{tag:12} purpose {rep['purpose']}  fee {rep['fee']:,} (+{rep['bump']})  size {rep['size']:,}  "
              + "  ".join(f"({c['cpu']:,} {c['mem']:,})" for c in rep["costs"]))
    rep = make_tx("dry-vote-tampered", plans["vote"], uf, tamper=True)
    print("vote, tampered signature:", "rejected" if rep["error"] else "ACCEPTED")
    json.dump(reps, open(os.path.join(WORK, f"{NAME}-dry.json"), "w"), indent=1)


# ---- live on preprod ---------------------------------------------------------------------------

POOL = "pool1qp2xfc2eml6ut7xvy20rlvc7vwxej0a5c07emt4v3nr3xju7rw0"
ACTION = "c079a664e1a82176391a1a6480bfc0c6c2ef0617c0af00f3938335e57f4932e1#0"     # an InfoAction, live to epoch 334

def live_build(tip_slot):
    """Six transactions, chained through the funding key's change, all signed and evaluated here:
    setup (reference script, 100 tADA to the wallet), register + delegate to a pool, register a DRep +
    delegate the wallet's votes to it, withdraw zero, vote, then spend from the wallet while retiring
    the DRep and deregistering the stake credential. Each is valid for two hours from tip_slot."""
    assert NAME == "slh2", "live-build is the slh2 run; use live-compact for the others"
    st = json.load(open(cw.STATE))
    fund, i = fund_addr(), info()
    col_in, col_val = st["collateral"]
    c_in, c_val = st["change"]
    validity = tip_slot + 7200
    tx0, fee0, ch0 = cw.plain("slh2-setup", [(c_in, c_val)],
                              [(fund, 20_000_000, p(".plutus")), (i["address"], 100_000_000, None)], fund)
    _, id0 = cw.sign_out(tx0, "slh2-setup")
    ref, wallet_in, change = f"{id0}#0", (f"{id0}#1", 100_000_000), (f"{id0}#2", ch0)
    rec = dict(script=i, setup=dict(txid=id0, fee=fee0), ref=ref, wallet_in=list(wallet_in), validity=validity,
               pool=POOL, action=ACTION, txs={})
    d = lambda n: os.path.join(WORK, f"slh2-live-{n}")
    col = (col_in, col_val, fund)
    def utxo(extra):
        u = {ref: utxo_entry(fund, 20_000_000, p(".plutus")), col_in: utxo_entry(fund, col_val)}
        u.update(extra)
        uf = d("utxo.json"); json.dump(u, open(uf, "w"), indent=1); return uf
    steps = [
        ("reg-deleg", dict(certs=[cert("reg", d("reg.cert")), cert("deleg", d("deleg.cert"), POOL)], signer=("cert", 0)), 2_000_000),
        ("drep", dict(certs=[cert("drep-reg", d("drep.cert")), cert("vote-deleg", d("vdeleg.cert"))], signer=("cert", 0)), 500_000_000),
        ("withdraw", dict(wdrls=[(i["stake"], 0)], signer=("wdrl", 0)), 0),
        ("vote", dict(votes=[vote_file(ACTION, d("abstain.vote"))], signer=("vote", 0)), 0),
    ]
    for tag, extra, deposit in steps:
        cin, cval = change
        plan = dict(ref=ref, collateral=col, key_ins=[cin], validity=validity,
                    outputs=lambda fee, cval=cval, deposit=deposit: [(fund, cval - deposit - fee)], **extra)
        rep = make_tx("live-" + tag, plan, utxo({cin: utxo_entry(fund, cval)}))
        assert not rep["error"], rep["error"]
        _, rep["txid"] = cw.sign_out(rep["tx"], "slh2-" + tag)
        rec["txs"][tag] = rep
        change = (f"{rep['txid']}#0", cval - deposit - rep["fee"])
    plan = dict(ref=ref, collateral=col, spends=[wallet_in[0]], validity=validity, signer=("spend", 0),
                certs=[cert("drep-unreg", d("drep-unreg.cert")), cert("unreg", d("unreg.cert"))],
                outputs=lambda fee: [(fund, wallet_in[1] + 502_000_000 - fee)])
    rep = make_tx("live-spend-dereg", plan, utxo({wallet_in[0]: utxo_entry(i["address"], wallet_in[1])}))
    assert not rep["error"], rep["error"]
    _, rep["txid"] = cw.sign_out(rep["tx"], "slh2-spend-dereg")
    rec["txs"]["spend-dereg"] = rep
    rec["change"] = [f"{change[0]}", change[1]]
    rec["returned"] = [f"{rep['txid']}#0", wallet_in[1] + 502_000_000 - rep["fee"]]
    json.dump(rec, open(state_file(), "w"), indent=1)
    for tag, r in rec["txs"].items():
        print(f"{tag:12} {r['txid']}  fee {r['fee']:,}  size {r['size']:,}  "
              + "  ".join(f"({c['cpu']:,} {c['mem']:,})" for c in r["costs"]))
    print("setup", id0, fee0)


def budget(n=20):
    """The check's cost over n signatures (fresh intents: the fee steps by 1 lovelace), on the
    withdrawal shape with made-up UTxOs. Run dry first, for its UTxO file."""
    import statistics
    i, fund = info(), fund_addr()
    uf = os.path.join(WORK, f"{NAME}-dry-utxo.json")
    R, C, F = "b2" * 32, "c3" * 32, "d4" * 32
    plan = dict(ref=f"{R}#0", collateral=(f"{C}#0", 20_000_000, fund), key_ins=[f"{F}#0"], wdrls=[(i["stake"], 0)],
                signer=("wdrl", 0), outputs=lambda f: [(fund, 9_000_000_000 - f)])
    stem = os.path.join(WORK, f"{NAME}-budget")
    ex = (9_000_000_000, 15_000_000)
    ph = stem + ".ph.cbor"; open(ph, "wb").write(encode(placeholder_redeemer()))
    cpus, mems = [], []
    for k in range(n):
        build(stem + ".draft", plan, ph, ex, 900_000 + k)
        _, _, err = evaluate_raw(stem + ".draft", uf)
        sig = wallet_sign(intent_v2(contexts_from_failure(err)[0].fields[0]))
        sr = stem + ".sig.cbor"; open(sr, "wb").write(encode(sig))
        build(stem + ".tx", plan, sr, ex, 900_000 + k)
        code, out, err = evaluate_raw(stem + ".tx", uf)
        assert code == 0, err[-500:]
        c = costs_of(out)[0]; cpus.append(c["cpu"]); mems.append(c["mem"])
    f = lambda v: f"min {min(v):,} max {max(v):,} mean {statistics.mean(v):,.0f} sd {statistics.stdev(v):,.0f}"
    print(f"{NAME}, {n} signatures\n  cpu {f(cpus)}\n  mem {f(mems)}\n  declared {KINDS[NAME]['ex']}")

def live_compact(tip_slot):
    """Four transactions, chained through the funding key's change, all signed and evaluated here:
    setup (reference script, 100 tADA to the wallet); register the stake credential, delegate it to a
    pool, register the DRep and delegate the wallet's votes to it, in one transaction (certificate 0
    checks, the other three defer); withdraw zero and vote, in one (the withdrawal checks, the vote
    defers); spend from the wallet while retiring the DRep and deregistering (the spend checks)."""
    st = json.load(open(cw.STATE))
    fund, i = fund_addr(), info()
    col_in, col_val = st["collateral"]
    c_in, c_val = st["change"]
    validity = tip_slot + 7200
    ref_val = KINDS[NAME]["ref_lovelace"]
    tx0, fee0, ch0 = cw.plain(f"{NAME}-setup", [(c_in, c_val)],
                              [(fund, ref_val, p(".plutus")), (i["address"], 100_000_000, None)], fund)
    _, id0 = cw.sign_out(tx0, f"{NAME}-setup")
    ref, wallet_in, change = f"{id0}#0", (f"{id0}#1", 100_000_000), (f"{id0}#2", ch0)
    rec = dict(script=i, setup=dict(txid=id0, fee=fee0), ref=ref, wallet_in=list(wallet_in), validity=validity,
               pool=POOL, action=ACTION, txs={})
    d = lambda n: os.path.join(WORK, f"{NAME}-live-{n}")
    col = (col_in, col_val, fund)
    def utxo(extra):
        u = {ref: utxo_entry(fund, ref_val, p(".plutus")), col_in: utxo_entry(fund, col_val)}
        u.update(extra)
        uf = d("utxo.json"); json.dump(u, open(uf, "w"), indent=1); return uf
    steps = [
        ("certs", dict(certs=[cert("reg", d("reg.cert")), cert("deleg", d("deleg.cert"), POOL),
                              cert("drep-reg", d("drep.cert")), cert("vote-deleg", d("vdeleg.cert"))],
                       signer=("cert", 0)), 502_000_000),
        ("withdraw-vote", dict(wdrls=[(i["stake"], 0)], votes=[vote_file(ACTION, d("abstain.vote"))],
                               signer=("wdrl", 0)), 0),
    ]
    for tag, extra, deposit in steps:
        cin, cval = change
        plan = dict(ref=ref, collateral=col, key_ins=[cin], validity=validity,
                    outputs=lambda fee, cval=cval, deposit=deposit: [(fund, cval - deposit - fee)], **extra)
        rep = make_tx("live-" + tag, plan, utxo({cin: utxo_entry(fund, cval)}))
        assert not rep["error"], rep["error"]
        _, rep["txid"] = cw.sign_out(rep["tx"], f"{NAME}-{tag}")
        rec["txs"][tag] = rep
        change = (f"{rep['txid']}#0", cval - deposit - rep["fee"])
    plan = dict(ref=ref, collateral=col, spends=[wallet_in[0]], validity=validity, signer=("spend", 0),
                certs=[cert("drep-unreg", d("drep-unreg.cert")), cert("unreg", d("unreg.cert"))],
                outputs=lambda fee: [(fund, wallet_in[1] + 502_000_000 - fee)])
    rep = make_tx("live-spend-dereg", plan, utxo({wallet_in[0]: utxo_entry(i["address"], wallet_in[1])}))
    assert not rep["error"], rep["error"]
    _, rep["txid"] = cw.sign_out(rep["tx"], f"{NAME}-spend-dereg")
    rec["txs"]["spend-dereg"] = rep
    rec["change"] = [change[0], change[1]]
    rec["returned"] = [f"{rep['txid']}#0", wallet_in[1] + 502_000_000 - rep["fee"]]
    json.dump(rec, open(state_file(), "w"), indent=1)
    for tag, r in rec["txs"].items():
        print(f"{tag:14} {r['txid']}  fee {r['fee']:,} (+{r['bump']})  size {r['size']:,}  "
              + "  ".join(f"({c['cpu']:,} {c['mem']:,})" for c in r["costs"]))
    print("setup", id0, fee0)

REWARD_POOL = "pool13la5erny3srx9u4fz9tujtl2490350f89r4w4qjhk0vdjmuv78v"   # ALFA: 0% margin, ~39.6M tADA active, blocks every epoch
STAKE = 1_000_000_000

def stake_setup(tip_slot):
    """For a non-zero reward withdrawal. One transaction, paid by the funding key: 1,000 tADA to the
    wallet's address (its own staking credential), register that credential, delegate it to a block-
    producing pool and its votes to always-abstain. Certificate 0 checks, the other two defer. The
    reference script is the one the live_compact run left at the funding address."""
    st, rec0 = json.load(open(cw.STATE)), json.load(open(state_file()))
    fund, i = fund_addr(), info()
    col_in, col_val = st["collateral"]
    c_in, c_val = st["change"]
    ref, ref_val = rec0["ref"], KINDS[NAME]["ref_lovelace"]
    d = lambda n: os.path.join(WORK, f"{NAME}-stake-{n}")
    u = {ref: utxo_entry(fund, ref_val, p(".plutus")), col_in: utxo_entry(fund, col_val), c_in: utxo_entry(fund, c_val)}
    uf = d("utxo.json"); json.dump(u, open(uf, "w"), indent=1)
    plan = dict(ref=ref, collateral=(col_in, col_val, fund), key_ins=[c_in], validity=tip_slot + 7200, signer=("cert", 0),
                certs=[cert("reg", d("reg.cert")), cert("deleg", d("deleg.cert"), REWARD_POOL), cert("abstain", d("abstain.cert"))],
                outputs=lambda fee: [(i["address"], STAKE), (fund, c_val - STAKE - 2_000_000 - fee)])
    rep = make_tx("stake-setup", plan, uf)
    assert not rep["error"], rep["error"]
    _, rep["txid"] = cw.sign_out(rep["tx"], f"{NAME}-stake-setup")
    rec = dict(script=i, ref=ref, pool=REWARD_POOL, stake_in=[f"{rep['txid']}#0", STAKE],
               change=[f"{rep['txid']}#1", c_val - STAKE - 2_000_000 - rep["fee"]], setup=rep)
    json.dump(rec, open(state_file().replace(".json", "-stake.json"), "w"), indent=1)
    print(rep["txid"], "fee", rep["fee"], "bump", rep["bump"], "size", rep["size"],
          "  ".join(f"({c['cpu']:,} {c['mem']:,})" for c in rep["costs"]))

def stake_withdraw(amount, tip_slot, submit_name=None):
    """Withdraws the reward (amount, from `query stake-address-info`) to the funding address: the
    withdrawal's Rewarding run checks. The fee comes from the funding key's change."""
    st, rec = json.load(open(cw.STATE)), json.load(open(state_file().replace(".json", "-stake.json")))
    fund, i = fund_addr(), info()
    (col_in, col_val), (c_in, c_val) = st["collateral"], st["change"]
    u = {rec["ref"]: utxo_entry(fund, KINDS[NAME]["ref_lovelace"], p(".plutus")), col_in: utxo_entry(fund, col_val),
         c_in: utxo_entry(fund, c_val)}
    uf = os.path.join(WORK, f"{NAME}-withdraw-utxo.json"); json.dump(u, open(uf, "w"), indent=1)
    plan = dict(ref=rec["ref"], collateral=(col_in, col_val, fund), key_ins=[c_in], validity=tip_slot + 7200,
                wdrls=[(i["stake"], amount)], signer=("wdrl", 0), outputs=lambda fee: [(fund, c_val + amount - fee)])
    rep = make_tx(f"withdraw-{amount}", plan, uf)
    assert not rep["error"], rep["error"]
    if submit_name:
        _, rep["txid"] = cw.sign_out(rep["tx"], submit_name)
        rec["withdraw"] = dict(rep, amount=amount); json.dump(rec, open(state_file().replace(".json", "-stake.json"), "w"), indent=1)
        st["change"] = [f"{rep['txid']}#0", c_val + amount - rep["fee"]]; json.dump(st, open(cw.STATE, "w"), indent=1)
    print(rep.get("txid", "(dry)"), "fee", rep["fee"], "purpose", rep["purpose"],
          "  ".join(f"({c['cpu']:,} {c['mem']:,})" for c in rep["costs"]))

# ---- a v2 spend approved with Nate's passkey (Touch ID) ---------------------------------------

def touchid2_setup():
    """The v2 script for the real passkey; one transaction: its reference script and 100 tADA to it."""
    use("touchid2"); make_script()
    st, fund, i = json.load(open(cw.STATE)), fund_addr(), info()
    tx, fee, change = cw.plain("touchid2-setup", [tuple(st["change"])],
                               [(fund, KINDS[NAME]["ref_lovelace"], p(".plutus")), (i["address"], 100_000_000, None)], fund)
    _, tid = cw.sign_out(tx, "touchid2-setup")
    st["change"] = [f"{tid}#2", change]
    st["other_fund_utxos"]["touchid2-ref-script"] = [f"{tid}#0", KINDS[NAME]["ref_lovelace"]]
    json.dump(st, open(cw.STATE, "w"), indent=1)
    json.dump(dict(script=i, setup=dict(txid=tid, fee=fee), ref=f"{tid}#0", wallet_in=[f"{tid}#1", 100_000_000]),
              open(state_file(), "w"), indent=1)
    print(i["address"], i["hash"], tid, fee)

def touchid2_plan():
    st, rec, fund = json.load(open(cw.STATE)), json.load(open(state_file())), fund_addr()
    (w_in, w_val), (c_in, c_val) = rec["wallet_in"], st["collateral"]
    u = {rec["ref"]: utxo_entry(fund, KINDS[NAME]["ref_lovelace"], p(".plutus")), c_in: utxo_entry(fund, c_val),
         w_in: utxo_entry(info()["address"], w_val)}
    uf = os.path.join(WORK, "touchid2-utxo.json"); json.dump(u, open(uf, "w"), indent=1)
    # No validity bound, so the tap can come any time while the wallet's UTxO is unspent.
    plan = dict(ref=rec["ref"], collateral=(c_in, c_val, fund), spends=[w_in], signer=("spend", 0),
                outputs=lambda fee: [(fund, w_val - fee)])
    return rec, plan, uf

def touchid2_prepare():
    """Fixes the fee and budget, then prints the intent the passkey has to approve."""
    use("touchid2"); rec, plan, uf = touchid2_plan()
    stem = os.path.join(WORK, "touchid2"); ex = KINDS[NAME]["ex"]
    ph = stem + ".placeholder.cbor"; open(ph, "wb").write(encode(placeholder_redeemer()))
    build(stem + ".draft", plan, ph, ex, 2_000_000)
    fee = min_fee(stem + ".draft")
    build(stem + ".draft", plan, ph, ex, fee)
    code, out, err = evaluate_raw(stem + ".draft", uf)
    assert code != 0, "the placeholder passed"
    ctxs = contexts_from_failure(err); assert len(ctxs) == 1, err[-1500:]
    msg = intent_v2(ctxs[0].fields[0])
    rec.update(fee=fee, declared=list(ex), intent=msg.hex()); json.dump(rec, open(state_file(), "w"), indent=1)
    print(f"challenge {msg.hex()}\nfee {fee:,}  declared {ex}")

def touchid2_finish(assertion_file):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    use("touchid2"); rec, plan, uf = touchid2_plan(); stem = os.path.join(WORK, "touchid2")
    a = json.load(open(assertion_file))
    d = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    auth, cdj, der = d(a["authenticatorData"]), d(a["clientDataJSON"]), d(a["signature"])
    assert json.loads(cdj)["challenge"] == cw.b64url(bytes.fromhex(rec["intent"])), "a different challenge"
    xy = wallet_pk(); Q = (int.from_bytes(xy[:32], "big"), int.from_bytes(xy[32:], "big"))
    ec.EllipticCurvePublicNumbers(*Q, ec.SECP256R1()).public_key().verify(
        der, auth + hashlib.sha256(cdj).digest(), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    sr = stem + ".sig.cbor"; open(sr, "wb").write(encode(cw.authorize(auth, cdj, r, s, Q)))
    build(stem + ".tx", plan, sr, tuple(rec["declared"]), rec["fee"])
    need = min_fee(stem + ".tx"); assert need <= rec["fee"], (need, rec["fee"])
    code, out, err = evaluate_raw(stem + ".tx", uf)
    assert not code, err[-2000:]
    costs = costs_of(out); c = costs[0]
    assert c["cpu"] <= rec["declared"][0] and c["mem"] <= rec["declared"][1], c
    _, tid = cw.sign_out(stem + ".tx", "touchid2-spend")
    rec["spend"] = dict(txid=tid, fee=rec["fee"], min_fee=need, costs=costs, flags=auth[32], client_data_json=cdj.decode(),
                        size=len(json.load(open(stem + ".tx"))["cborHex"]) // 2)
    json.dump(rec, open(state_file(), "w"), indent=1)
    print(json.dumps(rec["spend"], indent=1))

if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "live-build": live_build(int(sys.argv[2]))
    elif cmd == "live-compact": use(sys.argv[2]); live_compact(int(sys.argv[3]))
    elif cmd == "touchid2-setup": touchid2_setup()
    elif cmd == "touchid2-prepare": touchid2_prepare()
    elif cmd == "touchid2-finish": touchid2_finish(sys.argv[2])
    elif cmd == "stake-withdraw":                           # stake-withdraw <wallet> <lovelace> <tip> [submit]
        use(sys.argv[2]); stake_withdraw(int(sys.argv[3]), int(sys.argv[4]),
                                         f"{sys.argv[2]}-withdraw" if sys.argv[5:] == ["submit"] else None)
    elif cmd == "stake-setup": use(sys.argv[2]); stake_setup(int(sys.argv[3]))
    elif cmd in ("script", "dry", "budget"):
        if len(sys.argv) > 2: use(sys.argv[2])
        if cmd == "script": make_script()
        elif cmd == "dry": dry()
        else: budget(int(sys.argv[3]) if len(sys.argv) > 3 else 20)
    else: print(__doc__)
