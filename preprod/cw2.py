#!/usr/bin/env python3
"""The SLH-DSA wallet v2 on Cardano preprod: one post-quantum key for spending, stake and DRep.

The v2 script (slh_dsa_wallet_v2.uplc, with the wallet's key applied) is the wallet's payment
credential, stake credential and DRep credential. This harness builds transactions that register,
delegate, withdraw, vote and deregister with it, signs the v2 intent, and checks every transaction
with the ledger's own script evaluator before it's submitted.

The intent is read from the ledger itself: the transaction is first built with a placeholder
signature, the ledger's evaluator runs it and fails, and its failure report carries the exact
ScriptContext the script saw. The intent is computed from that TxInfo, signed, and the
transaction is rebuilt with the signature; only the redeemer changes, which the intent leaves out.

  cw2.py script                     applies the key, writes scripts/slh2.{plutus,addr,stake,hash}
  cw2.py dry                        every transaction shape on made-up UTxOs, through the evaluator
  cw2.py live-build <tip slot>      the six live transactions, chained, each valid for two hours

Setup and tools as for cw.py, which this imports; it uses the same SLH-DSA key (keys/slh.label) and
reads the collateral and the funding key's change from live.json. live-build writes the signed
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

NAME = "slh2"
DOMAIN = b"cardanochest/slh-dsa-wallet/v2"
# The fee is signed, so the budget is declared before the signature exists. Over 40 signatures the
# check took 1.89-2.13B steps (mean 2.01B, sd 64M) and 2.62-2.83M memory (mean 2.72M, sd 56K): this
# budget covers about 99% of them. A signature that doesn't fit is redone with the fee 1 lovelace
# higher, which changes the intent and so the signature.
WALLETS[NAME] = dict(domain=DOMAIN, sig_len=7856, ex=(2_200_000_000, 2_900_000),
                     program=os.path.join(cw.SLH_REPO, "onchain", "slh_dsa_wallet_v2.uplc"))
DEFER_EX = (20_000_000, 45_000)            # a run that defers: 6.8-13.2M steps, 18.5-31.6K memory measured
SIGNED_FIELDS = [2, 3, 4, 5, 6, 7, 12, 13, 15]       # TxInfo fields after the input refs, in order
STATE2 = os.path.join(os.path.dirname(os.path.abspath(__file__)), "live2.json")

def p(*a): return os.path.join(SCRIPTS, NAME + "".join(a))

# ---- the script ----------------------------------------------------------------------------------

def make_script():
    pk = slh_sign([])[0]
    compiled = cw.apply_uplc(NAME, pk)
    json.dump(envelope(compiled), open(p(".plutus"), "w"), indent=1)
    cli("address", "build", "--payment-script-file", p(".plutus"), "--stake-script-file", p(".plutus"), *MAGIC,
        "--out-file", p(".addr"))
    cli("stake-address", "build", "--stake-script-file", p(".plutus"), *MAGIC, "--out-file", p(".stake"))
    h = run([CLI, "hash", "script", "--script-file", p(".plutus")]).strip()
    assert h == hashlib.blake2b(b"\x03" + compiled, digest_size=28).hexdigest()
    open(p(".hash"), "w").write(h)
    print(f"pk {pk.hex()}\nscript {len(compiled)} B, hash {h}\naddress {open(p('.addr')).read().strip()}\n"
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
    defer = os.path.join(WORK, "slh2.defer.cbor"); open(defer, "wb").write(encode(b""))
    def red(kind, i): return (sig_red, ex) if plan["signer"] == (kind, i) else (defer, DEFER_EX)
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
    for a, v in outs: args += ["--tx-out", f"{a}+{v}"]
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
    ph = stem + ".placeholder.cbor"; open(ph, "wb").write(encode(bytes(7856)))
    build(stem + ".draft", plan, ph, ex, 2_000_000)
    fee = min_fee(stem + ".draft") + bump
    build(stem + ".draft", plan, ph, ex, fee)
    code, out, err = evaluate_raw(stem + ".draft", utxo_file)
    assert code != 0, "the placeholder signature passed"
    ctxs = contexts_from_failure(err)
    assert len(ctxs) == 1, f"{len(ctxs)} contexts in the failure report: {err[-1500:]}"
    msg = intent_v2(ctxs[0].fields[0])
    sig = slh_sign([msg])[1][0]
    if tamper: sig = bytes([sig[0] ^ 1]) + sig[1:]
    sr = stem + ".sig.cbor"; open(sr, "wb").write(encode(sig))
    build(stem + ".tx", plan, sr, ex, fee)
    assert min_fee(stem + ".tx") <= fee
    code, out, err = evaluate_raw(stem + ".tx", utxo_file)
    rep = dict(intent=msg.hex(), fee=fee, bump=bump, declared=list(ex), tx=stem + ".tx", purpose=ctxs[0].fields[2].tag,
               size=len(json.load(open(stem + ".tx"))["cborHex"]) // 2, error=err[-2000:] if code else None)
    if not code:
        rep["costs"] = sorted(costs_of(out), key=lambda c: -c["cpu"])
        assert all(c["cpu"] <= DEFER_EX[0] and c["mem"] <= DEFER_EX[1] for c in rep["costs"][1:]), rep["costs"]
    return rep

def make_tx(tag, plan, utxo_file, tamper=False):
    stem = os.path.join(WORK, f"slh2-{tag}")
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
    uf = os.path.join(WORK, "slh2-dry-utxo.json"); json.dump(utxo, open(uf, "w"), indent=1)
    pool = "pool1qp2xfc2eml6ut7xvy20rlvc7vwxej0a5c07emt4v3nr3xju7rw0"
    action = "c079a664e1a82176391a1a6480bfc0c6c2ef0617c0af00f3938335e57f4932e1#0"
    d = lambda n: os.path.join(WORK, f"slh2-dry-{n}")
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
    json.dump(reps, open(os.path.join(WORK, "slh2-dry.json"), "w"), indent=1)


# ---- live on preprod ---------------------------------------------------------------------------

POOL = "pool1qp2xfc2eml6ut7xvy20rlvc7vwxej0a5c07emt4v3nr3xju7rw0"
ACTION = "c079a664e1a82176391a1a6480bfc0c6c2ef0617c0af00f3938335e57f4932e1#0"     # an InfoAction, live to epoch 334

def live_build(tip_slot):
    """Six transactions, chained through the funding key's change, all signed and evaluated here:
    setup (reference script, 100 tADA to the wallet), register + delegate to a pool, register a DRep +
    delegate the wallet's votes to it, withdraw zero, vote, then spend from the wallet while retiring
    the DRep and deregistering the stake credential. Each is valid for two hours from tip_slot."""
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
    json.dump(rec, open(STATE2, "w"), indent=1)
    for tag, r in rec["txs"].items():
        print(f"{tag:12} {r['txid']}  fee {r['fee']:,}  size {r['size']:,}  "
              + "  ".join(f"({c['cpu']:,} {c['mem']:,})" for c in r["costs"]))
    print("setup", id0, fee0)

if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "script": make_script()
    elif cmd == "dry": dry()
    elif cmd == "live-build": live_build(int(sys.argv[2]))
    else: print(__doc__)
