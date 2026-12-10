#!/usr/bin/env python3
"""LMS wallet v3 (v2 with the BIKES domain tag, BIKES/lms-wallet/v3) on Cardano preprod: one LMS key for spending, stake and DRep.

cardano-lms-wallet's wallet_v3 validator, applied to a seed. Every transaction the wallet
authorizes spends its index UTxO: the index UTxO's spend checks the signature over the v3 intent
and the move of the stored leaf index; certificates, withdrawals and votes defer to it.

  lms3.py setup <tip slot>     mint the token, index UTxO (key 0, index 0), reference script,
                               100 tADA deposit; signed by the funding key
  lms3.py live <tip slot>      three transactions, chained: register + delegate to a pool +
                               register as DRep + delegate votes to it; withdraw 0 + vote;
                               spend the deposit while retiring the DRep and deregistering
  lms3.py --casebool ...       the same, for the case-on-Bool build (plutus-casebool.json, key 1)
  lms3.py dry <tip slot>       the same three on the ledger's evaluator, nothing signed for
                               submission (uses throwaway leaves of key 9)

LMS_REPO (default: a cardano-lms-wallet checkout next to post-quantum-cardano) supplies plutus.json
and offchain/lmsw.py. Builds on cw2.py (same funding key, collateral and ledger-context method). The leaf index is
stateful: every leaf is recorded in live2-lms3.json BEFORE it signs, and is never used again.
Since one tap of a leaf can't be retried, the budget is declared with room (0.75B / 1.4M against
0.55-0.63B / 1.03-1.14M on the judge) and the fee is fixed before signing.
"""
import hashlib, json, os, secrets, sys
import cw, cw2
from cw import cli, run, encode, Constr, envelope, utxo_entry, fund_addr, MAGIC, WORK, AIKEN
import cbor2

LMS_REPO = os.environ.get("LMS_REPO", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "cardano-lms-wallet"))
sys.path.insert(0, os.path.join(LMS_REPO, "offchain"))
import lmsw

# --casebool: the same validator with its if/else rewritten to PV11 case-on-Bool (tools/casebool.py,
# plutus-casebool.json): another script hash, the same rules and intent. Its own LMS key (key 1) and
# leaf record, so no leaf of key 0 is ever asked to sign again.
CASEBOOL = "--casebool" in sys.argv
if CASEBOOL: sys.argv.remove("--casebool")
KIND = "lms3c" if CASEBOOL else "lms3"
BLUEPRINT = "plutus-casebool.json" if CASEBOOL else "plutus.json"
KEY_N = 1 if CASEBOOL else 0
cw2.KINDS["lms3"] = dict(domain=b"BIKES/lms-wallet/v3", ex=(750_000_000, 1_400_000), key="lms",
                         ref_lovelace=20_000_000, defer_ex=(40_000_000, 110_000))
cw2.KINDS["lms3c"] = dict(cw2.KINDS["lms3"], ex=(680_000_000, 1_200_000), defer_ex=(36_000_000, 100_000))
cw2.use(KIND)
p, info, cert, vote_file, build, min_fee = cw2.p, cw2.info, cw2.cert, cw2.vote_file, cw2.build, cw2.min_fee
HERE = os.path.dirname(os.path.abspath(__file__))
STATE = os.path.join(HERE, f"live2-{KIND}.json")
SEED_FILE = os.path.join(HERE, "keys", "lms3.seed")
POOL = cw2.REWARD_POOL
ACTION = cw2.ACTION
MINT_EX = (40_000_000, 110_000)

def master():
    if not os.path.exists(SEED_FILE):
        os.makedirs(os.path.dirname(SEED_FILE), exist_ok=True)
        fd = os.open(SEED_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, secrets.token_bytes(32)); os.close(fd)
    return open(SEED_FILE, "rb").read()

_keys = {}
def key(n, throwaway=False):
    if (n, throwaway) not in _keys:
        m = bytes(32) if throwaway else master()
        I, seed = lmsw.derive(m, n)
        T = lmsw.build_tree(I, seed)
        _keys[(n, throwaway)] = (I, seed, T, lmsw.public_key(I, T[1]))
    return _keys[(n, throwaway)]

def state_datum(pk, index, name):
    f = os.path.join(WORK, f"{KIND}-state-{name}.cbor"); open(f, "wb").write(encode(Constr(0, [pk, index]))); return f

def index_entry(addr, h, pk, index):
    e = utxo_entry(addr, 2_000_000)
    e["value"][h] = {"": 1}
    d = Constr(0, [pk, index])
    e["inlineDatum"] = {"constructor": 0, "fields": [{"bytes": pk.hex()}, {"int": index}]}
    e["inlineDatumRaw"] = encode(d).hex()
    e["inlineDatumhash"] = hashlib.blake2b(encode(d), digest_size=32).hexdigest()
    return e

def apply(seed_ref):
    txid, ix = seed_ref.split("#")
    arg = encode(Constr(0, [bytes.fromhex(txid), int(ix)])).hex()
    out = os.path.join(WORK, f"{KIND}-blueprint.json")
    run([AIKEN, "blueprint", "apply", "-i", BLUEPRINT, "-o", out, "-m", "wallet_v3", "-v", "wallet_v3", arg], cwd=LMS_REPO)
    bp = json.load(open(out))
    return bytes.fromhex(next(v for v in bp["validators"] if v["title"] == "wallet_v3.wallet_v3.else")["compiledCode"])

def make_script(seed_ref):
    compiled = apply(seed_ref)
    json.dump(envelope(compiled), open(p(".plutus"), "w"), indent=1)
    cli("address", "build", "--payment-script-file", p(".plutus"), "--stake-script-file", p(".plutus"), *MAGIC,
        "--out-file", p(".addr"))
    cli("stake-address", "build", "--stake-script-file", p(".plutus"), *MAGIC, "--out-file", p(".stake"))
    h = run([cw.CLI, "hash", "script", "--script-file", p(".plutus")]).strip()
    open(p(".hash"), "w").write(h)
    return info()

# ---- the leaf record --------------------------------------------------------------------------

def load():
    return json.load(open(STATE)) if os.path.exists(STATE) else {}

def save(rec): json.dump(rec, open(STATE, "w"), indent=1)

def take_leaf(rec, msg):
    """The next unused leaf of this wallet's key, recorded before the signature exists."""
    used = rec.setdefault("leaves", {})
    q = max([int(k) for k in used] + [-1]) + 1
    used[str(q)] = msg.hex()
    save(rec)
    return q

# ---- setup ------------------------------------------------------------------------------------

def setup(tip):
    st, fund = json.load(open(cw.STATE)), fund_addr()
    seed, cval = st["change"]
    i = make_script(seed)
    h, pk = i["hash"], key(KEY_N)[3]
    (col_in, col_val) = st["collateral"]
    dfile = state_datum(pk, 0, "0")
    mred = os.path.join(WORK, f"{KIND}-mint.cbor"); open(mred, "wb").write(encode(Constr(0, [])))
    ref_val = cw2.KINDS[KIND]["ref_lovelace"]
    stem = os.path.join(WORK, f"{KIND}-setup")
    def b(fee, out):
        cli("transaction", "build-raw", "--tx-in", seed,
            "--tx-out", f"{fund}+{ref_val}", "--tx-out-reference-script-file", p(".plutus"),
            "--tx-out", f"{i['address']}+2000000+1 {h}", "--tx-out-inline-datum-cbor-file", dfile,
            "--tx-out", f"{i['address']}+100000000",
            "--tx-out", f"{fund}+{cval - ref_val - 2_000_000 - 100_000_000 - fee}",
            "--mint", f"1 {h}", "--mint-script-file", p(".plutus"), "--mint-redeemer-cbor-file", mred,
            "--mint-execution-units", f"({MINT_EX[0]},{MINT_EX[1]})",
            "--tx-in-collateral", col_in, "--tx-total-collateral", "5000000",
            "--tx-out-return-collateral", f"{fund}+{col_val - 5_000_000}",
            "--invalid-hereafter", str(tip + 7200), "--fee", fee, "--protocol-params-file", cw.PP, "--out-file", out)
    b(2_000_000, stem + ".draft")
    fee = json.loads(cli("transaction", "calculate-min-fee", "--tx-body-file", stem + ".draft", "--protocol-params-file",
                         cw.PP, "--witness-count", "1"))["fee"]
    b(fee, stem + ".tx")
    uf = stem + "-utxo.json"
    json.dump({seed: utxo_entry(fund, cval), col_in: utxo_entry(fund, col_val)}, open(uf, "w"), indent=1)
    code, out, err = cw2.evaluate_raw(stem + ".tx", uf)
    assert code == 0, err[-1500:]
    costs = cw2.costs_of(out)
    _, tid = cw.sign_out(stem + ".tx", f"{KIND}-setup")
    st["change"] = [f"{tid}#3", cval - ref_val - 2_000_000 - 100_000_000 - fee]
    st["other_fund_utxos"][f"{KIND}-ref-script"] = [f"{tid}#0", ref_val]
    json.dump(st, open(cw.STATE, "w"), indent=1)
    rec = dict(script=i, seed=seed, key_n=KEY_N, key0=pk.hex(), ref=f"{tid}#0", index_in=[f"{tid}#1", 0], deposit=[f"{tid}#2", 100_000_000],
               setup=dict(txid=tid, fee=fee, costs=costs, size=len(json.load(open(stem + ".tx"))["cborHex"]) // 2),
               leaves={}, txs={})
    save(rec)
    print(i["address"], h, tid, "fee", fee, costs)

# ---- the three authorized transactions --------------------------------------------------------

def authorize(sig): return Constr(0, [sig])

def one(tag, plan, uf, rec, sign_key, record):
    """Fixes the fee for the declared budget, reads the intent from the ledger, takes a leaf, signs,
    rebuilds and evaluates. No retry: a leaf signs one message."""
    stem = os.path.join(WORK, f"{KIND}-{tag}")
    ex = cw2.KINDS[KIND]["ex"]
    ph = stem + ".placeholder.cbor"; open(ph, "wb").write(encode(authorize(bytes(2512))))
    build(stem + ".draft", plan, ph, ex, 2_000_000)
    fee = min_fee(stem + ".draft")
    build(stem + ".draft", plan, ph, ex, fee)
    code, out, err = cw2.evaluate_raw(stem + ".draft", uf)
    assert code != 0, "the placeholder passed"
    ctxs = cw2.contexts_from_failure(err)
    assert len(ctxs) == 1, err[-1500:]
    msg = cw2.intent_v2(ctxs[0].fields[0])
    I, seed, T, pk = sign_key
    q = take_leaf(rec, msg) if record else plan["leaf"]
    sig = lmsw.lms_sign(I, seed, T, q, msg)
    assert lmsw.lms_verify(pk, msg, sig) == q
    sr = stem + ".sig.cbor"; open(sr, "wb").write(encode(authorize(sig)))
    build(stem + ".tx", plan, sr, ex, fee)
    assert min_fee(stem + ".tx") <= fee
    code, out, err = cw2.evaluate_raw(stem + ".tx", uf)
    assert code == 0, err[-2000:]
    costs = sorted(cw2.costs_of(out), key=lambda c: -c["cpu"])
    assert costs[0]["cpu"] <= ex[0] and costs[0]["mem"] <= ex[1], costs[0]
    rep = dict(tag=tag, leaf=q, intent=msg.hex(), fee=fee, declared=list(ex), costs=costs, purpose=ctxs[0].fields[2].tag,
               size=len(json.load(open(stem + ".tx"))["cborHex"]) // 2, tx=stem + ".tx")
    if record: _, rep["txid"] = cw.sign_out(stem + ".tx", f"{KIND}-{tag}")
    return rep

def sequence(tip, record):
    st, rec, fund = json.load(open(cw.STATE)), load(), fund_addr()
    i, pk = info(), bytes.fromhex(rec["key0"])
    h, addr = i["hash"], i["address"]
    sign_key = key(rec.get("key_n", 0)) if record else key(9, throwaway=True)
    if not record: pk = sign_key[3]
    col_in, col_val = st["collateral"]
    c_in, c_val = st["change"]
    ref = rec["ref"]
    idx_in, idx = rec["index_in"]
    dep_in, dep_val = rec["deposit"]
    d = lambda n: os.path.join(WORK, f"{KIND}-live-{n}")
    def utxo(extra):
        u = {ref: utxo_entry(fund, cw2.KINDS[KIND]["ref_lovelace"], p(".plutus")), col_in: utxo_entry(fund, col_val)}
        u.update(extra); uf = d("utxo.json"); json.dump(u, open(uf, "w"), indent=1); return uf
    idx_out = lambda n: (addr, f"2000000+1 {h}", state_datum(pk, n, str(n)))
    validity = tip + 7200
    reports = {}
    steps = [
        ("certs", dict(certs=[cert("reg", d("reg.cert")), cert("deleg", d("deleg.cert"), POOL),
                              cert("drep-reg", d("drep.cert")), cert("vote-deleg", d("vdeleg.cert"))]), 502_000_000),
        ("withdraw-vote", dict(wdrls=[(i["stake"], 0)], votes=[vote_file(ACTION, d("abstain.vote"))]), 0),
    ]
    for tag, extra, deposit in steps:
        leaf = len(reports) if not record else None
        plan = dict(ref=ref, collateral=(col_in, col_val, fund), key_ins=[c_in], spends=[idx_in], validity=validity,
                    signer=("spend", 0), leaf=leaf,
                    outputs=lambda fee, c_val=c_val, deposit=deposit, n=idx + 1: [idx_out(n), (fund, c_val - deposit - fee)],
                    **extra)
        uf = utxo({c_in: utxo_entry(fund, c_val), idx_in: index_entry(addr, h, pk, idx)})
        rep = one(tag, plan, uf, rec, sign_key, record)
        reports[tag] = rep
        tid = rep.get("txid", "00" * 32)
        idx_in, idx = f"{tid}#0", idx + 1
        c_in, c_val = f"{tid}#1", c_val - deposit - rep["fee"]
    leaf = len(reports) if not record else None
    plan = dict(ref=ref, collateral=(col_in, col_val, fund), spends=[idx_in, dep_in], validity=validity, signer=("spend", 0),
                leaf=leaf, certs=[cert("drep-unreg", d("drep-unreg.cert")), cert("unreg", d("unreg.cert"))],
                outputs=lambda fee, n=idx + 1: [idx_out(n), (fund, dep_val + 502_000_000 - fee)])
    uf = utxo({idx_in: index_entry(addr, h, pk, idx), dep_in: utxo_entry(addr, dep_val)})
    rep = one("spend-dereg", plan, uf, rec, sign_key, record)
    reports["spend-dereg"] = rep
    for tag, r in reports.items():
        print(f"{tag:14} {r.get('txid', '(dry)')}  leaf {r['leaf']}  fee {r['fee']:,}  size {r['size']:,}  "
              + "  ".join(f"({c['cpu']:,} {c['mem']:,})" for c in r["costs"]))
    if record:
        rec["txs"] = reports
        rec["index_in"] = [f"{reports['spend-dereg']['txid']}#0", idx + 1]
        rec["returned"] = [f"{reports['spend-dereg']['txid']}#1", dep_val + 502_000_000 - reports["spend-dereg"]["fee"]]
        save(rec)
        st["change"] = [c_in, c_val]
        st["other_fund_utxos"][f"{KIND}-returned"] = rec["returned"]
        json.dump(st, open(cw.STATE, "w"), indent=1)

if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "setup": setup(int(sys.argv[2]))
    elif cmd == "live": sequence(int(sys.argv[2]), True)
    elif cmd == "dry": sequence(int(sys.argv[2]), False)
    else: print(__doc__)
