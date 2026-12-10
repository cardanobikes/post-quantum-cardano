#!/usr/bin/env python3
"""The BIKES wallets (v3) on Cardano preprod: cw2.py's v2 run, with each wallet's v3 script.

v3 is v2 with the BIKES domain tag, so the scripts, the transactions and the checks are cw2.py's;
only the signed message's tag and the script differ:

  slh3      cardano-slh-dsa-wallet onchain/slh_dsa_wallet_v3.uplc   BIKES/slh-dsa-wallet/v3
  falcon3   cardano-falcon-wallet onchain/falcon_wallet_v3.uplc     BIKES/falcon-wallet/v3 (ETHFALCON)
  passkey3  cardano-passkey-wallet wallet_v3 (plutus.json)          BIKES/passkey-wallet/v3

  cw3.py script <wallet>               applies the key, writes scripts/<wallet>.{plutus,addr,stake,hash}
  cw3.py dry <wallet>                  every transaction shape on made-up UTxOs, through the evaluator
  cw3.py gate-pq <gate txin> <lovelace> <gate.plutus> <wallet txin> <lovelace> <tip>
                                       the canary gate's post-quantum path through slh3
  cw3.py live-compact <wallet> <tip>   cw2.py's four: setup; register, delegate, DRep and vote
                                       delegation; withdraw and vote; spend while retiring and
                                       deregistering

Keys: cw.py's (keys/slh.label, keys/falcon.json, keys/passkey-software.pem), so a v3 wallet has the
same key as the v2 wallet run from the same directory. The LMS wallet's v3 is lms3.py.
"""
import json, os, sys
import cbor2
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cw, cw2
from cw import run

cw2.KINDS["slh3"] = dict(cw2.KINDS["slh2"], domain=b"BIKES/slh-dsa-wallet/v3",
                         program=os.path.join(cw.SLH_REPO, "onchain", "slh_dsa_wallet_v3.uplc"))
cw2.KINDS["falcon3"] = dict(cw2.KINDS["falcon2"], domain=b"BIKES/falcon-wallet/v3",
                            program=os.path.join(cw.FALCON_REPO, "onchain", "falcon_wallet_v3.uplc"))
cw2.KINDS["passkey3"] = dict(cw2.KINDS["passkey2"], domain=b"BIKES/passkey-wallet/v3")

_apply = cw2.apply_script
def apply_script(pk):
    if cw2.NAME != "passkey3": return _apply(pk)
    proj = cw.WALLETS["passkey"]["project"]
    out = os.path.join(cw.WORK, "passkey3-blueprint.json")
    run([cw.AIKEN, "blueprint", "apply", "-i", "plutus.json", "-o", out, "-m", "wallet_v3", "-v", "wallet_v3",
         cbor2.dumps(pk).hex()], cwd=proj)
    bp = json.load(open(out))
    return bytes.fromhex(next(v for v in bp["validators"] if v["title"] == "wallet_v3.wallet_v3.else")["compiledCode"])
cw2.apply_script = apply_script

def _main():
    if sys.argv[1] == "gate-pq":
        a = sys.argv[2:]; return gate_pq(a[0], int(a[1]), a[2], a[3], int(a[4]), int(a[5]))
    cmd, wallet, rest = sys.argv[1], sys.argv[2], sys.argv[3:]
    assert wallet in ("slh3", "falcon3", "passkey3"), wallet
    os.makedirs(cw.WORK, exist_ok=True); os.makedirs(cw.SCRIPTS, exist_ok=True)
    cw2.use(wallet)
    if cmd == "script": cw2.make_script()
    elif cmd == "dry": cw2.dry()
    elif cmd == "live-compact": cw2.live_compact(int(rest[0]))
    else: sys.exit(__doc__)


# ---- the canary gate's post-quantum path (cardano-quantum-canary v2) -----------------------------

def gate_pq(gate_in, gate_val, gate_plutus, wallet_in, wallet_val, tip_slot):
    """Spends the TEST gate through its post-quantum path: the same transaction spends a UTxO of the
    SLH-DSA v3 wallet, whose run checks a v3 signature over every input reference and output."""
    import cw2 as m
    m.use("slh3")
    rec, fund = json.load(open(m.state_file())), cw.fund_addr()
    st = json.load(open(cw.STATE))
    col_in, col_val = st["collateral"]
    zero = os.path.join(cw.WORK, "gate.redeemer.cbor"); open(zero, "wb").write(cbor2.dumps(0))
    _build = m.build
    def build(out, plan, sig_red, ex, fee):
        real = cw.cli
        def cli(*args):
            args = list(args)
            if args[:2] == ["transaction", "build-raw"]:
                k = args.index("--tx-in-collateral")
                args[k:k] = ["--tx-in", gate_in, "--tx-in-script-file", gate_plutus, "--tx-in-redeemer-cbor-file", zero,
                             "--tx-in-execution-units", "(16000000,45000)"]
            return real(*args)
        m.cli = cli
        try: _build(out, plan, sig_red, ex, fee)
        finally: m.cli = real
    m.build = build
    gate_addr = cw.run([cw.CLI, "address", "build", "--payment-script-file", gate_plutus, *cw.MAGIC]).strip()
    plan = dict(ref=rec["ref"], collateral=(col_in, col_val, fund), spends=[wallet_in], validity=tip_slot + 7200,
                signer=("spend", 0), outputs=lambda fee: [(fund, wallet_val + gate_val - fee)])
    u = {rec["ref"]: cw.utxo_entry(fund, m.KINDS["slh3"]["ref_lovelace"], m.p(".plutus")), col_in: cw.utxo_entry(fund, col_val),
         wallet_in: cw.utxo_entry(m.info()["address"], wallet_val), gate_in: cw.utxo_entry(gate_addr, gate_val)}
    uf = os.path.join(cw.WORK, "gate-pq-utxo.json"); json.dump(u, open(uf, "w"), indent=1)
    rep = m.make_tx("gate-pq", plan, uf)
    assert not rep["error"], rep["error"]
    assert all(c["cpu"] <= 16_000_000 and c["mem"] <= 45_000 for c in rep["costs"][1:]), rep["costs"]
    _, rep["txid"] = cw.sign_out(rep["tx"], "slh3-gate-pq")
    print(json.dumps({k: rep[k] for k in ("txid", "fee", "intent", "size", "costs")}, indent=1))

if __name__ == "__main__":
    _main()
