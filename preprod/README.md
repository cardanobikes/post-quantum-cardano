# Preprod runs

`cw.py` built, checked and signed the SLH-DSA, Falcon and passkey wallet transactions listed under [On preprod](../README.md#on-preprod), on 9 December 2026. `cw2.py` did the same for the SLH-DSA wallet's v2 (below). `2026-12-09.json` is the record: script hashes and addresses, transaction ids, intents, fees, sizes, and the execution each script used according to the ledger. No keys are in it.

## How each spend was checked before it was submitted

1. Build the transaction with `cardano-cli conway transaction build-raw`, with a placeholder redeemer the size of a signature, to fix the fee.
2. Read the intent back from the transaction body: the inputs in ledger order and the outputs, converted to Plutus Data the way the ledger shows them to a script, under the wallet's domain tag.
3. Sign the intent and rebuild with the signature. The wallet's first input carries it; its other inputs defer to that one.
4. Run the finished transaction through the ledger's own script evaluator (`transaction calculate-plutus-script-cost offline`) with live preprod parameters, then set the signed input's budget to 3% over what it used and repeat steps 2 to 4 once. A tampered signature fails at this step.
5. Witness the collateral input with the classical funding key, and submit.

The passkey spend that Touch ID approved differs at step 3: the intent goes to the passkey as a WebAuthn challenge, through `passkey-sign.html` served from localhost, and the assertion comes back as JSON. Its fee and budget have to be fixed before the passkey signs, so they carry a margin.

## Use

Setup and tools are listed at the top of `cw.py`. Then:

```
python3 cw.py scripts
```
```
python3 cw.py dry slh pay
```
```
python3 cw.py dry falcon consolidate
```
```
python3 cw.py dry passkey pay tamper
```

Live runs, with a funded `fund.addr`:

```
python3 cw.py live-setup <txhash#ix> <lovelace>
```
```
python3 cw.py live slh pay
```
```
python3 cw.py live slh consolidate
```

Submit each file in `signed/` with `cardano-cli conway transaction submit`, in order. A passkey spend:

```
python3 cw.py touchid-setup <passkey x||y, 128 hex characters>
```
```
python3 cw.py touchid-prepare
```

Serve this folder on localhost, open `passkey-sign.html#c=<intent>`, approve, save the output as `assertion.json`, then:

```
python3 cw.py touchid-finish assertion.json
```

## SLH-DSA wallet v2: stake, DRep and votes

`cw2.py` built, checked and signed the six transactions of the [v2 run](https://github.com/cardanochest/cardano-slh-dsa-wallet#v2-on-preprod) on 9 December 2026. `2026-12-09-v2.json` is its record. No keys are in it.

The v2 intent covers fields that are awkward to rebuild by hand: the validity range in POSIX time, and certificates and votes in their Plutus encoding. So `cw2.py` lets the ledger produce them:

1. Build the transaction with a placeholder signature and the declared budget, to fix the fee.
2. Run the ledger's evaluator. The placeholder fails, and the failure report carries the exact ScriptContext the script saw. The intent is computed from its TxInfo.
3. Sign, rebuild with the signature, and evaluate again. Only the redeemer changes, and the intent leaves it out. A signature over the declared budget would be redone with the fee 1 lovelace higher.
4. Witness with the funding key and submit. Before each submission, the node's online evaluation matched the offline costs exactly.

```
python3 cw2.py script
```
```
python3 cw2.py dry
```
```
python3 cw2.py live-build <tip slot>
```

`dry` also checks a tampered signature, which is rejected.

## License

Apache-2.0, like the wallet repositories. The article around this folder is CC BY 4.0.
