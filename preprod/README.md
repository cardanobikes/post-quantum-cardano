# Preprod runs

`cw.py` built, checked and signed the SLH-DSA, Falcon and passkey wallet transactions listed under [On preprod](../README.md#on-preprod), on 9 December 2026. `cw2.py` did the same for the SLH-DSA wallet's v2 (below). `2026-12-09.json` is the record: script hashes and addresses, transaction ids, intents, fees, sizes, and the execution each script used according to the ledger. No keys are in it.

## How each spend was checked before it was submitted

1. Build the transaction with `cardano-cli conway transaction build-raw`, with a placeholder redeemer the size of a signature, to fix the fee.
2. Read the intent back from the transaction body: the inputs in ledger order and the outputs, converted to Plutus Data the way the ledger shows them to a script, under the wallet's domain tag.
3. Sign the intent and rebuild with the signature. The wallet's first input carries it; its other inputs defer to that one.
4. Run the finished transaction through the ledger's own script evaluator (`transaction calculate-plutus-script-cost offline`) with live preprod parameters, then set the signed input's budget to 3% over what it used and repeat steps 2 to 4 once. A tampered signature fails at this step.
5. Witness the collateral input with the classical funding key, and submit.

The passkey wallet's half-size check (cardano-passkey-wallet since 9 Dec, 15:00) ran as `passkey-h`, with the software key: pay and merge, recorded in `2026-12-09.json` too. `cw.py` now builds the half-size assertion hints; the first passkey runs used the full-size check.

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

## Wallet v2: stake, DRep and votes

`cw2.py` built, checked and signed the v2 runs on 9 December 2026: six transactions for the [SLH-DSA wallet](https://github.com/cardanobikes/cardano-slh-dsa-wallet#v2-on-preprod) (`2026-12-09-v2.json`) three for the [Falcon wallet](https://github.com/cardanobikes/cardano-falcon-wallet#v2-on-preprod) (`2026-12-09-falcon2.json`, `live-compact falcon2`) and three for the [passkey wallet](https://github.com/cardanobikes/cardano-passkey-wallet#v2-on-preprod) (`2026-12-09-passkey2.json`, `live-compact passkey2`). No keys are in the records.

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
```
python3 cw2.py dry falcon2
```
```
python3 cw2.py budget falcon2 20
```
```
python3 cw2.py live-compact falcon2 <tip slot>
```
```
python3 cw2.py live-compact passkey2 <tip slot>
```

`dry` also checks a tampered signature, which is rejected.

### 10 December: Touch ID on v2, and staking for a real reward

`2026-12-10.json` is the record.

- **Touch ID approved a passkey v2 spend** (`touchid2`, block 5,513,030, tx `4ba6a6a8…fad19050`). The v2 script is keyed to the same passkey that approved the v1 spend. The intent went to the passkey as a WebAuthn challenge through `passkey-sign.html`. Because one tap can't be redone with a higher fee, the fee was fixed beforehand with a placeholder sized for a 320-byte clientDataJSON, and the budget was declared at 2.0B / 5.2M. The spend used 1.68B / 4.36M. Fee 705,322 (minimum 695,422).
- **Staking for a non-zero withdrawal** (`stake-setup slh2`, tx `eb417fdf…93ca39`). The transaction put 1,000 tADA at the SLH-DSA v2 wallet's address, registered its stake credential, delegated it to the pool ALFA and delegated its votes to always-abstain. Certificate 0 ran the check. Rewards should arrive at the start of epoch 334 (an estimate). `stake-withdraw` passed a dry run with the withdrawal running the check; the live withdrawal hasn't been done yet.

```
python3 cw2.py touchid2-setup
```
```
python3 cw2.py touchid2-prepare
```
```
python3 cw2.py touchid2-finish assertion.json
```
```
python3 cw2.py stake-setup slh2 <tip slot>
```
```
python3 cw2.py stake-withdraw slh2 <lovelace> <tip slot> submit
```

### 10 December: the LMS wallet's v2

`lms2.py` ran [cardano-lms-wallet](https://github.com/cardanobikes/cardano-lms-wallet#v2-stake-drep-and-votes)'s v2 on preprod: setup (mint, index UTxO, reference script, deposit), then three transactions with leaves 0, 1 and 2 of one LMS key. The first registers the stake credential, delegates it to a pool, registers it as a DRep and delegates its votes to it. The second withdraws 0 and votes. The third spends the deposit, retires the DRep and deregisters. Each spends the wallet's index UTxO, because an LMS leaf may sign once and the index has to move. The other runs defer to that spend. Fees 0.49–0.52 ADA; blocks 5,513,071–075. The record is `2026-12-10-v2.json` in cardano-lms-wallet's preprod folder.

Every leaf is written to `live2-lms2.json` before it signs, and a leaf is never asked to sign twice. So there's no fee bump on an over-budget signature here: the budget is declared with room instead (0.75B / 1.4M against 0.55–0.58B used). `lms2.py dry <tip>` runs the same three on the ledger's evaluator with a throwaway key.

```
python3 lms2.py setup <tip slot>
```
```
python3 lms2.py dry <tip slot>
```
```
python3 lms2.py live <tip slot>
```

`lms2.py --casebool` does the same for the case-on-Bool build of that validator (`plutus-casebool.json`, its own LMS key). It costs about 0.022 ADA less per transaction: fees of 0.471–0.494 ADA in blocks 5,513,142–146.

## License

Apache-2.0, like the wallet repositories. The article around this folder is CC BY 4.0.

## LMS wallet v4, gated on the canary (11 December 2026)

`lms4run.py` is a standalone harness (standard library, `cardano-cli conway transaction build` against the node, with `pdata.py` from cardano-falcon-wallet and `lmsw.py` from cardano-lms-wallet next to it). It ran setup, a payment on the canary-gated Ed25519 path (`Classic`), a payment on the LMS path, and two `Classic` attempts the node's evaluator refused (no canary reference input; owner not a required signer), with a control that built. `2026-12-11-lms4.json` is the record; no keys in it.

## SLH-DSA wallet v4, gated on the canary (11 December 2026)

`slh4run.py`, the same shape as `lms4run.py`: setup, a payment on the canary-gated Ed25519 path, two refused attempts with a control, and a payment on the SLH-DSA path. It signs with cardano-slh-dsa-wallet's `signer/` built as a static binary, keyed by a secret label kept on the node machine. `2026-12-11-slh4.json` is the record; no keys in it.

## Falcon wallet v4, gated on the canary (11 December 2026)

`fal4run.py`, the same shape as `slh4run.py`, for the ETHFALCON variant. It signs with ZKNox's ETHFALCON Python reference from the `falw` bundle on the node machine, and checks each signature with cardano-falcon-wallet's `tests/falcon_model.py` before building. The key stays on the node machine. `2026-12-11-fal4.json` is the record, with the packed public key and no secret key.

## Passkey wallet v4, gated on the canary, with a post-quantum recovery key (11 December 2026)

`pk4run.py` runs cardano-passkey-wallet's `wallet_v4`. The script takes three parameters: the P-256 key, the canary's token policy and a WOTS+C recovery key.

- **Keys:** a software P-256 TEST key stands in for the passkey. Both secret keys stay on the node machine.
- **Files next to it:** `pdata.py` from cardano-falcon-wallet; `p256_half.py` and `wotsc_ref.py` from cardano-passkey-wallet's `gen/`.
- **How it signs:** it builds each spend with a placeholder redeemer and reads the TxInfo from the node's refusal. It then signs `intent_v4` and has the node evaluate the result before signing the transaction. The recovery key's placeholder is zeros, so the one-time key signs only once.
- **Script:** `a15aa8f2…` (5,313 bytes applied).

| Step | Tx | Fee | Script |
|---|---|---|---|
| Setup: reference script, 100 tADA to the wallet | `cea68771…` | | |
| Passkey payment, canary as reference input | `57bd189e…` | 0.714 ADA | 1.70B / 4.30M (370,261) |
| Recovery sweep, no canary, everything to a key address | `0105ac8c…` | 0.474 ADA | 430M / 1.10M (94,216) |

- **Refusal:** the same kind of assertion over a payment from the change UTxO evaluated with the canary reference input and was refused without it (script failure). Neither transaction was submitted.
- **Fees:** each fee follows the declared budgets (2B / 5M and 600M / 1.4M), not the units used.
- **Record:** `2026-12-11-pk4.json` (public keys only).

## Dual post-quantum wallet, Falcon-512 and SLH-DSA both required (11 December 2026)

`dualrun.py` runs [cardano-dual-pq-wallet](https://github.com/cardanobikes/cardano-dual-pq-wallet). Every spend carries an ETHFALCON Falcon-512 signature and an SLH-DSA-SHA2-128s signature over the same intent.

- **Script:** `8614855f…` (7,071 bytes with both keys).
- **Signing:** with the `falw` bundle and `slh-signer` on the node machine. It builds with a placeholder redeemer, reads the TxInfo from the node's refusal, signs, and has the node evaluate the result.

| Step | Tx | Fee | Script |
|---|---|---|---|
| Setup: reference script, 100 tADA to the wallet | `f8bdb40f…` | | |
| Pay 10 tADA, change back to the wallet (11,136 bytes) | `9f761585…` | 1.715 ADA | 5.77B / 7.93M (873,534) |
| Spend the change from the same address | `315ba9a6…` | 1.713 ADA | 5.68B / 7.87M (863,797) |

- **Refusals:** a payment with one bit of the Falcon signature flipped, and one with one bit of the SLH-DSA signature flipped, were both refused by the node's evaluator. Neither was submitted.
- **Record:** `2026-12-11-dual.json` (public keys only).
