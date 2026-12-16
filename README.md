# Post-quantum Cardano, today

What can protect ADA from quantum computers right now, with no hard fork; what it costs; and what would make it cheaper. Measured in December 2026.

By Nate (cardanobikes, BIKES stake pool). Research, code and measurements were done with Claude (Anthropic) as an AI assistant. Everything here is research code: unaudited, and run only on Cardano's preprod testnet so far. Don't put real funds in it.

## In short

Cardano's wallets sign with Ed25519. A large enough quantum computer running Shor's algorithm could forge Ed25519 signatures, and with them, spend other people's ADA. No such computer exists yet. But NIST's draft transition plan (NIST IR 8547) proposes deprecating quantum-vulnerable signatures after 2030 and disallowing them after 2035.

Changing Cardano's own signatures takes hard forks. Smart contracts, though, can already check post-quantum signatures, so ADA can be moved into a contract that only a post-quantum signature can unlock. I built and measured five such wallets:

| Wallet | What protects it | Address | Fees per spend (preprod) |
|---|---|---|---|
| [Post-quantum vault](https://github.com/cardanobikes/cardano-pq-vault) | Hash-based one-time keys (WOTS+C) | New one every spend | 0.38–0.39 ADA |
| [LMS wallet](https://github.com/cardanobikes/cardano-lms-wallet) | Hash-based LMS keys (RFC 8554), 1,024 spends per key, with the leaf index kept on chain | Reusable | 0.42–0.46 ADA |
| [SLH-DSA wallet](https://github.com/cardanobikes/cardano-slh-dsa-wallet) | SLH-DSA, NIST's final hash-based standard (FIPS 205) | Reusable | 0.89 ADA |
| [Falcon wallet](https://github.com/cardanobikes/cardano-falcon-wallet) | Falcon-512, lattice-based; its standard (FIPS 206) is still a draft | Reusable | 0.94 ADA |
| [Passkey wallet](https://github.com/cardanobikes/cardano-passkey-wallet) | A phone or laptop passkey (P-256). **Not** post-quantum | Reusable | 0.63 ADA |

For comparison, an ordinary payment costs about 0.17 ADA. So a post-quantum wallet is affordable today for savings you rarely move, and expensive for everyday payments.

**What would make it cheap is builtins:** signature checks built into Cardano's smart-contract language, as Ed25519 already is. CIP-0206 proposes exactly that for SLH-DSA and ML-DSA, the two signature schemes NIST has finalised. The SLH-DSA wallet uses the same parameter set and signing mode, so once a hard fork adds the builtin, it can switch over with the same keys.

**What this doesn't fix:** ordinary addresses, stake keys, and the keys stake pools use to make blocks all stay Ed25519 until the protocol changes. On block making, one finding: a post-quantum signature for block headers can fit under today's header-size guardrail, but only with one change to how cardano-base lays it out.

The rest of this page is for developers.

## How the wallets work

All four are Plutus V3 spending validators, and all share three design decisions.

### What gets signed: the transaction's intent, not its id

A signature carried in the redeemer can't cover the transaction id. The transaction body includes `script_data_hash`, which commits to the redeemers, so the signature would have to sign a hash of itself. Instead, each wallet signs an *intent* that the validator rebuilds from its ScriptContext:

```
blake2b_256( domain tag ‖ serialiseData(input references) ‖ serialiseData(outputs) )
```

Input references are unique and consumed once, so a signature can't be replayed. Binding every output means nobody can redirect the funds or add an output. The domain tag (`cardanochest/pq-vault/v3`, `cardanochest/slh-dsa-wallet/v1`, and so on) keeps a signature for one wallet type from being valid for another. [HarmonicLabs/winternitz-vault](https://github.com/HarmonicLabs/winternitz-vault), the first Winternitz vault on Cardano, signs the serialised inputs and outputs in the same way.

Off-chain, `offchain/pdata.py` (in the Falcon and SLH-DSA wallet repos) encodes Plutus Data byte for byte as the `serialiseData` builtin does, and computes the message. It rebuilds the ScriptContexts that Aiken traces exactly, and reproduces the messages of all four wallets.

### Keys belong in the address, not in a datum

In Plutus V3 a script UTxO can be spent without a datum, and an ordinary wallet sending ADA to an address attaches none. The vault's first version kept its key in a datum, so a deposit from an ordinary wallet could never have been spent. I caught that and fixed it the same day. Now every wallet binds its key to the address:
- **The vault:** the key's hash goes in the address's stake credential.
- **The other three wallets:** the key is a parameter of the script itself.

Deposits work from any wallet, with or without a datum.

### One signature check per transaction

Only the wallet's first input, in the ledger's input order, checks the signature. Its other inputs pass because an earlier input from the same wallet exists. The ledger runs every script input's validator, so the transaction is only valid if that first check passes. Merging several deposits therefore costs one signature check plus about 0.003 ADA for each extra input.

## Measured

Every cost is execution fee as Cardano mainnet charges it: 0.0577 lovelace per memory unit plus 0.0000721 per CPU step. They're measured with [improve.blue](https://github.com/Ryun1/improve.blue)'s `uplc-judge` under its pinned mainnet cost model (protocol version 11), with full ScriptContexts. "Whole spend" is the fee paid for a payment on preprod (below): execution plus the size fee (155,381 lovelace plus 44 per byte) and the reference-script fee (15 per byte). A transaction may use at most 10 billion CPU steps and 16.5 million memory units.

| Wallet | Execution per spend | CPU | Memory | Signature | Whole spend (preprod) |
|---|---|---|---|---|---|
| Vault, WOTS+C | 0.087 ADA | 0.40B (4%) | 1.0M (6%) | 2,080 B | 0.377–0.389 ADA |
| LMS (H10, W4), index on chain | 0.097 ADA | 0.56B (6%) | 0.98M (6%) | 2,512 B | 0.424–0.457 ADA |
| SLH-DSA-SHA2-128s | 0.303 ADA | 2.03B (20%) | 2.72M (16%) | 7,856 B | 0.886 ADA |
| Falcon-512, ETHFALCON hash | 0.566 ADA | 3.70B (37%) | 5.18M (31%) | 2,600 B (packed) | 0.940 ADA |
| Falcon-512, standard SHAKE256 (v1 to v4) | 1.327 ADA | 7.06B (71%) | 14.17M (86%) | 2,600 B (packed) | 1.730 ADA |
| Falcon-512, standard SHAKE256, v5 (15 Dec) | 0.590-0.656 ADA | 2.94-3.22B (29-32%) | 6.56-7.34M (40-45%) | 666 B (standard) | about 0.95-1.0 ADA (estimate; not yet run on preprod) |
| Falcon-512, ETHFALCON hash, v5 (15 Dec) | 0.172-0.185 ADA | 1.13-1.19B (11-12%) | 1.56-1.72M (9-10%) | 666 B (standard) | about 0.45-0.5 ADA (estimate; not yet run on preprod) |
| Passkey, P-256 | 0.365 ADA | 1.65B (16%) | 4.26M (26%) | WebAuthn assertion | 0.629 ADA |

### Vault: one-time keys

[cardano-pq-vault](https://github.com/cardanobikes/cardano-pq-vault) uses WOTS+C, a Winternitz one-time signature with no checksum chains: the signer grinds a counter until the 64 digits of the message digest sum to a fixed S. Each key signs once, so every spend sends the rest of the funds to a new key's address. That makes it cheap, but it moves the bookkeeping to the wallet: never sign twice with one key, and give out a fresh address for every receive.

The signature check is [aiken-wots-c](https://github.com/cardanobikes/aiken-wots-c) (0.078 ADA at S = 640), a spike for improve.blue's proposed `aiken-wots-c` challenge. It uses LM-OTS framing (RFC 8554), which tweaks every hash step with its position. That defends against multi-target attacks across chain positions and keys, and costs about a third of the check. HarmonicLabs' vault, without the tweak and with classic checksum chains, checks for about 0.060 ADA on the same judge. It also keeps one stable address by holding its current key in a key UTxO marked by an NFT.

Grinding costs the signer, not the chain: at S = 640 it expects about 1.4 million tries, a few seconds in plain Python and milliseconds in native code. "About one second on a laptop" corresponds to S ≈ 650–660.

### LMS wallet: many spends per key, index on chain

[cardano-lms-wallet](https://github.com/cardanobikes/cardano-lms-wallet) uses LMS (RFC 8554, NIST SP 800-208) with 1,024 leaves per key. LMS is stateful: a leaf must never sign twice. The wallet keeps the next leaf index in a datum on chain, so a leaf below it is dead whatever the signer's own records say, and any spend that lands cancels the wallet's other outstanding signatures. A spend can also name a new key, signed by the old one. The signature check is cardanobikes' record from improve.blue's `aiken-lms` challenge, unchanged. Because the cost of a check is known before signing, the wallet grinds the fee one lovelace at a time for a short hash walk, which brought a spend to 0.424–0.426 ADA on preprod.

### SLH-DSA wallet: a final NIST standard

[cardano-slh-dsa-wallet](https://github.com/cardanobikes/cardano-slh-dsa-wallet) checks SLH-DSA-SHA2-128s (FIPS 205) in pure mode with an empty context. Its security rests only on hash functions, and it's stateless: one key and one address sign again and again. The check is cardanobikes' verifier from improve.blue's `plutus-slh-dsa` challenge. It costs about 0.30 ADA, and it was audited separately against an independent FIPS 205 implementation, the official vectors and mutation testing. The price is size: the 7,856-byte signature takes about half of a transaction's 16 KB limit, and most of the fee is for those bytes.

### Falcon wallet: smaller signatures, draft standard

[cardano-falcon-wallet](https://github.com/cardanobikes/cardano-falcon-wallet) wraps [plutus-falcon](https://github.com/cardanobikes/plutus-falcon). The lattice check runs as one big-integer multiplication (Kronecker substitution, 40-bit slots, modulo 2²⁰⁴⁸⁰ + 1), and the signature arrives pre-expanded so the script needs no decompression. The cheaper variant uses ETHFALCON's Keccak-based hash-to-point (ZKNox; the Keccak-PRNG option of EIP-8052), since Plutus already has `keccak_256`. The same Falcon key could then also be checked on Ethereum. Standard Falcon with SHAKE256 also works, but in v1 to v4, at 86% of a transaction's memory, it leaves room for nothing else. The wallet's v5 (15 December) changes that: it wraps plutus-falcon's new standard verifier, our entry that became the record in improve.blue's `plutus-falcon-512` challenge on 15 December (0.770 ADA per check there, 40.3 times cheaper than its baseline; ramosn's ramosn-falcon-fold, built on it, took the record later that day at 0.731 ADA). It takes Falcon's standard encodings, decompresses the 666-byte signature on chain, and checks a spend for 0.59-0.66 ADA in 40-45% of a transaction's memory. Its ETHFALCON variant uses the same code with the Keccak-PRNG hash (plutus-falcon's `ethfalcon-v4`) and checks a spend for 0.17-0.18 ADA, a third of v1 to v4's 0.57 ADA. Both are judge figures; v5 hasn't run on preprod yet. CIP-0206 leaves Falcon out for now, because FIPS 206 is still a draft and Falcon signing uses floating point.

### Passkey wallet: not post-quantum, but the same lesson

[cardano-passkey-wallet](https://github.com/cardanobikes/cardano-passkey-wallet) lets a passkey (Face ID, Touch ID, Windows Hello or a security key) control a script wallet. It checks a full WebAuthn assertion: the challenge must be the transaction's intent, the user must be verified, and the P-256 signature must be valid. A real Touch ID assertion from Chrome on macOS passed, at 0.373 ADA.

P-256 isn't post-quantum. It's here because it shows the same gap: Plutus has no P-256 builtin. Passing the modular inverses in as hints, each checked with one multiplication, makes plain Aiken (0.724 ADA) cheaper than hand-written UPLC (0.744 ADA). Half-size scalars (Antipa et al., SAC 2005: the wallet supplies the signature's point and a short pair of multipliers, so the script does 128 doublings instead of 256) halve that to 0.353 ADA. Even so, that's about 100 times the cost of the existing secp256k1 builtin.

## What builtins would change

- **CIP-0206 (ML-DSA and SLH-DSA builtins)**, by Quantova, status Proposed. It turns the SLH-DSA wallet's 0.30 ADA check into a builtin call. It also makes ML-DSA practical. The best ML-DSA-44 verifier in a script, the record in improve.blue's `plutus-ml-dsa-44` challenge (maxalexweber1-try15-20261215), costs 1.704 ADA per check but still needs up to 126% of a transaction's memory and 99% of its CPU, and about two thirds of its execution is Keccak-f[1600] permutations for SHAKE hashing.
- **How cheap an ML-DSA-44 builtin could be.** improve.blue's `mldsa44-verify` challenge times native C verifiers under one judge. The record, lisicky-shift (16 December; it builds on our `cardanobikes-fifth-state`, the record before it, which runs a fifth scalar Keccak permutation alongside the four-way AVX2 one), verifies an ML-DSA-44 signature in about 13.9 µs on an Intel Xeon 6975P-C, where libsodium's Ed25519 takes about 40 µs and the challenge's reference verifier about 24 µs. The judge projects that onto Plutus's Ed25519 pricing as about 18.5M CPU units, about a third of `verifyEd25519Signature`'s 53.4M intercept. That is a projection, not a cost model, but it says a well-implemented ML-DSA-44 builtin need not cost more than Ed25519 does today.
- **A Keccak-f[1600] builtin** ([plutus-keccak-builtin](https://github.com/cardanobikes/plutus-keccak-builtin), a draft proposal). It would make the SHAKE-based schemes affordable in scripts, standard Falcon included, without a new builtin per scheme. Keccak is about 77% of the execution of the improve.blue standard Falcon-512 record (0.731 ADA per check) and about two thirds of the ML-DSA-44 record's (1.704 ADA). The same Falcon verifier with ETHFALCON's Keccak-PRNG hash on the existing `keccak_256` builtin costs 0.211 ADA per check, about what standard Falcon would cost with the builtin; ML-DSA-44 would come to roughly 0.5-0.6 ADA and fit in one transaction. Both of those are estimates, not measurements.
- **A secp256r1 builtin** ([plutus-secp256r1](https://github.com/cardanobikes/plutus-secp256r1), a draft proposal following Ethereum's EIP-7951). A passkey spend would drop from about 0.63 ADA to about 0.25 ADA. It would also free the quarter of a transaction's memory that one passkey check takes now, so a passkey wallet could sit next to other scripts.

## The base layer: block headers

Stake pools sign every block header with a KES key: Sum6KES over Ed25519, 448 bytes today. improve.blue's proposed `kes-pq-header` challenge asks for the smallest post-quantum version. [kes-pq-header-spike](https://github.com/cardanobikes/kes-pq-header-spike) builds three layouts with ML-DSA-44 leaves, measured at all 64 periods with tampered inputs rejected:

| Layout | Header signature |
|---|---|
| SumKES (cardano-base layout; Quantova's reference) | 5,364 bytes |
| CompactSumKES, cardano-base layout ported as is | 5,204 bytes |
| **CompactSumKES with the leaf's key hashed** | **3,924 bytes** |

The header-size guardrail MBHS-01 caps headers at 5,000 bytes. Ported as is, CompactSumKES still exceeds it, because at the bottom level it carries the sibling leaf's full 1,312-byte ML-DSA key. That costs nothing with Ed25519, whose 32-byte key is the size of a hash. Hashing the leaf's key brings the signature to 3,924 bytes, under the guardrail even with the rest of the header. That needs a new single-period KES type, not only a new signature scheme.

A post-quantum KES leaf alone doesn't make block production quantum-safe. The operational certificate is still signed by an Ed25519 cold key, which a quantum attacker could forge, and the VRF key in every header is on the same curve. Measured as whole Conway headers, with real KES and certificate signatures ([Whole header](https://github.com/cardanobikes/kes-pq-header-spike#whole-header)):
- With the hashed-leaf KES, the header is 4,337 bytes.
- An ML-DSA-44 cold key takes it to 6,694 bytes (7,975 with the key in the header). Falcon-512 takes it to 4,940 (5,806).
- Two changes bring any cold-key scheme back to 4,234: a hash of the cold key in place of the key, and the operational certificate registered on chain at each KES rotation.
- That leaves 949 bytes for a post-quantum VRF. One of 608 bytes (iVRF, assumed) fits, at 4,699.

None of these comes near the headers under 1,500 bytes that CIP-0164 (Leios) assumes.

A pool can prepare for a post-quantum cold key now. [cardano-pool-pq-registry](https://github.com/cardanobikes/cardano-pool-pq-registry) has a pool's cold key sign a commitment to a hash-based key (SLH-DSA or LMS) in transaction metadata. A pool's first registration stands, and only the registered post-quantum key can replace it, so someone who later forges the cold key can't change it. It ran on preprod, including a second registration signed by the same cold key, which readers ignore.

## On preprod

On 9 December 2026 every wallet made real spends on Cardano's preprod testnet, from a node bootstrapped with a Mithril snapshot. Before each was submitted, its intent was read back from the transaction body and the signed transaction went through the ledger's own script evaluator. [Koios](https://preprod.koios.rest) reports every script as valid. The ledger's execution costs agree with the judge's, within the few percent a signature varies by.

| Wallet | Spend | Transaction | Fee |
|---|---|---|---|
| Vault | Two deposits swept to the next key | [4384f096…](https://preprod.cardanoscan.io/transaction/4384f0964c10f27198df220b88ebe0cec34f0d17a5ce65c3babc600c823bbf43) | 0.389 ADA |
| Vault | The next key's deposit closed out to a classical address | [50987982…](https://preprod.cardanoscan.io/transaction/509879825d15e9c9e54abc8815f146ae5abf67cee844bce738c82e4162654c9a) | 0.377 ADA |
| LMS | Pay from the index UTxO and two deposits | [81622dc2…](https://preprod.cardanoscan.io/transaction/81622dc2d8c82f4d24885f439b7948c8bfd24d819a8228edb8d381ad91a346f7) | 0.457 ADA |
| LMS | Reuse: same address and key, next leaf (fee ground for a short hash walk) | [21170258…](https://preprod.cardanoscan.io/transaction/21170258114f17c579710ba6afe675b2e7c4930d94f49215e529e358d2c269ca) | 0.426 ADA |
| LMS | Move to a new key, signed by the old one | [990f4ffc…](https://preprod.cardanoscan.io/transaction/990f4ffc41d31feee347f1b1fe74259ec54b0418f984457c8fe7097c001cd890) | 0.424 ADA |
| SLH-DSA | Pay, change back to the same address | [e7479a15…](https://preprod.cardanoscan.io/transaction/e7479a15ac3ce0909e20a063294439ef6f92340f82a9f081b9121f236c853b57) | 0.886 ADA |
| SLH-DSA | Merge the change with a second deposit: the same key signs again | [d30b7c7a…](https://preprod.cardanoscan.io/transaction/d30b7c7ae2120e3786727b4a92a5f21a1ffb84b58a13a038b7393e951b42a774) | 0.893 ADA |
| Falcon, ETHFALCON | Pay | [db4e6634…](https://preprod.cardanoscan.io/transaction/db4e663469570cd117b8c937d55046a79eae0fd3a2944085a27673a8078389bd) | 0.940 ADA |
| Falcon, ETHFALCON | Merge | [c0c5079d…](https://preprod.cardanoscan.io/transaction/c0c5079d3731d9000a6afa0ec2ed0940cb6d01ce6607b8f90480a80942303200) | 0.946 ADA |
| Falcon, SHAKE256 | Pay | [6e0e2fc3…](https://preprod.cardanoscan.io/transaction/6e0e2fc3dc5abdc1d8a105cc5918ce265079066d025e62500da62c2fc2095fbc) | 1.730 ADA |
| Falcon, SHAKE256 | Merge | [5722006d…](https://preprod.cardanoscan.io/transaction/5722006d911652d8b472c2068c1874e1944ba732fc8a179dfc77d9e61754d304) | 1.742 ADA |
| Passkey, half-size check | Pay, software P-256 key | [b9102b56…](https://preprod.cardanoscan.io/transaction/b9102b563d88af3d0d5330ab1ac3c80db4c94f071dac01898bc1f30fb3fe624c) | 0.629 ADA |
| Passkey, half-size check | Merge, software key | [b9abfe13…](https://preprod.cardanoscan.io/transaction/b9abfe137eb587e62953deae08d17c15918f94017143a03bd3e02dd3c0f017ba) | 0.631 ADA |
| Passkey, first version | Pay, **approved with Touch ID** in Chrome on macOS | [e17c221d…](https://preprod.cardanoscan.io/transaction/e17c221d5b30423bf7e3312183f0afa21e04da4a4b3dbfaddc80567eb2143060) | 1.107 ADA |
| Passkey, first version | Pay, software P-256 key | [7ddec311…](https://preprod.cardanoscan.io/transaction/7ddec31140baff4ff5bb1bc209337657b5df7c4f67e4443d4f894f24ba626ceb) | 1.004 ADA |
| Passkey, first version | Merge, software key | [648c6ba3…](https://preprod.cardanoscan.io/transaction/648c6ba3be7b1db8324797fbcd6b3f69f3f8cd2fe12e7ece3f72e9ce0e31d28e) | 1.014 ADA |

Each wallet published its script once as a reference script; the fees include the reference-script fee. Second runs of the SLH-DSA and Falcon wallets, each with its own keys and tooling, also landed: Falcon ETHFALCON ([06bd6270…](https://preprod.cardanoscan.io/transaction/06bd6270642850a1616ebb1889a9fd405cdb97f344e5cd8ee0f78d585715e99a), [8701a841…](https://preprod.cardanoscan.io/transaction/8701a841b59a7091be41095b9e8aabcb59933f59cd89bda23c52a5482e58739f)), Falcon SHAKE256 ([a3734f4b…](https://preprod.cardanoscan.io/transaction/a3734f4bfc435af3085142cdf6fcec64a98694878fd8265d1df981870956f720), [d310f6cb…](https://preprod.cardanoscan.io/transaction/d310f6cb936134bcd957c7861951f3314e6acd72aecf3f0870ab25386103bfa5)) and SLH-DSA ([ccfc8d5d…](https://preprod.cardanoscan.io/transaction/ccfc8d5d6a6a68399fd60e5a97f6c81c51263c4cb4ed042eaa99385af09edaf3), [71872c8f…](https://preprod.cardanoscan.io/transaction/71872c8f3027210188834565030f3d8c484c0de9a17fe3b8e4d0900083c88a01)). The Touch ID spend paid a little more than the software key's: its fee and budget had to be fixed before the passkey signed, so they carry a margin. [preprod/](preprod/) has the harness for the SLH-DSA, Falcon and passkey runs, the approval page, and a record of the run.

**Stake and governance with the same key.** The SLH-DSA wallet's v2 is its own stake credential and DRep credential. It signs certificates, withdrawals, votes, the fee and the validity range as well as inputs and outputs, with still one signature check per transaction. On preprod, with one key, it:
- registered and delegated to a pool ([b4aad9b5…](https://preprod.cardanoscan.io/transaction/b4aad9b57dc35c9d9cf639f8e365b12f9c7a78c84585be67f549d6705167473b), 0.909 ADA);
- registered as a DRep and delegated its votes to it ([24330753…](https://preprod.cardanoscan.io/transaction/243307539f5c53db261644121fa100e22fdebe64f1293337284b54ff4e2427ea), 0.909);
- withdrew zero ([1d1f36e7…](https://preprod.cardanoscan.io/transaction/1d1f36e78eb0af32c3108a4d87edd0a5b999d338dd7fce4ce0a884908285b52b), 0.901);
- voted Abstain on an InfoAction ([c15c7f34…](https://preprod.cardanoscan.io/transaction/c15c7f34a7397fefbec1abb04bfae8ecbae8ed3dff78c2b31c95d036ff61e41e), 0.903);
- retired the DRep and deregistered while spending from the wallet ([976b7f46…](https://preprod.cardanoscan.io/transaction/976b7f46ab24a968100c828d65133ae626ba504ba5d92adaed1027c2cd7cee43), 0.913).

The Falcon wallet's v2 did the same cycle in three transactions of 0.95–0.97 ADA each ([cardano-falcon-wallet](https://github.com/cardanobikes/cardano-falcon-wallet#v2-on-preprod)), and the passkey wallet's v2 in three of 0.66–0.69 ADA ([cardano-passkey-wallet](https://github.com/cardanobikes/cardano-passkey-wallet#v2-on-preprod); not post-quantum). The LMS wallet's v2 did it in three of 0.49–0.52 ADA ([cardano-lms-wallet](https://github.com/cardanobikes/cardano-lms-wallet#v2-stake-drep-and-votes)). Because an LMS leaf signs once, each of those transactions also spends the wallet's index UTxO and moves the stored leaf index up.

A post-quantum DRep key protects that DRep's votes; delegators' own stake keys still decide where voting power points.

**The BIKES wallets (10 December 2026).** Each wallet's current version now signs under a BIKES domain tag (`BIKES/<wallet>/v3`; the vault's v4 and the canary's v2), with the same logic and costs as before. All of them ran again on preprod, recorded in [preprod/2026-12-10-bikes.json](preprod/2026-12-10-bikes.json); [Koios](https://preprod.koios.rest) reports every script as valid.

| Wallet | What ran | Fees (ADA) |
|---|---|---|
| SLH-DSA v3 | Register, delegate, DRep and vote delegation ([936d489b…](https://preprod.cardanoscan.io/transaction/936d489beb32612ff5cc1998c144a8bddfb6e92cfd49180ccaa20a2254010a84)); withdraw and vote ([25d43a0b…](https://preprod.cardanoscan.io/transaction/25d43a0bbeb8340ab4826ae9162f62eb74b264494e8a7bb307b8c4374eeae9d2)); spend and deregister ([43712e77…](https://preprod.cardanoscan.io/transaction/43712e77dcc52002c01000716aee39df1888be1a3a0bb9ca96512ffa92be7848)) | 0.923 / 0.909 / 0.912 |
| Falcon v3, ETHFALCON | The same three ([42f4d6ff…](https://preprod.cardanoscan.io/transaction/42f4d6ff16396b74e5f44a7240fd15e9c652a29b9b36a5ef0453200da20414ea), [b6d8a3bb…](https://preprod.cardanoscan.io/transaction/b6d8a3bb4a6f3acee833b1bc481a2065263e6ab7035a2f6132760e06f8cf1f38), [b91c5495…](https://preprod.cardanoscan.io/transaction/b91c5495c11992de66e5b785c581f27e2b239c69c4b6868f35e496dd23a253de)) | 0.966 / 0.952 / 0.955 |
| Passkey v3, software key | The same three ([5d9da91e…](https://preprod.cardanoscan.io/transaction/5d9da91e932b9721d5495cdb8edd35324cfd6c909bcf2462290076567156a191), [8d1ec53d…](https://preprod.cardanoscan.io/transaction/8d1ec53d4a33a8ccc3d5c3b79ce90559da811d9138a4d6088a52d470aa677544), [f0dea190…](https://preprod.cardanoscan.io/transaction/f0dea190cb89ed042fc76ed4f2db1943d7fcc74e34d62c940b5641bb5caf1e89)) | 0.691 / 0.663 / 0.674 |
| LMS v3, case-on-Bool | The same three, leaves 0–2 ([d3c5abb0…](https://preprod.cardanoscan.io/transaction/d3c5abb08aba3529316dafdfe13cc8abf60817bf92acfc57f50acce52c2548ce), [6e0ca20a…](https://preprod.cardanoscan.io/transaction/6e0ca20af07a1c944e5164fa7dd27b0f8855880710df08757db4f2a8f7959112), [058f78e2…](https://preprod.cardanoscan.io/transaction/058f78e2684512a79e01b7f0609be70bb5d704084fe9ee6d8965cfa8eedbd28b)) | 0.493 / 0.470 / 0.478 |
| Vault v4 | Two deposits swept with one check ([b87410af…](https://preprod.cardanoscan.io/transaction/b87410afa61bc1e03a6d98df880979466f92cf1ee91a48d0373a1835eb957f52)); closed out ([03501328…](https://preprod.cardanoscan.io/transaction/03501328c06656e1056e14aa67cf4bb87d42d5ccdb8aadd7aa3891caf0fef653)) | 0.398 / 0.387 |
| Quantum canary v2 | TEST canary claimed ([1b7d2304…](https://preprod.cardanoscan.io/transaction/1b7d23043f6d72b1a41325c0e8732d4f721400450656f8c0595aba4a8f5653e5)); its gate then spent through the SLH-DSA v3 wallet ([849fca43…](https://preprod.cardanoscan.io/transaction/849fca43f2c9e0280bb517a066097c034265fd4d887f20659316e0882a6e9353)) | 0.224 / 0.930 |

The harness for the v3 wallets is `preprod/cw3.py` (SLH-DSA, Falcon, passkey, and the canary gate's post-quantum path) and `preprod/lms3.py`; they reuse `cw2.py` with the v3 scripts.

**Gated on the canary (11 December 2026).** The LMS wallet's v4 adds an Ed25519 path that works only while the BIKES quantum canary is unclaimed: the owner signs and a reference input shows the canary's token. On preprod a payment on that path cost 0.241 tADA, against 0.470 on the LMS path in the same wallet; without the canary or without the owner the node's evaluator refused it ([cardano-lms-wallet](https://github.com/cardanobikes/cardano-lms-wallet#v4-gated-on-the-quantum-canary); harness `preprod/lms4run.py`, record `preprod/2026-12-11-lms4.json`). The SLH-DSA wallet's v4 does the same: 0.243 tADA on the Ed25519 path against 0.910 on the SLH-DSA path ([cardano-slh-dsa-wallet](https://github.com/cardanobikes/cardano-slh-dsa-wallet#v4-gated-on-the-quantum-canary); harness `preprod/slh4run.py`, record `preprod/2026-12-11-slh4.json`). The Falcon wallet's v4 too: 0.268 tADA on the Ed25519 path against 1.019 on the Falcon path ([cardano-falcon-wallet](https://github.com/cardanobikes/cardano-falcon-wallet#v4-gated-on-the-quantum-canary); harness `preprod/fal4run.py`, record `preprod/2026-12-11-fal4.json`). The passkey wallet's v4 puts its P-256 passkey path behind the canary too, since P-256 falls with Ed25519. It adds a WOTS+C recovery key that still works after a claim: 0.714 tADA for a passkey payment and 0.474 for the recovery sweep ([cardano-passkey-wallet](https://github.com/cardanobikes/cardano-passkey-wallet#v4-gated-on-the-quantum-canary-with-a-post-quantum-recovery-key); harness `preprod/pk4run.py`, record `preprod/2026-12-11-pk4.json`). The vault's v5 adds an owner-key `Classic` path gated the same way: 0.223 tADA against 0.397 on its WOTS+C path ([cardano-pq-vault](https://github.com/cardanobikes/cardano-pq-vault#v5-the-canary-gated-vault)). Every BIKES wallet is now gated on the canary.

## Limits

- **Unaudited, and not on mainnet.** Except for the SLH-DSA verifier, which had its own audit, nothing here has been audited. Each repository has unit tests and judge cases, including tampering and edge cases, and every wallet has made real spends on preprod.
- **One run each.** The preprod fees come from one run per wallet. Execution varies by a few percent with the signature, and a fee depends on what else a transaction carries.
- **Classical parts remain.** Collateral inputs are signed with Ed25519, though collateral is only taken if a script fails. Any classical stake key on a wallet's address stays exposed; each wallet's v2 avoids one by being its own stake credential.
- **What a signature covers.** The wallets sign input references and outputs; each wallet's v2 also signs the fee, validity range, certificates, withdrawals and votes. Collateral, metadata and the transaction id stay unsigned. So a pending spend can be rebuilt under another transaction id, which was shown on preprod. In v1 the rebuilt spend can also drop the signer's TTL.
- **Falcon's variant.** The ETHFALCON wallet uses ETHFALCON's hash, not the standard one. Since v5 the standard one costs nearly as little per check (judge figures; v5 hasn't run on preprod yet).

## Repositories

| Repository | What it is |
|---|---|
| [cardano-pq-vault](https://github.com/cardanobikes/cardano-pq-vault) | WOTS+C vault: one-time keys, 0.087 ADA per spend |
| [cardano-lms-wallet](https://github.com/cardanobikes/cardano-lms-wallet) | LMS (RFC 8554) wallet, reusable address, 1,024 spends per key, leaf index kept on chain, 0.097 ADA execution per spend; v2 is also its own stake and DRep credential |
| [cardano-slh-dsa-wallet](https://github.com/cardanobikes/cardano-slh-dsa-wallet) | SLH-DSA (FIPS 205) wallet, reusable address, 0.303 ADA per spend; v2 is also its own stake and DRep credential |
| [cardano-falcon-wallet](https://github.com/cardanobikes/cardano-falcon-wallet) | Falcon-512 wallet, reusable address, 0.566 ADA per spend; v2 is also its own stake and DRep credential; v5 takes the standard encodings, 0.59-0.66 ADA per check for standard Falcon-512 and 0.17-0.18 ADA with ETHFALCON's hash; Plutus Data encoder for computing messages |
| [cardano-passkey-wallet](https://github.com/cardanobikes/cardano-passkey-wallet) | Passkey (WebAuthn, P-256) wallet, 0.365 ADA per spend with half-size verification, checked with a real Touch ID passkey; v2 is also its own stake and DRep credential |
| [cardano-quantum-canary](https://github.com/cardanobikes/cardano-quantum-canary) | A secp256k1 bounty nobody holds the key to, and a gate whose Ed25519 path closes once it's claimed; ran on preprod |
| [aiken-wots-c](https://github.com/cardanobikes/aiken-wots-c) | WOTS+C signature check in Aiken, 0.078 ADA |
| [plutus-falcon](https://github.com/cardanobikes/plutus-falcon) | Falcon-512 checks in hand-written UPLC: standard Falcon-512 with standard encodings, 0.770 ADA per check (the improve.blue record on 15 December, since bettered by ramosn-falcon-fold, which builds on it); the ETHFALCON variant, 0.211 ADA per check; earlier versions 0.560 and 1.32 ADA |
| [plutus-keccak-builtin](https://github.com/cardanobikes/plutus-keccak-builtin) | Draft proposal: a Keccak-f[1600] builtin |
| [plutus-secp256r1](https://github.com/cardanobikes/plutus-secp256r1) | Draft proposal: a secp256r1 (passkey) builtin |
| [cardano-pool-pq-registry](https://github.com/cardanobikes/cardano-pool-pq-registry) | A pool commits to a post-quantum key now, signed by its cold key (experimental metadata convention, one-file Python tool) |
| [kes-pq-header-spike](https://github.com/cardanobikes/kes-pq-header-spike) | Post-quantum KES header layouts, 3,924-byte minimum; the whole header with post-quantum cold keys and VRF |

## Credits

- **HarmonicLabs:** [winternitz-vault](https://github.com/HarmonicLabs/winternitz-vault), the first Winternitz vault on Cardano, and prior art for signing serialised inputs and outputs.
- **Dean Little:** Solana's Winternitz Vault, the pattern of one-time hash-based keys rotated on every spend.
- **Quantova:** CIP-0206 (ML-DSA and SLH-DSA builtins), the ML-DSA-44 SumKES reference (5,364 bytes), and CIPs PR #1341 (ML-DSA-44 KES leaf). **hjeljeli32:** CIPs PR #1320, CPS-0030's measurement of Falcon as the KES leaf.
- **Muhammed F. Esgin, Oguzhan Ersoy, Veronika Kuchta, Julian Loss, Amin Sakzad, Ron Steinfeld, Wayne Yang and Raymond K. Zhao:** iVRF (ASIA CCS 2023), and Esgin's comparison of post-quantum VRF sizes. **CIP-0164** (William Wolff, Brian W Bush, Sebastian Nagel, Nicolas Frisby, Giorgos Panagiotakos, Andre Knipsel, Yves Hauser, Simon Gellis, Paul Clark): Leios's header-size assumption.
- **IntersectMBO:** cardano-node and cardano-cli. **IOG:** Mithril, which bootstrapped the preprod node. **Koios:** the independent check of the preprod transactions.
- **Ryun1 and improve.blue:** the challenges, `uplc-judge` and its pinned cost model, and the proposed `aiken-wots-c` and `kes-pq-header` challenges. **Minhcardanian** proposed `plutus-falcon-512`. **ramosn** (ramosn-falcon-compact and earlier entries; ramosn-falcon-fold, the current `plutus-falcon-512` record) and **maxalexweber1** (maxalexweber1-try14-20261214, whose Keccak engine it uses, and maxalexweber1-try15-20261215, the current `plutus-ml-dsa-44` record): the work the standard Falcon verifier builds on, used under Apache-2.0. In `mldsa44-verify`, **lisicky**, **ramosn** and **wolf31o2**: the entries our C verifier built on and those that built on it, among them lisicky-shift, the current record.
- **ZKNox (Renaud Dubois, Simon Masson and team)** and the **EIP-8052 authors** (Renaud Dubois, Simon Masson, Antonio Sanso, Marius van der Wijden, Kevaundray Wedderburn, Zhenfei Zhang, Nicolas Consigny): ETHFALCON and the Keccak-PRNG hash-to-point. **Thomas Prest:** the original falcon.py.
- **The Falcon team** (Fouque, Hoffstein, Kirchner, Lyubashevsky, Pornin, Prest, Ricosset, Seiler, Whyte, Zhang). **The SPHINCS+ team** (Aumasson, Bernstein, Beullens, Dobraunig, Eichlseder, Fluhrer, Gazdag, Hülsing, Kampanakis, Kölbl, Lange, Lauridsen, Mendel, Niederhagen, Rechberger, Rijneveld, Schwabe, Westerbaan). **NIST:** FIPS 204, FIPS 205, the FIPS 206 draft and NIST IR 8547.
- **WOTS+C:** Hülsing, Kudinov, Ronen and Yogev. **RFC 8554 (LMS):** McGrew, Curcio and Fluhrer. **NIST SP 800-208.** **QRL:** the protocol-level one-time-signature index, precedent for keeping the LMS index on chain.
- **EIP-7951** (Carl Beekhuizen, Ulaş Erdoğan, Doğan Alpaslan) and the **W3C WebAuthn** specification. **Adrian Antipa, Daniel Brown, Robert Gallant, Rob Lambert, René Struik and Scott Vanstone:** accelerated (half-size) ECDSA verification, SAC 2005.
- **IntersectMBO:** cardano-base's KES implementations. **CIP-0101** (Sergei Patrikeev, Iñigo Querejeta-Azurmendi, Michael Peyton Jones) and **CIP-0122/0123** (Koz Ross): the `keccak_256` and bitwise builtins these checks use.
- **Aiken**, **RustCrypto** (`slh-dsa`, `ml-dsa`), **Thomas Pornin**'s `fn-dsa`, **ed25519-dalek**, **PyCA cryptography** and **pycryptodome:** the tools.
- **The Cardano Developer Portal**, on signature domain separation, and **CertiK**, on binding passkey challenges to transactions.

Text licensed under CC BY 4.0. The code in each repository is Apache-2.0.
