# Post-quantum Cardano, today

What can protect ADA from quantum computers right now, with no hard fork; what it costs; and what would make it cheaper. Measured in December 2026.

By Nate (cardanochest, BIKES stake pool). Research, code and measurements were done with Claude (Anthropic) as an AI assistant. Everything here is research code: unaudited and not yet run on a public testnet. Don't put real funds in it.

## In short

Cardano's wallets sign with Ed25519. A large enough quantum computer running Shor's algorithm could forge Ed25519 signatures, and with them, spend other people's ADA. No such computer exists yet. But NIST's draft transition plan (NIST IR 8547) proposes deprecating quantum-vulnerable signatures after 2030 and disallowing them after 2035.

Changing Cardano's own signatures takes hard forks. Smart contracts, though, can already check post-quantum signatures, so ADA can be moved into a contract that only a post-quantum signature can unlock. I built and measured four such wallets:

| Wallet | What protects it | Address | Fees per spend (estimate) |
|---|---|---|---|
| [Post-quantum vault](https://github.com/cardanochest/cardano-pq-vault) | Hash-based one-time keys (WOTS+C) | New one every spend | ~0.39 ADA |
| [SLH-DSA wallet](https://github.com/cardanochest/cardano-slh-dsa-wallet) | SLH-DSA, NIST's final hash-based standard (FIPS 205) | Reusable | ~0.88 ADA |
| [Falcon wallet](https://github.com/cardanochest/cardano-falcon-wallet) | Falcon-512, lattice-based; its standard (FIPS 206) is still a draft | Reusable | ~0.93 ADA |
| [Passkey wallet](https://github.com/cardanochest/cardano-passkey-wallet) | A phone or laptop passkey (P-256). **Not** post-quantum | Reusable | ~0.99 ADA |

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

Every cost is execution fee as Cardano mainnet charges it: 0.0577 lovelace per memory unit plus 0.0000721 per CPU step. They're measured with [improve.blue](https://github.com/Ryun1/improve.blue)'s `uplc-judge` under its pinned mainnet cost model (protocol version 11), with full ScriptContexts. "Whole spend" adds the size fee (155,381 lovelace plus 44 per byte) and the reference-script fee (15 per byte). Those totals are estimates, not on-chain measurements. A transaction may use at most 10 billion CPU steps and 16.5 million memory units.

| Wallet | Execution per spend | CPU | Memory | Signature | Whole spend (estimate) |
|---|---|---|---|---|---|
| Vault, WOTS+C | 0.087 ADA | 0.40B (4%) | 1.0M (6%) | 2,080 B | ~0.39 ADA |
| SLH-DSA-SHA2-128s | 0.303 ADA | 2.03B (20%) | 2.72M (16%) | 7,856 B | ~0.88 ADA |
| Falcon-512, ETHFALCON hash | 0.566 ADA | 3.70B (37%) | 5.18M (31%) | 2,600 B (packed) | ~0.93 ADA |
| Falcon-512, standard SHAKE256 | 1.327 ADA | 7.06B (71%) | 14.17M (86%) | 2,600 B (packed) | ~1.71 ADA |
| Passkey, P-256 | 0.732 ADA | 3.33B (33%) | 8.52M (52%) | WebAuthn assertion | ~0.99 ADA |

### Vault: one-time keys

[cardano-pq-vault](https://github.com/cardanochest/cardano-pq-vault) uses WOTS+C, a Winternitz one-time signature with no checksum chains: the signer grinds a counter until the 64 digits of the message digest sum to a fixed S. Each key signs once, so every spend sends the rest of the funds to a new key's address. That makes it cheap, but it moves the bookkeeping to the wallet: never sign twice with one key, and give out a fresh address for every receive.

The signature check is [aiken-wots-c](https://github.com/cardanochest/aiken-wots-c) (0.078 ADA at S = 640), a spike for improve.blue's proposed `aiken-wots-c` challenge. It uses LM-OTS framing (RFC 8554), which tweaks every hash step with its position. That defends against multi-target attacks across chain positions and keys, and costs about a third of the check. HarmonicLabs' vault, without the tweak and with classic checksum chains, checks for about 0.060 ADA on the same judge. It also keeps one stable address by holding its current key in a key UTxO marked by an NFT.

Grinding costs the signer, not the chain: at S = 640 it expects about 1.4 million tries, a few seconds in plain Python and milliseconds in native code. "About one second on a laptop" corresponds to S ≈ 650–660.

### SLH-DSA wallet: a final NIST standard

[cardano-slh-dsa-wallet](https://github.com/cardanochest/cardano-slh-dsa-wallet) checks SLH-DSA-SHA2-128s (FIPS 205) in pure mode with an empty context. Its security rests only on hash functions, and it's stateless: one key and one address sign again and again. The check is cardanochest's verifier from improve.blue's `plutus-slh-dsa` challenge. It costs about 0.30 ADA, and it was audited separately against an independent FIPS 205 implementation, the official vectors and mutation testing. The price is size: the 7,856-byte signature takes about half of a transaction's 16 KB limit, and most of the fee is for those bytes.

### Falcon wallet: smaller signatures, draft standard

[cardano-falcon-wallet](https://github.com/cardanochest/cardano-falcon-wallet) wraps [plutus-falcon](https://github.com/cardanochest/plutus-falcon). The lattice check runs as one big-integer multiplication (Kronecker substitution, 40-bit slots, modulo 2²⁰⁴⁸⁰ + 1), and the signature arrives pre-expanded so the script needs no decompression. The cheaper variant uses ETHFALCON's Keccak-based hash-to-point (ZKNox; the Keccak-PRNG option of EIP-8052), since Plutus already has `keccak_256`. The same Falcon key could then also be checked on Ethereum. Standard Falcon with SHAKE256 also works, but at 86% of a transaction's memory it leaves room for nothing else. CIP-0206 leaves Falcon out for now, because FIPS 206 is still a draft and Falcon signing uses floating point.

### Passkey wallet: not post-quantum, but the same lesson

[cardano-passkey-wallet](https://github.com/cardanochest/cardano-passkey-wallet) lets a passkey (Face ID, Touch ID, Windows Hello or a security key) control a script wallet. It checks a full WebAuthn assertion: the challenge must be the transaction's intent, the user must be verified, and the P-256 signature must be valid. A real Touch ID assertion from Chrome on macOS passed, at 0.739 ADA.

P-256 isn't post-quantum. It's here because it shows the same gap: Plutus has no P-256 builtin. Passing the two modular inverses in as hints, each checked with one multiplication, makes plain Aiken (0.724 ADA) cheaper than hand-written UPLC (0.744 ADA). Even so, that's about 200 times the cost of the existing secp256k1 builtin.

## What builtins would change

- **CIP-0206 (ML-DSA and SLH-DSA builtins)**, by Quantova, status Proposed. It turns the SLH-DSA wallet's 0.30 ADA check into a builtin call. It also makes ML-DSA possible at all. In a script, ML-DSA-44 needs about 99 Keccak-f[1600] permutations of SHAKE hashing. At about 0.084 ADA each, at most 16 fit in a transaction's memory.
- **A Keccak-f[1600] builtin** ([plutus-keccak-builtin](https://github.com/cardanochest/plutus-keccak-builtin), a draft proposal). It would make the SHAKE-based schemes affordable in scripts, standard Falcon included, without a new builtin per scheme.
- **A secp256r1 builtin** ([plutus-secp256r1](https://github.com/cardanochest/plutus-secp256r1), a draft proposal following Ethereum's EIP-7951). A passkey spend would drop from about 1 ADA to about 0.25 ADA. It would also free the half of a transaction's memory that one passkey check takes now, so a passkey wallet could sit next to other scripts.

## The base layer: block headers

Stake pools sign every block header with a KES key: Sum6KES over Ed25519, 448 bytes today. improve.blue's proposed `kes-pq-header` challenge asks for the smallest post-quantum version. [kes-pq-header-spike](https://github.com/cardanochest/kes-pq-header-spike) builds three layouts with ML-DSA-44 leaves, measured at all 64 periods with tampered inputs rejected:

| Layout | Header signature |
|---|---|
| SumKES (cardano-base layout; Quantova's reference) | 5,364 bytes |
| CompactSumKES, cardano-base layout ported as is | 5,204 bytes |
| **CompactSumKES with the leaf's key hashed** | **3,924 bytes** |

The header-size guardrail MBHS-01 caps headers at 5,000 bytes. Ported as is, CompactSumKES still exceeds it, because at the bottom level it carries the sibling leaf's full 1,312-byte ML-DSA key. That costs nothing with Ed25519, whose 32-byte key is the size of a hash. Hashing the leaf's key brings the signature to 3,924 bytes, under the guardrail even with the rest of the header. That needs a new single-period KES type, not only a new signature scheme.

A post-quantum KES leaf alone doesn't make block production quantum-safe: the operational certificate is still signed by an Ed25519 cold key, which a quantum attacker could forge.

## Limits

- **Unaudited and untested on a public testnet.** Except for the SLH-DSA verifier, which had its own audit, nothing here has been audited. Each repository has unit tests and judge cases, including tampering and edge cases. No wallet has made a round trip on a public testnet yet.
- **Estimates.** The "whole spend" fees are calculations from measured execution and estimated transaction sizes.
- **Classical parts remain.** Collateral inputs are signed with Ed25519, though collateral is only taken if a script fails. Any classical stake key on a wallet's address stays exposed.
- **Falcon's variant.** The cheaper Falcon wallet uses ETHFALCON's hash, not the standard one.

## Repositories

| Repository | What it is |
|---|---|
| [cardano-pq-vault](https://github.com/cardanochest/cardano-pq-vault) | WOTS+C vault: one-time keys, 0.087 ADA per spend |
| [cardano-slh-dsa-wallet](https://github.com/cardanochest/cardano-slh-dsa-wallet) | SLH-DSA (FIPS 205) wallet, reusable address, 0.303 ADA per spend |
| [cardano-falcon-wallet](https://github.com/cardanochest/cardano-falcon-wallet) | Falcon-512 wallet, reusable address, 0.566 ADA per spend; Plutus Data encoder for computing messages |
| [cardano-passkey-wallet](https://github.com/cardanochest/cardano-passkey-wallet) | Passkey (WebAuthn, P-256) wallet, 0.732 ADA per spend, checked with a real Touch ID passkey |
| [aiken-wots-c](https://github.com/cardanochest/aiken-wots-c) | WOTS+C signature check in Aiken, 0.078 ADA |
| [plutus-falcon](https://github.com/cardanochest/plutus-falcon) | Falcon-512 checks in hand-written UPLC, 0.560 and 1.32 ADA |
| [plutus-keccak-builtin](https://github.com/cardanochest/plutus-keccak-builtin) | Draft proposal: a Keccak-f[1600] builtin |
| [plutus-secp256r1](https://github.com/cardanochest/plutus-secp256r1) | Draft proposal: a secp256r1 (passkey) builtin |
| [kes-pq-header-spike](https://github.com/cardanochest/kes-pq-header-spike) | Post-quantum KES header layouts, 3,924-byte minimum |

## Credits

- **HarmonicLabs:** [winternitz-vault](https://github.com/HarmonicLabs/winternitz-vault), the first Winternitz vault on Cardano, and prior art for signing serialised inputs and outputs.
- **Dean Little:** Solana's Winternitz Vault, the pattern of one-time hash-based keys rotated on every spend.
- **Quantova:** CIP-0206 (ML-DSA and SLH-DSA builtins), and the ML-DSA-44 SumKES reference (5,364 bytes).
- **Ryun1 and improve.blue:** the challenges, `uplc-judge` and its pinned cost model, and the proposed `aiken-wots-c` and `kes-pq-header` challenges.
- **ZKNox (Renaud Dubois, Simon Masson and team)** and the **EIP-8052 authors** (Renaud Dubois, Simon Masson, Antonio Sanso, Marius van der Wijden, Kevaundray Wedderburn, Zhenfei Zhang, Nicolas Consigny): ETHFALCON and the Keccak-PRNG hash-to-point. **Thomas Prest:** the original falcon.py.
- **The Falcon team** (Fouque, Hoffstein, Kirchner, Lyubashevsky, Pornin, Prest, Ricosset, Seiler, Whyte, Zhang). **The SPHINCS+ team** (Aumasson, Bernstein, Beullens, Dobraunig, Eichlseder, Fluhrer, Gazdag, Hülsing, Kampanakis, Kölbl, Lange, Lauridsen, Mendel, Niederhagen, Rechberger, Rijneveld, Schwabe, Westerbaan). **NIST:** FIPS 204, FIPS 205, the FIPS 206 draft and NIST IR 8547.
- **WOTS+C:** Hülsing, Kudinov, Ronen and Yogev. **RFC 8554 (LMS):** McGrew, Curcio and Fluhrer.
- **EIP-7951** (Carl Beekhuizen, Ulaş Erdoğan, Doğan Alpaslan) and the **W3C WebAuthn** specification.
- **IntersectMBO:** cardano-base's KES implementations. **CIP-0101** (Sergei Patrikeev, Iñigo Querejeta-Azurmendi, Michael Peyton Jones) and **CIP-0122/0123** (Koz Ross): the `keccak_256` and bitwise builtins these checks use.
- **Aiken**, **RustCrypto** (`slh-dsa`, `ml-dsa`), **PyCA cryptography** and **pycryptodome:** the tools.
- **The Cardano Developer Portal**, on signature domain separation, and **CertiK**, on binding passkey challenges to transactions.

Text licensed under CC BY 4.0. The code in each repository is Apache-2.0.
