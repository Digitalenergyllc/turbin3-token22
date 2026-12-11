# Turbin3 Week 4: Token-2022 Remittance Stablecoin

An Anchor program and LiteSVM test suite for a remittance stablecoin built on Token-2022 extensions, then re-issued with a seizure authority and confidential transfers. Forked from the class reference repo (Princeadxisrael/token-22-turbin3-q3-); the reference's own instructions and tests are kept and still pass.

My work is in `programs/t22/src/lib.rs` (the instructions below) and two test files: `tests/stablecoin.rs` (Tasks 1–4) and `tests/private_stablecoin.rs` (Tasks 5–6).

## Instructions I added

| Instruction | Task | What it does |
|---|---|---|
| `create_stablecoin_mint` | 1, 3 | Mint with TransferFeeConfig, MetadataPointer (pointing at the mint itself), DefaultAccountState (Frozen) and MintCloseAuthority, sized with `ExtensionType::try_calculate_account_len`, every extension initialized before `InitializeMint2`. On-chain TokenMetadata is written after, into the mint. |
| `kyc_thaw` | 4 | The freeze authority thaws one holder's account after KYC. The mint-level default stays Frozen. |
| `transfer_with_fee` | 2, 3 | Reads the mint through `StateWithExtensions`, computes the fee with `calculate_epoch_fee(current_epoch, amount)`, and transfers with `transfer_checked_with_fee`. |
| `create_private_stablecoin_mint` | 5 | Re-issue: Task 1's extension set plus PermanentDelegate, ConfidentialTransferMint (manual approval) and ConfidentialTransferFeeConfig. |

## Design notes

- **Order matters.** Fixed-size extensions are initialized before `InitializeMint2`. TokenMetadata is variable length and goes after, so the mint is funded up front for the space it will grow into.
- **Frozen by default needs a freeze authority.** Token-2022 refuses `DefaultAccountState::Frozen` on a mint with no freeze authority, since nothing could ever thaw an account.
- **Thaw one account, not the default.** KYC approval thaws a single account. Changing the mint's default state would unfreeze every future account, which is not what KYC means.
- **The fee is live, not cached.** The fee config holds an older and a newer rate, with the newer one taking effect at a set epoch. `calculate_epoch_fee` picks the rate in force now and applies the maximum-fee cap.
- **Fees are withheld on the receiver.** A 10-token transfer at 0.5% debits the sender 10, credits the receiver 9.95, and withholds 0.05 in the receiver's account for the issuer to harvest.
- **Mints are read through `StateWithExtensions` only.** Because `unpack` checks only the byte layout, accounts that are parsed also carry an `owner = token_program` constraint, so a look-alike account from another program can't pass as the mint.

## The re-issue (Task 5) and the gaps

Confidential transfers can only be enabled when a mint is created, so meeting the new requirements means issuing a new mint.

1. **Confidential + fee needs a third extension.** A fee mint that goes confidential also needs **ConfidentialTransferFeeConfig**. The fee is a percentage of an amount nobody can see, so the withheld fee is itself encrypted, to the fee authority's ElGamal key.
2. **A plain confidential transfer is rejected on a fee mint.** Senders must use `transfer_with_fee`, which needs five ZK proofs instead of three. The extra two prove the fee was computed correctly from the hidden amount and that the encrypted fee is well formed.
3. **Seizure and confidentiality conflict.** See the written finding below.

## Confidential lifecycle (Task 6)

Thaw (KYC) → **ConfigureAccount** (owner-only) → **ApproveAccount** (issuer, because the policy is manual) → **Deposit** (public to pending) → **ApplyPendingBalance** (pending to available) → **confidential transfer with fee** (lands in the receiver's pending) → receiver **ApplyPendingBalance** → **Withdraw** (available to public).

ConfigureAccount is owner-only even though anyone can create a token account for someone else. The account's ElGamal and AES keys are derived from the owner's signature, and the pubkey-validity proof shows the owner holds the matching secret key.

## Written finding: a sanctioned user who goes confidential first

**What happens if a sanctioned user moves their balance into the confidential system before the permanent delegate acts?**

The permanent delegate can only seize the **public** balance. Once tokens are deposited and applied to the confidential available balance, moving them requires ZK proofs built from the holder's ElGamal secret key, and the issuer does not have that key. The permanent delegate's authority is real but blind: it can move a balance it can see and prove, and a confidential balance is neither.

The test `permanent_delegate_cannot_reach_confidential_balance` shows this. Alice holds 100,000 and deposits 80,000 into confidential. The issuer seizes her public 20,000 without her signature. A further seizure fails with insufficient funds, and the 80,000 stays in her confidential balance.

So "seizable" and "confidential" on the same mint give the regulator less than it appears to. What the issuer can still do:

- **Gate entry.** With manual approval, the issuer decides which accounts may use confidential transfers at all. Screening happens before approval, not after.
- **Freeze.** The freeze authority can freeze the account, which should stop it sending, so the funds are immobilized even though they can't be recovered. (Not tested in this repo.)
- **See amounts.** An auditor ElGamal key on the mint lets the issuer decrypt every transfer amount. It gives visibility, not control.

The practical design lesson: an issuer that must both seize and offer privacy has to act at the gate (approval and KYC), because once value is inside the confidential system, the seizure authority cannot follow it.

## Tests

LiteSVM, Rust.

| File | Tests |
|---|---|
| `tests/stablecoin.rs` | mint stacks four extensions plus metadata; new account frozen until KYC thaw; only the freeze authority can thaw; transfer withholds the epoch fee; large fee capped at maximum |
| `tests/private_stablecoin.rs` | re-issued mint carries forward and adds seizure and privacy; configured account needs issuer approval; full confidential lifecycle; permanent delegate cannot reach confidential balance |
| `tests/test_initialize.rs`, `tests/confidential.rs`, `tests/authority.rs` | reference tests, unchanged |

![All tests passing](docs/tests-passing.png)

## Run

    anchor build
    cargo test -p t22

Tests load `target/deploy/t22.so`, so build first. The confidential tests generate real ZK proofs and take about 20 seconds.
