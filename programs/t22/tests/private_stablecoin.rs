//! Week 4, Tasks 5 and 6: the re-issued private stablecoin.
//!
//! Task 5: the mint carries Task 1's extensions forward and adds a seizure
//!         authority (PermanentDelegate) plus confidential transfers with a
//!         manual approve policy.
//! Task 6: the full confidential lifecycle on that mint, and the gap between
//!         seizure and confidentiality.
//!
//! ZK proof plumbing (stage_proof, close_contexts, balance decryption) is
//! adapted from the reference repo's tests/confidential.rs.

use anchor_lang::{
    prelude::Pubkey,
    solana_program::{instruction::Instruction, system_program},
    InstructionData, ToAccountMetas,
};
use litesvm::LiteSVM;
use proofext::instruction::ProofLocation;
use proofgen::{
    transfer_with_fee::transfer_with_fee_split_proof_data, withdraw::withdraw_proof_data,
};
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;
use std::num::NonZeroI8;
use t22::{accounts, instruction, ID};
use t22new::{
    extension::{
        confidential_transfer::{
            instruction as ct_ix, ConfidentialTransferAccount, ConfidentialTransferMint,
        },
        confidential_transfer_fee::{ConfidentialTransferFeeAmount, ConfidentialTransferFeeConfig},
        permanent_delegate::PermanentDelegate,
        BaseStateWithExtensions, ExtensionType, StateWithExtensions,
    },
    instruction::{initialize_account3, mint_to},
    state::{Account as TokenAccountState, Mint as MintState},
};
use zk::{
    encryption::{
        auth_encryption::{AeCiphertext, AeKey},
        derivation::derive_confidential_keys,
        elgamal::{ElGamalCiphertext, ElGamalKeypair, ElGamalPubkey},
    },
    zk_elgamal_proof_program::pubkey_validity::build_pubkey_validity_proof_data,
};
use zkif::{
    instruction::{close_context_state, ContextStateInfo, ProofInstruction},
    proof_data::ZkProofData,
    state::ProofContextState,
};

const TOKEN_2022_PROGRAM_ID: Pubkey = anchor_spl::token_interface::spl_token_2022::ID;
const ZK_PROGRAM_ID: Pubkey = zkif::ID;
const DECIMALS: u8 = 6;
const FEE_BPS: u16 = 50; // 0.5%
const MAX_FEE: u64 = 5_000_000;

// ---------------------------------------------------------------------------
// Transaction helpers
// ---------------------------------------------------------------------------

fn setup() -> (LiteSVM, Keypair) {
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/deploy/t22.so");
    svm.add_program_from_file(ID, path).unwrap();
    (svm, payer)
}

fn send(svm: &mut LiteSVM, payer: &Keypair, ixs: &[Instruction], extra: &[&Keypair]) {
    svm.expire_blockhash();
    let mut signers: Vec<&Keypair> = vec![payer];
    signers.extend_from_slice(extra);
    let mut tx = Transaction::new_unsigned(Message::new(ixs, Some(&payer.pubkey())));
    tx.try_sign(&signers, svm.latest_blockhash()).unwrap();
    if let Err(e) = svm.send_transaction(tx) {
        panic!("tx failed: {:?}\nlogs: {:#?}", e.err, e.meta.logs);
    }
}

fn send_expect_fail(svm: &mut LiteSVM, payer: &Keypair, ixs: &[Instruction], extra: &[&Keypair]) -> Vec<String> {
    svm.expire_blockhash();
    let mut signers: Vec<&Keypair> = vec![payer];
    signers.extend_from_slice(extra);
    let mut tx = Transaction::new_unsigned(Message::new(ixs, Some(&payer.pubkey())));
    tx.try_sign(&signers, svm.latest_blockhash()).unwrap();
    match svm.send_transaction(tx) {
        Ok(_) => panic!("expected failure, but it succeeded"),
        Err(e) => e.meta.logs,
    }
}

// ---------------------------------------------------------------------------
// Mint and account setup
// ---------------------------------------------------------------------------

/// Re-issued mint, plus the fee authority's ElGamal keypair
/// (the only key that can read withheld confidential fees).
fn create_private_stablecoin(svm: &mut LiteSVM, payer: &Keypair) -> (Keypair, ElGamalKeypair) {
    let mint = Keypair::new();
    let (fee_elgamal, _) = derive_confidential_keys(payer, b"").unwrap();
    let fee_pubkey: [u8; 32] = fee_elgamal.pubkey().into();
    let ix = Instruction {
        program_id: ID,
        accounts: accounts::CreatePrivateStablecoinMint {
            payer: payer.pubkey(),
            mint: mint.pubkey(),
            token_program: TOKEN_2022_PROGRAM_ID,
            system_program: system_program::ID,
        }
        .to_account_metas(None),
        data: instruction::CreatePrivateStablecoinMint {
            decimals: DECIMALS,
            basis_points: FEE_BPS,
            maximum_fee: MAX_FEE,
            name: "Remit USD Private".to_string(),
            symbol: "rUSDp".to_string(),
            uri: "https://example.com/rusdp.json".to_string(),
            withdraw_withheld_authority_elgamal_pubkey: fee_pubkey,
        }
        .data(),
    };
    send(svm, payer, &[ix], &[&mint]);
    (mint, fee_elgamal)
}

fn kyc_thaw_ix(token_account: &Pubkey, mint: &Pubkey, freeze_authority: &Pubkey) -> Instruction {
    Instruction {
        program_id: ID,
        accounts: accounts::KycThaw {
            token_account: *token_account,
            mint: *mint,
            freeze_authority: *freeze_authority,
            token_program: TOKEN_2022_PROGRAM_ID,
        }
        .to_account_metas(None),
        data: instruction::KycThaw {}.data(),
    }
}

/// Create a holder account and clear KYC (thaw). Sized for the three
/// account-side extensions: TransferFeeAmount is required at creation, the
/// two confidential ones are written later by ConfigureAccount.
fn new_kyc_account(svm: &mut LiteSVM, payer: &Keypair, mint: &Pubkey, owner: &Pubkey) -> Pubkey {
    let space = ExtensionType::try_calculate_account_len::<TokenAccountState>(&[
        ExtensionType::TransferFeeAmount,
        ExtensionType::ConfidentialTransferAccount,
        ExtensionType::ConfidentialTransferFeeAmount,
    ])
    .unwrap();
    let ta = Keypair::new();
    let lamports = svm.minimum_balance_for_rent_exemption(space);
    send(
        svm,
        payer,
        &[
            solana_system_interface::instruction::create_account(
                &payer.pubkey(), &ta.pubkey(), lamports, space as u64, &TOKEN_2022_PROGRAM_ID,
            ),
            initialize_account3(&TOKEN_2022_PROGRAM_ID, &ta.pubkey(), mint, owner).unwrap(),
        ],
        &[&ta],
    );
    // Born frozen (DefaultAccountState). KYC clears: the freeze authority thaws it.
    send(svm, payer, &[kyc_thaw_ix(&ta.pubkey(), mint, &payer.pubkey())], &[]);
    ta.pubkey()
}

struct Holder {
    account: Pubkey,
    elgamal: ElGamalKeypair,
    aes: AeKey,
}

/// ConfigureAccount: owner-only. Anyone can create a token account for you,
/// but only the owner can turn on confidential mode, because only the owner
/// holds the signature the ElGamal and AES keys are derived from, and the
/// pubkey-validity proof shows they hold the matching secret key.
fn configure(svm: &mut LiteSVM, payer: &Keypair, mint: &Pubkey, account: &Pubkey, owner: &Keypair) -> Holder {
    let (elgamal, aes) = derive_confidential_keys(owner, b"").unwrap();
    let proof = build_pubkey_validity_proof_data(&elgamal).unwrap();
    let ixs = ct_ix::configure_account(
        &TOKEN_2022_PROGRAM_ID,
        account,
        mint,
        &aes.encrypt(0).into(),
        65536,
        &owner.pubkey(),
        &[],
        ProofLocation::InstructionOffset(NonZeroI8::new(1).unwrap(), &proof),
    )
    .unwrap();
    send(svm, payer, &ixs, &[owner]);
    Holder { account: *account, elgamal, aes }
}

/// approve_policy = manual: the mint's confidential-transfer authority
/// (the issuer) must approve each configured account.
fn approve(svm: &mut LiteSVM, payer: &Keypair, mint: &Pubkey, account: &Pubkey) {
    let ix = ct_ix::approve_account(&TOKEN_2022_PROGRAM_ID, account, mint, &payer.pubkey(), &[]).unwrap();
    send(svm, payer, &[ix], &[]);
}

/// KYC'd, configured and approved holder in one call.
fn ready_holder(svm: &mut LiteSVM, payer: &Keypair, mint: &Pubkey, owner: &Keypair) -> Holder {
    let account = new_kyc_account(svm, payer, mint, &owner.pubkey());
    let holder = configure(svm, payer, mint, &account, owner);
    approve(svm, payer, mint, &account);
    holder
}

fn mint_public(svm: &mut LiteSVM, payer: &Keypair, mint: &Pubkey, account: &Pubkey, amount: u64) {
    let ix = mint_to(&TOKEN_2022_PROGRAM_ID, mint, account, &payer.pubkey(), &[], amount).unwrap();
    send(svm, payer, &[ix], &[]);
}

fn deposit(svm: &mut LiteSVM, payer: &Keypair, mint: &Pubkey, holder: &Holder, owner: &Keypair, amount: u64) {
    let ix = Instruction {
        program_id: ID,
        accounts: accounts::DepositConfidential {
            token_account: holder.account,
            mint: *mint,
            authority: owner.pubkey(),
            token_program: TOKEN_2022_PROGRAM_ID,
        }
        .to_account_metas(None),
        data: instruction::DepositConfidential { amount, decimals: DECIMALS }.data(),
    };
    send(svm, payer, &[ix], &[owner]);
}

// ---------------------------------------------------------------------------
// Reading balances (StateWithExtensions only)
// ---------------------------------------------------------------------------

fn read_ct(svm: &LiteSVM, account: &Pubkey) -> ConfidentialTransferAccount {
    let data = svm.get_account(account).unwrap().data;
    let state = StateWithExtensions::<TokenAccountState>::unpack(&data).unwrap();
    *state.get_extension::<ConfidentialTransferAccount>().unwrap()
}

fn public_balance(svm: &LiteSVM, account: &Pubkey) -> u64 {
    let data = svm.get_account(account).unwrap().data;
    StateWithExtensions::<TokenAccountState>::unpack(&data).unwrap().base.amount
}

fn available_balance(ct: &ConfidentialTransferAccount, elgamal: &ElGamalKeypair) -> u64 {
    let c: ElGamalCiphertext = ct.available_balance.try_into().unwrap();
    elgamal.secret().decrypt_u32(&c).unwrap()
}

fn pending_balance(ct: &ConfidentialTransferAccount, elgamal: &ElGamalKeypair) -> u64 {
    let lo: ElGamalCiphertext = ct.pending_balance_lo.try_into().unwrap();
    let hi: ElGamalCiphertext = ct.pending_balance_hi.try_into().unwrap();
    elgamal.secret().decrypt_u32(&lo).unwrap() + (elgamal.secret().decrypt_u32(&hi).unwrap() << 16)
}

fn withheld_on_account(svm: &LiteSVM, account: &Pubkey, fee_authority: &ElGamalKeypair) -> u64 {
    let data = svm.get_account(account).unwrap().data;
    let state = StateWithExtensions::<TokenAccountState>::unpack(&data).unwrap();
    let c: ElGamalCiphertext = state
        .get_extension::<ConfidentialTransferFeeAmount>()
        .unwrap()
        .withheld_amount
        .try_into()
        .unwrap();
    fee_authority.secret().decrypt_u32(&c).unwrap()
}

/// ApplyPendingBalance: the owner decrypts, adds pending to available and
/// re-encrypts. The program can't do this; it has no access to the AES key.
fn apply_pending(svm: &mut LiteSVM, payer: &Keypair, holder: &Holder, owner: &Keypair) {
    let ct = read_ct(svm, &holder.account);
    let counter: u64 = ct.pending_balance_credit_counter.into();
    let new_available = available_balance(&ct, &holder.elgamal) + pending_balance(&ct, &holder.elgamal);
    let ciphertext: [u8; 36] = holder.aes.encrypt(new_available).to_bytes();
    let ix = Instruction {
        program_id: ID,
        accounts: accounts::ApplyPendingBalance {
            token_account: holder.account,
            authority: owner.pubkey(),
            token_program: TOKEN_2022_PROGRAM_ID,
        }
        .to_account_metas(None),
        data: instruction::ApplyPendingBalance {
            expected_pending_balance_credit_counter: counter,
            new_decryptable_available_balance: ciphertext,
        }
        .data(),
    };
    send(svm, payer, &[ix], &[owner]);
}

// ---------------------------------------------------------------------------
// ZK proof context accounts (from the reference)
// ---------------------------------------------------------------------------

/// Verify a proof into its own context account; proofs are too big to ride
/// inline in one 1232-byte transaction with the token instruction.
fn stage_proof<T, U>(svm: &mut LiteSVM, payer: &Keypair, kind: ProofInstruction, proof: &T) -> Pubkey
where
    T: bytemuck::Pod + ZkProofData<U>,
    U: bytemuck::Pod,
{
    let len = std::mem::size_of::<ProofContextState<U>>();
    let context = Keypair::new();
    let lamports = svm.minimum_balance_for_rent_exemption(len);
    send(
        svm,
        payer,
        &[solana_system_interface::instruction::create_account(
            &payer.pubkey(), &context.pubkey(), lamports, len as u64, &ZK_PROGRAM_ID,
        )],
        &[&context],
    );
    let ix = kind.encode_verify_proof(
        Some(ContextStateInfo {
            context_state_account: &context.pubkey(),
            context_state_authority: &payer.pubkey(),
        }),
        proof,
    );
    send(svm, payer, &[ComputeBudgetInstruction::set_compute_unit_limit(400_000), ix], &[]);
    context.pubkey()
}

/// Close proof contexts and recover their rent.
fn close_contexts(svm: &mut LiteSVM, payer: &Keypair, contexts: &[Pubkey]) {
    let ixs: Vec<Instruction> = contexts
        .iter()
        .map(|c| {
            close_context_state(
                ContextStateInfo { context_state_account: c, context_state_authority: &payer.pubkey() },
                &payer.pubkey(),
            )
        })
        .collect();
    send(svm, payer, &ixs, &[]);
}

/// Confidential transfer on a fee mint. A plain confidential transfer is
/// rejected here: the fee is a percentage of a hidden amount, so the sender
/// must also prove the fee was computed correctly (percentage_with_cap) and
/// that the encrypted fee is well formed (fee ciphertext validity).
fn confidential_transfer(
    svm: &mut LiteSVM,
    payer: &Keypair,
    mint: &Pubkey,
    from: &Holder,
    from_owner: &Keypair,
    to: &Holder,
    fee_authority: &ElGamalKeypair,
    amount: u64,
) {
    let ct = read_ct(svm, &from.account);
    let available = available_balance(&ct, &from.elgamal);
    let current_available: ElGamalCiphertext = ct.available_balance.try_into().unwrap();
    let current_decryptable: AeCiphertext = ct.decryptable_available_balance.try_into().unwrap();
    let to_pubkey: ElGamalPubkey = read_ct(svm, &to.account).elgamal_pubkey.try_into().unwrap();

    let proofs = transfer_with_fee_split_proof_data(
        &current_available,
        &current_decryptable,
        amount,
        &from.elgamal,
        &from.aes,
        &to_pubkey,
        None, // no auditor
        fee_authority.pubkey(),
        FEE_BPS,
        MAX_FEE,
    )
    .unwrap();

    let eq = stage_proof(svm, payer, ProofInstruction::VerifyCiphertextCommitmentEquality, &proofs.equality_proof_data);
    let val = stage_proof(
        svm,
        payer,
        ProofInstruction::VerifyBatchedGroupedCiphertext3HandlesValidity,
        &proofs.transfer_amount_ciphertext_validity_proof_data_with_ciphertext.proof_data,
    );
    let pct = stage_proof(svm, payer, ProofInstruction::VerifyPercentageWithCap, &proofs.percentage_with_cap_proof_data);
    let fee_val = stage_proof(
        svm,
        payer,
        ProofInstruction::VerifyBatchedGroupedCiphertext2HandlesValidity,
        &proofs.fee_ciphertext_validity_proof_data,
    );
    let range = stage_proof(svm, payer, ProofInstruction::VerifyBatchedRangeProofU256, &proofs.range_proof_data);

    let new_decryptable = from.aes.encrypt(available - amount);
    let ixs = ct_ix::transfer_with_fee(
        &TOKEN_2022_PROGRAM_ID,
        &from.account,
        mint,
        &to.account,
        &new_decryptable.into(),
        &proofs.transfer_amount_ciphertext_validity_proof_data_with_ciphertext.ciphertext_lo,
        &proofs.transfer_amount_ciphertext_validity_proof_data_with_ciphertext.ciphertext_hi,
        &from_owner.pubkey(),
        &[],
        ProofLocation::ContextStateAccount(&eq),
        ProofLocation::ContextStateAccount(&val),
        ProofLocation::ContextStateAccount(&pct),
        ProofLocation::ContextStateAccount(&fee_val),
        ProofLocation::ContextStateAccount(&range),
    )
    .unwrap();
    send(svm, payer, &ixs, &[from_owner]);
    close_contexts(svm, payer, &[eq, val, pct, fee_val, range]);
}

/// WithdrawConfidentialTokens: available confidential balance back to public.
fn withdraw(svm: &mut LiteSVM, payer: &Keypair, mint: &Pubkey, holder: &Holder, owner: &Keypair, amount: u64) {
    let ct = read_ct(svm, &holder.account);
    let available = available_balance(&ct, &holder.elgamal);
    let current: ElGamalCiphertext = ct.available_balance.try_into().unwrap();
    let proofs = withdraw_proof_data(&current, available, amount, &holder.elgamal).unwrap();

    let eq = stage_proof(svm, payer, ProofInstruction::VerifyCiphertextCommitmentEquality, &proofs.equality_proof_data);
    let range = stage_proof(svm, payer, ProofInstruction::VerifyBatchedRangeProofU64, &proofs.range_proof_data);

    let new_decryptable = holder.aes.encrypt(available - amount);
    let ixs = ct_ix::withdraw(
        &TOKEN_2022_PROGRAM_ID,
        &holder.account,
        mint,
        amount,
        DECIMALS,
        &new_decryptable.into(),
        &owner.pubkey(),
        &[],
        ProofLocation::ContextStateAccount(&eq),
        ProofLocation::ContextStateAccount(&range),
    )
    .unwrap();
    send(svm, payer, &ixs, &[owner]);
    close_contexts(svm, payer, &[eq, range]);
}

fn seize_ix(source: &Pubkey, mint: &Pubkey, destination: &Pubkey, delegate: &Pubkey, amount: u64) -> Instruction {
    Instruction {
        program_id: ID,
        accounts: accounts::PermanentDelegateSeize {
            source: *source,
            mint: *mint,
            destination: *destination,
            permanent_delegate: *delegate,
            token_program: TOKEN_2022_PROGRAM_ID,
        }
        .to_account_metas(None),
        data: instruction::PermanentDelegateSeize { amount, decimals: DECIMALS }.data(),
    }
}

// ---------------------------------------------------------------------------
// Task 5
// ---------------------------------------------------------------------------

#[test]
fn reissued_mint_carries_forward_and_adds_seizure_and_privacy() {
    let (mut svm, payer) = setup();
    let (mint, fee_elgamal) = create_private_stablecoin(&mut svm, &payer);

    let account = svm.get_account(&mint.pubkey()).unwrap();
    let state = StateWithExtensions::<MintState>::unpack(&account.data).unwrap();

    assert_eq!(
        state.get_extension_types().unwrap(),
        vec![
            ExtensionType::TransferFeeConfig,
            ExtensionType::MetadataPointer,
            ExtensionType::DefaultAccountState,
            ExtensionType::MintCloseAuthority,
            ExtensionType::PermanentDelegate,
            ExtensionType::ConfidentialTransferMint,
            ExtensionType::ConfidentialTransferFeeConfig,
            ExtensionType::TokenMetadata,
        ]
    );

    let pd = state.get_extension::<PermanentDelegate>().unwrap();
    assert_eq!(Option::<Pubkey>::from(pd.delegate), Some(payer.pubkey()));

    let ct = state.get_extension::<ConfidentialTransferMint>().unwrap();
    assert!(!bool::from(ct.auto_approve_new_accounts)); // manual approve

    let fee_cfg = state.get_extension::<ConfidentialTransferFeeConfig>().unwrap();
    let expected: [u8; 32] = fee_elgamal.pubkey().into();
    assert_eq!(fee_cfg.withdraw_withheld_authority_elgamal_pubkey.0, expected);
}

// ---------------------------------------------------------------------------
// Task 6
// ---------------------------------------------------------------------------

#[test]
fn configured_account_needs_issuer_approval() {
    let (mut svm, payer) = setup();
    let (mint, _) = create_private_stablecoin(&mut svm, &payer);
    let mint = mint.pubkey();
    let alice = Keypair::new();
    svm.airdrop(&alice.pubkey(), 10_000_000_000).unwrap();

    let account = new_kyc_account(&mut svm, &payer, &mint, &alice.pubkey());
    configure(&mut svm, &payer, &mint, &account, &alice);
    assert!(!bool::from(read_ct(&svm, &account).approved), "manual policy: not approved yet");

    approve(&mut svm, &payer, &mint, &account);
    assert!(bool::from(read_ct(&svm, &account).approved));
}

#[test]
fn full_confidential_lifecycle_on_private_stablecoin() {
    let (mut svm, payer) = setup();
    let (mint, fee_authority) = create_private_stablecoin(&mut svm, &payer);
    let mint = mint.pubkey();

    let alice_owner = Keypair::new();
    let bob_owner = Keypair::new();
    svm.airdrop(&alice_owner.pubkey(), 10_000_000_000).unwrap();
    svm.airdrop(&bob_owner.pubkey(), 10_000_000_000).unwrap();

    // Thaw (KYC) -> ConfigureAccount (owner) -> ApproveAccount (issuer)
    let alice = ready_holder(&mut svm, &payer, &mint, &alice_owner);
    let bob = ready_holder(&mut svm, &payer, &mint, &bob_owner);

    // Public mint, then DepositConfidentialTokens: public -> pending
    mint_public(&mut svm, &payer, &mint, &alice.account, 100_000);
    deposit(&mut svm, &payer, &mint, &alice, &alice_owner, 100_000);
    assert_eq!(public_balance(&svm, &alice.account), 0);
    assert_eq!(pending_balance(&read_ct(&svm, &alice.account), &alice.elgamal), 100_000);

    // ApplyPendingBalance: pending -> available
    apply_pending(&mut svm, &payer, &alice, &alice_owner);
    assert_eq!(available_balance(&read_ct(&svm, &alice.account), &alice.elgamal), 100_000);

    // Confidential transfer (with fee): 10_000 at 0.5% -> fee 50
    let amount = 10_000u64;
    let fee = 50u64;
    confidential_transfer(&mut svm, &payer, &mint, &alice, &alice_owner, &bob, &fee_authority, amount);
    assert_eq!(available_balance(&read_ct(&svm, &alice.account), &alice.elgamal), 90_000);
    let bob_ct = read_ct(&svm, &bob.account);
    assert_eq!(pending_balance(&bob_ct, &bob.elgamal), amount - fee); // lands in pending
    assert_eq!(available_balance(&bob_ct, &bob.elgamal), 0);
    assert_eq!(withheld_on_account(&svm, &bob.account, &fee_authority), fee); // encrypted fee

    // Bob must apply pending before he can withdraw it
    apply_pending(&mut svm, &payer, &bob, &bob_owner);
    assert_eq!(available_balance(&read_ct(&svm, &bob.account), &bob.elgamal), amount - fee);

    // WithdrawConfidentialTokens: available -> public
    withdraw(&mut svm, &payer, &mint, &bob, &bob_owner, 5_000);
    assert_eq!(public_balance(&svm, &bob.account), 5_000);
    assert_eq!(available_balance(&read_ct(&svm, &bob.account), &bob.elgamal), amount - fee - 5_000);
}

/// The written finding, as a test: the permanent delegate can seize what is
/// public, but not what the holder has moved into the confidential system.
#[test]
fn permanent_delegate_cannot_reach_confidential_balance() {
    let (mut svm, payer) = setup();
    let (mint, _) = create_private_stablecoin(&mut svm, &payer);
    let mint = mint.pubkey();

    let alice_owner = Keypair::new();
    svm.airdrop(&alice_owner.pubkey(), 10_000_000_000).unwrap();
    let alice = ready_holder(&mut svm, &payer, &mint, &alice_owner);
    let issuer_vault = new_kyc_account(&mut svm, &payer, &mint, &payer.pubkey());

    // Alice holds 100_000, then moves 80_000 into confidential before the issuer acts.
    mint_public(&mut svm, &payer, &mint, &alice.account, 100_000);
    deposit(&mut svm, &payer, &mint, &alice, &alice_owner, 80_000);
    apply_pending(&mut svm, &payer, &alice, &alice_owner);

    // Seizure of the public 20_000 works, without Alice's signature.
    send(&mut svm, &payer, &[seize_ix(&alice.account, &mint, &issuer_vault, &payer.pubkey(), 20_000)], &[]);
    assert_eq!(public_balance(&svm, &alice.account), 0);

    // There is nothing public left. The confidential 80_000 is out of reach:
    // moving it needs ZK proofs built from Alice's ElGamal secret key.
    let logs = send_expect_fail(
        &mut svm,
        &payer,
        &[seize_ix(&alice.account, &mint, &issuer_vault, &payer.pubkey(), 1)],
        &[],
    );
    assert!(logs.iter().any(|l| l.contains("insufficient funds")), "{:?}", logs);
    assert_eq!(available_balance(&read_ct(&svm, &alice.account), &alice.elgamal), 80_000);
}