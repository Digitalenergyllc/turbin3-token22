use anchor_lang::{
    prelude::Pubkey,
    solana_program::{instruction::Instruction, system_program},
    InstructionData, ToAccountMetas,
};
use litesvm::LiteSVM;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;
use t22::{accounts, instruction, ID};
use t22new::{
    extension::{
        confidential_transfer::ConfidentialTransferMint,
        confidential_transfer_fee::ConfidentialTransferFeeConfig,
        permanent_delegate::PermanentDelegate, BaseStateWithExtensions, ExtensionType,
        StateWithExtensions,
    },
    state::Mint as MintState,
};
use zk::encryption::{derivation::derive_confidential_keys, elgamal::ElGamalKeypair};

const TOKEN_2022_PROGRAM_ID: Pubkey = anchor_spl::token_interface::spl_token_2022::ID;
const DECIMALS: u8 = 6;
const FEE_BPS: u16 = 50;
const MAX_FEE: u64 = 5_000_000;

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