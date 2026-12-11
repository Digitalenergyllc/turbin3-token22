
use anchor_lang::prelude::*;
use anchor_lang::solana_program::program::invoke;
use anchor_spl::token_interface::{
    approve, initialize_mint2, mint_close_authority_initialize, spl_token_2022, transfer_checked, transfer_fee_initialize, Approve,
    InitializeMint2, Mint, MintCloseAuthorityInitialize, TokenInterface, TransferChecked, TransferFeeInitialize, default_account_state_initialize, metadata_pointer_initialize, token_metadata_initialize,
DefaultAccountStateInitialize, MetadataPointerInitialize, TokenMetadataInitialize, transfer_checked_with_fee, TransferCheckedWithFee,
thaw_account, ThawAccount, permanent_delegate_initialize, PermanentDelegateInitialize,
};
use spl_token_2022::{
    extension::{
        confidential_transfer::{instruction as confidential_instruction, DecryptableBalance},
        confidential_transfer_fee::instruction as confidential_fee_instruction,
        transfer_fee::TransferFeeConfig, BaseStateWithExtensions, ExtensionType,
        StateWithExtensions,
    },
    state::{AccountState, Mint as MintState},
};

// The length of a ciphertext which is how a decryptable balance is represented in the account data
pub const AE_CIPHERTEXT_LEN: usize = 36;
 
declare_id!("53816dMbda2xpX1XTo9883M6qCMeC6J9dpfftGJRaspj");


const SUPPORTED_EXTENSIONS: &[ExtensionType] = &[
    ExtensionType::MintCloseAuthority,
    ExtensionType::MetadataPointer,
    ExtensionType::TransferFeeConfig,
];

#[program]
pub mod t22 {
    use super::*;

    ///the declarative path.
    /// Everything happens in the `#[account(init, ...)]` attribute on the
    /// `mint` field. The macro expands to exactly the sequence you would write
    /// by hand:
    ///
    ///   create_account -> each extension initializer -> initialize_mint2
    ///
    ///sizes the allocation with `find_mint_account_size`, which wraps
    /// `ExtensionType::try_calculate_account_len`
    pub fn create_mint_declarative(
        ctx: Context<CreateMintDeclarative>,
        decimals: u8,
    ) -> Result<()> {
        msg!(
            "mint {} created with {} decimals",
            ctx.accounts.mint.key(),
            decimals
        );
        Ok(())
    }



    //the imperative path.
    /// Anchor's `extensions::` constraints cover a closed set of seven:
    /// group_pointer, group_member_pointer, metadata_pointer, close_authority,
    /// permanent_delegate, transfer_hook and pausable. TransferFeeConfig is
    /// not among them, so a mint that charges a transfer fee cannot be
    /// expressed as a constraint at all.
    ///
    /// The fallback is to take the mint as an unchecked account and drive the
    /// three phases yourself with CPIs. The ordering discipline does not
    /// change, only who writes it.
    pub fn create_mint_with_fee(
        ctx: Context<CreateMintWithFee>,
        decimals: u8,
        basis_points: u16,
        maximum_fee: u64,
    ) -> Result<()> {
        let extensions = [
            ExtensionType::MintCloseAuthority,
            ExtensionType::TransferFeeConfig,
        ];
 
        // Phase 1: allocate at the full extended length. Getting this number
        // from anywhere other than `try_calculate_account_len` is how mints
        // end up too small to initialize.
        let space = ExtensionType::try_calculate_account_len::<MintState>(&extensions)?;
        let lamports = Rent::get()?.minimum_balance(space);
 
        anchor_lang::system_program::create_account(
            CpiContext::new(
                ctx.accounts.system_program.key(),
                anchor_lang::system_program::CreateAccount {
                    from: ctx.accounts.payer.to_account_info(),
                    to: ctx.accounts.mint.to_account_info(),
                },
            ),
            lamports,
            space as u64,
            &ctx.accounts.token_program.key(),
        )?;
 
        // Phase 2: initialize each extension, before the mint itself exists.
        mint_close_authority_initialize(
            CpiContext::new(
                ctx.accounts.token_program.key(),
                MintCloseAuthorityInitialize {
                    token_program_id: ctx.accounts.token_program.to_account_info(),
                    mint: ctx.accounts.mint.to_account_info(),
                },
            ),
            Some(&ctx.accounts.payer.key()),
        )?;
 
        transfer_fee_initialize(
            CpiContext::new(
                ctx.accounts.token_program.key(),
                TransferFeeInitialize {
                    token_program_id: ctx.accounts.token_program.to_account_info(),
                    mint: ctx.accounts.mint.to_account_info(),
                },
            ),
            Some(&ctx.accounts.payer.key()),
            Some(&ctx.accounts.payer.key()),
            basis_points,
            maximum_fee,
        )?;
 
        // Phase 3: seal the mint. Nothing can be added after this point, and
        // most mint extensions cannot be added later at all, so a mistake here
        // is permanent rather than recoverable.
        initialize_mint2(
            CpiContext::new(
                ctx.accounts.token_program.key(),
                InitializeMint2 {
                    mint: ctx.accounts.mint.to_account_info(),
                },
            ),
            decimals,
            &ctx.accounts.payer.key(),
            None,
        )?;
 
        msg!(
            "mint {} created with {} bytes",
            ctx.accounts.mint.key(),
            space
        );
        Ok(())
    }
#[derive(Accounts)]
pub struct CreateStablecoinMint<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    /// CHECK: created and initialized in the handler; signs because it is
    /// made at its own address.
    #[account(mut, signer)]
    pub mint: UncheckedAccount<'info>,
    pub token_program: Interface<'info, TokenInterface>,
    pub system_program: Program<'info, System>,
}

        /// Week 4, Task 1: remittance stablecoin mint.
    /// Four fixed-size extensions, all initialized before InitializeMint2,
    /// then on-chain metadata stored in the mint itself.
    pub fn create_stablecoin_mint(
        ctx: Context<CreateStablecoinMint>,
        decimals: u8,
        basis_points: u16,
        maximum_fee: u64,
        name: String,
        symbol: String,
        uri: String,
    ) -> Result<()> {
        let payer = ctx.accounts.payer.key();
        let mint_key = ctx.accounts.mint.key();
        let token_program = ctx.accounts.token_program.key();
        let mint_info = ctx.accounts.mint.to_account_info();
        let program_info = ctx.accounts.token_program.to_account_info();

        // Phase 1: size for the four fixed-length extensions.
        let space = ExtensionType::try_calculate_account_len::<MintState>(&[
            ExtensionType::TransferFeeConfig,
            ExtensionType::MetadataPointer,
            ExtensionType::DefaultAccountState,
            ExtensionType::MintCloseAuthority,
        ])?;
        // Metadata is variable length and written after InitializeMint2, which
        // grows the account. Fund that growth now: TLV header 4, update
        // authority 32, mint 32, three length-prefixed strings, empty vec 4.
        let metadata_len = 4 + 32 + 32 + (4 + name.len()) + (4 + symbol.len()) + (4 + uri.len()) + 4;
        let lamports = Rent::get()?.minimum_balance(space + metadata_len);

        anchor_lang::system_program::create_account(
            CpiContext::new(
                ctx.accounts.system_program.key(),
                anchor_lang::system_program::CreateAccount {
                    from: ctx.accounts.payer.to_account_info(),
                    to: mint_info.clone(),
                },
            ),
            lamports,
            space as u64,
            &token_program,
        )?;

        // Phase 2: every extension before InitializeMint2.
        transfer_fee_initialize(
            CpiContext::new(token_program, TransferFeeInitialize {
                token_program_id: program_info.clone(),
                mint: mint_info.clone(),
            }),
            Some(&payer),
            Some(&payer),
            basis_points,
            maximum_fee,
        )?;
        metadata_pointer_initialize(
            CpiContext::new(token_program, MetadataPointerInitialize {
                token_program_id: program_info.clone(),
                mint: mint_info.clone(),
            }),
            Some(payer),
            Some(mint_key), // points at the mint itself
        )?;
        default_account_state_initialize(
            CpiContext::new(token_program, DefaultAccountStateInitialize {
                token_program_id: program_info.clone(),
                mint: mint_info.clone(),
            }),
            &AccountState::Frozen,
        )?;
        mint_close_authority_initialize(
            CpiContext::new(token_program, MintCloseAuthorityInitialize {
                token_program_id: program_info.clone(),
                mint: mint_info.clone(),
            }),
            Some(&payer),
        )?;

        // Phase 3: seal. Freeze authority is required by DefaultAccountState::Frozen.
        initialize_mint2(
            CpiContext::new(token_program, InitializeMint2 { mint: mint_info.clone() }),
            decimals,
            &payer,
            Some(&payer),
        )?;

        // Phase 4: metadata lives in the mint the pointer names.
        token_metadata_initialize(
            CpiContext::new(token_program, TokenMetadataInitialize {
                program_id: program_info,
                metadata: mint_info.clone(),
                update_authority: ctx.accounts.payer.to_account_info(),
                mint_authority: ctx.accounts.payer.to_account_info(),
                mint: mint_info,
            }),
            name,
            symbol,
            uri,
        )?;

        msg!("stablecoin mint {} created", mint_key);
        Ok(())
    }
#[derive(Accounts)]
pub struct KycThaw<'info> {
    /// CHECK: Token-2022 validates it is a frozen account of this mint.
    #[account(mut, owner = token_program.key())]
    pub token_account: UncheckedAccount<'info>,
    /// CHECK: Token-2022 checks freeze_authority against this mint.
    #[account(owner = token_program.key())]
    pub mint: UncheckedAccount<'info>,
    pub freeze_authority: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}

    /// Week 4, Task 4: KYC cleared. The freeze authority thaws one holder's
    /// account. The mint's DefaultAccountState stays Frozen for everyone else.
    pub fn kyc_thaw(ctx: Context<KycThaw>) -> Result<()> {
        thaw_account(CpiContext::new(
            ctx.accounts.token_program.key(),
            ThawAccount {
                account: ctx.accounts.token_account.to_account_info(),
                mint: ctx.accounts.mint.to_account_info(),
                authority: ctx.accounts.freeze_authority.to_account_info(),
            },
        ))?;
        msg!("KYC cleared: {} thawed", ctx.accounts.token_account.key());
        Ok(())
    }
#[derive(Accounts)]
pub struct TransferWithFee<'info> {
    /// CHECK: Token-2022 validates mint, owner and frozen state.
    #[account(mut, owner = token_program.key())]
    pub source: UncheckedAccount<'info>,
    /// CHECK: owner enforced; contents parsed with StateWithExtensions.
    #[account(owner = token_program.key())]
    pub mint: UncheckedAccount<'info>,
    /// CHECK: Token-2022 validates it.
    #[account(mut, owner = token_program.key())]
    pub destination: UncheckedAccount<'info>,
    pub owner: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}
#[derive(Accounts)]
pub struct CreatePrivateStablecoinMint<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    /// CHECK: created and initialized in the handler.
    #[account(mut, signer)]
    pub mint: UncheckedAccount<'info>,
    pub token_program: Interface<'info, TokenInterface>,
    pub system_program: Program<'info, System>,
}
        /// Week 4, Task 2: transfer that states the exact fee up front.
    /// The fee is computed from the mint's live config for the current epoch,
    /// read through StateWithExtensions (Task 3), never from a cached rate.
    pub fn transfer_with_fee(ctx: Context<TransferWithFee>, amount: u64) -> Result<()> {
        let mint_info = ctx.accounts.mint.to_account_info();

        // Borrow the mint's bytes in their own block, so the borrow ends
        // before the CPI below needs the account again.
        let (decimals, fee) = {
            let data = mint_info.try_borrow_data()?;
            let state = StateWithExtensions::<MintState>::unpack(&data)?;
            let config = state.get_extension::<TransferFeeConfig>()?;
            let epoch = Clock::get()?.epoch;
            let fee = config
                .calculate_epoch_fee(epoch, amount)
                .ok_or(MintError::FeeCalculationFailed)?;
            (state.base.decimals, fee)
        };

        transfer_checked_with_fee(
            CpiContext::new(
                ctx.accounts.token_program.key(),
                TransferCheckedWithFee {
                    token_program_id: ctx.accounts.token_program.to_account_info(),
                    source: ctx.accounts.source.to_account_info(),
                    mint: mint_info,
                    destination: ctx.accounts.destination.to_account_info(),
                    authority: ctx.accounts.owner.to_account_info(),
                },
            ),
            amount,
            decimals,
            fee,
        )?;
        msg!("sent {} with fee {}", amount, fee);
        Ok(())
    }    /// Week 4, Task 5: re-issued stablecoin. Task 1's extension set, plus a
    /// seizure authority (PermanentDelegate) and confidential transfers with
    /// manual approval. A fee mint that goes confidential also needs
    /// ConfidentialTransferFeeConfig, so the fee on a hidden amount stays hidden.
    pub fn create_private_stablecoin_mint(
        ctx: Context<CreatePrivateStablecoinMint>,
        decimals: u8,
        basis_points: u16,
        maximum_fee: u64,
        name: String,
        symbol: String,
        uri: String,
        withdraw_withheld_authority_elgamal_pubkey: [u8; 32],
    ) -> Result<()> {
        let payer = ctx.accounts.payer.key();
        let mint_key = ctx.accounts.mint.key();
        let token_program = ctx.accounts.token_program.key();
        let mint_info = ctx.accounts.mint.to_account_info();
        let program_info = ctx.accounts.token_program.to_account_info();
        let infos = [mint_info.clone(), program_info.clone()];

        // Phase 1: size for seven fixed-length extensions, fund the metadata.
        let space = ExtensionType::try_calculate_account_len::<MintState>(&[
            ExtensionType::TransferFeeConfig,
            ExtensionType::MetadataPointer,
            ExtensionType::DefaultAccountState,
            ExtensionType::MintCloseAuthority,
            ExtensionType::PermanentDelegate,
            ExtensionType::ConfidentialTransferMint,
            ExtensionType::ConfidentialTransferFeeConfig,
        ])?;
        let metadata_len = 4 + 32 + 32 + (4 + name.len()) + (4 + symbol.len()) + (4 + uri.len()) + 4;
        let lamports = Rent::get()?.minimum_balance(space + metadata_len);

        anchor_lang::system_program::create_account(
            CpiContext::new(
                ctx.accounts.system_program.key(),
                anchor_lang::system_program::CreateAccount {
                    from: ctx.accounts.payer.to_account_info(),
                    to: mint_info.clone(),
                },
            ),
            lamports,
            space as u64,
            &token_program,
        )?;

        // Phase 2a: carried forward from Task 1.
        transfer_fee_initialize(
            CpiContext::new(token_program, TransferFeeInitialize {
                token_program_id: program_info.clone(),
                mint: mint_info.clone(),
            }),
            Some(&payer),
            Some(&payer),
            basis_points,
            maximum_fee,
        )?;
        metadata_pointer_initialize(
            CpiContext::new(token_program, MetadataPointerInitialize {
                token_program_id: program_info.clone(),
                mint: mint_info.clone(),
            }),
            Some(payer),
            Some(mint_key),
        )?;
        default_account_state_initialize(
            CpiContext::new(token_program, DefaultAccountStateInitialize {
                token_program_id: program_info.clone(),
                mint: mint_info.clone(),
            }),
            &AccountState::Frozen,
        )?;
        mint_close_authority_initialize(
            CpiContext::new(token_program, MintCloseAuthorityInitialize {
                token_program_id: program_info.clone(),
                mint: mint_info.clone(),
            }),
            Some(&payer),
        )?;

        // Phase 2b: new for the re-issue.
        permanent_delegate_initialize(
            CpiContext::new(token_program, PermanentDelegateInitialize {
                token_program_id: program_info.clone(),
                mint: mint_info.clone(),
            }),
            &payer, // seizure authority
        )?;
        invoke(
            &confidential_instruction::initialize_mint(
                &token_program,
                &mint_key,
                Some(payer), // approves accounts for confidential use
                false,       // approve_policy = manual
                None,        // no auditor key
            )?,
            &infos,
        )?;
        // Must come after both TransferFeeConfig and ConfidentialTransferMint.
        invoke(
            &confidential_fee_instruction::initialize_confidential_transfer_fee_config(
                &token_program,
                &mint_key,
                Some(payer),
                &withdraw_withheld_authority_elgamal_pubkey.into(),
            )?,
            &infos,
        )?;

        // Phase 3: seal.
        initialize_mint2(
            CpiContext::new(token_program, InitializeMint2 { mint: mint_info.clone() }),
            decimals,
            &payer,
            Some(&payer),
        )?;

        // Phase 4: metadata.
        token_metadata_initialize(
            CpiContext::new(token_program, TokenMetadataInitialize {
                program_id: program_info,
                metadata: mint_info.clone(),
                update_authority: ctx.accounts.payer.to_account_info(),
                mint_authority: ctx.accounts.payer.to_account_info(),
                mint: mint_info,
            }),
            name,
            symbol,
            uri,
        )?;

        msg!("private stablecoin mint {} created", mint_key);
        Ok(())
    }
    /// `InterfaceAccount<'info, Mint>` looks like it gives you the whole mint.
    /// It does not. Anchor's deserializer runs
    /// `StateWithExtensions::unpack(buf).map(|t| Mint(t.base))`, which parses
    /// the TLV region and then discards it, keeping only the base struct.
    ///
    /// So the typed account has decimals, supply and authorities, and knows
    /// nothing about extensions. To see them you re-borrow the raw bytes and
    /// run `StateWithExtensions` yourself. That is the same call the plain
    /// Rust client makes.
    /// 
    /// Confidential TF: creating the mint.
    ///
    /// ConfidentialTransferMint is not one of Anchor's seven `extensions::`
    /// constraints, and anchor-spl ships no CPI helper for it either. So this
    /// builds the raw instruction and invokes it directly. Same three phases.
    pub fn create_confidential_mint(
        ctx: Context<CreateConfidentialMint>,
        decimals: u8,
        auto_approve_new_accounts: bool,
    ) -> Result<()> {
        let space = ExtensionType::try_calculate_account_len::<MintState>(&[
            ExtensionType::ConfidentialTransferMint,
        ])?;
        let lamports = Rent::get()?.minimum_balance(space);
 
        anchor_lang::system_program::create_account(
            CpiContext::new(
                ctx.accounts.system_program.key(),
                anchor_lang::system_program::CreateAccount {
                    from: ctx.accounts.payer.to_account_info(),
                    to: ctx.accounts.mint.to_account_info(),
                },
            ),
            lamports,
            space as u64,
            &ctx.accounts.token_program.key(),
        )?;
 
        // No auditor key here. Passing Some(pubkey) would let its holder
        // decrypt every transfer amount for this mint, which is the usual
        // compliance escape hatch.
        let ix = confidential_instruction::initialize_mint(
            &ctx.accounts.token_program.key(),
            &ctx.accounts.mint.key(),
            Some(ctx.accounts.payer.key()),
            auto_approve_new_accounts,
            None,
        )?;
        invoke(
            &ix,
            &[
                ctx.accounts.mint.to_account_info(),
                ctx.accounts.token_program.to_account_info(),
            ],
        )?;
 
        initialize_mint2(
            CpiContext::new(
                ctx.accounts.token_program.key(),
                InitializeMint2 {
                    mint: ctx.accounts.mint.to_account_info(),
                },
            ),
            decimals,
            &ctx.accounts.payer.key(),
            None,
        )?;
 
        msg!(
            "confidential mint {} at {} bytes",
            ctx.accounts.mint.key(),
            space
        );
        Ok(())
    }

    /// Confidential transfer fees.
    ///
    /// A fee on a confidential transfer is a contradiction that has to be
    /// resolved: the fee is a percentage of an amount nobody can see. The
    /// resolution is that the withheld fee is itself an ElGamal ciphertext,
    /// encrypted under a key belonging to the withdraw withheld authority, so
    /// only that authority can total up what it is owed.
    ///
    /// That is why this extension takes an ElGamal public key rather than just
    /// an address, and why it requires both TransferFeeConfig and
    /// ConfidentialTransferMint to already be on the mint. Three extensions,
    /// one ordering, all before InitializeMint2.
    pub fn create_confidential_fee_mint(
        ctx: Context<CreateConfidentialFeeMint>,
        decimals: u8,
        basis_points: u16,
        maximum_fee: u64,
        withdraw_withheld_authority_elgamal_pubkey: [u8; 32],
    ) -> Result<()> {
        let space = ExtensionType::try_calculate_account_len::<MintState>(&[
            ExtensionType::TransferFeeConfig,
            ExtensionType::ConfidentialTransferMint,
            ExtensionType::ConfidentialTransferFeeConfig,
        ])?;
        let lamports = Rent::get()?.minimum_balance(space);
 
        anchor_lang::system_program::create_account(
            CpiContext::new(
                ctx.accounts.system_program.key(),
                anchor_lang::system_program::CreateAccount {
                    from: ctx.accounts.payer.to_account_info(),
                    to: ctx.accounts.mint.to_account_info(),
                },
            ),
            lamports,
            space as u64,
            &ctx.accounts.token_program.key(),
        )?;
 
        let mint_info = ctx.accounts.mint.to_account_info();
        let program_info = ctx.accounts.token_program.to_account_info();
        let infos = [mint_info.clone(), program_info.clone()];
 
        transfer_fee_initialize(
            CpiContext::new(
                ctx.accounts.token_program.key(),
                TransferFeeInitialize {
                    token_program_id: program_info.clone(),
                    mint: mint_info.clone(),
                },
            ),
            Some(&ctx.accounts.payer.key()),
            Some(&ctx.accounts.payer.key()),
            basis_points,
            maximum_fee,
        )?;
 
        invoke(
            &confidential_instruction::initialize_mint(
                &ctx.accounts.token_program.key(),
                &ctx.accounts.mint.key(),
                Some(ctx.accounts.payer.key()),
                true,
                None,
            )?,
            &infos,
        )?;
 
        // The fee extension must come after ConfidentialTransferMint, because
        // Token-2022 checks that the confidential mint config already exists.
        invoke(
            &confidential_fee_instruction::initialize_confidential_transfer_fee_config(
                &ctx.accounts.token_program.key(),
                &ctx.accounts.mint.key(),
                Some(ctx.accounts.payer.key()),
                &withdraw_withheld_authority_elgamal_pubkey.into(),
            )?,
            &infos,
        )?;
 
        initialize_mint2(
            CpiContext::new(
                ctx.accounts.token_program.key(),
                InitializeMint2 { mint: mint_info },
            ),
            decimals,
            &ctx.accounts.payer.key(),
            None,
        )?;
 
        msg!(
            "confidential fee mint {} at {} bytes",
            ctx.accounts.mint.key(),
            space
        );
        Ok(())
    }


     /// Confidential: deposit.
    ///
    /// The only step of the confidential lifecycle a program can drive on its
    /// own. Moving tokens from the public balance into the pending
    /// confidential balance needs no zero knowledge proof, because the amount
    /// was already public before the move.
    pub fn deposit_confidential(
        ctx: Context<DepositConfidential>,
        amount: u64,
        decimals: u8,
    ) -> Result<()> {
        let ix = confidential_instruction::deposit(
            &ctx.accounts.token_program.key(),
            &ctx.accounts.token_account.key(),
            &ctx.accounts.mint.key(),
            amount,
            decimals,
            &ctx.accounts.authority.key(),
            &[],
        )?;
        invoke(
            &ix,
            &[
                ctx.accounts.token_account.to_account_info(),
                ctx.accounts.mint.to_account_info(),
                ctx.accounts.authority.to_account_info(),
                ctx.accounts.token_program.to_account_info(),
            ],
        )?;
        Ok(())
    }
 
    
    /// Confidential: apply pending balance.
    ///
    /// Incoming deposits and transfers land in a pending balance that cannot
    /// be spent. Moving it to available requires the owner to supply the new
    /// available balance already encrypted under their AES key.
    ///
    /// Note what that means: the program cannot compute this value. It has no
    /// access to the owner's key. The ciphertext is an instruction argument,
    /// and the program is a pass through. 
    pub fn apply_pending_balance(
        ctx: Context<ApplyPendingBalance>,
        expected_pending_balance_credit_counter: u64,
        new_decryptable_available_balance: [u8; AE_CIPHERTEXT_LEN],
    ) -> Result<()> {
        let balance = DecryptableBalance::from(new_decryptable_available_balance);
        let ix = confidential_instruction::apply_pending_balance(
            &ctx.accounts.token_program.key(),
            &ctx.accounts.token_account.key(),
            expected_pending_balance_credit_counter,
            &balance,
            &ctx.accounts.authority.key(),
            &[],
        )?;
        invoke(
            &ix,
            &[
                ctx.accounts.token_account.to_account_info(),
                ctx.accounts.authority.to_account_info(),
                ctx.accounts.token_program.to_account_info(),
            ],
        )?;
        Ok(())
    }
    
     /// Creates a mint whose permanent delegate is the payer.
    pub fn create_seizable_mint(ctx: Context<CreateSeizableMint>, decimals: u8) -> Result<()> {
        msg!("seizable mint {} with {} deccimals, permanent delegate", 
        ctx.accounts.mint.key(),
        decimals,
        // ctx.accounts.payer.key()
    );
        Ok(())
    }
 
    /// CPI guard.
    ///
    /// Delegates authority over a token account to this program's PDA by
    /// cross program invoking Approve.
    ///
    /// This is the exact pattern a lending or escrow protocol uses, and it is
    /// also the exact pattern a malicious program uses to drain an account it
    /// tricked a user into signing for. Token-2022 cannot tell them apart, so
    /// it lets the account owner decide: with the CpiGuard extension enabled,
    /// Approve issued through a CPI fails outright. The owner can still
    /// approve by signing a top level instruction.
    pub fn delegate_to_program(ctx: Context<DelegateToProgram>, amount: u64) -> Result<()> {
        approve(
            CpiContext::new(
                ctx.accounts.token_program.key(),
                Approve {
                    to: ctx.accounts.token_account.to_account_info(),
                    delegate: ctx.accounts.delegate.to_account_info(),
                    authority: ctx.accounts.owner.to_account_info(),
                },
            ),
            amount,
        )?;
        msg!("delegated {} to {}", amount, ctx.accounts.delegate.key());
        Ok(())
    }
 
    /// Permanent delegate.
    ///
    /// Moves tokens out of an account using the mint's permanent delegate
    /// authority. Note what is missing: no Approve was ever issued by the
    /// holder, and the holder is not a signer here.
    ///
    /// A permanent delegate can move or burn tokens from every account of its
    /// mint, forever, without consent and with no way for a holder to revoke
    /// it. Any protocol accepting arbitrary Token-2022 mints must treat this
    /// extension as a reason to reject the mint, not a feature to support.
    pub fn permanent_delegate_seize(
        ctx: Context<PermanentDelegateSeize>,
        amount: u64,
        decimals: u8,
    ) -> Result<()> {
        transfer_checked(
            CpiContext::new(
                ctx.accounts.token_program.key(),
                TransferChecked {
                    from: ctx.accounts.source.to_account_info(),
                    mint: ctx.accounts.mint.to_account_info(),
                    to: ctx.accounts.destination.to_account_info(),
                    authority: ctx.accounts.permanent_delegate.to_account_info(),
                },
            ),
            amount,
            decimals,
        )?;
        msg!("seized {} without holder consent", amount);
        Ok(())
    }
 

    pub fn assert_supported_mint(ctx: Context<AssertSupportedMint>) -> Result<()> {
      
        
 
        // Not available from the typed account. Drop to the raw bytes.
        let account_info = ctx.accounts.mint.to_account_info();
        let data = account_info.try_borrow_data()?;
        let state = StateWithExtensions::<MintState>::unpack(&data)?;
          
          // Available from the typed account, no extension awareness needed.
        let decimals = state.base.decimals;
 
        for extension in state.get_extension_types()? {
            require!(
                SUPPORTED_EXTENSIONS.contains(&extension),
                MintError::UnsupportedExtension
            );
        }
 
        // A transfer fee means the amount credited is not the amount debited.
        // Any accounting that assumes otherwise is wrong against this mint, so
        // read the live fee rather than assuming zero.
        //
        // Fees are epoch scheduled: `newer_transfer_fee` may not be in force
        // yet, which is why `get_epoch_fee` takes the current epoch.
        let basis_points = match state.get_extension::<TransferFeeConfig>() {
            Ok(config) => u16::from(
                config
                    .get_epoch_fee(Clock::get()?.epoch)
                    .transfer_fee_basis_points,
            ),
            Err(_) => 0,
        };
 
        msg!(
            "mint accepted: {} decimals, {} bps fee",
            decimals,
            basis_points
        );
        Ok(())
    }
 
  
}


#[derive(Accounts)]
#[instruction(decimals: u8)]
pub struct CreateMintDeclarative<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
 
    /// each extension constraints below adds an
    /// `ExtensionType` to the size calculation and a CPI to the init sequence.
    #[account(
        init,
        payer = payer,
        mint::decimals = decimals,
        mint::authority = payer,
        mint::token_program = token_program,
        extensions::close_authority::authority = payer,
        extensions::metadata_pointer::authority = payer,
        extensions::metadata_pointer::metadata_address = payer,
    )]
    pub mint: InterfaceAccount<'info, Mint>,
 
    pub token_program: Interface<'info, TokenInterface>,
    pub system_program: Program<'info, System>,
}


#[derive(Accounts)]
pub struct CreateMintWithFee<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
 
    /// Unchecked because the account does not exist yet and Anchor has no
    /// constraint that can describe a transfer fee mint. The instruction body
    /// creates and initializes it.
    ///
    /// CHECK: created and initialized in the handler, and required to sign
    /// because the account is made at its own address.
    #[account(mut, signer)]
    pub mint: UncheckedAccount<'info>,
 
    pub token_program: Interface<'info, TokenInterface>,
    pub system_program: Program<'info, System>,
}
 
#[derive(Accounts)]
pub struct AssertSupportedMint<'info> {
    /// Unchecked so the account is parsed exactly once, in the handler.
    ///
    /// The `owner` constraint is not optional. `StateWithExtensions::unpack`
    /// receives a byte slice and validates only the layout, so without this
    /// any account from any program whose bytes look like an initialized mint
    /// would be accepted.
    ///
    /// CHECK: ownership enforced below, contents allowlisted in the handler.
    #[account(owner = token_program.key())]
    pub mint: UncheckedAccount<'info>,

    /// Constrains `owner` above to SPL Token or Token-2022, and nothing else.
    pub token_program: Interface<'info, TokenInterface>,
}

#[derive(Accounts)]
pub struct CreateConfidentialMint<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
 
    /// CHECK: created and initialized in the handler, signs because the
    /// account is made at its own address.
    #[account(mut, signer)]
    pub mint: UncheckedAccount<'info>,
 
    pub token_program: Interface<'info, TokenInterface>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct CreateConfidentialFeeMint<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
 
    /// CHECK: created and initialized in the handler.
    #[account(mut, signer)]
    pub mint: UncheckedAccount<'info>,
 
    pub token_program: Interface<'info, TokenInterface>,
    pub system_program: Program<'info, System>,
}
 

#[derive(Accounts)]
pub struct DepositConfidential<'info> {
    /// CHECK: validated by Token-2022, which rejects any account that is not
    /// a token account for this mint configured for confidential transfers.
    #[account(mut, owner = token_program.key())]
    pub token_account: UncheckedAccount<'info>,
 
    /// CHECK: validated by Token-2022 during the deposit.
    #[account(owner = token_program.key())]
    pub mint: UncheckedAccount<'info>,
 
    pub authority: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}
 
#[derive(Accounts)]
pub struct ApplyPendingBalance<'info> {
    /// CHECK: validated by Token-2022.
    #[account(mut, owner = token_program.key())]
    pub token_account: UncheckedAccount<'info>,
 
    pub authority: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}



#[derive(Accounts)]
#[instruction(decimals: u8)]
pub struct CreateSeizableMint<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
 
    /// `permanent_delegate` is one of the seven extensions Anchor can express
    /// as a constraint, so no manual CPI is needed here.
    #[account(
        init,
        payer = payer,
        mint::decimals = decimals,
        mint::authority = payer,
        mint::token_program = token_program,
        extensions::permanent_delegate::delegate = payer,
    )]
    pub mint: InterfaceAccount<'info, Mint>,
 
    pub token_program: Interface<'info, TokenInterface>,
    pub system_program: Program<'info, System>,
}
 
#[derive(Accounts)]
pub struct DelegateToProgram<'info> {
    /// CHECK: validated by Token-2022 during Approve.
    #[account(mut, owner = token_program.key())]
    pub token_account: UncheckedAccount<'info>,
 
    /// CHECK: any address may receive delegation; Token-2022 stores it as is.
    pub delegate: UncheckedAccount<'info>,
 
    pub owner: Signer<'info>,
    pub token_program: Interface<'info, TokenInterface>,
}
 
#[derive(Accounts)]
pub struct PermanentDelegateSeize<'info> {
    /// CHECK: validated by Token-2022. Note it is not a signer.
    #[account(mut, owner = token_program.key())]
    pub source: UncheckedAccount<'info>,
 
    /// CHECK: validated by Token-2022.
    #[account(owner = token_program.key())]
    pub mint: UncheckedAccount<'info>,
 
    /// CHECK: validated by Token-2022.
    #[account(mut, owner = token_program.key())]
    pub destination: UncheckedAccount<'info>,
 
    /// The mint's permanent delegate. Token-2022 checks this against the
    /// extension; the holder has no say.
    pub permanent_delegate: Signer<'info>,
 
    pub token_program: Interface<'info, TokenInterface>,
}
 

#[error_code]
pub enum MintError {
    #[msg("mint carries an extension this program has not been written to handle")]
    UnsupportedExtension,
    #[msg("fee calculation overflowed")]
    FeeCalculationFailed,
}
