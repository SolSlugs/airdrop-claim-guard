use {
    crate::{
        calculate_partner_fee, decode_escrow_instruction, decode_instruction,
        parse_mint_decimals_data, parse_token_account_data, verify_campaign_invariant_data,
        verify_governance_escrow_data, verify_program_link_data, verify_programdata_data,
        verify_token_account_mint_data, GuardError, ESCROW_INSTRUCTION_VERSION,
        FIXED_ESCROW_GUARD_ACCOUNTS, FIXED_GUARD_ACCOUNTS, INSTRUCTION_VERSION,
        MAX_GUARD_CPI_ACCOUNTS, MAX_PARTNER_FEE_BPS,
    },
    core::{mem::MaybeUninit, ptr::null, slice::from_raw_parts},
    pinocchio::{
        cpi::{self, CpiAccount},
        error::{ProgramError, ProgramResult},
        instruction::InstructionAccount,
        AccountView, Address,
    },
};

pinocchio::program_entrypoint!(process_instruction, 40);
pinocchio::default_panic_handler!();
pinocchio::no_allocator!();

const BPF_LOADER_UPGRADEABLE_ADDRESS: Address = Address::new_from_array([
    2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43, 0, 194, 185, 61, 22,
    193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0,
]);
const TOKEN_PROGRAM_ADDRESS: Address = Address::new_from_array([
    6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172, 28, 180, 133, 237,
    95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169,
]);

#[inline(never)]
fn process_instruction(
    _program_id: &Address,
    accounts: &[AccountView],
    data: &[u8],
) -> ProgramResult {
    match data.first().copied() {
        Some(INSTRUCTION_VERSION) => process_standard_claim(accounts, data),
        Some(ESCROW_INSTRUCTION_VERSION) => process_escrow_claim(accounts, data),
        _ => Err(custom(GuardError::InvalidInstruction)),
    }
}

#[inline(never)]
fn process_standard_claim(accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < FIXED_GUARD_ACCOUNTS {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let cpi_accounts = &accounts[FIXED_GUARD_ACCOUNTS..];
    if cpi_accounts.len() > MAX_GUARD_CPI_ACCOUNTS {
        return Err(custom(GuardError::InvalidInstruction));
    }

    let instruction = decode_instruction(data).map_err(custom)?;
    if instruction.partner_fee_bps > MAX_PARTNER_FEE_BPS {
        return Err(custom(GuardError::PartnerFeeTooHigh));
    }

    let claimant = unsafe { account_unchecked(accounts, 0) };
    let target_program = unsafe { account_unchecked(accounts, 1) };
    let programdata = unsafe { account_unchecked(accounts, 2) };
    let campaign = unsafe { account_unchecked(accounts, 3) };
    let mint = unsafe { account_unchecked(accounts, 4) };
    let claimant_token = unsafe { account_unchecked(accounts, 5) };
    let partner_token = unsafe { account_unchecked(accounts, 6) };
    let token_program = unsafe { account_unchecked(accounts, 7) };

    if !claimant.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !target_program.executable() || !target_program.owned_by(&BPF_LOADER_UPGRADEABLE_ADDRESS) {
        return Err(custom(GuardError::InvalidTargetProgram));
    }
    if !programdata.owned_by(&BPF_LOADER_UPGRADEABLE_ADDRESS) {
        return Err(custom(GuardError::InvalidProgramData));
    }
    verify_program_link(&target_program, programdata.address().as_array())?;
    verify_programdata(
        &programdata,
        instruction.expected_deployed_slot,
        instruction.expected_upgrade_authority,
    )?;
    if token_program.address() != &TOKEN_PROGRAM_ADDRESS {
        return Err(custom(GuardError::InvalidTokenProgram));
    }
    if !campaign.owned_by(target_program.address()) {
        return Err(custom(GuardError::InvalidCampaign));
    }
    verify_campaign_invariant(
        &campaign,
        instruction.invariant_offset,
        instruction.invariant_len,
        instruction.expected_invariant_sha256,
    )?;

    let claimant_before = parse_token_account(
        &claimant_token,
        mint.address().as_array(),
        claimant.address().as_array(),
    )?;
    if instruction.partner_fee_bps > 0 {
        parse_token_account_mint(&partner_token, mint.address().as_array())?;
    }

    invoke_target(
        target_program.address(),
        instruction.claim_data,
        cpi_accounts,
    )?;

    let claimant_after = parse_token_account(
        &claimant_token,
        mint.address().as_array(),
        claimant.address().as_array(),
    )?;
    let claimed = claimant_after
        .checked_sub(claimant_before)
        .ok_or_else(|| custom(GuardError::ClaimProducedNoTokens))?;
    if claimed == 0 {
        return Err(custom(GuardError::ClaimProducedNoTokens));
    }

    let partner_fee =
        calculate_partner_fee(claimed, instruction.partner_fee_bps).map_err(custom)?;
    if partner_fee > 0 {
        let decimals = parse_mint_decimals(&mint)?;
        transfer_checked(
            &claimant_token,
            &mint,
            &partner_token,
            &claimant,
            partner_fee,
            decimals,
        )?;
    }

    Ok(())
}

#[inline(never)]
fn process_escrow_claim(accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() < FIXED_ESCROW_GUARD_ACCOUNTS {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let cpi_accounts = &accounts[FIXED_ESCROW_GUARD_ACCOUNTS..];
    if cpi_accounts.len() > MAX_GUARD_CPI_ACCOUNTS {
        return Err(custom(GuardError::InvalidInstruction));
    }

    let instruction = decode_escrow_instruction(data).map_err(custom)?;
    if instruction.partner_fee_bps != 0 {
        return Err(custom(GuardError::PartnerFeeTooHigh));
    }

    let claimant = unsafe { account_unchecked(accounts, 0) };
    let target_program = unsafe { account_unchecked(accounts, 1) };
    let programdata = unsafe { account_unchecked(accounts, 2) };
    let campaign = unsafe { account_unchecked(accounts, 3) };
    let mint = unsafe { account_unchecked(accounts, 4) };
    let escrow_program = unsafe { account_unchecked(accounts, 5) };
    let escrow_programdata = unsafe { account_unchecked(accounts, 6) };
    let locker = unsafe { account_unchecked(accounts, 7) };
    let escrow = unsafe { account_unchecked(accounts, 8) };
    let escrow_token = unsafe { account_unchecked(accounts, 9) };
    let token_program = unsafe { account_unchecked(accounts, 10) };

    if !claimant.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if !target_program.executable() || !target_program.owned_by(&BPF_LOADER_UPGRADEABLE_ADDRESS) {
        return Err(custom(GuardError::InvalidTargetProgram));
    }
    if !programdata.owned_by(&BPF_LOADER_UPGRADEABLE_ADDRESS) {
        return Err(custom(GuardError::InvalidProgramData));
    }
    verify_program_link(&target_program, programdata.address().as_array())?;
    verify_programdata(
        &programdata,
        instruction.expected_deployed_slot,
        instruction.expected_upgrade_authority,
    )?;
    if !escrow_program.executable() || !escrow_program.owned_by(&BPF_LOADER_UPGRADEABLE_ADDRESS) {
        return Err(custom(GuardError::InvalidEscrowProgram));
    }
    if !escrow_programdata.owned_by(&BPF_LOADER_UPGRADEABLE_ADDRESS) {
        return Err(custom(GuardError::InvalidEscrowProgramData));
    }
    verify_escrow_program_link(&escrow_program, escrow_programdata.address().as_array())?;
    verify_escrow_programdata(
        &escrow_programdata,
        instruction.expected_escrow_deployed_slot,
        instruction.expected_escrow_upgrade_authority,
    )?;
    if token_program.address() != &TOKEN_PROGRAM_ADDRESS {
        return Err(custom(GuardError::InvalidTokenProgram));
    }
    if !campaign.owned_by(target_program.address()) {
        return Err(custom(GuardError::InvalidCampaign));
    }
    verify_campaign_invariant(
        &campaign,
        instruction.invariant_offset,
        instruction.invariant_len,
        instruction.expected_invariant_sha256,
    )?;
    if !locker.owned_by(escrow_program.address()) {
        return Err(custom(GuardError::InvalidLocker));
    }
    verify_locker_invariant(
        &locker,
        instruction.locker_invariant_offset,
        instruction.locker_invariant_len,
        instruction.expected_locker_invariant_sha256,
    )?;
    if !escrow.owned_by(escrow_program.address()) {
        return Err(custom(GuardError::InvalidEscrowAccount));
    }
    verify_governance_escrow(
        &escrow,
        locker.address().as_array(),
        claimant.address().as_array(),
        escrow_token.address().as_array(),
    )?;

    let escrow_before = parse_token_account(
        &escrow_token,
        mint.address().as_array(),
        escrow.address().as_array(),
    )?;

    invoke_target(
        target_program.address(),
        instruction.claim_data,
        cpi_accounts,
    )?;

    let escrow_after = parse_token_account(
        &escrow_token,
        mint.address().as_array(),
        escrow.address().as_array(),
    )?;
    let claimed = escrow_after
        .checked_sub(escrow_before)
        .ok_or_else(|| custom(GuardError::ClaimProducedNoTokens))?;
    if claimed == 0 {
        return Err(custom(GuardError::ClaimProducedNoTokens));
    }

    Ok(())
}

#[inline(always)]
fn verify_program_link(program: &AccountView, expected: &[u8; 32]) -> ProgramResult {
    let data = unsafe { program.borrow_unchecked() };
    verify_program_link_data(data, expected).map_err(custom)
}

#[inline(always)]
fn verify_programdata(
    programdata: &AccountView,
    expected_slot: u64,
    expected_authority: &[u8; 32],
) -> ProgramResult {
    let data = unsafe { programdata.borrow_unchecked() };
    verify_programdata_data(data, expected_slot, expected_authority).map_err(custom)
}

#[inline(always)]
fn verify_campaign_invariant(
    campaign: &AccountView,
    offset: u32,
    len: u32,
    expected_sha256: &[u8; 32],
) -> ProgramResult {
    let data = unsafe { campaign.borrow_unchecked() };
    verify_campaign_invariant_data(data, offset, len, expected_sha256).map_err(custom)
}

#[inline(always)]
fn verify_escrow_program_link(program: &AccountView, expected: &[u8; 32]) -> ProgramResult {
    let data = unsafe { program.borrow_unchecked() };
    verify_program_link_data(data, expected).map_err(|err| match err {
        GuardError::InvalidTargetProgram => custom(GuardError::InvalidEscrowProgram),
        _ => custom(GuardError::InvalidEscrowProgramData),
    })
}

#[inline(always)]
fn verify_escrow_programdata(
    programdata: &AccountView,
    expected_slot: u64,
    expected_authority: &[u8; 32],
) -> ProgramResult {
    let data = unsafe { programdata.borrow_unchecked() };
    verify_programdata_data(data, expected_slot, expected_authority).map_err(|err| match err {
        GuardError::DeploymentSlotChanged => custom(GuardError::EscrowDeploymentSlotChanged),
        GuardError::UpgradeAuthorityChanged => custom(GuardError::EscrowUpgradeAuthorityChanged),
        _ => custom(GuardError::InvalidEscrowProgramData),
    })
}

#[inline(always)]
fn verify_locker_invariant(
    locker: &AccountView,
    offset: u32,
    len: u32,
    expected_sha256: &[u8; 32],
) -> ProgramResult {
    let data = unsafe { locker.borrow_unchecked() };
    verify_campaign_invariant_data(data, offset, len, expected_sha256).map_err(|err| match err {
        GuardError::CampaignInvariantChanged => custom(GuardError::LockerInvariantChanged),
        GuardError::InvalidCampaign => custom(GuardError::InvalidLocker),
        other => custom(other),
    })
}

#[inline(always)]
fn verify_governance_escrow(
    escrow: &AccountView,
    expected_locker: &[u8; 32],
    expected_claimant: &[u8; 32],
    expected_tokens: &[u8; 32],
) -> ProgramResult {
    let data = unsafe { escrow.borrow_unchecked() };
    verify_governance_escrow_data(data, expected_locker, expected_claimant, expected_tokens)
        .map_err(custom)
}

#[inline(always)]
fn parse_token_account(
    account: &AccountView,
    expected_mint: &[u8; 32],
    expected_owner: &[u8; 32],
) -> Result<u64, ProgramError> {
    if !account.owned_by(&TOKEN_PROGRAM_ADDRESS) {
        return Err(custom(GuardError::InvalidTokenAccount));
    }
    let data = unsafe { account.borrow_unchecked() };
    parse_token_account_data(data, expected_mint, expected_owner).map_err(custom)
}

#[inline(always)]
fn parse_token_account_mint(account: &AccountView, expected_mint: &[u8; 32]) -> ProgramResult {
    if !account.owned_by(&TOKEN_PROGRAM_ADDRESS) {
        return Err(custom(GuardError::InvalidTokenAccount));
    }
    let data = unsafe { account.borrow_unchecked() };
    verify_token_account_mint_data(data, expected_mint).map_err(custom)
}

#[inline(always)]
fn parse_mint_decimals(mint: &AccountView) -> Result<u8, ProgramError> {
    if !mint.owned_by(&TOKEN_PROGRAM_ADDRESS) {
        return Err(custom(GuardError::InvalidMint));
    }
    let data = unsafe { mint.borrow_unchecked() };
    parse_mint_decimals_data(data).map_err(custom)
}

#[inline(never)]
fn invoke_target(program_id: &Address, data: &[u8], accounts: &[AccountView]) -> ProgramResult {
    let mut metas = [const { MaybeUninit::<InstructionAccount>::uninit() }; MAX_GUARD_CPI_ACCOUNTS];
    let mut cpi_accounts = [const { MaybeUninit::<CpiAccount>::uninit() }; MAX_GUARD_CPI_ACCOUNTS];
    for (index, account) in accounts.iter().enumerate() {
        metas[index].write(InstructionAccount::from(account));
        cpi_accounts[index].write(CpiAccount::from(account));
    }

    let metas =
        unsafe { from_raw_parts(metas.as_ptr() as *const InstructionAccount, accounts.len()) };
    let cpi_accounts =
        unsafe { from_raw_parts(cpi_accounts.as_ptr() as *const CpiAccount, accounts.len()) };
    invoke_cpi_slices(program_id, metas, data, cpi_accounts)
}

#[inline(always)]
fn transfer_checked(
    source: &AccountView,
    mint: &AccountView,
    destination: &AccountView,
    authority: &AccountView,
    amount: u64,
    decimals: u8,
) -> ProgramResult {
    let mut data = [0u8; 10];
    data[0] = 12;
    data[1..9].copy_from_slice(&amount.to_le_bytes());
    data[9] = decimals;
    invoke_cpi(
        &TOKEN_PROGRAM_ADDRESS,
        [
            InstructionAccount::writable(source.address()),
            InstructionAccount::readonly(mint.address()),
            InstructionAccount::writable(destination.address()),
            InstructionAccount::readonly_signer(authority.address()),
        ],
        &data,
        [
            source.clone(),
            mint.clone(),
            destination.clone(),
            authority.clone(),
        ],
    )
}

#[inline(always)]
fn invoke_cpi<const M: usize, const A: usize>(
    program_id: &Address,
    metas: [InstructionAccount; M],
    data: &[u8],
    account_views: [AccountView; A],
) -> ProgramResult {
    let mut cpi_accounts = [const { MaybeUninit::<CpiAccount>::uninit() }; A];
    for index in 0..A {
        cpi_accounts[index].write(CpiAccount::from(&account_views[index]));
    }
    let cpi_accounts = unsafe { from_raw_parts(cpi_accounts.as_ptr() as *const CpiAccount, A) };
    invoke_cpi_slices(program_id, &metas, data, cpi_accounts)
}

#[inline(always)]
fn invoke_cpi_slices(
    program_id: &Address,
    metas: &[InstructionAccount],
    data: &[u8],
    cpi_accounts: &[CpiAccount],
) -> ProgramResult {
    #[repr(C)]
    struct CInstruction<'account> {
        program_id: *const Address,
        accounts: *const InstructionAccount<'account>,
        accounts_len: u64,
        data: *const u8,
        data_len: u64,
    }

    let instruction = CInstruction {
        program_id,
        accounts: metas.as_ptr(),
        accounts_len: metas.len() as u64,
        data: data.as_ptr(),
        data_len: data.len() as u64,
    };
    let result = unsafe {
        cpi::sol_invoke_signed_c(
            &instruction as *const _ as *const u8,
            cpi_accounts.as_ptr() as *const u8,
            cpi_accounts.len() as u64,
            null(),
            0,
        )
    };
    match result {
        0 => Ok(()),
        _ => Err(result.into()),
    }
}

#[inline(always)]
unsafe fn account_unchecked(accounts: &[AccountView], index: usize) -> AccountView {
    accounts.get_unchecked(index).clone()
}

#[inline(always)]
fn custom(error: GuardError) -> ProgramError {
    ProgramError::Custom(error as u32)
}
