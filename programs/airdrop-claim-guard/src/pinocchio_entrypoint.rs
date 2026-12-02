use {
    crate::{
        calculate_partner_fee, compute_nft_stream_policy_sha256, decode_escrow_instruction,
        decode_instruction, decode_nft_stream_instruction, parse_clique_claim_root_merkle_root,
        parse_mint_decimals_data, parse_programdata_pin, parse_token_account_data,
        verify_campaign_invariant_data, verify_governance_escrow_data, verify_nft_binding_data,
        verify_nft_stream_data, verify_program_link_data, verify_programdata_data,
        verify_single_nft_mint_data, verify_token_account_mint_data, GuardError,
        CLIQUE_NFT_STREAM_CPI_ACCOUNTS, ESCROW_INSTRUCTION_VERSION, FIXED_ESCROW_GUARD_ACCOUNTS,
        FIXED_GUARD_ACCOUNTS, FIXED_NFT_STREAM_GUARD_ACCOUNTS, INSTRUCTION_VERSION,
        MAX_GUARD_CPI_ACCOUNTS, MAX_PARTNER_FEE_BPS, NFT_BINDING_SEED,
        NFT_STREAM_INSTRUCTION_VERSION, STREAM_SEED,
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

const SYSTEM_PROGRAM_ADDRESS: Address = Address::new_from_array([0u8; 32]);
const BPF_LOADER_UPGRADEABLE_ADDRESS: Address = Address::new_from_array([
    2, 168, 246, 145, 78, 136, 161, 176, 226, 16, 21, 62, 247, 99, 174, 43, 0, 194, 185, 61, 22,
    193, 36, 210, 192, 83, 122, 16, 4, 128, 0, 0,
]);
const TOKEN_PROGRAM_ADDRESS: Address = Address::new_from_array([
    6, 221, 246, 225, 215, 101, 161, 147, 217, 203, 225, 70, 206, 235, 121, 172, 28, 180, 133, 237,
    95, 91, 55, 145, 58, 140, 245, 133, 126, 255, 0, 169,
]);
const TOKEN_2022_PROGRAM_ADDRESS: Address = Address::new_from_array([
    6, 221, 246, 225, 238, 117, 143, 222, 24, 66, 93, 188, 228, 108, 205, 218, 182, 26, 252, 77,
    131, 185, 13, 39, 254, 189, 249, 40, 216, 161, 139, 252,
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
        Some(NFT_STREAM_INSTRUCTION_VERSION) => process_nft_stream_claim(accounts, data),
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

#[inline(never)]
fn process_nft_stream_claim(accounts: &[AccountView], data: &[u8]) -> ProgramResult {
    if accounts.len() != FIXED_NFT_STREAM_GUARD_ACCOUNTS + CLIQUE_NFT_STREAM_CPI_ACCOUNTS {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let cpi_accounts = &accounts[FIXED_NFT_STREAM_GUARD_ACCOUNTS..];

    let instruction = decode_nft_stream_instruction(data).map_err(custom)?;

    let target_program = unsafe { account_unchecked(accounts, 0) };
    let programdata = unsafe { account_unchecked(accounts, 1) };
    let stream_programdata = unsafe { account_unchecked(accounts, 2) };

    // Account positions inside Clique's 24-account nft_bound_stream Claim CPI:
    // [0] distributor, [1] claimant, [6] claim_root, [8] batch_config (campaign),
    // [11] token_program, [12] stream_preset, [13] stream_program, [14] stream,
    // [15] nft_binding, [16] nft_mint, [17] nft_token, [18] mint, [19] stream_token,
    // [20] token_2022_program.
    let distributor = unsafe { account_unchecked(cpi_accounts, 0) };
    let claimant = unsafe { account_unchecked(cpi_accounts, 1) };
    let claim_root = unsafe { account_unchecked(cpi_accounts, 6) };
    let campaign = unsafe { account_unchecked(cpi_accounts, 8) };
    let token_program = unsafe { account_unchecked(cpi_accounts, 11) };
    let stream_preset = unsafe { account_unchecked(cpi_accounts, 12) };
    let stream_program = unsafe { account_unchecked(cpi_accounts, 13) };
    let stream = unsafe { account_unchecked(cpi_accounts, 14) };
    let nft_binding = unsafe { account_unchecked(cpi_accounts, 15) };
    let nft_mint = unsafe { account_unchecked(cpi_accounts, 16) };
    let nft_token = unsafe { account_unchecked(cpi_accounts, 17) };
    let mint = unsafe { account_unchecked(cpi_accounts, 18) };
    let stream_token = unsafe { account_unchecked(cpi_accounts, 19) };
    let token_2022_program = unsafe { account_unchecked(cpi_accounts, 20) };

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
    let (target_slot, target_authority) =
        parse_programdata_pin(unsafe { programdata.borrow_unchecked() }).map_err(custom)?;

    if !stream_program.executable() || !stream_program.owned_by(&BPF_LOADER_UPGRADEABLE_ADDRESS) {
        return Err(custom(GuardError::InvalidStreamProgram));
    }
    if !stream_programdata.owned_by(&BPF_LOADER_UPGRADEABLE_ADDRESS) {
        return Err(custom(GuardError::InvalidStreamProgramData));
    }
    verify_stream_program_link(&stream_program, stream_programdata.address().as_array())?;
    let (stream_slot, stream_authority) =
        parse_programdata_pin(unsafe { stream_programdata.borrow_unchecked() })
            .map_err(|_| custom(GuardError::InvalidStreamProgramData))?;

    if token_program.address() != &TOKEN_PROGRAM_ADDRESS
        || token_2022_program.address() != &TOKEN_2022_PROGRAM_ADDRESS
    {
        return Err(custom(GuardError::InvalidTokenProgram));
    }
    if !distributor.owned_by(target_program.address())
        || !claim_root.owned_by(target_program.address())
        || !campaign.owned_by(target_program.address())
    {
        return Err(custom(GuardError::InvalidCampaign));
    }
    if !stream_preset.owned_by(target_program.address()) {
        return Err(custom(GuardError::InvalidStreamPreset));
    }
    verify_nft_stream_policy(
        &campaign,
        instruction.invariant_offset,
        instruction.invariant_len,
        &stream_preset,
        instruction.preset_invariant_offset,
        instruction.preset_invariant_len,
        target_slot,
        &target_authority,
        stream_slot,
        &stream_authority,
        instruction.expected_policy_sha256,
    )?;

    let claim_root_data = unsafe { claim_root.borrow_unchecked() };
    let merkle_root =
        parse_clique_claim_root_merkle_root(claim_root_data, distributor.address().as_array())
            .map_err(custom)?;
    let stream_id = keccak256_3(
        distributor.address().as_array(),
        merkle_root,
        claimant.address().as_array(),
    );

    let stream_bump = [instruction.stream_bump];
    let expected_stream = Address::create_program_address(
        &[STREAM_SEED, &stream_id, &stream_bump],
        stream_program.address(),
    )
    .map_err(|_| custom(GuardError::InvalidStreamAccount))?;
    if stream.address() != &expected_stream {
        return Err(custom(GuardError::InvalidStreamAccount));
    }
    let binding_bump = [instruction.binding_bump];
    let expected_binding = Address::create_program_address(
        &[NFT_BINDING_SEED, &stream_id, &binding_bump],
        stream_program.address(),
    )
    .map_err(|_| custom(GuardError::InvalidNftBindingAccount))?;
    if nft_binding.address() != &expected_binding {
        return Err(custom(GuardError::InvalidNftBindingAccount));
    }

    let stream_before = parse_optional_token_account(
        &stream_token,
        &TOKEN_PROGRAM_ADDRESS,
        mint.address().as_array(),
        stream.address().as_array(),
    )?;
    let nft_before = parse_optional_token_account(
        &nft_token,
        &TOKEN_2022_PROGRAM_ADDRESS,
        nft_mint.address().as_array(),
        claimant.address().as_array(),
    )?;

    invoke_target(
        target_program.address(),
        instruction.claim_data,
        cpi_accounts,
    )?;

    if !stream.owned_by(stream_program.address()) {
        return Err(custom(GuardError::InvalidStreamAccount));
    }
    let deposited = verify_nft_stream(&stream, mint.address().as_array())?;
    if !nft_binding.owned_by(stream_program.address()) {
        return Err(custom(GuardError::InvalidNftBindingAccount));
    }
    verify_nft_binding(&nft_binding, nft_mint.address().as_array())?;
    verify_single_nft_mint(&nft_mint)?;

    let nft_after = parse_token_account_for_program(
        &nft_token,
        &TOKEN_2022_PROGRAM_ADDRESS,
        nft_mint.address().as_array(),
        claimant.address().as_array(),
    )?;
    if nft_after.checked_sub(nft_before) != Some(1) {
        return Err(custom(GuardError::ClaimProducedNoNft));
    }

    let stream_after = parse_token_account(
        &stream_token,
        mint.address().as_array(),
        stream.address().as_array(),
    )?;
    let claimed = stream_after
        .checked_sub(stream_before)
        .ok_or_else(|| custom(GuardError::ClaimProducedNoTokens))?;
    if claimed == 0 || claimed < deposited {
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
fn verify_stream_program_link(program: &AccountView, expected: &[u8; 32]) -> ProgramResult {
    let data = unsafe { program.borrow_unchecked() };
    verify_program_link_data(data, expected).map_err(|err| match err {
        GuardError::InvalidTargetProgram => custom(GuardError::InvalidStreamProgram),
        _ => custom(GuardError::InvalidStreamProgramData),
    })
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn verify_nft_stream_policy(
    campaign: &AccountView,
    invariant_offset: u16,
    invariant_len: u16,
    stream_preset: &AccountView,
    preset_offset: u16,
    preset_len: u16,
    target_slot: u64,
    target_authority: &[u8; 32],
    stream_slot: u64,
    stream_authority: &[u8; 32],
    expected_policy_sha256: &[u8; 32],
) -> ProgramResult {
    let campaign_data = unsafe { campaign.borrow_unchecked() };
    let c_start = invariant_offset as usize;
    let c_end = c_start
        .checked_add(invariant_len as usize)
        .ok_or_else(|| custom(GuardError::InvalidInstruction))?;
    let campaign_inv = campaign_data
        .get(c_start..c_end)
        .ok_or_else(|| custom(GuardError::InvalidCampaign))?;

    let preset_data = unsafe { stream_preset.borrow_unchecked() };
    let p_start = preset_offset as usize;
    let p_end = p_start
        .checked_add(preset_len as usize)
        .ok_or_else(|| custom(GuardError::InvalidInstruction))?;
    let preset_inv = preset_data
        .get(p_start..p_end)
        .ok_or_else(|| custom(GuardError::InvalidStreamPreset))?;

    let computed = compute_nft_stream_policy_sha256(
        target_slot,
        target_authority,
        campaign_inv,
        stream_slot,
        stream_authority,
        preset_inv,
    );
    if &computed != expected_policy_sha256 {
        return Err(custom(GuardError::StreamPolicyChanged));
    }
    Ok(())
}

#[inline(always)]
fn verify_nft_stream(stream: &AccountView, expected_mint: &[u8; 32]) -> Result<u64, ProgramError> {
    let data = unsafe { stream.borrow_unchecked() };
    verify_nft_stream_data(data, expected_mint).map_err(custom)
}

#[inline(always)]
fn verify_nft_binding(binding: &AccountView, expected_nft_mint: &[u8; 32]) -> ProgramResult {
    let data = unsafe { binding.borrow_unchecked() };
    verify_nft_binding_data(data, expected_nft_mint).map_err(custom)
}

#[inline(always)]
fn verify_single_nft_mint(nft_mint: &AccountView) -> ProgramResult {
    if !nft_mint.owned_by(&TOKEN_2022_PROGRAM_ADDRESS) {
        return Err(custom(GuardError::InvalidNftMint));
    }
    let data = unsafe { nft_mint.borrow_unchecked() };
    verify_single_nft_mint_data(data).map_err(custom)
}

#[inline(always)]
fn parse_optional_token_account(
    account: &AccountView,
    expected_program: &Address,
    expected_mint: &[u8; 32],
    expected_owner: &[u8; 32],
) -> Result<u64, ProgramError> {
    if account.data_len() == 0 && account.owned_by(&SYSTEM_PROGRAM_ADDRESS) {
        return Ok(0);
    }
    parse_token_account_for_program(account, expected_program, expected_mint, expected_owner)
}

#[inline(always)]
fn parse_token_account_for_program(
    account: &AccountView,
    expected_program: &Address,
    expected_mint: &[u8; 32],
    expected_owner: &[u8; 32],
) -> Result<u64, ProgramError> {
    if !account.owned_by(expected_program) {
        return Err(custom(GuardError::InvalidTokenAccount));
    }
    let data = unsafe { account.borrow_unchecked() };
    parse_token_account_data(data, expected_mint, expected_owner).map_err(custom)
}

#[inline(always)]
fn parse_token_account(
    account: &AccountView,
    expected_mint: &[u8; 32],
    expected_owner: &[u8; 32],
) -> Result<u64, ProgramError> {
    parse_token_account_for_program(account, &TOKEN_PROGRAM_ADDRESS, expected_mint, expected_owner)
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
fn keccak256_3(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    #[repr(C)]
    struct SolBytes {
        ptr: *const u8,
        len: u64,
    }
    let slices = [
        SolBytes {
            ptr: a.as_ptr(),
            len: 32,
        },
        SolBytes {
            ptr: b.as_ptr(),
            len: 32,
        },
        SolBytes {
            ptr: c.as_ptr(),
            len: 32,
        },
    ];
    let mut out = [0u8; 32];
    unsafe {
        pinocchio::syscalls::sol_keccak256(slices.as_ptr() as *const u8, 3, out.as_mut_ptr());
    }
    out
}

#[inline(always)]
fn custom(error: GuardError) -> ProgramError {
    ProgramError::Custom(error as u32)
}
