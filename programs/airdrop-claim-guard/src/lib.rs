#![allow(unexpected_cfgs)]

use solana_program::{
    account_info::{next_account_info, AccountInfo},
    bpf_loader_upgradeable, declare_id, entrypoint,
    entrypoint::ProgramResult,
    hash::hash,
    instruction::{AccountMeta, Instruction},
    program::invoke,
    program_error::ProgramError,
    pubkey::Pubkey,
};
use solana_security_txt::security_txt;

entrypoint!(process_instruction);

security_txt! {
    name: "Sol-Incinerator Airdrop Claim Guard",
    description: "Fail-closed CPI wrapper for pinned Solana airdrop claims and optional partner fees.",
    project_url: "https://sol-incinerator.com/airdrop-checker",
    contacts: "security@sol-incinerator.com",
    policy: "https://sol-incinerator.com/security",
    preferred_languages: "en",
    expiry: "2027-08-20",
    version: "0.1.0"
}

declare_id!("4wfmjp83D4Ui4H5jpCKz2fgf2jLwx6T6fZyFxycnmu4C");

pub const PROTOCOL_FEE_BPS: u16 = 0;
pub const DEFAULT_PARTNER_FEE_BPS: u16 = 10;
pub const MAX_PARTNER_FEE_BPS: u16 = 2_500;
pub const BPS_DENOMINATOR: u128 = 10_000;
pub const INSTRUCTION_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 219;
pub const MAX_CLAIM_DATA_LEN: usize = 2_048;
pub const MAX_INVARIANT_LEN: usize = 1_024;

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuardError {
    InvalidInstruction = 0,
    PartnerFeeTooHigh = 1,
    MissingPartnerAccount = 2,
    InvalidTargetProgram = 3,
    InvalidProgramData = 4,
    DeploymentSlotChanged = 5,
    UpgradeAuthorityChanged = 6,
    InvalidCampaign = 7,
    CampaignInvariantChanged = 8,
    InvalidMint = 9,
    InvalidTokenAccount = 10,
    ClaimProducedNoTokens = 11,
    ArithmeticOverflow = 12,
    InvalidTokenProgram = 13,
}

impl From<GuardError> for ProgramError {
    fn from(value: GuardError) -> Self {
        ProgramError::Custom(value as u32)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuardInstruction {
    pub partner_fee_bps: u16,
    pub expected_deployed_slot: u64,
    pub expected_target_program: Pubkey,
    pub expected_programdata: Pubkey,
    pub expected_upgrade_authority: Pubkey,
    pub expected_campaign: Pubkey,
    pub expected_mint: Pubkey,
    pub invariant_offset: u32,
    pub invariant_len: u32,
    pub expected_invariant_sha256: [u8; 32],
    pub claim_data: Vec<u8>,
}

pub fn process_instruction(
    _program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    let instruction = decode_instruction(data)?;
    if instruction.partner_fee_bps > MAX_PARTNER_FEE_BPS {
        return Err(GuardError::PartnerFeeTooHigh.into());
    }

    let mut account_iter = accounts.iter();
    let claimant = next_account_info(&mut account_iter)?;
    let target_program = next_account_info(&mut account_iter)?;
    let programdata = next_account_info(&mut account_iter)?;
    let campaign = next_account_info(&mut account_iter)?;
    let mint = next_account_info(&mut account_iter)?;
    let claimant_token = next_account_info(&mut account_iter)?;
    let partner_token = next_account_info(&mut account_iter)?;
    let token_program = next_account_info(&mut account_iter)?;
    let cpi_accounts = account_iter.as_slice();

    if !claimant.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if *target_program.key != instruction.expected_target_program
        || !target_program.executable
        || target_program.owner != &bpf_loader_upgradeable::id()
    {
        return Err(GuardError::InvalidTargetProgram.into());
    }
    if *programdata.key != instruction.expected_programdata
        || programdata.owner != &bpf_loader_upgradeable::id()
    {
        return Err(GuardError::InvalidProgramData.into());
    }
    verify_program_link(target_program, programdata.key)?;
    verify_programdata(
        programdata,
        instruction.expected_deployed_slot,
        &instruction.expected_upgrade_authority,
    )?;
    if *campaign.key != instruction.expected_campaign {
        return Err(GuardError::InvalidCampaign.into());
    }
    if *mint.key != instruction.expected_mint {
        return Err(GuardError::InvalidMint.into());
    }
    if *token_program.key != spl_token::id() {
        return Err(GuardError::InvalidTokenProgram.into());
    }
    verify_campaign_invariant(campaign, &instruction)?;

    let claimant_before = parse_token_account(claimant_token, mint.key, claimant.key)?;
    if instruction.partner_fee_bps > 0 {
        parse_token_account_mint(partner_token, mint.key)?;
    }

    let metas = cpi_accounts
        .iter()
        .map(|account| {
            if account.is_writable {
                AccountMeta::new(*account.key, account.is_signer)
            } else {
                AccountMeta::new_readonly(*account.key, account.is_signer)
            }
        })
        .collect();
    let claim_instruction = Instruction {
        program_id: *target_program.key,
        accounts: metas,
        data: instruction.claim_data,
    };
    let mut infos = cpi_accounts.to_vec();
    infos.push(target_program.clone());
    invoke(&claim_instruction, &infos)?;

    let claimant_after = parse_token_account(claimant_token, mint.key, claimant.key)?;
    let claimed = claimant_after
        .checked_sub(claimant_before)
        .ok_or(GuardError::ClaimProducedNoTokens)?;
    if claimed == 0 {
        return Err(GuardError::ClaimProducedNoTokens.into());
    }

    let partner_fee = calculate_partner_fee(claimed, instruction.partner_fee_bps)?;
    if partner_fee > 0 {
        let decimals = parse_mint_decimals(mint)?;
        let transfer = spl_token::instruction::transfer_checked(
            token_program.key,
            claimant_token.key,
            mint.key,
            partner_token.key,
            claimant.key,
            &[],
            partner_fee,
            decimals,
        )?;
        invoke(
            &transfer,
            &[
                claimant_token.clone(),
                mint.clone(),
                partner_token.clone(),
                claimant.clone(),
                token_program.clone(),
            ],
        )?;
    }

    Ok(())
}

pub fn decode_instruction(data: &[u8]) -> Result<GuardInstruction, ProgramError> {
    if data.len() < HEADER_LEN || data[0] != INSTRUCTION_VERSION {
        return Err(GuardError::InvalidInstruction.into());
    }
    let partner_fee_bps = u16::from_le_bytes(data[1..3].try_into().unwrap());
    let expected_deployed_slot = u64::from_le_bytes(data[3..11].try_into().unwrap());
    let expected_target_program = read_pubkey(&data[11..43])?;
    let expected_programdata = read_pubkey(&data[43..75])?;
    let expected_upgrade_authority = read_pubkey(&data[75..107])?;
    let expected_campaign = read_pubkey(&data[107..139])?;
    let expected_mint = read_pubkey(&data[139..171])?;
    let invariant_offset = u32::from_le_bytes(data[171..175].try_into().unwrap());
    let invariant_len = u32::from_le_bytes(data[175..179].try_into().unwrap());
    if invariant_len as usize > MAX_INVARIANT_LEN {
        return Err(GuardError::InvalidInstruction.into());
    }
    let expected_invariant_sha256 = data[179..211].try_into().unwrap();
    let claim_len = u32::from_le_bytes(data[211..215].try_into().unwrap()) as usize;
    // Four reserved bytes make future compatible flag additions explicit.
    if data[215..219] != [0, 0, 0, 0]
        || claim_len > MAX_CLAIM_DATA_LEN
        || data.len() != HEADER_LEN + claim_len
    {
        return Err(GuardError::InvalidInstruction.into());
    }
    Ok(GuardInstruction {
        partner_fee_bps,
        expected_deployed_slot,
        expected_target_program,
        expected_programdata,
        expected_upgrade_authority,
        expected_campaign,
        expected_mint,
        invariant_offset,
        invariant_len,
        expected_invariant_sha256,
        claim_data: data[HEADER_LEN..].to_vec(),
    })
}

fn verify_program_link(program: &AccountInfo, expected_programdata: &Pubkey) -> ProgramResult {
    let data = program.try_borrow_data()?;
    if data.len() < 36 || u32::from_le_bytes(data[0..4].try_into().unwrap()) != 2 {
        return Err(GuardError::InvalidTargetProgram.into());
    }
    if read_pubkey(&data[4..36])? != *expected_programdata {
        return Err(GuardError::InvalidProgramData.into());
    }
    Ok(())
}

fn verify_programdata(
    account: &AccountInfo,
    expected_slot: u64,
    expected_authority: &Pubkey,
) -> ProgramResult {
    let data = account.try_borrow_data()?;
    if data.len() < 13 || u32::from_le_bytes(data[0..4].try_into().unwrap()) != 3 {
        return Err(GuardError::InvalidProgramData.into());
    }
    let slot = u64::from_le_bytes(data[4..12].try_into().unwrap());
    if slot != expected_slot {
        return Err(GuardError::DeploymentSlotChanged.into());
    }
    match data[12] {
        0 if expected_authority == &Pubkey::default() => Ok(()),
        1 if data.len() >= 45 && read_pubkey(&data[13..45])? == *expected_authority => Ok(()),
        _ => Err(GuardError::UpgradeAuthorityChanged.into()),
    }
}

fn verify_campaign_invariant(
    account: &AccountInfo,
    instruction: &GuardInstruction,
) -> ProgramResult {
    let data = account.try_borrow_data()?;
    let start = instruction.invariant_offset as usize;
    let end = start
        .checked_add(instruction.invariant_len as usize)
        .ok_or(GuardError::InvalidInstruction)?;
    let slice = data.get(start..end).ok_or(GuardError::InvalidCampaign)?;
    if hash(slice).to_bytes() != instruction.expected_invariant_sha256 {
        return Err(GuardError::CampaignInvariantChanged.into());
    }
    Ok(())
}

fn parse_token_account(
    account: &AccountInfo,
    expected_mint: &Pubkey,
    expected_owner: &Pubkey,
) -> Result<u64, ProgramError> {
    if account.owner != &spl_token::id() {
        return Err(GuardError::InvalidTokenAccount.into());
    }
    let data = account.try_borrow_data()?;
    if data.len() < 72
        || read_pubkey(&data[0..32])? != *expected_mint
        || read_pubkey(&data[32..64])? != *expected_owner
    {
        return Err(GuardError::InvalidTokenAccount.into());
    }
    Ok(u64::from_le_bytes(data[64..72].try_into().unwrap()))
}

fn parse_token_account_mint(account: &AccountInfo, expected_mint: &Pubkey) -> ProgramResult {
    if account.owner != &spl_token::id() {
        return Err(GuardError::InvalidTokenAccount.into());
    }
    let data = account.try_borrow_data()?;
    if data.len() < 32 || read_pubkey(&data[0..32])? != *expected_mint {
        return Err(GuardError::InvalidTokenAccount.into());
    }
    Ok(())
}

fn parse_mint_decimals(account: &AccountInfo) -> Result<u8, ProgramError> {
    if account.owner != &spl_token::id() {
        return Err(GuardError::InvalidMint.into());
    }
    let data = account.try_borrow_data()?;
    data.get(44)
        .copied()
        .ok_or_else(|| GuardError::InvalidMint.into())
}

fn read_pubkey(data: &[u8]) -> Result<Pubkey, ProgramError> {
    Ok(Pubkey::new_from_array(
        data.try_into()
            .map_err(|_| GuardError::InvalidInstruction)?,
    ))
}

pub fn calculate_partner_fee(amount: u64, fee_bps: u16) -> Result<u64, ProgramError> {
    if fee_bps > MAX_PARTNER_FEE_BPS {
        return Err(GuardError::PartnerFeeTooHigh.into());
    }
    let fee = (amount as u128)
        .checked_mul(fee_bps as u128)
        .ok_or(GuardError::ArithmeticOverflow)?
        / BPS_DENOMINATOR;
    u64::try_from(fee).map_err(|_| GuardError::ArithmeticOverflow.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_guard_error<T: core::fmt::Debug>(result: Result<T, ProgramError>, error: GuardError) {
        assert_eq!(result.unwrap_err(), ProgramError::Custom(error as u32));
    }

    fn instruction_data(partner_fee_bps: u16, claim: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        data.push(INSTRUCTION_VERSION);
        data.extend_from_slice(&partner_fee_bps.to_le_bytes());
        data.extend_from_slice(&123u64.to_le_bytes());
        for _ in 0..5 {
            data.extend_from_slice(Pubkey::new_unique().as_ref());
        }
        data.extend_from_slice(&8u32.to_le_bytes());
        data.extend_from_slice(&32u32.to_le_bytes());
        data.extend_from_slice(&[7u8; 32]);
        data.extend_from_slice(&(claim.len() as u32).to_le_bytes());
        data.extend_from_slice(&[0u8; 4]);
        data.extend_from_slice(claim);
        data
    }

    #[test]
    fn decodes_versioned_instruction_and_claim_payload() {
        let decoded =
            decode_instruction(&instruction_data(DEFAULT_PARTNER_FEE_BPS, &[1, 2, 3])).unwrap();
        assert_eq!(decoded.partner_fee_bps, 10);
        assert_eq!(decoded.expected_deployed_slot, 123);
        assert_eq!(decoded.invariant_offset, 8);
        assert_eq!(decoded.invariant_len, 32);
        assert_eq!(decoded.claim_data, vec![1, 2, 3]);
    }

    #[test]
    fn protocol_fee_is_zero_and_partner_fee_is_bounded() {
        assert_eq!(PROTOCOL_FEE_BPS, 0);
        assert_eq!(DEFAULT_PARTNER_FEE_BPS, 10);
        assert_eq!(calculate_partner_fee(1_000_000, 10).unwrap(), 1_000);
        assert!(calculate_partner_fee(1_000_000, 2_501).is_err());
    }

    #[test]
    fn rejects_malformed_or_oversized_instruction_payloads() {
        let mut reserved = instruction_data(0, &[1, 2, 3]);
        reserved[215] = 1;
        assert_guard_error(
            decode_instruction(&reserved),
            GuardError::InvalidInstruction,
        );

        let mut wrong_length = instruction_data(0, &[1, 2, 3]);
        wrong_length.pop();
        assert_guard_error(
            decode_instruction(&wrong_length),
            GuardError::InvalidInstruction,
        );

        let mut oversized_invariant = instruction_data(0, &[]);
        oversized_invariant[175..179]
            .copy_from_slice(&((MAX_INVARIANT_LEN + 1) as u32).to_le_bytes());
        assert_guard_error(
            decode_instruction(&oversized_invariant),
            GuardError::InvalidInstruction,
        );

        let oversized_claim = vec![0; MAX_CLAIM_DATA_LEN + 1];
        assert_guard_error(
            decode_instruction(&instruction_data(0, &oversized_claim)),
            GuardError::InvalidInstruction,
        );
    }

    #[test]
    fn rejects_program_relinked_to_different_programdata() {
        let program_key = Pubkey::new_unique();
        let expected_programdata = Pubkey::new_unique();
        let substituted_programdata = Pubkey::new_unique();
        let owner = bpf_loader_upgradeable::id();
        let mut lamports = 0;
        let mut data = Vec::with_capacity(36);
        data.extend_from_slice(&2u32.to_le_bytes());
        data.extend_from_slice(substituted_programdata.as_ref());
        let program = AccountInfo::new(
            &program_key,
            false,
            false,
            &mut lamports,
            &mut data,
            &owner,
            true,
            0,
        );

        assert_guard_error(
            verify_program_link(&program, &expected_programdata),
            GuardError::InvalidProgramData,
        );
    }

    #[test]
    fn rejects_changed_deployment_slot_or_upgrade_authority() {
        let key = Pubkey::new_unique();
        let owner = bpf_loader_upgradeable::id();
        let authority = Pubkey::new_unique();
        let substituted_authority = Pubkey::new_unique();
        let mut lamports = 0;
        let mut data = Vec::with_capacity(45);
        data.extend_from_slice(&3u32.to_le_bytes());
        data.extend_from_slice(&123u64.to_le_bytes());
        data.push(1);
        data.extend_from_slice(authority.as_ref());
        let programdata = AccountInfo::new(
            &key,
            false,
            false,
            &mut lamports,
            &mut data,
            &owner,
            false,
            0,
        );

        assert_guard_error(
            verify_programdata(&programdata, 124, &authority),
            GuardError::DeploymentSlotChanged,
        );
        assert_guard_error(
            verify_programdata(&programdata, 123, &substituted_authority),
            GuardError::UpgradeAuthorityChanged,
        );
        verify_programdata(&programdata, 123, &authority).unwrap();
    }

    #[test]
    fn rejects_campaign_root_mutation_and_out_of_bounds_slice() {
        let key = Pubkey::new_unique();
        let owner = Pubkey::new_unique();
        let mut lamports = 0;
        let mut campaign_data = vec![0u8; 96];
        campaign_data[17..49].copy_from_slice(&[7u8; 32]);
        let campaign = AccountInfo::new(
            &key,
            false,
            false,
            &mut lamports,
            &mut campaign_data,
            &owner,
            false,
            0,
        );
        let mut instruction = decode_instruction(&instruction_data(0, &[])).unwrap();
        instruction.invariant_offset = 17;
        instruction.invariant_len = 32;
        instruction.expected_invariant_sha256 = hash(&[7u8; 32]).to_bytes();
        verify_campaign_invariant(&campaign, &instruction).unwrap();

        instruction.expected_invariant_sha256 = hash(&[8u8; 32]).to_bytes();
        assert_guard_error(
            verify_campaign_invariant(&campaign, &instruction),
            GuardError::CampaignInvariantChanged,
        );

        instruction.invariant_offset = 80;
        instruction.invariant_len = 32;
        assert_guard_error(
            verify_campaign_invariant(&campaign, &instruction),
            GuardError::InvalidCampaign,
        );
    }

    #[test]
    fn rejects_token_account_owner_mint_and_authority_substitution() {
        let key = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let token_owner = Pubkey::new_unique();
        let wrong_mint = Pubkey::new_unique();
        let wrong_owner = Pubkey::new_unique();
        let spl_owner = spl_token::id();
        let system_owner = solana_program::system_program::id();
        let mut data = vec![0u8; 165];
        data[0..32].copy_from_slice(mint.as_ref());
        data[32..64].copy_from_slice(token_owner.as_ref());
        data[64..72].copy_from_slice(&42u64.to_le_bytes());

        let mut valid_lamports = 0;
        let mut valid_data = data.clone();
        let valid = AccountInfo::new(
            &key,
            false,
            false,
            &mut valid_lamports,
            &mut valid_data,
            &spl_owner,
            false,
            0,
        );
        assert_eq!(
            parse_token_account(&valid, &mint, &token_owner).unwrap(),
            42
        );
        assert_guard_error(
            parse_token_account(&valid, &wrong_mint, &token_owner),
            GuardError::InvalidTokenAccount,
        );
        assert_guard_error(
            parse_token_account(&valid, &mint, &wrong_owner),
            GuardError::InvalidTokenAccount,
        );

        let mut foreign_lamports = 0;
        let mut foreign_data = data;
        let foreign = AccountInfo::new(
            &key,
            false,
            false,
            &mut foreign_lamports,
            &mut foreign_data,
            &system_owner,
            false,
            0,
        );
        assert_guard_error(
            parse_token_account(&foreign, &mint, &token_owner),
            GuardError::InvalidTokenAccount,
        );
    }
}
