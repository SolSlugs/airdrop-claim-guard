#![allow(unexpected_cfgs)]

#[cfg(all(not(feature = "no-entrypoint"), target_os = "solana"))]
mod pinocchio_entrypoint;

#[cfg(not(feature = "no-entrypoint"))]
use solana_security_txt::security_txt;

#[cfg(not(feature = "no-entrypoint"))]
security_txt! {
    name: "Sol-Incinerator Airdrop Claim Guard",
    description: "Fail-closed CPI wrapper for pinned Solana airdrop claims and optional partner fees.",
    project_url: "https://sol-incinerator.com/airdrop-checker",
    contacts: "security@sol-incinerator.com",
    policy: "https://sol-incinerator.com/security",
    preferred_languages: "en",
    expiry: "2027-08-20",
    version: "0.3.0"
}

pub const ID: pinocchio::Address = pinocchio::Address::new_from_array([
    158, 229, 175, 12, 189, 40, 130, 224, 20, 60, 195, 130, 11, 70, 121, 107, 248, 133, 31, 252,
    186, 210, 236, 197, 12, 1, 149, 129, 230, 235, 1, 48,
]);

pub const PROTOCOL_FEE_BPS: u16 = 0;
pub const DEFAULT_PARTNER_FEE_BPS: u16 = 10;
pub const MAX_PARTNER_FEE_BPS: u16 = 2_500;
pub const BPS_DENOMINATOR: u128 = 10_000;
pub const INSTRUCTION_VERSION: u8 = 2;
pub const ESCROW_INSTRUCTION_VERSION: u8 = 3;
pub const HEADER_LEN: usize = 83;
pub const ESCROW_HEADER_LEN: usize = 163;
pub const MAX_CLAIM_DATA_LEN: usize = 2_048;
pub const MAX_INVARIANT_LEN: usize = 1_024;
pub const MAX_GUARD_CPI_ACCOUNTS: usize = 32;
pub const FIXED_GUARD_ACCOUNTS: usize = 8;
pub const FIXED_ESCROW_GUARD_ACCOUNTS: usize = 11;
pub const ESCROW_MIN_DATA_LEN: usize = 162;
/// Anchor `account:Escrow` discriminator (`sha256("account:Escrow")[0..8]`).
pub const ESCROW_DISCRIMINATOR: [u8; 8] = [31, 213, 123, 187, 186, 22, 218, 155];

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
    InvalidEscrowProgram = 14,
    InvalidEscrowProgramData = 15,
    EscrowDeploymentSlotChanged = 16,
    EscrowUpgradeAuthorityChanged = 17,
    InvalidLocker = 18,
    LockerInvariantChanged = 19,
    InvalidEscrowAccount = 20,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuardInstruction<'a> {
    pub partner_fee_bps: u16,
    pub expected_deployed_slot: u64,
    pub expected_upgrade_authority: &'a [u8; 32],
    pub invariant_offset: u32,
    pub invariant_len: u32,
    pub expected_invariant_sha256: &'a [u8; 32],
    pub claim_data: &'a [u8],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EscrowGuardInstruction<'a> {
    pub partner_fee_bps: u16,
    pub expected_deployed_slot: u64,
    pub expected_upgrade_authority: &'a [u8; 32],
    pub invariant_offset: u32,
    pub invariant_len: u32,
    pub expected_invariant_sha256: &'a [u8; 32],
    pub expected_escrow_deployed_slot: u64,
    pub expected_escrow_upgrade_authority: &'a [u8; 32],
    pub locker_invariant_offset: u32,
    pub locker_invariant_len: u32,
    pub expected_locker_invariant_sha256: &'a [u8; 32],
    pub claim_data: &'a [u8],
}

pub fn decode_instruction(data: &[u8]) -> Result<GuardInstruction<'_>, GuardError> {
    if data.len() < HEADER_LEN || data[0] != INSTRUCTION_VERSION {
        return Err(GuardError::InvalidInstruction);
    }

    let partner_fee_bps = read_u16(data, 1)?;
    let expected_deployed_slot = read_u64(data, 3)?;
    let expected_upgrade_authority = read_array(data, 11)?;
    let invariant_offset = read_u32(data, 43)?;
    let invariant_len = read_u32(data, 47)?;
    if invariant_len as usize > MAX_INVARIANT_LEN {
        return Err(GuardError::InvalidInstruction);
    }
    let expected_invariant_sha256 = read_array(data, 51)?;
    let claim_len = data.len() - HEADER_LEN;
    if claim_len > MAX_CLAIM_DATA_LEN {
        return Err(GuardError::InvalidInstruction);
    }

    Ok(GuardInstruction {
        partner_fee_bps,
        expected_deployed_slot,
        expected_upgrade_authority,
        invariant_offset,
        invariant_len,
        expected_invariant_sha256,
        claim_data: &data[HEADER_LEN..],
    })
}

pub fn decode_escrow_instruction(data: &[u8]) -> Result<EscrowGuardInstruction<'_>, GuardError> {
    if data.len() < ESCROW_HEADER_LEN || data[0] != ESCROW_INSTRUCTION_VERSION {
        return Err(GuardError::InvalidInstruction);
    }

    let partner_fee_bps = read_u16(data, 1)?;
    let expected_deployed_slot = read_u64(data, 3)?;
    let expected_upgrade_authority = read_array(data, 11)?;
    let invariant_offset = read_u32(data, 43)?;
    let invariant_len = read_u32(data, 47)?;
    if invariant_len as usize > MAX_INVARIANT_LEN {
        return Err(GuardError::InvalidInstruction);
    }
    let expected_invariant_sha256 = read_array(data, 51)?;
    let expected_escrow_deployed_slot = read_u64(data, 83)?;
    let expected_escrow_upgrade_authority = read_array(data, 91)?;
    let locker_invariant_offset = read_u32(data, 123)?;
    let locker_invariant_len = read_u32(data, 127)?;
    if locker_invariant_len as usize > MAX_INVARIANT_LEN {
        return Err(GuardError::InvalidInstruction);
    }
    let expected_locker_invariant_sha256 = read_array(data, 131)?;
    let claim_len = data.len() - ESCROW_HEADER_LEN;
    if claim_len > MAX_CLAIM_DATA_LEN {
        return Err(GuardError::InvalidInstruction);
    }

    Ok(EscrowGuardInstruction {
        partner_fee_bps,
        expected_deployed_slot,
        expected_upgrade_authority,
        invariant_offset,
        invariant_len,
        expected_invariant_sha256,
        expected_escrow_deployed_slot,
        expected_escrow_upgrade_authority,
        locker_invariant_offset,
        locker_invariant_len,
        expected_locker_invariant_sha256,
        claim_data: &data[ESCROW_HEADER_LEN..],
    })
}

pub fn verify_governance_escrow_data(
    data: &[u8],
    expected_locker: &[u8; 32],
    expected_claimant: &[u8; 32],
    expected_tokens: &[u8; 32],
) -> Result<(), GuardError> {
    if data.len() < ESCROW_MIN_DATA_LEN
        || read_array::<8>(data, 0)? != &ESCROW_DISCRIMINATOR
        || read_array::<32>(data, 8)? != expected_locker
        || read_array::<32>(data, 40)? != expected_claimant
        || read_array::<32>(data, 73)? != expected_tokens
    {
        return Err(GuardError::InvalidEscrowAccount);
    }
    Ok(())
}

pub fn verify_program_link_data(
    program_data: &[u8],
    expected_programdata: &[u8; 32],
) -> Result<(), GuardError> {
    if program_data.len() < 36 || read_u32(program_data, 0)? != 2 {
        return Err(GuardError::InvalidTargetProgram);
    }
    if read_array(program_data, 4)? != expected_programdata {
        return Err(GuardError::InvalidProgramData);
    }
    Ok(())
}

pub fn verify_programdata_data(
    data: &[u8],
    expected_slot: u64,
    expected_authority: &[u8; 32],
) -> Result<(), GuardError> {
    if data.len() < 13 || read_u32(data, 0)? != 3 {
        return Err(GuardError::InvalidProgramData);
    }
    if read_u64(data, 4)? != expected_slot {
        return Err(GuardError::DeploymentSlotChanged);
    }
    match data[12] {
        0 if expected_authority == &[0; 32] => Ok(()),
        1 if data.len() >= 45 && read_array(data, 13)? == expected_authority => Ok(()),
        _ => Err(GuardError::UpgradeAuthorityChanged),
    }
}

pub fn verify_campaign_invariant_data(
    data: &[u8],
    offset: u32,
    len: u32,
    expected_sha256: &[u8; 32],
) -> Result<(), GuardError> {
    let start = offset as usize;
    let end = start
        .checked_add(len as usize)
        .ok_or(GuardError::InvalidInstruction)?;
    let invariant = data.get(start..end).ok_or(GuardError::InvalidCampaign)?;
    if solana_sha256_hasher::hash(invariant).as_ref() != expected_sha256 {
        return Err(GuardError::CampaignInvariantChanged);
    }
    Ok(())
}

pub fn parse_token_account_data(
    data: &[u8],
    expected_mint: &[u8; 32],
    expected_owner: &[u8; 32],
) -> Result<u64, GuardError> {
    if data.len() < 72
        || read_array(data, 0)? != expected_mint
        || read_array(data, 32)? != expected_owner
    {
        return Err(GuardError::InvalidTokenAccount);
    }
    read_u64(data, 64).map_err(|_| GuardError::InvalidTokenAccount)
}

pub fn verify_token_account_mint_data(
    data: &[u8],
    expected_mint: &[u8; 32],
) -> Result<(), GuardError> {
    if data.len() < 32 || read_array(data, 0)? != expected_mint {
        return Err(GuardError::InvalidTokenAccount);
    }
    Ok(())
}

pub fn parse_mint_decimals_data(data: &[u8]) -> Result<u8, GuardError> {
    data.get(44).copied().ok_or(GuardError::InvalidMint)
}

pub fn calculate_partner_fee(amount: u64, fee_bps: u16) -> Result<u64, GuardError> {
    if fee_bps > MAX_PARTNER_FEE_BPS {
        return Err(GuardError::PartnerFeeTooHigh);
    }
    let fee = (amount as u128)
        .checked_mul(fee_bps as u128)
        .ok_or(GuardError::ArithmeticOverflow)?
        / BPS_DENOMINATOR;
    u64::try_from(fee).map_err(|_| GuardError::ArithmeticOverflow)
}

fn read_array<const N: usize>(data: &[u8], offset: usize) -> Result<&[u8; N], GuardError> {
    data.get(offset..offset + N)
        .ok_or(GuardError::InvalidInstruction)?
        .try_into()
        .map_err(|_| GuardError::InvalidInstruction)
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, GuardError> {
    Ok(u16::from_le_bytes(*read_array(data, offset)?))
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, GuardError> {
    Ok(u32::from_le_bytes(*read_array(data, offset)?))
}

fn read_u64(data: &[u8], offset: usize) -> Result<u64, GuardError> {
    Ok(u64::from_le_bytes(*read_array(data, offset)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn instruction_data(partner_fee_bps: u16, claim: &[u8]) -> Vec<u8> {
        let mut data = Vec::new();
        data.push(INSTRUCTION_VERSION);
        data.extend_from_slice(&partner_fee_bps.to_le_bytes());
        data.extend_from_slice(&123u64.to_le_bytes());
        data.extend_from_slice(&[3; 32]);
        data.extend_from_slice(&8u32.to_le_bytes());
        data.extend_from_slice(&32u32.to_le_bytes());
        data.extend_from_slice(&[7u8; 32]);
        data.extend_from_slice(claim);
        data
    }

    #[test]
    fn decodes_versioned_instruction_without_allocating_fields() {
        let data = instruction_data(DEFAULT_PARTNER_FEE_BPS, &[1, 2, 3]);
        let decoded = decode_instruction(&data).unwrap();
        assert_eq!(decoded.partner_fee_bps, 10);
        assert_eq!(decoded.expected_deployed_slot, 123);
        assert_eq!(decoded.expected_upgrade_authority, &[3; 32]);
        assert_eq!(decoded.invariant_offset, 8);
        assert_eq!(decoded.invariant_len, 32);
        assert_eq!(decoded.claim_data, &[1, 2, 3]);
    }

    #[test]
    fn protocol_fee_is_zero_and_partner_fee_is_bounded() {
        assert_eq!(PROTOCOL_FEE_BPS, 0);
        assert_eq!(DEFAULT_PARTNER_FEE_BPS, 10);
        assert_eq!(calculate_partner_fee(1_000_000, 10).unwrap(), 1_000);
        assert_eq!(
            calculate_partner_fee(1_000_000, 2_501),
            Err(GuardError::PartnerFeeTooHigh)
        );
    }

    #[test]
    fn rejects_malformed_or_oversized_instruction_payloads() {
        let mut wrong_version = instruction_data(0, &[1, 2, 3]);
        wrong_version[0] = 1;
        assert_eq!(
            decode_instruction(&wrong_version),
            Err(GuardError::InvalidInstruction)
        );

        let too_short = vec![0; HEADER_LEN - 1];
        assert_eq!(
            decode_instruction(&too_short),
            Err(GuardError::InvalidInstruction)
        );

        let mut oversized_invariant = instruction_data(0, &[]);
        oversized_invariant[47..51]
            .copy_from_slice(&((MAX_INVARIANT_LEN + 1) as u32).to_le_bytes());
        assert_eq!(
            decode_instruction(&oversized_invariant),
            Err(GuardError::InvalidInstruction)
        );

        let oversized_claim = vec![0; MAX_CLAIM_DATA_LEN + 1];
        assert_eq!(
            decode_instruction(&instruction_data(0, &oversized_claim)),
            Err(GuardError::InvalidInstruction)
        );
    }

    #[test]
    fn validates_program_link_and_programdata_pins() {
        let expected_programdata = [9; 32];
        let mut program = vec![0; 36];
        program[0..4].copy_from_slice(&2u32.to_le_bytes());
        program[4..36].copy_from_slice(&expected_programdata);
        verify_program_link_data(&program, &expected_programdata).unwrap();
        program[4] ^= 1;
        assert_eq!(
            verify_program_link_data(&program, &expected_programdata),
            Err(GuardError::InvalidProgramData)
        );

        let authority = [8; 32];
        let mut programdata = vec![0; 45];
        programdata[0..4].copy_from_slice(&3u32.to_le_bytes());
        programdata[4..12].copy_from_slice(&123u64.to_le_bytes());
        programdata[12] = 1;
        programdata[13..45].copy_from_slice(&authority);
        verify_programdata_data(&programdata, 123, &authority).unwrap();
        assert_eq!(
            verify_programdata_data(&programdata, 124, &authority),
            Err(GuardError::DeploymentSlotChanged)
        );
        assert_eq!(
            verify_programdata_data(&programdata, 123, &[7; 32]),
            Err(GuardError::UpgradeAuthorityChanged)
        );
    }

    #[test]
    fn validates_immutable_programdata_authority() {
        let mut programdata = vec![0; 13];
        programdata[0..4].copy_from_slice(&3u32.to_le_bytes());
        programdata[4..12].copy_from_slice(&123u64.to_le_bytes());
        verify_programdata_data(&programdata, 123, &[0; 32]).unwrap();
        assert_eq!(
            verify_programdata_data(&programdata, 123, &[1; 32]),
            Err(GuardError::UpgradeAuthorityChanged)
        );
    }

    #[test]
    fn rejects_campaign_root_mutation_and_out_of_bounds_slice() {
        let mut campaign = vec![0; 96];
        campaign[17..49].copy_from_slice(&[7; 32]);
        let expected = solana_sha256_hasher::hash(&[7; 32]).to_bytes();
        verify_campaign_invariant_data(&campaign, 17, 32, &expected).unwrap();
        campaign[17] = 8;
        assert_eq!(
            verify_campaign_invariant_data(&campaign, 17, 32, &expected),
            Err(GuardError::CampaignInvariantChanged)
        );
        assert_eq!(
            verify_campaign_invariant_data(&campaign, 80, 32, &expected),
            Err(GuardError::InvalidCampaign)
        );
    }

    #[test]
    fn rejects_token_mint_and_authority_substitution() {
        let mint = [3; 32];
        let owner = [4; 32];
        let mut data = vec![0; 165];
        data[0..32].copy_from_slice(&mint);
        data[32..64].copy_from_slice(&owner);
        data[64..72].copy_from_slice(&42u64.to_le_bytes());
        assert_eq!(parse_token_account_data(&data, &mint, &owner).unwrap(), 42);
        assert_eq!(
            parse_token_account_data(&data, &[5; 32], &owner),
            Err(GuardError::InvalidTokenAccount)
        );
        assert_eq!(
            parse_token_account_data(&data, &mint, &[5; 32]),
            Err(GuardError::InvalidTokenAccount)
        );
        verify_token_account_mint_data(&data, &mint).unwrap();
    }

    #[test]
    fn decodes_v3_escrow_instruction_and_validates_governance_escrow_layout() {
        let mut data = Vec::new();
        data.push(ESCROW_INSTRUCTION_VERSION);
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&315_163_896u64.to_le_bytes());
        data.extend_from_slice(&[3; 32]);
        data.extend_from_slice(&8u32.to_le_bytes());
        data.extend_from_slice(&32u32.to_le_bytes());
        data.extend_from_slice(&[7; 32]);
        data.extend_from_slice(&263_565_687u64.to_le_bytes());
        data.extend_from_slice(&[4; 32]);
        data.extend_from_slice(&89u32.to_le_bytes());
        data.extend_from_slice(&57u32.to_le_bytes());
        data.extend_from_slice(&[9; 32]);
        data.extend_from_slice(&[1, 2, 3, 4]);
        let decoded = decode_escrow_instruction(&data).unwrap();
        assert_eq!(decoded.partner_fee_bps, 0);
        assert_eq!(decoded.expected_deployed_slot, 315_163_896);
        assert_eq!(decoded.expected_escrow_deployed_slot, 263_565_687);
        assert_eq!(decoded.locker_invariant_offset, 89);
        assert_eq!(decoded.locker_invariant_len, 57);
        assert_eq!(decoded.claim_data, &[1, 2, 3, 4]);

        let locker = [11; 32];
        let claimant = [22; 32];
        let tokens = [33; 32];
        let mut escrow = vec![0u8; ESCROW_MIN_DATA_LEN];
        escrow[0..8].copy_from_slice(&ESCROW_DISCRIMINATOR);
        escrow[8..40].copy_from_slice(&locker);
        escrow[40..72].copy_from_slice(&claimant);
        escrow[72] = 254;
        escrow[73..105].copy_from_slice(&tokens);
        verify_governance_escrow_data(&escrow, &locker, &claimant, &tokens).unwrap();
        assert_eq!(
            verify_governance_escrow_data(&escrow, &[12; 32], &claimant, &tokens),
            Err(GuardError::InvalidEscrowAccount)
        );
        assert_eq!(
            verify_governance_escrow_data(&escrow, &locker, &[23; 32], &tokens),
            Err(GuardError::InvalidEscrowAccount)
        );
        assert_eq!(
            verify_governance_escrow_data(&escrow, &locker, &claimant, &[34; 32]),
            Err(GuardError::InvalidEscrowAccount)
        );
    }
}
