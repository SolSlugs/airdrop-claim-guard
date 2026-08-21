#![allow(unexpected_cfgs)]

use solana_program::{
    account_info::{next_account_info, AccountInfo},
    declare_id, entrypoint,
    entrypoint::ProgramResult,
    program::invoke_signed,
    program_error::ProgramError,
    pubkey::Pubkey,
};

entrypoint!(process_instruction);
declare_id!("GravRS8X2K5CpqKjugiZRSjUBv7yE52DM3iErfMEXsJg");

pub const VAULT_SEED: &[u8] = b"vault";

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    data: &[u8],
) -> ProgramResult {
    if data.len() != 8 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let amount = u64::from_le_bytes(data.try_into().unwrap());
    let mut accounts = accounts.iter();
    let claimant = next_account_info(&mut accounts)?;
    let vault = next_account_info(&mut accounts)?;
    let claimant_token = next_account_info(&mut accounts)?;
    let mint = next_account_info(&mut accounts)?;
    let vault_authority = next_account_info(&mut accounts)?;
    let token_program = next_account_info(&mut accounts)?;
    if !claimant.is_signer || *token_program.key != spl_token::id() {
        return Err(ProgramError::InvalidAccountData);
    }
    let (expected_authority, bump) =
        Pubkey::find_program_address(&[VAULT_SEED, mint.key.as_ref()], program_id);
    if expected_authority != *vault_authority.key {
        return Err(ProgramError::InvalidSeeds);
    }
    let transfer = spl_token::instruction::transfer_checked(
        token_program.key,
        vault.key,
        mint.key,
        claimant_token.key,
        vault_authority.key,
        &[],
        amount,
        mint.try_borrow_data()?
            .get(44)
            .copied()
            .ok_or(ProgramError::InvalidAccountData)?,
    )?;
    invoke_signed(
        &transfer,
        &[
            vault.clone(),
            mint.clone(),
            claimant_token.clone(),
            vault_authority.clone(),
            token_program.clone(),
        ],
        &[&[VAULT_SEED, mint.key.as_ref(), &[bump]]],
    )
}
