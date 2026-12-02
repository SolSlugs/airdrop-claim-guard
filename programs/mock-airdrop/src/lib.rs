#![allow(unexpected_cfgs)]

use solana_program::{
    account_info::AccountInfo,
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
    if data.len() != 8 && data.len() != 9 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let amount = u64::from_le_bytes(data[0..8].try_into().unwrap());
    let mint_nft = data.get(8).copied().unwrap_or(0);
    let (claimant, vault, claimant_token, mint, vault_authority, token_program, nft_accounts) =
        if data.len() == 9 {
            // 24-account Clique nft_bound_stream layout for v4 guard testing:
            // [1] claimant, [3] vault, [11] token_program, [16] nft_mint,
            // [17] nft_token, [18] mint, [19] stream_token, [20] token_2022_program, [23] vault_authority
            if accounts.len() != 24 {
                return Err(ProgramError::NotEnoughAccountKeys);
            }
            (
                &accounts[1],
                &accounts[3],
                &accounts[19],
                &accounts[18],
                &accounts[23],
                &accounts[11],
                Some((&accounts[16], &accounts[17], &accounts[20])),
            )
        } else {
            if accounts.len() < 6 {
                return Err(ProgramError::NotEnoughAccountKeys);
            }
            (
                &accounts[0],
                &accounts[1],
                &accounts[2],
                &accounts[3],
                &accounts[4],
                &accounts[5],
                None,
            )
        };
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
    )?;
    if let Some((nft_mint, nft_token, token_2022_program)) = nft_accounts {
        if mint_nft > 0 {
            let mut mint_data = [0u8; 10];
            mint_data[0] = 14; // MintToChecked
            mint_data[1..9].copy_from_slice(&(mint_nft as u64).to_le_bytes());
            mint_data[9] = 0; // decimals
            let mint_to = solana_program::instruction::Instruction {
                program_id: *token_2022_program.key,
                accounts: vec![
                    solana_program::instruction::AccountMeta::new(*nft_mint.key, false),
                    solana_program::instruction::AccountMeta::new(*nft_token.key, false),
                    solana_program::instruction::AccountMeta::new_readonly(
                        *vault_authority.key,
                        true,
                    ),
                ],
                data: mint_data.to_vec(),
            };
            invoke_signed(
                &mint_to,
                &[
                    nft_mint.clone(),
                    nft_token.clone(),
                    vault_authority.clone(),
                    token_2022_program.clone(),
                ],
                &[&[VAULT_SEED, mint.key.as_ref(), &[bump]]],
            )?;
        }
    }
    Ok(())
}
