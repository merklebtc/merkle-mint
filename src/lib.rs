//! Merkle mint: the only way MBTC is created is by proving a Bitcoin deposit to the vault onchain.
pub mod btc;
pub mod deposit;
pub mod processor;
pub mod state;

#[cfg(not(feature = "no-entrypoint"))]
solana_security_txt::security_txt! {
    name: "Merkle Mint",
    project_url: "https://merklebtc.fun",
    contacts: "email:dev@merklebtc.fun,link:https://x.com/merklebtc",
    policy: "https://github.com/merklebtc/merkle-mint/blob/main/SECURITY.md",
    source_code: "https://github.com/merklebtc/merkle-mint"
}

#[cfg(not(feature = "no-entrypoint"))]
mod entry {
    use solana_program::{account_info::AccountInfo, entrypoint, entrypoint::ProgramResult, pubkey::Pubkey};
    entrypoint!(process_instruction);
    fn process_instruction(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
        crate::processor::process(program_id, accounts, data)
    }
}
