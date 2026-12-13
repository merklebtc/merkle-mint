# Merkle Mint

The Solana program behind MBTC on [Merkle](https://merklebtc.fun).

MBTC is only created when a Bitcoin deposit to the Merkle vault is proven onchain. The program keeps its own chain of Bitcoin block headers, checks each one's proof of work and difficulty, then checks the deposit's merkle proof against that chain and rebuilds the vault's deposit address itself before a single sat is minted. Each deposit can be minted once. Transactions too big for one Solana transaction are uploaded in pieces first and minted from there.

Program `FNS2boyKWZPB4KF9DpQEjYALmFN2S4PZrdvPrHBFEyVq` on [Solscan](https://solscan.io/account/FNS2boyKWZPB4KF9DpQEjYALmFN2S4PZrdvPrHBFEyVq)

## Build

```
cargo build-sbf --arch v3
```

## Verify

```
solana-verify verify-from-repo https://github.com/merklebtc/merkle-mint --program-id FNS2boyKWZPB4KF9DpQEjYALmFN2S4PZrdvPrHBFEyVq --library-name merkle_mint
```
