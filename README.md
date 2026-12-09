# QRAFT PQ Multisig (Solana program)

A k-of-n post-quantum multisig with a timelock, for Solana programs.
Its authority PDA can hold the upgrade authority of any Solana program, so an upgrade needs
k of n SLH-DSA-SHA2-128f signatures (NIST FIPS 205), verified on-chain, plus a public delay
before it can run. No Ed25519 key can upgrade a program it governs.

- Program: `SGJLUQV912tLsttFp4haSvqSEuJjk8qEVXVw1rZpj2x` (Solana mainnet)
- Program hash: `b3fd7347a39a9f3e7cb7aec7ab2d0d4cfeae106a792c0a227a361b5505c6f1d0`
- Status: beta, not independently audited.
- Upgrade authority of this program: since 2026-12-08, its own multisig (authority PDA
  `9TWcJmryn7CxHTMnPwJoinLmooXE5E3UxrZU5hTAA2AW`, governance `45PWtQLbbLKhAKhL5emdqxpsuGar9DhB4QWAKvXt3nhD`): 2 of 3 SLH-DSA
  signatures, then a 48-hour timelock. The QRAFT vault is governed by the same multisig.

## How it works

1. Signers each generate an SLH-DSA key pair. Only public keys go on-chain.
2. `init_gov` creates the multisig: up to 5 keys, a threshold and a timelock (max 30 days).
3. Anyone proposes an action: upgrade a program, change its authority (or freeze it), change the
   signer set, or cancel a proposal.
4. Each signer's SLH-DSA signature is uploaded to a staging account and verified on-chain in
   bounded steps (`src/slh.rs`), then counted as an approval.
5. Once the threshold is met, the timelock starts. After it ends, anyone can execute.

## Verify the deployed program

```
git clone https://qraftchain.com/source/qraft-pq-multisig.git
cd qraft-pq-multisig
solana-verify build --library-name qraft_pq_gov -b solanafoundation/solana-verifiable-build:4.3.0
solana-verify get-program-hash -um SGJLUQV912tLsttFp4haSvqSEuJjk8qEVXVw1rZpj2x
solana-verify get-executable-hash target/deploy/qraft_pq_gov.so
```

Both hashes must be `b3fd7347a39a9f3e7cb7aec7ab2d0d4cfeae106a792c0a227a361b5505c6f1d0`.

This repository contains the on-chain program only. Website, apps and tooling are not part of it.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).

Copyright 2026 QRAFT.
