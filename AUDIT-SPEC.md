# QRAFT PQ Multisig — Technical Specification for Security Audit

Crate `qraft-pq-gov` v0.1.0 · Solana program `SGJLUQV912tLsttFp4haSvqSEuJjk8qEVXVw1rZpj2x` · source commit `a561b14948e310b8bcbf524be611c7a3d9578c83`

This document is derived only from the source at that commit (`src/lib.rs`, 531 lines; `src/slh.rs`, 155 lines; `Cargo.toml`; `README.md`). Every behavioural statement cites `file:line`. Where something cannot be determined from the source, it says so. Account metas of the two Upgradeable Loader CPIs come from the `solana-loader-v3-interface` 5.0.0 helpers (a dependency, not part of this repository) and should be confirmed against that crate.

Status stated in the source: "beta, unaudited" (`src/lib.rs:2`, `README.md:29`). **No third-party audit has been performed.**

---

## 1. Overview

The program is a k-of-n multisig whose signers hold **SLH-DSA-SHA2-128f** keys (FIPS 205, stateless hash-based signatures). It adds a **timelock** between the moment the threshold is reached and the moment the action can run (`src/lib.rs:1-6`).

Each multisig has an **authority PDA** (`["auth", multisig]`). The program signs for it via `invoke_signed` only when it executes an approved action (`src/lib.rs:440-443, 471, 484`). It is designed to be set as the **BPF Upgradeable Loader upgrade authority** of Solana programs. Once that is done, upgrading a governed program, changing its authority or freezing it needs k valid SLH-DSA approvals plus the timelock. No Ed25519 key is involved in authorization.

Supported actions (`src/lib.rs:143-158`): Upgrade, SetAuthority (including freeze with a zero key), SetConfig (rotate signers / threshold / timelock), and Cancel (void another open proposal).

An SLH-DSA-SHA2-128f signature is 17,088 bytes (`src/slh.rs:6`). That is too large for one transaction, and verifying it is too expensive for one. Approval is therefore staged:
1. The signature is uploaded in chunks of up to 900 bytes into a program-owned stage account.
2. The stage is **sealed**. This binds it to the proposal and the signer key, and computes the FIPS 205 message digest from on-chain state.
3. The stage is **verified** in 55 bounded phases spread over several transactions.
4. The approval is **recorded** in the proposal.

Instruction dispatch is on the first byte of the instruction data (`src/lib.rs:173-187`):

| Tag | Function | Purpose |
|---|---|---|
| 0 | `init_gov` | create a multisig |
| 1 | `propose` | create a proposal with an action |
| 2 | `init_stage` | initialize a client-created stage account for one signer index |
| 3 | `upload` | append a chunk of the SLH-DSA signature |
| 4 | `seal` | freeze the stage, bind proposal + key, compute digest |
| 5 | `verify` | run 1..4 verifier phases |
| 6 | `approve` | record a verified approval (the SDK labels this step "record") |
| 7 | `execute` | run an approved, timelocked action |
| 8 | `close_stage` | return stage rent to the uploader and wipe the stage |
| other | — | `InvalidInstructionData` (`src/lib.rs:185`); empty input also returns `InvalidInstructionData` (`src/lib.rs:174`) |

---

## 2. Trust model and roles

| Role | Identity | Can | Cannot |
|---|---|---|---|
| **Signer** | Holder of one of the n SLH-DSA secret keys whose 32-byte public keys are stored in the multisig (`src/lib.rs:31`, keys at 68..228) | Produce the approval signature over the message in §5.2. That signature is the only input that counts toward the threshold (`src/lib.rs:403-414`). | Approve under a different config version, proposal, multisig or program id: all are in the signed message (`src/lib.rs:161-171`). Approve twice with the same index (bitmask, `src/lib.rs:414`). |
| **Payer / relayer / uploader** | Any Ed25519 account that pays fees and rent. For a stage, the uploader is recorded at `init_stage` (`src/lib.rs:290`). | Pay for `init_gov` / `propose` (`src/lib.rs:198-199, 235-236`). Create a stage and upload signature bytes (`src/lib.rs:276, 307`). Close its own stage and recover the rent (`src/lib.rs:523-528`). Withhold or delay transactions (liveness only). | Authorize anything. The program never treats an Ed25519 signature as an approval. Change a proposal's action after creation: no instruction writes `prop[68..244]` after `propose` (`src/lib.rs:262`). Choose the accounts an executed CPI touches: they are derived from the stored action (`src/lib.rs:459-485`). Upload into a stage it did not initialize (`src/lib.rs:307`). |
| **Anyone** | Any account | Call `init_gov` for any `create_key` (the key is **not** required to sign; `src/lib.rs:205`). `propose` any well-formed action (`src/lib.rs:225-264`). `seal`, `verify` and `approve` any stage: there is no signer check in these (`src/lib.rs:322-421`). `execute` any ready proposal: there is no signer check (`src/lib.rs:427-458`). | Make an unverified or wrongly bound stage count as an approval. Execute before threshold and timelock (`src/lib.rs:448-455`). |
| **Authority PDA** | `["auth", multisig]`, bump stored at gov byte 67 (`src/lib.rs:210, 219, 439-443`) | Act as the upgrade authority in `bpf_loader_upgradeable::upgrade` / `set_upgrade_authority` CPIs, signed only inside `execute` (`src/lib.rs:471, 484`) | Sign anything else. The program has no other `invoke_signed` with the `auth` seeds. It is never created as a data account; it is a signing address only. |
| **Multisig (gov) PDA** | `["gov", create_key]` | Holds the config. It signs only for its own creation (allocate/assign) (`src/lib.rs:209, 83-84`). | — |

Implicit trust assumptions (not enforced by code):
- Signers must inspect the proposal action before signing. In particular, for Upgrade the program commits to the buffer **address**, not its contents (see §9).
- Whoever deploys a multisig must check its on-chain config before handing an upgrade authority to its authority PDA, because `init_gov` is permissionless per `create_key` (see §9).

---

## 3. Accounts, PDAs and layouts

### 3.1 Constants

| Name | Value | Source |
|---|---|---|
| `MAX_KEYS` | 5 | `src/lib.rs:23` |
| `MAX_TIMELOCK` | 2,592,000 s (30 days) | `src/lib.rs:24` |
| `ACTION_MAX` | 176 bytes | `src/lib.rs:25` |
| `GOV_MAGIC` | `"QPQGOV01"` | `src/lib.rs:26` |
| `PROP_MAGIC` | `"QPQPRP01"` | `src/lib.rs:27` |
| `STAGE_MAGIC` | `"QPQSTG01"` | `src/lib.rs:28` |
| `DOMAIN` | `"QRAFT_PQ_GOV_V1"` (15 bytes) | `src/lib.rs:29` |
| `GOV_BYTES` | 68 + 5·32 = **228** | `src/lib.rs:32` |
| `PROP_BYTES` | 68 + 176 = **244** | `src/lib.rs:36` |
| `STAGE_HEADER` | **718** | `src/lib.rs:39` |
| `STAGE_BYTES` | 718 + 17,088 = **17,806** | `src/lib.rs:40` |
| `slh::SIGNATURE_BYTES` | **17,088** | `src/slh.rs:6` |
| `slh::CONTEXT` | `"QRAFT_GOV_V1"` (12 bytes) | `src/slh.rs:7` |
| `slh::WORK_BYTES` | **608** | `src/slh.rs:8` |
| `slh::N` | 16 | `src/slh.rs:9` |
| Upload chunk | 1..900 bytes (instruction data 5..904) | `src/lib.rs:298` |
| Verify steps per instruction | 1..4 | `src/lib.rs:359` |
| Verifier phases | 55 (33 FORS + 22 hypertree) | `src/slh.rs:66, 72, 154` |

### 3.2 Multisig ("gov") account

- Address: PDA `["gov", create_key(32)]` under the program id, canonical bump (`src/lib.rs:205-208`).
- Owner: program (assigned in `create_pda`, `src/lib.rs:84`). Size: exactly 228 (`src/lib.rs:93`).
- Validation on every later use (`gov_check`, `src/lib.rs:88-101`): owner == program, len == 228, magic, and `create_program_address(["gov", d[8..40], d[66]]) == key`.

| Offset | Len | Type | Field | Written by |
|---|---|---|---|---|
| 0 | 8 | bytes | magic `QPQGOV01` | `init_gov` (`:213`) |
| 8 | 32 | bytes | `create_key` (PDA seed) | `:214` |
| 40 | 1 | u8 | threshold k | `:215`; `execute` SetConfig (`:489`) |
| 41 | 1 | u8 | n (number of keys) | `:216`; `:490` |
| 42 | 8 | u64 LE | timelock seconds | `:217`; `:491` |
| 50 | 8 | u64 LE | `next_id` (next proposal id), starts 0 | `propose` (`:253`) |
| 58 | 8 | u64 LE | `config_version`, starts 0 | `execute` SetConfig (`:494-495`) |
| 66 | 1 | u8 | gov PDA bump | `:218` |
| 67 | 1 | u8 | authority PDA bump (canonical, from `find_program_address`) | `:210, :219` |
| 68 | 160 | 5 × [u8;32] | SLH-DSA public keys (PK.seed‖PK.root); slots ≥ n are zero | `:220`; `:492-493` |

### 3.3 Authority PDA

- Seeds `["auth", gov_pubkey]`. The bump is computed at creation (`src/lib.rs:210`), stored at gov[67], and re-derived with `create_program_address` in `execute` (`src/lib.rs:439-443`).
- The program never creates this account and never reads or writes its data.

### 3.4 Proposal account

- Address: PDA `["prop", gov_pubkey, id (u64 LE, 8 bytes)]`, where `id = gov.next_id` at proposal time (`src/lib.rs:243-251`).
- Owner: program. Size: exactly 244.
- Validation (`prop_check`, `src/lib.rs:102-115`): owner, len == 244, magic, `d[8..40] == gov`, and `create_program_address(["prop", gov, d[40..48], d[66]]) == key`.

| Offset | Len | Type | Field | Notes |
|---|---|---|---|---|
| 0 | 8 | bytes | magic `QPQPRP01` | `:256` |
| 8 | 32 | Pubkey | gov | `:257` |
| 40 | 8 | u64 LE | proposal id | `:258`, part of the signed message |
| 48 | 8 | u64 LE | config_version at creation | `:259`, part of the signed message; must equal gov[58..66] in `seal`/`approve`/`execute` |
| 56 | 1 | u8 | approvals bitmask (bit i = key index i) | `:414` |
| 57 | 1 | u8 | status: 0 open, 1 executed, 2 cancelled | `:34`, `:456`, `:505` |
| 58 | 8 | i64 LE | `ready_at` (unix s); 0 = threshold not yet reached | `:418` |
| 66 | 1 | u8 | proposal PDA bump | `:260` |
| 67 | 1 | u8 | action length L (≤ 176) | `:261` |
| 68 | 176 | bytes | action (first L bytes meaningful, rest zero) | `:262` |

### 3.5 Stage account

- **Not a PDA.** It is a fresh keypair account. The client creates it with `system_program::create_account` (owner = this program, space 17,806, rent-exempt). It must sign `init_stage` (`src/lib.rs:266-267, 277`).
- Validation on later use (`stage_check`, `src/lib.rs:116-125`): owner == program, len == 17,806, magic. There is no address derivation check. The binding to a proposal is the stored `proposal` field, compared in `seal` and `approve`.

| Offset | Len | Type | Field | Notes |
|---|---|---|---|---|
| 0 | 8 | bytes | magic `QPQSTG01` | `init_stage` `:289` |
| 8 | 32 | Pubkey | uploader | `:290`; the only key that may `upload`/`close_stage` |
| 40 | 32 | Pubkey | proposal | `:291`; must equal the proposal passed to `seal`/`approve` |
| 72 | 1 | u8 | signer index (0..4) | `:292`, `< MAX_KEYS` at init (`:269`), `< n` at seal/approve |
| 73 | 1 | u8 | state: 0 upload, 1 verify, 2 verified, 3 consumed | `:38`, `:353`, `:380`, `:413` |
| 74 | 4 | u32 LE | bytes written | `:317` |
| 78 | 32 | bytes | SLH-DSA public key copied from gov at seal | `:351` |
| 110 | 608 | bytes | verifier work state (below) | `:352`, `:378` |
| 718 | 17,088 | bytes | SLH-DSA signature | `:316` |

Verifier work state (`src/slh.rs:39-40`), at stage offset 110 + x:

| Work off. | Stage off. | Len | Field |
|---|---|---|---|
| 0 | 110 | 1 | phase 0..55 |
| 1 | 111 | 25 | md (FORS message digest, first 25 bytes of H_msg output) |
| 26 | 136 | 8 | current idx_tree (u64 LE) |
| 34 | 144 | 4 | current idx_leaf (u32 LE) |
| 38 | 148 | 16 | current root (FORS pk, then each XMSS root) |
| 54 | 164 | 528 | 33 FORS tree roots × 16 |
| 582 | 692 | 26 | reserved, zero |

Signature layout (FIPS 205, SHA2-128f), at stage offset 718 + x (`src/slh.rs:86, 109`):

| Sig off. | Len | Content |
|---|---|---|
| 0 | 16 | R (randomizer) |
| 16 | 33 × 112 = 3,696 | FORS: per tree, sk (16) + 6 auth nodes (96) |
| 3,712 | 22 × 608 = 13,376 | hypertree: per layer, WOTS+ sig 35 × 16 (560) + XMSS auth path 3 × 16 (48) |

### 3.6 Rent observed on mainnet

The on-chain gov (228 B) holds 1,808,480 lamports and proposal 0 (244 B) holds 1,889,760 lamports. Both equal (size + 128) × 5,080. At that rate a stage (17,806 B) needs (17,806 + 128) × 5,080 = 91,104,720 lamports ≈ 0.091 SOL. The program reads rent from the `Rent` sysvar (`src/lib.rs:76, 286`), not from constants.

### 3.7 PDA creation (`create_pda`, `src/lib.rs:65-86`)

- Requires target owner == System Program and empty data, else `AccountAlreadyInitialized` (`:73-75`).
- Tops up lamports to the rent-exempt minimum from the payer if needed (`:76-82`). This tolerates pre-funding of the address.
- `allocate(size)` and `assign(program)` are signed with the PDA seeds (`:83-84`).

---

## 4. Instructions

Notation: (s) = must be signer, (w) = must be writable. These are checked only where cited; accounts not mentioned are unchecked. Trailing extra accounts are ignored, except in `execute`, where the CPI accounts are looked up by key anywhere in the list (`:467, :470, :480, :483`).

### 4.0 `init_gov` (tag 0) — `src/lib.rs:189-222`

Data: `create_key[32] ‖ threshold u8 ‖ n u8 ‖ timelock u64 LE ‖ keys[n·32]`.

| # | Account | Constraints |
|---|---|---|
| 0 | payer | (s)(w) `:198-199` |
| 1 | gov | (w) `:200`; must equal `find_program_address(["gov", create_key])` `:205-208` |
| 2 | system program | key == System Program `:201-203` |

Checks:
- `data.len() >= 42`, else `InvalidInstructionData` (`:191-193`).
- `check_config` (`:204`, `:128-141`): `1 <= n <= 5`, `1 <= threshold <= n`, `timelock <= 2,592,000`, `keys.len() == n·32`, else Custom 20. Pairwise-distinct keys, else Custom 21. Keys are not otherwise validated; an all-zero key is accepted.
- `create_pda` preconditions (§3.7).

Effects:
- Allocates 228 bytes, zero-fills them, writes magic, create_key, threshold, n, timelock, both bumps and the keys (`:211-220`).
- `next_id = 0` and `config_version = 0`, implicitly from the zero fill (`:212`).
- `create_key` is not required to sign.

### 4.1 `propose` (tag 1) — `src/lib.rs:224-264`

Data: the action bytes (§6.1), length L ≤ 176.

| # | Account | Constraints |
|---|---|---|
| 0 | payer | (s)(w) `:235-236` |
| 1 | gov | (w) `:237`, `gov_check` `:239` |
| 2 | proposal | (w) `:238`; must equal `find_program_address(["prop", gov, next_id LE])` `:248-251` |
| 3 | system program | key == System Program `:240-242` |

Checks: `L <= 176`, else `InvalidInstructionData` (`:226`). `check_action` (Custom 22) (`:229`).

Effects:
- Creates the proposal (`:252`).
- `gov.next_id += 1` (`:253`). The build has `overflow-checks = true` (`Cargo.toml:17`), so overflow would panic.
- Writes magic, gov, id, current `config_version`, bump, L and the action. Approvals, status and ready_at start at 0 (`:254-262`).

### 4.2 `init_stage` (tag 2) — `src/lib.rs:266-294`

Data: `signer_index u8`, which must satisfy `len == 1` and `index < 5`, else `InvalidInstructionData` (`:269-271`).

| # | Account | Constraints |
|---|---|---|
| 0 | uploader | (s) `:276`; not required writable |
| 1 | stage | (s)(w) `:277-278`; owner == program `:279`; len == 17,806, all bytes zero, rent-exempt `:286-288` |
| 2 | proposal | owner == program `:279`; first 8 bytes == `QPQPRP01` `:282-284`. No gov, PDA or status check here. |

Effects: writes stage magic, uploader key, proposal key and signer index (`:289-292`). State = 0, written = 0.

Notes:
- The "all-zero + correct owner + stage signs" requirement means that in practice the stage is created by the same transaction's `create_account`. A closed stage (zeroed, 0 lamports) fails the rent check.
- Nothing prevents `uploader == stage` (see §9).

### 4.3 `upload` (tag 3) — `src/lib.rs:296-319`

Data: `offset u32 LE ‖ bytes[1..900]`, total 5..904 bytes, else `InvalidInstructionData` (`:298-300`).

| # | Account | Constraints |
|---|---|---|
| 0 | uploader | (s) and key == stage.uploader, else `MissingRequiredSignature` (`:307-309`) |
| 1 | stage | `stage_check` `:304`, (w) `:305` |

Checks (`:310-315`, all `InvalidInstructionData`):
- state == 0
- `offset == written` (strictly sequential, no rewrites)
- `offset + len <= 17,088`; the addition is checked (`:312`)

Effects: copies the bytes to `718 + offset`, then sets `written = end` (`:316-317`). With 900-byte chunks a full signature takes 19 uploads.

### 4.4 `seal` (tag 4) — `src/lib.rs:321-355`

Data: empty, else `InvalidInstructionData` (`:323`).

| # | Account | Constraints |
|---|---|---|
| 0 | stage | `stage_check`, (w) `:330-331` |
| 1 | proposal | `prop_check(prop, program, gov)` `:333` |
| 2 | gov | `gov_check` `:332` |

No signer required. Checks, all Custom 30 (`:337-346`):
- stage.state == 0
- stage.proposal == proposal key
- written == 17,088
- signer index < gov.n
- proposal.status == 0
- proposal.config_version == gov.config_version

Effects:
- `pk = gov.keys[idx]` (`:347`).
- `msg = message(program, gov, proposal)` (§5.2) (`:348`).
- `slh::start` computes the digest into a fresh work buffer (`:349-350`); a length mismatch there gives Custom 31.
- Stores pk at stage[78..110] and work at stage[110..718], and sets state = 1 (`:351-353`).

After `seal`, the signature bytes can no longer change: `upload` requires state 0 (`:313`).

### 4.5 `verify` (tag 5) — `src/lib.rs:357-383`

Data: `steps u8 (1..4) ‖ expected_phase u8`, with `len == 2`, else `InvalidInstructionData` (`:359-361`).

| # | Account | Constraints |
|---|---|---|
| 0 | stage | `stage_check`, (w) `:363-364`; `NotEnoughAccountKeys` if absent `:362` |

No signer required. Checks: state == 1 and `work.phase == expected_phase`, else `InvalidAccountData` (`:366-368`). The phase check makes duplicate or replayed verify transactions fail instead of double-stepping.

Effects:
- Runs up to `steps` calls of `slh::step` using the stage's pk and signature. It stops early on completion (`:372-377`).
- Any step error gives Custom 32 (`:373`), which reverts the whole instruction.
- Writes the work state back (`:378`). When phase 55 is reached, state = 2 (`:379-381`).

### 4.6 `approve` (tag 6, "record") — `src/lib.rs:385-421`

Data: empty (`:387`).

| # | Account | Constraints |
|---|---|---|
| 0 | stage | `stage_check`, (w) `:394-395` |
| 1 | proposal | (w) `:396`, `prop_check` `:398` |
| 2 | gov | `gov_check` `:397`; not required writable |

No signer required. Checks, all Custom 40 (`:402-412`):
- stage.state == 2
- work.phase == 55
- stage.proposal == proposal key
- idx < gov.n
- **stage.pk == gov.keys[idx]**
- proposal.status == 0
- proposal.config_version == gov.config_version

Effects:
- stage.state = 3, consumed (`:413`).
- `proposal.approvals |= 1 << idx` (`:414`).
- If `popcount(approvals) >= threshold` and `ready_at == 0`, then `ready_at = max(1, now + delay)` (`:415-419`):
  - `now` is `Clock::unix_timestamp`.
  - `delay = 0` if the action kind byte (`prop[68]`) is 3 (Cancel), else `gov.timelock` (`:417`).
  - `checked_add` failure gives `ArithmeticOverflow`.
- The stage is **not** closed. Its rent stays in it until `close_stage`.

### 4.7 `execute` (tag 7) — `src/lib.rs:423-510`

Data: empty (`:428`).

| # | Account | Constraints |
|---|---|---|
| 0 | proposal | (w) `:435`, `prop_check` `:438` |
| 1 | gov | (w) `:436`, `gov_check` `:437` (writable is required for every action) |
| 2 | authority PDA | key == `create_program_address(["auth", gov, gov[67]])`, else `InvalidSeeds` (`:439-443`) |
| 3.. | per action, see §6.3 | |

No signer required. Readiness checks, all Custom 50 (`:447-455`):
- status == 0
- config_version matches
- `popcount(approvals) >= gov.threshold`
- `ready_at != 0`
- `Clock::unix_timestamp >= ready_at`

Effects:
- status = 1 **before** dispatching the action (`:456`). If the action or CPI fails, the whole instruction reverts, status included, and the proposal stays executable.
- The action is copied out of the proposal (`:457`) and dispatched on its first byte (§6.3). An unknown kind gives Custom 22 (`:507`); this is unreachable after `check_action`.

### 4.8 `close_stage` (tag 8) — `src/lib.rs:512-531`

Data: empty (`:514`).

| # | Account | Constraints |
|---|---|---|
| 0 | uploader | (w) `:521`; (s), key == stage.uploader, and `uploader != stage`, else `MissingRequiredSignature` (`:523-525`) |
| 1 | stage | `stage_check`, (w) `:520, :522` |

There is no state condition: a stage can be closed in any state 0..3.

Effects:
- uploader.lamports += stage.lamports (checked) (`:526-527`).
- stage.lamports = 0 (`:528`).
- stage data zero-filled (`:529`).

The owner stays the program. With 0 lamports the runtime removes the account at the end of the transaction.

---

## 5. SLH-DSA verification

### 5.1 Parameter set

The parameters are SLH-DSA-SHA2-128f, as implemented in `src/slh.rs`:

| Parameter | Value | Where visible |
|---|---|---|
| n | 16 | `N` `:9` |
| h / d / h' | 66 / 22 / 3 | 22 layers (`:66`, phases 33..54), 3 auth nodes per layer (`:136`), leaf = 3 bits (`:62, :147`), tree = 63 bits (`:60`) |
| k / a | 33 / 6 | 33 FORS phases (`:78`), 6 heights (`:92`), 6-bit indices (`:81-84`) |
| w (lg_w) / len | 16 (4) / 35 (len1 32 + len2 3) | `:111-121` |
| m | 34 | `expanded[34]` `:56` |
| signature | 17,088 B | `:6` |
| public key | 32 B = PK.seed (16) ‖ PK.root (16) | `:75`, `:149` |

The hash primitive is SHA-256 via `solana_program::hash::hashv`, the `sol_sha256` syscall on SBF (`src/slh.rs:2, 4, 11-13`).
- Tweakable hash `F/H/T_l(PK.seed, ADRS, M) = SHA-256(PK.seed ‖ 0^48 ‖ ADRSc ‖ M)[0..16]`. The seed is padded to a 64-byte block (`:14-18`).
- `ADRSc` is the 22-byte compressed address: layer (1) ‖ tree (8 BE) ‖ type (1) ‖ keypair (4 BE) ‖ chain/height (4 BE) ‖ hash/index (4 BE) (`:19-28`).

### 5.2 Signed message and domain separation

**Application message** `msg` (`src/lib.rs:161-171`). Length = 96 + L.

| Off. | Len | Content |
|---|---|---|
| 0 | 15 | `"QRAFT_PQ_GOV_V1"` |
| 15 | 32 | program id (the executing program's id, `program` argument) |
| 47 | 32 | multisig (gov) address |
| 79 | 8 | proposal id, u64 LE (`prop[40..48]`) |
| 87 | 8 | proposal config_version, u64 LE (`prop[48..56]`) |
| 95 | 1 | action length L |
| 96 | L | action bytes |

**FIPS 205 pure SLH-DSA with context** (`src/slh.rs:52-53`):
- `M' = 0x00 ‖ 0x0C ‖ "QRAFT_GOV_V1" ‖ msg`, where the first byte 0x00 selects pure mode (not HashSLH-DSA) and the second is the context length 12.
- `digest = SHA-256(R ‖ PK.seed ‖ PK.root ‖ M')`.
- `H_msg = MGF1-SHA-256(R ‖ PK.seed ‖ digest, 34)`, implemented as two counter blocks, 0 and 1, truncated to 34 bytes (`:54-58`).
- `md = H_msg[0..25]` (`:59`).
- `idx_tree = BE64(H_msg[25..33]) & (2^63 − 1)` (`:60`).
- `idx_leaf = H_msg[33] & 7` (`:62`).

Off-chain signers must therefore sign `msg` with context `"QRAFT_GOV_V1"`. The bundled SDK does this (`multisig.mjs:10-11, 76-77`; its `approvalMessage` matches the table above).

**What binds an approval:**

| Binding | Mechanism |
|---|---|
| Program | program id in msg |
| Multisig | gov address in msg; `prop_check` ties the proposal to the gov |
| Proposal | id in msg; stage.proposal == proposal key (`:339`, `:405`) |
| Signer set | config_version in msg, and equality checks at seal, approve and execute (`:343, :409, :449`); stage pk == gov key at approve (`:407`) |
| Action | full action bytes and length in msg; the action is immutable after `propose` |
| Signer key | pk is taken from gov at seal (`:347`) and re-checked at approve |

### 5.3 Staged verification

| Step | Tx count (SDK) | What happens | State protection |
|---|---|---|---|
| create + `init_stage` | 1 | client `create_account` (owner = program) then tag 2 | stage must sign, be zeroed and rent-exempt (`:277, :286`) |
| `upload` × 19 | 19 | sequential 900-byte chunks (last chunk 888 B) | only the recorded uploader; only in state 0; strictly sequential, no overwrite (`:307, :313`) |
| `seal` | 1 | binds proposal and pk; computes `md`, `idx_tree`, `idx_leaf` from R, pk and the on-chain msg | only from state 0 with a complete signature; msg built from on-chain proposal/gov, never from instruction data (`:348`) |
| `verify` × 14 | 14 | phases 0..32: one FORS tree each (`slh.rs:78-106`); phase 32 also compresses the 33 roots into the FORS pk (`:103-106`). Phases 33..54: one hypertree layer each (WOTS+ chains, WOTS pk compression, 3-node XMSS path) (`:107-148`). Layer 21 root must equal PK.root, else error (`:149-151`). | work state lives only in the program-owned stage (`:110-718`), written only by `seal`/`verify`; the signature is immutable after seal; the phase byte must match the caller's expectation (`:366`) |
| `approve` | 1 | state 2 → 3, sets bit | see §4.6 |
| `close_stage` | 1 | rent back to uploader | uploader only |

State carried between phases:
- md, idx_tree, idx_leaf
- current root
- 33 FORS roots (needed for the FORS pk at phase 32)
- the phase counter

idx_tree and idx_leaf are advanced after each XMSS layer (`slh.rs:147-148`).

**Mixing between stages, proposals and signers.** Each stage has its own work buffer, signature and pk. Its binding to a single proposal and signer index is fixed at `init_stage` / `seal`.
- A stage can only be recorded on the proposal whose key it stores (`:405`).
- It can only be recorded for the key index it stores, and only if its stored pk is still that index's key (`:407`).
- A stage can be recorded at most once (state 3).

**Rejection timing.** An invalid signature is rejected only at phase 54, because there is no intermediate check. The failing `verify` reverts, and the stage stays in state 1 at phase 54 until the uploader closes it.

**Work per phase**, counted in SHA-256 calls from the code:
- FORS phase: 7 (phase 32: 8) (`slh.rs:87-99, 104`).
- Hypertree phase: at most 35 × 15 chain hashes + 1 WOTS-pk + 3 XMSS = **≤ 529** (`:123-145`).
- `seal`: 3 (`:53-55`).

The compute-unit cost per transaction cannot be determined from the source. The SDK requests 1,400,000 CU for `seal` and each `verify` and uses 4 steps per transaction (`multisig.mjs:87-88`). A caller can always use `steps = 1`.

### 5.4 Duplicate signers and threshold counting

- Keys are pairwise distinct per config (Custom 21, `:133-139`). This check applies at `init_gov` and at `propose` of SetConfig (via `check_action`, `:150`).
- Approvals form a 5-bit bitmask indexed by key slot (`:414`). A second approval by the same index sets the same bit, so it never increases the count.
- `idx < n` is enforced at seal and approve (`:341, :406`), so only bits 0..n−1 can be set.
- The threshold is compared using `count_ones` at approve (to start the timelock, `:415`) and at execute (`:450`). Both use the current gov threshold, which cannot have changed while config_version matches.

---

## 6. Proposal lifecycle and actions

### 6.1 Action encodings (`src/lib.rs:143-158`)

| Kind | Name | Encoding | Length check |
|---|---|---|---|
| 0 | Upgrade | `0x00 ‖ program[32] ‖ buffer[32] ‖ spill[32]` | == 97 |
| 1 | SetAuthority | `0x01 ‖ program[32] ‖ new_authority[32]` (all-zero = freeze, i.e. authority `None`, `:475`) | == 65 |
| 2 | SetConfig | `0x02 ‖ threshold u8 ‖ n u8 ‖ timelock u64 LE ‖ keys[n·32]` | ≥ 11 and `check_config` passes, so exactly 11 + 32n ≤ 171 |
| 3 | Cancel | `0x03 ‖ target_id u64 LE` | == 9 |
| other | — | — | Custom 22 |

Pubkeys inside actions (program, buffer, spill, new_authority) are not validated at propose time. Cancel target ids are not checked for existence at propose time.

### 6.2 Status and lifecycle

```
propose ──► OPEN (status 0, ready_at 0)
   │  k-th distinct approval recorded ──► ready_at = now + delay (delay 0 for Cancel)
   │  execute when now >= ready_at ──► EXECUTED (1)
   │  executed Cancel targeting it ──► CANCELLED (2)
   └─ any SetConfig executed on the gov ──► VOID (status stays 0, but config_version no longer
       matches, so seal / approve / execute of it fail forever)
```

- **Timelock start:** the timestamp of the `approve` transaction that first brings popcount ≥ threshold (`:415-418`). Proposal creation time is not used. Approvals after that do not move `ready_at` (`ready_at == 0` guard).
- **Timelock value:** `gov.timelock` read at that moment (`:417`). Because any change to the timelock bumps config_version and voids the proposal, the value cannot change before execution.
- **Bypass:** `execute` needs `ready_at != 0 && now >= ready_at` (`:451-452`). The only zero-delay path is action kind 3 (`:417`). `ready_at` is written only in `approve` (`:418`). A SetConfig that sets timelock 0 itself goes through the current timelock.
- **Expiry:** there is none. A ready proposal stays executable until it is executed, cancelled or voided by a SetConfig.
- **Re-execution:** prevented by `status != 0 → Custom 50` (`:448`). Status is set to 1 before the action runs (`:456`).
- **Cancellation:** requires its own proposal with k approvals, and then runs with no delay. It requires the target to belong to the same gov (`prop_check`), to have id == action id, and to have status 0, else Custom 51 (`:497-506`). A proposal cannot be cancelled after it has executed.

### 6.3 Execution per action

**Upgrade (0)** (`:461-472`):
- Builds `bpf_loader_upgradeable::upgrade(program, buffer, authority_pda, spill)`. According to the loader-v3-interface helper, the metas are: programdata (w; derived `[program]` under the loader), program (w), buffer (w), spill (w), Rent sysvar, Clock sysvar, authority (signer).
- AccountInfos: the authority first, then every other meta's account found **by key** among all instruction accounts (`NotEnoughAccountKeys` if missing), then the loader program account (`:464-470`).
- `invoke_signed` with the `auth` seeds (`:471`).
- The CPI program id is the loader, hard-coded by the helper. Program, buffer and spill come from the approved action, so the relayer cannot substitute them.
- The loader itself requires the buffer's authority to equal the upgrade authority. That is loader behaviour, not checked in this program.

**SetAuthority (1)** (`:473-485`):
- `bpf_loader_upgradeable::set_upgrade_authority(program, authority_pda, new | None)`. This is the non-"checked" variant: the new authority does not sign.
- Helper metas: programdata (w), current authority (signer), and the new authority (readonly) if `Some`.
- Accounts are resolved the same way as for Upgrade. The program account listed in the source comment (`:425`) is not among the metas of this helper.

**SetConfig (2)** (`:486-496`):
- Writes threshold, n and timelock; zero-fills `gov[68..228]`, then writes the n keys.
- `config_version += 1` (overflow-checked).
- No CPI. No extra accounts.
- The config was validated at propose time (`:150`) and is not re-validated here; the action bytes are immutable.

**Cancel (3)** (`:497-506`):
- The 4th account is the target proposal: (w), `prop_check`, `id == action[1..9]`, status 0, else Custom 51.
- Sets the target's status to 2.

---

## 7. Error codes

Custom errors (`ProgramError::Custom`):

| Code | Raised at | Meaning |
|---|---|---|
| 20 | `src/lib.rs:131` (via `:204`; via `:150` mapped to 22) | invalid config: n ∉ 1..5, threshold ∉ 1..n, timelock > 30 days, keys length ≠ 32n |
| 21 | `:136` | duplicate key in config (at `init_gov`; inside `check_action` it surfaces as 22) |
| 22 | `:155`, `:507` | invalid action (kind/length/config) |
| 30 | `:345` | `seal` precondition failed |
| 31 | `:350` | `slh::start` buffer-length error (not reachable with checked sizes) |
| 32 | `:373` | `slh::step` error: invalid SLH-DSA signature (final root mismatch), or verifier already complete / bad buffer (not reachable given the state checks) |
| 40 | `:411` | `approve` precondition failed |
| 50 | `:454` | `execute` not ready / not open / void |
| 51 | `:503` | Cancel target id mismatch or target not open |

Standard errors:

| Error | Where |
|---|---|
| `InvalidInstructionData` | empty input / unknown tag (`:174, :185`); bad data length in each handler; `upload` state/offset/overflow (`:312-315`) |
| `InvalidAccountData` | account not writable (`writable`, `:45-50`); magic/size/gov mismatch in checks; `init_stage` non-zero / not rent-exempt / not a proposal; `verify` state or phase mismatch (`:367`) |
| `MissingRequiredSignature` | payer/uploader/stage not signer; uploader mismatch in `upload` / `close_stage`; `uploader == stage` in `close_stage` |
| `IncorrectProgramId` | wrong owner; wrong system program key |
| `InvalidSeeds` | PDA mismatch (gov, proposal, authority) |
| `AccountAlreadyInitialized` | `create_pda` target not system-owned or has data (`:74`) |
| `NotEnoughAccountKeys` | missing accounts; CPI account not supplied (`:467, :470, :480, :483`) |
| `ArithmeticOverflow` | `ready_at` add (`:418`), lamport add in `close_stage` (`:526`) |
| panic | `id + 1` (`:253`), `config_version + 1` (`:494`) under `overflow-checks = true` |
| Loader / System errors | propagated from CPIs |

---

## 8. Intended security invariants (properties to try to break)

1. **Threshold:** no action executes unless at least `threshold` distinct key indices of the current config have each had a full 17,088-byte SLH-DSA signature verified through all 55 phases, under the proposal's exact message (`:403-414, :448-452`; `slh.rs:149-154`).
2. **No forged approval:** a stage reaches state 2 only if the final XMSS root equals the stored PK.root (`slh.rs:149-151`). The stored pk equals `gov.keys[idx]` at seal and again at approve (`:347, :407`).
3. **Non-replay across contexts:** a signature cannot be reused for another proposal, another multisig, another config version, another program id or another action. All are in `msg` (§5.2), plus pure-mode context `"QRAFT_GOV_V1"`.
4. **Stage binding:** a verified stage can only be recorded on the proposal it names (`:405`), for the index it names, and only once (state 3).
5. **Stage integrity:** after `seal`, nobody (including the uploader) can modify the signature, the pk or the work state other than through deterministic `slh::step` (`:313, :366-378`).
6. **Payer neutrality:** fee payers and relayers cannot change the action, the CPI target, the buffer, the spill or the new authority. These come only from immutable proposal bytes (`:457-485`).
7. **Timelock:** a non-Cancel action never executes before `t_threshold + gov.timelock`, and `ready_at` cannot be set other than by `approve` (`:415-419, :451-452`).
8. **Single execution:** an executed or cancelled proposal can never execute again (`:448, :456`).
9. **Config rotation voids everything pending:** after SetConfig, no proposal created under an earlier version can be sealed, approved or executed (`:343, :409, :449`).
10. **Authority PDA use:** the `auth` seeds are used only in the two loader CPIs inside `execute`, after all readiness checks (`:471, :484`).
11. **Account authenticity:** gov, proposal and authority accounts are verified by owner, size, magic and PDA re-derivation (`:88-115, :441`). A fake gov or proposal owned by another program, or with a non-matching address, is rejected.
12. **Stage rent recoverability:** the recorded uploader can always recover a stage's lamports with tag 8, in any state, at any time (`:513-531`). No one else can (`:523`).
13. **Config validity:** every stored config satisfies 1 ≤ k ≤ n ≤ 5, distinct keys, and timelock ≤ 30 days (`:128-141, :150, :204`).

---

## 9. Known limitations, design decisions, points to review

These are derived neutrally from the code; none is asserted to be a vulnerability.

1. **`init_gov` is permissionless per `create_key`** (`:205`). `create_key` is not a signer. A third party who sees a pending `init_gov` can create the gov at that address first with different keys; the original transaction then fails with `AccountAlreadyInitialized`. Integrators must read back the config before pointing an upgrade authority at `["auth", gov]`.
2. **Upgrade commits to the buffer address, not its contents.** The signed message contains `buffer[32]` only. Content integrity relies on the loader rule that the buffer authority must equal the upgrade authority: once the buffer authority is the auth PDA, nothing but the PDA can write to it, and this program exposes no buffer-write action. Signers must check, before signing, that the buffer's authority is already the auth PDA and that the buffer hash matches the intended build. Otherwise the content could change between signing and execution.
3. **No proposal expiry.** A ready proposal remains executable indefinitely (`:447-455`). Removing it requires a k-of-n Cancel or a SetConfig (which voids all open proposals and is itself timelocked).
4. **Cancel is zero-delay but needs the full threshold** (`:417`). The timelock is therefore an observation window. It does not give a minority veto. Execution after `ready_at` is permissionless and may race a Cancel.
5. **SetAuthority uses the unchecked loader instruction.** The new authority does not sign, so a mistyped key is irreversible. Freeze (zero key) is irreversible by design (`:475-476`).
6. **Permissionless `seal` / `verify` / `approve` / `execute`.** Third parties can advance or finalize another uploader's stage, or execute a ready proposal at a time of their choosing. Results are deterministic. `verify` front-running only makes the honest transaction fail its phase check.
7. **Stage lifecycle.**
   - The stage stays allocated after `approve` (state 3) until the uploader sends tag 8.
   - `init_stage` allows `uploader == stage`, but `close_stage` rejects `uploader == stage` (`:523`). Such a stage's rent can never be recovered. This only affects the party that set it up that way.
   - `init_stage` does not check that the proposal belongs to a specific gov, is open, or has a PDA-valid address; it checks only owner and magic (`:279-284`). These checks happen at `seal`.
8. **Rent of gov and proposal accounts is never recoverable.** There is no close instruction for either. `propose` is permissionless, so anyone can create proposals (and consume ids) at their own rent cost. Concurrent proposers race on `next_id`, and the loser gets `InvalidSeeds`.
9. **Key-index bitmask.** Approvals are keyed by slot index, not by key bytes. This is sound only because every SetConfig bumps config_version and the pk equality is re-checked at approve. Reviewers should confirm there is no path that changes `gov.keys` without bumping the version: the only writer is `:492-495`.
10. **Compute budget.**
    - A hypertree phase is up to 529 SHA-256 syscalls, and `verify` allows 4 phases per instruction.
    - Whether 4 worst-case layers fit within 1.4M CU cannot be determined from the source. The fallback is `steps = 1`.
    - `init_gov` performs two `find_program_address` calls, `propose` one, and Upgrade/SetAuthority CPIs one more inside the loader helper.
    - Invalid signatures are detected only at the last phase, so about 14 transactions of work are wasted.
11. **SLH-DSA conformance.** The verifier is a custom incremental implementation of FIPS 205 verification (`slh.rs`), not a library. It should be reviewed against FIPS 205 Algorithms for `H_msg` (SHA2, category 1), `base_2b`, `fors_pkFromSig`, `wots_pkFromSig`, `xmss_pkFromSig` and `ht_verify`, ideally with KAT vectors. Specific spots: the global vs local FORS index parity (`:85, :95`), the checksum shift of 4 (`:117`), and the clearing of the keypair field for `TREE` addresses (`:138`). Only pure SLH-DSA with a fixed context is supported.
12. **Execute account resolution by key search** (`:467, :480`). The infos are taken from anywhere in the account list, and duplicates are tolerated by the runtime. Reviewers may want to confirm that no account ordering or aliasing changes the meaning of the CPI.
13. **Self-governance.** The deployed instance holds its own program's upgrade authority. A defect that blocks `execute` for kinds 0/1 would also block upgrading this program and every other governed program. Whether a program can upgrade itself via CPI depends on runtime behaviour and cannot be determined from the source.
14. **Timelock range.** 0 is allowed (`:130`), and the maximum is 30 days. `ready_at` uses `max(1, …)` so that 0 never means "approved" (`:418`).
15. **Build / runtime.**
    - `solana-program = 2.3.0` (`Cargo.toml:14`); `Cargo.lock` pins `solana-loader-v3-interface 5.0.0`.
    - Release profile: `overflow-checks = true`, `lto = "fat"`, `codegen-units = 1` (`Cargo.toml:16-19`).
    - The sBPF target version is not specified in the source. The deployed ELF header shows `e_machine = 263` and `e_flags = 0` (observed, see §10.1).
    - The README's verifiable-build image is `solanafoundation/solana-verifiable-build:4.3.0` (`README.md:49`).

---

## 10. Deployment and internal testing

### 10.1 Deployment (verified read-only on mainnet, slot ≈ 479,459,5xx, 2026-12-09)

| Item | Value | Verification |
|---|---|---|
| Program | `SGJLUQV912tLsttFp4haSvqSEuJjk8qEVXVw1rZpj2x` | `getAccountInfo` jsonParsed: executable, loader = BPFLoaderUpgradeable, programData `BjAtyp1j1ddQTT3RVyKLTttaooZ5TbqaRBdF8ZenoP2Q` |
| Source | `git clone https://qraftchain.com/source/qraft-pq-multisig.git`, commit `a561b14948e310b8bcbf524be611c7a3d9578c83` | — |
| Executable hash | `b3fd7347a39a9f3e7cb7aec7ab2d0d4cfeae106a792c0a227a361b5505c6f1d0` | recomputed: SHA-256 of programdata bytes after the 45-byte header with trailing zeros stripped (117,689 bytes) gives this value |
| Multisig | `45PWtQLbbLKhAKhL5emdqxpsuGar9DhB4QWAKvXt3nhD` | owner = program, 228 bytes, magic `QPQGOV01`; equals `find_program_address(["gov", create_key])` with bump 255 |
| Decoded config | threshold **2**, n **3**, timelock **172,800 s (48 h)**, next_id 1, config_version 0, auth bump 254, three distinct keys, slots 3–4 zero | decoded with the §3.2 layout |
| Authority PDA | `9TWcJmryn7CxHTMnPwJoinLmooXE5E3UxrZU5hTAA2AW` | equals `find_program_address(["auth", 45PWt…])`, bump 254 = stored gov[67] |

Upgrade authorities observed (programdata header: tag 3, last-deploy slot, `Some(authority)`):

| Program | ProgramData | Last deploy slot | Upgrade authority |
|---|---|---|---|
| this multisig `SGJLUQ…pj2x` | `BjAtyp1j…noP2Q` | 478,244,031 | `9TWcJm…AA2AW` |
| QRAFT aggregator `ABuxTF…tAAkbg` | `GiWvAmSy…UVe6` | 479,075,500 | `9TWcJm…AA2AW` |
| QRAFT vault `HsvApo…tMR` | `7bBuwQ4j…DEtP` | 454,933,448 | `9TWcJm…AA2AW` |

Program accounts present (`getProgramAccounts`): the gov above and one proposal, `GHpTR73cT8rWFkFu3X4WPTJB99J8tj9Wvmtjp9gN8bkq` (id 0, PDA bump 255). No stage accounts exist. Decoded proposal 0:
- action **SetConfig** with the same config (2-of-3, the same three keys, 172,800 s), L = 107
- approvals bitmask `0b111` (3/3)
- status 0 (open)
- `ready_at` = 1,796,868,196 (2026-12-10T02:03:16Z)
- config_version 0

Executing it would leave the config unchanged except `config_version` 0 → 1, which voids any proposal opened under version 0.

### 10.2 Internal testing (not an audit)

- Devnet end-to-end flow: 20/20 scenarios passed.
- Internal fuzzing against the exact mainnet `.so` in LiteSVM: about 60,000 fuzzed transactions plus about 320 targeted adversarial cases, all rejected; positive controls pass. The adversarial cases covered forged approvals, hijacked or mixed stages, timelock bypass attempts and wrong-program upgrades.

This testing was done by the project team. It is **not** a security audit and gives no assurance comparable to one. No independent third-party review of this program has taken place.
