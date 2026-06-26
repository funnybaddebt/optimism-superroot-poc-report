# [High/Medium] Missing uniqueness validation on chainId in SuperRootProof allows attacker-controlled per-chain output root selection via rootClaimByChainId

**Project:** Optimism (OP Stack)  
**Program:** Immunefi  
**Severity:** High (if practical exploitation path confirmed) or Medium/High (invariant violation with withdrawal impact)  
**Impact:** Potential unauthorized control over L2 output roots used for L1 withdrawals and bridge finalization in interop/super-root game types, leading to theft of ETH and bridged assets.  
**Affected components:** Dispute games (SuperFaultDisputeGame, SuperPermissionedDisputeGame, ZKDisputeGame), OptimismPortal2, Encoding library, super root handling in interop.  
**PoC:** See `test/dispute/SuperRoot_DuplicateChainId_PoC.t.sol` (3 passing tests demonstrating the flaw).  
**Date:** 2026-06-26 (local audit clone at commit 2063657)

---

## Summary

The `SuperRootProof` structure used for interop dispute games does not enforce that `chainId` values are unique. 

The `rootClaimByChainId(uint256)` function (implemented in Super*DisputeGame and ZKDisputeGame) iterates the list and returns the **first** matching entry without checking for duplicates.

`OptimismPortal2.proveWithdrawalTransaction` (and related finalization) uses this getter for super game types to extract the per-chain output root:

```solidity
if (GameTypes.isSuperGame(...)) {
    outputRootClaim = disputeGameProxy.rootClaimByChainId(systemConfig.l2ChainId());
}
```

An attacker can create a dispute game with a malicious `SuperRootProof` containing duplicate `chainId` entries. By placing a completely attacker-controlled output root first for a target chain, they can make the portal accept withdrawal proofs against a fabricated L2 state (including arbitrary message passer roots).

This violates the fundamental assumption that a SuperRootProof represents a unique, canonical mapping from chainId → output root at a given timestamp.

---

## Impact

- **Direct theft of funds**: An attacker who controls the per-chain output root for a super game can prove and finalize L2→L1 withdrawals (via L2ToL1MessagePasser) for arbitrary amounts of ETH.
- **Bridge drains**: Similar impact on SuperchainETHBridge, L1StandardBridge, and other cross-domain finalization that relies on output roots.
- **Scope**: Affects all chains using super-root game types (SUPER_CANNON_KONA, SUPER_PERMISSIONED, etc.) once interop is active.
- **Bounty relevance**: Matches Immunefi "Loss of user funds" and "Invalid state transition" categories. Max bounty on the program is >$2M.

**Note on practicality**: The malicious game must reach `DEFENDER_WINS` + pass `isGameClaimValid`. Honest challengers should dispute inconsistent super roots. However, the on-chain contracts provide **no enforcement** of the uniqueness invariant, and many off-chain components (parsers, some tests) also lack it. If the fault proof program (kona/cannon for interop) accepts or fails to reject duplicates, exploitation becomes feasible.

---

## Root Cause

No validation of unique `chainId` anywhere critical:

1. `Encoding.decodeSuperRootProof` (src/libraries/Encoding.sol):
   - Parses sequentially.
   - Only checks length % 64 == 0 and version.
   - No deduplication or uniqueness check.
   - `encodeSuperRootProof` also blindly concatenates.

2. `rootClaimByChainId` implementations (SuperFaultDisputeGame.sol:813, SuperPermissionedDisputeGame.sol, ZKDisputeGame.sol):
   ```solidity
   for (uint256 i = 0; i < outputRoots.length; i++) {
       if (outputRoots[i].chainId == _chainId) {
           return Claim.wrap(outputRoots[i].root);  // FIRST MATCH
       }
   }
   revert UnknownChainId();
   ```

3. Game initialization only checks hash binding:
   ```solidity
   Types.SuperRootProof memory p = Encoding.decodeSuperRootProof(extraData());
   if (Hashing.hashSuperRootProof(p) != rootClaim().raw()) revert ...;
   ```
   This passes for any list with duplicates.

4. `OptimismPortal2` trusts the getter blindly for super games.

5. Go side (`op-service/eth/super_root.go`): `NewSuperV1` sorts, but `UnmarshalSuperRootV1` does not enforce uniqueness. Producers always produce clean data, but the on-chain acceptance is wider.

Off-chain (kona, supernode, tests) do not appear to have strict "unique chainIds" invariants in the super root handling (as noted in prior audit notes: kona super root tests do not cover uniqueness).

---

## Reproduction Steps (Local)

1. Clone the repo and checkout the audited commit.
2. `cd packages/contracts-bedrock`
3. Run the PoC:
   ```
   FOUNDRY_DENY=never forge test --match-contract SuperRootDuplicateChainId_PoC -vv
   ```
   All 3 tests pass, demonstrating:
   - Duplicates accepted in encode/decode.
   - Game init hash check passes.
   - `rootClaimByChainId` returns the attacker's chosen root.
   - Portal withdrawal logic would use the attacker root.

4. Full manual flow (high-level):
   - Attacker crafts `SuperRootProof` with duplicate for target chainId.
   - First entry uses attacker-controlled `root` (fabricated output root + message passer state containing desired withdrawal).
   - Calls `disputeGameFactory.create(SUPER_XXX, hash(encode(proof)), encode(proof))`.
   - If game resolves favorably → use its index in `optimismPortal2.proveWithdrawalTransaction(...)`.
   - Provide matching `_outputRootProof` and `_withdrawalProof` under the malicious root.
   - `finalize...` drains funds.

See the PoC file for exact Solidity reproduction.

---

## PoC Code

See attached / in-repo file:
`test/dispute/SuperRoot_DuplicateChainId_PoC.t.sol`

Key excerpts (full file has detailed comments):

```solidity
// Craft dup
roots[0] = {chainId: TARGET, root: 0xbad...};  // attacker
roots[1] = {chainId: TARGET, root: 0xgood...};

bytes memory encoded = Encoding.encodeSuperRootProof(proof);
Types.SuperRootProof memory decoded = Encoding.decodeSuperRootProof(encoded); // accepts

// First match
bytes32 used = _simulateRootClaimByChainId(decoded, TARGET); // returns 0xbad
```

Game init check passes with the malicious extraData.

Portal simulation confirms the bad root would be used for withdrawal proof verification.

---

## Suggested Fix

**On-chain (must):**

In `Encoding.sol`:
- Add a check in `decodeSuperRootProof` (and/or `encode`) to ensure all `chainId` are unique.
- Revert with a new error `Encoding_DuplicateChainId` if duplicates found.
- Consider requiring strictly increasing order (matching what `NewSuperV1` produces).

In `rootClaimByChainId` (defense in depth):
- After finding a match, continue scanning to ensure no other entry has the same chainId. Revert on duplicate.

Add invariant tests:
- In `Encoding.t.sol`, `SuperFaultDisputeGame.t.sol`, etc.: fuzz with duplicate chainIds → must revert or be rejected.

**Off-chain:**
- Enforce in kona-interop, op-supernode, op-proposer, op-challenger: reject super roots with duplicate or unsorted chainIds.
- Add tests for duplicate case (currently missing).

**Other:**
- Consider making `rootClaimByChainId` return the unique root or revert explicitly on malformed proofs.

---

## Additional Notes

- This was identified during authorized local/fork audit of the Immunefi Optimism program (tests only local/fork, no public chains).
- Related prior observations (from audit notes): "SuperRoot duplicate chainId" was left as an open path; kona tests do not cover uniqueness.
- The flaw is subtle because honest paths always produce clean sorted-unique data, but the acceptance surface is larger.

**Reporter:** [Your name/handle]  
**Date:** 2026-06-26

---

## Appendix: Files & Lines

- `src/libraries/Encoding.sol` (decode/encode)
- `src/dispute/SuperFaultDisputeGame.sol`, `SuperPermissionedDisputeGame.sol`, `ZKDisputeGame.sol` (rootClaimByChainId + init)
- `src/L1/OptimismPortal2.sol` (proveWithdrawalTransaction)
- `test/dispute/SuperRoot_DuplicateChainId_PoC.t.sol` (repro)
- Go: `op-service/eth/super_root.go`
- Related: AnchorStateRegistry, DisputeGameFactory, super root producers

