# Duplicate chainId in SuperRootProof allows attacker-controlled output root for withdrawals (High)

**Description**: SuperRootProof does not enforce unique chainIds. rootClaimByChainId returns the first match. OptimismPortal2 trusts this for super game withdrawal proofs. An attacker can inject a fake output root for any chain, enabling fraudulent withdrawals if the game is accepted as valid.

**Location**:
- `packages/contracts-bedrock/src/libraries/Encoding.sol:308`
- `packages/contracts-bedrock/src/dispute/SuperFaultDisputeGame.sol:813`
- `packages/contracts-bedrock/src/L1/OptimismPortal2.sol:419`

**Technical Details**:
See main README.

**PoC**:
See poCs/01-high-superroot-duplicate/steps.md and the demo test.

**Impact**:
Theft of funds from Portal/ETHLockbox.

**Mitigation**:
Enforce unique chainIds in Encoding and rootClaimByChainId.
