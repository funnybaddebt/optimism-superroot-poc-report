# Secondary Finding: Fragile Gas-Based Warm Check in CrossL2Inbox

## Location
`packages/contracts-bedrock/src/L2/CrossL2Inbox.sol`

## The Mechanism
To execute an interop message, the tx must include EIP-2930 access list entries for the checksum slot in CrossL2Inbox.

The contract does not use `tx.accessList` or `tload` / transient. Instead:

```solidity
function _isWarm(bytes32 _slot) internal view returns (bool isWarm_, uint256 value_) {
    assembly {
        let startGas := gas()
        value_ := sload(_slot)
        let endGas := gas()
        isWarm_ := iszero(gt(sub(startGas, endGas), _WARM_READ_THRESHOLD))  // 1000
    }
}
```

## Why it's "de malade" (fragile / dangerous)

1. **Hardcoded threshold** – 1000 gas is tied to current EVM rules. Any gas schedule change, EIP, or client difference breaks it.

2. **Different gas models**:
   - L2 execution (geth/reth)
   - Fault proof Cannon (MIPS emulation)
   - ZK proofs (kona etc.)

   The delta may not match, allowing a message to be "valid" in one context and invalid in another (inconsistency between onchain and proofs).

3. **Bypass vectors** (theoretical but real in audit context):
   - Gas refunds or special opcodes.
   - In some contexts, sload cost can be manipulated.
   - Attacker can pre-warm slots in creative ways or use contracts that affect gas metering.

4. **Compounds with SuperRoot issue**:
   - The SuperRoot dup allows bad output roots.
   - Weak client-side enforcement (warm + logsDB) for "source message must exist" makes it easier for bogus messages to be included if sequencer/supernode has bugs.

This is the exact mechanism that made the earlier "forged interop mint" PoC a false positive (client check saves it), but the implementation is brittle.

## Recommendation
Replace gas-based detection with a proper mechanism:
- Use transient storage (tstore/tload) for the tx.
- Or have the inbox directly inspect the tx's access list via a precompile or new opcode if available.
- Or move the check entirely to the sequencer level with cryptographic proof of the source log (stronger than current).

This is a defense-in-depth failure in the interop security model.
