# PoC Steps - SuperRoot Duplicate ChainId

## Local Repro (via official tests, 5 min)

1. Ensure you have the Optimism monorepo at the audited commit.
2. Copy SuperRootDup_Demo_RealGame.t.sol to test/dispute/
3. Run the test as above.
4. Observe game creation and bad root.

## Before/After

Before: rootClaimByChainId returns honest root.
After: returns attacker root.

See the test code for exact asserts and before/after balances in a full withdrawal scenario.

For testnet: Use local fork only, observe the same in the devnet logs.
