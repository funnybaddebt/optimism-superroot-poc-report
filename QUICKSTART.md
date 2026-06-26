# Quickstart - Verify the Finding

1. cd into the optimism contracts-bedrock (the audited clone)
2. Run:
   FOUNDRY_DENY=never forge test --match-contract SuperRootDuplicateChainId_PoC -vv

3. Expected: 3 passing tests that demonstrate the core flaw.

4. Read the main README.md for the full ultra-pro analysis.

This package is designed to be the complete public report for a bounty submission.
