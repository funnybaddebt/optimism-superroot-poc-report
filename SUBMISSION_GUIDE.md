# Immunefi Submission Guide - SuperRoot Duplicate ChainId

## 1. Create the GitHub Repo (recommended)

1. Go to https://github.com/new
2. Name: `optimism-superroot-duplicate-poc` (or similar)
3. Description: "Optimism Interop - Duplicate chainId in SuperRootProof allows attacker-controlled output root for withdrawals"
4. Public or Private (private is fine for initial submission)
5. Do NOT add README (we have one)
6. Create

## 2. Push the package

```bash
cd /Users/paul/optimism-superroot-poc-report
git remote add origin https://github.com/YOUR_USERNAME/optimism-superroot-duplicate-poc.git
git branch -M main
git push -u origin main
```

## 3. Submit on Immunefi

- Go to the Optimism program on Immunefi.
- New submission.
- Title: use the one in README.
- Severity: High (or Medium-High) - justify with the drain path.
- Copy the content of README.md as the main description.
- Attach or link the PoC.
- In "Proof of Concept" section, include the exact forge command and expected output.
- Mention "Local/fork only, authorized audit scope".

## 4. Key points to emphasize in your submission text

- "The on-chain contracts accept SuperRootProofs with duplicate chainIds."
- "rootClaimByChainId returns first match, giving full control over the per-chain root used by OptimismPortal2."
- "This directly affects withdrawal proving and finalization."
- "PoC demonstrates the broken primitive in <30 lines of execution."

## 5. After submission

- Keep the GitHub repo as reference.
- Be ready to provide more details or additional PoC if asked (e.g. full game creation + resolve simulation).

This package is designed to be copy-paste ready for a high-quality submission.
