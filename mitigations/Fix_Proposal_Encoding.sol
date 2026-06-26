// Proposed fix in Encoding.sol (add to decodeSuperRootProof and encodeSuperRootProof)

error Encoding_DuplicateChainId();

function _ensureUniqueChainIds(Types.OutputRootWithChainId[] memory outputRoots) internal pure {
    for (uint256 i = 0; i < outputRoots.length; i++) {
        for (uint256 j = i + 1; j < outputRoots.length; j++) {
            if (outputRoots[i].chainId == outputRoots[j].chainId) {
                revert Encoding_DuplicateChainId();
            }
        }
    }
}

// Call this after parsing / before returning in decode and encode.
