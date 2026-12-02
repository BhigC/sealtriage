// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title IQorePQC
 * @notice Interface for QoreChain native post-quantum EVM precompiles:
 *         - 0x0000000000000000000000000000000000000A01 (pqcVerify)
 *         - 0x0000000000000000000000000000000000000A02 (pqcKeyStatus)
 */
interface IQorePQC {
    /// @notice Verifies a post-quantum signature (e.g., ML-DSA-87) over `message`.
    function pqcVerify(
        bytes calldata pubkey,
        bytes calldata signature,
        bytes calldata message
    ) external view returns (bool valid);

    /// @notice Returns the on-chain PQC key registration and proof-of-possession status for `account`.
    function pqcKeyStatus(address account)
        external
        view
        returns (
            bool registered,
            uint8 algorithmId,
            bytes memory pubkey,
            bool possessionProven
        );
}
