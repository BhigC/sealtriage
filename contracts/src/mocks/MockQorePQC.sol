// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IQorePQC} from "../interfaces/IQorePQC.sol";

/**
 * @title MockQorePQC
 * @notice Local Hardhat test mock for QoreChain 0x0A01 (`pqcVerify`) and 0x0A02 (`pqcKeyStatus`) precompiles.
 *         Never deployed to Diana testnet, which uses the native protocol precompiles directly.
 */
contract MockQorePQC is IQorePQC {
    struct KeyRecord {
        bool registered;
        uint8 algorithmId;
        bool possessionProven;
        bytes pubkey;
    }

    mapping(address => KeyRecord) private _keys;
    mapping(bytes32 => bool) private _approvedSignatures;

    function setKeyStatus(
        address account,
        bool registered,
        uint8 algorithmId,
        bool possessionProven,
        bytes calldata pubkey
    ) external {
        _keys[account] = KeyRecord({
            registered: registered,
            algorithmId: algorithmId,
            possessionProven: possessionProven,
            pubkey: pubkey
        });
    }

    function approveSignature(
        bytes calldata pubkey,
        bytes calldata signature,
        bytes calldata message
    ) external {
        _approvedSignatures[keccak256(abi.encode(pubkey, signature, message))] = true;
    }

    function revokeSignature(
        bytes calldata pubkey,
        bytes calldata signature,
        bytes calldata message
    ) external {
        _approvedSignatures[keccak256(abi.encode(pubkey, signature, message))] = false;
    }

    function pqcVerify(
        bytes calldata pubkey,
        bytes calldata signature,
        bytes calldata message
    ) external view override returns (bool valid) {
        if (pubkey.length == 0 || signature.length == 0) {
            return false;
        }
        return _approvedSignatures[keccak256(abi.encode(pubkey, signature, message))];
    }

    function pqcKeyStatus(address account)
        external
        view
        override
        returns (
            bool registered,
            uint8 algorithmId,
            bytes memory pubkey,
            bool possessionProven
        )
    {
        KeyRecord storage rec = _keys[account];
        return (rec.registered, rec.algorithmId, rec.pubkey, rec.possessionProven);
    }
}
