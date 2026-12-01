// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title VulnerableDemoVault
 * @notice Intentionally vulnerable ECDSA-only demo vault deployed on Diana testnet.
 *         Contains zero post-quantum precompile guards so SealTriage's autonomous PQC
 *         scanner and triage pipeline can verify a reproducible vulnerability in live bytecode.
 */
contract VulnerableDemoVault {
    address public immutable owner;

    error NotOwner();
    error InsufficientBalance();
    error WithdrawFailed();

    event Deposited(address indexed sender, uint256 amount);
    event Withdrawn(address indexed to, uint256 amount);

    constructor() payable {
        owner = msg.sender;
    }

    receive() external payable {
        emit Deposited(msg.sender, msg.value);
    }

    function ownerWithdraw(address payable to, uint256 amount) external {
        if (msg.sender != owner) revert NotOwner();
        if (amount > address(this).balance) revert InsufficientBalance();

        (bool sent, ) = to.call{value: amount}("");
        if (!sent) revert WithdrawFailed();

        emit Withdrawn(to, amount);
    }
}
