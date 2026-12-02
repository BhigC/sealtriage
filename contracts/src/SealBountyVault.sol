// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IQorePQC} from "./interfaces/IQorePQC.sol";

/**
 * @title SealBountyVault
 * @notice Non-custodial pass-through post-quantum bounty verifier and on-chain policy registry.
 *         Enforces:
 *           - Owner ML-DSA-87 key possession on deployment (`0x0A02`)
 *           - ML-DSA-87 owner authorization (`0x0A01`) for policy loosening, scope changes, and unpause
 *           - Classical tightening pause ratchet (`owner` or `triageAgent`)
 *           - Per-severity tier caps, UTC daily spend cap, finding-level deduplication, and researcher PQC verification
 */
contract SealBountyVault {
    address public constant CANONICAL_PQC_VERIFY = 0x0000000000000000000000000000000000000a01;
    address public constant CANONICAL_PQC_KEY_STATUS = 0x0000000000000000000000000000000000000a02;

    struct TriageReceipt {
        bytes32 reportHash;
        bytes32 ciphertextHash;
        bytes32 attestationHash;
        address researcher;
        address targetContract;
        uint8 vulnClass;
        uint8 severity;
        uint256 payoutWei;
        uint256 timestamp;
    }

    error Unauthorized();
    error VaultPaused();
    error TargetOutOfScope();
    error ReportAlreadyPaid();
    error FindingAlreadyPaid();
    error ExceedsTierCap();
    error ExceedsDailyCap();
    error ZeroPayout();
    error OwnerPqcNotProven();
    error ResearcherPqcNotProven();
    error InvalidPqcSignature();
    error TransferFailed();
    error InvalidSeverity();

    event Paused(address indexed caller, uint256 timestamp);
    event Unpaused(address indexed caller, uint256 nonce);
    event PolicyUpdated(
        address indexed newAgent,
        uint256 newDailyCap,
        uint256[4] newTierCaps,
        uint256 nonce
    );
    event TargetScopeUpdated(address indexed target, bool allowed, uint256 nonce);
    event BountyDisbursed(
        uint256 indexed receiptIndex,
        bytes32 indexed reportHash,
        bytes32 indexed findingKey,
        bytes32 ciphertextHash,
        address researcher,
        address targetContract,
        uint8 vulnClass,
        uint8 severity,
        uint256 payoutWei,
        bytes32 attestationHash
    );

    address public immutable owner;
    address public immutable pqcVerifyAddr;
    address public immutable pqcKeyStatusAddr;

    bytes public ownerMlDsaPubkey;
    address public triageAgent;
    uint256[4] public tierCaps;
    uint256 public dailyCap;
    uint256 public dailySpent;
    uint256 public currentDay;
    bool public paused;
    uint256 public policyNonce;

    mapping(bytes32 => bool) public paidReports;
    mapping(bytes32 => bool) public paidFindings;
    mapping(address => bool) public inScopeTargets;
    TriageReceipt[] public receipts;

    constructor(
        address _owner,
        address _triageAgent,
        uint256 _dailyCap,
        uint256[4] memory _tierCaps,
        address _pqcVerifyAddr,
        address _pqcKeyStatusAddr
    ) {
        if (
            _owner == address(0) ||
            _triageAgent == address(0) ||
            _pqcVerifyAddr == address(0) ||
            _pqcKeyStatusAddr == address(0)
        ) {
            revert Unauthorized();
        }

        owner = _owner;
        pqcVerifyAddr = _pqcVerifyAddr;
        pqcKeyStatusAddr = _pqcKeyStatusAddr;

        (
            bool registered,
            ,
            bool possessionProven,
            bytes memory pubkey
        ) = _queryKeyStatus(_owner);
        if (!registered || !possessionProven || pubkey.length == 0) {
            revert OwnerPqcNotProven();
        }

        ownerMlDsaPubkey = pubkey;
        triageAgent = _triageAgent;
        dailyCap = _dailyCap;
        tierCaps = _tierCaps;
        currentDay = block.timestamp / 1 days;
    }

    /// @notice Classical tightening ratchet: stops payouts immediately.
    function pause() external {
        if (msg.sender != owner && msg.sender != triageAgent) {
            revert Unauthorized();
        }
        paused = true;
        emit Paused(msg.sender, block.timestamp);
    }

    /// @notice Restores payouts only with a valid Owner ML-DSA-87 signature over `SEALTRIAGE_UNPAUSE_V1`.
    function unpause(bytes calldata mlDsaSig) external {
        if (msg.sender != owner) revert Unauthorized();

        uint256 nonce = policyNonce;
        bytes32 digest = computeUnpauseDigest(nonce);
        if (!_verifyPqc(ownerMlDsaPubkey, mlDsaSig, abi.encodePacked(digest))) {
            revert InvalidPqcSignature();
        }

        policyNonce = nonce + 1;
        paused = false;
        emit Unpaused(msg.sender, nonce);
    }

    /// @notice Updates agent address and payout caps only with a valid Owner ML-DSA-87 signature.
    function updatePolicy(
        address newAgent,
        uint256 newDailyCap,
        uint256[4] calldata newTierCaps,
        bytes calldata mlDsaSig
    ) external {
        if (msg.sender != owner || newAgent == address(0)) revert Unauthorized();

        uint256 nonce = policyNonce;
        bytes32 digest = computePolicyDigest(newAgent, newDailyCap, newTierCaps, nonce);
        if (!_verifyPqc(ownerMlDsaPubkey, mlDsaSig, abi.encodePacked(digest))) {
            revert InvalidPqcSignature();
        }

        policyNonce = nonce + 1;
        triageAgent = newAgent;
        dailyCap = newDailyCap;
        tierCaps = newTierCaps;

        emit PolicyUpdated(newAgent, newDailyCap, newTierCaps, nonce);
    }

    /// @notice Adds or removes an audited target contract from scope with Owner ML-DSA-87 authorization.
    function setTargetScope(
        address target,
        bool allowed,
        bytes calldata mlDsaSig
    ) external {
        if (msg.sender != owner) revert Unauthorized();
        if (allowed && target == address(0)) revert TargetOutOfScope();

        uint256 nonce = policyNonce;
        bytes32 digest = computeScopeDigest(target, allowed, nonce);
        if (!_verifyPqc(ownerMlDsaPubkey, mlDsaSig, abi.encodePacked(digest))) {
            revert InvalidPqcSignature();
        }

        policyNonce = nonce + 1;
        inScopeTargets[target] = allowed;

        emit TargetScopeUpdated(target, allowed, nonce);
    }

    /// @notice Validates policy bounds, researcher PQC possession, and researcher ML-DSA-87 claim signature,
    ///         records receipt state before forwarding `msg.value` native QOR (CEI).
    function disburseBounty(
        bytes32 reportHash,
        bytes32 ciphertextHash,
        address payable researcher,
        address targetContract,
        uint8 vulnClass,
        uint8 severity,
        bytes32 attestationHash,
        bytes calldata researcherMlDsaSig
    ) external payable {
        if (msg.sender != triageAgent) revert Unauthorized();
        if (paused) revert VaultPaused();
        if (researcher == address(0)) revert Unauthorized();
        if (severity > 3) revert InvalidSeverity();
        if (!inScopeTargets[targetContract]) revert TargetOutOfScope();
        if (paidReports[reportHash]) revert ReportAlreadyPaid();

        bytes32 findingKey = computeFindingKey(targetContract, vulnClass);
        if (paidFindings[findingKey]) revert FindingAlreadyPaid();
        if (msg.value == 0) revert ZeroPayout();

        _rolloverUtcDay();

        if (msg.value > tierCaps[severity]) revert ExceedsTierCap();
        if (msg.value > dailyCap || dailySpent > dailyCap - msg.value) {
            revert ExceedsDailyCap();
        }

        _verifyResearcherClaim(
            reportHash,
            researcher,
            targetContract,
            vulnClass,
            researcherMlDsaSig
        );

        // Effects before interaction (Checks-Effects-Interactions)
        paidReports[reportHash] = true;
        paidFindings[findingKey] = true;
        dailySpent += msg.value;

        _recordReceipt(
            findingKey,
            TriageReceipt({
                reportHash: reportHash,
                ciphertextHash: ciphertextHash,
                attestationHash: attestationHash,
                researcher: researcher,
                targetContract: targetContract,
                vulnClass: vulnClass,
                severity: severity,
                payoutWei: msg.value,
                timestamp: block.timestamp
            })
        );

        // Pass-through native QOR disbursement
        (bool sent, ) = researcher.call{value: msg.value}("");
        if (!sent) revert TransferFailed();
    }

    function _rolloverUtcDay() internal {
        uint256 today = block.timestamp / 1 days;
        if (today > currentDay) {
            currentDay = today;
            dailySpent = 0;
        }
    }

    function _verifyResearcherClaim(
        bytes32 reportHash,
        address researcher,
        address targetContract,
        uint8 vulnClass,
        bytes calldata researcherMlDsaSig
    ) internal view {
        (
            bool registered,
            ,
            bool possessionProven,
            bytes memory researcherPubkey
        ) = _queryKeyStatus(researcher);
        if (!registered || !possessionProven || researcherPubkey.length == 0) {
            revert ResearcherPqcNotProven();
        }

        bytes32 claimDigest = computeClaimDigest(
            reportHash,
            researcher,
            targetContract,
            vulnClass
        );
        if (!_verifyPqc(researcherPubkey, researcherMlDsaSig, abi.encodePacked(claimDigest))) {
            revert InvalidPqcSignature();
        }
    }

    function _recordReceipt(
        bytes32 findingKey,
        TriageReceipt memory receipt
    ) internal {
        uint256 receiptIndex = receipts.length;
        receipts.push(receipt);

        emit BountyDisbursed(
            receiptIndex,
            receipt.reportHash,
            findingKey,
            receipt.ciphertextHash,
            receipt.researcher,
            receipt.targetContract,
            receipt.vulnClass,
            receipt.severity,
            receipt.payoutWei,
            receipt.attestationHash
        );
    }

    function getReceiptsCount() external view returns (uint256) {
        return receipts.length;
    }

    function getReceipt(uint256 idx) external view returns (TriageReceipt memory) {
        return receipts[idx];
    }

    function getTierCaps() external view returns (uint256[4] memory) {
        return tierCaps;
    }

    function computeFindingKey(address targetContract, uint8 vulnClass)
        public
        pure
        returns (bytes32)
    {
        return keccak256(abi.encodePacked(targetContract, vulnClass));
    }

    function computeClaimDigest(
        bytes32 reportHash,
        address researcher,
        address targetContract,
        uint8 vulnClass
    ) public view returns (bytes32) {
        return
            keccak256(
                abi.encodePacked(
                    "SEALTRIAGE_CLAIM_V1",
                    block.chainid,
                    address(this),
                    reportHash,
                    researcher,
                    targetContract,
                    vulnClass
                )
            );
    }

    function computePolicyDigest(
        address newAgent,
        uint256 newDailyCap,
        uint256[4] calldata newTierCaps,
        uint256 nonce
    ) public view returns (bytes32) {
        return
            keccak256(
                abi.encodePacked(
                    "SEALTRIAGE_POLICY_V1",
                    block.chainid,
                    address(this),
                    newAgent,
                    newDailyCap,
                    newTierCaps[0],
                    newTierCaps[1],
                    newTierCaps[2],
                    newTierCaps[3],
                    nonce
                )
            );
    }

    function computeScopeDigest(
        address target,
        bool allowed,
        uint256 nonce
    ) public view returns (bytes32) {
        return
            keccak256(
                abi.encodePacked(
                    "SEALTRIAGE_SCOPE_V1",
                    block.chainid,
                    address(this),
                    target,
                    allowed,
                    nonce
                )
            );
    }

    function computeUnpauseDigest(uint256 nonce) public view returns (bytes32) {
        return
            keccak256(
                abi.encodePacked(
                    "SEALTRIAGE_UNPAUSE_V1",
                    block.chainid,
                    address(this),
                    nonce
                )
            );
    }

    function _verifyPqc(
        bytes memory pubkey,
        bytes memory signature,
        bytes memory message
    ) internal view returns (bool) {
        bytes memory payload = abi.encodeWithSelector(
            IQorePQC.pqcVerify.selector,
            pubkey,
            signature,
            message
        );
        // Use explicit staticcall (no EXTCODESIZE guard) and literal canonical precompile
        // address branch so compiled bytecode visibly invokes 0x0A01 on Diana.
        bool success;
        bytes memory data;
        if (pqcVerifyAddr == CANONICAL_PQC_VERIFY) {
            (success, data) = CANONICAL_PQC_VERIFY.staticcall(payload);
        } else {
            (success, data) = pqcVerifyAddr.staticcall(payload);
        }
        if (!success || data.length < 32) {
            return false;
        }
        return abi.decode(data, (bool));
    }

    function _queryKeyStatus(address account)
        internal
        view
        returns (
            bool registered,
            uint8 algorithmId,
            bool possessionProven,
            bytes memory pubkey
        )
    {
        bytes memory payload = abi.encodeWithSelector(
            IQorePQC.pqcKeyStatus.selector,
            account
        );
        bool success;
        bytes memory data;
        if (pqcKeyStatusAddr == CANONICAL_PQC_KEY_STATUS) {
            (success, data) = CANONICAL_PQC_KEY_STATUS.staticcall(payload);
        } else {
            (success, data) = pqcKeyStatusAddr.staticcall(payload);
        }
        if (!success || data.length < 160) {
            return (false, 0, false, "");
        }
        (registered, algorithmId, pubkey, possessionProven) = abi.decode(
            data,
            (bool, uint8, bytes, bool)
        );
    }
}
