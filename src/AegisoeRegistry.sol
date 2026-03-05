// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title AegisoeRegistry
 * @notice On-chain security incident ledger for AEGISOE
 * @dev Records confidential incident and rotation proofs from Chainlink CRE TEE.
 *      Secrets are NEVER stored — only keccak256 commitment hashes.
 *      Only authorized CRE operators can write to this contract.
 *
 * Security properties:
 *  - Zero-address validation on all address inputs
 *  - Unbounded array read protected by pagination
 *  - riskLevel encoded as uint8 enum (gas-efficient, tamper-resistant)
 *  - Ownership transfer is two-step (prevents bricking via fat-finger)
 *  - No reentrancy surface (no ETH, no external calls)
 *  - public mappings removed — all reads via getter (prevents accidental direct struct access)
 */
contract AegisoeRegistry {
    // ── Ownership ──────────────────────────────────────────

    address public owner;
    address public pendingOwner;

    // ── Enums ──────────────────────────────────────────────

    /// @dev Encoded as uint8 instead of string — saves ~2000–5000 gas per write.
    ///      NONE = unset (zero value, safe default)
    enum RiskLevel {
        NONE,
        MEDIUM,
        HIGH,
        CRITICAL
    }

    // ── Data Structures ────────────────────────────────────

    struct IncidentRecord {
        address operator;
        bytes32 incidentCommitment;
        bytes32 repoName; // bytes32 instead of string — fixed gas cost
        uint48 timestamp; // uint48 fits all timestamps until year 8921
        RiskLevel riskLevel; // uint8 enum instead of string
        bool rotated;
    }
    // 1 slot: operator (20) | riskLevel (1) | rotated (1) | padding (10)
    // 1 slot: incidentCommitment (32)
    // 1 slot: repoName (32)
    // 1 slot: timestamp (6) | padding (26)
    // Total: 4 slots (was 6 slots with strings)

    struct RotationRecord {
        address operator;
        bytes32 oldCommitment;
        bytes32 newCommitment;
        uint48 timestamp;
    }

    // ── Storage ────────────────────────────────────────────

    /// @dev private — access only via getters to avoid returning raw dynamic arrays
    mapping(bytes32 => IncidentRecord[]) private _incidentHistory;
    mapping(bytes32 => RotationRecord[]) private _rotationHistory;
    mapping(address => bool) public authorizedOperators;

    // ── Events ─────────────────────────────────────────────

    event IncidentRecorded(
        bytes32 indexed secretId,
        address indexed operator,
        bytes32 incidentCommitment,
        RiskLevel riskLevel,
        bytes32 repoName,
        uint48 timestamp
    );

    event SecretRotated(
        bytes32 indexed secretId,
        address indexed operator,
        bytes32 oldCommitment,
        bytes32 newCommitment,
        uint48 timestamp
    );

    event OperatorAuthorized(address indexed operator);
    event OperatorRevoked(address indexed operator);
    event OwnershipTransferStarted(
        address indexed previousOwner,
        address indexed newOwner
    );
    event OwnershipTransferred(
        address indexed previousOwner,
        address indexed newOwner
    );

    // ── Errors ─────────────────────────────────────────────

    error NotOwner();
    error NotPendingOwner();
    error NotAuthorizedOperator();
    error CommitmentsMustDiffer();
    error ZeroAddress();
    error InvalidRiskLevel();
    error OutOfBounds();

    // ── Modifiers ──────────────────────────────────────────

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier onlyOperator() {
        if (!authorizedOperators[msg.sender]) revert NotAuthorizedOperator();
        _;
    }

    // ── Constructor ────────────────────────────────────────

    constructor() {
        owner = msg.sender;
        emit OwnershipTransferred(address(0), msg.sender);
    }

    // ── Ownership (Two-Step) ───────────────────────────────

    /**
     * @notice Step 1: nominate a new owner. Does not transfer yet.
     * @dev Prevents accidental ownership loss from typos.
     */
    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        pendingOwner = newOwner;
        emit OwnershipTransferStarted(owner, newOwner);
    }

    /**
     * @notice Step 2: new owner accepts the transfer.
     */
    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert NotPendingOwner();
        emit OwnershipTransferred(owner, pendingOwner);
        owner = pendingOwner;
        pendingOwner = address(0);
    }

    // ── Admin Functions ────────────────────────────────────

    /**
     * @notice Authorize a CRE operator wallet to write records.
     * @param operator Address of the CRE enclave signing wallet. Must not be zero.
     */
    function authorizeOperator(address operator) external onlyOwner {
        if (operator == address(0)) revert ZeroAddress();
        authorizedOperators[operator] = true;
        emit OperatorAuthorized(operator);
    }

    /**
     * @notice Revoke a previously authorized operator.
     */
    function revokeOperator(address operator) external onlyOwner {
        if (operator == address(0)) revert ZeroAddress();
        authorizedOperators[operator] = false;
        emit OperatorRevoked(operator);
    }

    // ── Core Functions ─────────────────────────────────────

    /**
     * @notice Record a security incident detected by AEGISOE CRE.
     * @param secretId             keccak256(secretName) — not the real secret name
     * @param incidentCommitment   keccak256(secretId + repo + timestamp) — computed in TEE
     * @param riskLevel            RiskLevel enum: MEDIUM=1, HIGH=2, CRITICAL=3
     * @param repoName             Repository identifier (bytes32, zero-padded)
     */
    function recordIncident(
        bytes32 secretId,
        bytes32 incidentCommitment,
        RiskLevel riskLevel,
        bytes32 repoName
    ) external onlyOperator {
        if (riskLevel == RiskLevel.NONE) revert InvalidRiskLevel();

        uint48 ts = uint48(block.timestamp);

        _incidentHistory[secretId].push(
            IncidentRecord({
                operator: msg.sender,
                incidentCommitment: incidentCommitment,
                repoName: repoName,
                timestamp: ts,
                riskLevel: riskLevel,
                rotated: false
            })
        );

        emit IncidentRecorded(
            secretId,
            msg.sender,
            incidentCommitment,
            riskLevel,
            repoName,
            ts
        );
    }

    /**
     * @notice Record rotation proof after CRE completes the key rotation.
     *         Also marks the latest incident for this secretId as rotated.
     * @param secretId       Same secretId as the incident
     * @param oldCommitment  keccak256(oldKey + salt) — never the real key
     * @param newCommitment  keccak256(newKey + salt) — never the real key
     */
    function recordRotation(
        bytes32 secretId,
        bytes32 oldCommitment,
        bytes32 newCommitment
    ) external onlyOperator {
        if (oldCommitment == newCommitment) revert CommitmentsMustDiffer();

        uint48 ts = uint48(block.timestamp);

        // Mark the last incident as rotated — single SLOAD via cached reference
        IncidentRecord[] storage incidents = _incidentHistory[secretId];
        uint256 len = incidents.length;
        if (len > 0) {
            // unchecked: len > 0 guarantees no underflow
            unchecked {
                incidents[len - 1].rotated = true;
            }
        }

        _rotationHistory[secretId].push(
            RotationRecord({
                operator: msg.sender,
                oldCommitment: oldCommitment,
                newCommitment: newCommitment,
                timestamp: ts
            })
        );

        emit SecretRotated(
            secretId,
            msg.sender,
            oldCommitment,
            newCommitment,
            ts
        );
    }

    // ── View Functions ────────────────────────────────────

    /**
     * @notice Return a paginated slice of incident history.
     * @param secretId  The secret identifier
     * @param offset    Start index (0-based)
     * @param limit     Max records to return (use 50 as default to avoid gas limit)
     */
    function getIncidentHistory(
        bytes32 secretId,
        uint256 offset,
        uint256 limit
    ) external view returns (IncidentRecord[] memory results) {
        IncidentRecord[] storage all = _incidentHistory[secretId];
        uint256 total = all.length;
        if (offset >= total) return results; // empty

        uint256 end = offset + limit;
        if (end > total) end = total;
        uint256 count = end - offset;

        results = new IncidentRecord[](count);
        for (uint256 i; i < count; ) {
            results[i] = all[offset + i];
            unchecked {
                ++i;
            }
        }
    }

    /**
     * @notice Return a paginated slice of rotation history.
     */
    function getRotationHistory(
        bytes32 secretId,
        uint256 offset,
        uint256 limit
    ) external view returns (RotationRecord[] memory results) {
        RotationRecord[] storage all = _rotationHistory[secretId];
        uint256 total = all.length;
        if (offset >= total) return results;

        uint256 end = offset + limit;
        if (end > total) end = total;
        uint256 count = end - offset;

        results = new RotationRecord[](count);
        for (uint256 i; i < count; ) {
            results[i] = all[offset + i];
            unchecked {
                ++i;
            }
        }
    }

    /// @notice Get a single incident record by index.
    function getIncident(
        bytes32 secretId,
        uint256 index
    ) external view returns (IncidentRecord memory) {
        if (index >= _incidentHistory[secretId].length) revert OutOfBounds();
        return _incidentHistory[secretId][index];
    }

    /// @notice Get a single rotation record by index.
    function getRotation(
        bytes32 secretId,
        uint256 index
    ) external view returns (RotationRecord memory) {
        if (index >= _rotationHistory[secretId].length) revert OutOfBounds();
        return _rotationHistory[secretId][index];
    }

    /// @notice Total number of incidents for a secretId.
    function getIncidentCount(
        bytes32 secretId
    ) external view returns (uint256) {
        return _incidentHistory[secretId].length;
    }

    /// @notice Total number of rotations for a secretId.
    function getRotationCount(
        bytes32 secretId
    ) external view returns (uint256) {
        return _rotationHistory[secretId].length;
    }

    /// @notice Check if the latest incident for a secretId has been rotated.
    function isLatestIncidentRotated(
        bytes32 secretId
    ) external view returns (bool) {
        uint256 len = _incidentHistory[secretId].length;
        if (len == 0) return false;
        return _incidentHistory[secretId][len - 1].rotated;
    }
}
