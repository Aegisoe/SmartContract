// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/AegisoeRegistry.sol";

contract AegisoeRegistryTest is Test {
    AegisoeRegistry public registry;

    address public owner = address(this);
    address public operator = makeAddr("operator");
    address public stranger = makeAddr("stranger");

    // Test fixtures
    bytes32 public secretId = keccak256("OPENAI_API_KEY");
    bytes32 public incidentCommit = keccak256("incident-001");
    bytes32 public oldCommitment = keccak256("old-key-salt");
    bytes32 public newCommitment = keccak256("new-key-salt");
    bytes32 public repoName = bytes32("payment-api");

    AegisoeRegistry.RiskLevel public CRITICAL =
        AegisoeRegistry.RiskLevel.CRITICAL;
    AegisoeRegistry.RiskLevel public HIGH = AegisoeRegistry.RiskLevel.HIGH;
    AegisoeRegistry.RiskLevel public MEDIUM = AegisoeRegistry.RiskLevel.MEDIUM;
    AegisoeRegistry.RiskLevel public NONE = AegisoeRegistry.RiskLevel.NONE;

    // Re-declare events for vm.expectEmit
    event IncidentRecorded(
        bytes32 indexed secretId,
        address indexed operator,
        bytes32 incidentCommitment,
        AegisoeRegistry.RiskLevel riskLevel,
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

    function setUp() public {
        registry = new AegisoeRegistry();
        registry.authorizeOperator(operator);
    }

    // ── Deployment ─────────────────────────────────────────

    function test_OwnerIsDeployer() public view {
        assertEq(registry.owner(), owner);
    }

    function test_PendingOwnerIsZeroInitially() public view {
        assertEq(registry.pendingOwner(), address(0));
    }

    // ── Ownership: Two-Step ────────────────────────────────

    function test_TransferOwnership_TwoStep() public {
        address newOwner = makeAddr("newOwner");

        vm.expectEmit(true, true, false, true);
        emit OwnershipTransferStarted(owner, newOwner);
        registry.transferOwnership(newOwner);

        assertEq(registry.pendingOwner(), newOwner);
        assertEq(registry.owner(), owner); // not transferred yet

        vm.prank(newOwner);
        vm.expectEmit(true, true, false, true);
        emit OwnershipTransferred(owner, newOwner);
        registry.acceptOwnership();

        assertEq(registry.owner(), newOwner);
        assertEq(registry.pendingOwner(), address(0));
    }

    function test_TransferOwnership_RevertZeroAddress() public {
        vm.expectRevert(AegisoeRegistry.ZeroAddress.selector);
        registry.transferOwnership(address(0));
    }

    function test_AcceptOwnership_RevertNotPending() public {
        registry.transferOwnership(makeAddr("pending"));
        vm.prank(stranger);
        vm.expectRevert(AegisoeRegistry.NotPendingOwner.selector);
        registry.acceptOwnership();
    }

    // ── Access Control ─────────────────────────────────────

    function test_AuthorizeOperator() public view {
        assertTrue(registry.authorizedOperators(operator));
    }

    function test_AuthorizeOperator_EmitsEvent() public {
        address newOp = makeAddr("newOp");
        vm.expectEmit(true, false, false, false);
        emit OperatorAuthorized(newOp);
        registry.authorizeOperator(newOp);
    }

    function test_AuthorizeOperator_RevertZeroAddress() public {
        vm.expectRevert(AegisoeRegistry.ZeroAddress.selector);
        registry.authorizeOperator(address(0));
    }

    function test_RevokeOperator() public {
        registry.revokeOperator(operator);
        assertFalse(registry.authorizedOperators(operator));
    }

    function test_RevokeOperator_RevertZeroAddress() public {
        vm.expectRevert(AegisoeRegistry.ZeroAddress.selector);
        registry.revokeOperator(address(0));
    }

    function test_RevertNonOwnerAuthorize() public {
        vm.prank(stranger);
        vm.expectRevert(AegisoeRegistry.NotOwner.selector);
        registry.authorizeOperator(stranger);
    }

    function test_RevertUnauthorizedRecordIncident() public {
        vm.prank(stranger);
        vm.expectRevert(AegisoeRegistry.NotAuthorizedOperator.selector);
        registry.recordIncident(secretId, incidentCommit, CRITICAL, repoName);
    }

    function test_RevertUnauthorizedRecordRotation() public {
        vm.prank(stranger);
        vm.expectRevert(AegisoeRegistry.NotAuthorizedOperator.selector);
        registry.recordRotation(secretId, oldCommitment, newCommitment);
    }

    // ── recordIncident ─────────────────────────────────────

    function test_RecordIncident_EmitsEvent() public {
        vm.prank(operator);
        vm.expectEmit(true, true, false, true);
        emit IncidentRecorded(
            secretId,
            operator,
            incidentCommit,
            CRITICAL,
            repoName,
            uint48(block.timestamp)
        );
        registry.recordIncident(secretId, incidentCommit, CRITICAL, repoName);
    }

    function test_RecordIncident_StoresCorrectData() public {
        vm.prank(operator);
        registry.recordIncident(secretId, incidentCommit, CRITICAL, repoName);

        AegisoeRegistry.IncidentRecord[] memory history = registry
            .getIncidentHistory(secretId, 0, 10);
        assertEq(history.length, 1);
        assertEq(history[0].operator, operator);
        assertEq(history[0].incidentCommitment, incidentCommit);
        assertEq(uint8(history[0].riskLevel), uint8(CRITICAL));
        assertEq(history[0].repoName, repoName);
        assertEq(history[0].timestamp, uint48(block.timestamp));
        assertFalse(history[0].rotated);
    }

    function test_RecordIncident_RevertNoneRiskLevel() public {
        vm.prank(operator);
        vm.expectRevert(AegisoeRegistry.InvalidRiskLevel.selector);
        registry.recordIncident(secretId, incidentCommit, NONE, repoName);
    }

    function test_RecordIncident_AllRiskLevels() public {
        vm.startPrank(operator);
        registry.recordIncident(secretId, keccak256("a"), MEDIUM, repoName);
        registry.recordIncident(secretId, keccak256("b"), HIGH, repoName);
        registry.recordIncident(secretId, keccak256("c"), CRITICAL, repoName);
        vm.stopPrank();

        assertEq(registry.getIncidentCount(secretId), 3);
    }

    // ── recordRotation ─────────────────────────────────────

    function test_RecordRotation_EmitsEvent() public {
        vm.startPrank(operator);
        registry.recordIncident(secretId, incidentCommit, CRITICAL, repoName);
        vm.expectEmit(true, true, false, true);
        emit SecretRotated(
            secretId,
            operator,
            oldCommitment,
            newCommitment,
            uint48(block.timestamp)
        );
        registry.recordRotation(secretId, oldCommitment, newCommitment);
        vm.stopPrank();
    }

    function test_RecordRotation_MarksLastIncidentRotated() public {
        vm.startPrank(operator);
        registry.recordIncident(secretId, incidentCommit, CRITICAL, repoName);
        registry.recordRotation(secretId, oldCommitment, newCommitment);
        vm.stopPrank();

        AegisoeRegistry.IncidentRecord[] memory history = registry
            .getIncidentHistory(secretId, 0, 10);
        assertTrue(history[0].rotated);
        assertTrue(registry.isLatestIncidentRotated(secretId));
    }

    function test_RecordRotation_RevertSameCommitments() public {
        vm.prank(operator);
        vm.expectRevert(AegisoeRegistry.CommitmentsMustDiffer.selector);
        registry.recordRotation(secretId, oldCommitment, oldCommitment);
    }

    function test_RecordRotation_WithoutPriorIncident() public {
        // Should still work — len == 0 branch
        vm.prank(operator);
        registry.recordRotation(secretId, oldCommitment, newCommitment);
        assertEq(registry.getRotationCount(secretId), 1);
    }

    // ── Pagination ─────────────────────────────────────────

    function test_Pagination_IncidentHistory() public {
        vm.startPrank(operator);
        for (uint256 i; i < 5; i++) {
            registry.recordIncident(
                secretId,
                keccak256(abi.encode(i)),
                CRITICAL,
                repoName
            );
        }
        vm.stopPrank();

        // Page 1: offset=0, limit=3 → 3 results
        AegisoeRegistry.IncidentRecord[] memory page1 = registry
            .getIncidentHistory(secretId, 0, 3);
        assertEq(page1.length, 3);

        // Page 2: offset=3, limit=3 → 2 results (only 5 total)
        AegisoeRegistry.IncidentRecord[] memory page2 = registry
            .getIncidentHistory(secretId, 3, 3);
        assertEq(page2.length, 2);

        // Beyond end: offset=5 → 0 results
        AegisoeRegistry.IncidentRecord[] memory page3 = registry
            .getIncidentHistory(secretId, 5, 3);
        assertEq(page3.length, 0);
    }

    function test_Pagination_RotationHistory() public {
        vm.startPrank(operator);
        bytes32 prev = oldCommitment;
        for (uint256 i; i < 4; i++) {
            bytes32 next = keccak256(abi.encode(i));
            registry.recordRotation(secretId, prev, next);
            prev = next;
        }
        vm.stopPrank();

        AegisoeRegistry.RotationRecord[] memory page = registry
            .getRotationHistory(secretId, 0, 2);
        assertEq(page.length, 2);
    }

    // ── Point Getters ──────────────────────────────────────

    function test_GetIncident_ByIndex() public {
        vm.prank(operator);
        registry.recordIncident(secretId, incidentCommit, CRITICAL, repoName);

        AegisoeRegistry.IncidentRecord memory rec = registry.getIncident(
            secretId,
            0
        );
        assertEq(rec.incidentCommitment, incidentCommit);
    }

    function test_GetIncident_OutOfBounds() public {
        vm.expectRevert(AegisoeRegistry.OutOfBounds.selector);
        registry.getIncident(secretId, 0);
    }

    function test_GetRotation_OutOfBounds() public {
        vm.expectRevert(AegisoeRegistry.OutOfBounds.selector);
        registry.getRotation(secretId, 0);
    }

    // ── isLatestIncidentRotated ────────────────────────────

    function test_IsLatestRotated_FalseWhenNoIncidents() public view {
        assertFalse(registry.isLatestIncidentRotated(secretId));
    }

    function test_IsLatestRotated_FalseBeforeRotation() public {
        vm.prank(operator);
        registry.recordIncident(secretId, incidentCommit, CRITICAL, repoName);
        assertFalse(registry.isLatestIncidentRotated(secretId));
    }

    // ── Full Flow ──────────────────────────────────────────

    function test_FullFlow() public {
        vm.startPrank(operator);
        // Step 9: CRE records incident
        registry.recordIncident(secretId, incidentCommit, CRITICAL, repoName);
        // Step 10: CRE records rotation
        registry.recordRotation(secretId, oldCommitment, newCommitment);
        vm.stopPrank();

        assertEq(registry.getIncidentCount(secretId), 1);
        assertEq(registry.getRotationCount(secretId), 1);
        assertTrue(registry.isLatestIncidentRotated(secretId));

        AegisoeRegistry.IncidentRecord memory inc = registry.getIncident(
            secretId,
            0
        );
        assertEq(uint8(inc.riskLevel), uint8(CRITICAL));
        assertTrue(inc.rotated);

        AegisoeRegistry.RotationRecord memory rot = registry.getRotation(
            secretId,
            0
        );
        assertEq(rot.oldCommitment, oldCommitment);
        assertEq(rot.newCommitment, newCommitment);
    }

    // ── Fuzz Tests ─────────────────────────────────────────

    function testFuzz_RecordIncident(
        bytes32 _secretId,
        bytes32 _commitment,
        bytes32 _repo
    ) public {
        vm.prank(operator);
        registry.recordIncident(_secretId, _commitment, CRITICAL, _repo);
        assertEq(registry.getIncidentCount(_secretId), 1);
    }

    function testFuzz_RecordRotation(
        bytes32 _secretId,
        bytes32 _old,
        bytes32 _new
    ) public {
        vm.assume(_old != _new);
        vm.prank(operator);
        registry.recordRotation(_secretId, _old, _new);
        assertEq(registry.getRotationCount(_secretId), 1);
    }
}
