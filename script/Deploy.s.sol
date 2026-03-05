// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Script.sol";
import "../src/AegisoeRegistry.sol";

contract DeployAegisoe is Script {
    function run() external {
        uint256 deployerPrivateKey = vm.envUint("PRIVATE_KEY");
        address creOperator = vm.envAddress("CRE_OPERATOR_ADDRESS");

        vm.startBroadcast(deployerPrivateKey);

        // Deploy contract
        AegisoeRegistry registry = new AegisoeRegistry();
        console.log("=== AegisoeRegistry Deployed ===");
        console.log("Address :", address(registry));
        console.log("Owner   :", registry.owner());

        // Authorize CRE operator wallet
        registry.authorizeOperator(creOperator);
        console.log("Operator:", creOperator, "-> AUTHORIZED");

        vm.stopBroadcast();

        console.log("\n=== NEXT STEPS ===");
        console.log("1. Set CONTRACT_ADDRESS in .env:");
        console.log("   CONTRACT_ADDRESS=", address(registry));
        console.log(
            "2. Send contract address to Dev 2 (CRE workflow Steps 9-10)"
        );
        console.log("3. Verify on Etherscan (if --verify flag was not used):");
        console.log(
            "   forge verify-contract",
            address(registry),
            "src/AegisoeRegistry.sol:AegisoeRegistry --chain sepolia"
        );
    }
}
