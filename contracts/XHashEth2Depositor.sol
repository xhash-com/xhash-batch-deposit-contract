// SPDX-License-Identifier: MIT

pragma solidity ^0.8.0;

import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
import "../contracts/interfaces/IDepositContract.sol";

contract XHashEth2Depositor is ReentrancyGuard {

    /**
     * @dev Eth2 Deposit Contract address.
     */
    IDepositContract public depositContract;

    /**
     * @dev params length
     */
    uint256 public constant pubkeyLength = 48;
    uint256 public constant credentialsLength = 32;
    uint256 public constant signatureLength = 96;

    /**
     * @dev min value of one node.
     */
    uint256 public constant nodesMinValue = 32 ether;

    /**
     * @dev Setting Eth2 Smart Contract address during construction.
     */
    constructor(bool mainnet, address depositContract_) {
        if (mainnet) {
            depositContract = IDepositContract(0x00000000219ab540356cBB839Cbe05303d7705Fa);
        } else {
            depositContract = IDepositContract(depositContract_);
        }
    }

    /**
     * @dev This contract will not accept direct ETH transactions.
     */
    receive() external payable {
        revert("XHashEth2Depositor: do not send ETH directly here");
    }

    /**
     * @dev Function that allows to deposit up to 100 nodes at once.
     *
     * - pubkeys                - Array of BLS12-381 public keys.
     * - withdrawal_credentials - Array of commitments to a public keys for withdrawals.
     * - signatures             - Array of BLS12-381 signatures.
     * - deposit_data_roots     - Array of the SHA-256 hashes of the SSZ-encoded DepositData objects.
     * - values                 - Array of ETH amounts (in wei) for each deposit, each must be >= 32 ETH.
     */
    function deposit(
        bytes[] calldata pubkeys,
        bytes[] calldata withdrawal_credentials,
        bytes[] calldata signatures,
        bytes32[] calldata deposit_data_roots,
        uint256[] calldata values
    ) external payable nonReentrant {

        uint256 nodesAmount = pubkeys.length;

        require(nodesAmount > 0 && nodesAmount <= 100, "XHashEth2Depositor: you can deposit only 1 to 100 nodes per transaction");
        require(
            withdrawal_credentials.length == nodesAmount &&
            signatures.length == nodesAmount &&
            deposit_data_roots.length == nodesAmount &&
            values.length == nodesAmount,
            "XHashEth2Depositor: parameter length mismatch"
        );

        uint256 totalValue = 0;
        for (uint256 i = 0; i < nodesAmount; ++i) {
            require(pubkeys[i].length == pubkeyLength, "XHashEth2Depositor: wrong pubkey");
            require(withdrawal_credentials[i].length == credentialsLength, "XHashEth2Depositor: wrong withdrawal credentials");
            require(signatures[i].length == signatureLength, "XHashEth2Depositor: wrong signatures");
            require(values[i] >= nodesMinValue, "XHashEth2Depositor: deposit must be at least 32 ETH");

            totalValue += values[i];
        }

        require(msg.value == totalValue, "XHashEth2Depositor: incorrect ETH amount");

        for (uint256 i = 0; i < nodesAmount; ++i) {
            depositContract.deposit{value: values[i]}(
                pubkeys[i],
                withdrawal_credentials[i],
                signatures[i],
                deposit_data_roots[i]
            );
        }

        emit DepositEvent(msg.sender, nodesAmount, totalValue);
    }

    event DepositEvent(address from, uint256 nodesAmount, uint256 totalValue);
}