// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title PennyvitreSeals
/// @notice A public, free timestamp for Pennyvitre vault seals.
///         A seal is an SLH-DSA signature over the Merkle root of every entry in a vault. Anchoring writes three
///         numbers on chain: that root, the SHA-256 of the signer's public key and the entry count. No statement,
///         amount or line ever touches the chain, and none can be recovered from these hashes.
///         The first anchor of a (root, key, entries) triple wins; later attempts are refused. Anyone can anchor.
///         No owner, no fee, no upgrade, and the contract cannot receive or hold funds. Unaudited.
contract PennyvitreSeals {
    struct Anchor {
        bytes32 root;    // Merkle root of every entry, as in the seal file
        bytes32 key;     // SHA-256 of the 32-byte SLH-DSA public key that signed the seal
        address by;      // who sent the transaction
        uint64 time;     // block timestamp
        uint32 entries;  // number of entries under the root
    }

    Anchor[] private list;
    mapping(bytes32 => uint256) private indexPlusOne;   // id => position in list, plus one

    event Anchored(uint256 indexed index, bytes32 indexed root, bytes32 indexed key, address by, uint32 entries, uint64 time);

    error ZeroRoot();
    error ZeroKey();
    error NoEntries();
    error AlreadyAnchored(uint256 index, uint64 time);
    error OutOfRange();

    /// @notice The id of a seal: one per (root, key, entries).
    function idOf(bytes32 root, bytes32 key, uint32 entries) public pure returns (bytes32) {
        return keccak256(abi.encode(root, key, entries));
    }

    /// @notice Timestamp a seal. Free apart from gas.
    function anchor(bytes32 root, bytes32 key, uint32 entries) external returns (uint256 index) {
        if (root == bytes32(0)) revert ZeroRoot();
        if (key == bytes32(0)) revert ZeroKey();
        if (entries == 0) revert NoEntries();
        bytes32 id = idOf(root, key, entries);
        uint256 seen = indexPlusOne[id];
        if (seen != 0) revert AlreadyAnchored(seen - 1, list[seen - 1].time);
        uint64 t = uint64(block.timestamp);
        index = list.length;
        list.push(Anchor(root, key, msg.sender, t, entries));
        indexPlusOne[id] = index + 1;
        emit Anchored(index, root, key, msg.sender, entries, t);
    }

    /// @notice Look a seal up. found is false when it was never anchored.
    function find(bytes32 root, bytes32 key, uint32 entries) external view returns (bool found, uint256 index, address by, uint64 time) {
        uint256 seen = indexPlusOne[idOf(root, key, entries)];
        if (seen == 0) return (false, 0, address(0), 0);
        Anchor storage a = list[seen - 1];
        return (true, seen - 1, a.by, a.time);
    }

    /// @notice How many seals have been anchored.
    function count() external view returns (uint256) {
        return list.length;
    }

    /// @notice One anchor by position, oldest first.
    function at(uint256 index) external view returns (Anchor memory) {
        if (index >= list.length) revert OutOfRange();
        return list[index];
    }
}
