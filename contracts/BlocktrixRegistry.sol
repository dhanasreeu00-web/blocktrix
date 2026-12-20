// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title Blocktrix Registry
/// @notice Immutable on-chain record of file fingerprints and lifecycle events
///         (Tamper Timeline). Deploy on Ganache via Remix + MetaMask.
contract BlocktrixRegistry {
    enum EventType { UPLOAD, SHARE, REVOKE, DOWNLOAD, VERIFY, OPEN }

    struct FileRecord {
        address owner;
        bytes32 sha256Hash;   // SHA-256 of the encrypted file
        string cid;           // IPFS CID / storage reference
        uint256 timestamp;
        bool exists;
    }

    struct TimelineEntry {
        EventType eventType;
        address actor;
        uint256 timestamp;
        string note;
    }

    mapping(uint256 => FileRecord) public files;
    mapping(uint256 => TimelineEntry[]) private timelines;
    mapping(uint256 => mapping(address => bool)) public hasAccess;

    event Logged(uint256 indexed fileId, EventType eventType, address indexed actor, uint256 timestamp);

    modifier onlyOwner(uint256 fileId) {
        require(files[fileId].owner == msg.sender, "Not file owner");
        _;
    }

    function registerFile(uint256 fileId, bytes32 sha256Hash, string calldata cid) external {
        require(!files[fileId].exists, "Already registered");
        files[fileId] = FileRecord(msg.sender, sha256Hash, cid, block.timestamp, true);
        hasAccess[fileId][msg.sender] = true;
        _log(fileId, EventType.UPLOAD, "uploaded");
    }

    function shareFile(uint256 fileId, address receiver) external onlyOwner(fileId) {
        hasAccess[fileId][receiver] = true;
        _log(fileId, EventType.SHARE, "shared");
    }

    /// Emergency Access Revocation
    function revokeAccess(uint256 fileId, address receiver) external onlyOwner(fileId) {
        hasAccess[fileId][receiver] = false;
        _log(fileId, EventType.REVOKE, "revoked");
    }

    /// Returns true if the supplied hash matches the immutable record; logs the result.
    function verifyFile(uint256 fileId, bytes32 currentHash) external returns (bool ok) {
        require(files[fileId].exists, "Unknown file");
        ok = files[fileId].sha256Hash == currentHash;
        _log(fileId, EventType.VERIFY, ok ? "VERIFIED" : "TAMPERED");
    }

    function logEvent(uint256 fileId, EventType t, string calldata note) external {
        require(hasAccess[fileId][msg.sender], "No access");
        _log(fileId, t, note);
    }

    function getTimeline(uint256 fileId) external view returns (TimelineEntry[] memory) {
        return timelines[fileId];
    }

    function _log(uint256 fileId, EventType t, string memory note) internal {
        timelines[fileId].push(TimelineEntry(t, msg.sender, block.timestamp, note));
        emit Logged(fileId, t, msg.sender, block.timestamp);
    }
}
