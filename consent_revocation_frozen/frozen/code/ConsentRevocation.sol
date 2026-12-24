// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// ConsentRevocation: versioned consent, receipt-based release auditing, batched audit commitments.
// Research prototype. Patient identity = msg.sender (no wallet-signature relay, no access control on views).
contract ConsentRevocation {
    address public admin;
    uint256 public leaseBlocks;              // maximum age of a verification receipt, in blocks
    uint256 public violations;
    mapping(address => bool) public isEnforcementPoint;

    struct Hist { uint64[] blocks; bool[] active; }   // version k = index k-1
    mapping(address => Hist) private hist;

    struct Batch { bytes32 root; uint64 atBlock; uint32 count; address ep; }
    Batch[] public batches;
    mapping(bytes32 => bool) public challenged;

    event ConsentChanged(address indexed patient, uint64 version, bool active);
    event ReleaseLogged(address indexed ep, address indexed patient, uint64 receiptBlock, uint64 claimedVersion, uint8 code);
    event Violation(address indexed ep, address indexed patient, uint8 code);
    event BatchCommitted(address indexed ep, uint256 indexed batchId, bytes32 root, uint32 count);

    constructor(uint256 _leaseBlocks) { admin = msg.sender; leaseBlocks = _leaseBlocks; }

    function registerEP(address ep) external { require(msg.sender == admin, "admin only"); isEnforcementPoint[ep] = true; }

    // ---- consent lifecycle ----
    function grantConsent() external {
        Hist storage h = hist[msg.sender];
        require(h.active.length == 0 || !h.active[h.active.length - 1], "already active");
        h.blocks.push(uint64(block.number)); h.active.push(true);
        emit ConsentChanged(msg.sender, uint64(h.blocks.length), true);
    }
    function revokeConsent() external {
        Hist storage h = hist[msg.sender];
        require(h.active.length > 0 && h.active[h.active.length - 1], "not active");
        h.blocks.push(uint64(block.number)); h.active.push(false);
        emit ConsentChanged(msg.sender, uint64(h.blocks.length), false);
    }
    function currentVersion(address p) external view returns (uint64) { return uint64(hist[p].blocks.length); }

    // consent version and state as of block blk (0,false if no consent existed yet)
    function stateAt(address p, uint64 blk) public view returns (uint64 version, bool active) {
        Hist storage h = hist[p];
        uint256 n = h.blocks.length;
        if (n == 0 || h.blocks[0] > blk) return (0, false);
        uint256 lo = 0; uint256 hi = n;                      // last index with blocks[idx] <= blk
        while (hi - lo > 1) { uint256 mid = (lo + hi) / 2; if (h.blocks[mid] <= blk) lo = mid; else hi = mid; }
        return (uint64(lo + 1), h.active[lo]);
    }

    // ---- audit rule: 0 ok, 1 receipt older than lease, 2 claimed version differs from chain, 3 receipt shows revoked, 4 receipt from the future
    function checkEntry(address patient, uint64 receiptBlock, uint64 claimedVersion, uint64 releaseBlock) public view returns (uint8) {
        if (releaseBlock < receiptBlock) return 4;
        if (releaseBlock - receiptBlock > leaseBlocks) return 1;
        (uint64 v, bool a) = stateAt(patient, receiptBlock);
        if (v != claimedVersion) return 2;
        if (!a) return 3;
        return 0;
    }

    // per-release on-chain logging with immediate check
    function logRelease(address patient, uint64 receiptBlock, uint64 claimedVersion) external returns (uint8 code) {
        require(isEnforcementPoint[msg.sender], "not an enforcement point");
        code = checkEntry(patient, receiptBlock, claimedVersion, uint64(block.number));
        emit ReleaseLogged(msg.sender, patient, receiptBlock, claimedVersion, code);
        if (code != 0) { violations++; emit Violation(msg.sender, patient, code); }
    }

    // signed per-release logging: the EP signs the receipt, anyone may relay it. A registered EP cannot be framed
    // (a changed field breaks the signature), a nonce cannot be reused, and the claimed release block must be recent.
    // The signature does not stop an EP from signing a false receipt time of its own.
    uint256 public maxLagBlocks = 3;
    mapping(address => mapping(uint256 => bool)) public usedNonce;

    function receiptDigest(address ep, address patient, uint64 receiptBlock, uint64 claimedVersion,
                           uint64 releaseBlock, uint256 nonce) public view returns (bytes32) {
        bytes32 h = keccak256(abi.encode(address(this), block.chainid, ep, patient, receiptBlock, claimedVersion, releaseBlock, nonce));
        return keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", h));
    }
    function logSigned(address ep, address patient, uint64 receiptBlock, uint64 claimedVersion,
                       uint64 releaseBlock, uint256 nonce, bytes calldata sig) external returns (uint8 code) {
        require(isEnforcementPoint[ep], "not an enforcement point");
        require(sig.length == 65, "bad signature length");
        bytes32 r = bytes32(sig[0:32]); bytes32 s = bytes32(sig[32:64]); uint8 v = uint8(sig[64]);
        require(ecrecover(receiptDigest(ep, patient, receiptBlock, claimedVersion, releaseBlock, nonce), v, r, s) == ep, "bad signature");
        require(!usedNonce[ep][nonce], "nonce used");
        require(releaseBlock <= block.number && block.number - releaseBlock <= maxLagBlocks, "release time not fresh");
        usedNonce[ep][nonce] = true;
        code = checkEntry(patient, receiptBlock, claimedVersion, releaseBlock);
        emit ReleaseLogged(ep, patient, receiptBlock, claimedVersion, code);
        if (code != 0) { violations++; emit Violation(ep, patient, code); }
    }

    // batched alternative: commit a Merkle root of release entries, challenge single entries with a proof
    function commitBatch(bytes32 root, uint32 count) external {
        require(isEnforcementPoint[msg.sender], "not an enforcement point");
        batches.push(Batch(root, uint64(block.number), count, msg.sender));
        emit BatchCommitted(msg.sender, batches.length - 1, root, count);
    }
    function leafOf(address patient, uint64 receiptBlock, uint64 claimedVersion, uint64 releaseBlock) public pure returns (bytes32) {
        return keccak256(abi.encode(patient, receiptBlock, claimedVersion, releaseBlock));
    }
    function challenge(uint256 batchId, address patient, uint64 receiptBlock, uint64 claimedVersion,
                       uint64 releaseBlock, bytes32[] calldata proof) external returns (uint8 code) {
        Batch memory b = batches[batchId];
        bytes32 leaf = leafOf(patient, receiptBlock, claimedVersion, releaseBlock);
        require(!challenged[leaf], "already challenged");
        bytes32 h = leaf;
        for (uint256 i = 0; i < proof.length; i++) {
            h = h < proof[i] ? keccak256(abi.encodePacked(h, proof[i])) : keccak256(abi.encodePacked(proof[i], h));
        }
        require(h == b.root, "bad proof");
        require(releaseBlock <= b.atBlock, "entry after commit");
        challenged[leaf] = true;
        code = checkEntry(patient, receiptBlock, claimedVersion, releaseBlock);
        if (code != 0) { violations++; emit Violation(b.ep, patient, code); }
    }
}
