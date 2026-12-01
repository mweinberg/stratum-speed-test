#!/usr/bin/env python3
"""
Solo Mining Pool Verification Tool

Connects to a stratum pool as a worker and verifies that the block template
contains your Bitcoin address in the coinbase transaction. This helps ensure
the pool is actually solo mining (paying you directly) rather than pool mining.

Features:
  • Verifies your address appears in coinbase outputs
  • Shows block height and pool signature from coinbase script
  • Displays all coinbase outputs with full Bitcoin addresses
  • Shows payout percentages for each output (miner vs pool fee)
  • Decodes OP_RETURN witness commitments
  • Tests all 5 Bitcoin address types for compatibility
  • Validates extranonce1 (existence, size, uniqueness)
  • Analyzes pool architecture (detects proxying indicators)
  • Automatic retry logic for slow-responding pools
  • Connection timing metrics

Supported Address Types:
  • P2PKH (Legacy):     1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
  • P2SH (Script Hash): 3EExK1K1TF3v7zsFtQHt14XqexCwgmXM1y
  • P2WPKH (SegWit):    bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh
  • P2WSH (SegWit):     bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3
  • P2TR (Taproot):     bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr

Supported Pool Formats:
  • Standard (CKPool, AtlasPool, most pools)
  • SoloHash (sequence marker early in coinb2)
  • Custom formats with automatic detection

Usage:
    # Test pool connectivity (uses random address)
    python3 verify_pool.py <pool_host> <pool_port>
    
    # Verify a specific address
    python3 verify_pool.py <pool_host> <pool_port> <your_btc_address>
    
    # Test all address types (-a flag)
    python3 verify_pool.py <pool_host> <pool_port> -a
    
    # Analyze pool architecture (detect proxying)
    python3 verify_pool.py <pool_host> <pool_port> --analyze
    
    # Bitcoin testnet4 pool (tb1.../m.../n.../2... addresses)
    python3 verify_pool.py <pool_host> <pool_port> <tb1_address> --testnet4

Examples:
    python3 verify_pool.py solo.atlaspool.io 3333
    python3 verify_pool.py solo.atlaspool.io 3333 bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh
    python3 verify_pool.py solo.ckpool.org 3333 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
    python3 verify_pool.py solo.ckpool.org 3333 -a
    python3 verify_pool.py solo-ca.solohash.co.uk 3333 --analyze
    python3 verify_pool.py <testnet4_pool> 3333 tb1qdxclx2qxdh0g67j27v6y6ls0xm9cl2w2xktjq2 --testnet4

What You'll See:
    • Block height being mined
    • Pool signature (e.g., "ckpool", "/solo.ckpool.org/")
    • All coinbase outputs with amounts, types, hashes, and full addresses
    • Payout breakdown showing percentage split (e.g., 98% miner, 2% pool fee)
    • OP_RETURN witness commitment (SegWit metadata, 0 BTC)
    • Connection timing metrics (with --analyze)
    • Architecture analysis (with --analyze)
    • Verification result: ✅ Found, ⚠️ Unknown, or ❌ Not Found

Version: 1.4

Changelog:
  1.4 - Added Bitcoin testnet4 support via the --testnet4 flag (tb1q/tb1p,
        m/n and 2 addresses). Testnet3 and signet share the same address
        encoding, so those address formats work too. Address decoding is now a
        single shared helper used by both verification and the payout
        breakdown.
        Also included in this version: pools that send an empty extranonce1
        (e.g. PowerPool) no longer abort at step 1.5; pool-signature extraction
        reconstructs the full coinbase so it works when a pool splits the
        script across coinb1/coinb2; the BCH payout breakdown labels the
        miner's own output "(you)".
  1.3 - Added Bitcoin Cash (BCH) support via the --bch flag (CashAddr
        encode/decode, BCH coinbase inspection, P2PKH/P2SH only - no
        SegWit/Taproot). Known scam pools (zsolo.bid, luckymonster.pro,
        millpools.cc) are no longer hard-blocked: the test now runs and the
        scam mechanics are shown, with a clear disclaimer before and after.
  1.2 - Pool architecture analysis, extranonce1 uniqueness testing.
"""

import socket
import json
import sys
import time
import binascii
import argparse
import statistics
from typing import Optional, Tuple, Dict, List


def connect_and_subscribe(host: str, port: int, timeout: int = 10) -> Tuple[Optional[socket.socket], Optional[dict]]:
    """
    Connect to stratum server and send mining.subscribe.
    Returns (socket, response) or (None, None) on failure.
    """
    try:
        # Use getaddrinfo to support both IPv4 and IPv6
        addrinfo = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
        if not addrinfo:
            return None, None
        af, socktype, proto, canonname, sockaddr = addrinfo[0]
        sock = socket.socket(af, socktype, proto)
        sock.settimeout(timeout)
        sock.connect(sockaddr)
        
        # Send mining.subscribe
        subscribe_msg = json.dumps({
            "id": 1,
            "method": "mining.subscribe",
            "params": ["verify_pool/1.0"]
        }) + "\n"
        
        sock.sendall(subscribe_msg.encode('utf-8'))
        
        # Wait a moment for response to arrive
        time.sleep(0.2)
        
        # Receive response - may need multiple reads
        response_parts = []
        sock.settimeout(3)
        
        try:
            for _ in range(2):
                chunk = sock.recv(4096).decode('utf-8')
                if chunk:
                    response_parts.append(chunk)
                    if '\n' in chunk and '"id":1' in chunk:
                        break
                time.sleep(0.1)
        except socket.timeout:
            pass
        
        response = ''.join(response_parts).strip()
        
        if not response:
            return None, None
        
        # Parse response (may contain multiple lines)
        for line in response.split('\n'):
            if line.strip():
                try:
                    data = json.loads(line)
                    if data.get('id') == 1:
                        return sock, data
                except json.JSONDecodeError:
                    continue
        
        return sock, None
        
    except Exception:
        return None, None


def authorize_worker(sock: socket.socket, username: str, password: str = "x") -> Tuple[bool, Optional[dict], Optional[float]]:
    """
    Send mining.authorize with username (typically your BTC address).
    Returns (authorized, mining_notify_params, difficulty) - notify and difficulty may be None.
    """
    try:
        # Ensure socket has a reasonable timeout
        sock.settimeout(10)
        
        authorize_msg = json.dumps({
            "id": 2,
            "method": "mining.authorize",
            "params": [username, password]
        }) + "\n"
        
        sock.sendall(authorize_msg.encode('utf-8'))
        
        # Receive response - may need multiple reads for slow connections
        # Wait a bit for the response to arrive
        time.sleep(0.3)
        
        response_parts = []
        sock.settimeout(2)  # Shorter timeout for subsequent reads
        
        try:
            # Try to read multiple times to get complete response
            for _ in range(3):
                chunk = sock.recv(8192).decode('utf-8')
                if chunk:
                    response_parts.append(chunk)
                    # If we got a complete response, break
                    if '\n' in chunk and '"id":2' in chunk:
                        break
                time.sleep(0.1)
        except socket.timeout:
            pass  # Normal - no more data
        
        response = ''.join(response_parts).strip()
        
        if not response:
            return False, None, None
        
        authorized = False
        notify_params = None
        difficulty = None
        auth_error = None
        
        for line in response.split('\n'):
            if line.strip():
                try:
                    data = json.loads(line)
                    
                    # Check authorization response
                    if data.get('id') == 2:
                        authorized = data.get('result', False)
                        # Capture any error the pool reports so the caller/user
                        # can see *why* authorization failed (e.g. a BCH pool
                        # rejecting a BTC address).
                        if not authorized and data.get('error'):
                            auth_error = data.get('error')
                    
                    # Check for mining.notify
                    if data.get('method') == 'mining.notify':
                        notify_params = data.get('params')
                    
                    # Check for mining.set_difficulty
                    if data.get('method') == 'mining.set_difficulty':
                        diff = data.get('params', [None])[0]
                        if diff is not None:
                            difficulty = float(diff)
                except json.JSONDecodeError:
                    continue
        
        # Surface the pool's rejection reason (does not change return signature).
        if not authorized and auth_error:
            try:
                msg = auth_error[1] if isinstance(auth_error, list) and len(auth_error) > 1 else auth_error
                print(f"    Pool rejected authorization: {msg}")
            except Exception:
                print(f"    Pool rejected authorization: {auth_error}")
        
        return authorized, notify_params, difficulty
        
    except Exception as e:
        return False, None, None


def wait_for_mining_notify(sock: socket.socket, timeout: int = 15, retry_count: int = 0) -> Tuple[Optional[dict], Optional[float]]:
    """
    Wait for mining.notify message containing the block template.
    Returns (notify_params, difficulty) or (None, None).
    
    Args:
        sock: Socket connection to pool
        timeout: Timeout in seconds
        retry_count: Current retry attempt (for display purposes)
    """
    try:
        sock.settimeout(timeout)
        
        if retry_count > 0:
            print(f"    Retry {retry_count}...")
        
        # May need to receive multiple messages
        buffer = ""
        start_time = time.time()
        difficulty = None
        notify_params = None
        
        while True:
            try:
                chunk = sock.recv(8192).decode('utf-8')
            except socket.timeout:
                elapsed = time.time() - start_time
                if not notify_params:
                    print(f"    Timeout after {elapsed:.1f}s - no mining.notify received")
                    return None, None
                else:
                    # We got notify but timed out waiting for more data
                    return notify_params, difficulty
                
            if not chunk:
                break
                
            buffer += chunk
            
            # Process complete lines
            while '\n' in buffer:
                line, buffer = buffer.split('\n', 1)
                if line.strip():
                    try:
                        data = json.loads(line)
                        
                        # Look for mining.notify
                        if data.get('method') == 'mining.notify':
                            elapsed = time.time() - start_time
                            if retry_count > 0:
                                print(f"    ✓ Received after {elapsed:.1f}s (retry {retry_count})")
                            notify_params = data.get('params')
                            # Don't return immediately - keep reading for difficulty
                        
                        # Also check for mining.set_difficulty
                        if data.get('method') == 'mining.set_difficulty':
                            diff = data.get('params', [None])[0]
                            if diff is not None:
                                difficulty = float(diff)
                                print(f"    Received difficulty: {difficulty:,.0f}")
                        
                        # If we have both, we can return
                        if notify_params is not None:
                            # Give it a moment to see if difficulty comes through
                            if difficulty is not None:
                                return notify_params, difficulty
                            
                    except json.JSONDecodeError:
                        continue
            
            # If we got notify_params, wait a bit more for difficulty then return
            if notify_params is not None:
                elapsed = time.time() - start_time
                if elapsed > 1.0:  # Wait max 1 more second for difficulty
                    return notify_params, difficulty
        
        return notify_params, difficulty
        
    except Exception as e:
        print(f"    Error receiving notify: {e}")
        return None, None


def extract_coinbase_signature(coinb1_hex: str, coinb2_hex: str,
                               extranonce1_hex: str = "",
                               extranonce2_size: int = 0) -> dict:
    """
    Extract the block height and pool signature from the coinbase input script,
    reliably, regardless of where the pool splits coinb1 / coinb2.

    Some pools place the entire input script in coinb1; others split the script
    (or even the outputs) across the coinb1/coinb2 boundary. Heuristics that scan
    only coinb2 for a sequence marker, or only coinb1 after the height, break on
    those layouts. This function reconstructs the full serialized coinbase
    transaction the same way parse_coinbase_outputs does:

        coinbase = coinb1 + extranonce1 + extranonce2 + coinb2

    then walks it deterministically to the single coinbase input's scriptSig and
    reads everything after the BIP34 block height as the arbitrary pool
    signature. The extranonce2 region is zero-filled (it does not affect the
    script's position relative to the start of the transaction).

    Returns dict with:
        - block_height: int or None
        - signature_hex: hex of the arbitrary data after the height
        - signature_ascii: ASCII rendering (non-printable bytes as '.')
        - readable_strings: list of printable runs (>= 3 chars)
    or {'error': ...} on failure.
    """
    try:
        coinb1_bytes = binascii.unhexlify(coinb1_hex) if coinb1_hex else b""
        coinb2_bytes = binascii.unhexlify(coinb2_hex) if coinb2_hex else b""
        extranonce1_bytes = binascii.unhexlify(extranonce1_hex) if extranonce1_hex else b""
        extranonce2_bytes = bytes(extranonce2_size or 0)

        tx = coinb1_bytes + extranonce1_bytes + extranonce2_bytes + coinb2_bytes

        pos = 0
        pos += 4  # version
        input_count, pos = read_varint(tx, pos)
        if input_count < 1:
            return {'error': 'No coinbase input'}

        # First (and only) coinbase input: prev_hash(32) + prev_index(4) +
        # script_len(varint) + script(script_len) + sequence(4).
        pos += 32  # previous output hash (all zeros)
        pos += 4   # previous output index (0xffffffff)
        script_len, pos = read_varint(tx, pos)
        if pos + script_len > len(tx):
            return {'error': 'Coinbase scriptSig runs past end of reconstructed tx'}
        script = tx[pos:pos + script_len]

        if len(script) == 0:
            return {'block_height': None, 'signature_hex': '',
                    'signature_ascii': '', 'readable_strings': []}

        # BIP34 block height: first byte is the push length of the height value.
        height_len = script[0]
        block_height = None
        if 0 < height_len <= 8 and len(script) > height_len:
            block_height = int.from_bytes(script[1:1 + height_len], 'little')
            arbitrary = script[1 + height_len:]
        else:
            arbitrary = script

        ascii_text = ''.join(chr(b) if 32 <= b < 127 else '.' for b in arbitrary)

        # Extract readable runs of 3+ printable characters.
        readable = []
        cur = ''
        for b in arbitrary:
            if 32 <= b < 127:
                cur += chr(b)
            else:
                if len(cur) >= 3:
                    readable.append(cur)
                cur = ''
        if len(cur) >= 3:
            readable.append(cur)

        return {
            'block_height': block_height,
            'signature_hex': arbitrary.hex(),
            'signature_ascii': ascii_text,
            'readable_strings': readable,
        }

    except Exception as e:
        return {'error': str(e)}


def read_varint(data: bytes, pos: int) -> Tuple[int, int]:
    """
    Read a Bitcoin CompactSize (varint) from data at pos.
    Returns (value, new_pos).
    Raises IndexError if there aren't enough bytes.
    """
    prefix = data[pos]
    pos += 1
    if prefix < 0xfd:
        return prefix, pos
    if prefix == 0xfd:
        return int.from_bytes(data[pos:pos + 2], 'little'), pos + 2
    if prefix == 0xfe:
        return int.from_bytes(data[pos:pos + 4], 'little'), pos + 4
    # 0xff
    return int.from_bytes(data[pos:pos + 8], 'little'), pos + 8


def parse_coinbase_outputs(coinb2_hex: str, coinb1_hex: str = None,
                           extranonce1_hex: str = "",
                           extranonce2_size: int = 0) -> list:
    """
    Parse the outputs from the coinbase transaction.

    In Stratum, the full serialized coinbase transaction a miner builds is:

        coinbase = coinb1 + extranonce1 + extranonce2 + coinb2

    The extranonce bytes are placed at the coinb1/coinb2 boundary and live
    *inside* the coinbase input script. Different pools split the coinbase at
    different points (some put the entire input script in coinb1, some split
    the script across the boundary, and some like RabidMining even let the
    outputs straddle the boundary), so heuristics that scan only coinb2 for a
    sequence marker are fragile and fail on layouts they weren't tuned for.

    This function instead reconstructs the real transaction (using extranonce1
    and extranonce2_size from the mining.subscribe response, with the
    extranonce2 region filled with zero placeholder bytes) and walks it
    linearly the same way Bitcoin Core deserializes a transaction:

        version(4) | input_count(varint) | prev_hash(32) | prev_index(4) |
        script_len(varint) | script(script_len) | sequence(4) |
        output_count(varint) | [value(8) | script_len(varint) | script]... |
        locktime(4)

    Because the extranonce contents do not affect the position of the outputs
    (they sit before the input's sequence field), a zero-filled placeholder of
    the correct total size is sufficient to locate and decode every output.

    Returns a list of output dictionaries, or [] if parsing fails.
    """
    try:
        coinb1_bytes = binascii.unhexlify(coinb1_hex) if coinb1_hex else b""
        coinb2_bytes = binascii.unhexlify(coinb2_hex)
        extranonce1_bytes = binascii.unhexlify(extranonce1_hex) if extranonce1_hex else b""
        extranonce2_bytes = bytes(extranonce2_size or 0)

        # Reconstruct the full serialized coinbase transaction.
        tx = coinb1_bytes + extranonce1_bytes + extranonce2_bytes + coinb2_bytes

        pos = 0

        # version (4 bytes)
        pos += 4

        # input count (varint) - coinbase always has exactly 1 input
        input_count, pos = read_varint(tx, pos)

        # For each input: prev_hash(32) + prev_index(4) + script_len(varint) +
        # script + sequence(4). The coinbase has a single input.
        for _ in range(input_count):
            pos += 32  # previous output hash (all zeros for coinbase)
            pos += 4   # previous output index (0xffffffff for coinbase)
            script_len, pos = read_varint(tx, pos)
            pos += script_len  # input script (includes the extranonce region)
            pos += 4   # sequence

        # output count (varint)
        output_count, pos = read_varint(tx, pos)

        outputs = []
        for _ in range(output_count):
            if pos + 8 > len(tx):
                # Ran off the end - reconstruction/sizes are inconsistent.
                return []
            value = int.from_bytes(tx[pos:pos + 8], 'little')
            pos += 8

            if pos >= len(tx):
                return []
            script_len, pos = read_varint(tx, pos)

            if pos + script_len > len(tx):
                return []
            script = tx[pos:pos + script_len]
            pos += script_len

            addr_type, addr_data = decode_script(script)

            outputs.append({
                'value_satoshis': value,
                'value_btc': value / 100000000,
                'script_hex': script.hex(),
                'address_type': addr_type,
                'address_data': addr_data
            })

        # Sanity check: exactly the 4-byte locktime should remain. If not, the
        # extranonce size was wrong or the data is malformed.
        if len(tx) - pos != 4:
            return []

        return outputs

    except Exception:
        return []


def extract_extranonce(subscribe_response: Optional[dict]) -> Tuple[str, int]:
    """
    Pull extranonce1 (hex) and extranonce2_size (bytes) from a mining.subscribe
    response. The result array is [subscription_details, extranonce1,
    extranonce2_size]. Returns ("", 0) if unavailable.
    """
    try:
        result = subscribe_response.get('result')
        if isinstance(result, list) and len(result) >= 3:
            extranonce1 = result[1] if isinstance(result[1], str) else ""
            extranonce2_size = int(result[2]) if result[2] is not None else 0
            return extranonce1, extranonce2_size
    except Exception:
        pass
    return "", 0


def decode_script(script: bytes) -> tuple:
    """
    Decode a Bitcoin script to determine address type and data.
    Returns (type, data) where data is the hash/witness program.
    """
    if len(script) == 0:
        return "empty", ""
    
    # P2PKH: OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG
    if len(script) == 25 and script[0] == 0x76 and script[1] == 0xa9 and script[2] == 0x14:
        return "P2PKH", script[3:23].hex()
    
    # P2SH: OP_HASH160 <20 bytes> OP_EQUAL
    if len(script) == 23 and script[0] == 0xa9 and script[1] == 0x14:
        return "P2SH", script[2:22].hex()
    
    # P2WPKH: OP_0 <20 bytes>
    if len(script) == 22 and script[0] == 0x00 and script[1] == 0x14:
        return "P2WPKH", script[2:22].hex()
    
    # P2WSH: OP_0 <32 bytes>
    if len(script) == 34 and script[0] == 0x00 and script[1] == 0x20:
        return "P2WSH", script[2:34].hex()
    
    # P2TR: OP_1 <32 bytes>
    if len(script) == 34 and script[0] == 0x51 and script[1] == 0x20:
        return "P2TR", script[2:34].hex()
    
    # OP_RETURN (data output)
    if script[0] == 0x6a:
        return "OP_RETURN", script[1:].hex()
    
    return "unknown", script.hex()


def bech32_polymod(values):
    """Compute the Bech32 checksum polymod."""
    GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for value in values:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ value
        for i in range(5):
            chk ^= GEN[i] if ((b >> i) & 1) else 0
    return chk


def bech32_hrp_expand(hrp):
    """Expand the HRP for Bech32 checksum."""
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def bech32_create_checksum(hrp, data, spec):
    """Create Bech32/Bech32m checksum."""
    values = bech32_hrp_expand(hrp) + data
    const = 0x2bc830a3 if spec == 'bech32m' else 1
    polymod = bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ const
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def bech32_encode(hrp, witver, witprog, spec='bech32'):
    """Encode a segwit address (bech32 or bech32m)."""
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    
    # Convert 8-bit to 5-bit
    data = [witver] + convertbits(witprog, 8, 5)
    if data is None:
        return None
    
    # Create checksum
    checksum = bech32_create_checksum(hrp, data, spec)
    
    # Combine and encode
    combined = data + checksum
    return hrp + '1' + ''.join([charset[d] for d in combined])


def convertbits(data, frombits, tobits, pad=True):
    """Convert between bit groups."""
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


# ---------------------------------------------------------------------------
# Bitcoin Cash (BCH) CashAddr support
#
# BCH never adopted SegWit, so its coinbase outputs are plain P2PKH
# (OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG) and P2SH
# (OP_HASH160 <20> OP_EQUAL) scripts - byte-for-byte identical to pre-SegWit
# Bitcoin. The only BCH-specific piece is the human-readable address format,
# CashAddr (https://github.com/bitcoincashorg/bitcoincash.org spec), which uses
# a 5-bit polymod checksum similar in spirit to - but distinct from - bech32.
#
# CashAddr payload layout:
#   version_byte (1 byte) | hash (20 or 32 bytes)
# where version_byte = (type << 3) | size_bits
#   type: 0 = P2PKH, 1 = P2SH
#   size_bits encodes hash length (0 => 160-bit / 20 bytes, which is all we need
#   for coinbase payout outputs).
# The default mainnet prefix is "bitcoincash".
# ---------------------------------------------------------------------------

CASHADDR_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _cashaddr_polymod(values) -> int:
    """BCH CashAddr 40-bit checksum polymod."""
    c = 1
    for d in values:
        c0 = c >> 35
        c = ((c & 0x07ffffffff) << 5) ^ d
        if c0 & 0x01:
            c ^= 0x98f2bc8e61
        if c0 & 0x02:
            c ^= 0x79b76d99e2
        if c0 & 0x04:
            c ^= 0xf33e5fb3c4
        if c0 & 0x08:
            c ^= 0xae2eabe2a8
        if c0 & 0x10:
            c ^= 0x1e4f43e470
    return c ^ 1


def _cashaddr_prefix_expand(prefix: str) -> list:
    """Expand the prefix (lower 5 bits of each char) plus a separator 0."""
    return [ord(x) & 0x1f for x in prefix] + [0]


def cashaddr_encode(hash_hex: str, addr_type: str, prefix: str = "bitcoincash") -> Optional[str]:
    """
    Encode a hash160 as a BCH CashAddr string.
    addr_type: "P2PKH" or "P2SH". Returns None on failure.
    """
    try:
        payload = bytes.fromhex(hash_hex)
        if addr_type == "P2PKH":
            version_type = 0
        elif addr_type == "P2SH":
            version_type = 1
        else:
            return None

        # size_bits for hash length (0=160bit/20B, 1=192, 2=224, 3=256, ...)
        size_map = {20: 0, 24: 1, 28: 2, 32: 3, 40: 4, 48: 5, 56: 6, 64: 7}
        if len(payload) not in size_map:
            return None
        version_byte = (version_type << 3) | size_map[len(payload)]

        data = convertbits([version_byte] + list(payload), 8, 5)
        if data is None:
            return None

        checksum_input = _cashaddr_prefix_expand(prefix) + data + [0] * 8
        polymod = _cashaddr_polymod(checksum_input)
        checksum = [(polymod >> 5 * (7 - i)) & 0x1f for i in range(8)]

        payload_str = "".join(CASHADDR_CHARSET[d] for d in data + checksum)
        return prefix + ":" + payload_str
    except Exception:
        return None


def cashaddr_decode(address: str) -> Optional[Tuple[str, str]]:
    """
    Decode a BCH CashAddr (with or without the 'bitcoincash:' prefix).
    Returns (addr_type, hash_hex) where addr_type is "P2PKH" or "P2SH",
    or None on failure.
    """
    try:
        addr = address.strip().lower()
        if ":" in addr:
            prefix, payload = addr.split(":", 1)
        else:
            # Default to mainnet prefix when the user omits it.
            prefix, payload = "bitcoincash", addr

        # Every char must be in the CashAddr charset.
        data = []
        for c in payload:
            if c not in CASHADDR_CHARSET:
                return None
            data.append(CASHADDR_CHARSET.index(c))

        # Verify checksum.
        if _cashaddr_polymod(_cashaddr_prefix_expand(prefix) + data) != 0:
            return None

        # Strip the 8-symbol checksum, convert 5-bit -> 8-bit.
        payload_data = data[:-8]
        decoded = convertbits(payload_data, 5, 8, pad=False)
        if not decoded:
            return None

        version_byte = decoded[0]
        hash_bytes = bytes(decoded[1:])
        version_type = version_byte >> 3

        if version_type == 0:
            addr_type = "P2PKH"
        elif version_type == 1:
            addr_type = "P2SH"
        else:
            return None

        # Sanity: 20-byte hashes are what coinbase payout outputs use.
        if len(hash_bytes) not in (20, 24, 28, 32):
            return None

        return addr_type, hash_bytes.hex()
    except Exception:
        return None


def validate_cashaddr(address: str) -> Tuple[bool, str]:
    """Validate a BCH CashAddr. Returns (is_valid, error_message)."""
    result = cashaddr_decode(address)
    if result is None:
        return False, "Invalid CashAddr (bad checksum, charset, or version)"
    return True, ""


def generate_random_bch_p2pkh_address() -> str:
    """Generate a random BCH P2PKH CashAddr for connectivity testing."""
    import os
    return cashaddr_encode(os.urandom(20).hex(), "P2PKH")


# ---------------------------------------------------------------------------
# Network parameters for the Bitcoin-family chains that share the same script
# types and differ only in how addresses are encoded.
#
# testnet4 (BIP94) uses the same address encoding as testnet3 and signet (from
# Bitcoin Core's chainparams): P2PKH version 111 (0x6f, addresses start with
# 'm' or 'n'), P2SH version 196 (0xc4, start with '2'), bech32 HRP 'tb'.
# Because those parameters are shared, an address alone cannot tell testnet4
# apart from testnet3 or signet, so testnet4 is selected explicitly with
# --testnet4 instead of being inferred from the address.
#
# Bitcoin Cash legacy (1.../3...) addresses use the Bitcoin mainnet versions,
# so any chain not listed here falls back to "btc".
# ---------------------------------------------------------------------------
BTC_FAMILY_PARAMS = {
    "btc": {
        "hrp": "bc", "p2pkh": 0x00, "p2sh": 0x05,
        "p2pkh_prefixes": ("1",), "p2sh_prefixes": ("3",),
    },
    "testnet4": {
        "hrp": "tb", "p2pkh": 0x6f, "p2sh": 0xc4,
        "p2pkh_prefixes": ("m", "n"), "p2sh_prefixes": ("2",),
    },
}


def btc_params(chain: str) -> dict:
    """Address-encoding parameters for a chain (defaults to Bitcoin mainnet)."""
    return BTC_FAMILY_PARAMS.get(chain, BTC_FAMILY_PARAMS["btc"])


# Display names and units per chain.
CHAIN_INFO = {
    "btc": {"name": "Bitcoin", "unit": "BTC"},
    "bch": {"name": "Bitcoin Cash", "unit": "BCH"},
    "testnet4": {"name": "Bitcoin Testnet4", "unit": "tBTC"},
}


def chain_unit(chain: str) -> str:
    return CHAIN_INFO.get(chain, CHAIN_INFO["btc"])["unit"]


def describe_reward(chain: str) -> str:
    """Short description of the block reward for the intro text."""
    if chain == "bch":
        return "the full BCH block subsidy"
    if chain == "testnet4":
        return "the full testnet4 block subsidy - test coins with no monetary value"
    return "~3.125 BTC"


def hash_to_address(hash_hex: str, addr_type: str, chain: str = "btc") -> str:
    """
    Convert a hash to a readable Bitcoin address.
    Returns the address or the hash if encoding fails.
    """
    try:
        import hashlib
        params = btc_params(chain)
        
        # Bitcoin Cash uses CashAddr for P2PKH/P2SH. BCH has no SegWit/Taproot,
        # so only these two output types ever appear in a BCH coinbase.
        if chain == "bch" and addr_type in ("P2PKH", "P2SH"):
            encoded = cashaddr_encode(hash_hex, addr_type)
            return encoded if encoded else hash_hex

        if addr_type == "P2PKH":
            # Encode as legacy address (1... on mainnet, m.../n... on testnet4)
            version = bytes([params['p2pkh']])
            hash_bytes = bytes.fromhex(hash_hex)
            data = version + hash_bytes
            checksum = hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]
            
            # Base58 encode
            alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
            num = int.from_bytes(data + checksum, 'big')
            encoded = ''
            while num > 0:
                num, remainder = divmod(num, 58)
                encoded = alphabet[remainder] + encoded
            
            # Add leading 1s for leading zeros
            for byte in data + checksum:
                if byte == 0:
                    encoded = '1' + encoded
                else:
                    break
            
            return encoded
            
        elif addr_type == "P2SH":
            # Encode as P2SH address (3... on mainnet, 2... on testnet4)
            version = bytes([params['p2sh']])
            hash_bytes = bytes.fromhex(hash_hex)
            data = version + hash_bytes
            checksum = hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]
            
            # Base58 encode
            alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
            num = int.from_bytes(data + checksum, 'big')
            encoded = ''
            while num > 0:
                num, remainder = divmod(num, 58)
                encoded = alphabet[remainder] + encoded
            
            for byte in data + checksum:
                if byte == 0:
                    encoded = '1' + encoded
                else:
                    break
            
            return encoded
            
        elif addr_type == "P2WPKH":
            # Encode as bech32 (bc1q... / tb1q...) - witness v0, 20 bytes
            hash_bytes = bytes.fromhex(hash_hex)
            return bech32_encode(params['hrp'], 0, hash_bytes, 'bech32')
            
        elif addr_type == "P2WSH":
            # Encode as bech32 (bc1q... / tb1q...) - witness v0, 32 bytes
            hash_bytes = bytes.fromhex(hash_hex)
            return bech32_encode(params['hrp'], 0, hash_bytes, 'bech32')
            
        elif addr_type == "P2TR":
            # Encode as bech32m (bc1p... / tb1p...) - witness v1, 32 bytes
            hash_bytes = bytes.fromhex(hash_hex)
            return bech32_encode(params['hrp'], 1, hash_bytes, 'bech32m')
            
        else:
            return hash_hex
            
    except:
        return hash_hex


def base58_decode(address: str) -> Optional[str]:
    """
    Decode a Base58Check address (legacy P2PKH or P2SH).
    Returns the hash160 (20 bytes) as hex, or None.
    """
    try:
        alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
        
        # Decode base58
        decoded = 0
        for char in address:
            decoded = decoded * 58 + alphabet.index(char)
        
        # Convert to bytes (25 bytes: 1 version + 20 hash + 4 checksum)
        decoded_bytes = decoded.to_bytes(25, 'big')
        
        # Extract hash160 (skip version byte, exclude checksum)
        hash160 = decoded_bytes[1:21]
        
        return hash160.hex()
        
    except:
        return None


def bech32_decode_simple(address: str) -> Optional[str]:
    """
    Simple bech32 decoder to extract witness program.
    Returns hex of witness program or None.
    """
    try:
        # Bech32 character set
        charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
        
        # Remove prefix (mainnet 'bc1' or testnet 'tb1'; both are 3 characters)
        if not address.lower().startswith(('bc1', 'tb1')):
            return None
        
        data_part = address[3:].lower()
        
        # Decode bech32 (simplified - just get the data)
        values = []
        for c in data_part[:-6]:  # Exclude checksum
            if c in charset:
                values.append(charset.index(c))
        
        # Convert from 5-bit to 8-bit
        bits = 0
        value = 0
        result = []
        
        for v in values[1:]:  # Skip witness version
            value = (value << 5) | v
            bits += 5
            
            if bits >= 8:
                bits -= 8
                result.append((value >> bits) & 0xff)
                value &= (1 << bits) - 1
        
        return bytes(result).hex()
        
    except:
        return None


def decode_user_address(address: str, chain: str = "btc") -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """
    Decode a user-supplied payout address into (addr_type, hash_hex, error).

    This is the single place that turns an address string into the script type
    and hash/witness program to look for in the coinbase, for every supported
    chain. Callers (verify_address_in_outputs and the payout breakdown) share it
    so the two can never drift apart.

    - btc:      1... / 3... / bc1q... / bc1p...
    - testnet4: m... or n... / 2... / tb1q... / tb1p...
    - bch:      CashAddr (bitcoincash:q.../p...) or legacy 1.../3...

    On failure returns (None, None, <error message>).
    """
    params = btc_params(chain)
    lower = address.lower()
    bech_prefix = params['hrp'] + '1'

    if chain == "bch":
        # BCH has no SegWit/Taproot addresses.
        decoded = cashaddr_decode(address)
        if decoded is not None:
            return decoded[0], decoded[1], None
        if address.startswith('1'):
            h = base58_decode(address)
            if not h:
                return None, None, "Could not decode legacy P2PKH address"
            return "P2PKH", h, None
        if address.startswith('3'):
            h = base58_decode(address)
            if not h:
                return None, None, "Could not decode legacy P2SH address"
            return "P2SH", h, None
        return None, None, "Unrecognized BCH address format (expected CashAddr or legacy 1.../3...)"

    if lower.startswith(bech_prefix + 'p'):
        # Taproot address (bech32m, witness v1)
        h = bech32_decode_simple(address)
        if not h:
            return None, None, "Could not decode Taproot address"
        return "P2TR", h, None

    if lower.startswith(bech_prefix):
        # Bech32 address (P2WPKH = 20 bytes / 40 hex chars, P2WSH = 32 bytes / 64 hex chars)
        h = bech32_decode_simple(address)
        if not h:
            return None, None, "Could not decode bech32 address"
        return ("P2WPKH" if len(h) == 40 else "P2WSH"), h, None

    if address.startswith(params['p2pkh_prefixes']):
        h = base58_decode(address)
        if not h:
            return None, None, "Could not decode P2PKH address"
        return "P2PKH", h, None

    if address.startswith(params['p2sh_prefixes']):
        h = base58_decode(address)
        if not h:
            return None, None, "Could not decode P2SH address"
        return "P2SH", h, None

    return None, None, "Unrecognized address format"


def verify_address_in_outputs(outputs: list, btc_address: str, chain: str = "btc") -> Tuple[bool, str]:
    """
    Check if the Bitcoin address matches any output in the coinbase.
    Returns (found, details).
    """
    unit = chain_unit(chain)
    try:
        # Decode the user's address to its script type and hash
        addr_type_expected, user_hash, error = decode_user_address(btc_address, chain)
        if error:
            return False, error

        # Check each output
        for i, output in enumerate(outputs):
            addr_type = output['address_type']
            addr_data = output['address_data']
            value_btc = output['value_btc']
            
            # Compare hashes
            if addr_type == addr_type_expected and user_hash:
                if addr_data.lower() == user_hash.lower():
                    return True, f"Found in output #{i+1}: {value_btc:.8f} {unit} to your {addr_type} address"
            
            # Check if address appears as ASCII (some pools do this)
            addr_ascii = btc_address.encode('utf-8').hex()
            if addr_ascii in output['script_hex'].lower():
                return True, f"Found in output #{i+1}: Address as ASCII in script"
        
        return False, "Address not found in any coinbase outputs"
        
    except Exception as e:
        return False, f"Error checking address: {e}"


def validate_bitcoin_address(address: str, chain: str = "btc") -> Tuple[bool, str]:
    """
    Validate a Bitcoin address and return (is_valid, error_message).
    Returns (True, "") if valid, (False, error_message) if invalid.
    """
    import hashlib
    
    # Check basic format
    if not address or len(address) < 26:
        return False, "Address is too short (minimum 26 characters)"

    # Bitcoin Cash: accept CashAddr (bitcoincash:q.../p..., or bare q.../p...)
    # and legacy Base58 (1.../3...). Reject SegWit/Taproot which BCH lacks.
    if chain == "bch":
        lower = address.lower()
        if lower.startswith('bc1'):
            return False, "SegWit/Taproot (bc1...) addresses are not valid on Bitcoin Cash"
        if lower.startswith('bitcoincash:') or (':' not in address and lower[:1] in ('q', 'p')):
            return validate_cashaddr(address)
        # fall through to Base58 handling below for legacy 1.../3...

    params = btc_params(chain)
    bech_prefix = params['hrp'] + '1'
    legacy_prefixes = params['p2pkh_prefixes'] + params['p2sh_prefixes']

    # testnet4: reject mainnet addresses explicitly so the error is clear.
    if chain == "testnet4" and (address.lower().startswith('bc1') or address.startswith(('1', '3'))):
        return False, "This looks like a mainnet address; testnet4 addresses start with m, n, 2, or tb1"

    # P2PKH (1... / m... / n...) or P2SH (3... / 2...)
    if address.startswith(legacy_prefixes):
        try:
            alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
            
            # Check for invalid characters
            for char in address:
                if char not in alphabet:
                    return False, f"Invalid character '{char}' in address (not valid Base58)"
            
            # Decode
            decoded = 0
            for char in address:
                decoded = decoded * 58 + alphabet.index(char)
            
            decoded_bytes = decoded.to_bytes(25, 'big')
            
            # Verify checksum
            checksum = decoded_bytes[21:25]
            expected_checksum = hashlib.sha256(hashlib.sha256(decoded_bytes[:21]).digest()).digest()[:4]
            
            if checksum != expected_checksum:
                return False, f"Invalid checksum (address may have a typo)"
            
            # Verify version byte for this network
            version = decoded_bytes[0]
            if address.startswith(params['p2pkh_prefixes']) and version != params['p2pkh']:
                return False, f"Invalid version byte for P2PKH address (expected {params['p2pkh']}, got {version})"
            if address.startswith(params['p2sh_prefixes']) and version != params['p2sh']:
                return False, f"Invalid version byte for P2SH address (expected {params['p2sh']}, got {version})"
            
            return True, ""
            
        except Exception as e:
            return False, f"Failed to decode address: {str(e)}"
    
    # Bech32 (bc1... / tb1...)
    elif address.lower().startswith(bech_prefix):
        charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
        
        # Check for invalid characters
        data_part = address[3:].lower()
        for char in data_part:
            if char not in charset:
                return False, f"Invalid character '{char}' in bech32 address"
        
        # Check length
        if len(address) < 42:
            return False, f"Bech32 address too short (got {len(address)} chars, need at least 42)"
        
        if len(address) > 90:
            return False, f"Bech32 address too long (got {len(address)} chars, max 90)"
        
        # Basic validation passed
        return True, ""
    
    else:
        if chain == "testnet4":
            return False, "Unrecognized testnet4 address format (should start with m, n, 2, or tb1)"
        msg = "Unrecognized address format (should start with 1, 3, or bc1)"
        if address.lower().startswith('tb1'):
            msg += " - this looks like a testnet address; re-run with --testnet4"
        return False, msg


def generate_random_p2wpkh_address(chain: str = "btc") -> str:
    """
    Generate a random P2WPKH (SegWit) address for testing.
    Returns a valid bc1q... address (tb1q... for testnet4).
    """
    import hashlib
    import os
    
    # Generate random 20 bytes for the witness program
    random_bytes = os.urandom(20)
    
    # Encode as bech32
    hrp = btc_params(chain)['hrp']
    witver = 0
    
    # Convert to 5-bit groups
    data = [witver] + convertbits(random_bytes, 8, 5)
    
    # Create checksum
    checksum = bech32_create_checksum(hrp, data, 'bech32')
    
    # Encode
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    combined = data + checksum
    address = hrp + '1' + ''.join([charset[d] for d in combined])
    
    return address


def validate_extranonce1(subscribe_response: dict) -> Dict:
    """
    Validate and analyze extranonce1 from mining.subscribe response.
    
    Returns dict with:
        - exists: Boolean indicating if extranonce1 is present
        - value: Hex string of extranonce1 (or None)
        - size_bytes: Size in bytes (or None)
        - size_bits: Size in bits (or None)
        - as_integer: Integer representation (or None)
        - worker_capacity: Theoretical number of unique workers (or None)
        - warnings: List of warning messages
        - status: 'good', 'warning', or 'critical'
    """
    result = {
        'exists': False,
        'empty': False,
        'value': None,
        'size_bytes': None,
        'size_bits': None,
        'as_integer': None,
        'worker_capacity': None,
        'warnings': [],
        'status': 'critical'
    }
    
    # Check if extranonce1 exists in response
    if 'result' not in subscribe_response or not isinstance(subscribe_response['result'], list):
        result['warnings'].append("Invalid subscribe response format")
        return result
    
    if len(subscribe_response['result']) < 2:
        result['warnings'].append("Subscribe response missing extranonce1 (result array too short)")
        return result
    
    extranonce1 = subscribe_response['result'][1]
    
    if extranonce1 is None or extranonce1 == '':
        # Some pools (e.g. PowerPool, and other proxy/OCEAN-style setups) send
        # an empty extranonce1 and allocate work space differently. This is not
        # fatal: the mining.subscribe exchange itself succeeded and the
        # coinbase can still be reconstructed with a zero-length extranonce1.
        # Flag it as a warning and let the caller decide whether to continue.
        result['empty'] = True
        result['value'] = ''
        result['size_bytes'] = 0
        result['size_bits'] = 0
        result['as_integer'] = 0
        result['worker_capacity'] = 0
        result['status'] = 'warning'
        result['warnings'].append("Extranonce1 is empty - pool allocates work space differently (common with proxy/OCEAN-style pools like PowerPool)")
        return result
    
    # Extranonce1 exists
    result['exists'] = True
    result['value'] = extranonce1
    result['size_bytes'] = len(extranonce1) // 2  # Hex string to bytes
    result['size_bits'] = result['size_bytes'] * 8
    
    # Convert to integer for analysis
    try:
        result['as_integer'] = int(extranonce1, 16)
    except ValueError:
        result['warnings'].append(f"Invalid hex format: {extranonce1}")
        return result
    
    # Calculate worker capacity (2^bits possible values)
    result['worker_capacity'] = 2 ** result['size_bits']
    
    # Analyze and set warnings/status
    if result['size_bytes'] < 4:
        result['status'] = 'warning'
        result['warnings'].append(f"Small extranonce1 ({result['size_bytes']} bytes) - limited to {result['worker_capacity']:,} unique workers")
        result['warnings'].append("This may indicate a proxy layer or limited infrastructure")
    elif result['size_bytes'] >= 8:
        result['status'] = 'good'
        # No warnings for good size
    else:  # 4-7 bytes
        result['status'] = 'good'
        # Acceptable size, no warnings
    
    return result


def test_extranonce1_uniqueness(host: str, port: int, timeout: int = 10, num_tests: int = 5) -> Dict:
    """
    Test if pool provides unique extranonce1 values for multiple connections.
    
    Returns dict with:
        - extranonce1_values: List of extranonce1 values received
        - unique_count: Number of unique values
        - total_count: Total number of successful connections
        - all_unique: Boolean indicating if all values were unique
        - duplicates: List of duplicate values (if any)
        - pattern: 'sequential', 'random', or 'unknown'
        - warnings: List of warning messages
        - status: 'good', 'warning', or 'critical'
    """
    print("\n" + "=" * 70)
    print("EXTRANONCE1 UNIQUENESS TEST")
    print("=" * 70)
    print(f"\nTesting {host}:{port} with {num_tests} connections...")
    print("This verifies that each connection receives a unique extranonce1 value.")
    print()
    
    extranonce1_values = []
    
    for i in range(num_tests):
        print(f"Connection {i+1}/{num_tests}...", end=" ")
        
        sock, subscribe_response = connect_and_subscribe(host, port, timeout)
        
        if not sock or not subscribe_response:
            print("❌ Failed")
            continue
        
        # Extract extranonce1
        validation = validate_extranonce1(subscribe_response)
        
        if validation['exists']:
            extranonce1_values.append(validation['value'])
            print(f"✓ {validation['value']} ({validation['size_bytes']} bytes)")
        else:
            print("❌ No extranonce1")
        
        sock.close()
        
        # Small delay between connections
        if i < num_tests - 1:
            time.sleep(0.3)
    
    # Analyze results
    result = {
        'extranonce1_values': extranonce1_values,
        'unique_count': len(set(extranonce1_values)),
        'total_count': len(extranonce1_values),
        'all_unique': False,
        'duplicates': [],
        'pattern': 'unknown',
        'warnings': [],
        'status': 'good'
    }
    
    if result['total_count'] == 0:
        result['status'] = 'critical'
        result['warnings'].append("Failed to receive any extranonce1 values")
        print("\n❌ CRITICAL: Could not retrieve extranonce1 from any connection")
        print("=" * 70)
        return result
    
    # Check for uniqueness
    result['all_unique'] = (result['unique_count'] == result['total_count'])
    
    if not result['all_unique']:
        # Find duplicates
        from collections import Counter
        counts = Counter(extranonce1_values)
        result['duplicates'] = [val for val, count in counts.items() if count > 1]
        result['status'] = 'critical'
        result['warnings'].append(f"Found {len(result['duplicates'])} duplicate extranonce1 value(s)")
        result['warnings'].append("CRITICAL: Duplicate extranonce1 can cause work collisions!")
    
    # Detect pattern (sequential vs random)
    if result['all_unique'] and len(extranonce1_values) >= 3:
        try:
            int_values = [int(val, 16) for val in extranonce1_values]
            differences = [int_values[i+1] - int_values[i] for i in range(len(int_values)-1)]
            
            # Check if differences are consistent (sequential)
            if len(set(differences)) == 1 and differences[0] > 0:
                result['pattern'] = 'sequential'
            elif all(d > 0 for d in differences) and max(differences) - min(differences) <= 10:
                result['pattern'] = 'sequential'
            else:
                result['pattern'] = 'random'
        except:
            result['pattern'] = 'unknown'
    
    # Print results
    print()
    print("Results:")
    print("-" * 70)
    print(f"Total connections:      {result['total_count']}")
    print(f"Unique extranonce1:     {result['unique_count']}")
    print(f"All unique:             {'✓ Yes' if result['all_unique'] else '❌ No'}")
    
    if result['duplicates']:
        print(f"Duplicate values:       {', '.join(result['duplicates'])}")
    
    if result['pattern'] != 'unknown':
        print(f"Pattern:                {result['pattern'].capitalize()}")
    
    print()
    
    if result['all_unique']:
        print("✓ PASSED: All extranonce1 values are unique")
        print("  Each connection receives a different extranonce1, which is correct.")
        if result['pattern'] == 'sequential':
            print("  Values are sequential, indicating a counter-based allocation.")
        elif result['pattern'] == 'random':
            print("  Values appear random, indicating random or hash-based allocation.")
    else:
        print("❌ FAILED: Duplicate extranonce1 values detected!")
        print()
        print("  CRITICAL ISSUE: Multiple connections received the same extranonce1.")
        print("  This can cause work collisions where different miners work on identical")
        print("  block candidates, wasting hashrate and potentially causing issues if a")
        print("  block is found.")
        print()
        print("  ⚠️  DO NOT MINE ON THIS POOL - Work collision risk!")
    
    print("=" * 70)
    
    return result


def analyze_pool_architecture(host: str, port: int, timeout: int = 15, num_tests: int = 3) -> Dict:
    """
    Analyze pool architecture to detect potential proxying or performance issues.
    
    Returns dict with:
        - response_times: List of connection response times
        - avg_response_time: Average response time in seconds
        - response_variance: Standard deviation of response times
        - extranonce_size: Size of extranonce1 in bytes
        - likely_proxied: Boolean indicating if pool appears to be proxying
        - indicators: List of strings describing detected indicators
    """
    print("\n" + "=" * 70)
    print("POOL ARCHITECTURE ANALYSIS")
    print("=" * 70)
    print(f"\nAnalyzing {host}:{port} with {num_tests} connection tests...")
    print()
    
    response_times = []
    extranonce_sizes = []
    indicators = []
    
    for i in range(num_tests):
        print(f"Test {i+1}/{num_tests}...", end=" ")
        
        start_time = time.time()
        sock, subscribe_response = connect_and_subscribe(host, port, timeout)
        
        if not sock or not subscribe_response:
            print("❌ Failed")
            continue
        
        elapsed = time.time() - start_time
        response_times.append(elapsed)
        
        # Get extranonce size
        if 'result' in subscribe_response and len(subscribe_response['result']) >= 2:
            extranonce1 = subscribe_response['result'][1]
            extranonce_size = len(extranonce1) // 2  # Hex string to bytes
            extranonce_sizes.append(extranonce_size)
        
        sock.close()
        print(f"✓ {elapsed:.3f}s")
        
        # Small delay between tests
        if i < num_tests - 1:
            time.sleep(0.5)
    
    if not response_times:
        return {
            'response_times': [],
            'avg_response_time': None,
            'response_variance': None,
            'extranonce_size': None,
            'likely_proxied': None,
            'indicators': ['Connection failed - could not analyze']
        }
    
    # Calculate statistics
    avg_time = statistics.mean(response_times)
    variance = statistics.stdev(response_times) if len(response_times) > 1 else 0
    avg_extranonce = statistics.mean(extranonce_sizes) if extranonce_sizes else None
    
    # Analyze indicators
    likely_proxied = False
    
    # Indicator 1: High response time variance
    if variance > 0.5:
        indicators.append(f"High response variance ({variance:.3f}s) - may indicate proxy layer")
        likely_proxied = True
    elif variance > 0.2:
        indicators.append(f"Moderate response variance ({variance:.3f}s)")
    else:
        indicators.append(f"Low response variance ({variance:.3f}s) - consistent performance")
    
    # Indicator 2: Slow average response time
    if avg_time > 1.0:
        indicators.append(f"Slow average response ({avg_time:.3f}s) - may indicate distant server or proxy")
        likely_proxied = True
    elif avg_time > 0.5:
        indicators.append(f"Moderate response time ({avg_time:.3f}s)")
    else:
        indicators.append(f"Fast response time ({avg_time:.3f}s) - direct connection likely")
    
    # Indicator 3: Small extranonce space
    if avg_extranonce and avg_extranonce < 4:
        indicators.append(f"Small extranonce space ({int(avg_extranonce)} bytes) - may indicate proxy")
        likely_proxied = True
    elif avg_extranonce:
        indicators.append(f"Standard extranonce space ({int(avg_extranonce)} bytes)")
    
    # Print results
    print()
    print("Results:")
    print("-" * 70)
    print(f"Average response time:  {avg_time:.3f}s")
    print(f"Response variance:      {variance:.3f}s")
    if avg_extranonce:
        print(f"Extranonce size:        {int(avg_extranonce)} bytes")
    print()
    print("Indicators:")
    for indicator in indicators:
        print(f"  • {indicator}")
    print()
    
    if likely_proxied:
        print("⚠️  ASSESSMENT: Pool may be using proxy layer or load balancer")
        print("   This doesn't necessarily mean they're proxying to another pool,")
        print("   but suggests a more complex infrastructure (multiple backend servers,")
        print("   load balancers, or geographic distribution).")
    else:
        print("✓ ASSESSMENT: Pool appears to be direct connection")
        print("  Fast, consistent responses suggest minimal infrastructure layers.")
    
    print("=" * 70)
    
    return {
        'response_times': response_times,
        'avg_response_time': avg_time,
        'response_variance': variance,
        'extranonce_size': int(avg_extranonce) if avg_extranonce else None,
        'likely_proxied': likely_proxied,
        'indicators': indicators
    }


def test_all_address_types(host: str, port: int, timeout: int, password: str, chain: str = "btc") -> int:
    """
    Test all 5 Bitcoin address types to see which are supported by the pool.
    """
    # Sample addresses for each type (valid test addresses)
    if chain == "bch":
        # BCH only has P2PKH and P2SH (no SegWit/Taproot). CashAddr format.
        test_addresses = [
            ("P2PKH (CashAddr)", "bitcoincash:qp3wjpa3tjlj042z2wv7hahsldgwhwy0rq9sywjpyy", "bitcoincash:q..."),
            ("P2SH (CashAddr)", "bitcoincash:pzy6hn004wa2hw4th24m42a64wa2hw4thg0ku5gt5y", "bitcoincash:p..."),
        ]
    else:
        test_addresses = [
            ("P2PKH (Legacy)", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "1..."),
            ("P2SH", "3EExK1K1TF3v7zsFtQHt14XqexCwgmXM1y", "3..."),
            ("P2WPKH (SegWit)", "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "bc1q..."),
            ("P2WSH (SegWit)", "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3", "bc1q... (62 chars)"),
            ("P2TR (Taproot)", "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr", "bc1p..."),
        ]
        if chain == "testnet4":
            # Re-encode the same hashes with testnet4 address parameters, so
            # every sample has a valid checksum by construction.
            testnet_formats = {
                "P2PKH": "m.../n...", "P2SH": "2...", "P2WPKH": "tb1q...",
                "P2WSH": "tb1q... (62 chars)", "P2TR": "tb1p...",
            }
            converted = []
            for name, mainnet_addr, _fmt in test_addresses:
                addr_type, h, _err = decode_user_address(mainnet_addr, "btc")
                converted.append((name, hash_to_address(h, addr_type, "testnet4"), testnet_formats[addr_type]))
            test_addresses = converted
    
    print("=" * 70)
    print("SOLO MINING POOL VERIFICATION")
    print("=" * 70)
    print()
    print("This tool verifies that a solo mining pool is legitimate by:")
    print()
    print("1. CONNECTING as a mining worker to the pool's stratum server")
    print("2. AUTHORIZING with your Bitcoin address as the username")
    print("3. RECEIVING the block template (mining work) from the pool")
    print("4. PARSING the coinbase transaction to see where block rewards go")
    print("5. VERIFYING your address appears in the coinbase outputs")
    print()
    print("WHY THIS MATTERS:")
    reward_hint = describe_reward(chain)
    print(f"In true solo mining, if you find a block, the reward (currently {reward_hint})")
    print("should go directly to YOUR address - not the pool's address. This tool")
    print("confirms the pool is configured correctly by checking the actual block")
    print("template they send to miners.")
    print()
    print("WHAT WE CHECK:")
    print("- The coinbase transaction is the first transaction in every block")
    print("- It contains outputs that specify where the block reward is paid")
    print("- For legitimate solo mining, one output should pay to YOUR address")
    print("- We decode these outputs and verify your address is present")
    print()
    print("RESULTS:")
    print("✅ Address found     - Pool will pay YOU if you find a block (verified!)")
    print("⚠️  Unknown          - Could not verify (pool may require valid credentials)")
    print("❌ Address NOT found - WARNING: Pool may not be legitimate solo mining!")
    print("=" * 70)
    print()
    print("POOL ADDRESS TYPE COMPATIBILITY TEST")
    print(f"Pool: {host}:{port}")
    print()
    print("Testing which Bitcoin address types are supported by this pool...")
    print()
    
    results = []
    
    for addr_name, address, addr_format in test_addresses:
        print(f"Testing {addr_name} ({addr_format})...")
        
        # Longer delay between tests to avoid rate limiting (1 second instead of 0.5)
        if len(results) > 0:
            time.sleep(1.0)
        
        # Try to connect and authorize
        sock, subscribe_response = connect_and_subscribe(host, port, timeout)
        
        if not sock or not subscribe_response:
            print(f"  ❌ Connection failed")
            results.append((addr_name, addr_format, "Connection Failed", None))
            continue
        
        # Try to authorize with this address
        authorized, notify_params, difficulty = authorize_worker(sock, address, password)
        
        if not authorized:
            # Check if it's a connection issue or explicit rejection
            # If we got here, connection worked, so it's likely auth requirements
            print(f"  ⚠️  Authorization failed (may require valid credentials)")
            results.append((addr_name, addr_format, "Unknown ?", None))
            sock.close()
            continue
        
        # Get notify if not received
        if not notify_params:
            notify_params, difficulty = wait_for_mining_notify(sock, timeout)
        
        sock.close()
        
        if not notify_params or len(notify_params) < 9:
            print(f"  ⚠️  Authorized but no block template received")
            results.append((addr_name, addr_format, "Authorized (No Template)", None))
            continue
        
        # Parse outputs
        coinb1 = notify_params[2]
        coinb2 = notify_params[3]
        extranonce1, extranonce2_size = extract_extranonce(subscribe_response)
        outputs = parse_coinbase_outputs(coinb2, coinb1, extranonce1, extranonce2_size)
        
        if not outputs:
            print(f"  ⚠️  Authorized but could not parse outputs")
            results.append((addr_name, addr_format, "Authorized (Parse Error)", None))
            continue
        
        # Verify address in outputs
        found, details = verify_address_in_outputs(outputs, address, chain)
        
        if found:
            print(f"  ✅ Supported and verified in coinbase")
            results.append((addr_name, addr_format, "Supported ✓", details))
        else:
            print(f"  ❌ Address NOT found in coinbase")
            results.append((addr_name, addr_format, "Not Found X", outputs))
        
        print()
    
    # Print summary table
    print("=" * 70)
    print("SUMMARY")
    print("=" * 70)
    print()
    print(f"{'Address Type':<25} {'Format':<20} {'Result':<10}")
    print("-" * 70)
    
    for addr_name, addr_format, status, details in results:
        # Convert status to symbol
        if "Supported ✓" in status:
            symbol = "✓"
        elif "Not Found X" in status:
            symbol = "X"
        elif "Unknown ?" in status:
            symbol = "?"
        elif "Connection Failed" in status:
            symbol = "ERR"
        else:
            symbol = "?"
        
        print(f"{addr_name:<25} {addr_format:<20} {symbol:<10}")
    
    print()
    print("Legend:")
    print("  ✓   = Supported and verified in coinbase")
    print("  X   = Address NOT found in coinbase (WARNING: may not be legitimate!)")
    print("  ?   = Unknown (may require valid mining credentials)")
    print("  ERR = Connection error")
    print()
    
    # Count supported types
    supported_count = sum(1 for _, _, status, _ in results if "Supported ✓" in status)
    not_found_count = sum(1 for _, _, status, _ in results if "Not Found X" in status)
    unknown_count = sum(1 for _, _, status, _ in results if "Unknown ?" in status)
    
    # Show warnings for addresses not found in coinbase
    if not_found_count > 0:
        print("=" * 70)
        print("⚠️  WARNING: ADDRESS NOT FOUND IN COINBASE")
        print("=" * 70)
        print()
        print(f"{not_found_count} address type(s) were authorized but NOT found in the coinbase outputs.")
        print()
        print("This means:")
        print("  • The pool accepted your address for mining")
        print("  • BUT the block reward is NOT going to your address")
        print("  • The pool may be paying to their own address instead")
        print()
        print("⚠️  WARNING: This pool may not be legitimate solo mining!")
        print()
        print("Possible reasons:")
        print("  1. The pool is paying to their own address (not solo mining)")
        print("  2. The pool uses a different payout mechanism")
        print("  3. The test addresses don't match the pool's expected format")
        print()
        print("⚠️  Do NOT mine on this pool until you verify it's legitimate!")
        print("   Try testing with YOUR actual mining address to confirm.")
        print()
        print("Addresses NOT found in coinbase:")
        for addr_name, addr_format, status, outputs in results:
            if "Not Found X" in status:
                print(f"  • {addr_name} ({addr_format})")
                if outputs:
                    print(f"    Coinbase is paying to:")
                    for i, output in enumerate(outputs, 1):
                        if output['value_satoshis'] > 0:
                            addr = hash_to_address(output['address_data'], output['address_type'], chain)
                            if addr and len(addr) > 40:
                                addr = addr[:20] + "..." + addr[-17:]
                            print(f"      Output #{i}: {output['address_type']} → {addr or output['address_type']}")
        print()
        print("=" * 70)
        print()
    
    if supported_count == 0 and unknown_count == 0 and not_found_count == 0:
        print("⚠️  WARNING: No address types were verified!")
        print("   This pool may not support solo mining or has connection issues.")
        return 1
    elif supported_count == 0 and unknown_count > 0:
        print(f"⚠️  Could not verify address types ({unknown_count} unknown).")
        print("   This pool may require valid mining credentials to test.")
        print("   Try testing with your actual mining address and credentials.")
        return 2
    elif supported_count == 0 and not_found_count > 0:
        print(f"⚠️  CRITICAL: {not_found_count} address type(s) NOT found in coinbase!")
        print("   This pool is likely NOT legitimate solo mining.")
        return 1
    elif supported_count < 3:
        print(f"✓ Pool supports {supported_count} address type(s).")
        if unknown_count > 0:
            print(f"  ({unknown_count} type(s) could not be verified)")
        if not_found_count > 0:
            print(f"  ⚠️  {not_found_count} type(s) NOT found in coinbase")
        return 0
    else:
        print(f"✓ Pool supports {supported_count} address type(s).")
        if unknown_count > 0:
            print(f"  ({unknown_count} type(s) could not be verified)")
        if not_found_count > 0:
            print(f"  ⚠️  {not_found_count} type(s) NOT found in coinbase")
        return 0


# Known scam pools: operators that steal miners' hashrate (e.g. handing out
# Bitcoin Cash work while advertising Bitcoin, and paying 100% of any found
# block to an address they control). Matched as a suffix on the hostname so
# that any subdomain ("bch.zsolo.bid", "solo.zsolo.bid") and any port match.
KNOWN_SCAM_POOL_DOMAINS = ['zsolo.bid', 'luckymonster.pro', 'millpools.cc']


def is_known_scam_pool(host: str) -> Optional[str]:
    """
    Return the matched scam-pool base domain if `host` belongs to a known scam
    pool, otherwise None. Matches the registrable domain as a suffix so every
    subdomain is covered.
    """
    h = (host or "").lower().strip().rstrip(".")
    for domain in KNOWN_SCAM_POOL_DOMAINS:
        if h == domain or h.endswith("." + domain):
            return domain
    return None


def print_scam_disclaimer(host: str, matched_domain: str, position: str = "top") -> None:
    """
    Print a clear, non-blocking disclaimer that the pool is a known scam.

    position:
      "top"    - shown before the test runs, so the user is warned up front.
      "bottom" - shown again after results, so the warning isn't lost above a
                 long output and is read in the context of the evidence.
    """
    print("=" * 70)
    print("⚠️  WARNING: KNOWN SCAM POOL")
    print("=" * 70)
    print()
    print(f"The pool '{host}' belongs to '{matched_domain}', a confirmed scam")
    print("operation. This tool is NOT blocking the test - it will run as usual")
    print("so you can see the scam mechanics for yourself.")
    print()
    print("WHAT THESE POOLS DO:")
    print("  • Hand out Bitcoin Cash (BCH) work while advertising Bitcoin (BTC)")
    print("  • Pay 100% of any found block to an address THEY control")
    print("  • Your authorized payout address never appears in the coinbase")
    print("  • Often serve stale templates and never track the live chain tip")
    print()
    if position == "top":
        print("WHAT TO LOOK FOR IN THE RESULTS BELOW:")
        print("  • Verification should FAIL - your address will NOT be found")
        print("  • The single coinbase output pays the operator's own address")
        print("  • In BTC mode the work is actually BCH (wrong chain)")
    else:
        print("As shown above, your address is not in the coinbase - any block you")
        print("find pays the operator, not you.")
    print()
    print("DO NOT MINE ON THIS POOL!")
    print()
    print("For complete analysis and proof, see:")
    print("  https://github.com/mweinberg/stratum-speed-test/tree/main/findings")
    print("=" * 70)
    print()


def main():
    parser = argparse.ArgumentParser(
        description='Verify that a solo mining pool is paying to your address',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  Test pool connectivity (uses random address):
    python3 verify_pool.py solo.atlaspool.io 3333
    python3 verify_pool.py solo.ckpool.org 3333
  
  Verify AtlasPool with your bech32 address (bc1q...):
    python3 verify_pool.py solo.atlaspool.io 3333 bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh
  
  Verify CKPool with your legacy address (1...):
    python3 verify_pool.py solo.ckpool.org 3333 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
  
  Test which address types a pool supports:
    python3 verify_pool.py solo.atlaspool.io 3333 -a
    python3 verify_pool.py solo.ckpool.org 3333 --all-types
  
  Test extranonce1 uniqueness (detect work collisions):
    python3 verify_pool.py solo.atlaspool.io 3333 --test-extranonce
    python3 verify_pool.py solo.ckpool.org 3333 --test-extranonce
  
  Analyze pool architecture (detect proxying):
    python3 verify_pool.py solo-ca.solohash.co.uk 3333 --analyze
    python3 verify_pool.py solo.atlaspool.io 3333 --analyze
  
  Test slow pool with increased timeout and retries:
    python3 verify_pool.py slow-pool.example.com 3333 --timeout 60 --retries 3

Supported address types:
  • P2PKH (Legacy):     1...  (e.g., 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa)
  • P2SH:               3...  (e.g., 3EExK1K1TF3v7zsFtQHt14XqexCwgmXM1y)
  • P2WPKH (SegWit):    bc1q... (e.g., bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh)
  • P2WSH (SegWit):     bc1q... (longer, 62 chars)
  • P2TR (Taproot):     bc1p... (e.g., bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr)

Note: This tool performs a basic verification. For complete security, you should
      also verify the block template against Bitcoin Core's getblocktemplate.
        """
    )
    
    parser.add_argument('host', help='Pool hostname (e.g., solo.atlaspool.io)')
    parser.add_argument('port', type=int, help='Pool port (e.g., 3333)')
    parser.add_argument('address', nargs='?', default=None, 
                        help='Your Bitcoin address (optional - generates random P2WPKH if omitted)')
    parser.add_argument('-a', '--all-types', action='store_true', 
                        help='Test all 5 address types to see which are supported by the pool')
    parser.add_argument('--analyze', action='store_true',
                        help='Analyze pool architecture (detect proxying, measure performance)')
    parser.add_argument('--test-extranonce', action='store_true',
                        help='Test extranonce1 uniqueness across multiple connections')
    parser.add_argument('--username',
                        help='Stratum username sent in mining.authorize. Defaults to your '
                             'address. Some pools (e.g. PowerPool) require an account '
                             'username, optionally with a worker: <username>.<worker> '
                             '(e.g. --username noname or --username noname.test)')
    parser.add_argument('--password', default='x', help='Password (default: x)')
    chain_group = parser.add_mutually_exclusive_group()
    chain_group.add_argument('--bch', action='store_true',
                             help='Verify a Bitcoin Cash (BCH) pool: accept CashAddr '
                                  '(bitcoincash:q.../p...) and legacy addresses, use BCH '
                                  'coinbase inspection, disable SegWit/Taproot types')
    chain_group.add_argument('--testnet4', action='store_true',
                             help='Verify a Bitcoin testnet4 pool: accept testnet addresses '
                                  '(tb1q.../tb1p..., m.../n..., 2...). Testnet3 and signet '
                                  'use the same address encoding, so this flag works for '
                                  'their address format too')
    parser.add_argument('--timeout', type=int, default=30, help='Timeout in seconds (default: 30)')
    parser.add_argument('--retries', type=int, default=2, help='Number of retries for slow pools (default: 2)')
    
    args = parser.parse_args()

    # Chain context: 'bch' with --bch, 'testnet4' with --testnet4, otherwise 'btc'.
    chain = "bch" if args.bch else ("testnet4" if args.testnet4 else "btc")
    unit = chain_unit(chain)
    coin_name = CHAIN_INFO[chain]["name"]

    # Detect known scam pools. We no longer BLOCK the user - the tool should
    # still demonstrate the scam mechanics for educational purposes. Instead we
    # record the match, print a disclaimer up front, and show it again at the
    # end. This applies in BOTH BTC and BCH modes, since these operators are
    # fraudulent regardless of which chain they hand out work for.
    scam_match = is_known_scam_pool(args.host)
    if scam_match:
        print_scam_disclaimer(args.host, scam_match, position="top")
    
    # Validate arguments
    if args.all_types and args.address:
        print("Error: Cannot use both --all-types and specify an address", file=sys.stderr)
        sys.exit(1)
    
    if args.analyze and args.all_types:
        print("Error: Cannot use both --analyze and --all-types", file=sys.stderr)
        sys.exit(1)
    
    if args.test_extranonce and args.all_types:
        print("Error: Cannot use both --test-extranonce and --all-types", file=sys.stderr)
        sys.exit(1)
    
    # Handle --test-extranonce mode
    if args.test_extranonce:
        result = test_extranonce1_uniqueness(args.host, args.port, args.timeout, num_tests=5)
        return 0 if result['status'] != 'critical' else 1
    
    # Handle --analyze mode
    if args.analyze:
        result = analyze_pool_architecture(args.host, args.port, args.timeout)
        return 0 if result['response_times'] else 1
    
    # Handle --all-types mode
    if args.all_types:
        return test_all_address_types(args.host, args.port, args.timeout, args.password, chain)
    
    # Generate random address if none provided
    if not args.address:
        if chain == "bch":
            args.address = generate_random_bch_p2pkh_address()
            addr_label = "P2PKH CashAddr"
        else:
            args.address = generate_random_p2wpkh_address(chain)
            addr_label = "P2WPKH"
        print("=" * 70)
        print(f"No address provided - using random {addr_label} address for testing")
        print("=" * 70)
        print(f"Generated address: {args.address}")
        print()
        print("Note: This is for testing pool connectivity and coinbase parsing.")
        print("      Use your actual address to verify it will receive payouts.")
        print()
    
    # Validate the address (chain-aware)
    is_valid, error_msg = validate_bitcoin_address(args.address, chain)
    if not is_valid:
        print("=" * 70)
        print(f"❌ INVALID {coin_name.upper()} ADDRESS")
        print("=" * 70)
        print()
        print(f"Address: {args.address}")
        print(f"Error:   {error_msg}")
        print()
        print("Please check your address and try again.")
        print()
        print("Valid address formats:")
        if chain == "bch":
            print("  • P2PKH (CashAddr):  bitcoincash:q... (or bare q...)")
            print("  • P2SH  (CashAddr):  bitcoincash:p... (or bare p...)")
            print("  • Legacy P2PKH:      Starts with '1'")
            print("  • Legacy P2SH:       Starts with '3'")
            print("  (SegWit/Taproot bc1... addresses do not exist on Bitcoin Cash)")
        elif chain == "testnet4":
            print("  • P2PKH (Legacy):  Starts with 'm' or 'n'")
            print("  • P2SH:            Starts with '2'")
            print("  • P2WPKH (SegWit): Starts with 'tb1q'")
            print("  • P2WSH (SegWit):  Starts with 'tb1q' (longer)")
            print("  • P2TR (Taproot):  Starts with 'tb1p'")
        else:
            print("  • P2PKH (Legacy):  Starts with '1' (e.g., 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa)")
            print("  • P2SH:            Starts with '3' (e.g., 3EExK1K1TF3v7zsFtQHt14XqexCwgmXM1y)")
            print("  • P2WPKH (SegWit): Starts with 'bc1q' (e.g., bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh)")
            print("  • P2WSH (SegWit):  Starts with 'bc1q' (longer)")
            print("  • P2TR (Taproot):  Starts with 'bc1p'")
        print()
        return 1
    
    username = args.username or args.address
    
    print("=" * 70)
    print("SOLO MINING POOL VERIFICATION")
    print("=" * 70)
    print()
    print("This tool verifies that a solo mining pool is legitimate by:")
    print()
    print("1. CONNECTING as a mining worker to the pool's stratum server")
    print("2. AUTHORIZING with your Bitcoin address as the username")
    print("3. RECEIVING the block template (mining work) from the pool")
    print("4. PARSING the coinbase transaction to see where block rewards go")
    print("5. VERIFYING your address appears in the coinbase outputs")
    print()
    print("WHY THIS MATTERS:")
    reward_hint = describe_reward(chain)
    print(f"In true solo mining, if you find a block, the reward (currently {reward_hint})")
    print("should go directly to YOUR address - not the pool's address. This tool")
    print("confirms the pool is configured correctly by checking the actual block")
    print("template they send to miners.")
    print()
    print("WHAT WE CHECK:")
    print("- The coinbase transaction is the first transaction in every block")
    print("- It contains outputs that specify where the block reward is paid")
    print("- For legitimate solo mining, one output should pay to YOUR address")
    print("- We decode these outputs and verify your address is present")
    print()
    print("RESULTS:")
    print("✅ Address found     - Pool will pay YOU if you find a block (verified!)")
    print("⚠️  Unknown          - Could not verify (pool may require valid credentials)")
    print("❌ Address NOT found - WARNING: Pool may not be legitimate solo mining!")
    print("=" * 70)
    print()
    print(f"Chain:   {coin_name} ({unit})")
    print(f"Pool:    {args.host}:{args.port}")
    print(f"Address: {args.address}")
    if username != args.address:
        print(f"Username: {username}")
    print()
    
    # Step 1: Connect and subscribe
    print("[1/4] Connecting to pool...")
    sock, subscribe_response = connect_and_subscribe(args.host, args.port, args.timeout)
    
    if not sock:
        print("❌ Failed to connect to pool")
        return 1
    
    if not subscribe_response or 'result' not in subscribe_response:
        print("❌ Invalid subscribe response")
        sock.close()
        return 1
    
    print("✓ Connected successfully")
    print(f"    Subscription ID: {subscribe_response.get('id')}")
    
    # Validate and display extranonce1
    print("\n[1.5/5] Validating extranonce1...")
    extranonce1_info = validate_extranonce1(subscribe_response)
    
    if not extranonce1_info['exists'] and not extranonce1_info.get('empty'):
        # Truly malformed/missing subscribe response - cannot proceed.
        print("❌ Extranonce1 missing or invalid")
        for warning in extranonce1_info['warnings']:
            print(f"    ⚠️  {warning}")
        sock.close()
        return 1
    
    if extranonce1_info.get('empty'):
        # Empty but protocol-valid (e.g. PowerPool). Continue - the coinbase
        # reconstructs fine with a zero-length extranonce1.
        print("⚠️  Extranonce1 is empty (continuing)")
        for warning in extranonce1_info['warnings']:
            print(f"    ⚠️  {warning}")
    else:
        print("✓ Extranonce1 received")
        print(f"    Value (hex):     {extranonce1_info['value']}")
        print(f"    Value (int):     {extranonce1_info['as_integer']:,}")
        print(f"    Size:            {extranonce1_info['size_bytes']} bytes ({extranonce1_info['size_bits']} bits)")
        print(f"    Worker capacity: {extranonce1_info['worker_capacity']:,} unique workers")
        
        # Display warnings if any
        if extranonce1_info['warnings']:
            for warning in extranonce1_info['warnings']:
                print(f"    ⚠️  {warning}")
        
        # Status indicator
        if extranonce1_info['status'] == 'good':
            print(f"    Status:          ✓ Good")
        elif extranonce1_info['status'] == 'warning':
            print(f"    Status:          ⚠️  Warning")
        else:
            print(f"    Status:          ❌ Critical")
    
    # Step 2: Authorize
    print("\n[2/5] Authorizing worker...")
    authorized, notify_params, difficulty = authorize_worker(sock, username, args.password)
    
    if not authorized:
        print("❌ Authorization failed")
        if chain == "btc":
            print("    Hint: if this is a Bitcoin Cash pool, re-run with the --bch flag.")
        sock.close()
        return 1
    
    print("✓ Worker authorized")
    
    # Step 3: Wait for mining.notify (if not already received)
    if notify_params:
        print("\n[3/5] Block template received with authorization ✓")
    else:
        print("\n[3/5] Waiting for block template (mining.notify)...")
        print(f"    (timeout: {args.timeout} seconds, retries: {args.retries})")
        
        # Try with retries for slow pools
        for retry in range(args.retries + 1):
            notify_params, diff = wait_for_mining_notify(sock, args.timeout, retry_count=retry)
            if diff is not None:
                difficulty = diff
            if notify_params:
                break
            
            # If not last retry, reconnect and try again
            if retry < args.retries:
                print(f"    Reconnecting for retry {retry + 1}...")
                sock.close()
                
                sock, subscribe_response = connect_and_subscribe(args.host, args.port, args.timeout)
                if not sock:
                    print("❌ Reconnection failed")
                    return 1
                
                authorized, notify_params, diff = authorize_worker(sock, username, args.password)
                if diff is not None:
                    difficulty = diff
                if notify_params:
                    print(f"    ✓ Received on reconnect (retry {retry + 1})")
                    break
    
    sock.close()
    
    if not notify_params:
        print(f"❌ Did not receive mining.notify after {args.retries + 1} attempts")
        print("    This pool may be very slow or not responding properly.")
        print("    Try increasing --timeout or --retries, or test a different pool.")
        return 1
    
    print("✓ Received block template")
    
    # Display difficulty if captured
    if difficulty is not None:
        print(f"    Pool difficulty: {difficulty:,.0f}")
    
    # Parse notify params
    # Format: [job_id, prevhash, coinb1, coinb2, merkle_branch, version, nbits, ntime, clean_jobs]
    if len(notify_params) < 9:
        print(f"❌ Invalid notify format (expected 9 params, got {len(notify_params)})")
        return 1
    
    job_id = notify_params[0]
    prevhash = notify_params[1]
    coinb1 = notify_params[2]
    coinb2 = notify_params[3]
    
    print(f"    Job ID: {job_id}")
    print(f"    Previous block: {prevhash[:16]}...{prevhash[-16:]}")
    print(f"    Coinbase part 1 length: {len(coinb1)} chars")
    print(f"    Coinbase part 2 length: {len(coinb2)} chars")
    
    # Parse coinbase script for block height and pool signature.
    print("\n[4/5] Parsing coinbase script (block height & pool signature)...")

    # Reconstruct the full coinbase (coinb1 + extranonce1 + extranonce2 + coinb2)
    # and read the input scriptSig deterministically. This works regardless of
    # where the pool splits coinb1/coinb2 (some pools split mid-script or even
    # let the outputs straddle the boundary, which breaks coinb2-only
    # heuristics).
    extranonce1, extranonce2_size = extract_extranonce(subscribe_response)
    sig_info = extract_coinbase_signature(coinb1, coinb2, extranonce1, extranonce2_size)

    if 'error' in sig_info:
        print(f"    ⚠️  Could not parse coinbase script: {sig_info['error']}")
    else:
        if sig_info['block_height'] is not None:
            print(f"    Block height: {sig_info['block_height']:,}")

        if sig_info['readable_strings']:
            print(f"    Pool signature: {', '.join(sig_info['readable_strings'])}")

        # Show the full signature ASCII if it carries meaningful content.
        ascii_text = sig_info['signature_ascii']
        readable_portion = ''.join(c for c in ascii_text if c.isprintable() and c != '.')
        if len(readable_portion) >= 3:
            print(f"    Script signature (ASCII): {ascii_text[:80]}")
            if len(ascii_text) > 80:
                print(f"                              {ascii_text[80:160]}")
    
    # Step 5: Parse and verify coinbase outputs
    print("\n[5/5] Parsing coinbase transaction outputs...")
    
    # Reconstruct the full coinbase (coinb1 + extranonce1 + extranonce2 + coinb2)
    # and parse its outputs deterministically.
    extranonce1, extranonce2_size = extract_extranonce(subscribe_response)
    outputs = parse_coinbase_outputs(coinb2, coinb1, extranonce1, extranonce2_size)
    
    if not outputs:
        print("❌ Could not parse coinbase outputs")
        print("\nCoinbase hex (first 200 chars):")
        print(f"  {coinb1 + coinb2[:200]}...")
        return 1
    
    print(f"    Found {len(outputs)} output(s) in coinbase:")
    print()
    
    # Calculate total value (excluding OP_RETURN which has 0 value)
    total_value = sum(o['value_satoshis'] for o in outputs)
    
    for i, output in enumerate(outputs, 1):
        print(f"    Output #{i}:")
        
        # Show amount with percentage
        value_btc = output['value_btc']
        value_sats = output['value_satoshis']
        
        if total_value > 0 and value_sats > 0:
            percentage = (value_sats / total_value) * 100
            print(f"      Amount:  {value_btc:.8f} {unit} ({value_sats:,} sats) - {percentage:.2f}%")
        else:
            print(f"      Amount:  {value_btc:.8f} {unit} ({value_sats:,} sats)")
        
        print(f"      Type:    {output['address_type']}")
        
        if output['address_type'] == 'OP_RETURN':
            # Show OP_RETURN data (usually witness commitment or pool metadata)
            data_hex = output['address_data']
            print(f"      Purpose: Witness commitment (SegWit) or pool metadata")
            print(f"      Data:    {data_hex[:60]}{'...' if len(data_hex) > 60 else ''}")
            # Try to decode as ASCII
            try:
                data_bytes = bytes.fromhex(data_hex)
                ascii_text = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data_bytes)
                if ascii_text.strip('.'):
                    print(f"      ASCII:   {ascii_text[:60]}")
            except:
                pass
        elif output['address_type'] != 'unknown':
            # Show both hash and readable address
            print(f"      Hash:    {output['address_data']}")
            address = hash_to_address(output['address_data'], output['address_type'], chain)
            if address and address != output['address_data']:
                print(f"      Address: {address}")
        else:
            # Unknown script type - show raw hex
            print(f"      Script:  {output['address_data'][:60]}{'...' if len(output['address_data']) > 60 else ''}")
        
        print()
    
    # Show summary if multiple paying outputs
    paying_outputs = [o for o in outputs if o['value_satoshis'] > 0]
    if len(paying_outputs) > 1:
        # Determine which output is the user's. Uses the same decoder as
        # verify_address_in_outputs so every chain (BTC, BCH, testnet4) is
        # handled in one place.
        _addr_type, user_hash, _err = decode_user_address(args.address, chain)

        print("    " + "=" * 66)
        print("    PAYOUT BREAKDOWN:")
        pool_fee_pct = None
        for i, output in enumerate(outputs, 1):
            if output['value_satoshis'] > 0:
                percentage = (output['value_satoshis'] / total_value) * 100
                addr = hash_to_address(output['address_data'], output['address_type'], chain)
                # Determine label
                label = ""
                if user_hash and output['address_data'].lower() == user_hash.lower():
                    label = " (you)"
                elif len(paying_outputs) == 2:
                    label = " (pool fee)"
                    pool_fee_pct = percentage
                print(f"      Output #{i}: {percentage:5.2f}% → {addr or output['address_type']}{label}")
        print("    " + "=" * 66)
        if pool_fee_pct is not None:
            print(f"    Pool fee: {pool_fee_pct:.2f}%")
        print()
    
    # Verify if user's address is in the outputs
    found, details = verify_address_in_outputs(outputs, args.address, chain)
    
    print("=" * 70)
    if found:
        print("✅ VERIFICATION PASSED - YOUR ADDRESS FOUND!")
        print("=" * 70)
        print(f"\n{details}")
        print(f"\nYour address ({args.address}) is in the coinbase outputs.")
        print("This pool is paying directly to your address.")
        print("\n✓ This is legitimate solo mining!")
        print("\n⚠️  Note: This verifies the block template. Always monitor actual")
        print("   payouts to ensure the pool is functioning correctly.")
        if scam_match:
            print()
            print_scam_disclaimer(args.host, scam_match, position="bottom")
        return 0
    else:
        print("❌ VERIFICATION FAILED - ADDRESS NOT FOUND")
        print("=" * 70)
        print(f"\n{details}")
        print(f"\nYour address ({args.address}) was NOT found in the coinbase outputs.")
        print("\nThe coinbase is paying to:")
        for i, output in enumerate(outputs, 1):
            if output['address_type'] not in ['OP_RETURN', 'unknown']:
                address = hash_to_address(output['address_data'], output['address_type'], chain)
                if address and address != output['address_data']:
                    print(f"  Output #{i}: {output['address_type']} → {address}")
                else:
                    print(f"  Output #{i}: {output['address_type']} {output['address_data']}")
        print("\n⚠️  WARNING: This pool may not be legitimate solo mining!")
        print("\nPossible reasons:")
        print("  1. The pool is paying to their own address (not solo mining)")
        print("  2. You provided the wrong address or format")
        print("  3. The pool uses a different payout mechanism")
        print("\n⚠️  Do NOT mine on this pool until you verify it's legitimate!")
        if scam_match:
            print()
            print_scam_disclaimer(args.host, scam_match, position="bottom")
        return 1


if __name__ == "__main__":
    sys.exit(main())
