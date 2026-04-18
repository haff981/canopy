"""
RepuChain RPC Test - On-chain Reputation & Endorsement System

Tests the full flow:
1. Create accounts in keystore
2. Register profiles on-chain
3. Endorse each other's skills
4. Query reputation scores

Run with: python repuchain_test.py
"""

import os, sys, time, json, secrets, base64
from dataclasses import dataclass
import urllib.request, urllib.error

sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'proto'))

from google.protobuf import any_pb2
import tx_pb2
from blspy import PrivateKey, BasicSchemeMPL

# Configuration
QUERY_RPC_URL = "http://localhost:50002"
ADMIN_RPC_URL = "http://localhost:50003"
NETWORK_ID = 1
CHAIN_ID = 1
TEST_PASSWORD = "testpassword123"


@dataclass
class KeyGroup:
    address: str
    public_key: str
    private_key: str


def random_suffix() -> str:
    return secrets.token_hex(4)

def hex_to_base64(hex_str: str) -> str:
    return base64.b64encode(bytes.fromhex(hex_str)).decode('utf-8')

def hex_to_bytes(hex_str: str) -> bytes:
    return bytes.fromhex(hex_str)

def bytes_to_hex(b: bytes) -> str:
    return b.hex()

def post_raw_json(url: str, json_body: str) -> str:
    req = urllib.request.Request(
        url,
        data=json_body.encode('utf-8'),
        headers={'Content-Type': 'application/json'},
        method='POST'
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            return response.read().decode('utf-8')
    except urllib.error.HTTPError as e:
        error_body = e.read().decode('utf-8') if e.fp else str(e)
        raise Exception(f"HTTP {e.code}: {error_body}")

def keystore_new_key(rpc_url: str, nickname: str, password: str) -> str:
    req_json = json.dumps({"nickname": nickname, "password": password})
    resp_body = post_raw_json(f"{rpc_url}/v1/admin/keystore-new-key", req_json)
    return json.loads(resp_body)

def keystore_get_key(rpc_url: str, address: str, password: str) -> KeyGroup:
    req_json = json.dumps({"address": address, "password": password})
    resp_body = post_raw_json(f"{rpc_url}/v1/admin/keystore-get", req_json)
    parsed = json.loads(resp_body)
    return KeyGroup(
        address=parsed.get('address') or parsed.get('Address') or address,
        public_key=parsed.get('publicKey') or parsed.get('PublicKey') or parsed.get('public_key'),
        private_key=parsed.get('privateKey') or parsed.get('PrivateKey') or parsed.get('private_key'),
    )

def get_height(rpc_url: str) -> int:
    resp_body = post_raw_json(f"{rpc_url}/v1/query/height", "{}")
    result = json.loads(resp_body)
    return result.get('height', 0)

def get_account(rpc_url: str, address: str) -> dict:
    req_json = json.dumps({"address": address})
    resp_body = post_raw_json(f"{rpc_url}/v1/query/account", req_json)
    return json.loads(resp_body)

def wait_for_tx(rpc_url: str, sender_addr: str, tx_hash: str, timeout_sec: float = 30) -> bool:
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        try:
            req_json = json.dumps({"address": sender_addr, "perPage": 20})
            resp_body = post_raw_json(f"{rpc_url}/v1/query/txs-by-sender", req_json)
            result = json.loads(resp_body)
            for tx in result.get('results', []):
                if tx.get('txHash') == tx_hash:
                    return True
        except Exception:
            pass
        time.sleep(1)
    return False

def sign_bls(private_key_hex: str, message: bytes) -> bytes:
    sk = PrivateKey.from_bytes(hex_to_bytes(private_key_hex))
    signature = BasicSchemeMPL.sign(sk, message)
    return bytes(signature)

def build_sign_and_send_tx(
    rpc_url: str, signer_key: KeyGroup, msg_type: str,
    msg_type_url: str, msg_bytes: bytes,
    fee: int, network_id: int, chain_id: int, height: int
) -> str:
    tx_time = int(time.time() * 1_000_000)

    # Build sign bytes
    any_msg = any_pb2.Any()
    any_msg.type_url = msg_type_url
    any_msg.value = msg_bytes

    tx = tx_pb2.Transaction()
    tx.message_type = msg_type
    tx.msg.CopyFrom(any_msg)
    tx.created_height = height
    tx.time = tx_time
    tx.fee = fee
    tx.network_id = network_id
    tx.chain_id = chain_id
    sign_bytes = tx.SerializeToString()

    # Sign
    signature = sign_bls(signer_key.private_key, sign_bytes)
    pub_key_bytes = hex_to_bytes(signer_key.public_key)

    # Build JSON tx - use msgTypeUrl/msgBytes for custom types
    tx_json = {
        'type': msg_type,
        'msgTypeUrl': msg_type_url,
        'msgBytes': bytes_to_hex(msg_bytes),
        'signature': {
            'publicKey': bytes_to_hex(pub_key_bytes),
            'signature': bytes_to_hex(signature),
        },
        'time': tx_time,
        'createdHeight': height,
        'fee': fee,
        'memo': '',
        'networkID': network_id,
        'chainID': chain_id,
    }

    # For 'send' type, use msg field instead
    if msg_type == 'send':
        tx_json.pop('msgTypeUrl')
        tx_json.pop('msgBytes')
        # Parse the send message back to JSON
        send_msg = tx_pb2.MessageSend()
        send_msg.ParseFromString(msg_bytes)
        tx_json['msg'] = {
            'fromAddress': hex_to_base64(bytes_to_hex(send_msg.from_address)),
            'toAddress': hex_to_base64(bytes_to_hex(send_msg.to_address)),
            'amount': send_msg.amount,
        }

    resp_body = post_raw_json(f"{rpc_url}/v1/tx", json.dumps(tx_json, indent=2))
    return json.loads(resp_body)


def send_register_tx(rpc_url, signer_key, display_name, bio, fee, network_id, chain_id, height):
    """Register a user profile on-chain."""
    msg = tx_pb2.MessageRegister()
    msg.from_address = hex_to_bytes(signer_key.address)
    msg.display_name = display_name
    msg.bio = bio
    msg_bytes = msg.SerializeToString()

    return build_sign_and_send_tx(
        rpc_url, signer_key, 'register',
        'type.googleapis.com/types.MessageRegister',
        msg_bytes, fee, network_id, chain_id, height
    )


def send_endorse_tx(rpc_url, signer_key, to_address, score, skill_tag, fee, network_id, chain_id, height):
    """Endorse another user's skill on-chain."""
    msg = tx_pb2.MessageEndorse()
    msg.from_address = hex_to_bytes(signer_key.address)
    msg.to_address = hex_to_bytes(to_address)
    msg.score = score
    msg.skill_tag = skill_tag
    msg_bytes = msg.SerializeToString()

    return build_sign_and_send_tx(
        rpc_url, signer_key, 'endorse',
        'type.googleapis.com/types.MessageEndorse',
        msg_bytes, fee, network_id, chain_id, height
    )


def send_faucet_tx(rpc_url, signer_key, recipient_addr, amount, fee, network_id, chain_id, height):
    """Use faucet to mint test tokens."""
    msg = tx_pb2.MessageFaucet()
    msg.signer_address = hex_to_bytes(signer_key.address)
    msg.recipient_address = hex_to_bytes(recipient_addr)
    msg.amount = amount
    msg_bytes = msg.SerializeToString()

    return build_sign_and_send_tx(
        rpc_url, signer_key, 'faucet',
        'type.googleapis.com/types.MessageFaucet',
        msg_bytes, fee, network_id, chain_id, height
    )


def send_send_tx(rpc_url, signer_key, to_addr, amount, fee, network_id, chain_id, height):
    """Send tokens."""
    msg = tx_pb2.MessageSend()
    msg.from_address = hex_to_bytes(signer_key.address)
    msg.to_address = hex_to_bytes(to_addr)
    msg.amount = amount
    msg_bytes = msg.SerializeToString()

    return build_sign_and_send_tx(
        rpc_url, signer_key, 'send',
        'type.googleapis.com/types.MessageSend',
        msg_bytes, fee, network_id, chain_id, height
    )


def test_repuchain():
    """Main RepuChain test flow."""
    print("=" * 60)
    print("  RepuChain - On-chain Reputation & Endorsement System")
    print("=" * 60)

    suffix = random_suffix()
    fee = 10000

    # Step 1: Create accounts
    print("\n[Step 1] Creating accounts...")
    alice_addr = keystore_new_key(ADMIN_RPC_URL, f"alice_{suffix}", TEST_PASSWORD)
    bob_addr = keystore_new_key(ADMIN_RPC_URL, f"bob_{suffix}", TEST_PASSWORD)
    carol_addr = keystore_new_key(ADMIN_RPC_URL, f"carol_{suffix}", TEST_PASSWORD)
    print(f"  Alice: {alice_addr}")
    print(f"  Bob:   {bob_addr}")
    print(f"  Carol: {carol_addr}")

    alice_key = keystore_get_key(ADMIN_RPC_URL, alice_addr, TEST_PASSWORD)
    bob_key = keystore_get_key(ADMIN_RPC_URL, bob_addr, TEST_PASSWORD)
    carol_key = keystore_get_key(ADMIN_RPC_URL, carol_addr, TEST_PASSWORD)

    # Step 2: Fund accounts via faucet
    print("\n[Step 2] Funding accounts via faucet...")
    height = get_height(QUERY_RPC_URL)
    for name, key, addr in [("Alice", alice_key, alice_addr), ("Bob", bob_key, bob_addr), ("Carol", carol_key, carol_addr)]:
        tx_hash = send_faucet_tx(QUERY_RPC_URL, key, addr, 1000000000, fee, NETWORK_ID, CHAIN_ID, height)
        print(f"  {name} faucet tx: {tx_hash}")
        time.sleep(2)

    height = get_height(QUERY_RPC_URL)
    time.sleep(3)

    # Step 3: Register profiles
    print("\n[Step 3] Registering profiles on-chain...")
    height = get_height(QUERY_RPC_URL)

    tx_hash = send_register_tx(QUERY_RPC_URL, alice_key, "Alice", "Web3 developer & builder", fee, NETWORK_ID, CHAIN_ID, height)
    print(f"  Alice registered: {tx_hash}")
    time.sleep(3)

    height = get_height(QUERY_RPC_URL)
    tx_hash = send_register_tx(QUERY_RPC_URL, bob_key, "Bob", "DeFi researcher", fee, NETWORK_ID, CHAIN_ID, height)
    print(f"  Bob registered: {tx_hash}")
    time.sleep(3)

    height = get_height(QUERY_RPC_URL)
    tx_hash = send_register_tx(QUERY_RPC_URL, carol_key, "Carol", "Smart contract auditor", fee, NETWORK_ID, CHAIN_ID, height)
    print(f"  Carol registered: {tx_hash}")
    time.sleep(3)

    # Step 4: Endorse skills
    print("\n[Step 4] Endorsing skills...")

    # Alice endorses Bob's coding skill with score 5
    height = get_height(QUERY_RPC_URL)
    tx_hash = send_endorse_tx(QUERY_RPC_URL, alice_key, bob_addr, 5, "coding", fee, NETWORK_ID, CHAIN_ID, height)
    print(f"  Alice -> Bob (coding: 5): {tx_hash}")
    time.sleep(3)

    # Carol endorses Bob's coding skill with score 4
    height = get_height(QUERY_RPC_URL)
    tx_hash = send_endorse_tx(QUERY_RPC_URL, carol_key, bob_addr, 4, "coding", fee, NETWORK_ID, CHAIN_ID, height)
    print(f"  Carol -> Bob (coding: 4): {tx_hash}")
    time.sleep(3)

    # Bob endorses Alice's design skill with score 4
    height = get_height(QUERY_RPC_URL)
    tx_hash = send_endorse_tx(QUERY_RPC_URL, bob_key, alice_addr, 4, "design", fee, NETWORK_ID, CHAIN_ID, height)
    print(f"  Bob -> Alice (design: 4): {tx_hash}")
    time.sleep(3)

    # Carol endorses Alice's trading skill with score 3
    height = get_height(QUERY_RPC_URL)
    tx_hash = send_endorse_tx(QUERY_RPC_URL, carol_key, alice_addr, 3, "trading", fee, NETWORK_ID, CHAIN_ID, height)
    print(f"  Carol -> Alice (trading: 3): {tx_hash}")
    time.sleep(3)

    # Bob endorses Carol's security skill with score 5
    height = get_height(QUERY_RPC_URL)
    tx_hash = send_endorse_tx(QUERY_RPC_URL, bob_key, carol_addr, 5, "security", fee, NETWORK_ID, CHAIN_ID, height)
    print(f"  Bob -> Carol (security: 5): {tx_hash}")
    time.sleep(3)

    # Step 5: Update endorsement (Alice updates Bob's score from 5 to 3)
    print("\n[Step 5] Updating endorsement (Alice updates Bob's coding score 5->3)...")
    height = get_height(QUERY_RPC_URL)
    tx_hash = send_endorse_tx(QUERY_RPC_URL, alice_key, bob_addr, 3, "coding", fee, NETWORK_ID, CHAIN_ID, height)
    print(f"  Alice -> Bob (coding: 3, updated): {tx_hash}")
    time.sleep(3)

    # Step 6: Query final reputation scores
    print("\n[Step 6] Final reputation scores:")
    print("-" * 60)
    for name, addr in [("Alice", alice_addr), ("Bob", bob_addr), ("Carol", carol_addr)]:
        account = get_account(QUERY_RPC_URL, addr)
        rep_score = account.get('reputationScore', 0)
        endorse_count = account.get('endorsementCount', 0)
        display_name = account.get('displayName', '')
        amount = account.get('amount', 0)
        print(f"  {display_name or name}:")
        print(f"    Reputation Score: {rep_score}")
        print(f"    Endorsements:     {endorse_count}")
        print(f"    Balance:          {amount}")

    print("\n" + "=" * 60)
    print("  RepuChain test completed!")
    print("=" * 60)

    # Print verification commands
    print("\n--- Manual Verification Commands ---")
    print(f"curl -X POST {QUERY_RPC_URL}/v1/query/account -H 'Content-Type: application/json' -d '{{\"address\": \"{alice_addr}\"}}'")
    print(f"curl -X POST {QUERY_RPC_URL}/v1/query/account -H 'Content-Type: application/json' -d '{{\"address\": \"{bob_addr}\"}}'")
    print(f"curl -X POST {QUERY_RPC_URL}/v1/query/account -H 'Content-Type: application/json' -d '{{\"address\": \"{carol_addr}\"}}'")


if __name__ == "__main__":
    try:
        test_repuchain()
        sys.exit(0)
    except Exception as e:
        print(f"\nTest failed: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
