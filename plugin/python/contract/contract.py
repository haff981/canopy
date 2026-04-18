"""
RepuChain - On-Chain Reputation & Endorsement System for Canopy Network

A plugin that allows users to register profiles and endorse each other's skills
on-chain, building a decentralized reputation system.

Custom Transaction Types:
  - send: Standard token transfer
  - endorse: Peer-to-peer skill endorsement (1-5 score)
  - register: Register/update user profile on-chain
"""

import random
import struct
from typing import Optional, Dict, Any, Union, Protocol, TYPE_CHECKING

if TYPE_CHECKING:
    from .plugin import Plugin, Config

# Import proto types
from .proto import (
    PluginCheckRequest,
    PluginCheckResponse,
    PluginDeliverRequest,
    PluginDeliverResponse,
    PluginGenesisRequest,
    PluginGenesisResponse,
    PluginBeginRequest,
    PluginBeginResponse,
    PluginEndRequest,
    PluginEndResponse,
    MessageSend,
    MessageEndorse,
    MessageRegister,
    PluginKeyRead,
    PluginStateReadRequest,
    PluginStateWriteRequest,
    PluginSetOp,
    PluginDeleteOp,
    PluginFSMConfig,
    FeeParams,
    Account,
    Pool,
)
from .proto import account_pb2, event_pb2, plugin_pb2, tx_pb2
from google.protobuf import any_pb2

from .error import (
    PluginError,
    err_invalid_address,
    err_invalid_amount,
    err_insufficient_funds,
    err_tx_fee_below_state_limit,
    err_invalid_message_cast,
    err_unmarshal,
)


# Plugin configuration
CONTRACT_CONFIG = {
    "name": "repuchain_plugin",
    "id": 1,
    "version": 1,
    "supported_transactions": ["send", "endorse", "register"],
    "transaction_type_urls": [
        "type.googleapis.com/types.MessageSend",
        "type.googleapis.com/types.MessageEndorse",
        "type.googleapis.com/types.MessageRegister",
    ],
    "event_type_urls": [],
    "file_descriptor_protos": [
        any_pb2.DESCRIPTOR.serialized_pb,
        account_pb2.DESCRIPTOR.serialized_pb,
        event_pb2.DESCRIPTOR.serialized_pb,
        plugin_pb2.DESCRIPTOR.serialized_pb,
        tx_pb2.DESCRIPTOR.serialized_pb,
    ],
}


# State key prefixes
ACCOUNT_PREFIX = b"\x01"
POOL_PREFIX = b"\x02"
PARAMS_PREFIX = b"\x07"
ENDORSE_PREFIX = b"\x03"  # New: endorsement records


# Key generation functions

def join_len_prefix(*items: Optional[bytes]) -> bytes:
    """Join byte arrays with length prefixes."""
    result = bytearray()
    for item in items:
        if not item:
            continue
        if len(item) > 255:
            raise ValueError(f"Item too long: {len(item)} bytes (max 255)")
        result.append(len(item))
        result.extend(item)
    return bytes(result)


def format_uint64(value: Union[int, str]) -> bytes:
    """Format uint64 as big-endian bytes."""
    if isinstance(value, str):
        value = int(value)
    if not isinstance(value, int) or value < 0 or value >= (1 << 64):
        raise ValueError(f"Invalid uint64 value: {value}")
    return struct.pack('>Q', value)


def key_for_account(address: bytes) -> bytes:
    """Generate state database key for an account."""
    return join_len_prefix(ACCOUNT_PREFIX, address)


def key_for_fee_params() -> bytes:
    """Generate state database key for fee parameters."""
    return join_len_prefix(PARAMS_PREFIX, b"/f/")


def key_for_fee_pool(chain_id: int) -> bytes:
    """Generate state database key for fee pool."""
    return join_len_prefix(POOL_PREFIX, format_uint64(chain_id))


def key_for_endorsement(from_addr: bytes, to_addr: bytes) -> bytes:
    """Generate state database key for an endorsement record.
    Key format: [ENDORSE_PREFIX][from_addr][to_addr]
    This allows one endorsement per (from, to) pair.
    """
    return join_len_prefix(ENDORSE_PREFIX, from_addr, to_addr)


# Proto marshal/unmarshal utilities

def marshal(message: Any) -> bytes:
    """Marshal object to protobuf bytes."""
    try:
        if hasattr(message, 'SerializeToString'):
            return message.SerializeToString()
        raise ValueError("Message does not support serialization")
    except Exception as err:
        raise err_unmarshal(err)


def unmarshal(message_type: Any, data: Optional[bytes]) -> Optional[Any]:
    """Unmarshal bytes to protobuf message."""
    if not data:
        return None
    try:
        if hasattr(message_type, 'FromString'):
            return message_type.FromString(data)
        raise ValueError("Message type does not support deserialization")
    except Exception as err:
        raise err_unmarshal(err)


class Contract:
    """
    RepuChain Contract - On-chain reputation and endorsement system.
    """

    def __init__(
        self,
        config: Optional["Config"] = None,
        fsm_config: Optional[PluginFSMConfig] = None,
        plugin: Optional["Plugin"] = None,
        fsm_id: Optional[int] = None,
    ):
        self.config = config
        self.fsm_config = fsm_config
        self.plugin = plugin
        self.fsm_id = fsm_id

    def genesis(self, request: PluginGenesisRequest) -> PluginGenesisResponse:
        """Genesis implements logic to import a json file to create the state at height 0."""
        return PluginGenesisResponse()

    def begin_block(self, request: PluginBeginRequest) -> PluginBeginResponse:
        """BeginBlock is code that is executed at the start of applying the block."""
        return PluginBeginResponse()

    async def check_tx(self, request: PluginCheckRequest) -> PluginCheckResponse:
        """CheckTx is code that is executed to statelessly validate a transaction."""
        try:
            if not self.plugin or not self.config:
                raise PluginError(1, "plugin", "plugin or config not initialized")

            # Validate fee - read fee params from state
            resp = await self.plugin.state_read(
                self,
                PluginStateReadRequest(
                    keys=[PluginKeyRead(query_id=random.randint(0, 2**53), key=key_for_fee_params())]
                ),
            )

            if resp.HasField("error"):
                response = PluginCheckResponse()
                response.error.CopyFrom(resp.error)
                return response

            # Convert bytes into fee parameters
            if not resp.results or not resp.results[0].entries:
                raise PluginError(1, "plugin", "Fee parameters not found")

            fee_params_bytes = resp.results[0].entries[0].value
            min_fees = unmarshal(FeeParams, fee_params_bytes)
            if not min_fees:
                raise PluginError(1, "plugin", "Failed to decode fee parameters")

            # Get the message and handle by type
            type_url = request.tx.msg.type_url

            if type_url.endswith("/types.MessageSend"):
                # Check minimum fee for send
                if request.tx.fee < min_fees.send_fee:
                    raise err_tx_fee_below_state_limit()
                msg = MessageSend()
                msg.ParseFromString(request.tx.msg.value)
                return self._check_message_send(msg)

            elif type_url.endswith("/types.MessageEndorse"):
                # Check minimum fee for endorse
                if request.tx.fee < min_fees.vote_fee:
                    raise err_tx_fee_below_state_limit()
                msg = MessageEndorse()
                msg.ParseFromString(request.tx.msg.value)
                return self._check_message_endorse(msg)

            elif type_url.endswith("/types.MessageRegister"):
                # Check minimum fee for register
                if request.tx.fee < min_fees.register_fee:
                    raise err_tx_fee_below_state_limit()
                msg = MessageRegister()
                msg.ParseFromString(request.tx.msg.value)
                return self._check_message_register(msg)

            else:
                raise err_invalid_message_cast()

        except PluginError as e:
            response = PluginCheckResponse()
            response.error.code = e.code
            response.error.module = e.module
            response.error.msg = e.msg
            return response
        except Exception as err:
            response = PluginCheckResponse()
            response.error.code = 1
            response.error.module = "plugin"
            response.error.msg = str(err)
            return response

    async def deliver_tx(self, request: PluginDeliverRequest) -> PluginDeliverResponse:
        """DeliverTx is code that is executed to apply a transaction."""
        try:
            # Get the message and handle by type
            type_url = request.tx.msg.type_url

            if type_url.endswith("/types.MessageSend"):
                msg = MessageSend()
                msg.ParseFromString(request.tx.msg.value)
                return await self._deliver_message_send(msg, request.tx.fee)

            elif type_url.endswith("/types.MessageEndorse"):
                msg = MessageEndorse()
                msg.ParseFromString(request.tx.msg.value)
                return await self._deliver_message_endorse(msg, request.tx.fee)

            elif type_url.endswith("/types.MessageRegister"):
                msg = MessageRegister()
                msg.ParseFromString(request.tx.msg.value)
                return await self._deliver_message_register(msg, request.tx.fee)

            else:
                raise err_invalid_message_cast()

        except PluginError as e:
            response = PluginDeliverResponse()
            response.error.code = e.code
            response.error.module = e.module
            response.error.msg = e.msg
            return response
        except Exception as err:
            response = PluginDeliverResponse()
            response.error.code = 1
            response.error.module = "plugin"
            response.error.msg = str(err)
            return response

    def end_block(self, request: PluginEndRequest) -> PluginEndResponse:
        """EndBlock is code that is executed at the end of applying the block."""
        return PluginEndResponse()

    # ========== MessageSend handlers (unchanged) ==========

    def _check_message_send(self, msg: MessageSend) -> PluginCheckResponse:
        """CheckMessageSend statelessly validates a 'send' message."""
        if len(msg.from_address) != 20:
            raise err_invalid_address()
        if len(msg.to_address) != 20:
            raise err_invalid_address()
        if msg.amount == 0:
            raise err_invalid_amount()

        response = PluginCheckResponse()
        response.recipient = msg.to_address
        response.authorized_signers.append(msg.from_address)
        return response

    async def _deliver_message_send(self, msg: MessageSend, fee: int) -> PluginDeliverResponse:
        """DeliverMessageSend handles a 'send' message."""
        if not self.plugin or not self.config:
            raise PluginError(1, "plugin", "plugin or config not initialized")

        from_query_id = random.randint(0, 2**53)
        to_query_id = random.randint(0, 2**53)
        fee_query_id = random.randint(0, 2**53)

        from_key = key_for_account(msg.from_address)
        to_key = key_for_account(msg.to_address)
        fee_pool_key = key_for_fee_pool(self.config.chain_id)

        response = await self.plugin.state_read(
            self,
            PluginStateReadRequest(
                keys=[
                    PluginKeyRead(query_id=fee_query_id, key=fee_pool_key),
                    PluginKeyRead(query_id=from_query_id, key=from_key),
                    PluginKeyRead(query_id=to_query_id, key=to_key),
                ]
            ),
        )

        if response.HasField("error"):
            result = PluginDeliverResponse()
            result.error.CopyFrom(response.error)
            return result

        from_bytes = None
        to_bytes = None
        fee_pool_bytes = None

        for resp in response.results:
            if resp.query_id == from_query_id:
                from_bytes = resp.entries[0].value if resp.entries else None
            elif resp.query_id == to_query_id:
                to_bytes = resp.entries[0].value if resp.entries else None
            elif resp.query_id == fee_query_id:
                fee_pool_bytes = resp.entries[0].value if resp.entries else None

        amount_to_deduct = msg.amount + fee

        from_account = unmarshal(Account, from_bytes) if from_bytes else Account()
        to_account = unmarshal(Account, to_bytes) if to_bytes else Account()
        fee_pool = unmarshal(Pool, fee_pool_bytes) if fee_pool_bytes else Pool()

        if from_account.amount < amount_to_deduct:
            raise err_insufficient_funds()

        if from_key == to_key:
            to_account = from_account

        from_account.amount -= amount_to_deduct
        fee_pool.amount += fee
        to_account.amount += msg.amount

        from_bytes_new = marshal(from_account)
        to_bytes_new = marshal(to_account)
        fee_pool_bytes_new = marshal(fee_pool)

        if from_account.amount == 0:
            write_resp = await self.plugin.state_write(
                self,
                PluginStateWriteRequest(
                    sets=[
                        PluginSetOp(key=fee_pool_key, value=fee_pool_bytes_new),
                        PluginSetOp(key=to_key, value=to_bytes_new),
                    ],
                    deletes=[PluginDeleteOp(key=from_key)],
                ),
            )
        else:
            write_resp = await self.plugin.state_write(
                self,
                PluginStateWriteRequest(
                    sets=[
                        PluginSetOp(key=fee_pool_key, value=fee_pool_bytes_new),
                        PluginSetOp(key=to_key, value=to_bytes_new),
                        PluginSetOp(key=from_key, value=from_bytes_new),
                    ],
                ),
            )

        result = PluginDeliverResponse()
        if write_resp.HasField("error"):
            result.error.CopyFrom(write_resp.error)
        return result

    # ========== MessageEndorse handlers (NEW) ==========

    def _check_message_endorse(self, msg: MessageEndorse) -> PluginCheckResponse:
        """CheckMessageEndorse statelessly validates an 'endorse' message.

        Rules:
        - Endorser and target must be valid 20-byte addresses
        - Cannot endorse yourself
        - Score must be 1-5
        - Skill tag must not be empty
        """
        if len(msg.from_address) != 20:
            raise err_invalid_address()
        if len(msg.to_address) != 20:
            raise err_invalid_address()
        if msg.from_address == msg.to_address:
            raise PluginError(10, "endorse", "Cannot endorse yourself")
        if msg.score < 1 or msg.score > 5:
            raise PluginError(11, "endorse", "Score must be between 1 and 5")
        if not msg.skill_tag or len(msg.skill_tag) == 0:
            raise PluginError(12, "endorse", "Skill tag is required")

        response = PluginCheckResponse()
        response.recipient = msg.to_address
        response.authorized_signers.append(msg.from_address)
        return response

    async def _deliver_message_endorse(self, msg: MessageEndorse, fee: int) -> PluginDeliverResponse:
        """DeliverMessageEndorse handles an 'endorse' message.

        Logic:
        1. Read endorser account (must pay fee)
        2. Read target account (gets reputation update)
        3. Read existing endorsement record (one per from->to pair)
        4. Update or create endorsement
        5. Recalculate target's aggregate reputation score
        """
        if not self.plugin or not self.config:
            raise PluginError(1, "plugin", "plugin or config not initialized")

        from_query_id = random.randint(0, 2**53)
        to_query_id = random.randint(0, 2**53)
        fee_query_id = random.randint(0, 2**53)
        endorse_query_id = random.randint(0, 2**53)

        from_key = key_for_account(msg.from_address)
        to_key = key_for_account(msg.to_address)
        fee_pool_key = key_for_fee_pool(self.config.chain_id)
        endorse_key = key_for_endorsement(msg.from_address, msg.to_address)

        # Batch read all needed state
        response = await self.plugin.state_read(
            self,
            PluginStateReadRequest(
                keys=[
                    PluginKeyRead(query_id=fee_query_id, key=fee_pool_key),
                    PluginKeyRead(query_id=from_query_id, key=from_key),
                    PluginKeyRead(query_id=to_query_id, key=to_key),
                    PluginKeyRead(query_id=endorse_query_id, key=endorse_key),
                ]
            ),
        )

        if response.HasField("error"):
            result = PluginDeliverResponse()
            result.error.CopyFrom(response.error)
            return result

        from_bytes = None
        to_bytes = None
        fee_pool_bytes = None
        existing_endorse_bytes = None

        for resp in response.results:
            if resp.query_id == from_query_id:
                from_bytes = resp.entries[0].value if resp.entries else None
            elif resp.query_id == to_query_id:
                to_bytes = resp.entries[0].value if resp.entries else None
            elif resp.query_id == fee_query_id:
                fee_pool_bytes = resp.entries[0].value if resp.entries else None
            elif resp.query_id == endorse_query_id:
                existing_endorse_bytes = resp.entries[0].value if resp.entries else None

        # Deserialize accounts
        from_account = unmarshal(Account, from_bytes) if from_bytes else Account()
        to_account = unmarshal(Account, to_bytes) if to_bytes else Account()
        fee_pool = unmarshal(Pool, fee_pool_bytes) if fee_pool_bytes else Pool()

        # Check endorser has enough to pay fee
        if from_account.amount < fee:
            raise err_insufficient_funds()

        # Check if this is an update to existing endorsement
        is_update = existing_endorse_bytes is not None

        # If updating, subtract old score from target's reputation
        if is_update:
            old_endorse = unmarshal(MessageEndorse, existing_endorse_bytes)
            if old_endorse and to_account.reputation_score >= old_endorse.score:
                to_account.reputation_score -= old_endorse.score
            # Don't change endorsement_count on update

        # Apply new endorsement
        if not is_update:
            to_account.endorsement_count += 1

        to_account.reputation_score += msg.score

        # Deduct fee from endorser
        from_account.amount -= fee
        fee_pool.amount += fee

        # Serialize endorsement record
        endorse_record = MessageEndorse()
        endorse_record.from_address = msg.from_address
        endorse_record.to_address = msg.to_address
        endorse_record.score = msg.score
        endorse_record.skill_tag = msg.skill_tag
        endorse_bytes = marshal(endorse_record)

        # Write all updates
        from_bytes_new = marshal(from_account)
        to_bytes_new = marshal(to_account)
        fee_pool_bytes_new = marshal(fee_pool)

        sets = [
            PluginSetOp(key=fee_pool_key, value=fee_pool_bytes_new),
            PluginSetOp(key=to_key, value=to_bytes_new),
            PluginSetOp(key=endorse_key, value=endorse_bytes),
        ]

        if from_account.amount == 0:
            write_resp = await self.plugin.state_write(
                self,
                PluginStateWriteRequest(
                    sets=sets,
                    deletes=[PluginDeleteOp(key=from_key)],
                ),
            )
        else:
            sets.append(PluginSetOp(key=from_key, value=from_bytes_new))
            write_resp = await self.plugin.state_write(
                self,
                PluginStateWriteRequest(sets=sets),
            )

        result = PluginDeliverResponse()
        if write_resp.HasField("error"):
            result.error.CopyFrom(write_resp.error)
        return result

    # ========== MessageRegister handlers (NEW) ==========

    def _check_message_register(self, msg: MessageRegister) -> PluginCheckResponse:
        """CheckMessageRegister statelessly validates a 'register' message.

        Rules:
        - Address must be valid 20 bytes
        - Display name must not be empty
        """
        if len(msg.from_address) != 20:
            raise err_invalid_address()
        if not msg.display_name or len(msg.display_name) == 0:
            raise PluginError(20, "register", "Display name is required")
        if len(msg.display_name) > 32:
            raise PluginError(21, "register", "Display name too long (max 32 chars)")

        response = PluginCheckResponse()
        response.recipient = msg.from_address
        response.authorized_signers.append(msg.from_address)
        return response

    async def _deliver_message_register(self, msg: MessageRegister, fee: int) -> PluginDeliverResponse:
        """DeliverMessageRegister handles a 'register' message.

        Logic:
        1. Read the registrant's account
        2. Update display_name and bio fields
        3. Deduct registration fee
        """
        if not self.plugin or not self.config:
            raise PluginError(1, "plugin", "plugin or config not initialized")

        account_query_id = random.randint(0, 2**53)
        fee_query_id = random.randint(0, 2**53)

        account_key = key_for_account(msg.from_address)
        fee_pool_key = key_for_fee_pool(self.config.chain_id)

        # Read account and fee pool
        response = await self.plugin.state_read(
            self,
            PluginStateReadRequest(
                keys=[
                    PluginKeyRead(query_id=fee_query_id, key=fee_pool_key),
                    PluginKeyRead(query_id=account_query_id, key=account_key),
                ]
            ),
        )

        if response.HasField("error"):
            result = PluginDeliverResponse()
            result.error.CopyFrom(response.error)
            return result

        account_bytes = None
        fee_pool_bytes = None

        for resp in response.results:
            if resp.query_id == account_query_id:
                account_bytes = resp.entries[0].value if resp.entries else None
            elif resp.query_id == fee_query_id:
                fee_pool_bytes = resp.entries[0].value if resp.entries else None

        # Load or create account
        account = unmarshal(Account, account_bytes) if account_bytes else Account()
        fee_pool = unmarshal(Pool, fee_pool_bytes) if fee_pool_bytes else Pool()

        # Check sufficient funds for fee
        if account.amount < fee:
            raise err_insufficient_funds()

        # Update profile fields
        account.display_name = msg.display_name
        account.bio = msg.bio

        # Deduct fee
        account.amount -= fee
        fee_pool.amount += fee

        # Write updates
        account_bytes_new = marshal(account)
        fee_pool_bytes_new = marshal(fee_pool)

        if account.amount == 0:
            write_resp = await self.plugin.state_write(
                self,
                PluginStateWriteRequest(
                    sets=[
                        PluginSetOp(key=fee_pool_key, value=fee_pool_bytes_new),
                    ],
                    deletes=[PluginDeleteOp(key=account_key)],
                ),
            )
        else:
            write_resp = await self.plugin.state_write(
                self,
                PluginStateWriteRequest(
                    sets=[
                        PluginSetOp(key=fee_pool_key, value=fee_pool_bytes_new),
                        PluginSetOp(key=account_key, value=account_bytes_new),
                    ],
                ),
            )

        result = PluginDeliverResponse()
        if write_resp.HasField("error"):
            result.error.CopyFrom(write_resp.error)
        return result
