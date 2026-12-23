'''
Author: Ben Ross
Date: 16/1/22
Outline:
Holds a class of a double (really triple) ratchet mechanism
outlined by the signal protocol. Users will create an instance
of this class to keep perfect forward and backward secrecy in
the event a key gets comprimised.'''

# Local Imports
from crypto import kdf
from crypto.aes.aes import aes_decrypt, aes_encrypt
from crypto.ec.elliptic_curves import (
    EllipticCurve,
    EllipticCurveKeys,
    Point,
)
from crypto.helpful_functions import bytes_to_int, int_to_bytes

# Global Variables
MAX_SKIP: int = 20


class TooManySkippedMessages(Exception):
    '''Raised when a message claims more than MAX_SKIP messages were skipped before it. Storing that many
    skipped keys would let a peer (or anyone tampering with headers) make us do unbounded work.'''


class Header:
    '''A small class to help handle building header's for messages'''
    def __init__(self, sender_dh_key: bytes, num_msgs_prev_chain: int, msg_num: int) -> None:
        self.sender_dh_key: bytes = sender_dh_key
        self.num_msgs_prev_chain: int = num_msgs_prev_chain
        self.msg_num: int = msg_num

    def __repr__(self):
        return f'({self.sender_dh_key}, {self.num_msgs_prev_chain}, {self.msg_num})'

    def pack_into_bytes(self) -> bytes:
        '''Creates a new message header containing the DH ratchet public key from sending_dh_key_pair,
        the previous chain length, and the message number. Returns 71 bytes.'''
        return self.sender_dh_key + self.num_msgs_prev_chain.to_bytes(2, 'big') + self.msg_num.to_bytes(2, 'big')

    @staticmethod
    def unpack_from_bytes(header_bytes: bytes):
        cpwps: int = len(header_bytes) - 4
        return Header(
            header_bytes[:cpwps],
            bytes_to_int(header_bytes[cpwps:cpwps+2]),
            bytes_to_int(header_bytes[cpwps+2:])
        )


class DoubleRatchet:
    '''Based heavily on the explanations and sample code from:
    https://signal.org/docs/specifications/doubleratchet/'''

    def __init__(self,
                 ec: EllipticCurve,
                 shared_secret: bytes,
                 associated_data: bytes,
                 received_dh_key: Point | None = None,
                 sending_dh_key_pair: EllipticCurveKeys | None = None) -> None:
        '''Sets up one side of a session. Alice starts the chat with Bob; Bob may be offline at the time.

        Before this, both sides have run X3DH, which gives them the same 32-byte shared_secret and the same
        associated_data, AD = Encode(IK_A) || Encode(IK_B). AD is authenticated with every message, as part
        of ENCRYPT(mk, plaintext, AD || header), so the session is tied to both identities. Alice did it
        with the keys Bob published to the server, so she already has one of Bob's public keys. That key is
        Bob's first ratchet key: Alice is given its public half, and Bob uses the key pair it came from.

        Give exactly one of:
            received_dh_key: on Alice's side, Bob's public key. Alice makes her own ratchet key pair and can
                send straight away; her first message tells Bob her public key.
            sending_dh_key_pair: on Bob's side, Bob's own key pair (the one whose public key Alice used).
                Bob can't send until he has received Alice's first message, which starts his chains.

        (These are DHr and DHs in the Signal spec.)'''

        if (received_dh_key is not None and sending_dh_key_pair is not None) or \
           (received_dh_key is None and sending_dh_key_pair is None):
            raise ValueError('Must give ONE OF received_dh_key or sending_dh_key_pair, not both.')

        self.ec: EllipticCurve = ec
        self.associated_data: bytes = associated_data
        self.kdf_rk_info: bytes = kdf.ratchet_info(ec.name)

        # Set differently for Alice and Bob, below
        self.received_dh_key: Point | None = None    # the other side's current ratchet public key (DHr)
        self.encoded_received_dh_key: bytes = b''    # received_dh_key as sent in headers, to compare with cheaply
        self.sending_dh_key_pair: EllipticCurveKeys  # our current ratchet key pair (DHs)
        self.root_key: bytes = shared_secret         # 32-byte root key, starting from X3DH's shared secret
        self.send_chain_key: bytes                   # 32-byte chain key for sending

        # Alice: she starts the chat, so she sends the first message
        if received_dh_key is not None:
            self.sending_dh_key_pair = self.ec.generate_key_pair()
            self.received_dh_key = received_dh_key  # Bob's public key, from X3DH
            self.encoded_received_dh_key = self.ec.encode_point(received_dh_key)
            # DH of her new key with Bob's key gives her a sending chain straight away
            self.root_key, self.send_chain_key = self.update_root_ratchet(self.sending_dh_key_pair, self.received_dh_key)

        # Bob: he waits for Alice's first message. Its header has her public key, and the DH ratchet
        # step it triggers gives him his receiving and sending chains
        elif sending_dh_key_pair is not None:
            self.sending_dh_key_pair = sending_dh_key_pair  # Bob's own key pair, whose public key Alice used
            self.send_chain_key = b''                       # none until that first message arrives

        # Declaring the rest of the variables
        self.receive_chain_key: bytes = b''  # default
        self.sending_msg_num: int = 0        # Message numbers for sending
        self.receiving_msg_num: int = 0      # Message numbers for receiving
        self.num_msgs_prev_chain: int = 0    # Number of messages in previous sending chain

        # Dictionary of skipped-over message keys, indexed by ratchet public key and message number.
        # Raises an exception if too many elements are stored.
        self.skipped_messages: dict[tuple[bytes, int], bytes] = {}

    def update_root_ratchet(self, dh_pair: EllipticCurveKeys, dh_pub: Point) -> tuple[bytes, bytes]:
        '''KDF_RK(rk, DH(dh_pair, dh_pub)): returns the new root key and a new chain key.'''
        dh_output: bytes = self.ec.encode_point(dh_pair.private * dh_pub)  # fixed length for the curve
        return kdf.kdf_rk(self.root_key, dh_output, self.kdf_rk_info)

    def update_send_ratchet(self) -> bytes:
        '''A symmetric-key ratchet step on the sending chain (KDF_CK). Returns the message key.'''
        self.send_chain_key, message_key = kdf.kdf_ck(self.send_chain_key)
        return message_key

    def update_receive_ratchet(self) -> bytes:
        '''A symmetric-key ratchet step on the receiving chain (KDF_CK). Returns the message key.'''
        self.receive_chain_key, message_key = kdf.kdf_ck(self.receive_chain_key)
        return message_key

    def concat(self, header_bytes: bytes) -> bytes:
        '''CONCAT(AD, header). Both have a fixed length for the curve, so the result can only be split one
        way and no length needs to go in front (Double Ratchet spec, section 3.1).'''
        return self.associated_data + header_bytes

    def ratchet_encrypt(self, plaintext: bytes) -> bytes:
        '''This function performs a symmetric-key ratchet step, then encrypts the
        message with the resulting message key'''
        msg_key: bytes = self.update_send_ratchet()

        header: Header = Header(self.sending_dh_key_pair.compressed_public_key_as_bytes(),
                                self.num_msgs_prev_chain, self.sending_msg_num)
        self.sending_msg_num += 1
        header_bytes: bytes = header.pack_into_bytes()
        return header_bytes + aes_encrypt(plaintext, msg_key, aad=self.concat(header_bytes))

    def try_skipped_message_keys(self, header: Header, ciphertext: bytes):
        '''Tests to see if this is a skipped message that's been previously recorded.'''
        if (header.sender_dh_key, header.msg_num) not in self.skipped_messages:
            return b''

        # This is a skipped message
        msg_key: bytes = self.skipped_messages[(header.sender_dh_key, header.msg_num)]
        del self.skipped_messages[(header.sender_dh_key, header.msg_num)]
        return aes_decrypt(ciphertext, msg_key, aad=self.concat(header.pack_into_bytes()))

    def skip_message_keys(self, limit: int):
        if self.receiving_msg_num + MAX_SKIP < limit:
            raise TooManySkippedMessages(f'{limit - self.receiving_msg_num} messages skipped; at most {MAX_SKIP} are allowed')

        if self.receive_chain_key:  # if it's been initialised
            assert self.received_dh_key is not None  # set by the same ratchet step that set receive_chain_key

            while self.receiving_msg_num < limit:
                msg_key: bytes = self.update_receive_ratchet()
                compressed_point: bytes = int_to_bytes(self.received_dh_key.compress())
                self.skipped_messages[(compressed_point, self.receiving_msg_num)] = msg_key
                self.receiving_msg_num += 1

    def update_dh_ratchet(self, header: Header):
        # Reset counters
        self.num_msgs_prev_chain = self.sending_msg_num
        self.sending_msg_num = 0
        self.receiving_msg_num = 0

        # Get the peer's public key from the header
        self.received_dh_key = Point.decompress(header.sender_dh_key, self.ec)
        self.encoded_received_dh_key = self.ec.encode_point(self.received_dh_key)

        # Reset receive chain, reset the DH key, reset the send chain
        self.root_key, self.receive_chain_key = self.update_root_ratchet(self.sending_dh_key_pair, self.received_dh_key)
        self.sending_dh_key_pair = self.ec.generate_key_pair()
        self.root_key, self.send_chain_key = self.update_root_ratchet(self.sending_dh_key_pair, self.received_dh_key)

    def ratchet_decrypt(self, ciphertext: bytes) -> bytes:
        '''Decrypts a message from the peer. If it can't be decrypted (it was tampered with, or
        was encrypted for a different session) this raises, and the ratchet is left exactly as it
        was: otherwise a bad message could move the ratchet on and break every message after it.'''
        saved_state: dict = dict(vars(self))
        saved_state['skipped_messages'] = dict(self.skipped_messages)  # the only state changed in place
        try:
            return self._ratchet_decrypt(ciphertext)
        except Exception:
            vars(self).clear()
            vars(self).update(saved_state)
            raise

    def _ratchet_decrypt(self, ciphertext: bytes) -> bytes:
        ''' The function does the following:
            - If the message corresponds to a skipped message key this function decrypts the
              message, deletes the message key, and returns.
            - Otherwise, if a new ratchet key has been received this function stores any
              skipped message keys from the receiving chain and performs a DH ratchet step
              to replace the sending and receiving chains.
            - This function then stores any skipped message keys from the current receiving
              chain, performs a symmetric-key ratchet step to derive the relevant message key
              and next chain key, and decrypts the message.'''
        # Seperate header bytes and the ciphertext proper
        header_bytes: bytes = ciphertext[:self.ec.cpwps+4]
        ciphertext = ciphertext[self.ec.cpwps+4:]

        # Unpack header from bytes
        header: Header = Header.unpack_from_bytes(header_bytes)

        # Check if this corresponds to a missed message
        plaintext = self.try_skipped_message_keys(header, ciphertext)

        if plaintext:  # if it was a missed messagex
            return plaintext

        if self.received_dh_key is None or header.sender_dh_key != self.encoded_received_dh_key:
            self.skip_message_keys(header.num_msgs_prev_chain)
            self.update_dh_ratchet(header)

        self.skip_message_keys(header.msg_num)

        msg_key: bytes = self.update_receive_ratchet()
        self.receiving_msg_num += 1

        return aes_decrypt(ciphertext, msg_key, aad=self.concat(header_bytes))
