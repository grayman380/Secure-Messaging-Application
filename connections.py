"""
Author: Ben Ross
Date: 20/01/22
Outline:
Holds classes related to managing the connection between a client and peer
Includes the Connection, Receive, and Peer classes.
"""

# Python Imports
import os
import shlex
import socket
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from threading import Lock, RLock, Thread

from crypto import kdf, kem
from crypto.aes.aes import aes_encrypt
from crypto.ec.elliptic_curves import EllipticCurve, EllipticCurveKeys, Point
from crypto.huffman import compress, decompress
from crypto.signal_protocol import DoubleRatchet
from paths import received_files_dir
from protocol import Protocol, ProtocolError

# Local Imports
from receiver import Receiver

# Global Variables
SERVER_UID: str = Protocol.SERVER_UID
MAX_SEND_SIZE: int = 1024 * 1024 * 100  # 100 MB
FILE_COMMAND: str = '<FILE>'
FILENAME_START, FILENAME_END = b'<STARTFILENAME>', b'<ENDFILENAME>'
# How much this user's sent messages are kept in case they have to be sent again: see wins_tie_break()
RESEND_LIMIT: int = 10 * 1024 * 1024  # 10 MB

# Sender names passed to a connection's display function. Anything else is the peer's nickname.
SENDER_YOU: str = 'You'
SENDER_SYSTEM: str = 'System'


def safe_filename(name: str) -> str:
    """Makes a filename chosen by the peer safe to save: no folders (so it can't point outside the
    received files folder), no control characters, and not hidden or empty."""
    name = os.path.basename(name.replace('\\', '/'))
    name = ''.join(char for char in name if char.isprintable()).strip().lstrip('.')
    return name[:200] or 'received_file'


def unused_path(folder: str, filename: str) -> str:
    """A path in folder for filename that doesn't overwrite an existing file: 'name (2).txt' etc."""
    stem, extension = os.path.splitext(filename)
    candidate: str = os.path.join(folder, filename)
    number: int = 2
    while os.path.exists(candidate):
        candidate = os.path.join(folder, f'{stem} ({number}){extension}')
        number += 1
    return candidate


def path_from_command(text: str) -> str:
    """The file path typed (or dragged into the terminal) after the file command. Handles quotes,
    backslash-escaped spaces and ~."""
    try:
        parts: list[str] = shlex.split(text)
        text = parts[0] if len(parts) == 1 else text
    except ValueError:  # e.g. an unmatched quote: use what was typed
        pass
    return os.path.expanduser(text.strip())


@dataclass
class OneTimePrekeys:
    '''The private half of the prekeys Bob made for one chat, kept until Alice's X3DHInit arrives.
    The client keeps them in a dict shared with every connection, {prekey_id: OneTimePrekeys}, where
    prekey_id is kem.key_id(PQPK[0]): a request can arrive before Bob has opened the chat.'''
    peer_uid: str              # who they were made for (Alice). No one else's X3DHInit may use them
    OPK: EllipticCurveKeys     # the one-time EC key pair
    PQPK: tuple[bytes, bytes]  # the one-time HybridKem key pair, (ek, dk)


def make_one_time_prekeys(ec: EllipticCurve, IK: EllipticCurveKeys, peer_uid: str) -> tuple[OneTimePrekeys, bytes]:
    '''Bob's answer to a PrekeyRequest from peer_uid: a new EC key pair and a new HybridKem key pair
    (kem.for_curve(ec.name)), for this one chat. Returns them with IK's signature over
    Protocol.prekey_signed_data(ec, peer_uid, the compressed OPK, the PQPK ek).'''
    opk = ec.generate_key_pair()
    pqpk = kem.for_curve(ec.name).keygen()
    one_time_prekeys = OneTimePrekeys(peer_uid, opk, pqpk)
    prekey_signed_data = Protocol.prekey_signed_data(ec, peer_uid, ec.encode_point(opk.public), pqpk[0])
    return one_time_prekeys, ec.sign(prekey_signed_data, IK.private)


def x3dh_shared_secret(ec: EllipticCurve, hybrid_kem: kem.HybridKem, dhs: bytes, kem_secret: bytes) -> bytes:
    '''SK = KDF(DH1 || DH2 || DH3 || SS) (PQXDH spec, section 3.3), where SS is the HybridKem secret
    (K_ML-KEM || K_HQC): HKDF-SHA-512 with F in front and an info string naming the curve and the KEM
    (see crypto/kdf.py). An attacker needs every input, so SK is as strong as the strongest of the three
    schemes. Every part has a fixed length, so the input can't be read two ways.'''
    return kdf.pqxdh_kdf(ec.name, ec.byte_point_length, hybrid_kem.name, dhs + kem_secret)


def associated_data(ec: EllipticCurve, IK_A: Point, IK_B: Point) -> bytes:
    '''AD = Encode(IK_A) || Encode(IK_B) (PQXDH spec, section 3.3), Encode being the compressed point.
    Alice's identity key always comes first, whichever side computes it.'''
    return ec.encode_point(IK_A) + ec.encode_point(IK_B)


def print_message(sender: str, message: str) -> None:
    """Default display for a connection: print each line to the terminal."""
    print(f'{sender}: {message}')


class SessionError(Exception):
    """Setting up a secure session with a peer failed. The message says why, for the user."""


class Peer:
    """Essentially a wrapper for a uid"""
    def __init__(self, uid: str, nickname: str) -> None:
        self.uid: str = uid
        # The nickname can't be one of the reserved sender names, or the peer's messages would display as yours
        self.nickname: str = nickname if nickname and nickname not in (SENDER_YOU, SENDER_SYSTEM) else uid


class Connection:
    """Management of an end-to-end encrypted conversation with one peer.

    The connection has no user interface of its own. Everything the user should see
    (messages from the peer, their own messages, system notices) is passed to
    display(sender, message), and the interface sends with send(text)."""

    def __init__(self, *args, display: Callable[[str, str], None] = print_message,
                 send_lock: AbstractContextManager | None = None) -> None:
        self.uid: str = args[0]
        self.sock: socket.socket = args[1]
        self.receiver: Receiver = args[2]
        self.peer: Peer = args[3]
        self.server_shared_key: bytes = args[4]
        self.ec: EllipticCurve = args[5]
        self.IK: EllipticCurveKeys = args[6]
        # Shared with the client and every connection: see OneTimePrekeys
        self.one_time_prekeys: dict[bytes, OneTimePrekeys] = args[7]
        self.client_connections = args[8]
        self.client_connections.append(self)
        self.kem: kem.HybridKem = kem.for_curve(self.ec.name)
        self.display: Callable[[str, str], None] = display
        # The client's: held while writing to the socket it shares with every connection (see Client.send_lock)
        self.send_lock: AbstractContextManager = send_lock or Lock()

        self.send_kill_command: bool = True
        self.killed_by_server: bool = False
        self.running: bool = True
        self.double_ratchet: DoubleRatchet
        self.use_double_ratchet: bool = False
        self.is_initiator: bool = False  # True if this user started the X3DH (played Alice)

        # If both users open the chat at the same moment, both start an X3DH (see wins_tie_break()):
        # peer_also_initiated is set on the winner, which then quietly skips the loser's messages from
        # its abandoned session. The loser keeps what it sent in to_resend, to send again once it's switched
        self.peer_also_initiated: bool = False
        self.to_resend: list[bytes] | None = None
        self.to_resend_size: int = 0

        self.EKa: EllipticCurveKeys = self.ec.generate_key_pair()
        # The double ratchet's state is shared by encrypting (sending, from the UI or a file thread)
        # and decrypting (the receive thread). Changing it from two threads at once can encrypt a
        # message the peer can't decrypt, so every ratchet operation holds this lock
        self.ratchet_lock: RLock = RLock()

    def establish(self) -> bool:
        """Performs the X3DH with the peer, then starts receiving their messages. Blocks until the
        session is set up, so call it from a background thread. Returns False if the connection
        was closed (e.g. kill_instance() was called) before the session was set up."""
        self.perform_x3dh()
        if not (self.running and self.use_double_ratchet):
            return False

        self.get_peer_messages_thread: Thread = Thread(target=self.get_data_from_peer, daemon=True)
        self.get_peer_messages_thread.start()
        return True

    #####################################################################################
    # SENDING DATA METHODS
    def send_data(self, data: bytes, sender: str = '') -> None:
        """Sends some data to the sender given (peer associated with this connection is default).
        Sends in an envelope of (recipient, message). Safe to call from more than one thread."""
        with self.ratchet_lock:  # held until sent, so messages go out in the order the ratchet numbered them
            self._send_data(data, sender)

    def _send_data(self, data: bytes, sender: str) -> None:
        e2e_encrypted_data: bytes = data
        if not sender:  # default is self.peer.uid
            sender = self.peer.uid

            # Encrypt data with the double ratchet if it has been established, and the message
            if self.use_double_ratchet:
                e2e_encrypted_data = self.double_ratchet.ratchet_encrypt(data)
                self.keep_in_case_of_resend(data)

        # Pack into an envelope, and encrypt the data with the shared server key
        envelope: bytes = Protocol.pack_envelope(sender, e2e_encrypted_data)
        fully_encrypted_data: bytes = aes_encrypt(envelope, self.server_shared_key)

        # Check if the data size is too big
        if len(fully_encrypted_data) > MAX_SEND_SIZE:
            self.display(SENDER_SYSTEM, 'Sending too much data. Cannot send more than 100 MB')
            return

        data_length: bytes = len(fully_encrypted_data).to_bytes(4, 'big')
        with self.send_lock:
            self.sock.sendall(data_length + fully_encrypted_data)

    def send_file(self, command: str) -> None:
        """Sends a file. command is what the user typed after <FILE>: the file's path.
        Compressing a large file takes a moment, so call this from a background thread."""
        file_path: str = os.path.abspath(path_from_command(command))  # so the message says where it looked
        if not os.path.isfile(file_path):
            self.display(SENDER_SYSTEM, f"There's no file at '{file_path}'. Type the file's full path, or drag "
                                        'the file into this window.')
            return

        filename: str = os.path.basename(file_path)
        self.display(SENDER_SYSTEM, f"Sending '{filename}'…")
        try:
            with open(file_path, 'rb') as file:
                contents: bytes = file.read()
        except OSError as error:
            self.display(SENDER_SYSTEM, f"Couldn't read '{filename}': {error.strerror or error}.")
            return

        self.send_data(FILENAME_START + filename.encode() + FILENAME_END + compress(contents, True))
        self.display(SENDER_SYSTEM, f"Sent '{filename}'.")

    def send(self, message: str) -> None:
        """Sends a line of text typed by the user. '<FILE> [file path]' sends a file instead."""
        if self.is_file_command(message):
            self.send_file(message[len(FILE_COMMAND):])
        else:
            self.display(SENDER_YOU, message)
            self.send_data(message.encode())

    @staticmethod
    def is_file_command(message: str) -> bool:
        return message.startswith(FILE_COMMAND)

    #####################################################################################
    # RECEIVE DATA METHODS

    def are_msgs_waiting_from_sender(self, sender: str) -> bool:
        """Returns whether or not there are any messages from the given
        sender in the queue."""
        return bool(self.receiver.msg_queue.get(sender, False))

    def pop_msg_from_queue(self, sender: str) -> bytes:
        """Pops and returns the latest message from the specific sender
        from the msg queue shared between the client, all connections,
        and the receiver."""
        return self.receiver.msg_queue[sender].pop(0)

    def receive_file(self, file_data_with_header: bytes) -> None:
        """Saves a file the peer sent in the received files folder. The file is not opened: it came
        from someone else, and opening it could run it."""
        try:
            filename_end_idx: int = file_data_with_header.index(FILENAME_END)
            filename: str = safe_filename(file_data_with_header[len(FILENAME_START):filename_end_idx]
                                          .decode(errors='replace'))
            contents: bytes = decompress(file_data_with_header[filename_end_idx + len(FILENAME_END):])
        except ValueError:
            self.display(SENDER_SYSTEM, f'{self.peer.nickname} sent a file that could not be read.')
            return

        try:
            folder: str = received_files_dir()
            os.makedirs(folder, exist_ok=True)
            save_path: str = unused_path(folder, filename)
            with open(save_path, 'xb') as file:  # x: never overwrite
                file.write(contents)
        except OSError as error:
            self.display(SENDER_SYSTEM, f"Couldn't save the file '{filename}' from {self.peer.nickname}: "
                                        f'{error.strerror or error}.')
            return
        # Shown like any other message from them, not as a notice
        self.display(self.peer.nickname, f'Sent a file: {filename} (saved as {save_path})')

    def get_data_from_peer(self) -> None:
        """Runs on it's own thread. Constantly queries the client's message queue (via the Receive object)."""
        while self.receiver.running and self.running:
            if not self.receiver.wait_for(lambda: self.are_msgs_waiting_from_sender(self.peer.uid)):
                continue

            # Get and decrypt data. One bad message mustn't stop every later one being received
            encrypted_message: bytes = self.pop_msg_from_queue(self.peer.uid)
            if (late_init := self.decode_x3dh_init(encrypted_message)) is not None:
                self.handle_late_x3dh_init(late_init)
                continue
            try:
                with self.ratchet_lock:
                    decrypted_message: bytes = self.double_ratchet.ratchet_decrypt(encrypted_message)
            except Exception:  # noqa: BLE001 - InvalidTag, or anything else that stops it decrypting
                if not self.peer_also_initiated:  # else: from the peer's abandoned session, expected
                    self.display(SENDER_SYSTEM, f"A message from {self.peer.nickname} couldn't be decrypted, "
                                                'so it was skipped.')
                continue

            # The peer is using this session, so both ended up in the same one
            self.peer_also_initiated = False
            self.stop_keeping_for_resend()

            if decrypted_message == b'KILLCONNECTION':  # Check if kill command as been sent
                self.send_kill_command = False
                self.kill_instance()
            elif decrypted_message.startswith(FILENAME_START):  # check if a file was sent
                self.receive_file(decrypted_message)
            else:
                self.display(self.peer.nickname, decrypted_message.decode(errors='replace'))

    #####################################################################################
    # EXTENDED TRIPLE DIFFIE-HELLMAN METHODS
    def find_x3dh_message(self, uid: str, expected: str) -> tuple[int, dict] | None:
        """Finds the newest valid `expected` control message queued from uid.
        Returns its index in the queue and the decoded message, or None if there isn't one."""
        queue: list[bytes] = self.receiver.msg_queue.get(uid, [])
        for idx in range(len(queue) - 1, -1, -1):  # newest first
            message: bytes = queue[idx]
            if not message.startswith(b'{'):  # not a JSON control message (e.g. a ratchet-encrypted message)
                continue
            try:
                decoded: dict = Protocol.decode(message, self.ec, expected)
            except ProtocolError:
                continue
            if decoded.get('peer_uid', self.peer.uid) == self.peer.uid:  # a bundle for a different chat isn't ours
                return idx, decoded
        return None

    def decode_x3dh_init(self, message: bytes) -> dict | None:
        """Returns message decoded if it's an X3DHInit, else None (e.g. it's encrypted with the ratchet)."""
        if not message.startswith(b'{'):
            return None
        try:
            return Protocol.decode(message, self.ec, 'X3DHInit')
        except ProtocolError:
            return None

    def remove_prekey_bundles(self) -> None:
        """Removes bundles for this peer left in the queue by an earlier request that wasn't used."""
        while (found := self.find_x3dh_message(SERVER_UID, 'PrekeyBundle')) is not None:
            del self.receiver.msg_queue[SERVER_UID][found[0]]

    def perform_x3dh(self) -> None:
        """Performs the Extended Triple Diffie-Hellman (3XDH):
        Waits for either a PrekeyBundle from the server (this user is Alice) or an
        X3DHInit message from this connection's peer (this user is Bob).

        Messages queued from the peer are kept if they were sent after their X3DHInit:
        the peer may already be chatting while waiting for this user to connect."""
        # The queue lists are shared with the receiver thread, so they're only ever changed in place
        peer_queue: list[bytes] = self.receiver.msg_queue.setdefault(self.peer.uid, [])
        self.receiver.msg_queue.setdefault(SERVER_UID, [])

        # If the peer has already sent an X3DHInit, this user is playing the role of Bob
        if self.find_x3dh_message(self.peer.uid, 'X3DHInit') is None:
            self.is_initiator = True
            # This user is alice. Anything already queued from the peer is left over from an
            # earlier conversation and can't be decrypted by the new double ratchet, so drop it
            peer_queue.clear()
            self.remove_prekey_bundles()
            # Request the server gives you bob's prekey bundle
            self.send_data(Protocol.encode('EstablishConnection', peer_uid=self.peer.uid), SERVER_UID)

        while self.receiver.running and self.running:  # run until it finds a valid message
            received_before_looking: int = self.receiver.messages_received
            if self.try_x3dh_messages():
                return
            # Nothing yet: sleep until another message arrives
            self.receiver.wait_for(lambda before=received_before_looking: self.receiver.messages_received != before)

    def try_x3dh_messages(self) -> bool:
        """Starts the session if the message it needs has arrived. Returns whether it was started."""
        peer_queue: list[bytes] = self.receiver.msg_queue[self.peer.uid]

        # Only this connection's peer may start the X3DH, not any other user
        if (found := self.find_x3dh_message(self.peer.uid, 'X3DHInit')) is not None:
            idx, init = found
            if self.is_initiator and self.wins_tie_break():
                # Both opened the chat at once. This user stays alice and the peer will switch to bob,
                # so their X3DHInit is dropped. Keep waiting for this user's prekey bundle
                del peer_queue[idx]
                self.peer_also_initiated = True
            else:  # this user is bob (or was alice and lost the tie-break)
                self.is_initiator = False
                self.bob_x3dh(init)
                # Drop the X3DHInit and anything older (from earlier conversations). Keep what
                # alice sent after it: those are messages from this conversation, waiting to be shown
                del peer_queue[:idx + 1]
                return True

        # This user is alice, getting bob's prekey bundle from the server
        if self.is_initiator and (found := self.find_x3dh_message(SERVER_UID, 'PrekeyBundle')) is not None:
            idx, bundle = found
            del self.receiver.msg_queue[SERVER_UID][idx]
            self.alice_x3dh(bundle)
            return True
        return False

    def wins_tie_break(self) -> bool:
        """If both users open the chat at the same moment, each asks the server for the other's
        prekey bundle and plays alice, and they end up in two different sessions that can't read
        each other's messages. Both users settle it the same way: the lower unique ID stays alice
        and the other switches to bob, using the X3DHInit the winner sent."""
        return self.uid < self.peer.uid

    def handle_late_x3dh_init(self, init: dict) -> None:
        """Handles an X3DHInit that arrives after this user's session started, which happens when
        both users opened the chat at the same moment (see wins_tie_break())."""
        if not self.is_initiator:
            return  # this user is already bob in the peer's session: nothing to settle

        if self.wins_tie_break():
            self.peer_also_initiated = True  # the peer will switch to this user's session
            return

        # Switch to the peer's session. The peer couldn't read anything sent in this user's
        # session, so send it again in theirs
        with self.ratchet_lock:
            resend: list[bytes] = self.to_resend or []
            self.stop_keeping_for_resend()
            self.is_initiator = False
            self.bob_x3dh(init)
            for data in resend:
                self._send_data(data, '')

    def keep_in_case_of_resend(self, data: bytes) -> None:
        """Keeps a message this user sent in case wins_tie_break() means sending it again. That
        can only happen to the user who would lose the tie-break, before the peer has replied."""
        if self.to_resend is None:
            return
        self.to_resend_size += len(data)
        if self.to_resend_size > RESEND_LIMIT:  # e.g. a big file: don't hold on to it
            self.stop_keeping_for_resend()
            return
        self.to_resend.append(data)

    def stop_keeping_for_resend(self) -> None:
        self.to_resend = None
        self.to_resend_size = 0

    def alice_x3dh(self, bob_prekey_bundle: dict) -> None:
        """Alice's side of the key agreement. bob_prekey_bundle is a validated PrekeyBundle: the one-time
        prekeys Bob made for this chat, IPK (his identity key), OPK, PQPK and his signature.

        1. Decompress IPK and OPK. Check the signature with IPK over
           Protocol.prekey_signed_data(self.ec, self.uid, OPK, PQPK): Bob made them for this user. If it
           fails, raise SessionError (nothing is sent)
        2. DH1 = IK_A . OPK_B, DH2 = EK_A . IK_B, DH3 = EK_A . OPK_B, each with self.ec.encode_point
        3. kem_secret, kem_ciphertext = self.kem.encaps(PQPK): Bob's PQPK, from the bundle
        4. shared_secret = x3dh_shared_secret(self.ec, self.kem, DH1 || DH2 || DH3, kem_secret)
        5. self.double_ratchet = DoubleRatchet(self.ec, shared_secret, associated_data(IK_A, IK_B),
           received_dh_key=IK_B), and encrypt
           f'{self.uid} has requested to chat' with it
        6. Send an X3DHInit: IPKa, EPKa, that ciphertext, prekey_id = kem.key_id(PQPK), KEM_ciphertext
        7. As before: if not self.wins_tie_break(), self.to_resend = []. Then self.use_double_ratchet = True"""

        PQPK: bytes = bob_prekey_bundle['PQPK']

        # 1: Decompress points, and check Bob signed both prekeys for this user
        bob_IPK: Point = self.ec.decode_point(bob_prekey_bundle['IPK'])
        bob_OPK: Point = self.ec.decode_point(bob_prekey_bundle['OPK'])
        signed_data: bytes = Protocol.prekey_signed_data(self.ec, self.uid, bob_prekey_bundle['OPK'], PQPK)
        if not self.ec.verify(bob_prekey_bundle['signature'], signed_data, bob_IPK):
            raise SessionError("their keys aren't signed properly, so they may not really be theirs")

        # 2: Perform intermediate diffie-helman steps
        DH1: bytes = self.ec.encode_point(self.IK.private * bob_OPK)
        DH2: bytes = self.ec.encode_point(self.EKa.private * bob_IPK)
        DH3: bytes = self.ec.encode_point(self.EKa.private * bob_OPK)

        # 3: Calculate kem secret and ciphertext from PQ KEM
        kem_secret, kem_ciphertext = self.kem.encaps(PQPK)

        # 4: Calculate shared secret
        shared_secret: bytes = x3dh_shared_secret(self.ec, self.kem, DH1 + DH2 + DH3, kem_secret)

        # 5: Initiate double ratchet, bound to both identity keys
        self.double_ratchet = DoubleRatchet(self.ec, shared_secret, associated_data(self.ec, self.IK.public, bob_IPK),
                                            received_dh_key=bob_IPK)
        opening_ciphertext: bytes = self.double_ratchet.ratchet_encrypt(f'{self.uid} has requested to chat'.encode())

        # 6: Send X3DHInit. Before use_double_ratchet is set, or send_data would encrypt it with the ratchet
        self.send_data(Protocol.encode('X3DHInit', IPKa=self.IK.public, EPKa=self.EKa.public,
                                       ciphertext=opening_ciphertext, prekey_id=kem.key_id(PQPK),
                                       KEM_ciphertext=kem_ciphertext))

        # 7: The peer may yet turn out to have started a session too: see wins_tie_break()
        if not self.wins_tie_break():
            self.to_resend = []
        self.use_double_ratchet = True


    def bob_x3dh(self, initial_message: dict) -> None:
        """Bob's side of the key agreement. initial_message is a validated X3DHInit: IPKa, EPKa,
        ciphertext, prekey_id and KEM_ciphertext.

        1. Find self.one_time_prekeys[prekey_id]. If there's none, or it was made for someone other than
           self.peer.uid, raise SessionError. Otherwise remove it from the dict, so it's never used twice
        2. DH1 = OPK_B . IK_A, DH2 = IK_B . EK_A, DH3 = OPK_B . EK_A
        3. kem_secret = self.kem.decaps(PQPK dk, KEM_ciphertext)
        4. shared_secret = x3dh_shared_secret(self.ec, self.kem, DH1 || DH2 || DH3, kem_secret)
        5. self.double_ratchet = DoubleRatchet(self.ec, shared_secret, associated_data(IK_A, IK_B),
           sending_dh_key_pair=self.IK), then
           decrypt ciphertext: if any input differed, this raises InvalidTag
        6. self.use_double_ratchet = True"""

        # 1: Find the correct one time prekey. Raise if not found or for wrong uid.
        prekey: OneTimePrekeys | None = self.one_time_prekeys.get(initial_message['prekey_id'])
        if prekey is None or prekey.peer_uid != self.peer.uid:
            raise SessionError('Prekey does not exist, or is for another user.')
        del self.one_time_prekeys[initial_message['prekey_id']]

        # 2: Perform intermediate diffie-helman steps
        DH1 = self.ec.encode_point(prekey.OPK.private * initial_message['IPKa'])
        DH2 = self.ec.encode_point(self.IK.private * initial_message['EPKa'])
        DH3 = self.ec.encode_point(prekey.OPK.private * initial_message['EPKa'])

        # 3: Calculate kem secret from PQ KEM
        kem_secret = self.kem.decaps(prekey.PQPK[1], initial_message['KEM_ciphertext'])

        # 4: Calculate shared secret
        shared_secret: bytes = x3dh_shared_secret(self.ec, self.kem, DH1 + DH2 + DH3, kem_secret)

        # 5: Initiate double ratchet and test decrypting the intial message.
        self.double_ratchet = DoubleRatchet(self.ec, shared_secret,
                                            associated_data(self.ec, initial_message['IPKa'], self.IK.public),
                                            sending_dh_key_pair=self.IK)
        self.double_ratchet.ratchet_decrypt(initial_message['ciphertext'])  # Don't need the output. Just a test.
        self.use_double_ratchet = True

    #####################################################################################
    # MISCELLANEOUS METHODS
    def kill_instance(self):
        """Ends the conversation: tells the peer (if the session was set up) and stops receiving.
        Also cancels establish() if it is still waiting for the peer."""
        if self.send_kill_command:
            if self.use_double_ratchet:  # the peer can only read KILLCONNECTION once the ratchet exists
                self.send_data(b'KILLCONNECTION')
        elif self.killed_by_server:
            self.display(SENDER_SYSTEM, 'Lost connection to the server.')
        else:
            self.display(SENDER_SYSTEM, f'{self.peer.nickname} has closed the connection.')

        self.running = False
        if self in self.client_connections:       # sometimes self isn't in the list. No idea why.
            self.client_connections.remove(self)  # Doing this means no matter what, the connection is removed
