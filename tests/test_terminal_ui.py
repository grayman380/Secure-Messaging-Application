'''Tests for terminal_ui.py, using a fake Client so no server is needed.
Run from the project root with the venv: ./venv/bin/python -m unittest tests.test_terminal_ui'''

# Python Imports
import os
import tempfile
import threading
import time
import unittest
from unittest import mock

from textual import events
from textual.widgets import Button, Input, Static, TabbedContent

# Local Imports
from client import Client, ClientError
from connections import SENDER_SYSTEM, SENDER_YOU, Peer
from paths import load_settings, save_setting
from terminal_ui import (
    ChatScreen,
    CheckServerScreen,
    HomeScreen,
    LoginScreen,
    MessengerApp,
    RegisteredScreen,
    ServerScreen,
    plain,
    sanitise,
)

UID = 'apple-river-stone'
PEER_UID = 'cherry-window-violin'


class FakeConnection:
    '''Stands in for Connection: records what is sent, and lets tests play the peer.'''

    def __init__(self, peer: Peer, display, is_initiator: bool = True) -> None:
        self.peer = peer
        self.display = display
        self.is_initiator = is_initiator
        self.running = True
        self.use_double_ratchet = False
        self.sent: list[str] = []
        self.killed = False
        self.ready = threading.Event()  # establish() blocks until a test sets this

    def establish(self) -> bool:
        self.ready.wait(5)
        self.use_double_ratchet = True
        return self.running

    def send(self, text: str) -> None:
        self.sent.append(text)
        self.sent_on_main_thread = threading.current_thread() is threading.main_thread()
        self.display(SENDER_YOU, text)

    def kill_instance(self) -> None:
        self.killed = True
        self.running = False

    def peer_says(self, text: str) -> None:  # like the connection's receive thread
        threading.Thread(target=self.display, args=(self.peer.nickname, text)).start()

    def peer_leaves(self) -> None:
        self.running = False
        threading.Thread(target=self.display, args=(SENDER_SYSTEM, f'{self.peer.nickname} has closed the connection.')).start()


class FakeClient(Client):
    '''A Client whose network methods are scripted. Validation (is_uid_invalid) is the real one.'''

    def __init__(self, connect_error: str = '', host: str = '127.0.0.1') -> None:
        super().__init__(host, 6174)
        self.connect_error = connect_error
        self.connected_to: list[tuple[str, int]] = []
        self.identity = 'known'  # what server_identity() reports: most tests don't need the words check
        self.server_words = ['amber', 'falcon', 'river', 'quiet', 'orbit', 'lantern']
        self.trusted = False
        self.disconnected = False
        self.connected = threading.Event()
        self.allow_connect = threading.Event()
        self.allow_connect.set()
        self.passwords = {UID: 'right'}
        self.keys_here = {UID}  # the IDs registered on this computer
        self.online = {PEER_UID}
        self.calls: list[tuple] = []
        self.connection: FakeConnection | None = None

    def connect(self, on_disconnect=None) -> None:
        self.on_disconnect = on_disconnect
        self.allow_connect.wait(5)
        self.connected_to.append((self.host, self.port))
        if self.connect_error:
            raise ClientError(self.connect_error)
        self.connected.set()

    def server_identity(self) -> str:
        return self.identity

    def trust_server(self) -> None:
        self.trusted = True

    def disconnect(self) -> None:
        self.disconnected = True

    def has_identity_keys(self, uid: str) -> bool:
        return uid in self.keys_here

    def login(self, uid: str, password: str) -> None:
        self.calls.append(('login', uid, password))
        if self.passwords.get(uid) != password:
            raise ClientError('Login failed. Check your unique ID and password.')
        self.uid = uid

    def register(self, password: str) -> str:
        self.calls.append(('register', password))
        self.uid = UID
        return UID

    def is_online(self, peer_uid: str) -> bool:
        self.calls.append(('is_online', peer_uid))
        return peer_uid in self.online

    def open_connection(self, peer: Peer, display) -> FakeConnection:
        self.connection = FakeConnection(peer, display)
        return self.connection

    def close(self) -> None:
        pass


async def wait_until(pilot, condition, timeout: float = 5) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if condition():
            return
        await pilot.pause(0.02)
    raise AssertionError('condition not met in time')


async def type_into(pilot, selector: str, text: str) -> None:
    '''Puts text in a field all at once, for tests that only need it there.

    Each pilot.press() waits for the app to go idle (over 100 ms a key), so typing setup
    text key by key made the UI tests slow. Use press_into to test typing itself.'''
    field = pilot.app.screen.query_one(selector, Input)
    field.focus()
    await pilot.pause()
    field.insert_text_at_cursor(text)
    await pilot.pause()


async def press_into(pilot, selector: str, text: str) -> None:
    '''Types text into a field one key at a time, as a user would.'''
    pilot.app.screen.query_one(selector, Input).focus()
    await pilot.pause()
    await pilot.press(*text)


def message(app) -> str:
    return str(app.screen.query_one('#message', Static).content)


def bubbles(app) -> list[tuple[str, str]]:
    return [(next(iter(w.classes - {'bubble'})), str(w.content)) for w in app.screen.query('.bubble')]


class TestHelpers(unittest.TestCase):

    def test_sanitise_replaces_control_characters_but_keeps_newlines(self):
        self.assertEqual(sanitise('a\x1b[31mb\x07\nc\td'), 'a�[31mb�\nc\td')

    def test_plain_does_not_interpret_markup(self):
        self.assertEqual(str(plain('[bold]hi[/bold]')), '[bold]hi[/bold]')

    def test_reserved_nicknames_fall_back_to_uid(self):
        for nickname in (SENDER_YOU, SENDER_SYSTEM, ''):
            self.assertEqual(Peer(PEER_UID, nickname).nickname, PEER_UID)


class TestLoginScreen(unittest.IsolatedAsyncioTestCase):

    async def test_buttons_wait_for_the_server(self):
        client = FakeClient()
        client.allow_connect.clear()
        app = MessengerApp(client)
        async with app.run_test() as pilot:
            self.assertIsInstance(app.screen, LoginScreen)
            self.assertTrue(app.screen.query_one('#login-button', Button).disabled)
            self.assertIn('Connecting', message(app))
            client.allow_connect.set()
            await wait_until(pilot, lambda: not app.screen.query_one('#login-button', Button).disabled)
            self.assertFalse(app.screen.query_one('#message', Static).display)

    async def test_connection_failure_asks_for_the_server_again(self):
        client = FakeClient(connect_error='Could not connect to the server')
        app = MessengerApp(client)
        async with app.run_test() as pilot:
            await wait_until(pilot, lambda: isinstance(app.screen, ServerScreen))
            self.assertIn('Could not connect', message(app))
            self.assertEqual(app.screen.query_one('#server-address', Input).value, '127.0.0.1')  # ready to correct
            self.assertEqual(app.screen.query_one('#server-port', Input).value, '6174')
            self.assertIsNone(app.return_code)  # still running

            client.connect_error = ''
            await pilot.press('enter', 'enter')  # Enter moves to the port box, then connects
            await wait_until(pilot, lambda: isinstance(app.screen, LoginScreen))
            await wait_until(pilot, lambda: not app.screen.query_one('#login-button', Button).disabled)

    def use_fresh_data_folder(self) -> None:
        '''Settings saved by other tests (like the last server) mustn't affect this one.'''
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        environment = mock.patch.dict(os.environ, {'SECURE_MESSENGER_DATA': folder.name})
        environment.start()
        self.addCleanup(environment.stop)

    async def test_without_a_server_it_asks_for_one(self):
        self.use_fresh_data_folder()
        client = FakeClient(host='')
        app = MessengerApp(client)
        async with app.run_test() as pilot:
            await wait_until(pilot, lambda: isinstance(app.screen, ServerScreen))
            port_box = app.screen.query_one('#server-port', Input)
            self.assertEqual(port_box.value, '6174')  # filled in with the usual port
            self.assertEqual(client.connected_to, [])  # nothing is tried until an address is entered

            await pilot.press('enter', 'enter')
            self.assertIn("Enter the server's address", message(app))
            self.assertEqual(app.focused.id, 'server-address')

            await pilot.press(*'chat.example.com', 'enter')
            self.assertEqual(app.focused.id, 'server-port')  # Enter moves on to the port
            await pilot.press('backspace', 'backspace', 'backspace', 'backspace', *'7x0y00')
            self.assertEqual(port_box.value, '7000')  # only digits
            await pilot.press('enter')
            await wait_until(pilot, lambda: isinstance(app.screen, LoginScreen))
            self.assertEqual(client.connected_to, [('chat.example.com', 7000)])
            await wait_until(pilot, lambda: not app.screen.query_one('#login-button', Button).disabled)
            self.assertEqual((load_settings()['server'], load_settings()['port']), ('chat.example.com', 7000))

    async def test_the_last_server_is_suggested(self):
        self.use_fresh_data_folder()
        save_setting('server', 'remembered.example.com')
        save_setting('port', 7000)
        app = MessengerApp(FakeClient(host=''))
        async with app.run_test() as pilot:
            await wait_until(pilot, lambda: isinstance(app.screen, ServerScreen))
            self.assertEqual(app.screen.query_one('#server-address', Input).value, 'remembered.example.com')
            self.assertEqual(app.screen.query_one('#server-port', Input).value, '7000')

    async def test_a_new_server_shows_its_words_to_check(self):
        client = FakeClient()
        client.identity = 'new'
        app = MessengerApp(client)
        async with app.run_test() as pilot:
            await wait_until(pilot, lambda: isinstance(app.screen, CheckServerScreen))
            self.assertEqual(str(app.screen.query_one('#server-words', Static).content), 'amber falcon river quiet orbit lantern')
            self.assertEqual(app.focused.id, 'trust')
            self.assertFalse(app.connected)  # no logging in until the words are accepted
            await pilot.press('right')
            self.assertEqual(app.focused.id, 'leave')
            await pilot.press('right')
            self.assertEqual(app.focused.id, 'trust')

            await pilot.press('enter')  # They match
            await wait_until(pilot, lambda: isinstance(app.screen, LoginScreen))
            await wait_until(pilot, lambda: not app.screen.query_one('#login-button', Button).disabled)
            self.assertTrue(client.trusted)

    async def test_leaving_a_server_whose_words_dont_match(self):
        client = FakeClient()
        client.identity = 'new'
        app = MessengerApp(client)
        async with app.run_test() as pilot:
            await wait_until(pilot, lambda: isinstance(app.screen, CheckServerScreen))
            await pilot.press('escape')
            await wait_until(pilot, lambda: isinstance(app.screen, ServerScreen))
            self.assertTrue(client.disconnected)
            self.assertFalse(client.trusted)
            self.assertIn("words didn't match", message(app))
            self.assertEqual(app.screen.query_one('#server-address', Input).value, '127.0.0.1')  # ready to correct

    async def test_changed_words_are_a_warning_and_leaving_is_the_default(self):
        client = FakeClient()
        client.identity = 'changed'
        app = MessengerApp(client)
        async with app.run_test() as pilot:
            await wait_until(pilot, lambda: isinstance(app.screen, CheckServerScreen))
            self.assertIn('have changed', str(app.screen.query_one('#words-warning', Static).content))
            self.assertEqual(app.focused.id, 'leave')  # pressing Enter without reading is the safe choice
            await pilot.press('enter')
            await wait_until(pilot, lambda: isinstance(app.screen, ServerScreen))
            self.assertFalse(client.trusted)

    async def test_uid_field_only_accepts_valid_characters(self):
        app = MessengerApp(FakeClient())
        async with app.run_test() as pilot:
            await press_into(pilot, '#login-uid', 'Ab-c!d 1')  # letters, hyphens and spaces only
            self.assertEqual(app.screen.query_one('#login-uid', Input).value, 'Ab-cd ')
            await press_into(pilot, '#login-uid', 'x' * 50)
            self.assertEqual(len(app.screen.query_one('#login-uid', Input).value), 40)

    async def test_uid_words_are_completed_from_the_list(self):
        app = MessengerApp(FakeClient())
        async with app.run_test() as pilot:
            field = app.screen.query_one('#login-uid', Input)
            await type_into(pilot, '#login-uid', 'apple rive')  # four letters always pick out one word
            await wait_until(pilot, lambda: field._suggestion == 'apple river')
            await pilot.press('right')  # accepts it
            self.assertEqual(field.value, 'apple river')
            await type_into(pilot, '#login-uid', 'zqx')
            await pilot.pause()
            self.assertEqual(field._suggestion, '')  # nothing on the list starts that way

    async def test_pasting_a_uid_tidies_it_up(self):
        app = MessengerApp(FakeClient())
        async with app.run_test() as pilot:
            field = app.screen.query_one('#login-uid', Input)

            async def paste(text: str) -> str:
                field.post_message(events.Paste(text))
                await pilot.pause()
                return field.value

            self.assertEqual(await paste('  APPLE RIVER\nSTONE \n'), UID)  # spaces, newlines and capitals
            field.value = 'abc'
            self.assertEqual(await paste(f'Your unique ID: {PEER_UID}'), PEER_UID)  # replaces what was there
            field.value = ''
            self.assertEqual(await paste('apple, river'), 'apple-river')  # part of an ID is inserted as usual
            self.assertEqual(await paste('!!'), 'apple-river')  # text with no letters is ignored

    async def test_invalid_uid_and_empty_password_are_caught_before_sending(self):
        client = FakeClient()
        app = MessengerApp(client)
        async with app.run_test() as pilot:
            await wait_until(pilot, client.connected.is_set)
            await press_into(pilot, '#login-uid', 'apple river')
            await pilot.press('enter', 'enter')
            self.assertIn('it has 2 words, but unique IDs have three', message(app))
            await press_into(pilot, '#login-uid', 'apple river tunnle')  # focusing selects the old text, so this replaces it
            await pilot.press('enter', 'enter')
            self.assertIn("'tunnle' isn't one of the words unique IDs are made from (did you mean 'tunnel'?)", message(app))
            await press_into(pilot, '#login-uid', 'Apple River Stone')
            await pilot.press('enter', 'enter')
            self.assertIn('Enter your password', message(app))
            self.assertEqual(client.calls, [])

    async def test_an_id_not_registered_on_this_computer_is_explained_before_sending(self):
        client = FakeClient()
        app = MessengerApp(client)
        async with app.run_test() as pilot:
            await wait_until(pilot, client.connected.is_set)
            await type_into(pilot, '#login-uid', 'garden castle ocean')  # a real ID, but registered elsewhere
            await pilot.press('enter', *'pw', 'enter')
            self.assertIn("hasn't been registered on this computer", message(app))
            self.assertEqual(app.focused.id, 'login-uid')
            self.assertIsInstance(app.screen, LoginScreen)
            self.assertEqual(client.calls, [])  # the server was never asked

    async def test_wrong_password_then_right_password(self):
        client = FakeClient()
        app = MessengerApp(client)
        async with app.run_test() as pilot:
            await wait_until(pilot, client.connected.is_set)
            await type_into(pilot, '#login-uid', UID)
            await pilot.press('enter')
            self.assertEqual(app.focused.id, 'login-password')  # Enter moves to the password
            await pilot.press(*'wrong', 'enter')
            await wait_until(pilot, lambda: 'Login failed' in message(app))
            self.assertEqual(app.screen.query_one('#login-password', Input).value, '')
            self.assertEqual(app.focused.id, 'login-password')
            await pilot.press(*'right', 'enter')
            await wait_until(pilot, lambda: isinstance(app.screen, HomeScreen))
            self.assertEqual(client.calls, [('login', UID, 'wrong'), ('login', UID, 'right')])

    async def test_keyboard_shortcuts_switch_tabs(self):
        client = FakeClient()
        app = MessengerApp(client)
        async with app.run_test() as pilot:
            await wait_until(pilot, client.connected.is_set)
            self.assertEqual(app.focused.id, 'login-uid')  # works while typing in a field
            await pilot.press('ctrl+r')
            self.assertEqual(app.screen.query_one(TabbedContent).active, 'register-tab')
            self.assertEqual(app.focused.id, 'register-password')
            await pilot.press('ctrl+l')
            self.assertEqual(app.screen.query_one(TabbedContent).active, 'login-tab')
            self.assertEqual(app.focused.id, 'login-uid')

    async def test_arrow_keys_reach_the_tabs(self):
        client = FakeClient()
        app = MessengerApp(client)
        async with app.run_test() as pilot:
            await wait_until(pilot, client.connected.is_set)
            tabs = app.screen.query_one(TabbedContent)

            def current_tab_highlighted() -> bool:
                return app.screen.query_one('Tabs Tab.-active').styles.background.a > 0

            self.assertFalse(current_tab_highlighted())
            await pilot.press('up')
            self.assertTrue(current_tab_highlighted())  # shows the tabs have focus, like a focused button
            await pilot.press('right')  # from the ID box: up to the tabs, right to Register
            self.assertEqual(tabs.active, 'register-tab')
            await pilot.press('down')  # into the register form
            self.assertEqual(app.focused.id, 'register-password')
            await pilot.press('down')
            self.assertEqual(app.focused.id, 'register-confirm')
            await pilot.press('up', 'up', 'left')  # back up to the tabs, left to Log in
            self.assertEqual(tabs.active, 'login-tab')
            await pilot.press('down', 'down')
            self.assertEqual(app.focused.id, 'login-password')
            await type_into(pilot, '#login-uid', 'apple')
            await pilot.press('left', 'right')  # left and right still move the cursor in a box with text
            self.assertEqual(tabs.active, 'login-tab')

    def test_runs_without_the_mouse(self):
        app = MessengerApp(FakeClient())
        with mock.patch('textual.app.App.run') as run:
            app.run()
        self.assertIs(run.call_args.kwargs['mouse'], False)

    async def test_animations_are_off(self):
        app = MessengerApp(FakeClient())
        self.assertEqual(app.animation_level, 'none')

    async def test_register_requires_matching_passwords(self):
        client = FakeClient()
        app = MessengerApp(client)
        async with app.run_test() as pilot:
            await wait_until(pilot, client.connected.is_set)
            app.screen.query_one(TabbedContent).active = 'register-tab'
            await type_into(pilot, '#register-password', 'secret')
            await pilot.press('enter', *'secrex', 'enter')
            self.assertIn("don't match", message(app))
            self.assertEqual(client.calls, [])

    async def test_register_shows_the_new_uid_then_goes_home(self):
        client = FakeClient()
        app = MessengerApp(client)
        async with app.run_test() as pilot:
            await wait_until(pilot, client.connected.is_set)
            app.screen.query_one(TabbedContent).active = 'register-tab'
            await type_into(pilot, '#register-password', 'secret')
            await pilot.press('enter', *'secret', 'enter')
            await wait_until(pilot, lambda: isinstance(app.screen, RegisteredScreen))
            self.assertEqual(str(app.screen.query_one('#new-uid', Static).content), UID)
            self.assertEqual(app.focused.id, 'continue')
            await pilot.press('left')  # the buttons are a row: left and right move between them
            self.assertEqual(app.focused.id, 'copy')
            await pilot.press('left')  # and wrap round, like the tabs
            self.assertEqual(app.focused.id, 'continue')
            await pilot.press('enter')  # Continue
            await wait_until(pilot, lambda: isinstance(app.screen, HomeScreen))
            self.assertIn(UID, str(app.screen.query_one('#my-uid', Static).content))
            self.assertEqual(client.calls, [('register', 'secret')])


class TestHomeAndChat(unittest.IsolatedAsyncioTestCase):

    async def go_home(self, pilot, client) -> None:
        await wait_until(pilot, client.connected.is_set)
        await type_into(pilot, '#login-uid', UID)
        await pilot.press('enter', *'right', 'enter')
        await wait_until(pilot, lambda: isinstance(pilot.app.screen, HomeScreen))

    async def open_chat(self, pilot, client, nickname: str = 'Bob') -> FakeConnection:
        await type_into(pilot, '#peer-uid', PEER_UID)
        await pilot.press('enter', *nickname, 'enter')
        await wait_until(pilot, lambda: isinstance(pilot.app.screen, ChatScreen))
        return client.connection

    async def test_home_rejects_own_uid_and_offline_peers(self):
        client = FakeClient()
        app = MessengerApp(client)
        async with app.run_test() as pilot:
            await self.go_home(pilot, client)
            await type_into(pilot, '#peer-uid', UID)
            await pilot.press('enter', 'enter')
            self.assertIn('own unique ID', message(app))
            app.screen.query_one('#peer-uid', Input).value = ''
            await type_into(pilot, '#peer-uid', 'garden castle ocean')
            await pilot.press('enter', 'enter')
            await wait_until(pilot, lambda: "aren't online" in message(app))
            self.assertIsInstance(app.screen, HomeScreen)

    async def test_paste_into_peer_uid_and_copy_own_uid(self):
        client = FakeClient()
        app = MessengerApp(client)
        async with app.run_test() as pilot:
            await self.go_home(pilot, client)
            field = app.screen.query_one('#peer-uid', Input)
            field.post_message(events.Paste(f'{PEER_UID}\n'))
            await pilot.pause()
            self.assertEqual(field.value, PEER_UID)

            with mock.patch('terminal_ui.sys.platform', 'darwin'), mock.patch('terminal_ui.subprocess.run') as run:
                await pilot.press('ctrl+y')  # works while typing in a text box
                await pilot.pause()
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0], ['pbcopy'])
            self.assertEqual(run.call_args.kwargs['input'], UID.encode())

    async def test_chat_waits_for_session_then_sends(self):
        client = FakeClient()
        app = MessengerApp(client)
        async with app.run_test() as pilot:
            await self.go_home(pilot, client)
            connection = await self.open_chat(pilot, client)
            self.assertEqual(connection.peer.nickname, 'Bob')
            chat_input = app.screen.query_one('#chat-input', Input)
            self.assertTrue(chat_input.disabled)  # no typing until the session is set up

            connection.ready.set()
            await wait_until(pilot, lambda: not chat_input.disabled)
            self.assertIn('will see your messages', bubbles(app)[-1][1])
            await pilot.press(*'hello', 'enter')
            self.assertEqual(connection.sent, ['hello'])
            self.assertEqual(bubbles(app)[-1], ('user', 'hello'))
            self.assertEqual(chat_input.value, '')

    async def test_cursor_sits_after_the_placeholder(self):
        client = FakeClient()
        app = MessengerApp(client)
        async with app.run_test(size=(100, 24)) as pilot:
            await self.go_home(pilot, client)
            connection = await self.open_chat(pilot, client)
            connection.ready.set()
            chat_input = app.screen.query_one('#chat-input', Input)
            await wait_until(pilot, lambda: app.focused is chat_input)
            chat_input.cursor_blink = False  # so the cursor is always drawn
            await pilot.pause()

            def text_before_cursor() -> str:  # the cursor is the one cell drawn with a background colour
                text = ''
                for segment in chat_input.render_line(0):
                    if segment.style and segment.style.bgcolor and segment.style.bgcolor.name != 'default' \
                            and segment.style.bgcolor != chat_input.rich_style.bgcolor:
                        return text
                    text += segment.text
                raise AssertionError('no cursor drawn')

            self.assertEqual(text_before_cursor(), chat_input.placeholder)  # after all of it, not on the first letter
            chat_input.insert_text_at_cursor('h')
            # Already narrowed, before any message is handled: otherwise the next frame shows the h at
            # the left of a box still as wide as the placeholder
            self.assertEqual(chat_input.styles.width.value, 2)
            await pilot.press('i')
            self.assertEqual(text_before_cursor(), 'hi')

    async def test_files_are_sent_in_the_background(self):
        client = FakeClient()
        app = MessengerApp(client)
        async with app.run_test() as pilot:
            await self.go_home(pilot, client)
            connection = await self.open_chat(pilot, client)
            connection.ready.set()
            await wait_until(pilot, lambda: not app.screen.query_one('#chat-input', Input).disabled)
            app.screen.query_one('#chat-input', Input).value = '<FILE> ~/photo.jpg'
            await pilot.press('enter')
            await wait_until(pilot, lambda: connection.sent == ['<FILE> ~/photo.jpg'])
            self.assertFalse(connection.sent_on_main_thread)

    async def test_peer_messages_are_shown_literally(self):
        client = FakeClient()
        app = MessengerApp(client)
        async with app.run_test() as pilot:
            await self.go_home(pilot, client)
            connection = await self.open_chat(pilot, client)
            connection.ready.set()
            connection.peer_says('[bold]not bold[/bold] \x1b[2J')
            await wait_until(pilot, lambda: any(kind == 'peer' for kind, _ in bubbles(app)))
            self.assertIn(('peer', '[bold]not bold[/bold] �[2J'), bubbles(app))

    async def test_keys_scroll_the_conversation(self):
        client = FakeClient()
        app = MessengerApp(client)
        async with app.run_test(size=(80, 20)) as pilot:
            await self.go_home(pilot, client)
            connection = await self.open_chat(pilot, client)
            connection.ready.set()
            await wait_until(pilot, lambda: not app.screen.query_one('#chat-input', Input).disabled)
            for number in range(40):
                app.screen.display('Bob', f'message {number}')
            messages = app.screen.query_one('#messages')
            await wait_until(pilot, lambda: messages.max_scroll_y > 0 and messages.scroll_y == messages.max_scroll_y)
            bottom = messages.scroll_y
            await pilot.press('pageup')
            await wait_until(pilot, lambda: messages.scroll_y < bottom)
            await pilot.press('up')
            await pilot.press('pagedown', 'pagedown', 'down')
            await wait_until(pilot, lambda: messages.scroll_y == bottom)
            self.assertEqual(app.focused.id, 'chat-input')  # typing carries on as normal

    async def test_peer_leaving_disables_input(self):
        client = FakeClient()
        app = MessengerApp(client)
        async with app.run_test() as pilot:
            await self.go_home(pilot, client)
            connection = await self.open_chat(pilot, client)
            connection.ready.set()
            chat_input = app.screen.query_one('#chat-input', Input)
            await wait_until(pilot, lambda: not chat_input.disabled)
            connection.peer_leaves()
            await wait_until(pilot, lambda: chat_input.disabled)
            self.assertIn('has ended', chat_input.placeholder)
            self.assertFalse(connection.killed)  # the peer left; nothing to tell them
            await pilot.press('escape')
            await wait_until(pilot, lambda: isinstance(app.screen, HomeScreen))

    async def test_escape_and_quit_leave_and_tell_the_peer(self):
        for leave_keys in (['escape'], [*'/quit', 'enter']):
            with self.subTest(keys=leave_keys):
                client = FakeClient()
                app = MessengerApp(client)
                async with app.run_test() as pilot:
                    await self.go_home(pilot, client)
                    connection = await self.open_chat(pilot, client)
                    connection.ready.set()
                    await wait_until(pilot, lambda app=app: not app.screen.query_one('#chat-input', Input).disabled)
                    await pilot.press(*leave_keys)
                    await wait_until(pilot, lambda app=app: isinstance(app.screen, HomeScreen))
                    self.assertTrue(connection.killed)
                    self.assertEqual(connection.sent, [])
                    self.assertFalse(app.screen.query_one('#start', Button).disabled)

    async def test_leaving_before_the_session_starts_cancels_it(self):
        client = FakeClient()
        app = MessengerApp(client)
        async with app.run_test() as pilot:
            await self.go_home(pilot, client)
            connection = await self.open_chat(pilot, client)
            await pilot.press('escape')  # establish() is still waiting
            await wait_until(pilot, lambda: isinstance(app.screen, HomeScreen))
            self.assertTrue(connection.killed)
            connection.ready.set()  # let the worker finish; it must not touch the closed screen

    async def test_server_lost_exits(self):
        client = FakeClient()
        app = MessengerApp(client)
        async with app.run_test() as pilot:
            await self.go_home(pilot, client)
            threading.Thread(target=client.on_disconnect).start()
            await wait_until(pilot, lambda: app.return_code == 1)


if __name__ == '__main__':
    unittest.main()
