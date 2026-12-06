'''
Outline:
The terminal user interface, built with Textual. It has three screens:
  - LoginScreen: log in with a unique ID and password, or register a new account
  - HomeScreen: shows your unique ID and starts a chat with someone else's
  - ChatScreen: one end-to-end encrypted conversation

The screens never talk to the network directly. They call the Client (and the
Connection it opens) from background threads, because those calls block while
waiting for the server, and update the screen with the result.
'''

# Python Imports
import re
import subprocess
import sys
import threading
from typing import ClassVar

from rich.cells import cell_len
from rich.text import Text
from textual import events, on, work
from textual.app import App, ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen, Screen
from textual.strip import Strip
from textual.theme import Theme
from textual.widgets import (
    Button,
    Footer,
    Input,
    Label,
    Static,
    TabbedContent,
    TabPane,
)

# Local Imports
from client import Client, ClientError
from connections import SENDER_SYSTEM, SENDER_YOU, Connection, Peer

# Global Variables
USER, PEER, SYSTEM = 'user', 'peer', 'system'  # kinds of message, which decide how they are drawn
UID_CHARACTERS: str = r'[a-z0-9]*'
UID_LENGTH: int = 16
WHOLE_UID = re.compile(r'(?<![a-z0-9])[a-z0-9]{16}(?![a-z0-9])')  # a complete unique ID within other text
MAX_NICKNAME_LENGTH: int = 32
CONNECTION_CHECK_INTERVAL: float = 0.25  # seconds between checks for the peer having left

# The look: green text on black, like an old phosphor terminal
GREEN, BRIGHT_GREEN, DIM_GREEN, BLACK = '#33ff66', '#8cffa8', '#1d8a3a', '#000000'
PHOSPHOR = Theme(
    name='phosphor', dark=True,
    primary=GREEN, secondary=DIM_GREEN, accent=BRIGHT_GREEN, foreground=GREEN,
    background=BLACK, surface=BLACK, panel=BLACK,
    success=GREEN, warning='#ffcc33', error='#ff6b6b',
    variables={
        'block-cursor-foreground': BLACK,
        'block-cursor-background': GREEN,
        'input-cursor-foreground': BLACK,
        'input-cursor-background': GREEN,
        'input-selection-background': f'{GREEN} 35%',
        'footer-background': BLACK,
        'footer-item-background': BLACK,
        'footer-key-foreground': BRIGHT_GREEN,
        'footer-key-background': BLACK,
        'footer-description-foreground': DIM_GREEN,
        'footer-description-background': BLACK,
    },
)


def sanitise(text: str) -> str:
    '''Replaces control characters (escape codes, etc.) so a peer can't mess with the terminal.
    Newlines and tabs are kept, since they are part of normal messages.'''
    return ''.join(char if char.isprintable() or char in '\n\t' else '�' for char in text)


def plain(text: str) -> Text:
    '''Wraps text as a Rich Text object, so it is shown literally: square brackets in a message
    are never interpreted as Textual markup.'''
    return Text(sanitise(text))


def button(label: str, **kwargs) -> Button:
    '''A flat, one-line button drawn as [ label ].'''
    text: Text = Text(f'[ {label} ]')
    flat: Button = Button(text, compact=True, **kwargs)
    # Set here rather than in the CSS: Textual's CSS parser refuses line-pad: 0, and Button always
    # leaves a cell of space either side of its label unless it is given an exact width
    flat.styles.line_pad = 0
    flat.styles.width = text.cell_len
    return flat


def field(text_box: Input) -> Horizontal:
    '''A text box with a > prompt in front of it, which lights up while the box has focus.'''
    return Horizontal(Static('>', classes='prompt'), text_box, classes='field')


class TitleBar(Static):
    '''The line along the top: the app's name, then the screen's sub title (if any).'''

    def on_mount(self) -> None:
        self.watch(self.screen, 'sub_title', self.show)

    def show(self, sub_title: str) -> None:
        title: Text = Text('secure messenger', style='bold')
        if sub_title:
            title.append(f'  ·  {sanitise(sub_title)}', style=DIM_GREEN)
        self.update(title)


class ChatInput(Input):
    '''The box messages are typed in. While it's empty, the cursor sits after the placeholder text,
    where the end of a typed message would be (next to the <), not on top of the placeholder's first
    letter as in a normal Input.

    The box is just wide enough for its text, so the text sits against the < on its right.'''

    def fit_to_text(self) -> None:
        if self.parent is None:
            return
        available: int = self.parent.content_size.width - 2  # room for the ' <'
        wanted: int = cell_len(self.value or self.placeholder) + 1  # + 1 for the cursor
        self.styles.width = max(1, min(wanted, available))

    def _watch_value(self, value: str) -> None:
        super()._watch_value(value)
        # Resize now, in the same frame as the new text. Waiting for the Changed message is a frame
        # too late: the first letter would flash at the left of the box while it's still placeholder-wide
        self.fit_to_text()

    def render_line(self, y: int) -> Strip:
        if y != 0 or self.value or not self.placeholder:
            return super().render_line(y)

        width: int = self.scrollable_content_region.width + 1  # Input keeps one extra cell for the cursor
        text: Text = Text(self.placeholder, end='', no_wrap=True, overflow='ellipsis')
        text.truncate(width - 1, overflow='ellipsis')  # if the box is too narrow, cut the text, not the cursor
        text.stylize(self.get_component_rich_style('input--placeholder'))
        cursor: Text = Text(' ', end='')
        if self.has_focus and self._cursor_visible:
            cursor.stylize(self.get_component_rich_style('input--cursor'))
        text.append_text(cursor)

        console = self.app.console
        strip: Strip = Strip(console.render(text, self.app.console_options.update_width(width)))
        return strip.extend_cell_length(width).apply_style(self.rich_style)


class UIDInput(Input):
    '''A text box for a unique ID. Only accepts the characters a unique ID can contain, and
    tidies up pasted text first, so that stray spaces, newlines or capitals don't get the whole
    paste rejected.'''

    def __init__(self, **kwargs) -> None:
        super().__init__(placeholder='16 lowercase letters or digits', restrict=UID_CHARACTERS,
                         max_length=UID_LENGTH, **kwargs)

    def _on_paste(self, event: events.Paste) -> None:
        event.prevent_default()  # replaces Input's own paste handling
        event.stop()
        text: str = re.sub(r'\s', '', event.text).lower()
        if match := WHOLE_UID.search(event.text.lower()):
            self.value = match[0]  # a complete ID replaces whatever was typed already
            self.cursor_position = len(self.value)
        elif text:
            selection = self.selection
            if selection.is_empty:
                self.insert_text_at_cursor(text)
            else:
                self.replace(text, *selection)


#########################################################################################
# LOGIN
class LoginScreen(Screen):
    '''Log in with an existing unique ID, or register a new one.'''

    # Keyboard shortcuts for the tabs (the app doesn't use the mouse)
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding('ctrl+l', "show_tab('login-tab')", 'Log in', priority=True),
        Binding('ctrl+r', "show_tab('register-tab')", 'Register', priority=True),
    ]

    def compose(self) -> ComposeResult:
        client: Client = self.app.client
        yield TitleBar()
        with Vertical(id='login-box', classes='form'):
            yield Static(f'Connecting to {client.host}:{client.port}…', id='message', classes='busy')
            with TabbedContent(id='tabs'):
                with TabPane('Log in', id='login-tab'):
                    yield Label('Unique ID')
                    yield field(UIDInput(id='login-uid'))
                    yield Label('Password')
                    yield field(Input(password=True, id='login-password'))
                    yield button('Log in', id='login-button', disabled=True)
                with TabPane('Register', id='register-tab'):
                    yield Static('A unique ID will be generated for you. Share it with the people you want '
                                 'to talk to.', classes='hint')
                    yield Label('Password')
                    yield field(Input(password=True, id='register-password'))
                    yield Label('Confirm password')
                    yield field(Input(password=True, id='register-confirm'))
                    yield button('Register', id='register-button', disabled=True)
        yield Footer()

    def on_mount(self) -> None:
        self.query_one('#login-uid', Input).focus()

    def server_connected(self) -> None:
        '''Called by the app once it has connected to the server.'''
        self.show_message('')
        self.set_busy(False)

    #####################################################################################
    # MESSAGES AND STATE
    def show_message(self, text: str, kind: str = 'error') -> None:
        message: Static = self.query_one('#message', Static)
        message.update(plain(text))
        message.set_classes(kind)
        message.display = bool(text)

    def set_busy(self, busy: bool) -> None:
        '''Disables the form while a request is running, so it can't be sent twice.'''
        for widget in self.query(Input):
            widget.disabled = busy
        for button in self.query(Button):
            button.disabled = busy

    def action_show_tab(self, tab: str) -> None:
        self.query_one(TabbedContent).active = tab
        self.query_one('#login-uid' if tab == 'login-tab' else '#register-password', Input).focus()

    @on(TabbedContent.TabActivated)
    def tab_changed(self) -> None:
        # Focus stays on the tabs, so the arrow keys can keep switching between them. Tab moves into the form
        if self.app.connected:
            self.show_message('')

    #####################################################################################
    # LOGGING IN
    @on(Input.Submitted, '#login-uid')
    def uid_entered(self) -> None:
        self.query_one('#login-password', Input).focus()

    @on(Input.Submitted, '#login-password')
    @on(Button.Pressed, '#login-button')
    def submit_login(self) -> None:
        if not self.app.connected:
            return
        uid: str = self.query_one('#login-uid', Input).value.strip()
        password: str = self.query_one('#login-password', Input).value

        if error := self.app.client.is_uid_invalid(uid):
            self.show_message(f'That unique ID is invalid: {error}.')
            self.query_one('#login-uid', Input).focus()
            return
        if not password:
            self.show_message('Enter your password.')
            self.query_one('#login-password', Input).focus()
            return

        self.set_busy(True)
        self.show_message('Logging in…', 'busy')
        self.login(uid, password)

    @work(thread=True, exclusive=True, group='account')
    def login(self, uid: str, password: str) -> None:
        try:
            self.app.client.login(uid, password)
        except ClientError as error:
            self.app.call_from_thread(self.request_failed, str(error), '#login-password')
            return
        self.app.call_from_thread(self.app.logged_in)

    #####################################################################################
    # REGISTERING
    @on(Input.Submitted, '#register-password')
    def password_entered(self) -> None:
        self.query_one('#register-confirm', Input).focus()

    @on(Input.Submitted, '#register-confirm')
    @on(Button.Pressed, '#register-button')
    def submit_register(self) -> None:
        if not self.app.connected:
            return
        password: str = self.query_one('#register-password', Input).value
        confirm: str = self.query_one('#register-confirm', Input).value

        if not password:
            self.show_message('Choose a password.')
            self.query_one('#register-password', Input).focus()
            return
        if password != confirm:
            self.show_message("The passwords don't match.")
            self.query_one('#register-confirm', Input).value = ''
            self.query_one('#register-confirm', Input).focus()
            return

        self.set_busy(True)
        self.show_message('Generating your keys and registering. This can take a few seconds…', 'busy')
        self.register(password)

    @work(thread=True, exclusive=True, group='account')
    def register(self, password: str) -> None:
        try:
            uid: str = self.app.client.register(password)
        except ClientError as error:
            self.app.call_from_thread(self.request_failed, str(error), '#register-password')
            return
        self.app.call_from_thread(self.app.push_screen, RegisteredScreen(uid), lambda _: self.app.logged_in())

    def request_failed(self, error: str, password_field: str) -> None:
        self.set_busy(False)
        self.show_message(error)
        for field in ('#login-password', '#register-password', '#register-confirm'):
            self.query_one(field, Input).value = ''
        self.query_one(password_field, Input).focus()


class RegisteredScreen(ModalScreen[None]):
    '''Shows a newly registered user their unique ID.'''

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding('ctrl+y', 'copy_uid', 'Copy my ID', priority=True),
        Binding('escape', 'dismiss', 'Continue'),
    ]

    def __init__(self, uid: str) -> None:
        super().__init__()
        self.uid: str = uid

    def compose(self) -> ComposeResult:
        with Vertical(id='registered-box', classes='form'):
            yield Static('Registration successful', classes='title')
            yield Static('Your unique ID is')
            yield Static(self.uid, id='new-uid')
            yield Static('Save it: you need it to log in, and other people need it to message you. '
                         'You can only log in with it on this computer.', classes='hint')
            with Horizontal(classes='buttons'):
                yield button('Copy ID', id='copy')
                yield button('Continue', id='continue')

    def on_mount(self) -> None:
        self.query_one('#continue', Button).focus()

    @on(Button.Pressed, '#copy')
    def action_copy_uid(self) -> None:
        self.app.copy_uid(self.uid)

    @on(Button.Pressed, '#continue')
    def finish(self) -> None:
        self.dismiss()


#########################################################################################
# HOME
class HomeScreen(Screen):
    '''Shows the user's unique ID and starts chats.'''

    BINDINGS: ClassVar[list[BindingType]] = [Binding('ctrl+y', 'copy_uid', 'Copy my ID', priority=True)]

    def compose(self) -> ComposeResult:
        yield TitleBar()
        with Vertical(id='home-box', classes='form'):
            with Horizontal(id='my-uid-row'):
                yield Static(plain(f'Your unique ID: {self.app.client.uid}'), id='my-uid')
                yield button('Copy', id='copy')
            yield Static('Start a chat', classes='title')
            yield Label('Their unique ID')
            yield field(UIDInput(id='peer-uid'))
            yield Label('Nickname (optional, only shown to you)')
            yield field(Input(max_length=MAX_NICKNAME_LENGTH, id='nickname'))
            yield button('Start chat', id='start')
            yield Static('', id='message')
        yield Footer()

    def on_mount(self) -> None:
        self.sub_title = self.app.client.uid
        self.query_one('#message', Static).display = False
        self.query_one('#peer-uid', Input).focus()

    def on_screen_resume(self) -> None:
        '''Back from a chat: get ready to start another.'''
        self.set_busy(False)
        self.query_one('#peer-uid', Input).focus()

    def show_message(self, text: str, kind: str = 'error') -> None:
        message: Static = self.query_one('#message', Static)
        message.update(plain(text))
        message.set_classes(kind)
        message.display = bool(text)

    def set_busy(self, busy: bool) -> None:
        for widget in (self.query_one('#peer-uid', Input), self.query_one('#nickname', Input),
                       self.query_one('#start', Button)):
            widget.disabled = busy

    @on(Button.Pressed, '#copy')
    def action_copy_uid(self) -> None:
        self.app.copy_uid(self.app.client.uid)

    @on(Input.Submitted, '#peer-uid')
    def peer_uid_entered(self) -> None:
        self.query_one('#nickname', Input).focus()

    @on(Input.Submitted, '#nickname')
    @on(Button.Pressed, '#start')
    def submit(self) -> None:
        peer_uid: str = self.query_one('#peer-uid', Input).value.strip()
        nickname: str = self.query_one('#nickname', Input).value.strip()

        if error := self.app.client.is_uid_invalid(peer_uid):
            self.show_message(f'That unique ID is invalid: {error}.')
            self.query_one('#peer-uid', Input).focus()
            return

        self.set_busy(True)
        self.show_message('Looking for them…', 'busy')
        self.find_peer(peer_uid, nickname)

    @work(thread=True, exclusive=True, group='peer')
    def find_peer(self, peer_uid: str, nickname: str) -> None:
        try:
            online: bool = self.app.client.is_online(peer_uid)
        except ClientError as error:
            self.app.call_from_thread(self.find_failed, str(error))
            return
        if not online:
            self.app.call_from_thread(self.find_failed, "They aren't online right now, or that unique ID "
                                                        "isn't registered. Chats need both people online.")
            return
        self.app.call_from_thread(self.open_chat, Peer(peer_uid, nickname))

    def find_failed(self, error: str) -> None:
        self.set_busy(False)
        self.show_message(error)
        self.query_one('#peer-uid', Input).focus()

    def open_chat(self, peer: Peer) -> None:
        self.show_message('')
        self.query_one('#peer-uid', Input).value = ''
        self.query_one('#nickname', Input).value = ''
        self.app.push_screen(ChatScreen(peer))


#########################################################################################
# CHAT
class ChatScreen(Screen):
    '''One conversation. The peer's messages are on the left, the user's on the right.'''

    # Scrolling is done with the keyboard. In a terminal set to send arrow keys for the scroll
    # wheel (as Terminal.app does by default), the wheel scrolls the conversation too
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding('escape', 'leave', 'Leave chat'),
        Binding('pageup', 'scroll_messages(-1, True)', 'Scroll up'),
        Binding('pagedown', 'scroll_messages(1, True)', 'Scroll down'),
        Binding('up', 'scroll_messages(-1, False)', show=False),
        Binding('down', 'scroll_messages(1, False)', show=False),
    ]

    def __init__(self, peer: Peer) -> None:
        super().__init__()
        self.peer: Peer = peer
        self.connection: Connection
        self.ended: bool = False

    def compose(self) -> ComposeResult:
        yield TitleBar()
        yield VerticalScroll(id='messages')
        # Like the messages you send, what you type is on the right, with a < after it
        with Horizontal(id='compose'):
            yield ChatInput(placeholder='Starting a secure session…', id='chat-input', disabled=True)
            yield Static('<', classes='marker')
        yield Footer()

    def on_mount(self) -> None:
        self.sub_title = f'Chat with {sanitise(self.peer.nickname)}'
        self.query_one('#messages', VerticalScroll).anchor()  # stay scrolled to the newest message

        self.connection = self.app.client.open_connection(self.peer, self.display_from_any_thread)
        self.display(SENDER_SYSTEM, f'Starting a secure session with {self.peer.nickname}…')
        self.establish()
        self.set_interval(CONNECTION_CHECK_INTERVAL, self.check_connection)
        self.call_after_refresh(self.fit_chat_input)

    def on_resize(self) -> None:
        self.call_after_refresh(self.fit_chat_input)

    def fit_chat_input(self) -> None:
        '''Resizes the chat box after something other than typing changes, like the window or the placeholder.'''
        self.query_one('#chat-input', ChatInput).fit_to_text()

    @work(thread=True, exit_on_error=False)
    def establish(self) -> None:
        try:
            established: bool = self.connection.establish()
        except Exception as error:  # noqa: BLE001 - e.g. a bad signature on their prekey bundle; shown to the user
            self.app.call_from_thread(self.display, SENDER_SYSTEM, f'Could not start a secure session: {error}')
            return
        if established:
            self.app.call_from_thread(self.session_started)

    def session_started(self) -> None:
        if self.connection.is_initiator:
            self.display(SENDER_SYSTEM, f'Secure session started. {self.peer.nickname} will see your messages '
                                        'once they open a chat with you.')
        else:
            self.display(SENDER_SYSTEM, 'Secure session started.')
        chat_input: Input = self.query_one('#chat-input', Input)
        chat_input.placeholder = 'Type a message and press Enter. <FILE> path sends a file.'
        chat_input.disabled = False
        chat_input.focus()
        self.fit_chat_input()

    def check_connection(self) -> None:
        '''Notices when the conversation ends from the other side (or the server goes away).'''
        if self.ended or self.connection.running or not self.connection.use_double_ratchet:
            return
        self.ended = True
        chat_input: Input = self.query_one('#chat-input', Input)
        chat_input.disabled = True
        chat_input.placeholder = 'The conversation has ended. Press Esc to go back.'
        self.fit_chat_input()

    #####################################################################################
    # MESSAGES
    def display_from_any_thread(self, sender: str, message: str) -> None:
        '''The Connection's display function. It is called from the connection's own threads
        as well as this one, and the screen may only be changed from this one.'''
        if threading.current_thread() is threading.main_thread():
            self.display(sender, message)
            return
        try:
            self.app.call_from_thread(self.display, sender, message)
        except RuntimeError:  # the app has already closed
            pass

    def display(self, sender: str, message: str) -> None:
        '''Adds a message to the conversation.'''
        if not self.is_attached:  # the user has already left this chat
            return
        kind: str = USER if sender == SENDER_YOU else SYSTEM if sender == SENDER_SYSTEM else PEER
        bubble: Static = Static(plain(message), classes=f'bubble {kind}', markup=False)
        # Their messages start with a >, yours end with a <, like the line you type them on
        parts: tuple[Static, ...] = ((Static('>', classes='marker'), bubble) if kind == PEER else
                                     (bubble, Static('<', classes='marker')) if kind == USER else (bubble,))
        self.query_one('#messages', VerticalScroll).mount(Horizontal(*parts, classes=f'row {kind}'))

    @on(Input.Submitted, '#chat-input')
    def send(self, event: Input.Submitted) -> None:
        text: str = event.value.strip()
        event.input.value = ''
        if text == '/quit':
            self.action_leave()
        elif Connection.is_file_command(text):
            self.send_file(text)
        elif text:
            try:
                self.connection.send(text)  # the connection displays the message itself once it's sent
            except OSError as error:
                self.display(SENDER_SYSTEM, f'Could not send: {error}')

    @work(thread=True, group='files', exit_on_error=False)
    def send_file(self, command: str) -> None:
        '''Sends a file in the background, since reading and compressing a big one takes a moment.'''
        try:
            self.connection.send(command)  # the connection reports progress through display
        except OSError as error:
            self.display_from_any_thread(SENDER_SYSTEM, f'Could not send the file: {error}')

    def action_scroll_messages(self, direction: int, by_page: bool) -> None:
        messages: VerticalScroll = self.query_one('#messages', VerticalScroll)
        if by_page:
            messages.scroll_page_up() if direction < 0 else messages.scroll_page_down()
        else:
            messages.scroll_relative(y=direction)

    def action_leave(self) -> None:
        if self.connection.running:
            self.connection.kill_instance()  # tells the peer, or cancels a session still being set up
        self.app.pop_screen()


#########################################################################################
# APP
class MessengerApp(App):
    '''The client's terminal UI.'''

    TITLE = 'Secure Messenger'
    BINDINGS: ClassVar[list[BindingType]] = [Binding('ctrl+q', 'quit', 'Quit', priority=True)]
    ENABLE_COMMAND_PALETTE = False
    CSS = '''
    Screen {
        background: $background;
        color: $foreground;
    }
    LoginScreen, HomeScreen {
        align: center middle;
    }
    RegisteredScreen {
        align: center middle;
        background: $background 70%;
    }

    /* The title line and the footer: plain text, no bars */
    TitleBar {
        dock: top;
        width: 100%;
        padding: 0 1;
        color: $primary;
        border-bottom: solid $secondary;
    }
    Footer, FooterKey, FooterKey .footer-key--key, FooterKey .footer-key--description {
        background: $background;
    }

    /* Forms */
    .form {
        width: 64;
        max-width: 100%;
        height: auto;
        padding: 0 2;
    }
    #registered-box {
        border: round $secondary;
        background: $background;
        padding: 1 2;
    }
    .title {
        text-style: bold;
        color: $accent;
        margin-bottom: 1;
    }
    .hint {
        color: $secondary;
        margin: 1 0;
    }
    Label {
        color: $secondary;
        margin-top: 1;
    }
    #message {
        height: auto;
        margin-bottom: 1;
    }
    HomeScreen #message {
        margin-top: 1;
    }
    #message.error {
        color: $error;
    }
    #message.busy {
        color: $secondary;
    }
    #new-uid {
        text-style: bold;
        color: $accent;
        margin: 1 0;
    }
    #my-uid-row {
        height: auto;
        margin-bottom: 1;
    }
    #my-uid {
        width: auto;
        margin-right: 2;
    }

    /* Text boxes: no box, just a > prompt that lights up while you type */
    .field {
        height: 1;
    }
    .prompt {
        width: 2;
        color: $secondary;
    }
    .field:focus-within .prompt {
        color: $accent;
        text-style: bold;
    }
    Input, Input:focus {
        border: none;
        background: transparent;
        background-tint: transparent;
        padding: 0;
        height: 1;
        width: 1fr;
        color: $accent;
    }
    Input > .input--placeholder {
        color: $secondary;
    }
    Input:disabled {
        opacity: 1;
        background: transparent;
    }

    /* Buttons: flat [ text ], highlighted while focused */
    Button, Button:hover, Button:focus, Button.-active, Button:disabled {  /* :hover undoes Textual's */
        background: transparent;
        border: none;
        tint: transparent;
        min-width: 0;
        height: 1;
        padding: 0;
        color: $primary;
        text-style: none;
    }
    Button:focus {
        color: $background;
        background: $primary;
        text-style: bold;
    }
    Button:disabled {
        color: $secondary;
    }
    .form > Button, .form TabPane > Button {
        margin-top: 1;
    }
    .buttons {
        height: auto;
        margin-top: 1;
    }
    .buttons Button {
        margin-right: 2;
    }

    /* Log in / Register tabs: the active one is bright, the other dim */
    TabbedContent, TabPane, ContentSwitcher {
        height: auto;
    }
    TabPane {
        padding: 0;
    }
    Tabs {
        height: 1;
    }
    Tabs Underline {
        display: none;
    }
    Tab {
        color: $secondary;
        padding: 0 2 0 0;
    }
    Tab.-active, Tabs:focus .-active {
        color: $accent;
        background: transparent;
        text-style: bold underline;
    }

    /* Chat: their messages on the left after a >, yours on the right before a < */
    #messages {
        height: 1fr;
        padding: 1 1 0 1;
        scrollbar-size-vertical: 1;
        scrollbar-background: $background;
        scrollbar-color: $secondary;
        scrollbar-color-active: $accent;
    }
    .row {
        height: auto;
    }
    .row.user {
        align-horizontal: right;
    }
    .row.system {
        align-horizontal: center;
        margin: 1 0;
    }
    .marker {
        width: 2;
        color: $secondary;
    }
    .row.user .marker {
        padding-left: 1;
    }
    .bubble {
        width: auto;
        max-width: 75%;
        height: auto;
    }
    .bubble.user {
        color: $primary;
    }
    .bubble.peer {
        color: $accent;
    }
    .bubble.system {
        color: $secondary;
        text-style: italic;
    }
    #compose {
        height: 2;
        align-horizontal: right;
        padding: 0 1;
        border-top: solid $secondary;
    }
    #compose .marker {
        padding-left: 1;
        color: $accent;
    }
    #chat-input {
        width: auto;
    }

    /* Notifications */
    Toast {
        background: $background;
        border-left: none;
        border: round $secondary;
        color: $primary;
    }
    '''

    def __init__(self, client: Client) -> None:
        super().__init__()
        # No animations: e.g. the sliding underline when switching tabs is drawn frame by frame,
        # which is slow in terminals that redraw slowly (like macOS Terminal)
        self.animation_level = 'none'
        self.register_theme(PHOSPHOR)
        self.theme = 'phosphor'
        self.client: Client = client
        self.connected: bool = False
        self.login_screen: LoginScreen = LoginScreen()

    def run(self, *args, **kwargs):
        '''Runs the app without the mouse. Terminals like macOS Terminal and iTerm2 can't show a
        pointer over things that can be clicked, so the app is driven by the keyboard, and the
        terminal keeps the mouse for its own use, such as selecting and copying text.'''
        kwargs.setdefault('mouse', False)
        return super().run(*args, **kwargs)

    async def on_mount(self) -> None:
        # Wait for the login screen to finish mounting first: if the connection fails straight
        # away, the app exits, and that must not happen while the screen is still being built
        await self.push_screen(self.login_screen)
        self.connect_to_server()

    @work(thread=True, exit_on_error=False)
    def connect_to_server(self) -> None:
        try:
            self.client.connect(on_disconnect=self.server_lost_from_thread)
        except ClientError as error:
            self.call_from_thread(self.exit, None, 1, str(error))
            return
        self.call_from_thread(self.server_connected)

    def server_connected(self) -> None:
        self.connected = True
        self.login_screen.server_connected()

    def server_lost_from_thread(self) -> None:
        '''Called on the receiver's thread when the server goes away.'''
        try:
            self.call_from_thread(self.exit, None, 1, 'Lost connection to the server.')
        except RuntimeError:  # the app has already closed
            pass

    def logged_in(self) -> None:
        self.switch_screen(HomeScreen())

    def copy_uid(self, uid: str) -> None:
        '''Copies uid to the clipboard. On macOS this uses pbcopy, because Terminal.app ignores
        the escape code Textual normally copies with.'''
        self.copy_to_clipboard(uid)
        if sys.platform == 'darwin':
            try:
                subprocess.run(['pbcopy'], input=uid.encode(), check=True, timeout=5)
            except (OSError, subprocess.SubprocessError):
                pass
            else:
                self.notify('Copied your unique ID to the clipboard.')
                return
        self.notify('Copied your unique ID to the clipboard (if your terminal allows it).')

