'''Tests for where the app keeps its files (paths.py), reading server addresses, and choosing a
clipboard program. Run from the project root: ./venv/bin/python -m unittest tests.test_paths'''

# Python Imports
import json
import os
import stat
import sys
import tempfile
import unittest
from unittest import mock

# Local Imports
import client
import paths
from client import Client, format_server_address, parse_host, parse_port
from terminal_ui import clipboard_command

HOME: str = os.path.expanduser('~')


class TestDataFolders(unittest.TestCase):

    def without_override(self, platform: str, **environment: str):
        '''Pretends to be on platform, with SECURE_MESSENGER_DATA unset and environment set.'''
        environ = {name: value for name, value in os.environ.items() if name != paths.DATA_DIR_ENV}
        environ.pop('XDG_DATA_HOME', None)
        environ.pop('APPDATA', None)
        environ.update(environment)
        return mock.patch.multiple('paths', sys=mock.Mock(platform=platform)), mock.patch.dict(os.environ, environ, clear=True)

    def data_dir_on(self, platform: str, **environment: str) -> str:
        platform_patch, environ_patch = self.without_override(platform, **environment)
        with platform_patch, environ_patch:
            return paths.data_dir()

    def test_each_platform_has_its_usual_folder(self):
        self.assertEqual(self.data_dir_on('darwin'), os.path.join(HOME, 'Library', 'Application Support', 'Secure Messenger'))
        self.assertEqual(self.data_dir_on('win32', APPDATA=r'C:\Users\ben\AppData\Roaming'),
                         os.path.join(r'C:\Users\ben\AppData\Roaming', 'Secure Messenger'))
        self.assertEqual(self.data_dir_on('linux'), os.path.join(HOME, '.local', 'share', 'secure-messenger'))
        self.assertEqual(self.data_dir_on('linux', XDG_DATA_HOME='/data'), os.path.join('/data', 'secure-messenger'))

    def test_the_environment_variable_overrides_everything(self):
        with mock.patch.dict(os.environ, {paths.DATA_DIR_ENV: '/somewhere'}):
            self.assertEqual(paths.data_dir(), '/somewhere')
            self.assertEqual(paths.received_files_dir(), os.path.join('/somewhere', 'ReceivedFiles'))

    def test_received_files_go_to_downloads(self):
        with tempfile.TemporaryDirectory() as home:
            os.mkdir(os.path.join(home, 'Downloads'))
            platform_patch, environ_patch = self.without_override('darwin', HOME=home)
            with platform_patch, environ_patch:
                self.assertEqual(paths.received_files_dir(), os.path.join(home, 'Downloads'))

    def test_linux_downloads_folder_comes_from_user_dirs(self):
        with tempfile.TemporaryDirectory() as home:
            os.makedirs(os.path.join(home, '.config'))
            os.makedirs(os.path.join(home, 'Téléchargements'))
            with open(os.path.join(home, '.config', 'user-dirs.dirs'), 'w', encoding='utf-8') as file:
                file.write('XDG_DESKTOP_DIR="$HOME/Bureau"\nXDG_DOWNLOAD_DIR="$HOME/Téléchargements"\n')
            platform_patch, environ_patch = self.without_override('linux', HOME=home)
            with platform_patch, environ_patch:
                self.assertEqual(paths.received_files_dir(), os.path.join(home, 'Téléchargements'))

    def test_settings_are_saved_and_kept(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.dict(os.environ, {paths.DATA_DIR_ENV: folder}):
            self.assertEqual(paths.load_settings(), {})
            paths.save_setting('server', 'example.com')
            paths.save_setting('other', 1)
            self.assertEqual(paths.load_settings(), {'server': 'example.com', 'other': 1})
            with open(os.path.join(folder, paths.SETTINGS_FILE), 'w') as file:
                file.write('not json')
            self.assertEqual(paths.load_settings(), {})  # a damaged file doesn't stop the app


class TestIdentityKeys(unittest.TestCase):

    def setUp(self) -> None:
        self.data = tempfile.TemporaryDirectory()
        self.legacy = tempfile.TemporaryDirectory()
        self.addCleanup(self.data.cleanup)
        self.addCleanup(self.legacy.cleanup)
        for patch in (mock.patch.dict(os.environ, {paths.DATA_DIR_ENV: self.data.name}),
                      mock.patch.object(client, 'LEGACY_IDENTITY_KEYS_DIR', self.legacy.name)):
            patch.start()
            self.addCleanup(patch.stop)

    def test_keys_live_in_the_data_folder(self):
        self.assertEqual(Client.identity_key_path('apple-river-stone'),
                         os.path.join(self.data.name, 'IdentityKeys', 'apple-river-stone' + '_IKs.json'))

    def test_keys_from_the_old_folder_are_copied_not_moved(self):
        old: str = os.path.join(self.legacy.name, 'cherry-window-violin' + '_IKs.json')
        with open(old, 'w') as file:
            json.dump({'keys': 1}, file)
        new: str = Client.identity_key_path('cherry-window-violin')
        with open(new) as file:
            self.assertEqual(json.load(file), {'keys': 1})
        self.assertTrue(os.path.exists(old))

    @unittest.skipIf(sys.platform == 'win32', 'Unix permissions')
    def test_only_this_user_can_read_the_keys(self):
        old: str = os.path.join(self.legacy.name, 'garden-castle-ocean' + '_IKs.json')
        with open(old, 'w') as file:
            file.write('{}')
        new: str = Client.identity_key_path('garden-castle-ocean')
        self.assertEqual(stat.S_IMODE(os.stat(new).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(new)).st_mode), 0o700)


class TestServerAddresses(unittest.TestCase):

    def test_valid_hosts(self):
        for text, expected in [('example.com', 'example.com'), ('  192.168.1.20 ', '192.168.1.20'),
                               ('fe80::1', 'fe80::1'), ('[::1]', '::1')]:
            with self.subTest(text=text):
                self.assertEqual(parse_host(text), expected)

    def test_invalid_hosts(self):
        for text in ('', '   ', '[]', 'two words', 'http://example.com'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse_host(text)
        with self.assertRaisesRegex(ValueError, 'Port box'):  # a port typed after the address
            parse_host('example.com:7000')

    def test_ports(self):
        self.assertEqual(parse_port(' 7000 '), 7000)
        for text in ('', 'abc', '0', '65536', '-1'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse_port(text)

    def test_formatting(self):
        self.assertEqual(format_server_address('example.com', 6174), 'example.com:6174')
        self.assertEqual(format_server_address('::1', 7000), '[::1]:7000')


class TestClipboard(unittest.TestCase):

    def command_on(self, platform: str, available: set[str], wayland: bool = False) -> list[str] | None:
        environ = {name: value for name, value in os.environ.items() if name != 'WAYLAND_DISPLAY'}
        if wayland:
            environ['WAYLAND_DISPLAY'] = 'wayland-0'
        with mock.patch('terminal_ui.sys.platform', platform), mock.patch.dict(os.environ, environ, clear=True), \
                mock.patch('terminal_ui.shutil.which', lambda name: f'/usr/bin/{name}' if name in available else None):
            return clipboard_command()

    def test_each_platform(self):
        self.assertEqual(self.command_on('darwin', set()), ['pbcopy'])
        self.assertEqual(self.command_on('win32', set()), ['clip'])
        self.assertEqual(self.command_on('linux', {'wl-copy', 'xclip'}, wayland=True), ['wl-copy'])
        self.assertEqual(self.command_on('linux', {'wl-copy', 'xclip'}), ['xclip', '-selection', 'clipboard'])
        self.assertEqual(self.command_on('linux', {'xsel'}), ['xsel', '--clipboard', '--input'])
        self.assertIsNone(self.command_on('linux', set()))


if __name__ == '__main__':
    unittest.main()
