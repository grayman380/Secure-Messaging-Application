'''Where the app keeps its files on this computer.

Everything the app saves goes in a per-user folder, never in the folder it happens to be started
from: a program that is double-clicked can start almost anywhere, and a bundled one may even run
from a temporary folder that is deleted when it closes. Losing the identity keys would lose the
account, since a unique ID can only log in on a computer that has its keys.

    macOS    ~/Library/Application Support/Secure Messenger
    Windows  %APPDATA%\\Secure Messenger
    Linux    $XDG_DATA_HOME/secure-messenger (usually ~/.local/share/secure-messenger)

Received files go in the user's Downloads folder.

Setting the SECURE_MESSENGER_DATA environment variable puts everything, received files included,
in that folder instead: for tests, or for running a second copy of the app on one computer.'''

# Python Imports
import json
import os
import sys

# Global Variables
APP_NAME: str = 'Secure Messenger'
DATA_DIR_ENV: str = 'SECURE_MESSENGER_DATA'
SETTINGS_FILE: str = 'settings.json'
PRIVATE_FOLDER_MODE: int = 0o700  # only this user can look inside (the identity keys are private keys)


def data_dir() -> str:
    '''The folder for this user's identity keys and settings.'''
    if override := os.environ.get(DATA_DIR_ENV):
        return override
    home: str = os.path.expanduser('~')
    if sys.platform == 'darwin':
        return os.path.join(home, 'Library', 'Application Support', APP_NAME)
    if sys.platform == 'win32':
        return os.path.join(os.environ.get('APPDATA') or os.path.join(home, 'AppData', 'Roaming'), APP_NAME)
    return os.path.join(os.environ.get('XDG_DATA_HOME') or os.path.join(home, '.local', 'share'), 'secure-messenger')


def private_dir(*parts: str) -> str:
    '''A folder inside data_dir(), created (readable by this user only) if it doesn't exist yet.'''
    folder: str = os.path.join(data_dir(), *parts)
    os.makedirs(folder, mode=PRIVATE_FOLDER_MODE, exist_ok=True)
    return folder


def identity_keys_dir() -> str:
    return private_dir('IdentityKeys')


def received_files_dir() -> str:
    '''Where files other users send are saved: the Downloads folder, if there is one.'''
    if os.environ.get(DATA_DIR_ENV):
        return os.path.join(data_dir(), 'ReceivedFiles')
    downloads: str = downloads_dir()
    return downloads if os.path.isdir(downloads) else os.path.join(data_dir(), 'ReceivedFiles')


def downloads_dir() -> str:
    home: str = os.path.expanduser('~')
    if sys.platform.startswith('linux'):
        # Linux desktops name the folder in the user's language and record it here
        try:
            with open(os.path.join(os.environ.get('XDG_CONFIG_HOME') or os.path.join(home, '.config'),
                                   'user-dirs.dirs'), encoding='utf-8') as file:
                for line in file:
                    if line.startswith('XDG_DOWNLOAD_DIR='):
                        return os.path.expandvars(line.split('=', 1)[1].strip().strip('"'))
        except OSError:
            pass
    return os.path.join(home, 'Downloads')


#########################################################################################
# SETTINGS
def load_settings() -> dict:
    '''The saved settings, or {} if there are none (or the file can't be read).'''
    try:
        with open(os.path.join(data_dir(), SETTINGS_FILE), encoding='utf-8') as file:
            settings = json.load(file)
    except (OSError, ValueError):
        return {}
    return settings if isinstance(settings, dict) else {}


def save_setting(name: str, value: object) -> None:
    '''Saves one setting, keeping the others. Failing to save isn't worth stopping the app for.'''
    settings: dict = load_settings()
    settings[name] = value
    try:
        with open(os.path.join(private_dir(), SETTINGS_FILE), 'w', encoding='utf-8') as file:
            json.dump(settings, file, indent=2)
    except OSError:
        pass
