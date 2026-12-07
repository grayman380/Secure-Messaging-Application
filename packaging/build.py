'''Builds the Secure Messenger client as a program people can double-click, for the computer this is
run on. Run from anywhere, with the project's Python:

    ./venv/bin/python packaging/build.py        (Windows: venv\\Scripts\\python packaging\\build.py)

It needs PyInstaller (pip install -r requirements-build.txt) and a C compiler: clang on macOS (from
the Xcode command line tools), gcc on Linux, and MinGW-w64 gcc or Visual Studio on Windows.

PyInstaller can't build for one platform on another, so each platform is built on its own (the
GitHub Actions workflow in .github/workflows/build.yml does all three). What it makes, in dist/:

  macOS    Secure Messenger.app, which opens the app in a Terminal window (it's a terminal program),
           and secure-messenger-macos-<cpu>.zip with the app in it, for sharing
  Linux    secure-messenger-linux-<cpu>.tar.gz: the app, and install.sh, which installs it for the
           current user and adds it to the applications menu
  Windows  secure-messenger-windows-<cpu>.zip: the app folder. secure-messenger.exe opens in a
           console window when double-clicked

None of them are signed. People who download them will be warned that the developer can't be
verified: on macOS, right-click the app and choose Open the first time; on Windows, choose More
info, then Run anyway.'''

# Python Imports
import base64
import json
import os
import platform
import plistlib
import shutil
import subprocess
import sys
import tarfile
import zipfile

# Global Variables
PACKAGING_DIR: str = os.path.dirname(os.path.abspath(__file__))
ROOT: str = os.path.dirname(PACKAGING_DIR)
DIST_DIR: str = os.path.join(ROOT, 'dist')
BUILD_DIR: str = os.path.join(ROOT, 'build')
ICON_PATH: str = os.path.join(PACKAGING_DIR, 'icon.png')
APP_NAME: str = 'Secure Messenger'
EXECUTABLE_NAME: str = 'secure-messenger'
BUNDLE_ID: str = 'com.github.grayman380.secure-messenger'
VERSION: str = '2.0.0'

# macOS: the .app's executable. Finder runs it with no terminal, so it opens a Terminal window running
# the real app. The window's settings come from a Terminal settings file (MACOS_TERMINAL_SETTINGS):
# the title, colours and size, and closing the window when the app quits. Terminal only closes a
# window when its program ends if its settings say so, and a settings file is the one way to say so
# without controlling Terminal (which macOS would ask the user to allow).
#
# The settings file has to give the app's full path, which depends on where the user put the .app,
# so this fills it in each time, in the user's private temporary folder. It points at a small start
# script there, rather than at the app itself, because the app's path has a space in it
# ("Secure Messenger.app") and Terminal might split the command at it; the start script reads the
# path from a file, so nothing in it needs quoting. It also starts the app in the home folder, as a
# new Terminal window would, so a file path typed without a folder (<FILE> Desktop/photo.png) is
# found from there.
MACOS_LAUNCHER: str = f'''#!/bin/sh
# {APP_NAME} is a terminal program: open it in a Terminal window, with its own window settings
RESOURCES="$(cd "$(dirname "$0")/../Resources" && pwd)"
WORK="${{TMPDIR:-/tmp}}"
START="$WORK/{EXECUTABLE_NAME}-start"

printf '%s' "$RESOURCES/{EXECUTABLE_NAME}/{EXECUTABLE_NAME}" > "$START.path"
printf '#!/bin/sh\\ncd "$HOME"\\nexec "$(cat "$0.path")"\\n' > "$START"
chmod 700 "$START"

plutil -replace CommandString -string "$START" -o "$WORK/{APP_NAME}.terminal" "$RESOURCES/{APP_NAME}.terminal"
exec open -a Terminal "$WORK/{APP_NAME}.terminal"
'''
MACOS_WINDOW_SIZE: tuple[int, int] = (100, 32)  # columns, rows

# Colours, as in terminal_ui.py: macOS Terminal keeps them as archived NSColor objects, which this
# makes with AppKit through JavaScript for Automation (part of macOS). It doesn't control any app
MACOS_ARCHIVE_COLOURS: str = '''
ObjC.import('AppKit');
function run(argv) {
    const archived = {};
    for (const [name, hex] of Object.entries(JSON.parse(argv[0]))) {
        const [r, g, b] = [0, 2, 4].map(i => parseInt(hex.slice(i, i + 2), 16) / 255);
        const colour = $.NSColor.colorWithSRGBRedGreenBlueAlpha(r, g, b, 1);
        archived[name] = $.NSKeyedArchiver.archivedDataWithRootObjectRequiringSecureCodingError(colour, true, null)
            .base64EncodedStringWithOptions(0).js;
    }
    return JSON.stringify(archived);
}
'''
MACOS_COLOURS: dict[str, str] = {
    'BackgroundColor': '000000',
    'TextColor': '33ff66',
    'TextBoldColor': '8cffa8',
    'CursorColor': '33ff66',
    'SelectionColor': '1d8a3a',
}


def run(command: list[str], **kwargs) -> None:
    print('$', ' '.join(command), flush=True)
    subprocess.run(command, check=True, **kwargs)


def cpu() -> str:
    '''x86_64 or arm64, named the same way on every platform.'''
    machine: str = platform.machine().lower()
    return {'amd64': 'x86_64', 'x64': 'x86_64', 'aarch64': 'arm64'}.get(machine, machine)


#########################################################################################
# BUILDING
def compile_aes_library() -> None:
    '''Compiles crypto/aes_algorithm.c into the shared library crypto/aes.py loads. -O2 matters: the
    app is about 5 times slower without it.'''
    crypto_dir: str = os.path.join(ROOT, 'crypto')
    if sys.platform == 'darwin':
        run(['clang', '-O2', '-shared', '-fPIC', '-o', 'aes_algorithm.so', 'aes_algorithm.c'], cwd=crypto_dir)
    elif sys.platform == 'win32':
        if shutil.which('gcc'):  # MinGW-w64
            run(['gcc', '-O2', '-shared', '-o', 'aes_algorithm.dll', 'aes_algorithm.c'], cwd=crypto_dir)
        elif shutil.which('cl'):  # Visual Studio, from a Developer Command Prompt
            run(['cl', '/nologo', '/O2', '/LD', 'aes_algorithm.c', '/Fe:aes_algorithm.dll'], cwd=crypto_dir)
        else:
            raise SystemExit('No C compiler found. Install MinGW-w64 (gcc), or run this from a '
                             'Visual Studio Developer Command Prompt (cl).')
    else:
        compiler: str = 'gcc' if shutil.which('gcc') else 'cc'
        run([compiler, '-O2', '-shared', '-fPIC', '-o', 'aes_algorithm.so', 'aes_algorithm.c'], cwd=crypto_dir)


def run_pyinstaller() -> str:
    '''Builds the app folder, dist/secure-messenger, and returns its path.'''
    run([sys.executable, '-m', 'PyInstaller', '--noconfirm', '--clean',
         '--distpath', DIST_DIR, '--workpath', BUILD_DIR,
         os.path.join(PACKAGING_DIR, 'secure_messenger.spec')])
    return os.path.join(DIST_DIR, EXECUTABLE_NAME)


#########################################################################################
# PACKAGING FOR EACH PLATFORM
def package_macos(app_folder: str) -> str:
    '''Wraps the app folder in Secure Messenger.app, and zips that up for sharing.'''
    bundle: str = os.path.join(DIST_DIR, f'{APP_NAME}.app')
    shutil.rmtree(bundle, ignore_errors=True)
    contents: str = os.path.join(bundle, 'Contents')
    os.makedirs(os.path.join(contents, 'MacOS'))
    os.makedirs(os.path.join(contents, 'Resources'))
    shutil.move(app_folder, os.path.join(contents, 'Resources', EXECUTABLE_NAME))

    launcher: str = os.path.join(contents, 'MacOS', EXECUTABLE_NAME)
    with open(launcher, 'w') as file:
        file.write(MACOS_LAUNCHER)
    os.chmod(launcher, 0o755)
    write_terminal_settings(os.path.join(contents, 'Resources', f'{APP_NAME}.terminal'))
    make_icns(os.path.join(contents, 'Resources', 'icon.icns'))

    with open(os.path.join(contents, 'Info.plist'), 'wb') as file:
        plistlib.dump({
            'CFBundleName': APP_NAME,
            'CFBundleDisplayName': APP_NAME,
            'CFBundleIdentifier': BUNDLE_ID,
            'CFBundleExecutable': EXECUTABLE_NAME,
            'CFBundlePackageType': 'APPL',
            'CFBundleVersion': VERSION,
            'CFBundleShortVersionString': VERSION,
            'LSMinimumSystemVersion': '11.0',
            'NSHighResolutionCapable': True,
            'CFBundleIconFile': 'icon.icns',
            'LSUIElement': True,  # the launcher only opens Terminal: no Dock icon of its own
        }, file)

    # An ad-hoc signature (no developer certificate): Apple Silicon Macs won't run unsigned code at all
    run(['codesign', '--force', '--deep', '--sign', '-', bundle])

    archive: str = os.path.join(DIST_DIR, f'{EXECUTABLE_NAME}-macos-{cpu()}.zip')
    if os.path.exists(archive):
        os.remove(archive)
    # ditto keeps the bundle's permissions, symlinks and signature, which zipfile wouldn't
    run(['ditto', '-c', '-k', '--sequesterRsrc', '--keepParent', bundle, archive])
    return archive


def write_terminal_settings(path: str) -> None:
    '''The Terminal settings file the launcher opens, without the command, which it fills in.'''
    archived: dict[str, str] = json.loads(subprocess.run(
        ['osascript', '-l', 'JavaScript', '-', json.dumps(MACOS_COLOURS)], input=MACOS_ARCHIVE_COLOURS,
        capture_output=True, text=True, check=True).stdout)
    settings: dict = {
        'name': APP_NAME,
        'type': 'Window Settings',
        'ProfileCurrentVersion': 2.09,
        'CommandString': '',  # filled in by the launcher
        'RunCommandAsShell': True,  # the app runs in place of a shell, so the window's program is the app
        'shellExitAction': 1,  # close the window when the app quits, unless it crashed: then the error stays
        'WindowTitle': APP_NAME,
        'columnCount': MACOS_WINDOW_SIZE[0],
        'rowCount': MACOS_WINDOW_SIZE[1],
        # Just the title: not the program's name or path, the window size, or the profile's name
        **dict.fromkeys(['ShowActiveProcessInTitle', 'ShowActiveProcessArgumentsInTitle', 'ShowCommandKeyInTitle',
                         'ShowDimensionsInTitle', 'ShowShellCommandInTitle', 'ShowTTYNameInTitle',
                         'ShowWindowSettingsNameInTitle', 'ShowRepresentedURLInTitle',
                         'ShowRepresentedURLPathInTitle'], False),
        **{name: base64.b64decode(data) for name, data in archived.items()},
    }
    with open(path, 'wb') as file:
        plistlib.dump(settings, file)


def make_icns(path: str) -> None:
    '''Makes the macOS icon file from packaging/icon.png (drawn by packaging/macos/draw_icon.js).'''
    iconset: str = os.path.join(BUILD_DIR, 'icon.iconset')
    shutil.rmtree(iconset, ignore_errors=True)
    os.makedirs(iconset)
    for size in (16, 32, 128, 256, 512):
        for scale in (1, 2):
            name: str = f'icon_{size}x{size}{"@2x" if scale == 2 else ""}.png'
            run(['sips', '-z', str(size * scale), str(size * scale), ICON_PATH, '--out', os.path.join(iconset, name)],
                stdout=subprocess.DEVNULL)
    run(['iconutil', '--convert', 'icns', iconset, '--output', path])


def package_linux(app_folder: str) -> str:
    '''Adds the installer and menu entry to the app folder, and puts it all in a .tar.gz.'''
    for name in ('install.sh', f'{EXECUTABLE_NAME}.desktop'):
        shutil.copy2(os.path.join(PACKAGING_DIR, 'linux', name), app_folder)
    shutil.copy2(ICON_PATH, os.path.join(app_folder, 'icon.png'))
    os.chmod(os.path.join(app_folder, 'install.sh'), 0o755)

    archive: str = os.path.join(DIST_DIR, f'{EXECUTABLE_NAME}-linux-{cpu()}.tar.gz')
    with tarfile.open(archive, 'w:gz') as tar:  # tarfile keeps the executable permissions
        tar.add(app_folder, arcname=EXECUTABLE_NAME)
    return archive


def package_windows(app_folder: str) -> str:
    '''Zips up the app folder.'''
    archive: str = os.path.join(DIST_DIR, f'{EXECUTABLE_NAME}-windows-{cpu()}.zip')
    with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as zip_file:
        for folder, _, files in os.walk(app_folder):
            for name in files:
                path: str = os.path.join(folder, name)
                zip_file.write(path, os.path.join(EXECUTABLE_NAME, os.path.relpath(path, app_folder)))
    return archive


def main() -> None:
    compile_aes_library()
    app_folder: str = run_pyinstaller()
    if sys.platform == 'darwin':
        archive: str = package_macos(app_folder)
        print(f'\nBuilt {os.path.join(DIST_DIR, APP_NAME + ".app")}')
    elif sys.platform == 'win32':
        archive = package_windows(app_folder)
        print(f'\nBuilt {os.path.join(app_folder, EXECUTABLE_NAME + ".exe")}')
    else:
        archive = package_linux(app_folder)
        print(f'\nBuilt {app_folder}')
    print(f'To share: {archive}')


if __name__ == '__main__':
    main()
