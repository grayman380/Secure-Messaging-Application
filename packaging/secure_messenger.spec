# PyInstaller spec for the Secure Messenger client. Build with packaging/build.py, which compiles
# the AES library first and wraps the result for each platform, rather than running this directly.
#
# The app is a folder (a "onedir" build), not a single file: a single file unpacks itself into a
# temporary folder every time it starts, which is slower and leaves a copy of the app behind if it
# crashes.

import os
import sys

from PyInstaller.utils.hooks import collect_submodules

ROOT = os.path.dirname(SPECPATH)  # noqa: F821 - SPECPATH is set by PyInstaller: the folder this file is in
AES_LIBRARY = 'aes_algorithm.dll' if sys.platform == 'win32' else 'aes_algorithm.so'

analysis = Analysis(  # noqa: F821 - Analysis, PYZ, EXE and COLLECT are provided by PyInstaller
    [os.path.join(ROOT, 'client.py')],
    pathex=[ROOT],
    # crypto/*.py find these next to themselves (os.path.dirname(__file__)). In the built app that's
    # the crypto folder inside it, so that's where they go
    binaries=[(os.path.join(ROOT, 'crypto', AES_LIBRARY), 'crypto')],
    datas=[
        (os.path.join(ROOT, 'crypto', 'wordlist.txt'), 'crypto'),
        (os.path.join(ROOT, 'crypto', 'curves.json'), 'crypto'),
    ],
    hiddenimports=[
        'terminal_ui',  # imported inside client.py's __main__ block
        # Imported by name while the app runs, so PyInstaller can't see them: Textual's widgets (from
        # textual.widgets) and terminal drivers (one per platform), and Rich's Unicode width tables
        *collect_submodules('textual.widgets'),
        *collect_submodules('textual.drivers'),
        *collect_submodules('rich._unicode_data'),
    ],
    excludes=['tkinter', 'backend', 'crypto.aes_python'],  # the old Tk interface, the server, unused code
)

pyz = PYZ(analysis.pure)  # noqa: F821

exe = EXE(  # noqa: F821
    pyz,
    analysis.scripts,
    [],
    exclude_binaries=True,
    name='secure-messenger',
    console=True,  # a terminal app: on Windows this gives it a console window
)

COLLECT(  # noqa: F821
    exe,
    analysis.binaries,
    analysis.datas,
    name='secure-messenger',
)
