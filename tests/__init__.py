'''The tests. Run them all from the project root with: ./venv/bin/python -m unittest

Importing this package points the app's data folder at a temporary one for the whole run, so the
tests never touch the real identity keys, settings or Downloads folder.'''

# Python Imports
import atexit
import os
import shutil
import tempfile

TEST_DATA_DIR: str = tempfile.mkdtemp(prefix='secure-messenger-tests-')
os.environ['SECURE_MESSENGER_DATA'] = TEST_DATA_DIR
atexit.register(shutil.rmtree, TEST_DATA_DIR, ignore_errors=True)
