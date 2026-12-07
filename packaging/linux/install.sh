#!/bin/sh
# Installs Secure Messenger for the current user (no root needed): the app goes in
# ~/.local/share/secure-messenger, a `secure-messenger` command in ~/.local/bin, and an entry in the
# applications menu, which opens the app in a terminal. Run it again to update; run it with
# --uninstall to remove the app. Only the app folder is ever replaced or removed: your keys and
# settings, which the app keeps in ~/.local/share/secure-messenger itself, are left alone.
set -eu

DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
APP_DIR="$DATA_HOME/secure-messenger/app"
BIN_DIR="$HOME/.local/bin"
MENU_DIR="$DATA_HOME/applications"
SOURCE_DIR="$(cd "$(dirname "$0")" && pwd)"

if [ "${1:-}" = "--uninstall" ]; then
    rm -rf "$APP_DIR"
    rm -f "$BIN_DIR/secure-messenger" "$MENU_DIR/secure-messenger.desktop"
    echo "Secure Messenger has been removed."
    exit 0
fi

# Copy the app, replacing any older version
mkdir -p "$APP_DIR" "$BIN_DIR" "$MENU_DIR"
rm -rf "$APP_DIR"
cp -R "$SOURCE_DIR" "$APP_DIR"
rm -f "$APP_DIR/install.sh" "$APP_DIR/secure-messenger.desktop"

ln -sf "$APP_DIR/secure-messenger" "$BIN_DIR/secure-messenger"

# The menu entry, pointing at the app and its icon themselves, so it works even if ~/.local/bin isn't
# on the PATH
sed -e "s|^Exec=.*|Exec=\"$APP_DIR/secure-messenger\"|" -e "s|^Icon=.*|Icon=$APP_DIR/icon.png|" \
    "$SOURCE_DIR/secure-messenger.desktop" > "$MENU_DIR/secure-messenger.desktop"
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$MENU_DIR" || true

echo "Secure Messenger is installed. Open it from your applications menu, or run: secure-messenger"
case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) echo "($BIN_DIR isn't on your PATH, so the command needs the full path: $BIN_DIR/secure-messenger)" ;;
esac
