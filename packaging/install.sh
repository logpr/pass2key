#!/usr/bin/env sh
# Universal one-click installer for pass2key (all Linux distros x86_64/aarch64 + macOS arm64).
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/logpr/pass2key/main/packaging/install.sh | sh
set -eu

REPO="logpr/pass2key"
VERSION="${PASS2KEY_VERSION:-}"

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || {
        printf 'error: required command not found: %s\n' "$1" >&2
        exit 1
    }
}

need_cmd curl
need_cmd tar

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}:${ARCH}" in
    Linux:x86_64|Linux:amd64)
        TARGET="x86_64-unknown-linux-gnu"
        ;;
    Linux:aarch64|Linux:arm64)
        TARGET="aarch64-unknown-linux-gnu"
        ;;
    Darwin:arm64|Darwin:aarch64)
        TARGET="aarch64-apple-darwin"
        ;;
    *)
        printf 'error: unsupported platform %s/%s (build from source with cargo)\n' "$OS" "$ARCH" >&2
        exit 1
        ;;
esac

if [ -z "$VERSION" ]; then
    printf '==> Detecting latest pass2key release...\n'
    VERSION="$(curl -fsSL -H 'Accept: application/vnd.github+json' \
        "https://api.github.com/repos/${REPO}/releases/latest" \
        | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
fi

if [ -z "$VERSION" ]; then
    printf 'error: could not determine latest release tag from GitHub\n' >&2
    exit 1
fi

ARCHIVE="pass2key-${VERSION}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

printf '==> Downloading %s...\n' "$ARCHIVE"
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

printf '==> Verifying SHA-256 checksum...\n'
EXPECTED="$(grep " ${ARCHIVE}\$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}' | head -n 1)"
if [ -z "$EXPECTED" ]; then
    printf 'error: %s not found in SHA256SUMS.txt\n' "$ARCHIVE" >&2
    exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
    ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
    printf 'error: neither sha256sum nor shasum found to verify download\n' >&2
    exit 1
fi

if [ "$EXPECTED" != "$ACTUAL" ]; then
    printf 'error: SHA-256 checksum mismatch!\n  expected: %s\n  actual:   %s\n' "$EXPECTED" "$ACTUAL" >&2
    exit 1
fi

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
STAGE="${TMP_DIR}/pass2key-${VERSION}-${TARGET}"

SUDO=""
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
    SUDO="sudo"
fi

if [ "$OS" = "Linux" ]; then
    printf '==> Installing binaries to /usr/local/bin...\n'
    $SUDO install -Dm755 "${STAGE}/bin/pass2key" /usr/local/bin/pass2key
    $SUDO install -Dm755 "${STAGE}/bin/pass2key-ui" /usr/local/bin/pass2key-ui
    $SUDO install -Dm755 "${STAGE}/bin/pass2key-daemon" /usr/local/bin/pass2key-daemon
    $SUDO install -Dm755 "${STAGE}/packaging/waybar/pass2key-waybar.sh" /usr/local/bin/pass2key-waybar.sh

    printf '==> Installing desktop entry and icon...\n'
    $SUDO install -Dm644 "${STAGE}/packaging/pass2key-ui.desktop" /usr/local/share/applications/pass2key-ui.desktop
    $SUDO install -Dm644 "${STAGE}/packaging/icons/pass2key.svg" /usr/local/share/icons/hicolor/scalable/apps/pass2key.svg

    printf '==> Configuring narrowly scoped /dev/uhid udev rule (0660 + uaccess)...\n'
    $SUDO groupadd -f --system pass2key 2>/dev/null || true
    if [ -n "${USER:-}" ] && [ "$USER" != "root" ]; then
        $SUDO usermod -aG pass2key "$USER" 2>/dev/null || true
    fi
    $SUDO install -Dm644 "${STAGE}/packaging/udev/70-pass2key-uhid.rules" /etc/udev/rules.d/70-pass2key-uhid.rules
    $SUDO udevadm control --reload-rules 2>/dev/null || true
    # uhid must be loaded at boot, otherwise the rule never applies.
    printf 'uhid\n' | $SUDO tee /etc/modules-load.d/pass2key.conf >/dev/null
    $SUDO modprobe uhid 2>/dev/null || true
    $SUDO udevadm trigger /dev/uhid 2>/dev/null || true

    if command -v systemctl >/dev/null 2>&1 && [ -n "${HOME:-}" ]; then
        mkdir -p "${HOME}/.config/systemd/user"
        sed 's|/usr/bin/pass2key-daemon|/usr/local/bin/pass2key-daemon|g' \
            "${STAGE}/packaging/systemd/pass2key.service" \
            > "${HOME}/.config/systemd/user/pass2key.service"
        systemctl --user daemon-reload 2>/dev/null || true
        systemctl --user enable --now pass2key.service 2>/dev/null || true
    fi

    printf '\npass2key %s installed!\n' "$VERSION"
    printf 'Run `pass2key-ui` or `pass2key doctor` to verify.\n'
else
    BIN_DIR="/usr/local/bin"
    if [ ! -w "$BIN_DIR" ] && [ -z "$SUDO" ]; then
        BIN_DIR="${HOME}/.local/bin"
        mkdir -p "$BIN_DIR"
    fi
    printf '==> Installing binaries to %s...\n' "$BIN_DIR"
    $SUDO install -m 755 "${STAGE}/bin/pass2key" "${BIN_DIR}/pass2key"
    $SUDO install -m 755 "${STAGE}/bin/pass2key-ui" "${BIN_DIR}/pass2key-ui"
    printf '\npass2key %s installed to %s!\n' "$VERSION" "$BIN_DIR"
    printf 'Run `pass2key-ui` or `pass2key --help`.\n'
fi
