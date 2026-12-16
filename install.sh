#!/bin/sh
# kctl installer — downloads a prebuilt binary from GitHub Releases (no Rust toolchain needed).
#
#   curl -fsSL https://raw.githubusercontent.com/kanniep/kctl-rs/main/install.sh | sh
#
# Options (environment variables):
#   KCTL_VERSION      pin a release tag (default: latest)
#   KCTL_INSTALL_DIR  install directory (default: $HOME/.local/bin)
set -eu

REPO="kanniep/kctl-rs"
BIN="kctl"
VERSION="${KCTL_VERSION:-latest}"
INSTALL_DIR="${KCTL_INSTALL_DIR:-$HOME/.local/bin}"

if [ "$VERSION" = "latest" ]; then
  BASE="https://github.com/$REPO/releases/latest/download"
else
  BASE="https://github.com/$REPO/releases/download/$VERSION"
fi

# --- detect platform ---------------------------------------------------------
OS="$(uname -s)"
ARCH="$(uname -m)"
case "$OS" in
  Linux)  os=linux ;;
  Darwin) os=darwin ;;
  *) echo "error: unsupported OS '$OS' (use the Windows release zip instead)" >&2; exit 1 ;;
esac
case "$ARCH" in
  x86_64|amd64)  arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "error: unsupported architecture '$ARCH'" >&2; exit 1 ;;
esac
ARTIFACT="$BIN-$os-$arch"

# --- downloader (curl or wget) ----------------------------------------------
if command -v curl >/dev/null 2>&1; then
  dl() { curl -fsSL "$1" -o "$2"; }
elif command -v wget >/dev/null 2>&1; then
  dl() { wget -qO "$2" "$1"; }
else
  echo "error: need curl or wget to download" >&2; exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "==> Downloading $ARTIFACT ($VERSION)..."
dl "$BASE/$ARTIFACT.tar.gz" "$TMP/$ARTIFACT.tar.gz"
dl "$BASE/SHA256SUMS.txt" "$TMP/SHA256SUMS.txt"

# --- verify SHA-256 ----------------------------------------------------------
LINE="$(grep " $ARTIFACT.tar.gz\$" "$TMP/SHA256SUMS.txt" || true)"
if [ -z "$LINE" ]; then
  echo "error: no checksum found for $ARTIFACT.tar.gz" >&2; exit 1
fi
printf '%s\n' "$LINE" > "$TMP/checksum"
echo "==> Verifying SHA-256..."
(
  cd "$TMP"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c checksum
  else
    shasum -a 256 -c checksum
  fi
)

# --- install -----------------------------------------------------------------
tar xzf "$TMP/$ARTIFACT.tar.gz" -C "$TMP"
mkdir -p "$INSTALL_DIR"
if command -v install >/dev/null 2>&1; then
  install -m 0755 "$TMP/$BIN" "$INSTALL_DIR/$BIN"
else
  mv "$TMP/$BIN" "$INSTALL_DIR/$BIN"
  chmod 0755 "$INSTALL_DIR/$BIN"
fi
echo "==> Installed $BIN to $INSTALL_DIR/$BIN"

case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *) echo "note: add $INSTALL_DIR to your PATH to use '$BIN'." ;;
esac

"$INSTALL_DIR/$BIN" --version 2>/dev/null || true
echo "==> Done. Run '$BIN' to start, or '$BIN update' to self-update later."
