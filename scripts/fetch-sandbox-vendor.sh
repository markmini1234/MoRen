#!/usr/bin/env bash
# 下载并校验 payload 沙箱镜像所需的第三方归档（不随 Git 分发）。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENDOR="$ROOT/docker/sandbox/vendor"

YSOSERIAL_URL="https://github.com/frohoff/ysoserial/releases/download/v0.0.6/ysoserial-all.jar"
YSOSERIAL_SHA="2c9bddd6a1a4ec66c1078ea97dacb61eb66d1c41aec7b6d21e3c72214ce170f1"
YSOSERIAL_NET_URL="https://github.com/pwntester/ysoserial.net/releases/download/v1.36/ysoserial-1dba9c4416ba6e79b6b262b758fa75e2ee9008e9.zip"
YSOSERIAL_NET_SHA="7d109bc2f025a1caceb0c9deceb91d75c893bccf8d61dd9d3ede10dbe16f2d71"
PHPGGC_COMMIT="c02234b761018c60746fcf975961c04a89ab7377"
PHPGGC_URL="https://github.com/ambionics/phpggc/archive/${PHPGGC_COMMIT}.tar.gz"
PHPGGC_SHA="9d7d3946c49d84fe00e5655632c1d8b89b20b84b5e02ee12348542d7a8c46cff"

require_command() {
  command -v "$1" >/dev/null 2>&1 || {
    printf 'error: required command not found: %s\n' "$1" >&2
    exit 1
  }
}

sha256_file() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    printf 'error: shasum or sha256sum is required\n' >&2
    exit 1
  fi
}

download_verified() {
  local url="$1"
  local destination="$2"
  local expected="$3"
  local label="$4"
  if [[ -f "$destination" ]]; then
    local actual
    actual="$(sha256_file "$destination")"
    if [[ "$actual" == "$expected" ]]; then
      printf 'cached %s\n' "$destination"
      return
    fi
    printf 'checksum mismatch for cached %s, re-downloading\n' "$destination" >&2
    rm -f "$destination"
  fi
  mkdir -p "$(dirname "$destination")"
  local partial="$destination.part"
  curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 15 -o "$partial" "$url"
  local actual
  actual="$(sha256_file "$partial")"
  if [[ "$actual" != "$expected" ]]; then
    rm -f "$partial"
    printf 'error: %s checksum mismatch: expected %s, got %s\n' "$label" "$expected" "$actual" >&2
    exit 1
  fi
  mv "$partial" "$destination"
  printf 'downloaded %s\n' "$destination"
}

require_command curl
require_command tar
mkdir -p "$VENDOR"

download_verified "$YSOSERIAL_URL" "$VENDOR/ysoserial-all.jar" "$YSOSERIAL_SHA" "ysoserial"
download_verified "$YSOSERIAL_NET_URL" "$VENDOR/ysoserial-net.zip" "$YSOSERIAL_NET_SHA" "ysoserial.net"

phpggc_archive="$VENDOR/phpggc-${PHPGGC_COMMIT}.tar.gz"
download_verified "$PHPGGC_URL" "$phpggc_archive" "$PHPGGC_SHA" "phpggc"

if [[ ! -f "$VENDOR/phpggc/phpggc" ]]; then
  tmp_dir="$(mktemp -d "$VENDOR/.phpggc.XXXXXX")"
  trap 'rm -rf "$tmp_dir"' EXIT
  tar -xzf "$phpggc_archive" -C "$tmp_dir"
  extracted="$(find "$tmp_dir" -mindepth 1 -maxdepth 1 -type d -print -quit)"
  [[ -n "$extracted" ]] || {
    printf 'error: phpggc archive has no root directory\n' >&2
    exit 1
  }
  rm -rf "$VENDOR/phpggc"
  mv "$extracted" "$VENDOR/phpggc"
  printf 'unpacked %s\n' "$VENDOR/phpggc"
else
  printf 'cached %s\n' "$VENDOR/phpggc"
fi

printf 'Sandbox vendor archives ready under %s\n' "$VENDOR"
