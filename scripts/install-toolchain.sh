#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOLCHAIN_DIR="${AIPENTEST_TOOLCHAIN_DIR:-$ROOT/data/toolchain}"
BIN_DIR="$TOOLCHAIN_DIR/bin"
CACHE_DIR="$TOOLCHAIN_DIR/downloads"
MANIFEST_DIR="$TOOLCHAIN_DIR/manifests"

NUCLEI_VERSION="3.11.1"
NUCLEI_TEMPLATES_VERSION="10.5.4"
NUCLEI_TEMPLATES_COMMIT="e7a2f7f0267cc447568b0463bf398a85685e6793"
NUCLEI_TEMPLATES_SHA256="a589b1e440feedc24f824f4ad92ea1063253dfa379920d06d90689f2fbdf5a9f"
SEMGREP_VERSION="1.182.0"
ZAP_VERSION="2.17.1"
ZAP_SHA256="2701b3e6b2df74d6c68af6aa3a1bbe0185eb3ba56c304fd48e921c4beefa5070"
ZAP_BASELINE_SHA256="18df1d2275c2cc7113ec4dd061687f8c9d6b9032b2e9d7e561bcd173236eda42"
ZAP_COMMON_SHA256="9554545f10fd2adebecd9a4d1d7248e9bc7ca27dccf44e2c2d5a7449a1225f82"
ZAP_PYTHON_CLIENT_VERSION="0.6.0"
ZAP_PYYAML_VERSION="6.0.5"
ZAP_SETUPTOOLS_VERSION="80.9.0"
JAVA_VERSION="17.0.21.1+2"
NMAP_VERSION="7.993"
NMAP_SHA256="270e55f04915bfcecb5db8feb959d4c5ba86a48c094520a4f1c07571e1c79c59"

SELECT_NUCLEI=0
SELECT_SEMGREP=0
SELECT_ZAP=0
SELECT_NMAP=0

usage() {
  cat <<'EOF'
Install pinned, project-managed penetration-testing tools.

Usage:
  ./scripts/install-toolchain.sh --all
  ./scripts/install-toolchain.sh --nuclei --nmap
  ./scripts/install-toolchain.sh --semgrep --zap

Tools:
  --nuclei    Nuclei binary plus pinned official HTTP templates
  --semgrep   Semgrep in an isolated virtual environment
  --zap       OWASP ZAP Core plus a managed Java 17 JRE wrapper
  --nmap      Nmap built from the official source archive
  --all       Install all supported tools above

CodeQL CLI is intentionally not installed or redistributed because its
separate GitHub license restricts redistribution. Set AIPENTEST_CODEQL_BIN
to a user-supplied installation after reviewing that license.
EOF
}

fail() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"
}

sha256_file() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    fail "shasum or sha256sum is required"
  fi
}

verify_sha256() {
  local file="$1"
  local expected="$2"
  local label="$3"
  local actual
  actual="$(sha256_file "$file")"
  [[ "$actual" == "$expected" ]] || fail "$label checksum mismatch: expected $expected, got $actual"
}

download_verified() {
  local url="$1"
  local destination="$2"
  local expected="$3"
  local label="$4"
  if [[ -f "$destination" ]]; then
    verify_sha256 "$destination" "$expected" "$label"
    printf 'cached %s\n' "$destination"
    return
  fi
  local partial="$destination.part"
  curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 15 -o "$partial" "$url"
  verify_sha256 "$partial" "$expected" "$label"
  mv "$partial" "$destination"
  printf 'downloaded %s\n' "$destination"
}

replace_symlink() {
  local link_path="$1"
  local target="$2"
  if [[ -d "$link_path" && ! -L "$link_path" ]]; then
    fail "$link_path is a directory; move it manually before reinstalling"
  fi
  rm -f "$link_path"
  ln -s "$target" "$link_path"
}

write_manifest() {
  local component="$1"
  local version="$2"
  local source_url="$3"
  local sha256="$4"
  mkdir -p "$MANIFEST_DIR"
  {
    printf 'component=%s\n' "$component"
    printf 'version=%s\n' "$version"
    printf 'source=%s\n' "$source_url"
    printf 'sha256=%s\n' "$sha256"
  } >"$MANIFEST_DIR/$component.txt"
}

platform="$(uname -s | tr '[:upper:]' '[:lower:]')"
machine="$(uname -m)"
case "$machine" in
  x86_64|amd64) arch="amd64" ;;
  arm64|aarch64) arch="arm64" ;;
  *) fail "unsupported CPU architecture: $machine" ;;
esac
case "$platform" in
  darwin|linux) ;;
  *) fail "unsupported operating system: $platform" ;;
esac

if [[ $# -eq 0 ]]; then
  usage
  exit 1
fi
for argument in "$@"; do
  case "$argument" in
    --nuclei) SELECT_NUCLEI=1 ;;
    --semgrep) SELECT_SEMGREP=1 ;;
    --zap) SELECT_ZAP=1 ;;
    --nmap) SELECT_NMAP=1 ;;
    --all)
      SELECT_NUCLEI=1
      SELECT_SEMGREP=1
      SELECT_ZAP=1
      SELECT_NMAP=1
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *) fail "unknown option: $argument" ;;
  esac
done

require_command curl
require_command tar
mkdir -p "$BIN_DIR" "$CACHE_DIR" "$MANIFEST_DIR"
TMP_ROOT="$(mktemp -d "$TOOLCHAIN_DIR/.install.XXXXXX")"
cleanup() {
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

install_nuclei() {
  require_command unzip
  local asset
  local expected
  case "$platform/$arch" in
    darwin/amd64)
      asset="nuclei_${NUCLEI_VERSION}_macOS_amd64.zip"
      expected="75c47ce11e9dbd4288a1c895ed85e3c4df9f4acb8237d6d178da6dccd1628f2a"
      ;;
    darwin/arm64)
      asset="nuclei_${NUCLEI_VERSION}_macOS_arm64.zip"
      expected="7d7e291addd1fc29a9bf8d089afe878a9799b20229cbea2fb1693fc40fd4c5f0"
      ;;
    linux/amd64)
      asset="nuclei_${NUCLEI_VERSION}_linux_amd64.zip"
      expected="ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6"
      ;;
    linux/arm64)
      asset="nuclei_${NUCLEI_VERSION}_linux_arm64.zip"
      expected="8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07"
      ;;
    *) fail "Nuclei has no pinned asset for $platform/$arch" ;;
  esac
  local url="https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/${asset}"
  local archive="$CACHE_DIR/$asset"
  download_verified "$url" "$archive" "$expected" "Nuclei"

  local destination="$TOOLCHAIN_DIR/nuclei/$NUCLEI_VERSION"
  if [[ ! -x "$destination/nuclei" ]]; then
    local stage="$TMP_ROOT/nuclei"
    mkdir -p "$stage/extract"
    unzip -q "$archive" -d "$stage/extract"
    local binary
    binary="$(find "$stage/extract" -type f -name nuclei -print -quit)"
    [[ -n "$binary" ]] || fail "Nuclei archive does not contain a nuclei binary"
    install -m 0755 "$binary" "$stage/nuclei"
    rm -rf "$stage/extract"
    rm -rf "$destination"
    mkdir -p "$(dirname "$destination")"
    mv "$stage" "$destination"
  fi
  ln -sfn "../nuclei/$NUCLEI_VERSION/nuclei" "$BIN_DIR/nuclei"
  write_manifest "nuclei" "$NUCLEI_VERSION" "$url" "$expected"

  local templates_url="https://github.com/projectdiscovery/nuclei-templates/archive/${NUCLEI_TEMPLATES_COMMIT}.tar.gz"
  local templates_archive="$CACHE_DIR/nuclei-templates-${NUCLEI_TEMPLATES_VERSION}.tar.gz"
  download_verified "$templates_url" "$templates_archive" "$NUCLEI_TEMPLATES_SHA256" "Nuclei templates"
  local templates_destination="$TOOLCHAIN_DIR/templates/nuclei-templates-v$NUCLEI_TEMPLATES_VERSION"
  if [[ ! -d "$templates_destination/http" ]]; then
    local stage="$TMP_ROOT/nuclei-templates"
    mkdir -p "$stage/extract"
    tar -xzf "$templates_archive" -C "$stage/extract"
    local extracted
    extracted="$(find "$stage/extract" -mindepth 1 -maxdepth 1 -type d -print -quit)"
    [[ -n "$extracted" ]] || fail "Nuclei templates archive has no root directory"
    rm -rf "$templates_destination"
    mkdir -p "$(dirname "$templates_destination")"
    mv "$extracted" "$templates_destination"
    {
      printf 'version=%s\n' "$NUCLEI_TEMPLATES_VERSION"
      printf 'commit=%s\n' "$NUCLEI_TEMPLATES_COMMIT"
      printf 'sha256=%s\n' "$NUCLEI_TEMPLATES_SHA256"
    } >"$templates_destination/.aipentest-source"
  fi
  replace_symlink \
    "$TOOLCHAIN_DIR/nuclei-templates" \
    "templates/nuclei-templates-v$NUCLEI_TEMPLATES_VERSION"
  write_manifest "nuclei-templates" "$NUCLEI_TEMPLATES_VERSION" "$templates_url" "$NUCLEI_TEMPLATES_SHA256"
  printf 'Nuclei %s installed at %s\n' "$NUCLEI_VERSION" "$destination/nuclei"
}

install_semgrep() {
  require_command uv
  local destination="$TOOLCHAIN_DIR/semgrep/$SEMGREP_VERSION"
  if [[ ! -x "$destination/bin/semgrep" ]]; then
    rm -rf "$destination"
    mkdir -p "$destination"
    uv venv --python python3 "$destination"
    uv pip install --python "$destination/bin/python" "semgrep==$SEMGREP_VERSION"
  fi
  "$destination/bin/semgrep" --version >/dev/null
  ln -sfn "../semgrep/$SEMGREP_VERSION/bin/semgrep" "$BIN_DIR/semgrep"
  write_manifest \
    "semgrep" \
    "$SEMGREP_VERSION" \
    "https://pypi.org/project/semgrep/$SEMGREP_VERSION/" \
    "PyPI-package-pinned"
  printf 'Semgrep %s installed at %s\n' "$SEMGREP_VERSION" "$destination/bin/semgrep"
}

install_zap() {
  require_command unzip
  require_command python3
  require_command uv
  local zap_asset="ZAP_${ZAP_VERSION}_Core.zip"
  local zap_url="https://github.com/zaproxy/zaproxy/releases/download/v${ZAP_VERSION}/${zap_asset}"
  local zap_archive="$CACHE_DIR/$zap_asset"
  download_verified "$zap_url" "$zap_archive" "$ZAP_SHA256" "OWASP ZAP"
  local baseline_url="https://raw.githubusercontent.com/zaproxy/zaproxy/v${ZAP_VERSION}/docker/zap-baseline.py"
  local common_url="https://raw.githubusercontent.com/zaproxy/zaproxy/v${ZAP_VERSION}/docker/zap_common.py"
  local baseline_archive="$CACHE_DIR/zap-baseline-${ZAP_VERSION}.py"
  local common_archive="$CACHE_DIR/zap_common-${ZAP_VERSION}.py"
  download_verified "$baseline_url" "$baseline_archive" "$ZAP_BASELINE_SHA256" "ZAP baseline script"
  download_verified "$common_url" "$common_archive" "$ZAP_COMMON_SHA256" "ZAP common script"

  local java_asset
  local java_sha256
  case "$platform/$arch" in
    darwin/amd64)
      java_asset="OpenJDK17U-jre_x64_mac_hotspot_17.0.21.1_2.tar.gz"
      java_sha256="5b92ba9954ca63470e896cb50acd17c94dc95d03208803617d04dc53ea2c845b"
      ;;
    darwin/arm64)
      java_asset="OpenJDK17U-jre_aarch64_mac_hotspot_17.0.21.1_2.tar.gz"
      java_sha256="398046289ca1acef2d3800d74c55a31f08b2fee32a17ee7c1c4e4ad7489f8311"
      ;;
    linux/amd64)
      java_asset="OpenJDK17U-jre_x64_linux_hotspot_17.0.21.1_2.tar.gz"
      java_sha256="5a092a0bc21de4c3d855480edd7945be9cfe157b38cdb84dac280511893bb009"
      ;;
    linux/arm64)
      java_asset="OpenJDK17U-jre_aarch64_linux_hotspot_17.0.21.1_2.tar.gz"
      java_sha256="ed968eb2cde06ba38c3d957956cab7faced9181aaeebed4904f89e2e6efa8d11"
      ;;
    *) fail "managed Java 17 JRE has no pinned asset for $platform/$arch" ;;
  esac
  local java_url="https://github.com/adoptium/temurin17-binaries/releases/download/jdk-17.0.21.1%2B2/${java_asset}"
  local java_archive="$CACHE_DIR/$java_asset"
  download_verified "$java_url" "$java_archive" "$java_sha256" "Temurin JRE 17"

  local java_destination="$TOOLCHAIN_DIR/java/$JAVA_VERSION"
  local java_path
  java_path="$(find "$java_destination" -type f -path '*/bin/java' -print -quit 2>/dev/null || true)"
  if [[ -z "$java_path" ]]; then
    local java_stage="$TMP_ROOT/java"
    mkdir -p "$java_stage/extract"
    tar -xzf "$java_archive" -C "$java_stage/extract"
    local java_root
    java_root="$(find "$java_stage/extract" -mindepth 1 -maxdepth 1 -type d -print -quit)"
    [[ -n "$java_root" ]] || fail "Temurin archive has no root directory"
    rm -rf "$java_destination"
    mkdir -p "$(dirname "$java_destination")"
    mv "$java_root" "$java_destination"
    java_path="$(find "$java_destination" -type f -path '*/bin/java' -print -quit)"
    [[ -n "$java_path" ]] || fail "managed JRE does not contain bin/java"
  fi
  local java_home
  java_home="$(dirname "$(dirname "$java_path")")"
  "$java_home/bin/java" -version >/dev/null

  local zap_destination="$TOOLCHAIN_DIR/zap/$ZAP_VERSION"
  local core_destination="$zap_destination/core"
  local scripts_destination="$zap_destination/scripts"
  local venv_destination="$zap_destination/venv"
  local zap_sh
  zap_sh="$(find "$core_destination" -type f -name zap.sh -print -quit 2>/dev/null || true)"
  if [[ -z "$zap_sh" ]]; then
    local zap_stage="$TMP_ROOT/zap"
    mkdir -p "$zap_stage"
    unzip -q "$zap_archive" -d "$zap_stage"
    rm -rf "$core_destination"
    mkdir -p "$zap_destination"
    mv "$zap_stage" "$core_destination"
    zap_sh="$(find "$core_destination" -type f -name zap.sh -print -quit)"
    [[ -n "$zap_sh" ]] || fail "ZAP Core archive does not contain zap.sh"
  fi
  chmod 0755 "$zap_sh"

  rm -rf "$scripts_destination"
  mkdir -p "$scripts_destination"
  cp "$baseline_archive" "$scripts_destination/zap-baseline.py"
  cp "$common_archive" "$scripts_destination/zap_common.py"
  python3 - "$scripts_destination/zap_common.py" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
required = ("def create_start_options(", "def start_zap(", "def start_docker_zap(")
for symbol in required:
    if symbol not in text:
        raise SystemExit(f"unexpected upstream ZAP script content; missing: {symbol}")
text += """

# AIPentest local-runtime override. The upstream helpers otherwise launch a
# Docker image and hard-code /zap paths even when a managed ZAP Core is present.
def running_in_docker():
    return False


def check_zap_client_version():
    return None


def create_start_options(mode, port, extra_params):
    params = [
        os.environ["AIPENTEST_ZAP_SH"], mode,
        "-port", str(port),
        "-host", "127.0.0.1",
        "-config", "database.recoverylog=false",
        "-config", "api.disablekey=true",
        "-config", r"api.addrs.addr.name=^(127\.0\.0\.1|zap)$",
        "-config", "api.addrs.addr.regex=true",
    ]
    params.extend(extra_params)
    return params


def start_docker_zap(docker_image, port, extra_zap_params, mount_dir):
    start_zap(port, extra_zap_params)
    return "local"


def ipaddress_for_cid(cid):
    return "127.0.0.1"


def stop_docker(cid):
    return None
"""
path.write_text(text, encoding="utf-8")
PY
  local baseline_path="$scripts_destination/zap-baseline.py"
  chmod 0755 "$baseline_path"

  if ! "$venv_destination/bin/python" -c 'import zapv2, yaml, pkg_resources' >/dev/null 2>&1; then
    rm -rf "$venv_destination"
    uv venv --python python3 "$venv_destination"
    uv pip install \
      --python "$venv_destination/bin/python" \
      "zaproxy==$ZAP_PYTHON_CLIENT_VERSION" \
      "PyYAML==$ZAP_PYYAML_VERSION" \
      "setuptools==$ZAP_SETUPTOOLS_VERSION"
  fi

  {
    printf '%s\n' '#!/usr/bin/env bash'
    printf '%s\n' 'set -euo pipefail'
    printf 'export JAVA_HOME=%q\n' "$java_home"
    printf 'export PATH=%s:$PATH\n' "$(printf '%q' "$java_home/bin")"
    printf 'export AIPENTEST_ZAP_SH=%q\n' "$zap_sh"
    printf 'exec %q %q "$@"\n' "$venv_destination/bin/python" "$baseline_path"
  } >"$BIN_DIR/zap-baseline.py"
  chmod 0755 "$BIN_DIR/zap-baseline.py"
  write_manifest "owasp-zap" "$ZAP_VERSION" "$zap_url" "$ZAP_SHA256"
  write_manifest "zap-python-scripts" "$ZAP_VERSION" "$baseline_url" "$ZAP_BASELINE_SHA256"
  write_manifest "zaproxy-python" "$ZAP_PYTHON_CLIENT_VERSION" "https://pypi.org/project/zaproxy/$ZAP_PYTHON_CLIENT_VERSION/" "PyPI-package-pinned"
  write_manifest "setuptools" "$ZAP_SETUPTOOLS_VERSION" "https://pypi.org/project/setuptools/$ZAP_SETUPTOOLS_VERSION/" "PyPI-package-pinned"
  write_manifest "temurin-jre" "$JAVA_VERSION" "$java_url" "$java_sha256"
  printf 'OWASP ZAP %s installed at %s\n' "$ZAP_VERSION" "$BIN_DIR/zap-baseline.py"
}

install_nmap() {
  require_command make
  local cc="${CC:-}"
  if [[ -z "$cc" ]]; then
    cc="$(command -v cc || command -v gcc || true)"
  fi
  [[ -n "$cc" ]] || fail "a C compiler (cc or gcc) is required to build Nmap"

  local url="https://nmap.org/dist/nmap-${NMAP_VERSION}.tar.bz2"
  local archive="$CACHE_DIR/nmap-${NMAP_VERSION}.tar.bz2"
  download_verified "$url" "$archive" "$NMAP_SHA256" "Nmap source"
  local destination="$TOOLCHAIN_DIR/nmap/$NMAP_VERSION"
  if [[ ! -x "$destination/bin/nmap" ]]; then
    local source_dir="$TMP_ROOT/nmap-${NMAP_VERSION}"
    tar -xjf "$archive" -C "$TMP_ROOT"
    rm -rf "$destination"
    (
      cd "$source_dir"
      CC="$cc" ./configure \
        --prefix="$destination" \
        --with-libpcap=included \
        --without-liblua \
        --without-ncat \
        --without-ndiff \
        --without-zenmap \
        --without-nping
      make -j2
      make install
    )
  fi
  "$destination/bin/nmap" --version >/dev/null
  ln -sfn "../nmap/$NMAP_VERSION/bin/nmap" "$BIN_DIR/nmap"
  write_manifest "nmap" "$NMAP_VERSION" "$url" "$NMAP_SHA256"
  printf 'Nmap %s installed at %s\n' "$NMAP_VERSION" "$destination/bin/nmap"
}

if (( SELECT_NUCLEI )); then
  install_nuclei
fi
if (( SELECT_SEMGREP )); then
  install_semgrep
fi
if (( SELECT_ZAP )); then
  install_zap
fi
if (( SELECT_NMAP )); then
  install_nmap
fi

{
  printf '# Generated by scripts/install-toolchain.sh\n'
  printf 'export AIPENTEST_TOOLCHAIN_DIR=%q\n' "$TOOLCHAIN_DIR"
} >"$TOOLCHAIN_DIR/toolchain.env"

printf '\nToolchain ready. Activate it with:\n'
printf '  source %q\n' "$TOOLCHAIN_DIR/toolchain.env"
printf 'Or add this line to the project .env file:\n'
printf '  AIPENTEST_TOOLCHAIN_DIR=%s\n' "$TOOLCHAIN_DIR"
