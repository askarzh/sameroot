#!/bin/sh
set -eu
. "$(dirname "$0")/programs.sh"
release_version="${SAMEROOT_VERSION:-v0.3.0}"
release_url="https://github.com/askarzh/sameroot/releases/download/$release_version"

if has_all_programs && [ "${1:-}" != "--force" ]; then
  echo "already installed: $(command -v sameroot-mcp) ($(sameroot-mcp --version </dev/null 2>/dev/null | head -n 1))"
  echo "To replace the programs in $install_directory with $release_version, use --force."
  exit 0
fi

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) platform=x86_64-unknown-linux-gnu ;;
  Linux-aarch64 | Linux-arm64) platform=aarch64-unknown-linux-gnu ;;
  Darwin-arm64) platform=aarch64-apple-darwin ;;
  *)
    echo "No release for $(uname -s) $(uname -m). Build from source: https://github.com/askarzh/sameroot#quick-start-one-machine-one-agent" >&2
    exit 1
    ;;
esac

if command -v sha256sum >/dev/null 2>&1; then
  check_checksum() { sha256sum -c "$1"; }
else
  check_checksum() { shasum -a 256 -c "$1"; }
fi

release_name="sameroot-$release_version-$platform"
download_directory="$(mktemp -d)"
trap 'rm -rf "$download_directory"' EXIT
cd "$download_directory"
curl -fsSLO --max-time 300 "$release_url/$release_name.tar.gz"
curl -fsSLO --max-time 60 "$release_url/$release_name.tar.gz.sha256"
check_checksum "$release_name.tar.gz.sha256"
tar -xzf "$release_name.tar.gz"

mkdir -p "$install_directory"
for program in sameroot samerootd sameroot-mcp; do
  cp "$release_name/$program" "$install_directory/.$program.new"
  chmod 755 "$install_directory/.$program.new"
  mv -f "$install_directory/.$program.new" "$install_directory/$program"
done
echo "installed: $("$install_directory/sameroot-mcp" --version) in $install_directory"

case ":$path_of_the_caller:" in
  *":$install_directory:"*) ;;
  *) echo "Add $install_directory to PATH to use the sameroot command in a terminal." ;;
esac
