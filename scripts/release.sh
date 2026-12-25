#!/bin/sh
# Build the release files of the current commit. This script runs on the host and needs Docker.
#   scripts/release.sh OUTPUT_DIRECTORY [aarch64] [x86_64]
# It builds every program twice in new containers without a network, and it stops if the two results differ.
# It does not sign or publish anything. REQ-OPS-009 also needs a comparison with a second machine.
set -eu
cd "$(dirname "$0")/.."
[ $# -ge 1 ] || { echo "usage: scripts/release.sh OUTPUT_DIRECTORY [aarch64] [x86_64]" >&2; exit 2; }
mkdir -p "$1"
out=$(cd "$1" && pwd)
shift
[ -z "$(ls -A "$out")" ] || { echo "$out is not empty" >&2; exit 2; }
[ -z "$(git status --porcelain)" ] || { echo "the working tree has changes that are not in a commit" >&2; exit 2; }
commit=$(git rev-parse HEAD)
epoch=$(git log -1 --format=%ct)
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml)
work=$out/work
mkdir "$work" "$work/src"
git archive "$commit" | tar -x -C "$work/src"
crates=$(docker volume create)
trap 'docker volume rm "$crates" >/dev/null' EXIT

for arch in ${*:-aarch64 x86_64}; do
  case $arch in
    aarch64) platform=linux/arm64 ;;
    x86_64) platform=linux/amd64 ;;
    *) echo "unknown architecture: $arch" >&2; exit 2 ;;
  esac
  image=thesmpc-build:$arch
  docker build -q --platform "$platform" -t "$image" -f docker/build.Dockerfile docker >/dev/null
  in_container() {
    network=$1
    shift
    docker run --rm --init --platform "$platform" --network "$network" -v "$work/src":/src:ro -v "$work":/work \
      -v "$crates":/usr/local/cargo/registry -e CARGO_TARGET_DIR=/target -e SMPC_GIT_COMMIT="$commit" \
      -e SOURCE_DATE_EPOCH="$epoch" "$image" "$@"
  }
  # Cargo compares each download with the checksum in Cargo.lock.
  in_container bridge cargo fetch -q --locked
  for number in 1 2; do
    start=$(date +%s)
    in_container none sh scripts/release_build.sh "/work/$arch-$number"
    echo "$arch build $number: $(($(date +%s) - start)) s"
  done
  diff "$work/$arch-1/SHA512SUMS" "$work/$arch-2/SHA512SUMS" || { echo "$arch: the two builds differ" >&2; exit 1; }
  in_container none python3 scripts/package.py programs "/work/$arch-1" "/work/thesmpc-$version-$arch-linux.tar.gz"
  in_container none python3 scripts/server_package.py "/work/thesmpc-$version-$arch-linux.tar.gz" /work
done
in_container none python3 scripts/package.py sdk /work
mv "$work"/*.tar.gz "$work"/*.whl "$out"
rm -r "$work"
cd "$out"
shasum -a 512 -- *.tar.gz *.whl >SHA512SUMS
cat SHA512SUMS
echo "commit $commit. The files are not signed."
