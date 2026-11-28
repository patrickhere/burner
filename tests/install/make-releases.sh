#!/bin/sh
# fake releases under /rel, each with this tree's install.sh and a fake
# burner of its version, and get.sh fetching from there instead of github
set -eu
src=$1
A=$(uname -m)
for v in 0.3.1 0.3.2 0.3.3 0.4.0 0.4.1; do
    d=/rel/v$v; n=burner-v$v-$A-linux
    mkdir -p "$d/$n/guest"
    sed "s/@VERSION@/$v/" "$src/tests/install/fake-burner" > "$d/$n/burner"; chmod 755 "$d/$n/burner"
    cp "$d/$n/burner" "$d/$n/burner-tui"
    cp "$src/guest/init" "$d/$n/guest/"
    cp -R "$src/install.sh" "$src/dist" "$src/images" "$src/tools" "$d/$n/"
    tar -C "$d" -czf "$d/$n.tar.gz" "$n"; rm -rf "${d:?}/$n"
    echo img > "$d/alpine-$A.ext4.gz"; echo img > "$d/debian-$A.ext4.gz"
    case $v in 0.4.*) echo img > "$d/debian-systemd-$A.ext4.gz"; echo img > "$d/docker-$A.ext4.gz" ;; esac
    (cd "$d" && sha256sum ./*.tar.gz ./*.ext4.gz | sed 's|  \./|  |' > SHA256SUMS)
done
cp "$src/guest/init" /src-init
# shellcheck disable=SC2016 # get.sh's own line, matched as it's written
sed 's|base="https://github.com/$REPO/releases/download/$version"|base="file:///rel/$version"|' "$src/get.sh" > /tmp/get.sh
grep -q file:///rel /tmp/get.sh
