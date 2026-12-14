#!/bin/bash
# Four fixed build roots. Only the disposable VM gets the candidate on its system paths.
set -euo pipefail

case "$PLATFORM" in
  debian-13-amd64) suite=trixie; image=debian@sha256:ab3b3c8c5159eebfca4376430132d53c4d425f869c765ecbe47177a030da575d ;;
  ubuntu-22.04-amd64) suite=jammy; image=ubuntu@sha256:b682e31336cc8e0a73ed91ab32b7a95e32591c5ff09994490a20accf9b3600f9 ;;
  ubuntu-24.04-amd64) suite=noble; image=ubuntu@sha256:b7521181b30c566b297c6b60a0a59124213353c05552c67c76285ffef2866486 ;;
  ubuntu-26.04-amd64) suite=resolute; image=ubuntu@sha256:59ece4bf6b7ecc5850550e13c2703fd252715fa4b0108bddb402651f68274c4c ;;
  *) exit 2 ;;
esac
snapshot=20261203T000000Z

packages() {
  export DEBIAN_FRONTEND=noninteractive LC_ALL=C
  local apt=(apt-get -o Acquire::Retries=3 -o Acquire::https::CaInfo=/ca.pem -o Acquire::Languages=none)
  if [[ "$TIER" = minimum ]]; then
    mkdir /etc/apt/original-sources
    mv /etc/apt/sources.list.d /etc/apt/original-sources/
    mkdir /etc/apt/sources.list.d
    if [[ "$suite" = trixie ]]; then
      printf 'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/%s/ trixie main\n' "$snapshot" >/etc/apt/sources.list
      printf 'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian-security/%s/ trixie-security main\n' "$snapshot" >>/etc/apt/sources.list
    else
      for pocket in "$suite" "$suite-updates" "$suite-security"; do
        echo "deb https://snapshot.ubuntu.com/ubuntu/$snapshot/ $pocket main universe"
      done >/etc/apt/sources.list
    fi
  fi
  "${apt[@]}" -o APT::Update::Error-Mode=any update
  if [[ "$TIER" = patched ]]; then "${apt[@]}" -y --no-install-recommends upgrade; fi
  "${apt[@]}" -y --no-install-recommends install "$@"
}

case "$1" in
  compile)
    packages build-essential cmake pkg-config libssl-dev libsystemd-dev libcurl4-openssl-dev \
      nlohmann-json3-dev zlib1g-dev libyaml-cpp-dev libsqlite3-dev libre2-dev binutils dpkg-dev \
      ca-certificates openssl qrencode bash python3 util-linux systemd coreutils tar gzip
    mkdir /out
    chown nobody /out
    cd /out
    runuser -u nobody -- bash /src/packaging/hosted.sh unprivileged
    ;;
  unprivileged)
    cd /src
    build=/out/build
    cmake -S . -B "$build" -DBUILD_TESTING=ON -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_CXX_FLAGS_RELEASE="-O2 -DNDEBUG -march=x86-64" \
      -DLOGSENTRY_BUILD_ID="$SHA" -DLOGSENTRY_BUILD_SEQ="$SEQ" -DLOGSENTRY_RECIPE="$RECIPE"
    cmake --build "$build" -j3
    python3 -IB packaging/release.py pack "$BUNDLE" "$build" /out/dist "$PLATFORM"
    # Build a distinct, non-releasable bootstrap slot for the initial N-1 drill.
    cmake -S . -B "$build" -DLOGSENTRY_BUILD_ID=local -DLOGSENTRY_BUILD_SEQ=0 -DLOGSENTRY_RECIPE=0
    cmake --build "$build" -j3 --target logsentry logsentry-control logsentry-gatewayd \
      logsentry-control-agent logsentry-control-broker logsentry-approvald
    tar -C "$build" -czf /out/bridge.tar.gz logsentry logsentry-control logsentry-gatewayd \
      logsentry-control-agent logsentry-control-broker logsentry-approvald
    ;;
  build)
    export SHA=$(jq -er .sha <<<"$BUNDLE") SEQ=$(jq -er .build_seq <<<"$BUNDLE") RECIPE=$(jq -er .recipe <<<"$BUNDLE")
    test "$(git rev-parse HEAD)" = "$SHA"
    mkdir source
    git archive HEAD | tar -x -C source
    docker run --name builder -v "$PWD/source:/src:ro" -v /etc/ssl/certs/ca-certificates.crt:/ca.pem:ro \
      -e PLATFORM -e BUNDLE -e SHA -e SEQ -e RECIPE -e TIER=minimum \
      "$image" bash /src/packaging/hosted.sh compile
    docker cp builder:/out/dist .
    docker cp builder:/out/bridge.tar.gz .
    ;;
  runtime)
    shift
    packages systemd-sysv dbus udev passwd mount procps "$@"
    apt-get clean
    ;;
  vm)
    mapfile -t deps < <(jq -er '.packages[].name' "dist/$PLATFORM.sbom.json")
    for dep in "${deps[@]}"; do [[ "$dep" =~ ^[a-z0-9][a-z0-9+.-]+$ ]]; done
    docker run --name runtime -v "$PWD/packaging:/packaging:ro" -v /etc/ssl/certs/ca-certificates.crt:/ca.pem:ro \
      -e PLATFORM -e TIER "$image" bash /packaging/hosted.sh runtime "${deps[@]}"
    # The Ubuntu 24.04 runner also carries unrelated third-party feeds. Only
    # its signed Ubuntu archive supplies the host kernel and virtualizer.
    host_sources=/etc/apt/sources.list.d/ubuntu.sources
    test -s "$host_sources"
    grep -Eq '^Signed-By:[[:space:]]+/usr/share/keyrings/ubuntu-archive-keyring.gpg[[:space:]]*$' "$host_sources"
    host_apt=(sudo apt-get -o "Dir::Etc::sourcelist=$host_sources" -o Dir::Etc::sourceparts=-
              -o Acquire::Retries=3 -o APT::Update::Error-Mode=any)
    "${host_apt[@]}" -qq update
    "${host_apt[@]}" -y --no-install-recommends install qemu-system-x86 linux-image-virtual initramfs-tools
    kernel=$(ls -v /boot/vmlinuz-*-generic | tail -1)
    initrd=/boot/initrd.img-${kernel#/boot/vmlinuz-}
    if ! sudo test -s "$initrd"; then sudo update-initramfs -c -k "${kernel#/boot/vmlinuz-}"; fi
    mkdir rootfs
    docker export runtime | sudo tar --numeric-owner -xf - -C rootfs
    sudo mkdir rootfs/work
    sudo cp -r CMakeLists.txt config scripts systemd prompts packaging dist bridge.tar.gz rootfs/work/
    printf '%s\n' "$BUNDLE" | sudo tee rootfs/work/job.json >/dev/null
    # systemd.unit= selects the boot target, not the oneshot service itself.
    sudo tee rootfs/etc/systemd/system/logsentry-drill.target >/dev/null <<EOF
[Unit]
Description=Boot isolated LogSentry release check
Requires=logsentry-drill.service
After=logsentry-drill.service
FailureAction=poweroff
EOF
    sudo ln -sfn logsentry-drill.target rootfs/etc/systemd/system/default.target
    sudo tee rootfs/etc/systemd/system/logsentry-drill.service >/dev/null <<EOF
[Unit]
Description=Isolated LogSentry release test
Requires=dbus.socket dbus.service
After=dbus.socket dbus.service
FailureAction=poweroff
[Service]
Type=oneshot
WorkingDirectory=/work
Environment=PLATFORM=$PLATFORM TIER=$TIER
ExecStart=/bin/bash packaging/hosted.sh guest
StandardOutput=journal+console
StandardError=journal+console
TimeoutStartSec=480
EOF
    truncate -s 4G system.img
    sudo mkfs.ext4 -q -F -d rootfs system.img
    sudo timeout 540 qemu-system-x86_64 -nodefaults -display none -serial stdio -no-reboot \
      -machine accel=kvm:tcg -cpu Nehalem -smp 2 -m 2048 -nic none \
      -drive file=system.img,format=raw,if=virtio -kernel "$kernel" -initrd "$initrd" \
      -append 'root=/dev/vda rw console=ttyS0 panic=-1 systemd.unit=logsentry-drill.target'
    sudo debugfs -R 'cat /passed.json' system.img >"$PLATFORM.$TIER.json"
    jq -e '.passed | length == 5' "$PLATFORM.$TIER.json"
    ;;
  guest)
    test "$(cat /proc/1/comm)" = systemd && grep -qw systemd.unit=logsentry-drill.target /proc/cmdline
    trap 'systemctl poweroff --no-block' EXIT
    # systemd-run --wait needs the system bus even under our minimal target.
    test -S /run/dbus/system_bus_socket
    systemctl is-active dbus.service
    mkdir bridge
    tar -xf bridge.tar.gz -C bridge
    sh scripts/install.sh bridge
    systemctl start logsentry-control-broker.service
    useradd --system -U -M -d /var/lib/logsentry-fetch -s /usr/sbin/nologin logsentry-fetch
    install -d -m 0700 /var/lib/logsentry-update
    install -d -m 0700 -o logsentry-fetch -g logsentry-fetch /var/lib/logsentry-fetch
    install -d /opt/logsentry/slots /usr/libexec/logsentry-update
    install -m 0644 /dev/null /opt/logsentry/exec.lock
    install -m 0755 scripts/switch.py /usr/libexec/logsentry-update/
    install -m 0644 scripts/{bundle,entry}.py /usr/libexec/logsentry-update/
    echo "$PLATFORM:$TIER" >/run/logsentry-release-test
    python3 -IB packaging/vm-test.py "$(cat job.json)" dist "$PLATFORM" "$TIER" > /result.json
    logsentryctl validate
    mv /result.json /passed.json
    sync
    ;;
  *) exit 2 ;;
esac
