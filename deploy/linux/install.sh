#!/usr/bin/env bash
# Installs sphere-vpn on Ubuntu 24.04 (idempotent; run again after an upgrade of the panel,
# sing-box or tor):
#
#   /opt/sphere/vpn/dist/sphere-vpn     the panel (built from rust/ unless --binary is given)
#   /opt/sphere/vpn/public/             the control page
#   /opt/sphere/vpn/bin/sing-box        from the official release tarball, sha256 checked against
#                                       deploy/linux/sing-box.sha256
#   /opt/sphere/vpn/bin/tor/tor         a copy of the apt tor (/usr/bin/tor), plus its geoip files
#   /opt/sphere/vpn/bin.sha256          the pins the panel checks before every start (written here)
#   /var/lib/sphere/vpn                 data: state.json and the rest (user sphere-vpn, mode 700)
#   /etc/sphere/vpn.env                 settings (from vpn.env.example if missing, mode 600)
#   /etc/systemd/system/sphere-vpn.service
#
# Usage: sudo deploy/linux/install.sh [options]
#   --binary FILE          install this sphere-vpn binary instead of building one
#   --sing-box-tarball F   use a downloaded sing-box-<ver>-linux-<arch>.tar.gz (still checked)
#   --tor FILE             the tor binary to copy (default: the one on PATH, /usr/bin/tor)
#   --no-apt               don't install curl/tor with apt
#   --start                enable and start sphere-vpn.service (otherwise it is only installed)
#
# Everything under /opt/sphere/vpn is root's and read-only to the service, so the service can't
# replace the binaries it runs. tor from apt is copied, not run in place: an apt upgrade of tor
# would otherwise fail the pin and keep Tor stopped. After `apt upgrade tor`, run this again.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
binary="" tarball="" tor_src="" apt=1 start=0
while [ $# -gt 0 ]; do
    case "$1" in
        --binary) binary="$2"; shift 2 ;;
        --sing-box-tarball) tarball="$2"; shift 2 ;;
        --tor) tor_src="$2"; shift 2 ;;
        --no-apt) apt=0; shift ;;
        --start) start=1; shift ;;
        -h|--help) sed -n '2,26p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }

prefix=/opt/sphere/vpn
data=/var/lib/sphere/vpn
openDir=/var/lib/sphere/vpn-open

case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) echo "no pinned sing-box build for $(uname -m)" >&2; exit 1 ;;
esac

# ---- packages -------------------------------------------------------------------------------
if [ "$apt" = 1 ]; then
    need=()
    command -v curl >/dev/null || need+=(curl)
    fresh_tor=0
    if ! command -v tor >/dev/null && [ -z "$tor_src" ]; then need+=(tor tor-geoipdb); fresh_tor=1; fi
    if [ ${#need[@]} -gt 0 ]; then
        apt-get -o DPkg::Lock::Timeout=600 update
        DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 install -y --no-install-recommends "${need[@]}"
    fi
    # The panel runs its own Tor; the package's system Tor (127.0.0.1:9050) is not needed. Only
    # turned off when this run installed it, so a Tor the owner already uses is left alone.
    if [ "$fresh_tor" = 1 ] && systemctl is-enabled tor >/dev/null 2>&1; then
        systemctl disable --now tor >/dev/null 2>&1 || true
        echo "disabled the tor package's own service (sphere-vpn runs its own Tor)"
    fi
fi
command -v curl >/dev/null || { echo "curl is missing (the exit tests and WARP registration use it)" >&2; exit 1; }
tor_src="${tor_src:-$(command -v tor || true)}"
[ -n "$tor_src" ] && [ -x "$tor_src" ] || { echo "no tor binary (apt install tor, or --tor FILE)" >&2; exit 1; }

# ---- the panel binary -----------------------------------------------------------------------
if [ -z "$binary" ]; then
    target="${CARGO_TARGET_DIR:-$repo/rust/target}"
    cmd="cd '$repo/rust' && CARGO_TARGET_DIR='$target' nice -n 10 cargo build --release --locked -j \${BUILD_JOBS:-3}"
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
        # build as the user who called sudo (their rustup), not as root
        sudo -u "$SUDO_USER" -H BUILD_JOBS="${BUILD_JOBS:-3}" bash -lc "$cmd"
    else
        bash -lc "[ -f ~/.cargo/env ] && . ~/.cargo/env; $cmd"
    fi
    binary="$target/release/sphere-vpn"
fi
[ -x "$binary" ] || { echo "no panel binary at $binary" >&2; exit 1; }

# ---- sing-box -------------------------------------------------------------------------------
pin_line="$(grep -E "  sing-box-[0-9.]+-linux-$arch\.tar\.gz\$" "$here/sing-box.sha256" | head -n 1)"
[ -n "$pin_line" ] || { echo "no pin for linux-$arch in sing-box.sha256" >&2; exit 1; }
want="${pin_line%%  *}" name="${pin_line##*  }"
version="${name#sing-box-}"; version="${version%-linux-$arch.tar.gz}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
if [ -z "$tarball" ]; then
    url="https://github.com/SagerNet/sing-box/releases/download/v$version/$name"
    echo "downloading $url"
    curl -fsSL --retry 3 -o "$work/$name" "$url"
    tarball="$work/$name"
fi
got="$(sha256sum "$tarball" | cut -d' ' -f1)"
if [ "$got" != "$want" ]; then
    echo "sing-box tarball sha256 $got does not match the pin $want: refusing it" >&2
    exit 1
fi
mkdir "$work/sb"
tar -xzf "$tarball" -C "$work/sb" --no-same-owner "sing-box-$version-linux-$arch/sing-box"

# ---- user and folders -----------------------------------------------------------------------
getent group sphere >/dev/null || groupadd --system sphere
id -u sphere-vpn >/dev/null 2>&1 || useradd --system --gid sphere --home-dir "$data" --no-create-home --shell /usr/sbin/nologin sphere-vpn
install -d -m 755 -o root -g root /opt/sphere "$prefix" "$prefix/dist" "$prefix/bin" "$prefix/bin/tor" "$prefix/bin/tor-data"
install -d -m 755 -o root -g root /var/lib/sphere
install -d -m 700 -o sphere-vpn -g sphere "$data"
install -d -m 750 -o sphere-vpn -g sphere "$openDir"
install -d -m 755 -o root -g root /etc/sphere

# ---- files (each replaced by rename, so a running panel keeps what it has open) --------------
put() {   # put <mode> <src> <dest>
    install -m "$1" -o root -g root "$2" "$3.new"
    mv -f "$3.new" "$3"
}
put 755 "$binary" "$prefix/dist/sphere-vpn"
put 755 "$work/sb/sing-box-$version-linux-$arch/sing-box" "$prefix/bin/sing-box"
put 755 "$tor_src" "$prefix/bin/tor/tor"
for g in geoip geoip6; do
    if [ -f "/usr/share/tor/$g" ]; then put 644 "/usr/share/tor/$g" "$prefix/bin/tor-data/$g"; fi
done
rm -rf "$prefix/public.new"
cp -r "$repo/public" "$prefix/public.new"
chown -R root:root "$prefix/public.new"
find "$prefix/public.new" -type d -exec chmod 755 {} + -o -type f -exec chmod 644 {} +
rm -rf "$prefix/public.old"
[ -d "$prefix/public" ] && mv "$prefix/public" "$prefix/public.old"
mv "$prefix/public.new" "$prefix/public"
rm -rf "$prefix/public.old"

# bin.sha256: what the panel checks before it starts sing-box or Tor (paths relative to bin/).
(cd "$prefix/bin" && sha256sum sing-box tor/tor) > "$work/bin.sha256"
put 644 "$work/bin.sha256" "$prefix/bin.sha256"

if [ ! -f /etc/sphere/vpn.env ]; then
    install -m 600 -o root -g root "$here/vpn.env.example" /etc/sphere/vpn.env
    echo "wrote /etc/sphere/vpn.env from the example: set SPHERE_OWNER_IDS and the gateway key there"
fi
chmod 600 /etc/sphere/vpn.env

put 644 "$here/sphere-vpn.service" /etc/systemd/system/sphere-vpn.service
systemctl daemon-reload

echo "installed: panel $(sha256sum "$prefix/dist/sphere-vpn" | cut -c1-12), $("$prefix/bin/sing-box" version | head -n 1), $("$prefix/bin/tor/tor" --version | head -n 1)"
if [ "$start" = 1 ]; then
    systemctl enable sphere-vpn.service >/dev/null
    systemctl restart sphere-vpn.service
    echo "sphere-vpn.service started; check: systemctl status sphere-vpn; curl -s http://127.0.0.1:8850/healthz"
else
    echo "not started (use --start, or: systemctl enable --now sphere-vpn)"
fi
