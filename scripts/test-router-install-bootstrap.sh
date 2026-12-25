#!/bin/sh
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
TEMP=$(mktemp -d)
trap 'rm -rf "$TEMP"' EXIT HUP INT TERM
FIXTURE=$TEMP/fixture
MOCK=$TEMP/mockbin
mkdir -p "$FIXTURE/builds" "$FIXTURE/router" "$MOCK" "$TEMP/tmp"

fail() { echo "OpenWrt bootstrap test: $*" >&2; exit 1; }

openssl genpkey -algorithm Ed25519 -out "$TEMP/test-key.pem" 2>/dev/null
PUBLIC_KEY_B64=$(openssl pkey -in "$TEMP/test-key.pem" -pubout -outform DER 2>/dev/null | base64 | tr -d '\n')

cat > "$MOCK/curl" <<'EOF'
#!/bin/sh
set -eu
output=
url=
head=0
if [ "${1:-}" = --version ]; then
    [ "${TEST_MISSING_CURL:-0}" = 0 ] || exit 127
    [ "${TEST_MISSING_BOOTSTRAP:-0}" = 0 ] || [ -e "$R2O_TEST_INSTALLED/curl" ]
    exit $?
fi
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o|--max-filesize|--connect-timeout|--max-time|--proto|--proto-redir|--retry|--retry-delay)
            [ "$#" -ge 2 ] || exit 2
            if [ "$1" = -o ]; then output=$2; fi
            shift 2
            ;;
        -I|--head) head=1; shift ;;
        --progress-bar) shift ;;
        -* ) shift ;;
        * ) url=$1; shift ;;
    esac
done
[ -n "$url" ] || exit 2
original_url=$url
if [ "${url##*/}" = latest.json ]; then
    case "${R2O_TEST_DNS:-ok}" in
        always) exit 6 ;;
        once)
            if [ ! -e "$R2O_TEST_FIXTURES/dns-failed" ]; then
                touch "$R2O_TEST_FIXTURES/dns-failed"
                exit 6
            fi
            ;;
    esac
fi
case "$url" in
    https://partial.test/*) exit 28 ;;
    https://bad-signature.test/*)
        case "$url" in
            */latest.json.sig) dd if=/dev/zero of="$output" bs=64 count=1 2>/dev/null; exit 0 ;;
            */latest.json) url=${url#https://bad-signature.test/} ;;
            *) exit 22 ;;
        esac
        ;;
    https://bad-archive.test/*)
        case "$url" in
            */r2o-*.tar.gz) printf 'broken archive' > "$output"; exit 0 ;;
            *) exit 22 ;;
        esac
        ;;
    https://mirror.test/get?url=*)
        url=$(printf '%s' "${url#*?url=}" | sed 's/%3A/:/g; s!%2F!/!g') ;;
    *) [ "${R2O_TEST_MIRROR_ONLY:-0}" != 1 ] || exit 28 ;;
esac
if [ "$head" -eq 1 ]; then
    [ "${R2O_TEST_FAIL_HEAD:-0}" = 1 ] && exit 22
    case "$url" in
        */r2o-mipsel-openwrt-musl.tar.gz)
            archive_size=$(wc -c < "$R2O_TEST_FIXTURES/r2o-mipsel-openwrt-musl.tar.gz" | tr -d ' ')
            printf 'HTTP/2 302\r\ncontent-length: 0\r\n\r\nHTTP/2 200\r\ncontent-length: %s\r\n' \
                "$archive_size"
            exit 0
            ;;
        *) exit 22 ;;
    esac
fi
[ -n "$output" ] || exit 2
printf '%s\t%s\n' "$original_url" "$output" >> "$R2O_TEST_FETCH_LOG"
case "$url" in
    */latest.json.sig) source=$R2O_TEST_FIXTURES/latest.json.sig ;;
    */latest.json) source=$R2O_TEST_FIXTURES/latest.json ;;
    https://api.github.com/repos/t0fox/r2o/releases/tags/*)
        [ "${R2O_TEST_FAIL_API:-0}" = 1 ] && exit 22
        source=$R2O_TEST_FIXTURES/release-api.json
        ;;
    */r2o-mipsel-openwrt-musl.tar.gz|*/r2o-mips-openwrt-musl.tar.gz) source=$R2O_TEST_FIXTURES/${url##*/} ;;
    *) echo "unexpected fetch URL: $url" >&2; exit 22 ;;
esac
cp "$source" "$output"
EOF
cat > "$MOCK/id" <<'EOF'
#!/bin/sh
[ "${1:-}" = -u ] && { echo 0; exit 0; }
exec /usr/bin/id "$@"
EOF
cat > "$MOCK/ls" <<'EOF'
#!/bin/sh
set -eu
# Модель root в этой фикстуре применяется только к файлам тестового пользователя.
case "$*" in
    '-ldn -- '*)
        attributes=$(command -p ls "$@")
        uid=$(command -p id -u)
        case "${3:-}" in
            "${R2O_TEST_FIXTURES%/*}"/*)
                attributes=$(printf '%s\n' "$attributes" | awk -v uid="$uid" '$3 == uid {$3 = 0} {print}')
                ;;
        esac
        printf '%s\n' "$attributes"
        ;;
    *) command -p ls "$@" ;;
esac
EOF
cat > "$MOCK/uname" <<'EOF'
#!/bin/sh
[ "${1:-}" = -m ] && { echo "${TEST_MACHINE:-aarch64}"; exit 0; }
exec /usr/bin/uname "$@"
EOF
cat > "$MOCK/df" <<'EOF'
#!/bin/sh
set -eu
if [ "${1:-}" = -PT ] && [ "${TEST_TMPFS:-0}" = 1 ]; then
    printf 'Filesystem Type 1024-blocks Used Available Capacity Mounted on\n'
    printf 'mock tmpfs 200000 0 200000 0%% /mock\n'
    exit 0
fi
case "${2:-}" in "$TMPDIR"/*) R2O_TEST_FREE_KB=${TEST_TMP_FREE_KB:-$R2O_TEST_FREE_KB} ;; esac
printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\n'
printf 'mock 200000 %s %s 1%% /mock\n' "$((200000 - R2O_TEST_FREE_KB))" "$R2O_TEST_FREE_KB"
EOF
cat > "$MOCK/apk" <<'EOF'
#!/bin/sh
set -eu
if [ "${1:-}" = -U ]; then shift; fi
case "${1:-}" in
    update) printf 'update\n' >> "$R2O_TEST_PACKAGE_LOG" ;;
    add)
        shift
        printf '%s\n' "$*" >> "$R2O_TEST_PACKAGE_LOG"
        for pkg do
            case "$pkg" in --*) ;; *) touch "$R2O_TEST_INSTALLED/$pkg" ;; esac
        done ;;
    del) printf 'del %s\n' "$2" >> "$R2O_TEST_PACKAGE_LOG" ;;
    *) exit 2 ;;
esac
EOF
cat > "$MOCK/modprobe" <<'EOF'
#!/bin/sh
set -eu
module=${1:?}
printf '%s\n' "$module" >> "$R2O_TEST_MODULE_LOG"
case "$module" in
    nfnetlink_queue)
        [ "${TEST_NO_NFQUEUE:-0}" = 0 ]
        [ -e "$R2O_TEST_INSTALLED/kmod-nfnetlink-queue" ] || [ "${TEST_ENTWARE_KERNEL:-0}" = 1 ]
        : > "$R2O_NFQUEUE_STATUS_FILE" ;;
    nft_queue) [ -e "$R2O_TEST_INSTALLED/kmod-nft-queue" ] ;;
    nf_conntrack_netlink)
        [ -e "$R2O_TEST_INSTALLED/kmod-nf-conntrack-netlink" ] || [ "${TEST_ENTWARE_KERNEL:-0}" = 1 ] ;;
    xt_NFQUEUE)
        printf 'NFQUEUE\n' > "$R2O_PROC_DIR/net/ip_tables_targets" ;;
esac
mkdir -p "$R2O_SYS_MODULE_DIR/$module"
EOF
cat > "$MOCK/nft" <<'EOF'
#!/bin/sh
set -eu
case "$*" in
    --version) exit 0 ;;
    '-c -f -')
        grep -q 'queue num 65535 bypass' || exit 2
        [ -d "$R2O_SYS_MODULE_DIR/nft_queue" ] ;;
    *) exit 88 ;;
esac
EOF
cat > "$MOCK/conntrack" <<'EOF'
#!/bin/sh
case "$1" in
    -V) exit 0 ;;
    -C) [ -d "$R2O_SYS_MODULE_DIR/nf_conntrack_netlink" ] ;;
    *) exit 88 ;;
esac
EOF
cat > "$MOCK/openssl" <<'EOF'
#!/bin/sh
if [ "$1" = version ] && [ "${TEST_MISSING_BOOTSTRAP:-0}" = 1 ] &&
    [ ! -e "$R2O_TEST_INSTALLED/openssl-util" ]; then exit 1; fi
exec /usr/bin/openssl "$@"
EOF
cat > "$MOCK/start-stop-daemon" <<'EOF'
#!/bin/sh
case " $* " in *' -t '*) exit 88 ;; esac
executable=
while [ "$#" -gt 0 ] && [ "$1" != -- ]; do
    case "$1" in -x) executable=$2; shift ;; esac
    shift
done
shift
exec "$executable" "$@"
EOF
cat > "$MOCK/sh" <<'EOF'
#!/bin/sh
exec /bin/sh "$@"
EOF
cat > "$MOCK/opkg" <<'EOF'
#!/bin/sh
set -eu
case "$1" in
    print-architecture)
        case "${TEST_ENTWARE_ARCH:-mipsel-3.4_kn}" in
            kn2112) printf 'arch all 100\narch mips-3.4_kn 200\narch mips-3.4 150\n' ;;
            none) printf 'arch all 100\narch noarch 150\n' ;;
            *) printf 'arch all 1\narch %s 100\n' "${TEST_ENTWARE_ARCH:-mipsel-3.4_kn}" ;;
        esac ;;
    update) printf 'opkg update\n' >> "$R2O_TEST_PACKAGE_LOG" ;;
    install)
        shift
        printf 'opkg %s\n' "$*" >> "$R2O_TEST_PACKAGE_LOG"
        for pkg do
            case "$pkg" in kmod*) [ "${TEST_OPENWRT_OPKG:-0}" = 1 ] || exit 89 ;; esac
            touch "$R2O_TEST_INSTALLED/$pkg"
        done ;;
    *) exit 2 ;;
esac
EOF
cat > "$MOCK/xtables-mangle" <<'EOF'
#!/bin/sh
set -eu
attempts="$R2O_TEST_INSTALLED/$1.attempts"
case "${TEST_XTABLES_PROBE:-ok}" in
    ok) exit 0 ;;
    transient) [ ! -e "$attempts" ] || { printf 'attempt\n' >> "$attempts"; exit 0; } ;;
esac
printf 'attempt\n' >> "$attempts"
if [ "$TEST_XTABLES_PROBE" = missing-mangle ]; then
    echo 'cannot initialize mangle: Table does not exist' >&2
    exit 3
fi
echo 'Another app is currently holding the xtables lock. Perhaps you want to use the -w option?' >&2
exit 4
EOF
cat > "$MOCK/iptables" <<'EOF'
#!/bin/sh
set -eu
case "$*" in
    -V|'-t nat -S OUTPUT')
        [ "${TEST_NEED_IPTABLES:-0}" = 0 ] || [ -e "$R2O_TEST_INSTALLED/iptables" ] ;;
    '-t mangle -S PREROUTING')
        [ "${TEST_NEED_IPTABLES:-0}" = 0 ] || [ -e "$R2O_TEST_INSTALLED/iptables" ] || exit 88
        exec "${0%/*}/xtables-mangle" iptables ;;
    '-j NFQUEUE --queue-num 65535 --queue-bypass --help')
        [ "${TEST_NEED_IPT_QUEUE:-0}" = 0 ] || [ -e "$R2O_TEST_INSTALLED/iptables-mod-nfqueue" ] ;;
    *) exit 88 ;;
esac
EOF
cat > "$MOCK/ip6tables" <<'EOF'
#!/bin/sh
printf 'IPv6\n' >> "$R2O_TEST_PROBES"
[ "$*" != '-t nat -S OUTPUT' ] || exit 88
[ "${TEST_DISABLE_IP6TABLES:-0}" = 0 ] || exit 88
if [ "$*" = '-t mangle -S PREROUTING' ]; then
    exec "${0%/*}/xtables-mangle" ip6tables
fi
EOF
cat > "$MOCK/iptables-restore" <<'EOF'
#!/bin/sh
[ "$*" = --help ] || exit 88
[ "${TEST_NEED_IPTABLES:-0}" = 0 ] || [ -e "$R2O_TEST_INSTALLED/iptables" ]
EOF
cat > "$MOCK/dnsmasq" <<'EOF'
#!/bin/sh
[ "$*" = --version ] || exit 88
EOF
printf '#!/bin/sh\nexit 88\n' > "$MOCK/nc"
cat > "$MOCK/ipset" <<'EOF'
#!/bin/sh
set -eu
[ "$*" = --version ] || [ "$*" = 'list -n' ] || exit 88
[ "${TEST_NEED_IPSET:-0}" = 0 ] || [ -e "$R2O_TEST_INSTALLED/ipset" ]
EOF
printf '#!/bin/sh\nexit 0\n' > "$MOCK/ip"
cat > "$MOCK/dmesg" <<'EOF'
#!/bin/sh
[ "${TEST_KERNEL_FAILURE:-0}" = 1 ] || exit 1
printf '%s\n' 'unrelated kernel record' 'Out of memory: Killed process 1234 (r2o-datapath)'
EOF
chmod 0755 "$MOCK/"*

cat > "$FIXTURE/builds/r2o-datapath-linux-mipsel-openwrt-musl" <<'EOF'
#!/bin/sh
case "$1" in
    --help) printf '  --runtime-preflight\n' ;;
    --offline-self-check)
        if [ "${TEST_DATAPATH_FAIL:-0}" != 0 ]; then
            printf '%s\n' 'R2O_TEST_DATAPATH_CHILD_STDERR' >&2
            exit "$TEST_DATAPATH_FAIL"
        fi ;;
    --runtime-preflight) printf '%s %s\n' "$2" "$3" >> "$R2O_TEST_PROBES" ;;
    *) exit 2 ;;
esac
EOF
chmod 0755 "$FIXTURE/builds/r2o-datapath-linux-mipsel-openwrt-musl"

cat > "$FIXTURE/builds/r2o-manager-linux-mipsel-openwrt-musl" <<'EOF'
#!/bin/sh
set -eu
command_name=$1
shift
case "$command_name" in
    --version) exit 0 ;;
    update-install)
        printf 'update-install %s\nmirrors %s\n' "$*" "${R2O_GITHUB_MIRRORS:-}" >> "$R2O_TEST_MANAGER_LOG"
        ;;
    install-local|install-archive)
        root= bundle= release= architecture= archive= manifest= signature= key=
        while [ "$#" -gt 0 ]; do
            case "$1" in
                --root) root=$2; shift 2 ;;
                --bundle) bundle=$2; shift 2 ;;
                --release-id) release=$2; shift 2 ;;
                --architecture) architecture=$2; shift 2 ;;
                --archive) archive=$2; shift 2 ;;
                --manifest) manifest=$2; shift 2 ;;
                --signature) signature=$2; shift 2 ;;
                --public-key) key=$2; shift 2 ;;
                *) exit 2 ;;
            esac
        done
        if [ "$command_name" = install-archive ]; then
            [ ! -e "${0%/*}/r2o-datapath-linux-$architecture" ]
            openssl pkeyutl -verify -pubin -inkey "$key" -rawin -in "$manifest" -sigfile "$signature" >/dev/null
            release=$(sed -n 's/.*"release_id":"\([^"]*\)".*/\1/p' "$manifest")
        fi
        printf '%s %s\n' "$command_name" "$release" >> "$R2O_TEST_MANAGER_LOG"
        previous=$(sed -n '2p' "$root/release-slots" 2>/dev/null || true)
        mkdir -p "$root/releases/$release"
        if [ "$command_name" = install-archive ]; then
            tar -xozf "$archive" -C "$root/releases/$release"
        else
            cp -R "$bundle/." "$root/releases/$release/"
        fi
        if [ "${R2O_TEST_FAIL_DURING_INSTALL:-0}" = 1 ]; then
            mkdir -p "$root/log"
            printf '%s\n' 'R2O_TEST_DATAPATH_FAILURE_BEFORE_ROLLBACK' > "$root/log/r2o-datapath.log"
            printf '%s\n' 'R2O_TEST_SPLIT_FAILURE_BEFORE_ROLLBACK' > "$root/log/r2o-datapath4.log"
            printf '%s\n' 'hidden leftover' > "$root/.r2o-hidden-leftover"
            exit 1
        fi
        printf '%s\n' "$architecture" > "$root/releases/$release/release-architecture"
        { printf 'R2O-RELEASE-SLOTS-1\n%s\n' "$release"; [ -z "$previous" ] || printf '%s\n' "$previous"; } > "$root/release-slots.new"
        mv -f "$root/release-slots.new" "$root/release-slots"
        cp "$root/releases/$release/builds/r2o-manager-linux-$architecture" "$root/r2o-manager"
        if [ "${R2O_TEST_INSTALL_WAIT:-0}" = 1 ]; then
            printf '%s\n' "$$" > "$R2O_TEST_INSTALL_PID"
            : > "$R2O_TEST_INSTALL_READY"
            while [ ! -e "$R2O_TEST_INSTALL_RELEASE" ]; do sleep 0.1; done
        fi
        ;;
    config-init)
        root= defaults=
        while [ "$#" -gt 0 ]; do
            case "$1" in
                --root) root=$2; shift 2 ;;
                --defaults) defaults=$2; shift 2 ;;
                --donor-config) shift 2 ;;
                *) exit 2 ;;
            esac
        done
        [ -f "$root/config" ] || cp "$defaults" "$root/config"
        printf '{"state_dir":"%s/state","donor_state_dir":"%s/state"}\n' "$root" "$root"
        ;;
    rollback)
        root=$2
        current=$(sed -n '2p' "$root/release-slots")
        previous=$(sed -n '3p' "$root/release-slots")
        [ -n "$previous" ] || exit 1
        printf 'rollback %s -> %s\n' "$current" "$previous" >> "$R2O_TEST_MANAGER_LOG"
        { printf 'R2O-RELEASE-SLOTS-1\n%s\n%s\n' "$previous" "$current"; } > "$root/release-slots.new"
        mv -f "$root/release-slots.new" "$root/release-slots"
        ;;
    exec) exit 0 ;;
    *) echo "unexpected manager command: $command_name" >&2; exit 2 ;;
esac
EOF
chmod 0755 "$FIXTURE/builds/r2o-manager-linux-mipsel-openwrt-musl"
cp "$ROOT/router/install.sh" "$FIXTURE/router/install.sh"
cp "$ROOT/router/uninstall.sh" "$FIXTURE/router/uninstall.sh"
cp "$ROOT/router/integration.sh" "$FIXTURE/router/integration.sh"
cp "$ROOT/router/select-panel-ip.sh" "$FIXTURE/router/select-panel-ip.sh"
cp "$ROOT/router/r2o-policy-mark.sh" "$FIXTURE/router/r2o-policy-mark.sh"
cp "$ROOT/router/r2o-firewall-fw3-include.sh" "$FIXTURE/router/r2o-firewall-fw3-include.sh"
cat > "$FIXTURE/router/S99r2o.shim" <<'EOF'
#!/bin/sh
if [ "${R2O_TEST_PANEL_FAIL:-0}" = 1 ]; then
    case "${1:-}" in
        start)
            mkdir -p "$R2O_DIR/log"
            printf '%s\n' 'r2o-panel: Address in use' > "$R2O_DIR/log/panel.log"
            ;;
        update-health) exit 1 ;;
    esac
fi
if [ "${1:-}" = start ] && [ "${R2O_TEST_START_FAIL:-0}" = 1 ]; then
    if [ "${TEST_KERNEL_FAILURE:-0}" = 0 ]; then
        mkdir -p "$R2O_DIR/log"
        printf '%s\n' 'R2O_TEST_SERVICE_STDERR' > "$R2O_DIR/log/r2o-datapath.log"
        printf '%s\n' 'R2O_TEST_CONTROLLER_STDERR' > "$R2O_DIR/log/r2o-controller4.log"
    fi
    exit 37
fi
EOF
printf '#!/bin/sh\nexit 0\n' > "$FIXTURE/router/S99r2o"
printf '#!/bin/sh\nexit 0\n' > "$FIXTURE/router/001-r2o.sh"
printf '#!/bin/sh\nexit 0\n' > "$FIXTURE/router/r2o-ppe-deoffload.sh"
printf '#!/bin/sh\nexit 0\n' > "$FIXTURE/router/r2o-remove-legacy-rt.sh"
cat > "$FIXTURE/router/openwrt-init" <<'EOF'
#!/bin/sh
[ -z "${R2O_TEST_SERVICE_LOG:-}" ] || printf '%s\n' "$*" >> "$R2O_TEST_SERVICE_LOG"
case "$1" in
    running) [ -e "$R2O_TEST_INSTALLED/r2o-procd" ] ;;
    start) touch "$R2O_TEST_INSTALLED/r2o-procd" ;;
    detach) rm -f "$R2O_TEST_INSTALLED/r2o-procd" ;;
esac
EOF
printf 'MODE=apply\nTG_ENABLED=1\n' > "$FIXTURE/router/config.default"
printf 'R2O-STATE-1\n' > "$FIXTURE/router/update-schema"
chmod 0755 "$FIXTURE/router/"*.sh "$FIXTURE/router/S99r2o" "$FIXTURE/router/S99r2o.shim" "$FIXTURE/router/openwrt-init"

# В опубликованных старых архивах записан UID пользователя сборочной машины.
tar --owner=1001 --group=1001 --numeric-owner -czf "$FIXTURE/r2o-mipsel-openwrt-musl.tar.gz" \
    -C "$FIXTURE" builds router
ARCHIVE_SHA=$(sha256sum "$FIXTURE/r2o-mipsel-openwrt-musl.tar.gz" | awk '{print $1}')
printf '{"release_id":"r2o-bootstrap-test","version":"1","notes":"","assets":{"mipsel-openwrt-musl":{"sha256":"%s"}}}\n' \
    "$ARCHIVE_SHA" > "$FIXTURE/latest.json"
openssl pkeyutl -sign -inkey "$TEMP/test-key.pem" -rawin -in "$FIXTURE/latest.json" \
    -out "$FIXTURE/latest.json.sig" 2>/dev/null
printf '%s\n' '-----BEGIN PUBLIC KEY-----' "$PUBLIC_KEY_B64" '-----END PUBLIC KEY-----' > "$TEMP/test-public.pem"
openssl pkeyutl -verify -pubin -inkey "$TEMP/test-public.pem" -rawin \
    -in "$FIXTURE/latest.json" -sigfile "$FIXTURE/latest.json.sig" >/dev/null 2>&1 ||
    fail 'test manifest fixture does not verify with its generated key'
ARCHIVE_SIZE=$(wc -c < "$FIXTURE/r2o-mipsel-openwrt-musl.tar.gz" | tr -d ' ')
printf '{\n  "assets": [\n    {\n      "name": "r2o-mipsel-openwrt-musl.tar.gz",\n      "size": %s\n    }\n  ]\n}\n' \
    "$ARCHIVE_SIZE" > "$FIXTURE/release-api.json"

sed -e "s|^PATH=.*|PATH=$MOCK:/opt/bin:/opt/sbin:/opt/usr/bin:/opt/usr/sbin:/usr/bin:/usr/sbin:/bin:/sbin|" \
    -e "s|^SYSTEM_PATH=.*|SYSTEM_PATH=$MOCK:/usr/sbin:/usr/bin:/sbin:/bin|" \
    -e "s|PUBLIC_KEY_B64='[^']*'|PUBLIC_KEY_B64='$PUBLIC_KEY_B64'|" "$ROOT/scripts/install.sh" \
    > "$TEMP/install.sh" || fail 'scripts/install.sh is missing'
grep -Fqx "PUBLIC_KEY_B64='$PUBLIC_KEY_B64'" "$TEMP/install.sh" || fail 'test public key was not pinned in the bootstrap copy'

new_case() {
    CASE=$TEMP/$1
    mkdir -p "$CASE/tmp" "$CASE/etc" "$CASE/opt/etc/init.d" "$CASE/opt/etc/ndm/netfilter.d" \
        "$CASE/etc/init.d" "$CASE/fixtures" "$CASE/proc/net/netfilter" "$CASE/sys/module"
    printf 'DISTRIB_ID="OpenWrt"\nDISTRIB_ARCH="mipsel_24kc"\n' > "$CASE/openwrt_release"
    printf 'MemTotal: 131072 kB\nMemAvailable: 131072 kB\nMemFree: 120000 kB\nBuffers: 1000 kB\nCached: 5000 kB\nShmem: 500 kB\n' > "$CASE/meminfo"
    cp -R "$FIXTURE/." "$CASE/fixtures/"
    : > "$CASE/fetch.log"
    : > "$CASE/manager.log"
    : > "$CASE/packages.log"
    : > "$CASE/probes.log"
    mkdir "$CASE/installed"
}

ready_kernel() {
    touch "$CASE/proc/net/netfilter/nfnetlink_queue"
    mkdir "$CASE/sys/module/nft_queue" "$CASE/sys/module/nf_conntrack_netlink"
}

run_install() {
    R2O_OPENWRT_RELEASE="${TEST_OPENWRT_RELEASE:-$CASE/openwrt_release}" \
    R2O_MEMINFO_FILE="$CASE/meminfo" \
    R2O_ENTWARE_OPKG="$MOCK/opkg" \
    R2O_ENTWARE_DNSMASQ_INIT="$CASE/opt/etc/init.d/S56dnsmasq" \
    R2O_NDM_PLATFORM_DIR="${TEST_NDM_MARKER:-$CASE/no-ndm}" \
    R2O_PROC_DIR="$CASE/proc" \
    R2O_TEST_PROBES="$CASE/probes.log" \
    R2O_TEST_INSTALLED="$CASE/installed" \
    R2O_DIR="$CASE/opt/r2o" \
    R2O_INIT_DIR="$CASE/opt/etc/init.d" \
    R2O_NDM_DIR="$CASE/opt/etc/ndm/netfilter.d" \
    R2O_OPENWRT_INIT_DIR="$CASE/etc/init.d" \
    R2O_RUNTIME_DIR="$CASE/tmp/r2o" \
    R2O_TEST_FIXTURES="$CASE/fixtures" \
    R2O_TEST_FETCH_LOG="$CASE/fetch.log" \
    R2O_TEST_MANAGER_LOG="$CASE/manager.log" \
    R2O_TEST_PACKAGE_LOG="$CASE/packages.log" \
    R2O_TEST_MODULE_LOG="$CASE/modules.log" \
    R2O_TEST_SERVICE_LOG="$CASE/services.log" \
    R2O_NFQUEUE_STATUS_FILE="$CASE/proc/net/netfilter/nfnetlink_queue" \
    R2O_SYS_MODULE_DIR="$CASE/sys/module" \
    R2O_TEST_FREE_KB="${TEST_FREE_KB:-200000}" \
    TMPDIR="$CASE/tmp" PATH="$MOCK:$PATH" \
        sh "$TEMP/install.sh"
}

new_case damaged-signature
# Детерминированно портим подпись: 64 нулевых байта вместо валидной
# Ed25519. Замена одного байта на 'x' иногда не меняла файл (если первый
# байт подписи уже был 0x78), и CI падал с «damaged signature was accepted».
dd if=/dev/zero of="$CASE/fixtures/latest.json.sig" bs=64 count=1 2>/dev/null
[ "$(wc -c < "$CASE/fixtures/latest.json.sig" | tr -d ' ')" = 64 ] ||
    fail 'damaged signature fixture is not 64 bytes'
cmp -s "$CASE/fixtures/latest.json.sig" "$FIXTURE/latest.json.sig" &&
    fail 'signature fixture was not actually damaged'
if run_install > "$CASE/out" 2>&1; then fail 'damaged Ed25519 signature was accepted'; fi
grep -q 'подпись' "$CASE/out" || fail 'bad signature was not rejected at signature verification'
grep -q 'r2o-mipsel-openwrt-musl.tar.gz' "$CASE/fetch.log" && fail 'archive downloaded before signature verification'
[ ! -e "$CASE/opt/r2o" ] || fail 'bad signature created the installation root'

new_case dns-briefly-unavailable
R2O_TEST_DNS=once run_install > "$CASE/out" 2>&1 ||
    { cat "$CASE/out" >&2; fail 'manifest lookup was not retried after curl 6'; }
[ -e "$CASE/fixtures/dns-failed" ] && [ -s "$CASE/manager.log" ] ||
    fail 'transient DNS failure did not reach the manager'

new_case dns-unavailable
if R2O_TEST_DNS=always run_install > "$CASE/out" 2>&1; then fail 'manifest was installed without DNS'; fi
grep -Fq 'сбой DNS роутера' "$CASE/out" || fail 'missing DNS diagnostics'
grep -Fq 'не удалось загрузить манифест и подпись' "$CASE/out" || fail 'missing manifest download diagnostics'
[ ! -e "$CASE/opt/r2o" ] || fail 'DNS failure created the installation root'

new_case damaged-archive
printf x | dd of="$CASE/fixtures/r2o-mipsel-openwrt-musl.tar.gz" bs=1 seek=0 conv=notrunc 2>/dev/null
cmp -s "$CASE/fixtures/r2o-mipsel-openwrt-musl.tar.gz" "$FIXTURE/r2o-mipsel-openwrt-musl.tar.gz" &&
    fail 'archive fixture was not actually damaged'
if run_install > "$CASE/out" 2>&1; then fail 'archive with a hash mismatch was accepted'; fi
grep -q 'SHA-256' "$CASE/out" || { cat "$CASE/out" >&2; cat "$CASE/fetch.log" >&2; fail 'archive hash mismatch was not rejected'; }
[ ! -s "$CASE/manager.log" ] || fail 'archive code ran before its SHA-256 was verified'
[ ! -e "$CASE/opt/r2o" ] || fail 'bad archive created the installation root'

new_case api-without-size
# GitHub API вернул ответ без размера актива (кэш/прокси). Размер должен быть
# взят из Content-Length загрузки на github.com.
printf '{"message":"API rate limit exceeded"}\n' > "$CASE/fixtures/release-api.json"
run_install > "$CASE/out" 2>&1 || { cat "$CASE/out" >&2; fail 'install failed when the GitHub API had no asset size'; }
grep -q 'по заголовкам загрузки' "$CASE/out" || fail 'HEAD size fallback was not reported'
[ -s "$CASE/manager.log" ] || fail 'manager was not activated after the HEAD size fallback'

new_case api-unreachable
# API недоступен целиком; выпуск и его подпись на github.com доступны.
R2O_TEST_FAIL_API=1 run_install > "$CASE/out" 2>&1 ||
    { cat "$CASE/out" >&2; fail 'install failed when the GitHub API was unreachable'; }
grep -q 'по заголовкам загрузки' "$CASE/out" || fail 'unreachable API did not use the HEAD size fallback'
[ -s "$CASE/manager.log" ] || fail 'manager was not activated after the unreachable API fallback'

new_case verified-configured-mirror
printf '{"release_id":"r2o-bootstrap-test","version":"1","notes":"","assets":{"mipsel-openwrt-musl":{"sha256":"%s","bytes":%s}}}\n' \
    "$ARCHIVE_SHA" "$ARCHIVE_SIZE" > "$CASE/fixtures/latest.json"
openssl pkeyutl -sign -inkey "$TEMP/test-key.pem" -rawin -in "$CASE/fixtures/latest.json" \
    -out "$CASE/fixtures/latest.json.sig"
R2O_TEST_MIRROR_ONLY=1 R2O_GITHUB_MIRRORS='https://partial.test/ https://bad-signature.test/ https://bad-archive.test/ https://mirror.test/get?url={encoded_url}' \
    run_install > "$CASE/out" 2>&1 ||
    { cat "$CASE/out" >&2; fail 'clean install did not switch to the verified mirror'; }
grep -q '^https://mirror.test/get?url=https%3A%2F%2Fgithub.com.*latest.json.sig' "$CASE/fetch.log" ||
    fail 'the valid signature was not loaded through the encoded mirror'
grep -q '^https://mirror.test/get?url=https%3A%2F%2Fgithub.com.*r2o-mipsel-openwrt-musl.tar.gz' "$CASE/fetch.log" ||
    fail 'the valid archive was not loaded through the encoded mirror'
[ -s "$CASE/manager.log" ] || fail 'the verified release did not run'

new_case api-and-head-unavailable
# API и заголовки недоступны (wget без -S, прокси): архив скачивается с
# верхним лимитом, измеряется фактический размер и установка продолжается.
R2O_TEST_FAIL_API=1 R2O_TEST_FAIL_HEAD=1 run_install > "$CASE/out" 2>&1 ||
    { cat "$CASE/out" >&2; fail 'install failed when neither API nor HEAD reported the size'; }
grep -q 'проверяю фактический размер' "$CASE/out" || fail 'bounded download fallback was not reported'
[ -s "$CASE/manager.log" ] || fail 'manager was not activated after the bounded download fallback'

new_case unsupported-abi
sed 's/mipsel_24kc/mips_4kc/' "$CASE/openwrt_release" > "$CASE/openwrt_release.new"
mv "$CASE/openwrt_release.new" "$CASE/openwrt_release"
if run_install > "$CASE/out" 2>&1; then fail 'unsupported MIPS-I big-endian ABI was accepted'; fi
grep -q 'неподдерживаем' "$CASE/out" || { cat "$CASE/out" >&2; fail 'unsupported ABI failure was not explained'; }
[ ! -s "$CASE/fetch.log" ] || fail 'release network was touched for an unsupported ABI'

new_case unsupported-openwrt-mips1
sed 's/mipsel_24kc/mipsel_4kc/' "$CASE/openwrt_release" > "$CASE/openwrt_release.new"
mv "$CASE/openwrt_release.new" "$CASE/openwrt_release"
if run_install > "$CASE/out" 2>&1; then fail 'MIPS-I OpenWrt architecture was mapped to an incompatible MIPS32r2 ABI'; fi
grep -q 'неподдерживаем' "$CASE/out" || fail 'unsupported MIPS-I ABI failure was not explained'
[ ! -s "$CASE/fetch.log" ] || fail 'release network was touched for an unsupported MIPS-I ABI'

new_case missing-nfqueue-modules
run_install > "$CASE/out" 2>&1 || { cat "$CASE/out" >&2; fail 'NFQUEUE dependency install fixture failed'; }
grep -q 'kmod-nft-queue' "$CASE/packages.log" || fail 'nft NFQUEUE package was not installed'
grep -q 'kmod-nfnetlink-queue' "$CASE/packages.log" || fail 'NFQUEUE core package was not installed'
grep -qx nfnetlink_queue "$CASE/modules.log" || fail 'nfnetlink_queue module was not loaded'
grep -qx nft_queue "$CASE/modules.log" || fail 'nft_queue module was not loaded'
[ -f "$CASE/proc/net/netfilter/nfnetlink_queue" ] || fail 'NFQUEUE status did not appear after module load'

for outcome in success failure; do
    new_case "temporary-apk-$outcome"
    if [ "$outcome" = success ]; then
        TEST_MISSING_BOOTSTRAP=1 run_install > "$CASE/out" 2>&1 ||
            { cat "$CASE/out" >&2; fail 'bootstrap with temporary APK dependencies failed'; }
    else
        dd if=/dev/zero of="$CASE/fixtures/latest.json.sig" bs=64 count=1 2>/dev/null
        if TEST_MISSING_BOOTSTRAP=1 run_install > "$CASE/out" 2>&1; then fail 'damaged signature was accepted'; fi
    fi
    helper=$(awk '$1 == "--virtual" && $3 == "openssl-util" && $4 == "curl" { print $2 }' "$CASE/packages.log")
    case "$helper" in .r2o-bootstrap-*) ;; *) fail 'bootstrap dependencies are not temporary' ;; esac
    grep -Fqx "del $helper" "$CASE/packages.log" || fail 'temporary APK group was left installed'
    if [ "$outcome" = success ]; then
        grep -Eq '^kmod-nfnetlink-queue ' "$CASE/packages.log" || fail 'runtime modules are not separate'
    else
        ! grep -q 'kmod-' "$CASE/packages.log" || fail 'runtime dependencies installed before signature verification'
    fi
done

new_case unsupported-keenetic-softfloat
if TEST_ENTWARE_ARCH=armv7sf-k3.2 TEST_OPENWRT_RELEASE="$CASE/no-openwrt-release" run_install > "$CASE/out" 2>&1; then
    fail 'Keenetic soft-float ABI was mapped to hard-float R2O'
fi
grep -q 'неподдерживаем' "$CASE/out" || fail 'incompatible Keenetic ABI failure was not explained'
[ ! -s "$CASE/fetch.log" ] || fail 'release network was touched for incompatible Keenetic ABI'

prepare_entware_fixture() {
    for component in manager datapath; do
        mv "$CASE/fixtures/builds/r2o-$component-linux-mipsel-openwrt-musl" "$CASE/fixtures/builds/r2o-$component-linux-${1:-mipsel}"
    done
    sign_fixture "${1:-mipsel}"
}

sign_fixture() {
    signed="$CASE/fixtures/r2o-$1.tar.gz"
    tar -czf "$signed" -C "$CASE/fixtures" builds router
    signed_sha=$(sha256sum "$signed" | awk '{print $1}')
    printf '{"release_id":"r2o-bootstrap-test","version":"1","notes":"","assets":{"%s":{"sha256":"%s"}}}\n' \
        "$1" "$signed_sha" > "$CASE/fixtures/latest.json"
    openssl pkeyutl -sign -inkey "$TEMP/test-key.pem" -rawin -in "$CASE/fixtures/latest.json" -out "$CASE/fixtures/latest.json.sig"
}

run_entware() {
    R2O_LOCAL_MANIFEST="$CASE/fixtures/latest.json" \
    R2O_LOCAL_ARCHIVE="$CASE/fixtures/r2o-${1:-mipsel}.tar.gz" \
        run_install
}

new_case keenetic-kn2012-package-reserve
# KN-2012: архив (~12 МиБ) и полный выпуск (~25 МиБ) в tmpfs оставят
# больше 8 МиБ для установки, но меньше 16 МиБ для opkg. Flash вмещает
# выпуск с резервом, но не архив вместе с распакованным выпуском.
printf 'cpu model : MIPS 1004Kc V2.15\n' > "$CASE/proc/cpuinfo"
printf 'MemAvailable: 51076 kB\n' > "$CASE/meminfo"
dd if=/dev/urandom of="$CASE/fixtures/builds/compressed" bs=1024 count=12000 2>/dev/null
dd if=/dev/zero of="$CASE/fixtures/builds/expanded" bs=1024 count=8800 2>/dev/null
dd if=/dev/zero of="$CASE/fixtures/router/preflight-padding" bs=1024 count=4300 2>/dev/null
prepare_entware_fixture mips-openwrt-musl
signed_bytes=$(wc -c < "$signed" | tr -d ' ')
signed_expanded=$(tar -tvzf "$signed" | awk '/^-/ { sum += $3 } END { print sum }')
printf '{"release_id":"r2o-bootstrap-test","version":"1","notes":"","assets":{"mips-openwrt-musl":{"sha256":"%s","bytes":%s,"expanded":%s}}}\n' \
    "$signed_sha" "$signed_bytes" "$signed_expanded" > "$CASE/fixtures/latest.json"
openssl pkeyutl -sign -inkey "$TEMP/test-key.pem" -rawin -in "$CASE/fixtures/latest.json" \
    -out "$CASE/fixtures/latest.json.sig"
# При каждом чтении MemAvailable вычитаем фактическое заполнение tmpfs.
cat > "$MOCK/awk" <<'EOF_AWK'
#!/bin/sh
set -eu
if [ "${2:-}" = "$R2O_MEMINFO_FILE" ]; then
    used=$(du -sk "$TMPDIR" | cut -f1)
    printf 'MemAvailable: %s kB\n' "$((51076 - used))" > "$R2O_MEMINFO_FILE"
fi
exec /usr/bin/awk "$@"
EOF_AWK
chmod 0755 "$MOCK/awk"
TEST_TMPFS=1 TEST_TMP_FREE_KB=65536 TEST_FREE_KB=30144 TEST_ENTWARE_ARCH=mips-3.4_kn \
    TEST_NDM_MARKER="$CASE/opt/etc/ndm" TEST_ENTWARE_KERNEL=1 TEST_NEED_IPTABLES=1 \
    run_install > "$CASE/out" 2>&1 ||
    { cat "$CASE/out" >&2; fail 'KN-2012 ran out of RAM before installing Entware dependencies'; }
rm "$MOCK/awk"
grep -q '^opkg .*iptables' "$CASE/packages.log" || fail 'KN-2012 skipped required dependencies'
grep -qx 'install-archive r2o-bootstrap-test' "$CASE/manager.log" || fail 'KN-2012 unpacked a second copy'
[ -f "$CASE/opt/r2o/releases/r2o-bootstrap-test/builds/expanded" ] || fail 'KN-2012 release incomplete'
[ -z "$(find "$CASE/tmp" "$CASE/opt" -name '*r2o-install.*' -print)" ] || fail 'KN-2012 staging leaked'

for profile in kn2112 mips-3.4 none; do
    new_case "keenetic-be-$profile"
    prepare_entware_fixture mips-openwrt-musl
    expected=$profile
    case "$profile" in
        kn2112)
            expected=mips-3.4_kn
            printf 'cpu model : MIPS 1004Kc V2.15\n' > "$CASE/proc/cpuinfo" ;;
        *)
            printf 'isa : mips1 mips2 mips32r1 mips32r2\n' > "$CASE/proc/cpuinfo"
            if [ "$profile" = none ]; then
                expected=mips
                mkdir "$CASE/proc/self"
                printf '\177ELF\001\002' > "$CASE/proc/self/exe"
            fi ;;
    esac
    TEST_ENTWARE_ARCH=$profile TEST_MACHINE=mips TEST_NDM_MARKER="$CASE/opt/etc/ndm" TEST_ENTWARE_KERNEL=1 \
        run_entware mips-openwrt-musl > "$CASE/out" 2>&1 ||
        { cat "$CASE/out" >&2; fail 'Keenetic BE signed installation failed'; }
    grep -Fq "платформа: keenetic; ABI: $expected -> mips-openwrt-musl" "$CASE/out"
    grep -Fq 'экспериментальная' "$CASE/out"
    [ -f "$CASE/opt/etc/ndm/netfilter.d/001-r2o.sh" ] && [ -f "$CASE/opt/etc/init.d/S99r2o" ]
    [ ! -e "$CASE/etc/init.d/r2o" ] && ! grep -q kmod "$CASE/packages.log" || fail 'OpenWrt integration on Entware'
    marker=$CASE/opt/r2o/releases/r2o-bootstrap-test/release-architecture
    grep -Fxq mips-openwrt-musl "$marker"
    TEST_ENTWARE_ARCH=$profile TEST_MACHINE=mips TEST_NDM_MARKER="$CASE/opt/etc/ndm" TEST_ENTWARE_KERNEL=1 \
        run_install >> "$CASE/out" 2>&1 || { cat "$CASE/out" >&2; fail 'Keenetic BE update failed'; }
    grep -q '^update-install ' "$CASE/manager.log" || fail 'update did not use installed manager'
    printf 'mipsel\n' > "$marker"
    : > "$CASE/manager.log"
    if TEST_ENTWARE_ARCH=$profile TEST_MACHINE=mips TEST_NDM_MARKER="$CASE/opt/etc/ndm" TEST_ENTWARE_KERNEL=1 \
        run_install > "$CASE/out" 2>&1; then fail 'wrong active ABI accepted'; fi
    grep -q 'не соответствует ABI' "$CASE/out"
    [ ! -s "$CASE/manager.log" ] || fail 'wrong manager invoked'
done

for profile in mips64 mips-4kc mips-3.4_kn none; do
    new_case "incompatible-$profile"
    mkdir "$CASE/proc/self"
    printf '\177ELF\001\001' > "$CASE/proc/self/exe"
    printf 'isa : mips1 mips2 mips32r1 mips32r2\n' > "$CASE/proc/cpuinfo"
    if [ "$profile" = mips-3.4_kn ]; then printf 'isa : mips1 mips2 mips32r1\n' > "$CASE/proc/cpuinfo"; fi
    if TEST_ENTWARE_ARCH=$profile TEST_MACHINE=mips TEST_OPENWRT_RELEASE="$CASE/no-release" \
        run_install > "$CASE/out" 2>&1; then fail "incompatible MIPS accepted: $profile"; fi
    grep -Eq 'неподдерживаемая|требуется MIPS32r2' "$CASE/out"
    [ ! -s "$CASE/fetch.log" ] && [ ! -s "$CASE/packages.log" ] || fail 'incompatible MIPS touched packages or downloads'
done

new_case clean-openwrt-opkg
mv "$MOCK/apk" "$TEMP/apk"
TEST_OPENWRT_OPKG=1 run_install > "$CASE/out" 2>&1 ||
    { cat "$CASE/out" >&2; fail 'clean OpenWrt failed with native opkg'; }
mv "$TEMP/apk" "$MOCK/apk"
grep -q '^opkg .*kmod-nfnetlink-queue' "$CASE/packages.log" || fail 'OpenWrt opkg did not install kernel dependencies'
grep -Fxq 'apply 1' "$CASE/probes.log" || fail 'datapath did not check IPv6-enabled configuration'
[ -e "$CASE/installed/r2o-procd" ] || fail 'OpenWrt installation left recovery inactive until reboot'

new_case openwrt-group-writable-integration
chmod 0775 "$CASE/etc" "$CASE/etc/init.d" "$CASE/opt/etc/init.d" "$CASE/opt/etc/ndm/netfilter.d"
ready_kernel
run_install > "$CASE/out" 2>&1 ||
    { cat "$CASE/out" >&2; fail 'OpenWrt installation rejected group-writable service directories'; }
for directory in "$CASE/etc/init.d" "$CASE/opt/etc/init.d" "$CASE/opt/etc/ndm/netfilter.d"; do
    [ "$(stat -c %a "$directory")" = 755 ] ||
        fail "OpenWrt left integration directory group-writable: $directory"
done
[ -x "$CASE/etc/init.d/r2o" ] || fail 'OpenWrt service was not installed after directory repair'
[ -x "$CASE/opt/etc/init.d/S99r2o" ] || fail 'startup shim was not installed after directory repair'

new_case openwrt-missing-iptables-nfqueue-extension
printf '%s\n' 'FW_BACKEND=iptables' >> "$CASE/fixtures/router/config.default"
sign_fixture mipsel-openwrt-musl
TEST_NEED_IPT_QUEUE=1 R2O_LOCAL_MANIFEST="$CASE/fixtures/latest.json" \
    R2O_LOCAL_ARCHIVE="$CASE/fixtures/r2o-mipsel-openwrt-musl.tar.gz" run_install > "$CASE/out" 2>&1 ||
    { cat "$CASE/out" >&2; fail 'OpenWrt could not install its NFQUEUE extension'; }
grep -q '^iptables-mod-nfqueue$' "$CASE/packages.log" || fail 'OpenWrt did not repair its iptables NFQUEUE extension'

new_case clean-keenetic
prepare_entware_fixture
chmod 0775 "$CASE/opt/etc/ndm/netfilter.d"
TEST_OPENWRT_RELEASE="$CASE/no-openwrt-release" TEST_ENTWARE_KERNEL=1 run_entware > "$CASE/out" 2>&1 ||
    { cat "$CASE/out" >&2; fail 'clean Keenetic installation did not start'; }
[ -f "$CASE/opt/etc/ndm/netfilter.d/001-r2o.sh" ] || fail 'Keenetic did not install the NDM hook'
[ "$(stat -c %a "$CASE/opt/etc/ndm/netfilter.d")" = 755 ] || fail 'Keenetic left the NDM hook directory group-writable'
[ ! -e "$CASE/etc/init.d/r2o" ] || fail 'Keenetic installed an OpenWrt init script'
grep -Fxq 'apply 1' "$CASE/probes.log" || fail 'Keenetic failed to check IPv6 without optional NAT6'

! grep -q dnsmasq "$CASE/packages.log" || fail 'чистый Keenetic установил dnsmasq для удалённой подсистемы'

if [ "$(id -u)" = 0 ]; then
    new_case keenetic-ndm-owner-1001
    prepare_entware_fixture
    printf '# local hook\n' > "$CASE/opt/etc/ndm/netfilter.d/090-local.sh"
    chown 1001:1001 "$CASE/opt/etc/ndm/netfilter.d" "$CASE/opt/etc/ndm/netfilter.d/090-local.sh"
    chmod 0755 "$CASE/opt/etc/ndm/netfilter.d"
    TEST_OPENWRT_RELEASE="$CASE/no-openwrt-release" TEST_ENTWARE_KERNEL=1 run_entware > "$CASE/out" 2>&1 ||
        { cat "$CASE/out" >&2; fail 'Keenetic did not repair the reported UID 1001 directory'; }
    [ "$(stat -c '%u:%g %a' "$CASE/opt/etc/ndm/netfilter.d")" = '0:0 755' ] || fail 'NDM directory owner or mode was not repaired'
    [ -x "$CASE/opt/etc/ndm/netfilter.d/001-r2o.sh" ] || fail 'Keenetic did not install its hook after repair'
    [ "$(stat -c '%u:%g' "$CASE/opt/etc/ndm/netfilter.d/090-local.sh")" = '1001:1001' ] || fail 'installer changed ownership of a foreign hook'
    grep -qx '# local hook' "$CASE/opt/etc/ndm/netfilter.d/090-local.sh" || fail 'installer changed a foreign hook'
fi

new_case keenetic-untrusted-ndm-parent
prepare_entware_fixture
chmod 0775 "$CASE/opt/etc/ndm" "$CASE/opt/etc/ndm/netfilter.d"
if TEST_OPENWRT_RELEASE="$CASE/no-openwrt-release" TEST_ENTWARE_KERNEL=1 run_entware > "$CASE/out" 2>&1; then
    fail 'Keenetic accepted an NDM directory under a writable parent'
fi
grep -q 'небезопасный каталог хуков NDM' "$CASE/out" || { cat "$CASE/out" >&2; fail 'NDM directory failure not diagnosed'; }
[ "$(stat -c %a "$CASE/opt/etc/ndm/netfilter.d")" = 775 ] || fail 'installer changed an untrusted NDM directory'
[ ! -e "$CASE/opt/etc/ndm/netfilter.d/001-r2o.sh" ] || fail 'installer wrote an NDM hook under a writable parent'

new_case keenetic-transient-xtables-lock
prepare_entware_fixture
TEST_OPENWRT_RELEASE="$CASE/no-openwrt-release" TEST_ENTWARE_KERNEL=1 TEST_XTABLES_PROBE=transient \
    run_entware > "$CASE/out" 2>&1 ||
    { cat "$CASE/out" >&2; fail 'transient xtables lock aborted Keenetic installation'; }
for family_tool in iptables ip6tables; do
    [ "$(wc -l < "$CASE/installed/$family_tool.attempts")" -eq 2 ] ||
        fail "$family_tool did not retry the mangle check"
done
grep -Fxq 'apply 1' "$CASE/probes.log" || fail 'Keenetic skipped activation after lock release'

new_case keenetic-persistent-xtables-lock
prepare_entware_fixture
if TEST_OPENWRT_RELEASE="$CASE/no-openwrt-release" TEST_ENTWARE_KERNEL=1 TEST_XTABLES_PROBE=persistent \
    run_entware > "$CASE/out" 2>&1; then
    fail 'a persistent xtables lock allowed activation'
fi
grep -q 'xtables lock занят' "$CASE/out" || fail 'a persistent lock was not diagnosed'
! grep -q 'force-reinstall' "$CASE/out" || fail 'installer suggested reinstalling a locked iptables'
[ "$(wc -l < "$CASE/installed/iptables.attempts")" -eq 11 ] || fail 'unexpected lock retry count'
[ ! -s "$CASE/manager.log" ] || fail 'Keenetic activated while the lock was held'

new_case keenetic-missing-mangle-table
prepare_entware_fixture
if TEST_OPENWRT_RELEASE="$CASE/no-openwrt-release" TEST_ENTWARE_KERNEL=1 TEST_XTABLES_PROBE=missing-mangle \
    run_entware > "$CASE/out" 2>&1; then
    fail 'Keenetic without mangle was activated'
fi
grep -q 'Table does not exist' "$CASE/out" || fail 'real mangle error was hidden'
grep -q 'force-reinstall iptables' "$CASE/out" || fail 'mangle error lost its installation diagnosis'
[ "$(wc -l < "$CASE/installed/iptables.attempts")" -eq 1 ] || fail 'mangle error was retried'

new_case keenetic-existing-dnsmasq-init
printf '#!/bin/sh\nENABLED=yes\n# Настройки владельца\n' > "$CASE/opt/etc/init.d/S56dnsmasq"
cp "$CASE/opt/etc/init.d/S56dnsmasq" "$CASE/dnsmasq-init.before"
touch "$CASE/installed/dnsmasq-full"
prepare_entware_fixture
TEST_OPENWRT_RELEASE="$CASE/no-openwrt-release" TEST_ENTWARE_KERNEL=1 \
    run_entware > "$CASE/out" 2>&1 ||
    { cat "$CASE/out" >&2; fail 'Keenetic с ранее установленным dnsmasq не запустился'; }
cmp -s "$CASE/dnsmasq-init.before" "$CASE/opt/etc/init.d/S56dnsmasq" ||
    fail 'установщик изменил пользовательский dnsmasq'
[ -f "$CASE/installed/dnsmasq-full" ] || fail 'установщик удалил пользовательский dnsmasq-full'
! grep -q dnsmasq "$CASE/packages.log" || fail 'установщик вызвал opkg для существующего dnsmasq'

new_case clean-keenetic-ported-with-ipv4-only
mkdir "$CASE/ndm"
printf '%s\n' "  IPV6_ENABLED='0' # Только IPv4" >> "$CASE/fixtures/router/config.default"
prepare_entware_fixture
TEST_NDM_MARKER="$CASE/ndm" TEST_ENTWARE_KERNEL=1 TEST_NEED_IPTABLES=1 TEST_NEED_IPSET=1 \
    TEST_DISABLE_IP6TABLES=1 run_entware > "$CASE/out" 2>&1 ||
    { cat "$CASE/out" >&2; fail 'clean Keenetic Ported install did not repair partial dependencies'; }
grep -q 'платформа: keenetic; ABI: mipsel-3.4_kn -> mipsel' "$CASE/out" || fail 'Keenetic Ported used OpenWrt platform'
grep -q '^opkg .*ipset' "$CASE/packages.log" || fail 'Entware did not install ipset'
grep -q '^opkg .*iptables' "$CASE/packages.log" || fail 'Entware did not install iptables'
! grep -q 'kmod' "$CASE/packages.log" || fail 'Entware tried to install kernel modules'
grep -Fxq 'apply 0' "$CASE/probes.log" || fail 'datapath did not check IPv4-only'
! grep -q IPv6 "$CASE/probes.log" || fail 'IPv4-only configuration touched ip6tables'
[ ! -e "$CASE/etc/init.d/r2o" ] || fail 'Keenetic Ported installed an OpenWrt init script'

new_case keenetic-without-nfqueue
prepare_entware_fixture
if TEST_OPENWRT_RELEASE="$CASE/no-openwrt-release" TEST_NO_NFQUEUE=1 run_entware > "$CASE/out" 2>&1; then
    fail 'Keenetic without NFQUEUE was activated'
fi
grep -q 'NFQUEUE недоступен.*modprobe nfnetlink_queue' "$CASE/out" || fail 'missing NFQUEUE did not show the firmware command'
[ ! -s "$CASE/manager.log" ] || fail 'missing NFQUEUE was checked after activation'
! grep -q 'kmod' "$CASE/packages.log" || fail 'Entware tried to repair firmware with kernel packages'

new_case insufficient-memory
sed -i 's/^MemAvailable:.*/MemAvailable: 7000 kB/' "$CASE/meminfo"
if run_install > "$CASE/out" 2>&1; then fail 'low-memory installation continued'; fi
grep -q 'освободите память' "$CASE/out" || fail 'missing memory diagnostics'
[ ! -s "$CASE/packages.log" ] && [ ! -s "$CASE/fetch.log" ] || fail 'packages were touched before the memory check'

new_case insufficient-opkg-memory
prepare_entware_fixture
printf 'MemAvailable: 16383 kB\n' > "$CASE/meminfo"
if TEST_NDM_MARKER="$CASE/opt/etc/ndm" TEST_ENTWARE_KERNEL=1 TEST_NEED_IPTABLES=1 \
    run_entware > "$CASE/out" 2>&1; then
    fail 'opkg started below the reserved memory threshold'
fi
grep -Fq '16384 КиБ свободной RAM, доступно 16383 КиБ' "$CASE/out" || fail 'missing opkg RAM diagnostics'
[ ! -s "$CASE/packages.log" ] && [ ! -s "$CASE/manager.log" ] || fail 'low memory touched packages or activated the release'

new_case datapath-failed-to-start
if TEST_DATAPATH_FAIL=7 run_install > "$CASE/out" 2>&1; then fail 'broken datapath was activated'; fi
grep -q 'datapath не запустился через start-stop-daemon.*код 7' "$CASE/out" || fail 'launcher failure status was not shown'
grep -qx 'R2O_TEST_DATAPATH_CHILD_STDERR' "$CASE/out" || fail 'datapath stderr was not printed'
[ ! -s "$CASE/manager.log" ] || fail 'broken datapath was checked after activation'
[ -z "$(ls -A "$CASE/tmp")" ] || fail 'broken datapath left temporary logs on the router'

new_case insufficient-flash
TEST_FREE_KB=100 run_install > "$CASE/out" 2>&1 && fail 'install continued with insufficient flash'
grep -q 'места' "$CASE/out" || fail 'low flash failure was not explained'
grep -q 'r2o-mipsel-openwrt-musl.tar.gz' "$CASE/fetch.log" && fail 'large archive downloaded without flash preflight'
[ ! -e "$CASE/opt/r2o" ] || fail 'low flash created the installation root'

new_case tmpfs-without-stat
TEST_TMPFS=1 TEST_FREE_KB=30000 run_install > "$CASE/out" 2>&1 ||
    { cat "$CASE/out" >&2; fail 'tmpfs was not used with limited flash'; }
archive_output=$(awk -F '\t' '/r2o-mipsel-openwrt-musl.tar.gz/ { print $2 }' "$CASE/fetch.log")
case "$archive_output" in "$CASE/tmp"/*) ;; *) fail 'archive was staged outside tmpfs' ;; esac

new_case tmpfs-from-mountinfo
mkdir -p "$CASE/proc/self"
printf '21 20 0:19 / %s rw - tmpfs tmpfs rw\n' "$CASE/tmp" > "$CASE/proc/self/mountinfo"
TEST_FREE_KB=30000 run_install > "$CASE/out" 2>&1 ||
    { cat "$CASE/out" >&2; fail 'mountinfo did not identify tmpfs'; }
archive_output=$(awk -F '\t' '/r2o-mipsel-openwrt-musl.tar.gz/ { print $2 }' "$CASE/fetch.log")
case "$archive_output" in "$CASE/tmp"/*) ;; *) fail 'mountinfo staging did not use tmpfs' ;; esac

new_case low-ram-disk-staging
sed -e '/^MemAvailable:/d' \
    -e 's/MemFree: 120000 kB/MemFree: 8192 kB/' \
    -e 's/Buffers: 1000 kB/Buffers: 0 kB/' \
    -e 's/Cached: 5000 kB/Cached: 0 kB/' \
    -e 's/Shmem: 500 kB/Shmem: 0 kB/' "$CASE/meminfo" > "$CASE/meminfo.new"
mv "$CASE/meminfo.new" "$CASE/meminfo"
ready_kernel
TEST_TMPFS=1 TEST_FREE_KB=200000 run_install > "$CASE/out" 2>&1 ||
    { cat "$CASE/out" >&2; fail 'low-RAM flash staging did not install'; }
archive_output=$(awk -F '\t' '/r2o-mipsel-openwrt-musl.tar.gz/ { print $2 }' "$CASE/fetch.log")
case "$archive_output" in "$CASE/tmp"/*) fail 'compressed archive was staged in tmpfs without enough available RAM' ;; esac

new_case low-space-single-unpack
sed 's/^MemAvailable:.*/MemAvailable: 30000 kB/' "$CASE/meminfo" > "$CASE/meminfo.new"
mv "$CASE/meminfo.new" "$CASE/meminfo"
TEST_FREE_KB=40912 run_install > "$CASE/out" 2>&1 ||
    { cat "$CASE/out" >&2; fail 'single-unpack install failed within limited RAM and flash'; }
grep -qx 'install-archive r2o-bootstrap-test' "$CASE/manager.log" || fail 'low-space install copied the unpacked bundle'
grep -Fq 'на flash будет только одна распакованная копия выпуска' "$CASE/out" ||
    fail 'single-unpack mode was not reported'

new_case signed-applets-limited-flash
# The signed length includes applets. The manager only stages the controller
# and datapath once. The test drives the shell preflight with a mock manager.
cp "$ROOT/router/controller-applets" "$CASE/fixtures/router/controller-applets"
for component in controller panel telegram; do
    binary=$CASE/fixtures/builds/r2o-$component-linux-mipsel-openwrt-musl
    dd if=/dev/zero of="$binary" bs=1048576 count=2 2>/dev/null
    chmod 0755 "$binary"
done
signed=$CASE/fixtures/r2o-mipsel-openwrt-musl.tar.gz
tar --sort=name --owner=0 --group=0 --numeric-owner -czf "$signed" -C "$CASE/fixtures" router builds
signed_sha=$(sha256sum "$signed" | awk '{print $1}')
signed_bytes=$(wc -c < "$signed" | tr -d ' ')
signed_expanded=$(tar -tvzf "$signed" | awk '/^-/ { sum += $3 } END { print sum }')
printf '{"release_id":"r2o-bootstrap-test","version":"1","notes":"","assets":{"mipsel-openwrt-musl":{"sha256":"%s","bytes":%s,"expanded":%s}}}\n' \
    "$signed_sha" "$signed_bytes" "$signed_expanded" > "$CASE/fixtures/latest.json"
openssl pkeyutl -sign -inkey "$TEMP/test-key.pem" -rawin -in "$CASE/fixtures/latest.json" \
    -out "$CASE/fixtures/latest.json.sig"
ready_kernel
if TEST_TMPFS=1 TEST_TMP_FREE_KB=32768 TEST_FREE_KB=3072 run_install > "$CASE/out" 2>&1; then
    fail 'preflight ignored the actual controller size'
fi
[ ! -s "$CASE/manager.log" ] || fail 'unfit controller reached activation'
TEST_TMPFS=1 TEST_TMP_FREE_KB=32768 TEST_FREE_KB=5120 run_install > "$CASE/out" 2>&1 ||
    { cat "$CASE/out" >&2; fail 'preflight charged controller applets as separate copies'; }
grep -q 'с учётом жёстких ссылок' "$CASE/out" || fail 'missing hard-link budget'
grep -qx 'install-archive r2o-bootstrap-test' "$CASE/manager.log" || fail 'applets require direct extraction'

new_case signed-large-bundle-reinstall
# Размер подписанного выпуска превышает 24 МиБ. Архив и пробные файлы
# одновременно не помещаются в tmpfs с сохранением резерва в 8 МиБ.
dd if=/dev/urandom of="$CASE/fixtures/builds/padding" bs=1048576 count=3 2>/dev/null
dd if=/dev/zero of="$CASE/fixtures/builds/expanded" bs=1048576 count=19 2>/dev/null
dd if=/dev/zero of="$CASE/fixtures/router/preflight-padding" bs=1048576 count=3 2>/dev/null
large_archive=$CASE/fixtures/r2o-mipsel-openwrt-musl.tar.gz
tar --owner=1001 --group=1001 --numeric-owner -czf "$large_archive" -C "$CASE/fixtures" builds router
large_sha=$(sha256sum "$large_archive" | awk '{print $1}')
large_bytes=$(wc -c < "$large_archive" | tr -d ' ')
large_expanded=$(tar -tvzf "$large_archive" | awk '/^-/ { sum += $3 } END { print sum }')
[ "$large_expanded" -gt 25165824 ]
printf '{"release_id":"r2o-bootstrap-test","version":"1","notes":"","assets":{"mipsel-openwrt-musl":{"sha256":"%s","bytes":%s,"expanded":%s}}}\n' \
    "$large_sha" "$large_bytes" "$large_expanded" > "$CASE/fixtures/latest.json"
openssl pkeyutl -sign -inkey "$TEMP/test-key.pem" -rawin -in "$CASE/fixtures/latest.json" \
    -out "$CASE/fixtures/latest.json.sig"
sed -i 's/^MemAvailable:.*/MemAvailable: 10240 kB/' "$CASE/meminfo"
ready_kernel
for pass in 1 2; do
    TEST_TMPFS=1 TEST_FREE_KB=40912 run_install > "$CASE/out" 2>&1 ||
        { cat "$CASE/out" >&2; fail "signed release failed with low RAM on pass $pass"; }
    grep -qx 'install-archive r2o-bootstrap-test' "$CASE/manager.log" ||
        fail 'signed release did not use a single unpack'
    [ -x "$CASE/opt/r2o/releases/r2o-bootstrap-test/builds/r2o-datapath-linux-mipsel-openwrt-musl" ] ||
        fail 'the active release did not retain the datapath'
    [ ! -s "$CASE/packages.log" ] || fail 'already installed dependencies were downloaded again'
    R2O_OPENWRT_RELEASE="$CASE/openwrt_release" R2O_DIR="$CASE/opt/r2o" \
        R2O_INIT_DIR="$CASE/opt/etc/init.d" R2O_NDM_DIR="$CASE/opt/etc/ndm/netfilter.d" \
        R2O_OPENWRT_INIT_DIR="$CASE/etc/init.d" R2O_RUNTIME_DIR="$CASE/tmp/r2o" R2O_PLATFORM=openwrt \
        sh "$ROOT/scripts/uninstall.sh" --yes > "$CASE/uninstall.out" 2>&1 ||
        { cat "$CASE/uninstall.out" >&2; fail "signed release did not uninstall on pass $pass"; }
    [ ! -e "$CASE/opt/r2o" ] && [ ! -e "$CASE/etc/init.d/r2o" ] ||
        fail 'owned files blocked the next installation'
done

new_case excessive-signed-size
printf '{"release_id":"r2o-bootstrap-test","version":"1","notes":"","assets":{"mipsel-openwrt-musl":{"sha256":"%s","bytes":%s,"expanded":268435457}}}\n' \
    "$ARCHIVE_SHA" "$ARCHIVE_SIZE" > "$CASE/fixtures/latest.json"
openssl pkeyutl -sign -inkey "$TEMP/test-key.pem" -rawin -in "$CASE/fixtures/latest.json" \
    -out "$CASE/fixtures/latest.json.sig"
if run_install > "$CASE/out" 2>&1; then fail 'signed size exceeded the manager bound'; fi
grep -Fq 'недопустимый подписанный размер' "$CASE/out" || fail 'missing signed size diagnostics'
if grep -q 'r2o-mipsel-openwrt-musl.tar.gz' "$CASE/fetch.log"; then fail 'oversized archive was downloaded'; fi

new_case foreign-init
printf '#!/bin/sh\necho another owner\n' > "$CASE/opt/etc/init.d/S99r2o"
if run_install > "$CASE/out" 2>&1; then fail 'foreign init script was overwritten'; fi
grep -q 'чужой файл' "$CASE/out" || fail 'foreign init conflict was not explained'
[ ! -s "$CASE/manager.log" ] || fail 'foreign init conflict was checked after manager activation'

new_case foreign-openwrt-service
printf '#!/bin/sh\necho another service\n' > "$CASE/etc/init.d/r2o"
if run_install > "$CASE/out" 2>&1; then fail 'foreign OpenWrt service was overwritten'; fi
grep -q 'чужой файл' "$CASE/out" || fail 'foreign OpenWrt service conflict was not explained'
grep -qx 'echo another service' "$CASE/etc/init.d/r2o" || fail 'foreign OpenWrt service was modified'
[ ! -s "$CASE/manager.log" ] || fail 'foreign OpenWrt service conflict was checked after manager activation'

new_case legacy-refused
mkdir -p "$CASE/opt/r2o/releases/r2o-old/router" "$CASE/opt/etc/init.d"
cp "$FIXTURE/router/config.default" "$CASE/opt/r2o/releases/r2o-old/router/"
printf '%s\n' mipsel-openwrt-musl > "$CASE/opt/r2o/releases/r2o-old/release-architecture"
cp "$FIXTURE/builds/r2o-manager-linux-mipsel-openwrt-musl" "$CASE/opt/r2o/r2o-manager"
printf 'R2O-RELEASE-SLOTS-1\nr2o-old\n' > "$CASE/opt/r2o/release-slots"
printf 'owner=kept\n' > "$CASE/opt/r2o/config"
cp "$FIXTURE/router/S99r2o.shim" "$CASE/opt/etc/init.d/S99r2o"
run_install > "$CASE/out" 2>&1 && fail 'legacy install was accepted'
grep -q 'legacy-установка' "$CASE/out" || fail 'legacy rejection was not explained'
[ ! -s "$CASE/manager.log" ] && [ ! -s "$CASE/fetch.log" ] || fail 'legacy update was attempted'
[ "$(sed -n '2p' "$CASE/opt/r2o/release-slots")" = r2o-old ] || fail 'legacy slot was modified'
grep -qx 'owner=kept' "$CASE/opt/r2o/config" || fail 'legacy configuration was modified'

new_case failed-first-install
if R2O_TEST_FAIL_DURING_INSTALL=1 run_install > "$CASE/out" 2>&1; then
    fail 'incomplete first install was accepted'
fi
grep -Fq 'R2O_TEST_DATAPATH_FAILURE_BEFORE_ROLLBACK' "$CASE/out" ||
    fail 'merged datapath diagnostics disappeared before rollback'
grep -Fq 'R2O_TEST_SPLIT_FAILURE_BEFORE_ROLLBACK' "$CASE/out" ||
    fail 'split datapath diagnostics disappeared before rollback'
[ ! -e "$CASE/opt/r2o" ] || fail 'incomplete first install left release files behind'
[ ! -e "$CASE/opt/etc/init.d/S99r2o" ] || fail 'incomplete first install left its startup shim behind'
[ ! -e "$CASE/etc/init.d/r2o" ] || fail 'incomplete first install left its OpenWrt service behind'
grep -q 'kmod-nft-queue' "$CASE/packages.log" || fail 'failed install removed or skipped its system NFQUEUE dependency'
grep -q 'kmod-nfnetlink-queue' "$CASE/packages.log" || fail 'failed install removed or skipped its NFQUEUE core package'

new_case failed-first-install-created-dirs
rm -rf "$CASE/opt"
ready_kernel
if R2O_TEST_FAIL_DURING_INSTALL=1 run_install > "$CASE/out" 2>&1; then
    fail 'incomplete first install in new directories was accepted'
fi
[ ! -e "$CASE/opt" ] ||
    fail 'incomplete first install left created init directories behind'
[ ! -e "$CASE/etc/init.d/r2o" ] || fail 'incomplete first install left OpenWrt service behind'

new_case failed-service-start-after-activation
if R2O_TEST_START_FAIL=1 run_install > "$CASE/out" 2>&1; then
    fail 'a failed service start was accepted'
fi
grep -q 'установщик выпуска завершился ошибкой (код 37)' "$CASE/out" || fail 'service exit status was not shown'
grep -qx 'R2O_TEST_SERVICE_STDERR' "$CASE/out" || fail 'datapath startup stderr was not shown'
grep -qx 'R2O_TEST_CONTROLLER_STDERR' "$CASE/out" || fail 'controller startup stderr was not shown'
[ ! -e "$CASE/opt/r2o" ] || fail 'service startup failure did not remove the new installation'
[ -z "$(ls -A "$CASE/tmp")" ] || fail 'service startup failure left temporary logs'

new_case failed-panel-health-after-start
if R2O_TEST_PANEL_FAIL=1 run_install > "$CASE/out" 2>&1; then
    fail 'an unavailable panel was reported as installed'
fi
grep -Fq 'HTTP API панели не подтвердили готовность' "$CASE/out" || fail 'panel readiness failure was hidden'
grep -Fxq 'r2o-panel: Address in use' "$CASE/out" || fail 'panel startup error was hidden'
[ ! -e "$CASE/opt/r2o" ] || fail 'panel readiness failure left the installation root'
[ ! -e "$CASE/opt/etc/init.d/S99r2o" ] || fail 'panel readiness failure left a startup shim'
run_install > "$CASE/reinstall.out" 2>&1 || { cat "$CASE/reinstall.out" >&2; fail 'reinstall after panel failure failed'; }
[ "$(sed -n '2p' "$CASE/opt/r2o/release-slots")" = r2o-bootstrap-test ] || fail 'reinstall failed to activate the package'

new_case failed-panel-with-existing-data
mkdir -p "$CASE/opt/r2o/state"
printf 'MODE=apply\nTG_ENABLED=1\n' > "$CASE/opt/r2o/config"
cp "$CASE/opt/r2o/config" "$CASE/expected-config"
printf 'owner state\n' > "$CASE/opt/r2o/state/owner"
if R2O_TEST_PANEL_FAIL=1 run_install > "$CASE/out" 2>&1; then
    fail 'an unavailable panel was reported as installed with existing data'
fi
[ -f "$CASE/opt/r2o/release-slots" ] || fail 'the active slot was removed with existing data'
[ ! -e "$CASE/opt/etc/init.d/S99r2o" ] || fail 'rolled-back installation left a startup shim'
run_install > "$CASE/repair.out" 2>&1 || { cat "$CASE/repair.out" >&2; fail 'repair with existing data failed'; }
[ -x "$CASE/opt/etc/init.d/S99r2o" ] || fail 'repair did not restore the startup shim'
cmp "$CASE/expected-config" "$CASE/opt/r2o/config" || fail 'repair rewrote the existing config'
grep -Fxq 'owner state' "$CASE/opt/r2o/state/owner" || fail 'repair removed existing state'

new_case kernel-killed-the-service-before-it-could-log
if R2O_TEST_START_FAIL=1 TEST_KERNEL_FAILURE=1 run_install > "$CASE/out" 2>&1; then
    fail 'a service killed before logging was accepted'
fi
grep -Fq 'Out of memory: Killed process 1234 (r2o-datapath)' "$CASE/out" || fail 'kernel cause was not shown'
! grep -Fq 'unrelated kernel record' "$CASE/out" || fail 'unrelated kernel messages were shown'
[ ! -e "$CASE/opt/r2o" ] || fail 'failed first install left an active slot'

new_case interrupted-install
R2O_OPENWRT_RELEASE="$CASE/openwrt_release" \
R2O_MEMINFO_FILE="$CASE/meminfo" \
R2O_DIR="$CASE/opt/r2o" \
R2O_INIT_DIR="$CASE/opt/etc/init.d" \
R2O_NDM_DIR="$CASE/opt/etc/ndm/netfilter.d" \
R2O_OPENWRT_INIT_DIR="$CASE/etc/init.d" \
R2O_RUNTIME_DIR="$CASE/tmp/r2o" \
R2O_TEST_FIXTURES="$CASE/fixtures" \
R2O_TEST_FETCH_LOG="$CASE/fetch.log" \
R2O_TEST_MANAGER_LOG="$CASE/manager.log" \
R2O_TEST_PACKAGE_LOG="$CASE/packages.log" \
R2O_TEST_INSTALLED="$CASE/installed" \
R2O_TEST_PROBES="$CASE/probes.log" \
R2O_PROC_DIR="$CASE/proc" \
R2O_TEST_MODULE_LOG="$CASE/modules.log" \
R2O_TEST_SERVICE_LOG="$CASE/services.log" \
R2O_NFQUEUE_STATUS_FILE="$CASE/proc/net/netfilter/nfnetlink_queue" \
R2O_SYS_MODULE_DIR="$CASE/sys/module" \
R2O_TEST_FREE_KB=200000 \
R2O_TEST_INSTALL_WAIT=1 \
R2O_TEST_INSTALL_PID="$CASE/manager.pid" \
R2O_TEST_INSTALL_READY="$CASE/manager.ready" \
R2O_TEST_INSTALL_RELEASE="$CASE/manager.release" \
TMPDIR="$CASE/tmp" PATH="$MOCK:$PATH" \
    sh "$TEMP/install.sh" > "$CASE/out" 2>&1 &
installer_pid=$!
attempt=0
while [ ! -f "$CASE/manager.ready" ] && [ "$attempt" -lt 100 ]; do
    sleep 0.05
    attempt=$((attempt + 1))
done
[ -f "$CASE/manager.ready" ] || { cat "$CASE/out" >&2; fail 'interruption fixture never reached manager activation'; }
kill -TERM "$installer_pid" 2>/dev/null || true
manager_pid=$(cat "$CASE/manager.pid")
kill -TERM "$manager_pid" 2>/dev/null || true
: > "$CASE/manager.release"
if wait "$installer_pid"; then fail 'terminated install unexpectedly succeeded'; fi
[ ! -e "$CASE/opt/r2o/release-slots" ] || fail 'interrupted bootstrap left an active slot'
[ ! -e "$CASE/opt/etc/init.d/S99r2o" ] || fail 'interrupted bootstrap left an init shim'

new_case local-signed-install
# Локальный подписанный манифест/архив: установка не должна обращаться к сети.
mkdir -p "$CASE/opt/.r2o-install.stale"
touch -t 200001010000 "$CASE/opt/.r2o-install.stale"
R2O_LOCAL_MANIFEST="$CASE/fixtures/latest.json" \
R2O_LOCAL_SIGNATURE="$CASE/fixtures/latest.json.sig" \
R2O_LOCAL_ARCHIVE="$CASE/fixtures/r2o-mipsel-openwrt-musl.tar.gz" \
    TEST_MISSING_CURL=1 run_install > "$CASE/out" 2>&1 ||
    { cat "$CASE/out" >&2; fail 'local signed install failed'; }
grep -q 'использую локальный подписанный манифест' "$CASE/out" ||
    fail 'local manifest mode was not reported'
grep -q 'использую локальный архив' "$CASE/out" ||
    fail 'local archive mode was not reported'
[ ! -s "$CASE/fetch.log" ] || fail 'local install still contacted the network'
[ "$(sed -n '2p' "$CASE/opt/r2o/release-slots")" = r2o-bootstrap-test ] ||
    fail 'local signed release was not activated'
[ ! -e "$CASE/opt/.r2o-install.stale" ] ||
    fail 'stale bootstrap staging was not removed'

new_case install-repeat
run_install > "$CASE/out" 2>&1 || { cat "$CASE/out" >&2; fail 'valid signed release did not install'; }
[ -z "$(find "$CASE/tmp" -maxdepth 1 -name 'r2o-install.*' -print -quit)" ] ||
    fail 'installer left its temporary directory'
[ -z "$(find "$CASE/opt/r2o" -maxdepth 1 -name '.r2o-install.*' -print -quit)" ] ||
    fail 'installer left staging on flash'
[ "$(sed -n '2p' "$CASE/opt/r2o/release-slots")" = r2o-bootstrap-test ] || fail 'release manager did not activate the signed release'
grep -qx 'MODE=apply' "$CASE/opt/r2o/config" || fail 'first install did not initialize configuration'
mkdir -p "$CASE/opt/r2o/state"
printf '%s\n' '{"schema":1,"boxes":[{"id":"kept"}]}' > "$CASE/opt/r2o/state/catalog.json"
install_count=$(grep -Ec '^install-(local|archive) ' "$CASE/manager.log") ||
    fail 'first install did not call a manager activation command'
[ "$install_count" -eq 1 ] || fail 'first install activated the release more than once'
printf '#!/bin/sh\nexit 31\n' > "$CASE/opt/r2o/releases/r2o-bootstrap-test/router/install.sh"
chmod 0755 "$CASE/opt/r2o/releases/r2o-bootstrap-test/router/install.sh"
fetch_count=$(wc -l < "$CASE/fetch.log")
TEST_DATAPATH_FAIL=7 R2O_GITHUB_MIRRORS=https://example.test/ run_install > "$CASE/out" 2>&1 ||
    { cat "$CASE/out" >&2; fail 'repeat install did not reach the updater with a broken old datapath'; }
[ "$(wc -l < "$CASE/fetch.log")" -eq "$fetch_count" ] || fail 'bootstrap downloaded before calling the Rust updater'
grep -q '^update-install --root .* --service ' "$CASE/manager.log" || fail 'Rust updater was not invoked'
grep -Fxq 'mirrors https://example.test/' "$CASE/manager.log" || fail 'Rust updater did not inherit the mirror'
[ "$(grep -Ec '^install-(local|archive) ' "$CASE/manager.log")" -eq "$install_count" ] ||
    fail 'repeat install reactivated an already current release'
printf '%s\n' '{"schema":1,"boxes":[{"id":"kept"}]}' > "$CASE/expected-catalog.json"
cmp -s "$CASE/opt/r2o/state/catalog.json" "$CASE/expected-catalog.json" ||
    fail 'repeat install changed the state catalog'
R2O_OPENWRT_RELEASE="$CASE/openwrt_release" \
R2O_DIR="$CASE/opt/r2o" \
R2O_INIT_DIR="$CASE/opt/etc/init.d" \
R2O_NDM_DIR="$CASE/opt/etc/ndm/netfilter.d" \
R2O_OPENWRT_INIT_DIR="$CASE/etc/init.d" \
R2O_RUNTIME_DIR="$CASE/tmp/r2o" R2O_PLATFORM=openwrt \
    sh "$ROOT/scripts/uninstall.sh" --yes \
    > "$CASE/uninstall.out" 2>&1 || { cat "$CASE/uninstall.out" >&2; fail 'owned installation did not uninstall'; }
[ ! -e "$CASE/opt/r2o" ] || fail 'uninstall left the R2O release root behind'
[ ! -e "$CASE/opt/etc/init.d/S99r2o" ] || fail 'uninstall left the R2O init shim behind'
[ ! -e "$CASE/etc/init.d/r2o" ] || fail 'uninstall left the owned OpenWrt service behind'
[ ! -e "$CASE/opt/etc/ndm/netfilter.d/001-r2o.sh" ] || fail 'uninstall left the owned NDM hook behind'
echo 'Проверены подпись и SHA-256, ABI, runtime dependencies, flash/RAM preflight, установка, повторный запуск и удаление, чужие hooks, сохранение config и откат при ошибке/прерывании'
