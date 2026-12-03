#!/bin/bash

# Installs ckproxy from the latest git source and sets it up as a systemd
# service, prompting for upstream pool(s) and the local port to bind to, and
# optionally its web interface.

# Exit on errors
set -e

GIT_URL="https://bitbucket.org/ckolivas/ckpool.git"
SRC_DIR="/opt/ckpool"
# ckproxy has its own directory: /etc/ckpool holds the solo pool's SV2
# private keys, which the proxy's user must not be given.
CONF_DIR="/etc/ckproxy"
PROXY_DIR="$CONF_DIR/proxy"
CONF_FILE="$PROXY_DIR/ckproxy.conf"
OLD_CONF_FILE="/etc/ckpool/ckproxy.conf"
LOG_DIR="/var/log/ckproxy"
SERVICE_FILE="/etc/systemd/system/ckproxy.service"
WEB_CONF="$CONF_DIR/ckproxy-web.conf"
WEB_SERVICE_FILE="/etc/systemd/system/ckproxy-web.service"
WEB_DIR="/usr/local/share/ckproxy-web"
TOKEN_FILE="$CONF_DIR/webui.token"
TOKEN_HASH="$CONF_DIR/webui.token.sha256"
TLS_DIR="$CONF_DIR/tls"

# Function to detect distro and set package manager. Derivatives (mint, pop,
# devuan, raspbian, kali, rocky, alma, oracle, amazon...) use the package names
# of the distro they are built from, so match on ID first and fall back to the
# ID_LIKE list that os-release advertises for exactly this purpose.
detect_distro() {
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        DISTRO=$ID
        DISTRO_LIKE=${ID_LIKE:-}
    else
        echo "Unsupported distribution. Exiting."
        exit 1
    fi
    case " $DISTRO $DISTRO_LIKE " in
        *" ubuntu "*|*" debian "*)
            PKG_MANAGER="apt"
            INSTALL_CMD="apt install -y"
            UPDATE_CMD="apt update"
            # libsodium-dev is required by Stratum V2. No libzmq: ZMQ is only
            # for bitcoind block notifications, which a proxy never uses.
            PACKAGES="build-essential git autoconf automake libtool pkg-config yasm libsodium-dev"
            # The web interface: python 3.9 or later, and openssl for its
            # token and certificate
            WEB_PACKAGES="python3 openssl"
            ;;
        *" fedora "*|*" rhel "*|*" centos "*)
            PKG_MANAGER="dnf"
            INSTALL_CMD="dnf install -y"
            UPDATE_CMD="dnf check-update || true"
            # libsodium-devel is required by Stratum V2. No zeromq-devel: ZMQ
            # is only for bitcoind block notifications, which a proxy never uses.
            PACKAGES="gcc gcc-c++ make git autoconf automake libtool pkgconf-pkg-config yasm libsodium-devel"
            # RHEL 8 and its rebuilds ship python 3.6 as python3, too old for
            # the web interface; python39 installs alongside it.
            if [ "$DISTRO" != "fedora" ] && [ "${VERSION_ID%%.*}" = "8" ]; then
                WEB_PACKAGES="python39 openssl"
            else
                WEB_PACKAGES="python3 openssl"
            fi
            # Fedora carries all of these, but RHEL and its rebuilds (rocky,
            # alma...) only have yasm and libsodium-devel in EPEL, whose -devel
            # packages may in turn need CRB.
            if [ "$DISTRO" != "fedora" ]; then
                REPO_CMD="enable_epel"
            fi
            ;;
        *)
            echo "Unsupported distribution: $DISTRO. Exiting."
            echo "Debian and Red Hat based distributions are supported; this one declares"
            echo "neither in its /etc/os-release ID or ID_LIKE."
            exit 1
            ;;
    esac
    if [ "$DISTRO" != "$DISTRO_LIKE" ] && [ -n "$DISTRO_LIKE" ]; then
        echo "Detected $DISTRO, installing $PKG_MANAGER packages for $DISTRO_LIKE."
    fi
}

# Enable EPEL and the CRB repository it builds against on RHEL and rebuilds.
# epel-release is in the rebuilds' own extras repo but not in RHEL's, and it
# ships the crb helper that knows each distro's name for that repository.
enable_epel() {
    if ! rpm -q epel-release >/dev/null 2>&1; then
        echo "Enabling EPEL for yasm and libsodium-devel..."
        dnf install -y epel-release || \
            dnf install -y "https://dl.fedoraproject.org/pub/epel/epel-release-latest-$(rpm -E %rhel).noarch.rpm"
    fi
    if command -v crb >/dev/null 2>&1; then
        crb enable
    fi
}

# Parse a pool url into PARSED_HOST / PARSED_PORT / PARSED_SV2.
# Accepts host:port, stratum+tcp://host:port, host:port/KEY and
# stratum2+tcp://host:port/KEY forms. A path component means SV2.
parse_pool_url() {
    local url="$1" rest hostport
    rest="${url#*://}"
    if [ "${rest%%/*}" != "$rest" ]; then
        PARSED_SV2=true
        hostport="${rest%%/*}"
    else
        PARSED_SV2=false
        hostport="$rest"
    fi
    PARSED_HOST="${hostport%:*}"
    PARSED_PORT="${hostport##*:}"
    if [ -z "$PARSED_HOST" ] || [ "$PARSED_HOST" = "$PARSED_PORT" ] || \
       ! [[ "$PARSED_PORT" =~ ^[0-9]+$ ]] || [ "$PARSED_PORT" -lt 1 ] || [ "$PARSED_PORT" -gt 65535 ]; then
        return 1
    fi
    return 0
}

# Test an upstream pool connection. SV1 pools get a full stratum
# mining.subscribe handshake; SV2 pools are Noise-encrypted so only the TCP
# connection is tested.
test_pool() {
    local host="$1" port="$2" sv2="$3" req resp addr
    # /dev/tcp takes IPv6 addresses without the brackets
    addr="${host#[}"
    addr="${addr%]}"
    if [ "$sv2" = true ]; then
        echo "Testing TCP connection to $host:$port (SV2 - handshake is encrypted, testing reachability only)..."
        if timeout 10 bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$addr" "$port" 2>/dev/null; then
            echo "Connection to $host:$port succeeded."
            return 0
        fi
        echo "Could not connect to $host:$port."
        return 1
    fi
    echo "Testing stratum connection to $host:$port..."
    req='{"id": 1, "method": "mining.subscribe", "params": ["ckproxy-installer"]}'
    resp=$(timeout 10 bash -c 'exec 3<>"/dev/tcp/$0/$1"; printf "%s\n" "$2" >&3; head -n 1 <&3' \
        "$addr" "$port" "$req" 2>/dev/null || true)
    if [[ "$resp" == *'"result"'* ]]; then
        echo "Connection to $host:$port succeeded (valid stratum response received)."
        return 0
    fi
    if [ -n "$resp" ]; then
        echo "Connected to $host:$port but did not receive a valid stratum response."
    else
        echo "Could not connect to $host:$port."
    fi
    return 1
}

# Escape a string for embedding in JSON
json_escape() {
    printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

# Ask a yes/no question. $2 is the default, y or n.
ask_yes() {
    local answer
    if [ "$2" = "y" ]; then
        read -p "$1 (Y/n): " answer
        [[ ! "$answer" =~ ^[Nn] ]]
    else
        read -p "$1 (y/N): " answer
        [[ "$answer" =~ ^[Yy] ]]
    fi
}

# A setting from the existing ckproxy-web.conf, or $2
web_setting() {
    local val=""
    if [ -f "$WEB_CONF" ]; then
        val=$(sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" "$WEB_CONF" | tail -n 1)
    fi
    echo "${val:-$2}"
}

# The address other machines on the LAN reach this one at
lan_ip() {
    local ip
    ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit }}')
    if [ -z "$ip" ]; then
        ip=$(hostname -I 2>/dev/null | awk '{print $1}')
    fi
    echo "${ip:-127.0.0.1}"
}

# A python of 3.9 or later for the web interface
find_python() {
    local py
    for py in python3 python3.13 python3.12 python3.11 python3.10 python3.9; do
        py=$(command -v "$py" 2>/dev/null) || continue
        if "$py" -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
            echo "$py"
            return 0
        fi
    done
    return 1
}

# Whether $1 is an IPv4 or IPv6 address rather than a name
is_ip() {
    [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || [[ "$1" == *:* ]]
}

# A self-signed certificate for the LAN address and the public name. A year
# is accepted everywhere: Apple platforms refuse longer-lived certificates.
make_certificate() {
    local san="IP:$1,IP:127.0.0.1" name
    for name in $2; do
        if is_ip "$name"; then
            san="$san,IP:$name"
        else
            san="$san,DNS:$name"
        fi
    done
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
        -subj "/CN=ckproxy" -addext "subjectAltName=$san" \
        -keyout "$TLS_DIR/key.pem" -out "$TLS_DIR/cert.pem" 2>/dev/null
}

# Whether the certificate expires within 30 days, or cannot be read
cert_expiring() {
    ! openssl x509 -checkend $((30 * 86400)) -noout -in "$1" >/dev/null 2>&1
}

cert_fingerprint() {
    openssl x509 -noout -fingerprint -sha256 -in "$1" | cut -d= -f2
}

# Check if sudo
if [ "$EUID" -ne 0 ]; then
    echo "Please run with sudo or as root."
    exit 1
fi

# ckproxy is installed as a systemd service, and some supported derivatives
# (devuan, antix, mx without systemd) do not have it.
if ! command -v systemctl >/dev/null 2>&1; then
    echo "systemctl not found. This installer sets up ckproxy as a systemd service,"
    echo "which this system does not use. Build ckpool and run src/ckproxy manually"
    echo "instead, see README-CKPOOL_MODES.md for the proxy configuration."
    exit 1
fi

# Prompt for upstream pools and the miner port, setting proxy_entries,
# pool_count and bind_port
prompt_pools() {
    echo
    echo "Enter the upstream pool(s) for ckproxy to connect to. Pools are tried in"
    echo "order with automatic failover. URL formats:"
    echo "  host:port                     Stratum V1 (e.g. stratum.ckpool.org:3333)"
    echo "  host:port/AUTHORITYKEY        Stratum V2 (e.g. stratum.ckpool.org:3336/9anrRNhBh7869XtNnFcCuGBRZP51E635qGbu457J5kHdszhfRc3)"
    proxy_entries=""
    pool_count=0
    while true; do
        echo
        read -p "Upstream pool URL: " pool_url
        if [ -z "$pool_url" ]; then
            if [ $pool_count -eq 0 ]; then
                echo "At least one upstream pool is required."
                continue
            fi
            break
        fi
        if ! parse_pool_url "$pool_url"; then
            echo "Invalid pool URL '$pool_url'. Expected host:port (with optional scheme and SV2 key)."
            continue
        fi
        if ! test_pool "$PARSED_HOST" "$PARSED_PORT" "$PARSED_SV2"; then
            read -p "Connection test failed. Add this pool anyway? (y/N, default: no): " keep_answer
            if [[ ! "$keep_answer" =~ ^[Yy]$ ]]; then
                echo "Pool discarded."
                continue
            fi
        fi
        read -p "Username / BTC address for this pool: " pool_auth
        read -p "Password for this pool (often unused, default: x): " pool_pass
        if [ -z "$pool_pass" ]; then pool_pass="x"; fi
        if [ -n "$proxy_entries" ]; then
            proxy_entries+=$',\n'
        fi
        proxy_entries+=$'\t{\n'
        proxy_entries+=$'\t\t"url" : "'"$(json_escape "$pool_url")"$'",\n'
        proxy_entries+=$'\t\t"auth" : "'"$(json_escape "$pool_auth")"$'",\n'
        proxy_entries+=$'\t\t"pass" : "'"$(json_escape "$pool_pass")"$'"\n'
        proxy_entries+=$'\t}'
        pool_count=$((pool_count + 1))
        read -p "Add another (failover) pool? (y/N, default: no): " another_answer
        if [[ ! "$another_answer" =~ ^[Yy]$ ]]; then
            break
        fi
    done

    # Prompt for local bind port
    echo
    while true; do
        read -p "Local port for miners to connect to (default: 3334): " bind_port
        if [ -z "$bind_port" ]; then bind_port=3334; fi
        if ! [[ "$bind_port" =~ ^[0-9]+$ ]] || [ "$bind_port" -lt 1 ] || [ "$bind_port" -gt 65535 ]; then
            echo "Invalid port '$bind_port'."
            continue
        fi
        if ss -ltn 2>/dev/null | awk '{print $4}' | grep -q ":$bind_port\$"; then
            read -p "Port $bind_port appears to be in use. Use it anyway? (y/N, default: no): " port_answer
            if [[ ! "$port_answer" =~ ^[Yy]$ ]]; then
                continue
            fi
        fi
        break
    done
}

# Read a value from the ckproxy config with python: $1 is an expression on
# the parsed config c
conf_value() {
    "$PYTHON" -c 'import json, sys; c = json.load(open(sys.argv[1])); print('"$1"')' "$CONF_FILE"
}

# Detect previous installation. Older installs kept the config in
# /etc/ckpool; copy it to the new location and leave the original.
keep_config=false
if [ -f "$OLD_CONF_FILE" ] && [ ! -f "$CONF_FILE" ]; then
    mkdir -p "$PROXY_DIR"
    cp "$OLD_CONF_FILE" "$CONF_FILE"
    echo "Copied $OLD_CONF_FILE to $CONF_FILE, ckproxy's new config location."
    echo "The original is left in place and no longer used."
fi
if [ -f "$SERVICE_FILE" ] || [ -f "$CONF_FILE" ]; then
    echo "Previous ckproxy installation detected; it will be updated."
    if [ -f "$CONF_FILE" ] && ask_yes "Keep its upstream pools and miner port?" y; then
        keep_config=true
    fi
    systemctl stop ckproxy-web 2>/dev/null || true
    systemctl stop ckproxy 2>/dev/null || true
fi

echo "Starting installation of ckproxy. This requires sudo privileges."

# Prompt for service user (default to the previous one, or the sudo user)
current_user=${SUDO_USER:-root}
if [ -f "$SERVICE_FILE" ]; then
    previous_user=$(sed -n 's/^User=//p' "$SERVICE_FILE" | head -n 1)
    if [ -n "$previous_user" ] && id "$previous_user" >/dev/null 2>&1; then
        current_user=$previous_user
    fi
fi
echo "Optionally, choose a user to run ckproxy as (instead of $current_user)."
read -p "Enter existing username, or 'create' to make a new 'ckpool' user (leave blank for $current_user): " input_user
if [ "$input_user" = "create" ]; then
    id ckpool >/dev/null 2>&1 || useradd -m -s /bin/bash ckpool
    service_user="ckpool"
elif [ -z "$input_user" ]; then
    service_user="$current_user"
else
    if id "$input_user" >/dev/null 2>&1; then
        service_user="$input_user"
    else
        echo "User $input_user does not exist. Exiting."
        exit 1
    fi
fi
service_group=$(id -gn "$service_user")

detect_distro
if [ -n "$REPO_CMD" ]; then
    $REPO_CMD
fi
echo "Installing dependencies..."
eval $UPDATE_CMD
$INSTALL_CMD $PACKAGES $WEB_PACKAGES
if ! PYTHON=$(find_python); then
    echo "No python 3.9 or later found: it is needed to read the config and for the web interface."
    exit 1
fi

# Fetch latest ckpool source
if [ -d "$SRC_DIR/.git" ]; then
    echo "Updating existing ckpool source in $SRC_DIR..."
    git -C "$SRC_DIR" pull
    # autogen.sh only fetches the bundled secp256k1 on a fresh clone, so bring
    # it up to the commit the updated source expects.
    git -C "$SRC_DIR" submodule update --init
else
    echo "Cloning ckpool into $SRC_DIR..."
    git clone "$GIT_URL" "$SRC_DIR"
fi

# Build and install
# autogen.sh fetches the bundled secp256k1 submodule, which SV2 needs for its
# ellswift/schnorrsig support. --enable-sv2 makes configure fail loudly if the
# SV2 dependencies are missing rather than silently building a ckproxy that
# cannot use the SV2 pool urls offered below.
cd "$SRC_DIR"
./autogen.sh
./configure --enable-sv2
make -j$(nproc)
make install

# Lay out /etc/ckproxy. Only proxy/ is writable by the service user, so the
# web interface can change the pools but not its own access settings.
install -d -m 0750 -o root -g "$service_group" "$CONF_DIR"
install -d -m 0750 -o "$service_user" -g "$service_group" "$PROXY_DIR"
install -d -m 0755 -o "$service_user" -g "$service_group" "$LOG_DIR"

if [ "$keep_config" = true ]; then
    pool_count=$(conf_value 'len(c.get("proxy") or [])')
    # serverurl may be a single string or a list
    bind_port=$(conf_value '([c["serverurl"]] if isinstance(c.get("serverurl"), str) else c.get("serverurl") or ["0.0.0.0:3334"])[0].rpartition(":")[2]')
    echo "Keeping the $pool_count upstream pool(s) in $CONF_FILE."
else
    prompt_pools
    cat << CONF > "$CONF_FILE"
{
"proxy" : [
$proxy_entries
],
"serverurl" : [
	"0.0.0.0:$bind_port"
],
"mindiff" : 1,
"startdiff" : 10000,
"logdir" : "$LOG_DIR"
}
CONF
    echo "Wrote $CONF_FILE"
fi
chown "$service_user:$service_group" "$CONF_FILE"
chmod 0640 "$CONF_FILE"
# ckproxy runs from /, so a relative logdir is relative to it
log_dir=$(conf_value '"/" + (c.get("logdir") or "logs").lstrip("/")')

# Create systemd service. The control sockets go in /run/ckproxy, kept
# across restarts. The web interface applies pool changes by having ckproxy
# exit for systemd to restart it, and rolls back a config that does not come
# up, so restarts must never hit systemd's start limit.
cat << UNIT > "$SERVICE_FILE"
[Unit]
Description=CKPool Stratum Proxy
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
User=$service_user
ExecStart=/usr/local/bin/ckproxy -q -c $CONF_FILE -s /run/ckproxy
RuntimeDirectory=ckproxy
RuntimeDirectoryPreserve=yes
StandardOutput=journal
StandardError=journal
Restart=always
RestartSec=1
LimitNOFILE=100000
LimitNPROC=65536

[Install]
WantedBy=multi-user.target
UNIT

# The web interface
web=false
lan=$(lan_ip)
echo
echo "ckproxy has a web interface for checking its status and changing its pools"
echo "from a browser."
if ask_yes "Install the web interface?" y; then
    web=true
    while true; do
        read -p "Port for the web interface (default: $(web_setting port 8080)): " web_port
        web_port=${web_port:-$(web_setting port 8080)}
        if ! [[ "$web_port" =~ ^[0-9]+$ ]] || [ "$web_port" -lt 1 ] || [ "$web_port" -gt 65535 ]; then
            echo "Invalid port '$web_port'."
            continue
        fi
        if [ "$web_port" = "$bind_port" ]; then
            echo "Port $web_port is the miner port."
            continue
        fi
        if ss -ltn 2>/dev/null | awk '{print $4}' | grep -q ":$web_port\$"; then
            if ! ask_yes "Port $web_port appears to be in use. Use it anyway?" n; then
                continue
            fi
        fi
        break
    done

    prev_internet=$(web_setting internet false)
    prev_token=$(web_setting token false)
    prev_public=$(web_setting public_name "")
    internet=false
    token=false
    cgnat=false
    public_name=""
    tls_cert=""
    tls_key=""
    echo
    echo "By default only machines on your local network can use the web interface."
    if ask_yes "Allow access to the web interface from the internet?" "$([ "$prev_internet" = true ] && echo y || echo n)"; then
        internet=true
        token=true
        echo
        echo "Internet access needs an access token, and HTTPS so that the token is never"
        echo "sent in the clear. Anyone with the token can change where your hashrate goes:"
        echo "keep it secret."
        while [ -z "$public_name" ]; do
            read -p "Public hostname or IP address the proxy is reached at${prev_public:+ (default: $prev_public)}: " public_name
            public_name=${public_name:-$prev_public}
            if [ -n "$public_name" ] && ! [[ "$public_name" =~ ^[A-Za-z0-9.:-]+$ ]]; then
                echo "Invalid name '$public_name'."
                public_name=""
            fi
        done
        install -d -m 0750 -o root -g "$service_group" "$TLS_DIR"
        own_cert=$(web_setting own_cert "")
        own_key=$(web_setting own_key "")
        if ask_yes "Use your own certificate (e.g. from certbot) instead of a self-signed one?" "$([ -n "$own_cert" ] && echo y || echo n)"; then
            while true; do
                read -p "Certificate file (full chain)${own_cert:+ (default: $own_cert)}: " cert_in
                read -p "Private key file${own_key:+ (default: $own_key)}: " key_in
                cert_in=${cert_in:-$own_cert}
                key_in=${key_in:-$own_key}
                # The key must be unencrypted and belong to the certificate,
                # or ckproxy-web cannot start
                if [ -r "$cert_in" ] && [ -r "$key_in" ] && \
                   cert_pub=$(openssl x509 -noout -pubkey -in "$cert_in" 2>/dev/null) && \
                   key_pub=$(openssl pkey -pubout -passin pass: -in "$key_in" 2>/dev/null) && \
                   [ -n "$cert_pub" ] && [ "$cert_pub" = "$key_pub" ]; then
                    break
                fi
                echo "Cannot read a certificate and its matching, unencrypted private key from"
                echo "those files."
            done
            # Copied, as the originals are usually readable by root only.
            # Re-run the installer after renewing them.
            install -m 0640 -o root -g "$service_group" "$cert_in" "$TLS_DIR/cert.pem"
            install -m 0640 -o root -g "$service_group" "$key_in" "$TLS_DIR/key.pem"
            own_cert=$cert_in
            own_key=$key_in
            echo "Copied the certificate to $TLS_DIR. Re-run this installer after renewing it."
        else
            own_cert=""
            own_key=""
            # Keep the certificate unless it is for another name, expiring or
            # unwanted, as a new one changes the fingerprint to check
            if [ -f "$TLS_DIR/cert.pem" ] && [ "$prev_internet" = true ] && \
               [ "$public_name" = "$prev_public" ] && [ -z "$(web_setting own_cert "")" ] && \
               ! cert_expiring "$TLS_DIR/cert.pem" && \
               ! ask_yes "Make a new self-signed certificate?" n; then
                echo "Keeping the existing certificate."
            else
                make_certificate "$lan" "$public_name"
                echo "Made a self-signed certificate for $lan and $public_name, valid for a year."
            fi
            chown root:"$service_group" "$TLS_DIR/cert.pem" "$TLS_DIR/key.pem"
            chmod 0640 "$TLS_DIR/cert.pem" "$TLS_DIR/key.pem"
        fi
        tls_cert="$TLS_DIR/cert.pem"
        tls_key="$TLS_DIR/key.pem"
    else
        echo
        echo "Without a token, anyone on your local network can use the web interface,"
        echo "including changing pools. Turn the token on if others share the network, or"
        echo "if the web port is reached through a reverse proxy on this machine or a port"
        echo "forward that rewrites source addresses (some routers, Docker, VPS NAT): those"
        echo "make internet clients look local."
        if ask_yes "Require an access token on the local network?" "$([ "$prev_internet" != true ] && [ "$prev_token" = true ] && echo y || echo n)"; then
            token=true
        fi
        if ask_yes "Also allow Tailscale and other 100.64.0.0/10 (CGNAT) addresses?" "$([ "$(web_setting cgnat false)" = true ] && echo y || echo n)"; then
            cgnat=true
        fi
    fi

    # The token is kept on re-runs unless the access mode changes or a new
    # one is asked for. The service can only read its hash.
    if [ "$token" = true ]; then
        if [ -f "$TOKEN_FILE" ] && [ "$prev_token" = true ] && [ "$prev_internet" = "$internet" ] && \
           ! ask_yes "Generate a new access token?" n; then
            echo "Keeping the existing access token."
        else
            (umask 077; openssl rand -hex 16 > "$TOKEN_FILE")
            echo "Generated a new access token."
        fi
        chown root:root "$TOKEN_FILE"
        chmod 0600 "$TOKEN_FILE"
        access_token=$(cat "$TOKEN_FILE")
        printf '%s' "$access_token" | sha256sum | cut -d' ' -f1 > "$TOKEN_HASH"
        chown root:"$service_group" "$TOKEN_HASH"
        chmod 0640 "$TOKEN_HASH"
    fi

    hostnames=""
    if [ -n "$public_name" ] && ! is_ip "$public_name"; then
        hostnames=$public_name
    fi
    cat << WEBCONF > "$WEB_CONF"
# ckproxy web interface settings, written by install-ckproxy.sh. Re-run the
# installer to change the access settings; the web interface cannot.
[web]
port = $web_port
bind = ::
# Accept connections from anywhere (true) or only local networks (false).
# true requires the token and tls_cert / tls_key.
internet = $internet
token = $token
# Also accept 100.64.0.0/10 (Tailscale, CGNAT) sources on local networks only
cgnat = $cgnat
tls_cert = $tls_cert
tls_key = $tls_key
# Names browsers may use for this host, besides IP addresses and localhost
hostnames = $hostnames
token_hash = $TOKEN_HASH
sockdir = /run/ckproxy
proxy_conf = $CONF_FILE
ckproxy = /usr/local/bin/ckproxy
logfile = $log_dir/ckproxy.log
# For re-running the installer
public_name = $public_name
own_cert = ${own_cert:-}
own_key = ${own_key:-}
WEBCONF
    chown root:"$service_group" "$WEB_CONF"
    chmod 0640 "$WEB_CONF"

    rm -rf "$WEB_DIR"
    install -d -m 0755 "$WEB_DIR" "$WEB_DIR/static"
    install -m 0644 "$SRC_DIR/web/ckproxy-web.py" "$WEB_DIR/"
    install -m 0644 "$SRC_DIR/web/static/index.html" "$SRC_DIR/web/static/app.js" \
        "$SRC_DIR/web/static/style.css" "$WEB_DIR/static/"

    caps=""
    if [ "$web_port" -lt 1024 ]; then
        caps="AmbientCapabilities=CAP_NET_BIND_SERVICE"
    fi
    cat << UNIT > "$WEB_SERVICE_FILE"
[Unit]
Description=ckproxy web interface
After=network-online.target ckproxy.service
Wants=network-online.target ckproxy.service

[Service]
User=$service_user
ExecStart=$PYTHON $WEB_DIR/ckproxy-web.py -c $WEB_CONF
Restart=always
RestartSec=2
StateDirectory=ckproxy-web
StateDirectoryMode=0700
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateDevices=yes
PrivateTmp=yes
ReadWritePaths=$PROXY_DIR
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
$caps

[Install]
WantedBy=multi-user.target
UNIT
elif [ -f "$WEB_SERVICE_FILE" ]; then
    systemctl disable --now ckproxy-web 2>/dev/null || true
    rm -f "$WEB_SERVICE_FILE"
    echo "Removed the web interface service."
fi

systemctl daemon-reload
systemctl enable ckproxy
systemctl restart ckproxy
if [ "$web" = true ]; then
    systemctl enable ckproxy-web
    systemctl restart ckproxy-web
fi

echo
echo "Installation complete! ckproxy is running with $pool_count upstream pool(s)."
echo "Connect miners to: stratum+tcp://$lan:$bind_port"
if [ "$web" = true ]; then
    echo
    if [ "$internet" = true ]; then
        # An IPv6 address goes in brackets in a url
        url_name=$public_name
        if [[ "$url_name" == *:* ]]; then
            url_name="[$url_name]"
        fi
        echo "Web interface: https://$url_name:$web_port/"
        echo "Open this pairing link once on each browser to log in:"
        echo "  https://$url_name:$web_port/pair#$access_token"
        echo "From the local network: https://$lan:$web_port/pair#$access_token"
        if [ -z "$own_cert" ]; then
            echo "The browser will warn that the certificate is self-signed. Accept it only if"
            echo "its SHA-256 fingerprint is:"
            echo "  $(cert_fingerprint "$TLS_DIR/cert.pem")"
        fi
        echo "Forward TCP port $web_port on your router to $lan port $web_port, keeping the"
        echo "same port number on both sides."
    elif [ "$token" = true ]; then
        echo "Web interface: http://$lan:$web_port/"
        echo "Open this pairing link once on each browser to log in:"
        echo "  http://$lan:$web_port/pair#$access_token"
    else
        echo "Web interface: http://$lan:$web_port/ (local network only)"
    fi
    if [ "$token" = true ]; then
        echo "Re-run this installer to see the token again."
    fi
fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    echo
    echo "firewalld is running: open the ports with"
    echo "  firewall-cmd --permanent --add-port=$bind_port/tcp"
    if [ "$web" = true ]; then
        echo "  firewall-cmd --permanent --add-port=$web_port/tcp"
    fi
    echo "  firewall-cmd --reload"
fi
echo "Monitor logs:"
echo "  - journalctl -u ckproxy -f"
echo "  - tail -f $log_dir/ckproxy.log"
if [ "$web" = true ]; then
    echo "Change pools in the web interface, or edit $CONF_FILE and run: systemctl restart ckproxy"
else
    echo "Edit $CONF_FILE if needed, then restart with: systemctl restart ckproxy"
fi
