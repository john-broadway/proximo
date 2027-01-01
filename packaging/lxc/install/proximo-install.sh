#!/usr/bin/env bash

# Copyright (c) 2026 John Broadway
# Author: John Broadway (john-broadway)
# License: AGPL-3.0-or-later | https://github.com/john-broadway/proximo/raw/main/LICENSE
# Source: https://github.com/john-broadway/proximo

source /dev/stdin <<<"$FUNCTIONS_FILE_PATH"
color
verb_ip6
catch_errors
setting_up_container
network_check
update_os

setup_uv

# A host shell with `umask 077` hands that mask to this script. The environment in /opt/proximo then
# has mode 700 of root, and the service user cannot run `proximo-shell`: "Permission denied". Each
# secret file below sets its own mask or mode.
umask 022

# What to install, as the host part of the install chose it (ct/proximo.sh, choose_proximo). The
# words are checked again here: they become a package name, unit names and file names.
PRODUCTS="${var_proximo_products:-pve}"
DOORS="${var_proximo_doors:-}"
for word in $PRODUCTS; do [[ "$word" =~ ^(pve|pbs|pmg|pdm)$ ]] || { msg_error "Unknown product: ${word}"; exit 1; }; done
for word in $DOORS; do [[ "$word" =~ ^(mcp-http|rest|a2a)$ ]] || { msg_error "Unknown door: ${word}"; exit 1; }; done
# One product: the package of that product. More than one: proximo-proxmox. One environment holds one
# package of Proximo.
read -r -a _products <<<"$PRODUCTS"
if [[ ${#_products[@]} -eq 1 ]]; then PACKAGE="proximo-${_products[0]}"; else PACKAGE="proximo-proxmox"; fi
EXTRAS="$(echo "$DOORS" | tr ' ' ',')"
REQUIREMENT="${PACKAGE}${EXTRAS:+[${EXTRAS}]}"
# var_proximo_version pins a release; unset, the latest. var_proximo_wheels names a folder of built
# wheels by URL, to install a build that is not released: the wheel of this package and version. The
# update (ct/proximo.sh, update_script) takes the same two variables, with the same rule.
PROXIMO_VERSION="${var_proximo_version:-$(get_latest_github_release "john-broadway/proximo")}"
if [[ -n "${var_proximo_wheels:-}" ]]; then
  PACKAGE_SPEC="${REQUIREMENT} @ ${var_proximo_wheels%/}/${PACKAGE//-/_}-${PROXIMO_VERSION}-py3-none-any.whl"
else
  PACKAGE_SPEC="${REQUIREMENT}==${PROXIMO_VERSION}"
fi
msg_info "Installing ${REQUIREMENT} ${PROXIMO_VERSION}"
# Debian 13 ships Python 3.13; the venv is built on it on purpose. A uv-managed interpreter lands
# under /root, which the service user cannot traverse and ProtectHome hides (203/EXEC, found live).
$STD uv venv --python /usr/bin/python3 /opt/proximo
$STD uv pip install --python /opt/proximo/bin/python "${PACKAGE_SPEC}"
echo "${PROXIMO_VERSION}" >~/.proximo
msg_ok "Installed ${REQUIREMENT} ${PROXIMO_VERSION}"

msg_info "Configuring Proximo"
# The service user, the posture of packaging/optional-daemon-mode.service.example.
id -u proximo &>/dev/null || useradd --system --home-dir /var/lib/proximo --shell /usr/sbin/nologin --user-group proximo
mkdir -p /etc/proximo
# The folders of the proximo user: the served file (arm and disarm replace it there) and the ledger.
install -d -m 750 -o proximo -g proximo /var/lib/proximo /var/log/proximo
# What this install holds, for the update: it installs the same package with the same doors.
cat <<EOF >/etc/proximo/install
products=${PRODUCTS}
doors=${DOORS}
EOF
LOCAL_IP="$(hostname -I | awk '{print $1}')"
# The sites file: one table for each remote. The host part of the install writes the address
# of the host into the PVE table, and makes its read token. A table of another product is a comment:
# its token is made on the host of that product (SETUP.md, Step 2). The PVE table is the last table,
# so the lines the host part adds to the end of the file are lines of that table.
{
  echo "# Proximo, the remotes of this container. Edit, then restart the doors that are on."
  for word in $PRODUCTS; do
    [[ "$word" == pve ]] && continue
    case "$word" in pbs) port=8007 ;; pmg) port=8006 ;; pdm) port=8443 ;; esac
    cat <<EOF
#
# Remove the '# ' of these lines when the token of ${word^^} is in the container:
# [sites.home.${word}]
# product         = "${word}"
# base_url        = "https://${word}.example.com:${port}/api2/json"
# token_path      = "/var/lib/proximo/${word}.served"
# readonly_source = "/etc/proximo/${word}-read.token"
EOF
  done
  if [[ " $PRODUCTS " == *" pve "* ]]; then
    cat <<EOF
#
[sites.home.main]
product         = "pve"
base_url        = "https://pve.example.com:8006/api2/json"
token_path      = "/var/lib/proximo/pve.served"
readonly_source = "/etc/proximo/pve-read.token"
EOF
  fi
} >/etc/proximo/sites.toml
# root owns the sites file and proximo reads it: the user that serves the doors cannot rewrite its own
# remote (its URL, its arm, its rules).
chown root:proximo /etc/proximo/sites.toml
chmod 640 /etc/proximo/sites.toml
cat <<EOF >/etc/proximo/proximo.env
# Proximo, this container. Edit, then restart the doors that are on.
#
# --- Proxmox connection --------------------------------------------------------------
# Each remote is one table of the sites file.
PROXIMO_SITES=/etc/proximo/sites.toml
#
# --- PROVE ledger --------------------------------------------------------------------
# The ledger: hash-chained and keyed. The file and its key keep their names (audit.log, audit.key), so an
# install of an earlier release keeps its ledger. By default its key, the estate memory and the store
# sit beside it. A log folder is copied and shipped, so they are kept in the proximo user's folder.
PROXIMO_LEDGER_LOG=/var/log/proximo/audit.log
PROXIMO_LEDGER_KEY_PATH=/var/lib/proximo/audit.key
PROXIMO_MEMORY_PATH=/var/lib/proximo/memory.db
PROXIMO_STORE_DIR=/var/lib/proximo/store
EOF
# The env file names paths and holds no secret. The proximo user reads it, so the shell door below
# runs with the configuration of the doors.
chown root:proximo /etc/proximo/proximo.env
chmod 640 /etc/proximo/proximo.env
# The shell door, on the PATH that `pct exec` uses too. It runs as the proximo user with the
# configuration of the doors: a door run as root would make ledger files that a door cannot write.
cat <<'EOF' >/usr/bin/proximo-shell
#!/bin/sh
# proximo-shell in this container: the shell door as the proximo user, with the configuration of the doors.
cd /var/lib/proximo || exit 3
if [ "$(id -u)" = 0 ]; then
  exec runuser -u proximo -- env PROXIMO_ENV_FILE=/etc/proximo/proximo.env /opt/proximo/bin/proximo-shell "$@"
fi
exec env PROXIMO_ENV_FILE=/etc/proximo/proximo.env /opt/proximo/bin/proximo-shell "$@"
EOF
chmod 755 /usr/bin/proximo-shell
ln -sf proximo-shell /usr/bin/proximo   # the short name of the shell door
msg_ok "Configured Proximo"

# Each chosen network door: its bearer token, its lines of the env file, and its unit, on.
for door in $DOORS; do
  case "$door" in
  mcp-http) prefix=MCP_HTTP port=41243 title="MCP over Streamable HTTP" path=/mcp ;;
  rest) prefix=REST port=41242 title="REST" path=/ ;;
  a2a) prefix=A2A port=41241 title="A2A" path=/ ;;
  esac
  msg_info "Turning on the ${title} door"
  (umask 077 && openssl rand -hex 32 >"/etc/proximo/${door}-bearer.token")
  chown proximo:proximo "/etc/proximo/${door}-bearer.token"
  cat <<EOF >>/etc/proximo/proximo.env
#
# --- ${title} ---
# Endpoint: http://${LOCAL_IP}:${port}${path}  Bearer: the contents of ${door}-bearer.token
PROXIMO_${prefix}_HOST=0.0.0.0
PROXIMO_${prefix}_PORT=${port}
PROXIMO_${prefix}_TOKEN_FILE=/etc/proximo/${door}-bearer.token
# Host-header allowlist (DNS-rebind guard): this container's address and name. Add every name you
# reach it by; loopback stays so in-container checks work.
PROXIMO_${prefix}_ALLOWED_HOSTS=${LOCAL_IP},$(hostname),localhost,127.0.0.1
EOF
  cat <<EOF >"/etc/systemd/system/proximo-${door}.service"
[Unit]
Description=Proximo, the ${title} door
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=proximo
Group=proximo
EnvironmentFile=/etc/proximo/proximo.env
ExecStart=/opt/proximo/bin/proximo-${door}
Restart=on-failure
RestartSec=5
# Least privilege, as packaging/optional-daemon-mode.service.example; the two directories are owned
# by the proximo user, and are the only writable paths.
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
StateDirectory=proximo
StateDirectoryMode=0750
LogsDirectory=proximo
LogsDirectoryMode=0750

[Install]
WantedBy=multi-user.target
EOF
  systemctl enable -q --now "proximo-${door}"
  msg_ok "Turned on the ${title} door"
done

motd_ssh
customize
# `customize` writes the command `update` of this container. When the engine cannot be fetched, that command
# fetches ct/proximo.sh itself and runs the answer: a failed fetch is an empty script, which ends 0. Here
# the failed fetch ends the command with a failure. The engine keeps this file on an update.
# shellcheck disable=SC2016  # the text of a file, not run here
_fetch='  bash -c "$(curl -fsSL "${COMMUNITY_SCRIPTS_URL}/ct/${UPDATE_SCRIPT_NAME}.sh")"'
# shellcheck disable=SC2016
_checked_fetch='  _cs_script="$(curl -fsSL "${COMMUNITY_SCRIPTS_URL}/ct/${UPDATE_SCRIPT_NAME}.sh")" || {
    echo "The update script could not be fetched. Nothing is changed. Check the network, then run update again." >&2
    exit 1
  }
  bash -c "$_cs_script"'
_update="$(cat /usr/bin/update 2>/dev/null || true)"
if [[ "$_update" == *"$_fetch"* ]]; then
  printf '%s\n' "${_update/"$_fetch"/"$_checked_fetch"}" >/usr/bin/update
else
  msg_warn "The command update has another form: when its script cannot be fetched, it can end 0 with nothing changed"
fi
cleanup_lxc
