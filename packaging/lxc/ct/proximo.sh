#!/usr/bin/env bash
# Proximo as an LXC on your Proxmox host, one line. Runs on the community-scripts engine
# (github.com/community-scripts/core, MIT) pointed at Proximo's own tree: the engine builds the
# container, then runs install/proximo-install.sh inside it. This script is NOT listed by
# community-scripts, and nothing is posted to their telemetry: the senders are overridden below.
COMMUNITY_SCRIPTS_URL="${COMMUNITY_SCRIPTS_URL:-https://raw.githubusercontent.com/john-broadway/proximo/main/packaging/lxc}"
DIAGNOSTICS=no
# The engine is pinned to a commit, because it runs as root on the PVE node. It moves only by a
# deliberate change here (community-scripts/core @ 9df6b19; it accepts PVE 9.0 to 9.3).
# Set COMMUNITY_SCRIPTS_CORE_URL to try a newer one.
COMMUNITY_SCRIPTS_CORE_URL="${COMMUNITY_SCRIPTS_CORE_URL:-https://raw.githubusercontent.com/community-scripts/core/9df6b195f5f35e4610447dd5efe030596dd91b0f}"
# A local engine only from COMMUNITY_SCRIPTS_CORE_DIR, or beside this script when it runs from a file.
# Run as `bash -c "$(curl ...)"`, this script has no file, and a path from the current folder could
# name any file there.
if [[ -n "${COMMUNITY_SCRIPTS_CORE_DIR:-}" ]]; then
  _cs_boot="${COMMUNITY_SCRIPTS_CORE_DIR}/core/build.func"
elif [[ -f "${BASH_SOURCE[0]:-}" ]]; then
  _cs_boot="$(dirname "${BASH_SOURCE[0]}")/../../core/core/build.func"
else
  _cs_boot=""
fi
if [[ -n "$_cs_boot" && -f "$_cs_boot" ]]; then
  source "$_cs_boot"
else
  source <(curl -fsSL "${COMMUNITY_SCRIPTS_CORE_URL}/core/build.func")
fi
# Fail closed if the engine ever stops defining what is overridden below: a rename upstream would
# otherwise turn an override into a no-op with nothing failing.
for _fn in diagnostics_check diagnostics_menu _tm_send post_to_api post_to_api_vm post_progress_to_api post_update_to_api \
  post_tool_to_api post_addon_to_api runtime_script_status_guard check_breaking_change_guard get_header; do
  declare -F "$_fn" >/dev/null || { echo "Refusing to run: the engine no longer defines $_fn; review the overrides in this script first." >&2; exit 1; }
done
# The engine's host preflight asks about diagnostics and reads /usr/local/community-scripts/diagnostics;
# both override the env. Proximo is not in their catalog, so nothing of this install belongs in
# their API: no prompt, no host file written, no send, from the host or the container.
# shellcheck disable=SC2034  # the engine exports DIAGNOSTICS into the container
diagnostics_check() { DIAGNOSTICS=no; }
# The settings menu's diagnostics item: it sets DIAGNOSTICS=yes and edits the host file. Here it says no.
# shellcheck disable=SC2034  # the engine exports DIAGNOSTICS into the container
diagnostics_menu() {
  DIAGNOSTICS=no
  whiptail --title "DIAGNOSTIC SETTINGS" --msgbox "Proximo sends no diagnostics. This setting has no choice here." 8 58
}
_tm_send() { :; }; post_to_api() { :; }; post_to_api_vm() { :; }; post_progress_to_api() { :; }
post_update_to_api() { :; }; post_tool_to_api() { :; }; post_addon_to_api() { :; }
# Two more calls leave the host on install and on update: the catalog status guard and the
# breaking-change advisory, both GETs to community-scripts hosts carrying the slug. Proximo is
# not in that catalog, so neither answer applies here.
runtime_script_status_guard() { return 0; }
check_breaking_change_guard() { return 0; }
# The banner. The engine keeps banners in its own repo. It fetches them with curl's errors on the
# terminal, and it caches a copy on the host. This one lives here, so nothing is fetched or written.
get_header() {
  cat <<'PROXIMO_BANNER'
 ____                _
|  _ \ _ __ _____  _(_)_ __ ___   ___
| |_) | '__/ _ \ \/ / | '_ ` _ \ / _ \
|  __/| | | (_) >  <| | | | | | | (_) |
|_|   |_|  \___/_/\_\_|_| |_| |_|\___/
    Win the crowd, Win your freedom
PROXIMO_BANNER
}
# Copyright (c) 2026 John Broadway
# Author: John Broadway (john-broadway)
# License: AGPL-3.0-or-later | https://github.com/john-broadway/proximo/raw/main/LICENSE
# Source: https://github.com/john-broadway/proximo

APP="Proximo"
var_tags="${var_tags:-proxmox;mcp;ai}"
var_cpu="${var_cpu:-2}"
var_ram="${var_ram:-1024}"
var_disk="${var_disk:-6}"
var_os="${var_os:-debian}"
var_version="${var_version:-13}"
var_unprivileged="${var_unprivileged:-1}"

header_info "$APP"
variables
color
catch_errors

function update_script() {
  header_info
  check_container_storage
  check_container_resources

  if [[ ! -d /opt/proximo ]]; then
    msg_error "No ${APP} Installation Found!"
    exit 1
  fi

  # var_proximo_version and var_proximo_wheels name a build, as they do for the install
  # (install/proximo-install.sh): the update installs it, also when the container has a newer version. With
  # neither, the update takes the latest release when it is newer. uv keeps an installed package of the same
  # version and address, so a named build is installed again: wheels can be built twice with one version.
  local version rc=0 again=()
  if [[ -n "${var_proximo_wheels:-}${var_proximo_version:-}" ]]; then
    version="${var_proximo_version:-$(get_latest_github_release "john-broadway/proximo")}"
  elif check_for_gh_release "proximo" "john-broadway/proximo"; then
    version="${CHECK_UPDATE_RELEASE#v}"
  else
    # 1 is "no update". Anything else is the check itself failing: 6 DNS, 22 empty answer,
    # 250 no releases. It must not read as "up to date" on a silent, unattended run.
    rc=$?; [[ $rc -eq 1 ]] || exit "$rc"
    exit
  fi

  # The same package with the same doors as the install: /etc/proximo/install says which.
  local products doors package extras word list spec
  if [[ -f /etc/proximo/install ]]; then
    products="$(sed -n 's/^products=//p' /etc/proximo/install)"
    doors="$(sed -n 's/^doors=//p' /etc/proximo/install)"
  else
    # An install with no such file put in proximo-proxmox with the MCP door on.
    products="pve pbs pmg pdm" doors="mcp-http"
    printf 'products=%s\ndoors=%s\n' "$products" "$doors" >/etc/proximo/install
  fi
  for word in ${products:-pve}; do [[ "$word" =~ ^(pve|pbs|pmg|pdm)$ ]] || { msg_error "Unknown product in /etc/proximo/install: ${word}"; exit 1; }; done
  for word in $doors; do [[ "$word" =~ ^(mcp-http|rest|a2a)$ ]] || { msg_error "Unknown door in /etc/proximo/install: ${word}"; exit 1; }; done
  read -r -a list <<<"${products:-pve}"
  if [[ ${#list[@]} -eq 1 ]]; then package="proximo-${list[0]}"; else package="proximo-proxmox"; fi
  extras="$(echo "$doors" | tr ' ' ',')"
  if [[ -n "${var_proximo_wheels:-}" ]]; then
    spec="${package}${extras:+[${extras}]} @ ${var_proximo_wheels%/}/${package//-/_}-${version}-py3-none-any.whl"
  else
    spec="${package}${extras:+[${extras}]}==${version}"
  fi
  [[ -z "${var_proximo_wheels:-}${var_proximo_version:-}" ]] || again=(--reinstall-package "$package")
  # A stop that fails, a signal or a lost session ends the script between the stop and the start of the doors.
  # So the end of the script starts them, before the end of the engine.
  doors_down="$doors"
  eval "set -- $(trap -p EXIT)"
  # shellcheck disable=SC2154  # doors_rc is set in the text of the trap
  trap 'doors_rc=$?; set +Ee; trap - ERR
    for word in $doors_down; do systemctl start "proximo-${word}"; done
    (exit "$doors_rc"); '"${3:-}" EXIT
  for word in $doors; do systemctl stop "proximo-${word}"; done
  msg_info "Updating ${APP} to ${version}"
  $STD uv pip install --python /opt/proximo/bin/python "${again[@]}" "$spec" || rc=$?
  if [[ $rc -ne 0 ]]; then
    # The version on record stays. `return`, not `exit`: the engine's ERR trap then shows what uv said,
    # and ends the script with this code.
    for word in $doors; do
      systemctl start "proximo-${word}" || msg_error "The ${word} door did not start: journalctl -u proximo-${word}"
    done
    doors_down=""
    msg_error "The update to ${version} failed: correct what uv says, then run the update again"
    return "$rc"
  fi
  echo "$version" >~/.proximo
  msg_ok "Updated ${APP} to ${version}"
  for word in $doors; do systemctl start "proximo-${word}" || true; done
  doors_down=""
  # A door that refuses its settings ends a moment after systemd started it, and systemd starts it again after 5
  # seconds. So each door must run at each look of 10 seconds. A new version can refuse the settings of an old one.
  local down=""
  for _ in ${doors:+1 2 3 4 5 6 7 8 9 10}; do
    sleep 1
    for word in $doors; do
      [[ " $down " == *" $word "* ]] || systemctl is-active --quiet "proximo-${word}" || down+=" $word"
    done
  done
  for word in $down; do
    msg_error "The ${word} door does not run with ${version}. It says:"
    journalctl -u "proximo-${word}" -n 20 -o cat --no-pager | grep "^proximo-${word}:" | tail -n 1 || true
  done
  if [[ -n "$down" ]]; then
    msg_error "Correct the settings in /etc/proximo, then start the door: systemctl restart${down// / proximo-}"
    exit 1
  fi
  msg_ok "Updated successfully!"
  exit
}

# The remote of the sites file is this host: its address, its name, and its CA when the
# node serves the certificate that the cluster CA signs. A node with its own certificate (ACME or
# uploaded) gets no ca_bundle line: the operator pins that certificate (SETUP.md, Step 3).
function point_at_this_host() {
  local addr node
  [[ " ${var_proximo_products:-pve} " == *" pve "* ]] || return 0
  node="$(hostname)"
  # The address of the node's own name: PVE puts it in the certificate of the node, so TLS holds
  # against the CA pushed below. The bridge's address is the second choice. A command that
  # finds nothing ends with `|| true`: the engine's ERR trap ends the script on any failure.
  addr="$(getent ahostsv4 "$node" 2>/dev/null | awk 'NR==1 {print $1}' || true)"
  [[ -n "$addr" && "$addr" != 127.* ]] || addr="$(ip -4 -o addr show dev "${BRG:-vmbr0}" 2>/dev/null | awk 'NR==1 {sub(/\/.*/, "", $4); print $4}' || true)"
  if [[ -z "$addr" ]]; then
    msg_error "No IPv4 address found for ${node}: set base_url in /etc/proximo/sites.toml of container ${CTID} by hand"
    return 0
  fi
  # Each step below is guarded: the container is built, and the engine's ERR trap offers to remove
  # a container that failed. A step here that fails says so and leaves the container.
  msg_info "Pointing Proximo at this host (${addr})"
  if ! pct exec "$CTID" -- sed -i "s#^base_url .*#base_url        = \"https://${addr}:8006/api2/json\"#" /etc/proximo/sites.toml ||
    ! pct exec "$CTID" -- sh -c "echo 'default_node    = \"${node}\"' >>/etc/proximo/sites.toml"; then
    msg_error "Could not write the sites file: set base_url and default_node in /etc/proximo/sites.toml of container ${CTID} by hand"
    return 0
  fi
  if [[ ! -f /etc/pve/local/pveproxy-ssl.pem && -f /etc/pve/pve-root-ca.pem ]]; then
    if ! pct push "$CTID" /etc/pve/pve-root-ca.pem /etc/proximo/pve-root-ca.pem --perms 0644 ||
      ! pct exec "$CTID" -- sh -c "echo 'ca_bundle       = \"/etc/proximo/pve-root-ca.pem\"' >>/etc/proximo/sites.toml"; then
      msg_error "Could not give the container this cluster's CA: copy /etc/pve/pve-root-ca.pem into it and set ca_bundle"
    fi
  fi
  msg_ok "Pointed Proximo at this host (${addr})"
  # A door that is on reads the sites file at start. A unit of type simple says it started before
  # the door has read anything, and the unit restarts a door that fails after 5 seconds: so the
  # check is the unit's state after one restart would have come, with no restart counted.
  local door
  for door in ${var_proximo_doors:-}; do
    pct exec "$CTID" -- systemctl restart "proximo-${door}" || true
  done
  [[ -n "${var_proximo_doors:-}" ]] && sleep 8
  for door in ${var_proximo_doors:-}; do
    if pct exec "$CTID" -- systemctl is-active -q "proximo-${door}" &&
      [[ "$(pct exec "$CTID" -- systemctl show -p NRestarts --value "proximo-${door}" 2>/dev/null || true)" == 0 ]]; then
      msg_ok "The ${door} door is on"
    else
      msg_error "The ${door} door did not start: pct exec ${CTID} -- journalctl -u proximo-${door}"
    fi
  done
}

# The read token of this container, made here on the host as the install runs: root runs only what
# this script says, never a step that the container printed. The token has the container's name, so
# two containers on one host never rotate each other's token. The secret goes from PVE into a private
# file on the host, into the container, and the host copy is removed. var_proximo_token=no skips it.
# Called in an `if`: a failure here ends this function, and leaves the container.
function make_read_token() {
  local user="proximo@pve" name="ct${CTID}-read" tmp rc
  local authid="${user}!${name}"
  [[ "${var_proximo_token:-yes}" == "yes" && " ${var_proximo_products:-pve} " == *" pve "* ]] || return 0
  msg_info "Making the read token ${authid} (PVEAuditor on /)"
  pvesh get "/access/users/${user}" >/dev/null 2>&1 ||
    pveum user add "$user" --comment 'Proximo (least-privilege)' || return 1
  pvesh delete "/access/users/${user}/token/${name}" >/dev/null 2>&1 || true
  tmp="$(mktemp)" || return 1
  # Ctrl-C or a kill between here and the shred leaves no copy of the secret on the host.
  trap 'shred -u "$tmp" 2>/dev/null; trap - INT TERM; exit 130' INT TERM
  # The secret is in PVE's answer and goes only into the file: never an argument, never the terminal.
  if ! pvesh create "/access/users/${user}/token/${name}" --privsep 1 --expire 0 --output-format json |
    python3 -c 'import json,sys; print(sys.argv[1] + "=" + json.load(sys.stdin)["value"], end="")' "$authid" >"$tmp" ||
    [[ ! -s "$tmp" ]]; then
    shred -u "$tmp" 2>/dev/null
    trap - INT TERM
    # PVE may hold a token whose secret was not captured: remove it.
    pvesh delete "/access/users/${user}/token/${name}" >/dev/null 2>&1 || true
    return 1
  fi
  # A privilege-separated token can do what the token AND its user may: both get the role.
  pveum acl modify / --tokens "$authid" --roles PVEAuditor &&
    pveum acl modify / --users "$user" --roles PVEAuditor &&
    pct push "$CTID" "$tmp" /etc/proximo/pve-read.token --perms 0600 \
      --user "$(pct exec "$CTID" -- id -u proximo)" --group "$(pct exec "$CTID" -- id -g proximo)" &&
    pct exec "$CTID" -- install -m 600 -o proximo -g proximo /etc/proximo/pve-read.token /var/lib/proximo/pve.served
  rc=$?
  shred -u "$tmp"
  trap - INT TERM
  if [[ $rc -ne 0 ]]; then
    # No copy of the secret is left: remove the token and its grant, so nothing dangles.
    pveum acl delete / --tokens "$authid" --roles PVEAuditor >/dev/null 2>&1 || true
    pvesh delete "/access/users/${user}/token/${name}" >/dev/null 2>&1 || true
    return 1
  fi
  msg_ok "Made the read token ${authid}: it is in container ${CTID}, and this host keeps no copy"
}

# The write token of this container, made here on the host when var_proximo_write names a scope. IT
# STAYS ON THIS HOST, root only, in the folder of `proximo-shell mint` ($HOME/.config/proximo). The
# container gets only its SHA-256 (`arm_sha256` in its sites file), so nothing in the container can arm
# it. The token is made EXPIRED: arming gives it two hours at PVE (`pvesh set ... --expire`) and pipes it
# in (`proximo-shell arm --token-stdin`); disarming takes it out and expires it again. A copy taken while
# armed dies at the disarm, or after the two hours. The token gets the role on the scope and PVEAuditor on
# `/`, so reads still work while it is served. The pool gets PVEAuditor too,
# because an ACL on a deeper path replaces what the token inherits from `/` (mint.py says why). The user gets the same grants: a
# --privsep token can do only what the token AND its user may.
# Called in an `if`: a failure, Ctrl-C or a kill removes the token's grants, the token and its file.
# WRITE_MADE says that THIS run made the token, and only the last line sets it to yes. A file at the
# token's path does not say it: a container that had this id before can have left one.
function make_write_token() {
  WRITE_MADE=no
  local scope="${var_proximo_write:-no}" role="${var_proximo_write_role:-PVEVMAdmin}"
  local user="proximo@pve" name="ct${CTID}-write" dir="${HOME:?}/.config/proximo" digest grant rc=0
  local authid="${user}!${name}" file="${HOME:?}/.config/proximo/pve-ct${CTID}-write.token"
  [[ "$scope" != no && " ${var_proximo_products:-pve} " == *" pve "* ]] || return 0
  local grants=("$scope:$role" "/:PVEAuditor")
  [[ "$scope" == / ]] || grants+=("$scope:PVEAuditor")
  msg_info "Making the write token ${authid} (${role} on ${scope}); it stays on this host"
  pvesh get "/access/roles/${role}" >/dev/null 2>&1 || { msg_error "This host has no role ${role}"; return 1; }
  pvesh get "/access/users/${user}" >/dev/null 2>&1 ||
    pveum user add "$user" --comment 'Proximo (least-privilege)' || return 1
  pvesh delete "/access/users/${user}/token/${name}" >/dev/null 2>&1 || true
  mkdir -p -m 700 "$dir" || return 1
  # The undo: the token's grants first (PVE refuses to delete an ACL entry of a token that is gone), then
  # the token and its file. The user's grants stay: the user is shared by every container on this host,
  # has no password, and grants nothing to a --privsep token that lacks its own grant.
  undo_write_token() {
    for grant in "${grants[@]}"; do
      pveum acl delete "${grant%%:*}" --tokens "$authid" --roles "${grant##*:}" >/dev/null 2>&1 || true
    done
    pvesh delete "/access/users/${user}/token/${name}" >/dev/null 2>&1 || true
    shred -u "$file" 2>/dev/null || true
  }
  trap 'undo_write_token; trap - INT TERM; exit 130' INT TERM
  # The secret is in PVE's answer and goes only into the file: never an argument, never the terminal.
  if ! (umask 077 && pvesh create "/access/users/${user}/token/${name}" --privsep 1 --expire "$(date +%s)" \
    --output-format json |
    python3 -c 'import json,sys; print(sys.argv[1] + "=" + json.load(sys.stdin)["value"], end="")' "$authid" >"$file") ||
    [[ ! -s "$file" ]]; then
    undo_write_token
    trap - INT TERM
    return 1
  fi
  chmod 600 "$file"
  # The digest as Proximo computes it: of the token without white space at its ends (arm.token_sha256).
  digest="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read().strip()).hexdigest())' <"$file")"
  for grant in "${grants[@]}"; do
    pveum acl modify "${grant%%:*}" --tokens "$authid" --roles "${grant##*:}" &&
      pveum acl modify "${grant%%:*}" --users "$user" --roles "${grant##*:}" || { rc=1; break; }
  done
  [[ $rc -eq 0 && "$digest" =~ ^[0-9a-f]{64}$ ]] &&
    pct exec "$CTID" -- sh -c "echo 'arm_sha256      = \"${digest}\"' >>/etc/proximo/sites.toml" || rc=1
  if [[ $rc -ne 0 ]]; then
    undo_write_token
    trap - INT TERM
    return 1
  fi
  trap - INT TERM
  WRITE_MADE=yes
  msg_ok "Made the write token ${authid}: it stays in ${file} on this host; container ${CTID} holds its SHA-256"
}

# What this install holds: the products (one package: proximo-<product>, or proximo-proxmox for more
# than one) and the doors that serve on the network. The shell door is always there; a network door
# is only there when it is chosen. Default Settings and an unattended run take var_proximo_products
# (pve) and var_proximo_doors (none). Advanced Settings asks, before the container is built: the
# install inside the container has no terminal. Products are found, then confirmed; doors are asked.
function choose_proximo() {
  local products="${var_proximo_products:-}" doors="${var_proximo_doors-}" pbs=OFF word
  if [[ "${METHOD:-}" == "advanced" && -t 0 && -z "$products" ]]; then
    grep -qs '^pbs:' /etc/pve/storage.cfg && pbs=ON
    products="$(whiptail --backtitle "Proximo" --title "PRODUCTS" --separate-output --checklist \
      "The Proxmox products Proximo works with. Found on this host: PVE$([[ $pbs == ON ]] && echo ', a PBS storage')." 14 64 4 \
      pve "Proxmox VE (this host)" ON pbs "Proxmox Backup Server" "$pbs" \
      pmg "Proxmox Mail Gateway" OFF pdm "Proxmox Datacenter Manager" OFF 3>&1 1>&2 2>&3)" || { msg_error "Cancelled: nothing was built"; exit 0; }
    [[ -n "$products" ]] || { msg_error "No product chosen: nothing was built"; exit 1; }
  fi
  if [[ "${METHOD:-}" == "advanced" && -t 0 && -z "${var_proximo_doors+set}" ]]; then
    doors="$(whiptail --backtitle "Proximo" --title "DOORS" --separate-output --checklist \
      "The shell door is always installed. Choose the doors that serve on the network; each needs its bearer token." 14 72 3 \
      mcp-http "MCP over HTTP, port 41243" OFF rest "REST, port 41242" OFF a2a "A2A, port 41241" OFF 3>&1 1>&2 2>&3)" || { msg_error "Cancelled: nothing was built"; exit 0; }
  fi
  # One word on each line, each word once, then one line with one space between the words.
  # shellcheck disable=SC2086  # the split into words is the point
  products="$(set -f; printf '%s\n' ${products:-pve} | tr ',' '\n' | sed '/^$/d' | sort -u | paste -sd' ')"
  # shellcheck disable=SC2086
  doors="$(set -f; printf '%s\n' ${doors} | tr ',' '\n' | sed '/^$/d' | sort -u | paste -sd' ')"
  # These words become a package name, unit names and file names: only the known ones pass. The
  # whole line is checked, so no word is expanded by the shell before the check.
  [[ -n "$products" ]] || { msg_error "No product chosen: nothing was built"; exit 1; }
  [[ "$products" =~ ^(pve|pbs|pmg|pdm)( (pve|pbs|pmg|pdm))*$ ]] ||
    { msg_error "Unknown product in: ${products} (pve, pbs, pmg, pdm)"; exit 1; }
  [[ -z "$doors" || "$doors" =~ ^(mcp-http|rest|a2a)( (mcp-http|rest|a2a))*$ ]] ||
    { msg_error "Unknown door in: ${doors} (mcp-http, rest, a2a)"; exit 1; }
  # The write token: where changes may be made. Default Settings and an unattended run make none
  # (var_proximo_write=no); Advanced Settings asks. It is made only for PVE, on this host.
  local write="${var_proximo_write:-}" pool pools
  if [[ "${METHOD:-}" == "advanced" && -t 0 && -z "$write" && " ${products} " == *" pve "* ]]; then
    write="$(whiptail --backtitle "Proximo" --title "CHANGES" --menu \
      "Where may Proximo make changes when you arm it? The write token stays on this host; the container holds only its SHA-256." 15 78 3 \
      no "No changes: read only (arm later by login)" \
      / "Everything on this host" \
      pool "One pool" 3>&1 1>&2 2>&3)" || { msg_error "Cancelled: nothing was built"; exit 0; }
    if [[ "$write" == pool ]]; then
      pools="$(pvesh get /pools --output-format json 2>/dev/null | python3 -c 'import json,sys; print(" ".join(p["poolid"] for p in json.load(sys.stdin)))' || true)"
      [[ -n "$pools" ]] || { msg_error "This host has no pool: choose another scope"; exit 1; }
      # shellcheck disable=SC2046  # one menu item for each pool
      pool="$(whiptail --backtitle "Proximo" --title "POOL" --noitem --menu "The pool Proximo may change." 16 60 6 \
        $(for p in $pools; do printf '%s . ' "$p"; done) 3>&1 1>&2 2>&3)" || { msg_error "Cancelled: nothing was built"; exit 0; }
      write="/pool/${pool}"
    fi
  fi
  write="${write:-no}"
  # The scope becomes an ACL path in a command line: only these shapes pass. PVE checks a guest's
  # privileges on /vms/<vmid> or on its pool, never on /nodes/<node>: a node is not a scope here.
  [[ "$write" =~ ^(no|/|/pool/[A-Za-z0-9_][A-Za-z0-9._-]*)$ ]] ||
    { msg_error "var_proximo_write must be no, / or /pool/<name>, not: ${write}"; exit 1; }
  local role="${var_proximo_write_role:-PVEVMAdmin}"
  [[ "$role" =~ ^[A-Za-z][A-Za-z0-9_-]*$ ]] || { msg_error "var_proximo_write_role is not a role name: ${role}"; exit 1; }
  export var_proximo_write="$write" var_proximo_write_role="$role"
  # Exported: the engine runs the install in the container with this environment.
  export var_proximo_products="$products" var_proximo_doors="$doors"
}

start
choose_proximo
build_container
description
point_at_this_host
if ! make_read_token; then
  msg_error "Could not make the read token. The container has none: on this host, run pct exec ${CTID} -- proximo-shell mint pve --ct ${CTID}, read the steps, then run them"
fi
if ! make_write_token; then
  msg_error "Could not make the write token; nothing of it is left. To make it later: pct exec ${CTID} -- proximo-shell mint pve --write --scope ${var_proximo_write} --role ${var_proximo_write_role:-PVEVMAdmin} --ct ${CTID}, read the steps, then run them on this host"
fi
WRITE_FILE="${HOME:?}/.config/proximo/pve-ct${CTID}-write.token"
# make_write_token set WRITE_MADE. A file here that this run did not make is of an earlier container
# with the same id: its scope and its role are not known here.
# A door that is on read the sites file at its start, before `arm_sha256` was written: it starts again.
if [[ "$WRITE_MADE" == yes && -n "${var_proximo_doors:-}" ]]; then
  for door in ${var_proximo_doors}; do pct exec "$CTID" -- systemctl restart "proximo-${door}" || true; done
fi

msg_ok "Completed Successfully!\n"
echo -e "${CREATING}${GN}${APP} setup has been successfully initialized!${CL}"
echo -e "${INFO}${YW}The shell door, from this host:${CL}"
echo -e "${TAB}${BGN}pct exec ${CTID} -- proximo-shell doctor${CL}"
if [[ " ${var_proximo_products} " == *" pve "* && "$WRITE_MADE" == yes ]]; then
  _token="/access/users/proximo@pve/token/ct${CTID}-write"
  echo -e "${INFO}${YW}Turn on changes (${var_proximo_write_role} on ${var_proximo_write}), from this host. The write token stays on this host; this line gives it two hours at PVE and serves it in the container:${CL}"
  echo -e "${TAB}${BGN}pvesh set ${_token} --expire \$(( \$(date +%s) + 7200 )) && pct exec ${CTID} -- proximo-shell arm --token-stdin < ${WRITE_FILE}${CL}"
  echo -e "${INFO}${YW}Turn off changes, from this host (the write token leaves the container, and PVE expires it):${CL}"
  echo -e "${TAB}${BGN}pct exec ${CTID} -- proximo-shell disarm; pvesh set ${_token} --expire \$(date +%s)${CL}"
elif [[ " ${var_proximo_products} " == *" pve "* ]]; then
  echo -e "${INFO}${YW}Turn on changes, from a terminal on this host: log in as a user with a password whose role covers only what may change (root@pam can change everything; SETUP says how). The login lasts two hours:${CL}"
  echo -e "${TAB}${BGN}pct exec ${CTID} -- proximo-shell arm --user <user>@<realm>${CL}"
  echo -e "${INFO}${YW}Turn off changes, from this host:${CL}"
  echo -e "${TAB}${BGN}pct exec ${CTID} -- proximo-shell disarm${CL}"
fi
for door in ${var_proximo_doors:-}; do
  case "$door" in mcp-http) port=41243 path=/mcp ;; rest) port=41242 path=/ ;; a2a) port=41241 path=/ ;; esac
  echo -e "${INFO}${YW}The ${door} door (bearer: /etc/proximo/${door}-bearer.token):${CL}"
  echo -e "${TAB}${GATEWAY}${BGN}http://${IP}:${port}${path}${CL}"
done
if [[ " ${var_proximo_products} " == *" pve "* && "${var_proximo_token:-yes}" == "yes" ]]; then
  echo -e "${INFO}${YW}Check the token from this host:${CL}"
  echo -e "${TAB}${BGN}pveum user token permissions proximo@pve ct${CTID}-read${CL}"
  echo -e "${INFO}${YW}When you destroy the container, remove its token:${CL}"
  echo -e "${TAB}${BGN}pveum acl delete / --tokens 'proximo@pve!ct${CTID}-read' --roles PVEAuditor; pvesh delete /access/users/proximo@pve/token/ct${CTID}-read${CL}"
fi
if [[ "$WRITE_MADE" == yes ]]; then
  echo -e "${INFO}${YW}When you destroy the container, remove its write token, its grants and its file too:${CL}"
  _undo="pveum acl delete ${var_proximo_write} --tokens 'proximo@pve!ct${CTID}-write' --roles ${var_proximo_write_role}"
  _undo+="; pveum acl delete / --tokens 'proximo@pve!ct${CTID}-write' --roles PVEAuditor"
  [[ "${var_proximo_write}" == / ]] || _undo+="; pveum acl delete ${var_proximo_write} --tokens 'proximo@pve!ct${CTID}-write' --roles PVEAuditor"
  echo -e "${TAB}${BGN}${_undo}; pvesh delete /access/users/proximo@pve/token/ct${CTID}-write; shred -u ${WRITE_FILE}${CL}"
  # The user's grant stays after that line (make_write_token says why). It is authority, so it is said.
  # Not for PVEAuditor: each read token of the user needs the audit grant, so no line removes it.
  if [[ "${var_proximo_write_role}" != PVEAuditor ]]; then
    echo -e "${INFO}${YW}The user proximo@pve keeps ${var_proximo_write_role} on ${var_proximo_write} after that: each Proximo container of this host and of its cluster shares that user, and a token can do no more than its user. When no other container uses that role there, remove it too:${CL}"
    echo -e "${TAB}${BGN}pveum acl delete ${var_proximo_write} --users 'proximo@pve' --roles ${var_proximo_write_role}${CL}"
  fi
fi
if [[ "$WRITE_MADE" == no && -f "$WRITE_FILE" ]]; then
  echo -e "${INFO}${YW}This install made no write token. ${WRITE_FILE} is of an earlier container with the id ${CTID}. See the grants of its token (pveum acl delete <path> --tokens 'proximo@pve!ct${CTID}-write' --roles <role> removes one), then remove the token and the file:${CL}"
  echo -e "${TAB}${BGN}pveum acl list | grep 'ct${CTID}-write'${CL}"
  echo -e "${TAB}${BGN}pvesh delete /access/users/proximo@pve/token/ct${CTID}-write; shred -u ${WRITE_FILE}${CL}"
fi
