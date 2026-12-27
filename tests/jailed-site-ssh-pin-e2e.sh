#!/usr/bin/env bash
# Regression pin for cPanel-style per-site Linux user isolation and namespace
# jails for SSH (`bwrap`) and browser site terminals (`unshare` + `pivot_root`).
#
# Pure source analysis: no box, no network, no DB, no real Linux accounts.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

code() { sed 's://.*$::' "$1" | awk '/^#\[cfg\((.*[^A-Za-z0-9_])?test([^A-Za-z0-9_].*)?\)\]/ { exit } { print }'; }
flat() { code "$1" | tr -d ' \t\n'; }

must_contain() {
  local haystack="$1" needle="$2" desc="$3"
  local flat_needle
  flat_needle=$(printf '%s' "$needle" | tr -d ' \t\n')
  case "$haystack" in
    *"$flat_needle"*) ok "$desc" ;;
    *) bad "$desc — missing: $needle" ;;
  esac
}

must_not_contain() {
  local haystack="$1" needle="$2" desc="$3"
  local flat_needle
  flat_needle=$(printf '%s' "$needle" | tr -d ' \t\n')
  case "$haystack" in
    *"$flat_needle"*) bad "$desc — forbidden pattern present: $needle" ;;
    *) ok "$desc" ;;
  esac
}

AGENT_MAIN=panel/agent/src/main.rs
AGENT_JAIL=panel/agent/src/services/site_jail.rs
AGENT_SFTP=panel/agent/src/services/sftp_accounts.rs
AGENT_TERM=panel/agent/src/routes/terminal.rs
AGENT_WORKERS=panel/agent/src/services/site_workers.rs
AGENT_UNIT=panel/agent/dockpanel-agent.service
BE_TERM=panel/backend/src/routes/terminal.rs
BE_SITES=panel/backend/src/routes/sites.rs
BE_STAGING=panel/backend/src/routes/staging.rs
BE_MIGRATION=panel/backend/src/routes/migration.rs

for f in "$AGENT_MAIN" "$AGENT_JAIL" "$AGENT_SFTP" "$AGENT_TERM" "$AGENT_WORKERS" "$AGENT_UNIT" "$BE_TERM" "$BE_SITES" "$BE_STAGING" "$BE_MIGRATION"; do
  [ -f "$f" ] || { echo "missing $f"; exit 1; }
done

MAIN_FLAT=$(flat "$AGENT_MAIN")
JAIL_FLAT=$(flat "$AGENT_JAIL")
SFTP_FLAT=$(flat "$AGENT_SFTP")
ATERM_FLAT=$(flat "$AGENT_TERM")
WORKERS_FLAT=$(flat "$AGENT_WORKERS")
UNIT_CODE=$(cat "$AGENT_UNIT")
BTERM_FLAT=$(flat "$BE_TERM")
BSITES_FLAT=$(flat "$BE_SITES")
BSTAGING_FLAT=$(flat "$BE_STAGING")
BMIG_FLAT=$(flat "$BE_MIGRATION")

echo "── A: browser terminal refuses shared web user and enters namespace jail ──"
must_contain "$BTERM_FLAT" 'SELECTs.domain,s.sftp_uidFROMsitessWHERE' \
  "backend ws_token checks sftp_uid before minting a site ticket"
must_contain "$BTERM_FLAT" 'Some((d,Some(_)))=>Some(d)' \
  "backend ws_token only mints site tickets for isolated sites"
must_contain "$ATERM_FLAT" 'if!user.dedicated{' \
  "agent open_pty_shell refuses non-dedicated site users"
must_contain "$ATERM_FLAT" 'site_jail::prepare_terminal_jail(' \
  "agent prepares terminal jail before fork"
ENTER_POS=$(printf '%s' "$ATERM_FLAT" | grep -bo 'site_jail::enter_terminal_jail(' | head -1 | cut -d: -f1)
SETGID_POS=$(printf '%s' "$ATERM_FLAT" | grep -bo 'libc::setgid(gid)!=0' | head -1 | cut -d: -f1)
if [ -n "$ENTER_POS" ] && [ -n "$SETGID_POS" ] && [ "$ENTER_POS" -lt "$SETGID_POS" ]; then
  ok "agent enters terminal namespace jail before dropping privileges"
else
  bad "agent does not enter terminal namespace jail before setgid"
fi
must_not_contain "$ATERM_FLAT" '"--restricted"' \
  "agent site terminal no longer relies on escapable bash --restricted"
must_contain "$UNIT_CODE" 'RestrictNamespaces=~user' \
  "dockpanel-agent.service keeps RestrictNamespaces=~user"
must_contain "$UNIT_CODE" 'ProtectHostname=yes' \
  "dockpanel-agent.service keeps ProtectHostname=yes"

echo
echo "── B: SSH keys live under /etc/ssh/dockpanel-keys (0711), never /etc/dockpanel ──"
must_contain "$SFTP_FLAT" 'pubconstSFTP_KEYS_DIR:&str="/etc/ssh/dockpanel-keys";' \
  "SFTP_KEYS_DIR moved to /etc/ssh/dockpanel-keys"
must_contain "$SFTP_FLAT" 'Permissions::from_mode(0o711)' \
  "SFTP_KEYS_DIR is set to 0711 so sshd traverses without listing"
must_contain "$SFTP_FLAT" 'LEGACY_SFTP_KEYS_DIR' \
  "legacy /etc/dockpanel/sftp-keys entries are cleaned up"

echo
echo "── C: Match Group enforces key-only auth and ForceCommand --ssh-jail ──"
must_contain "$SFTP_FLAT" 'PasswordAuthenticationno' \
  "Match Group dockpanel_ssh_sites disables password auth"
must_contain "$SFTP_FLAT" 'KbdInteractiveAuthenticationno' \
  "Match Group dockpanel_ssh_sites disables keyboard-interactive auth"
must_contain "$SFTP_FLAT" 'ForceCommand/usr/local/bin/dockpanel-agent--ssh-jail' \
  "Match Group dockpanel_ssh_sites forces dockpanel-agent --ssh-jail"
must_contain "$SFTP_FLAT" '.args(["-r",SSH_SHELL_GROUP])' \
  "dockpanel_ssh_sites is created as a system group (-r) so it never takes the next site GID"
must_not_contain "$SFTP_FLAT" '"/bin/rbash"' \
  "set_shell_access never configures /bin/rbash (breaks ForceCommand)"
must_contain "$MAIN_FLAT" 'services::site_jail::SSH_JAIL_FLAG' \
  "agent main.rs dispatches --ssh-jail"

echo
echo "── D: site_jail.rs enforces non-root bwrap jail, ownership check, and synthetic passwd ──"
must_contain "$JAIL_FLAT" 'uid==0||euid==0||gid==0||egid==0||uid<1000' \
  "run_ssh_jail refuses root, system uids, and mismatched ids"
must_contain "$JAIL_FLAT" 'verify_site_dir_ownership' \
  "site_jail verifies non-symlink directory ownership"
must_contain "$JAIL_FLAT" 'synthetic_passwd' \
  "site_jail builds synthetic /etc/passwd hiding other accounts"
must_contain "$JAIL_FLAT" 'synthetic_group' \
  "site_jail builds synthetic /etc/group hiding other groups"
must_contain "$JAIL_FLAT" 'SshTargetCommand::Sftp' \
  "site_jail routes SFTP subsystem requests into bwrap"
must_contain "$JAIL_FLAT" '"--".into()' \
  "site_jail separates bwrap flags from target command with --"
must_not_contain "$JAIL_FLAT" 'CLONE_NEWUTS' \
  "enter_terminal_jail omits CLONE_NEWUTS under ProtectHostname=yes"

echo
echo "── E: 0750 site boundary, 0600 .env, and socket worker UMask handover ──"
must_contain "$SFTP_FLAT" 'close_site_root(site_dir).await?;' \
  "provision_files closes the site root to 0750"
must_contain "$SFTP_FLAT" 'constSITE_ROOT_CLOSED:u32=0o750;' \
  "close_site_root locks site root to 0750"
must_contain "$SFTP_FLAT" 'args(["0600",&env_path])' \
  "tighten_site_env_files tightens regular .env files to 0600"
must_contain "$WORKERS_FLAT" '"UMask=0007"' \
  "site_workers sets UMask=0007 for isolated socket workers"
must_contain "$WORKERS_FLAT" '"UMask=0077"' \
  "site_workers sets UMask=0077 for shared web user socket workers"
must_contain "$WORKERS_FLAT" 'prepare_socket_parent(&site_dir,rel_sock,user,group,web_user,true)?;' \
  "set_run_user updates socket dir ownership/mode and unlinks stale sockets"

echo
echo "── F: all 4 site-creating paths auto-provision isolated accounts ──"
CREATE_COUNT=$(grep -c 'own_account_for_new_site(' "$BE_SITES" || true)
if [ "$CREATE_COUNT" -ge 3 ]; then
  ok "sites.rs defines and calls own_account_for_new_site on create, runtime switch, and clone"
else
  bad "sites.rs missing own_account_for_new_site calls (found $CREATE_COUNT)"
fi
must_contain "$BSTAGING_FLAT" 'own_account_for_new_site(' \
  "staging creation auto-provisions an isolated account"
must_contain "$BMIG_FLAT" 'own_account_for_new_site(' \
  "site migration auto-provisions an isolated account"

echo
if [ "$FAIL" -eq 0 ]; then
  printf '\033[0;32mPASS %d  FAIL 0\033[0m\n' "$PASS"
else
  printf '\033[0;31mPASS %d  FAIL %d\033[0m\n' "$PASS" "$FAIL"
fi
exit $((FAIL > 0))
