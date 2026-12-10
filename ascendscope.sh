#!/usr/bin/env bash
#
# ascendscope — multi-method Linux privilege escalation AUDITOR.
#
# Read-only. Enumerates common privilege-escalation vectors and reports
# findings with severity, evidence, and remediation pointers. It does NOT
# exploit, modify, or escalate anything. Intended for authorized security
# testing, CTF labs, and hardening reviews.
#
# Usage:
#   ./ascendscope.sh                # human-readable report
#   ./ascendscope.sh --json         # machine-readable JSON report
#   ./ascendscope.sh --method sudo  # run a single method
#   ./ascendscope.sh --list         # list available methods
#
set -u

VERSION="1.4.0"
FINDINGS=()          # collected finding records (pipe-delimited)
FINDINGS_COUNT=0
JSON_OUT=0
ONLY_METHOD=""
RECIPES=0
GUIDE=0
START_TS=$(date +%s)
USER_NAME=$(id -un)
UID_NUM=$(id -u)
HOST_NAME=$(hostname 2>/dev/null)

# ---------------------------------------------------------------------------
# colors (auto-disabled when not a tty, when NO_COLOR is set, or in --json mode)
# ---------------------------------------------------------------------------
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_DIM=$'\033[2m'
  C_RED=$'\033[31m'
  C_BRED=$'\033[1;31m'
  C_YELLOW=$'\033[33m'
  C_GREEN=$'\033[32m'
  C_CYAN=$'\033[36m'
  C_MAGENTA=$'\033[35m'
else
  C_RESET='' C_BOLD='' C_DIM='' C_RED='' C_BRED='' C_YELLOW='' C_GREEN='' C_CYAN='' C_MAGENTA=''
fi

sev_color() {
  case "$1" in
    CRITICAL) printf '%s' "$C_BRED" ;;
    HIGH)     printf '%s' "$C_RED" ;;
    MEDIUM)   printf '%s' "$C_YELLOW" ;;
    LOW)      printf '%s' "$C_CYAN" ;;
    *)        printf '%s' "$C_RESET" ;;
  esac
}

print_banner() {
  [ "${NO_BANNER:-0}" = "1" ] && return
  local r="$C_RESET" b="$C_BOLD" d="$C_DIM" variant palette c line i=0 art
  # pick a random art variant and a random red-team palette on every run
  variant=$(( RANDOM % 4 ))
  case $(( RANDOM % 3 )) in
    0) palette=(210 203 196 160 124) ;;   # classic red
    1) palette=(214 208 202 196 160) ;;   # ember
    *) palette=(219 213 201 197 161) ;;   # magenta-red
  esac
  if [ ! -t 1 ] || [ -n "${NO_COLOR:-}" ]; then palette=(); fi
  printf "\n"
  case "$variant" in
    0) # figlet small
      art=$(cat <<'EOF'
   _   ___  ___ ___ _  _ ___  ___  ___ ___  ___ ___ 
  /_\ / __|/ __| __| \| |   \/ __|/ __/ _ \| _ \ __|
 / _ \\__ \ (__| _|| .` | |) \__ \ (_| (_) |  _/ _| 
/_/ \_\___/\___|___|_|\_|___/|___/\___\___/|_| |___|
EOF
      )
      ;;
    1) # figlet smslant
      art=$(cat <<'EOF'
   ___   ______________  _____  _____________  ___  ____
  / _ | / __/ ___/ __/ |/ / _ \/ __/ ___/ __ \/ _ \/ __/
 / __ |_\ \/ /__/ _//    / // /\ \/ /__/ /_/ / ___/ _/  
/_/ |_/___/\___/___/_/|_/____/___/\___/\____/_/  /___/  
EOF
      )
      ;;
    2) # figlet slant
      art=$(cat <<'EOF'
    ___   _____ _____________   ______  _____ __________  ____  ______
   /   | / ___// ____/ ____/ | / / __ \/ ___// ____/ __ \/ __ \/ ____/
  / /| | \__ \/ /   / __/ /  |/ / / / /\__ \/ /   / / / / /_/ / __/   
 / ___ |___/ / /___/ /___/ /|  / /_/ /___/ / /___/ /_/ / ____/ /___   
/_/  |_/____/\____/_____/_/ |_/_____//____/\____/\____/_/   /_____/   
EOF
      )
      ;;
    3) # figlet mini
      art=$(cat <<'EOF'
     __ _ _     _  __ _ _  _  _ 
 /\ (_ / |_|\ || \(_ / / \|_)|_ 
/--\__)\_|_| \||_/__)\_\_/|  |_ 
EOF
      )
      ;;
  esac
  while IFS= read -r line; do
    if [ "${#palette[@]}" -gt 0 ]; then
      c=$(printf "\033[38;5;%sm" "${palette[i % ${#palette[@]}]}")
      printf "%s%s%s\n" "$c" "$line" "$r"
    else
      printf "%s\n" "$line"
    fi
    i=$((i + 1))
  done <<< "$art"
  printf "%s  read-only Linux privilege-escalation auditor  ·  v%s%s\n" "$d" "$VERSION" "$r"
  printf "\n"
  printf "%s          [ Made with love by @mkdirlove ]\n"
  printf "\n"
}

# ---------------------------------------------------------------------------
# reporting & string helpers
# ---------------------------------------------------------------------------

# finding <severity> <method> <title> <evidence> <remediation>
finding() {
  local sev="$1" method="$2" title="$3" evidence="$4" remediation="$5"
  # pure-bash sanitize: delimiters -> ';', truncate to 400 chars
  evidence="${evidence//|/;}"
  evidence="${evidence//$'\n'/;}"
  evidence=${evidence:0:400}
  FINDINGS+=("${sev}|${method}|${title}|${evidence}|${remediation}")
  FINDINGS_COUNT=$((FINDINGS_COUNT + 1))
  if [ "$JSON_OUT" -eq 0 ]; then
    printf '  [%s%s%s] %s\n      %sevidence:%s %s\n      %sfix:%s %s\n' \
      "$(sev_color "$sev")" "$sev" "$C_RESET" "$title" \
      "$C_DIM" "$C_RESET" "$evidence" \
      "$C_DIM" "$C_RESET" "$remediation"
  fi
}

note()    { [ "$JSON_OUT" -eq 0 ] && printf '      %s- %s%s\n' "$C_DIM" "$*" "$C_RESET"; }
section() { [ "$JSON_OUT" -eq 0 ] && printf '\n%s%s== %s ==%s\n' "$C_BOLD" "$C_CYAN" "$*" "$C_RESET"; }

have() { command -v "$1" >/dev/null 2>&1; }

# collapse newline-separated stdin into a ';'-joined single line (pure bash)
join_lines() {
  local line out=()
  while IFS= read -r line; do [ -n "$line" ] && out+=("$line"); done
  local IFS=';'
  printf '%s' "${out[*]}"
}

# count non-empty lines from stdin
count_nonempty() { grep -c . || true; }

# world-writable check following symlinks (symlink mode is always 777 and must not count)
ww_file() { [ -f "$1" ] && [ $(( 8#$(stat -L -c %a "$1" 2>/dev/null || echo 0) & 2 )) -ne 0 ]; }
ww_dir()  { [ -d "$1" ] && [ $(( 8#$(stat -L -c %a "$1" 2>/dev/null || echo 0) & 2 )) -ne 0 ]; }

# check special permission bits without forking find: has_special_perm <file> <mask>
has_special_perm() {
  [ -e "$1" ] || return 1
  [ $(( 8#$(stat -L -c %a "$1" 2>/dev/null || echo 0) & $2 )) -ne 0 ]
}

# minimal JSON string escaping
json_esc() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\r//g'; }

# shared GTFOBins-style binary list
GTFO_BINARIES='vim vi nano less more man awk find nmap env python python2 python3 perl ruby lua tclsh node php tar cp mv chmod chown dd tee tcpdump file ftp rsync git ssh wget curl apt yum pip pip3 gem'
GTFO_BINARIES_SUID="$GTFO_BINARIES bash dash sh (s|nc)at service systemctl journalctl"

# ---------------------------------------------------------------------------
# method: sudo
# ---------------------------------------------------------------------------
method_sudo() {
  section "sudo misconfiguration"
  if ! have sudo; then note "sudo not installed"; return; fi

  local out
  out=$(sudo -n -l 2>&1)
  if printf '%s' "$out" | grep -qE 'not allowed|Sorry|may not run|password is required'; then
    note "passwordless sudo not available (or requires password)"
    return
  fi

  if printf '%s' "$out" | grep -qE 'NOPASSWD'; then
    finding HIGH "sudo" "Passwordless sudo entries present" \
      "$(printf '%s' "$out" | grep NOPASSWD | head -3 | join_lines)" \
      "Review sudoers; restrict NOPASSWD to least-privilege commands; see GTFOBins for abuse-prone binaries"
  fi

  if printf '%s' "$out" | grep -qE '\(ALL(:ALL)?\)\s*(NOPASSWD:)?\s*ALL'; then
    finding CRITICAL "sudo" "Unrestricted sudo (ALL) granted" \
      "$(printf '%s' "$out" | grep -E '\(ALL' | head -3 | join_lines)" \
      "Remove ALL=(ALL) grants; use command-scoped sudoers entries"
  fi

  local b
  for b in $GTFO_BINARIES; do
    if printf '%s' "$out" | grep -qE "(^|[/ ])${b}([ ,]|$)"; then
      finding MEDIUM "sudo" "Sudo rule allows GTFOBins-listed binary: $b" \
        "sudo -l output contains '$b'" \
        "Check https://gtfobins.github.io/gtfobins/$b/ for shell-escape vectors; drop or wrap the rule"
    fi
  done

  # wildcard rules are fnmatch-injectable
  if printf '%s' "$out" | grep -qE '\*'; then
    finding HIGH "sudo" "Wildcard in sudo rule (fnmatch injection risk)" \
      "$(printf '%s' "$out" | grep '\*' | head -3 | join_lines)" \
      "Remove '*' from sudoers commands or anchor with exact arguments; sudo fnmatch(3) matches across spaces"
  fi

  # env_keep / LD_PRELOAD style preserved environment
  if printf '%s' "$out" | grep -qiE 'env_keep|LD_PRELOAD|LD_LIBRARY_PATH|SETENV'; then
    finding HIGH "sudo" "Sudo preserves dangerous environment variables" \
      "$(printf '%s' "$out" | grep -iE 'env_keep|LD_PRELOAD|SETENV' | head -3 | join_lines)" \
      "Remove env_keep/SETENV for LD_* and PATH; set 'Defaults env_reset'"
  fi
}

# ---------------------------------------------------------------------------
# method: suid
# ---------------------------------------------------------------------------
method_suid() {
  section "SUID/SGID binaries"
  local found
  found=$(find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null)
  local count
  count=$(printf '%s\n' "$found" | count_nonempty)
  note "$count SUID/SGID files found (non-mount-crossing)"

  local b hits
  for b in $GTFO_BINARIES_SUID; do
    hits=$(printf '%s\n' "$found" | grep -E "/(usr/)?(s?bin/)?[^/]*${b}$" | head -2)
    [ -n "$hits" ] && finding MEDIUM "suid" "SUID/SGID abuse-prone binary: $b" \
      "$(printf '%s' "$hits" | join_lines)" \
      "Remove the SUID/SGID bit if unneeded (chmod u-s/g-s); consult GTFOBins"
  done

  # unusual SUID outside standard directories
  local unusual
  unusual=$(printf '%s\n' "$found" | grep -vE '^/(usr/bin|usr/sbin|bin|sbin|usr/lib|usr/libexec|lib)/' | head -5)
  [ -n "$unusual" ] && finding MEDIUM "suid" "SUID/SGID files outside standard paths" \
    "$(printf '%s' "$unusual" | join_lines)" \
    "Audit each file; third-party SUID binaries are prime tamper targets"
}

# ---------------------------------------------------------------------------
# method: capabilities
# ---------------------------------------------------------------------------
method_capabilities() {
  section "file capabilities"
  if ! have getcap; then note "getcap not installed (libcap2-bin)"; return; fi
  local caps
  caps=$(getcap -r / 2>/dev/null | grep -vE '^\s*$')
  note "$(printf '%s\n' "$caps" | count_nonempty) capability entries found"
  if printf '%s\n' "$caps" | grep -qE 'cap_(setuid|dac_override|dac_read_search|sys_admin|sys_ptrace|net_raw|chown|fowner|mknod)'; then
    finding HIGH "capabilities" "Powerful file capabilities set" \
      "$(printf '%s\n' "$caps" | grep -E 'cap_(setuid|dac_override|dac_read_search|sys_admin|sys_ptrace)' | head -3 | join_lines)" \
      "Drop with setcap -r; cap_setuid on interpreters (python, perl, node) is effectively root"
  fi
  if printf '%s\n' "$caps" | grep -qE 'cap_net_raw'; then
    finding LOW "capabilities" "cap_net_raw present (packet capture possible)" \
      "$(printf '%s\n' "$caps" | grep cap_net_raw | head -3 | join_lines)" \
      "Remove unless required; allows sniffing loopback credentials"
  fi
}

# ---------------------------------------------------------------------------
# method: cron
# ---------------------------------------------------------------------------
method_cron() {
  section "cron / systemd timers"
  local cronfiles='/etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron /var/spool/cron/crontabs'
  local f ww
  for f in $cronfiles; do
    [ -e "$f" ] || continue
    ww=$(find "$f" -maxdepth 1 \( -type f -o -type d \) -perm -0002 -print 2>/dev/null)
    if [ -n "$ww" ]; then
      finding CRITICAL "cron" "World-writable cron location: $f" \
        "$(printf '%s' "$ww" | join_lines)" \
        "chmod o-w and review contents; cron runs as root"
    fi
  done

  # root cron jobs calling scripts/binaries that are writable by others
  if [ -r /etc/crontab ]; then
    local lines l script
    lines=$(grep -E '^(\*|[0-9]|@)' /etc/crontab 2>/dev/null)
    while IFS= read -r l; do
      for script in $(printf '%s' "$l" | grep -oE '/[A-Za-z0-9_./-]+' | grep -vE '^/(dev|proc|sys)'); do
        if [ -e "$script" ] && [ -w "$script" ]; then
          finding HIGH "cron" "Root cron references writable path: $script" \
            "crontab line: $l" \
            "chown/chmod the target root-owned 0755; audit for hijack"
        fi
      done
    done <<< "$lines"
  fi

  note "manual review advised: grep -R 'PATH=' /etc/cron* for writable dirs"
  if have systemctl; then
    local timers
    timers=$(systemctl list-timers --all --no-legend 2>/dev/null | head -5)
    [ -n "$timers" ] && note "systemd timers present — verify each ExecStart target's permissions"
  fi
}

# ---------------------------------------------------------------------------
# method: writable_paths
# ---------------------------------------------------------------------------
method_writable_paths() {
  section "writable sensitive files & PATH hijack"
  local targets='/etc/passwd /etc/shadow /etc/sudoers /etc/sudoers.d /etc/crontab /etc/hosts /etc/ld.so.preload /root/.ssh/authorized_keys'
  local t d
  for t in $targets; do
    if [ -e "$t" ] && [ -w "$t" ]; then
      finding CRITICAL "writable_paths" "Writable sensitive file: $t" \
        "$t is writable by $USER_NAME" \
        "chown root:root && chmod 600/640 immediately; audit for tampering"
    fi
  done

  local IFS=':'
  for d in $PATH; do
    [ -d "$d" ] || continue
    if [ -w "$d" ] && ! printf '%s' "$d" | grep -qE '^(/home|/tmp|/var/tmp|/dev/shm)'; then
      finding HIGH "writable_paths" "Root-relevant PATH directory writable: $d" \
        "$d in PATH of $USER_NAME is writable" \
        "chmod 755 or remove from PATH; prefer absolute paths in root scripts"
    fi
  done
  unset IFS

  # world-writable dirs with sticky bit missing (symlink attacks)
  local ww
  ww=$(find / -xdev -type d -perm -0002 ! -perm -1000 2>/dev/null | grep -vE '^/(proc|sys|dev)' | head -5)
  [ -n "$ww" ] && finding MEDIUM "writable_paths" "World-writable dirs without sticky bit" \
    "$(printf '%s' "$ww" | join_lines)" \
    "chmod +t; prevents file-replacement/symlink attacks"
}

# ---------------------------------------------------------------------------
# method: groups
# ---------------------------------------------------------------------------
method_groups() {
  section "group membership"
  local groups
  groups=$(id -nG 2>/dev/null)
  note "groups: $groups"
  local g
  for g in $groups; do
    case "$g" in
      docker) finding CRITICAL "groups" "User in docker group" \
        "id -nG includes docker" \
        "Docker group == root-equivalent; remove user or use rootless docker + userns-remap" ;;
      lxd|lxc) finding HIGH "groups" "User in $g group (container root-equivalence)" \
        "id -nG includes $g" \
        "LXD/LXC membership allows mounting host fs as root; remove membership" ;;
      disk) finding HIGH "groups" "User in disk group (raw device read)" \
        "id -nG includes disk" \
        "disk group can read /dev/sda*; remove membership" ;;
      adm) finding MEDIUM "groups" "User in adm group (log access)" \
        "id -nG includes adm" \
        "Logs may leak credentials/tokens; restrict to trusted admins" ;;
      shadow) finding HIGH "groups" "User in shadow group (password hashes readable)" \
        "id -nG includes shadow" \
        "Shadow group can read /etc/shadow; crack offline; remove membership" ;;
      video|audio) note "$g group — generally low risk" ;;
      sudo|wheel|admin) note "$g group — sudo-capable; see sudo method" ;;
    esac
  done
}

# ---------------------------------------------------------------------------
# method: nfs
# ---------------------------------------------------------------------------
method_nfs() {
  section "NFS exports"
  if ! have showmount; then note "showmount not installed (nfs-common)"; return; fi
  local exports
  exports=$(showmount -e localhost 2>/dev/null | tail -n +2)
  [ -z "$exports" ] && exports=$(showmount -e 127.0.0.1 2>/dev/null | tail -n +2)
  if [ -z "$exports" ]; then note "no NFS exports visible on localhost"; return; fi
  if printf '%s\n' "$exports" | grep -qE '\*|0\.0\.0\.0|/24|no_root_squash'; then
    finding HIGH "nfs" "Permissive or no_root_squash NFS export" \
      "$exports" \
      "Export only to specific hosts; never combine '*' with no_root_squash; use root_squash"
  else
    note "exports found but not obviously permissive: $exports"
  fi
  if [ -r /etc/exports ] && grep -qE 'no_root_squash' /etc/exports 2>/dev/null; then
    finding HIGH "nfs" "/etc/exports contains no_root_squash" \
      "$(grep no_root_squash /etc/exports | join_lines)" \
      "Change to root_squash; no_root_squash + writable share = trivial root"
  fi
}

# ---------------------------------------------------------------------------
# method: kernel
# ---------------------------------------------------------------------------
method_kernel() {
  section "kernel / OS version"
  local krel
  krel=$(uname -r)
  note "kernel: $krel"
  note "os: $( . /etc/os-release 2>/dev/null && printf '%s %s' "${NAME:-?}" "${VERSION_ID:-?}" )"

  # crude EOL/exposure heuristics against known-bad ranges
  if printf '%s' "$krel" | grep -qE '^2\.6\.'; then
    finding HIGH "kernel" "Ancient kernel (2.6.x) — many public LPE exploits" \
      "uname -r = $krel" \
      "Upgrade kernel; audit with a CVE database (e.g. linux-exploit-suggester) for confirmation"
  elif printf '%s' "$krel" | grep -qE '^3\.(0|1|2|3|4|5|6|7|8|9|10|11|12|13)(\.|-)'; then
    finding MEDIUM "kernel" "Kernel 3.x — check for dirtycow/overlayfs-class LPEs" \
      "uname -r = $krel" \
      "Confirm exposure with a CVE matcher; patch or backport fixes"
  elif printf '%s' "$krel" | grep -qE '^4\.[0-9](\.|-)|^4\.1[0-5]\.'; then
    finding LOW "kernel" "Kernel 4.x — some LPEs apply (overlayfs, etc.)" \
      "uname -r = $krel" \
      "Verify patch level against your distro's advisory tracker"
  fi

  if [ -r /proc/sys/kernel/unprivileged_userns_clone ] && [ "$(cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null)" = "1" ]; then
    finding LOW "kernel" "Unprivileged user namespaces enabled" \
      "kernel.unprivileged_userns_clone = 1" \
      "Needed by some exploits (overlayfs/fuse); consider =0 if not required"
  fi
}

# ---------------------------------------------------------------------------
# method: credentials
# ---------------------------------------------------------------------------
method_credentials() {
  section "credential leakage"
  if [ -r /etc/shadow ]; then
    local owner perm
    owner=$(stat -c %U /etc/shadow 2>/dev/null); perm=$(stat -c %a /etc/shadow 2>/dev/null)
    finding HIGH "credentials" "/etc/shadow readable by current user" \
      "owner=$owner mode=$perm; user=$USER_NAME" \
      "Restrict to root:shadow 640; rotate any exposed password hashes"
  fi

  # private keys in common locations
  local k
  for k in /home/*/.ssh/id_rsa /home/*/.ssh/id_ed25519 /root/.ssh/id_rsa /etc/ssh/*_key; do
    if [ -r "$k" ]; then
      finding HIGH "credentials" "Readable private SSH key: $k" \
        "$k readable by $USER_NAME" \
        "chmod 600; investigate unauthorized access; rotate keys"
    fi
  done

  # interesting config files with secrets
  local hits
  hits=$(grep -rIl --exclude-dir={proc,sys,dev,usr,lib,share} -iE '(password|passwd|secret|api[_-]?key|token)\s*[:=]' /etc /opt /srv /var/www /home 2>/dev/null | head -10)
  [ -n "$hits" ] && finding MEDIUM "credentials" "Config files may contain secrets" \
    "$(printf '%s' "$hits" | join_lines)" \
    "Review for plaintext credentials; move to vault/secret manager; chmod 600"

  # history files with commands containing passwords
  local hh
  for hh in /home/*/.bash_history /root/.bash_history; do
    [ -r "$hh" ] || continue
    if grep -qiE '(mysql|psql|sshpass|curl.*-u|aws.*secret)' "$hh" 2>/dev/null; then
      finding MEDIUM "credentials" "Shell history may contain credentials: $hh" \
        "$hh readable; matched auth-related commands" \
        "Educate users; set HISTFILE=/dev/null or histappend off; scrub history"
    fi
  done
}

# ---------------------------------------------------------------------------
# method: services
# ---------------------------------------------------------------------------
method_services() {
  section "listening services & local exposure"
  if have ss; then
    local listen
    listen=$(ss -tulnH 2>/dev/null | head -20)
    note "listening sockets (first 20):"
    [ "$JSON_OUT" -eq 0 ] && printf '%s\n' "$listen" | sed 's/^/        /'
    # common local-only admin interfaces that shouldn't be world-reachable
    if printf '%s\n' "$listen" | grep -E ':(3306|5432|6379|27017|9200|11211|2379)\b' | grep -qE '0\.0\.0\.0|\*|::'; then
      finding MEDIUM "services" "Database/cache service bound to all interfaces" \
        "$(printf '%s\n' "$listen" | grep -E ':(3306|5432|6379|27017|9200|11211|2379)\b' | join_lines)" \
        "Bind to 127.0.0.1 or unix socket; enforce auth; firewall"
    fi
    if printf '%s\n' "$listen" | grep -qE ':(2375|2376)\b'; then
      finding CRITICAL "services" "Docker API exposed on TCP" \
        "$(printf '%s\n' "$listen" | grep -E ':(2375|2376)\b' | join_lines)" \
        "Disable TCP docker socket or require TLS client certs; exposed socket == root"
    fi
  else
    note "ss not available"
  fi

  have pgrep && note "review root processes: ps -eo user,pid,comm,args | grep ^root"
}

# ---------------------------------------------------------------------------
# method: ld_preload
# ---------------------------------------------------------------------------
method_ld_preload() {
  section "ld.so preload / shared library hijack"
  if [ -f /etc/ld.so.preload ]; then
    local preload
    preload=$(cat /etc/ld.so.preload 2>/dev/null | join_lines)
    if [ -w /etc/ld.so.preload ]; then
      finding CRITICAL "ld_preload" "/etc/ld.so.preload is writable" \
        "$preload" \
        "chmod 644 root:root; a writable preload file = arbitrary code in every process"
    else
      note "/etc/ld.so.preload exists (root-owned): $preload"
    fi
  fi
  # writable library directories
  local libdir
  for libdir in /lib /usr/lib /lib64 /usr/lib64 /usr/lib/x86_64-linux-gnu; do
    if ww_dir "$libdir"; then
      finding HIGH "ld_preload" "Writable library directory: $libdir" \
        "world-writable entries in $libdir" \
        "chmod 755; root processes load libraries from here"
    fi
  done
}

# ---------------------------------------------------------------------------
# method: misc
# ---------------------------------------------------------------------------
method_misc() {
  section "misc checks"
  local um
  um=$(umask)
  if [ "$um" = "0000" ] || [ "$um" = "0002" ]; then
    finding LOW "misc" "Permissive umask ($um)" \
      "umask $um for $USER_NAME" \
      "Set umask 022/077 in shell profiles and systemd units"
  fi
  # at / batch jobs
  if have atq; then
    local jobs
    jobs=$(atq 2>/dev/null | head -5)
    [ -n "$jobs" ] && note "pending at jobs: $jobs"
  fi
  # world-writable /etc/passwd backup or copies
  local pwbak
  pwbak=$(find /etc /root /home -maxdepth 2 -name '*passwd*' -perm -0004 -print 2>/dev/null | head -5)
  [ -n "$pwbak" ] && note "readable passwd-like files: $pwbak"
  have sudo && note "sudo version: $(sudo -V 2>/dev/null | head -1) — cross-check against advisories (Baron Samedit, etc.)"
  have pkexec && note "pkexec present: $(pkexec --version 2>/dev/null | head -1) — check polkit CVE status for your distro"
}

# ---------------------------------------------------------------------------
# guided recipes (human-in-the-loop; executes nothing)
# ---------------------------------------------------------------------------
recipe() {
  # recipe <method> <title-match-substring> <recipe-text...>
  printf '\n%s%s--- recipe: %s / %s ---%s\n' "$C_BOLD" "$C_CYAN" "$1" "$2" "$C_RESET"
  shift 2
  printf '%s\n' "$*"
}

# severity-ordered finding records: CRITICAL first, then HIGH, MEDIUM, LOW
ordered_findings() {
  local want f
  for want in CRITICAL HIGH MEDIUM LOW; do
    for f in "${FINDINGS[@]}"; do
      [ "${f%%|*}" = "$want" ] && printf '%s\n' "$f"
    done
  done
}

# --guide: numbered summary of the fastest paths, followed by the full recipes
print_escalation_guide() {
  local f sev method title n=0
  printf '\n%s%s== escalation guide: fastest paths first ==%s\n' "$C_BOLD" "$C_MAGENTA" "$C_RESET"
  printf '%s(manual steps only; verify authorization and test in a lab)%s\n' "$C_DIM" "$C_RESET"
  while IFS= read -r f; do
    IFS='|' read -r sev method title _ _ <<< "$f"
    case "$sev" in CRITICAL|HIGH) ;; *) continue ;; esac
    n=$((n + 1))
    printf '  %d. [%s%s%s] %s  (%s)\n' "$n" "$(sev_color "$sev")" "$sev" "$C_RESET" "$title" "$method"
  done < <(ordered_findings)
  if [ "$n" -eq 0 ]; then
    echo "  no CRITICAL or HIGH paths found; the recipes below cover the MEDIUM and LOW items."
  fi
  print_recipes
}

print_recipes() {
  [ "$FINDINGS_COUNT" -eq 0 ] && { echo "no findings — nothing to guide."; return; }
  printf '\n%s%s== guided exploitation recipes (manual — verify authorization, then run steps yourself) ==%s\n' "$C_BOLD" "$C_MAGENTA" "$C_RESET"
  local f sev method title evidence remediation
  while IFS= read -r f; do
    IFS='|' read -r sev method title evidence remediation <<< "$f"
    case "$method:$title" in
      docker_sock:*)
        recipe docker_sock writable_socket \
          "1. Confirm: ls -l /var/run/docker.sock; id | grep docker
2. Lab/authorized host only: docker -H unix:///var/run/docker.sock run -v /:/mnt --rm -it alpine chroot /mnt /bin/sh
3. You are root on the host fs; grab the flag / fix the socket group.
Reference: GTFOBins docker; ctf-misc 'Docker Group Privilege Escalation'." ;;
      "gecos:*uid 0*")
        recipe gecos uid0 \
          "1. awk -F: '\$3==0 {print \$1}' /etc/passwd — list uid-0 accounts
2. For any non-root uid-0: inspect its authorized_keys, cron, and recent logins
3. In a lab, 'su <that-account>' if you hold its credential; otherwise report as persistence." ;;
      polkit:*)
        recipe polkit pwnkit \
          "1. Confirm version: pkexec --version (vulnerable <0.120 modulo distro backports)
2. In a lab VM only: CVE-2021-4034 (PwnKit) PoC if version confirmed vulnerable
3. Production fix is patching polkit — never run PoCs outside the lab." ;;
      groups:*docker*)
        recipe groups docker \
          "1. Confirm: id | grep docker
2. Lab/authorized host only: docker run -v /:/mnt --rm -it alpine chroot /mnt /bin/sh
3. Inside: you are root on the host filesystem (read /mnt/etc/shadow, etc.)
Reference: GTFOBins docker; ctf-misc 'Docker Group Privilege Escalation'." ;;
      sudo:*NOPASSWD*|sudo:*ALL*)
        recipe sudo unrestricted \
          "1. sudo -l   (note exact allowed commands)
2. Cross-reference each binary against gtfobins.github.io
3. Run only the specific documented shell-escape for that binary, e.g. sudo vim -> :!sh
4. In labs, verify you can id && cat /root/flag*
Reference: linux-privesc.md (sudo sections) in ctf-misc." ;;
      sudo:*GTFOBins*)
        recipe sudo gtfobins \
          "1. sudo -l, pick the allowed binary
2. Open https://gtfobins.github.io/gtfobins/<binary>/#sudo
3. Apply the documented sudo invocation manually." ;;
      sudo:*Wildcard*)
        recipe sudo wildcard \
          "1. Read the exact sudoers entry with the '*'
2. Craft extra args so fnmatch(3) absorbs them (no FNM_PATHNAME — spaces match)
3. See ctf-misc linux-privesc.md 'Sudo Wildcard Parameter Injection' for a worked tcpdump example
4. Validate in a lab VM first — wildcard injection can corrupt target files." ;;
      suid:*)
        recipe suid gtfobins \
          "1. ls -l <flagged binary>  (confirm owner root + s bit)
2. Look up the binary at gtfobins.github.io (#suid section)
3. Invoke the documented SUID escape manually; e.g. find . -exec /bin/sh -p \\; -quit
4. Verify effective uid with id." ;;
      capabilities:*)
        recipe capabilities cap \
          "1. getcap <binary>  (confirm the exact capability)
2. cap_setuid on an interpreter -> run the GTFOBins cap_setuid snippet manually (e.g. python -c 'os.setuid(0);os.system(\"/bin/sh\")')
3. cap_dac_read_search -> read any file via tar/python; cap_net_raw -> sniff traffic
Reference: GTFOBins capabilities pages." ;;
      cron:*)
        recipe cron writable \
          "1. Identify the writable script/path the root cron executes
2. In a lab, append a harmless proof (id > /tmp/proof) rather than a payload first
3. Wait for the cron interval (or trigger the systemd timer) and check the result
Reference: ctf-misc 'Backup Cronjob SUID Abuse' for the classic SUID-copy pattern." ;;
      writable_paths:*ld.so.preload*|ld_preload:*)
        recipe ld_preload \
          "1. Confirm writability: ls -l /etc/ld.so.preload
2. Lab only: a malicious shared object placed here is loaded by EVERY process — never test on production
3. Prefer the hardening fix: chown root:root /etc/ld.so.preload && chmod 644" ;;
      writable_paths:*)
        recipe writable_paths \
          "1. Confirm with ls -l <path>
2. /etc/passwd writable -> append a uid-0 line ONLY in a disposable lab VM
3. PATH dir writable -> place a shadowing binary with the same name as one the root process calls unqualified
4. Always restore original permissions afterward." ;;
      nfs:*)
        recipe nfs \
          "1. showmount -e <host>
2. no_root_squash + writable export: mount locally, copy in a SUID-root binary (chmod u+s), execute on host
3. Reference: ctf-misc linux-privesc.md 'NFS Share Exploitation'." ;;
      credentials:*shadow*)
        recipe credentials shadow \
          "1. cp /etc/shadow /tmp/shadow.$$
2. john /tmp/shadow.$$ (or hashcat -m 1800) — crack offline in the lab
3. Report weak hashes; do not reuse credentials elsewhere." ;;
      kernel:*)
        recipe kernel \
          "1. Confirm exact version: uname -a; check distro backports (distro kernels often patched)
2. Use linux-exploit-suggester to list candidate LPEs — confirm each manually
3. Compile/run a specific PoC only against a lab VM running that kernel." ;;
      init_scripts:*)
        recipe init_scripts boot_login_script \
          "1. ls -l the flagged script and confirm which trigger runs it (boot, network event, or SSH login for motd)
2. Lab VM only: fire that trigger and confirm the script runs as root
3. Prove execution with a harmless marker first (a file that only records that it ran)
4. Fix: chown root:root and chmod 755; remove the other-writable bit" ;;
      ld_conf:*)
        recipe ld_conf linker_search_path \
          "1. ls -l /etc/ld.so.conf and /etc/ld.so.conf.d/* to find the writable entry
2. ldconfig -v lists the resolved search path; check which directories it adds
3. Lab VM only: study how a target binary resolves a library from that path (ldd on the binary) before testing anything
4. Fix: chown root:root and chmod 644 the config; chmod 755 any listed directory" ;;
      interpreter_libs:*)
        recipe interpreter_libs writable_module_path \
          "1. Find root-run scripts that import the writable module: check cron jobs, sudo targets and systemd ExecStart files
2. Confirm the module directory is writable with ls -ld and which interpreter runs the script
3. Lab VM only: test a harmless module change that writes a marker file
4. Fix: chmod 755 the directory and 644 the modules; remove PYTHONPATH and PERL5LIB overrides from root jobs" ;;
      container:*)
        recipe container container_escape_check \
          "1. cat /proc/1/cgroup and ls -l /.dockerenv to confirm you are inside a container
2. capsh --print shows effective capabilities; lsblk shows whether host disks are visible
3. Only in an authorized CTF lab: follow the escape notes for that exact setup from your CTF materials, not generic payloads
4. Fix: run without --privileged, use --cap-drop, and prefer cgroup v2" ;;
      proc_cmdline:*)
        recipe proc_cmdline credential_in_argv \
          "1. ps -eo pid,user,args and find the process carrying credentials in its arguments
2. Use only credentials for accounts you are authorized to use in this lab
3. Report the exposure; do not reuse the credential anywhere else
4. Fix: pass secrets through environment files or stdin, never argv" ;;
      wildcard_jobs:*)
        recipe wildcard_jobs wildcard_injection \
          "1. Read the root cron line that passes a bare asterisk to tar, rsync, chown or chmod
2. Look up the GTFOBins entry for that binary to see how wildcard arguments are parsed
3. Lab VM only: reproduce the parsing in a scratch directory you own, never in a production path
4. Fix: pass an explicit file list or a ./ prefix, and keep the job out of writable directories" ;;
      pam:*)
        recipe pam pam_weakness \
          "1. ls -l /etc/pam.d/* and /lib/security to find the writable file or module
2. Lab VM only: check the nullok rule on a disposable test account, never on a real user
3. Fix: chown root:root and chmod 644 PAM configs; remove nullok; chmod 755 module directories" ;;
      backups:*)
        recipe backups readable_backup \
          "1. ls -la and file on each candidate to see what it contains
2. Copy it to a scratch directory you own and leave the original untouched
3. Identify hash formats from the file header; test hashes only in the lab with john or hashcat
4. Report the exposure; rotate any credential found and restrict the file to 600 root" ;;
      cloud_creds:*)
        recipe cloud_creds cloud_credentials \
          "1. Identify the file (kubeconfig, AWS, docker, gcloud, rclone) and its owner
2. Check only which identity it grants, for example aws sts get-caller-identity or kubectl auth can-i --list
3. Do not use the credentials outside the authorized lab scope
4. Fix: chmod 600, rotate the key, and move to instance roles or short-lived tokens" ;;
      mount_config:*)
        recipe mount_config writable_system_config \
          "1. ls -l /etc/fstab /etc/environment and the profile.d directory
2. Lab VM only: a writable fstab or environment file affects the next mount, boot or login; test with a harmless marker
3. Fix: chown root:root and chmod 644" ;;
      root_sessions:*)
        recipe root_sessions root_multiplexer_session \
          "1. ls -l the screen or tmux socket and check its owner
2. If the session belongs to root and the lab scope allows it, attach read-only first (screen -x or tmux -S socket attach)
3. Fix: chmod 700 the socket directory; remove the SUID bit from old screen builds" ;;
      db_root:*)
        recipe db_root database_as_root \
          "1. Confirm the daemon, its user and its version with ps and the database version command
2. In the lab, list the account privileges and whether file-write functions are enabled
3. Report the exposure; a root-owned database is a risk even without a working path
4. Fix: run the daemon as a dedicated unprivileged user and restrict file-write functions" ;;
      sudo_targets:*)
        recipe sudo_targets sudo_target_writable \
          "1. sudo -l to list allowed commands
2. For each absolute path listed, ls -l the file and its directory
3. If the file or its directory is writable, the sudo rule runs your change as root: confirm in a lab with a harmless marker
4. Otherwise check each binary on gtfobins.github.io and apply only the documented sudo escape in the lab
5. Fix: chown root:root and chmod 755 the target and its directory" ;;
      suid_writable:*)
        recipe suid_writable writable_suid_binary \
          "1. ls -l the SUID binary (owner root, s bit) and confirm it is writable by you
2. Lab VM only: back up the binary with cp -p before any test
3. Any change to a SUID binary is code execution as root; document it and restore the backup afterward
4. Fix: chown root:root and chmod u-w,g-w" ;;
      systemd_exec:*)
        recipe systemd_exec writable_unit_program \
          "1. systemctl cat <unit> to see the ExecStart line and the User= setting
2. ls -l the program it runs and its directory
3. Lab VM only: confirm with a harmless marker and a restart of a test unit, then restore the original file
4. Fix: chown root:root and chmod 755 the program; keep unit directories root-owned" ;;
      ssh_agent:*)
        recipe ssh_agent foreign_ssh_agent \
          "1. ls -l the agent socket and identify its owner
2. Listing loaded public keys (ssh-add -l) is read-only; do not use the agent to sign anything outside your authorized scope
3. Report the exposure
4. Fix: chmod 700 the socket directory and avoid long-lived agents shared between accounts" ;;
      ssh_authorized_keys:*)
        recipe ssh_authorized_keys writable_authorized_keys \
          "1. ls -l the .ssh directory and authorized_keys for each account
2. Lab VM only: confirm the write, using a key generated for the lab account only
3. Remove any key you added after the test
4. Fix: chown the .ssh directory to its owner; chmod 700 the directory and 600 the file" ;;
      orphaned_files:*)
        recipe orphaned_files orphaned_file \
          "1. Review the listed files: check contents and timestamps to decide whether they were planted or left by a deleted account
2. Compare with the account database to confirm the owner no longer exists
3. Reassign ownership or remove the file after review
4. Fix: chown to a valid owner and review how the account was deleted" ;;
      krb_ccache:*)
        recipe krb_ccache foreign_ticket_cache \
          "1. ls -l the ticket cache and confirm it belongs to another account
2. klist -c <file> shows the principal and expiry without using the ticket
3. Do not replay tickets outside the authorized scope; report the exposure
4. Fix: chmod 600 the cache and let tickets expire" ;;
      cron_spool:*)
        recipe cron_spool readable_crontab \
          "1. Read the crontab for the account (crontab -l -u <account> if authorized, or the file in /var/spool/cron/crontabs)
2. Look for scheduled commands, paths and embedded credentials
3. Use the schedule to map root jobs for the audit report
4. Fix: chmod 600 crontab files" ;;
      sudo_tokens:*)
        recipe sudo_tokens sudo_ticket \
          "1. ls -la the sudo timestamp directory and each ticket owner
2. Confirm ticket age and scope from your own shell only (sudo -k resets your tickets)
3. Report the exposure
4. Fix: root-owned timestamp directory with mode 700; use tty-scoped tickets" ;;
      devices:*)
        recipe devices raw_device_writable \
          "1. ls -l the raw devices (/dev/mem, /dev/kmem, /dev/sd*)
2. Writing to memory or disk devices bypasses file permissions; never write to them on any host you do not own
3. Check how the mode was set (udev rules, group membership) and report it
4. Fix: chown root:disk and chmod 660; remove the user from the disk group" ;;
      kernel_modules:*)
        recipe kernel_modules writable_module_tree \
          "1. ls -ld /lib/modules and the module files; check ownership and mode
2. Loading a module runs code in kernel context: do not test on any host you do not own
3. Report the exposure and check whether the tree sits on a writable mount
4. Fix: chown -R root:root /lib/modules; chmod 755 directories and 644 modules" ;;
      writable_sockets:*)
        recipe writable_sockets writable_service_socket \
          "1. ls -l the socket and find the service behind it (ss -xlp or lsof on the path)
2. Read the service documentation for the protocol it accepts over the socket
3. Test only on a lab service you control; never send commands to production services
4. Fix: restrict the socket mode and group to the service account" ;;
      logrotate:*)
        recipe logrotate logrotate_hook \
          "1. ls -l /etc/logrotate.conf and /etc/logrotate.d/* and read the pre and postrotate blocks
2. Rotation runs as root from cron or the logrotate timer; confirm the schedule
3. Lab VM only: add a harmless marker line in a postrotate block, confirm it runs, then restore
4. Fix: chown root:root and chmod 644 configs; chmod 755 /etc/logrotate.d" ;;
      apt_hooks:*)
        recipe apt_hooks apt_hook \
          "1. ls -l /etc/apt/apt.conf.d and /etc/dpkg/dpkg.cfg.d and read any Pre-Invoke or Post-Invoke lines
2. apt and dpkg run these hooks as root on every package operation; confirm with a harmless marker in the lab
3. Remove the test hook after confirming
4. Fix: chown root:root and chmod 644; keep apt config directories root-owned" ;;
      *)
        recipe "$method" "$title" \
          "No canned recipe for this finding. Review the evidence, consult GTFOBins/HackTricks for '$method', and verify authorization before acting." ;;
    esac
  done < <(ordered_findings)
}

# ---------------------------------------------------------------------------
# method: docker_sock
# ---------------------------------------------------------------------------
method_docker_sock() {
  section "docker socket & runtime misconfiguration"
  local sock
  for sock in /var/run/docker.sock /run/docker.sock; do
    if [ -e "$sock" ]; then
      if [ -w "$sock" ]; then
        finding CRITICAL "docker_sock" "Writable docker socket: $sock" \
          "$sock writable by $USER_NAME; runtime API reachable" \
          "Root-equivalent via runtime API (run a host-mount container). Restrict socket to a docker admin group; prefer rootless docker"
      else
        note "$sock exists (not writable by $USER_NAME)"
      fi
    fi
  done
  for sock in /run/containerd/containerd.sock /run/crio/crio.sock /run/cri-dockerd.sock; do
    if [ -w "$sock" ]; then
      finding CRITICAL "docker_sock" "Writable container runtime socket: $sock" \
        "$sock writable by $USER_NAME" \
        "Runtime socket == host root. Restrict to root-only (0600) or a dedicated group"
    fi
  done
  # mounted host root inside a container?
  if grep -qE ' /host | /mnt/host | /hostroot' /proc/mounts 2>/dev/null; then
    finding HIGH "docker_sock" "Host filesystem appears mounted inside this environment" \
      "$(grep -E ' /host | /mnt/host | /hostroot' /proc/mounts | join_lines)" \
      "If this is a container, the host fs mount defeats its boundary; unmount or re-create without it"
  fi
}

# ---------------------------------------------------------------------------
# method: polkit
# ---------------------------------------------------------------------------
method_polkit() {
  section "polkit / pkexec (PwnKit-class)"
  if have pkexec; then
    local ver
    ver=$(pkexec --version 2>/dev/null | grep -oE '[0-9]+(\.[0-9]+)*' | head -1)
    note "pkexec version: ${ver:-unknown}"
    # crude heuristic only: real verification needs distro changelogs
    # handles both "pkexec version 120" (flat) and "0.105" (dotted) schemes
    if [ -n "$ver" ]; then
      local core verdict=0
      case "$ver" in
        0.*) core=${ver#0.}; core=${core%%.*} ;;
        *)   core=${ver%%.*} ;;
      esac
      case "$core" in
        ''|*[!0-9]*) : ;;                          # unparseable — stay silent
        *) [ "$core" -lt 120 ] && verdict=1 ;;     # below the PwnKit fix boundary
      esac
      if [ "$verdict" -eq 1 ]; then
        finding HIGH "polkit" "pkexec possibly older than 0.120 (PwnKit / CVE-2021-4034 range)" \
          "pkexec --version = $ver (distro backports may patch; verify against your vendor advisory)" \
          "Update polkit via distro packages (>=0.120 or backported fix); until then pkexec is high-risk"
      fi
    fi
  else
    note "pkexec not installed"
  fi
  # polkit local authority rules writable?
  local rulesdir ww
  for rulesdir in /etc/polkit-1/rules.d /usr/share/polkit-1/rules.d; do
    ww=$(find "$rulesdir" -maxdepth 1 -type f -perm -0002 -print 2>/dev/null)
    [ -n "$ww" ] && finding HIGH "polkit" "World-writable polkit rules directory: $rulesdir" \
      "$(printf '%s' "$ww" | join_lines)" \
      "chmod 755; polkit rules run with elevated privilege"
  done
}

# ---------------------------------------------------------------------------
# method: sudo_samedit
# ---------------------------------------------------------------------------
method_sudo_samedit() {
  section "sudo Baron Samedit heuristic (CVE-2021-3156)"
  if ! have sudo; then note "sudo not installed"; return; fi
  local ver
  ver=$(sudo -V 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?(p[0-9]+)?')
  note "sudo version: ${ver:-unknown}"
  case "$ver" in
    1.8.2*|1.8.3*|1.8.4*|1.8.5*|1.8.6*|1.8.7*|1.8.8*|1.8.9*|1.8.1[0-9]*|1.8.2[0-1]*|1.9.[0-4]*|1.9.5p1)
      finding MEDIUM "sudo_samedit" "sudo in a CVE-2021-3156-adjacent version range" \
        "sudo $ver (1.8.2–1.9.5p1 line) — heuristic; distro backports often patch" \
        "Check your distro advisory; upgrade sudo. Do NOT run 'sudoedit -s' tests on production" ;;
    *)
      note "version not in the naive vulnerable range (still verify distro backport status)" ;;
  esac
}

# ---------------------------------------------------------------------------
# method: sysctl
# ---------------------------------------------------------------------------
method_sysctl() {
  section "sysctl exploitation primitives"
  local core dumpable ptrace
  core=$(cat /proc/sys/kernel/core_pattern 2>/dev/null)
  if printf '%s' "$core" | grep -qE '^\|'; then
    finding MEDIUM "sysctl" "core_pattern pipes dumps to a helper program" \
      "kernel.core_pattern = $core" \
      "Piped core_pattern is a building block for some LPE chains; confirm the helper is root-owned and non-writable, or set core_pattern back to a plain path"
  fi
  dumpable=$(cat /proc/sys/fs/suid_dumpable 2>/dev/null)
  [ "$dumpable" = "1" ] && finding LOW "sysctl" "suid_dumpable = 1 (SUID processes dump core)" \
    "fs.suid_dumpable = 1" \
    "Set fs.suid_dumpable=0 (or 2 with restricted core dir); core dumps of SUID binaries leak privileged memory"
  ptrace=$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null)
  [ "$ptrace" = "0" ] && finding LOW "sysctl" "ptrace_scope = 0 (any process may ptrace same-uid children/others)" \
    "kernel.yama.ptrace_scope = 0" \
    "Set kernel.yama.ptrace_scope = 1 unless a debugger workflow requires 0"
  if [ -w /proc/sysrq-trigger ] && [ "$(cat /proc/sys/kernel/sysrq 2>/dev/null)" != "0" ]; then
    note "sysrq enabled and /proc/sysrq-trigger writable — generally fine for root only; no finding"
  fi
}

# ---------------------------------------------------------------------------
# method: mounts
# ---------------------------------------------------------------------------
method_mounts() {
  section "mount table misconfigurations"
  # noexec/nosuid absent on user-writable mount points
  local mp line netmp
  for mp in /tmp /var/tmp /dev/shm /home /mnt /media; do
    line=$(awk -v t="$mp" '$2==t {print $2" "$4}' /proc/mounts 2>/dev/null | head -1)
    [ -z "$line" ] && continue
    case "$line" in
      *nosuid*|*noexec*) note "$line — restricted, good" ;;
      *) [ -w "$mp" ] && finding LOW "mounts" "User-writable mount without nosuid/noexec: $mp" \
           "$line" \
           "Add nosuid,nodev,noexec to mount options where workloads allow" ;;
    esac
  done
  # sensitive mounts from network filesystems that might be spoofed
  netmp=$(awk '$3 ~ /^(nfs|cifs|smbfs)$/ {print $2" "$3}' /proc/mounts 2>/dev/null)
  [ -n "$netmp" ] && finding LOW "mounts" "Network filesystem mounted locally" \
    "$(printf '%s' "$netmp" | join_lines)" \
    "Network-mounted binaries/configs may be tampered if the server is compromised; enforce nosuid and root_squash/sec=krb5"
}

# ---------------------------------------------------------------------------
# method: home_loot
# ---------------------------------------------------------------------------
method_home_loot() {
  section "world-readable home directories & token files"
  local d perm owner tok
  for d in /home/*; do
    [ -d "$d" ] || continue
    perm=$(stat -c %a "$d" 2>/dev/null); owner=$(stat -c %U "$d" 2>/dev/null)
    case "$perm" in
      *7|*5|*1)
        finding LOW "home_loot" "World-readable/executable home directory: $d" \
          "owner=$owner mode=$perm" \
          "chmod 700/750; home dirs may contain .ssh, .aws, .config tokens" ;;
    esac
    # token-like files readable inside, not owned by us
    tok=$(find "$d" -maxdepth 3 -type f \( -name '.env' -o -name 'credentials' -o -name 'settings.json' -o -name '.npmrc' -o -name '.pypirc' -o -name 'id_rsa' -o -name 'id_ed25519' \) ! -user "$UID_NUM" -readable 2>/dev/null | head -3)
    [ -n "$tok" ] && finding MEDIUM "home_loot" "Sensitive token/key files readable under $d" \
      "$(printf '%s' "$tok" | join_lines)" \
      "chmod 600 the files and 700 the dirs; rotate any exposed tokens"
  done
}

# ---------------------------------------------------------------------------
# method: gecos
# ---------------------------------------------------------------------------
method_gecos() {
  section "GECOS-field passwords & empty passwords"
  local empty suspicious uid0
  empty=$(awk -F: '($2=="" || $2=="::") {print $1": uid "$3}' /etc/passwd 2>/dev/null)
  [ -n "$empty" ] && finding HIGH "gecos" "Account(s) with empty password field" \
    "$(printf '%s' "$empty" | join_lines)" \
    "Set a password or lock the account (passwd -l); empty field may allow passwordless login"
  # GECOS starts with the literal password (classic misconfig): contains ':' pattern is normal; check for password-like prefix
  suspicious=$(awk -F: '$5 ~ /^[^:,]{4,}/ && $5 !~ /^(Room|Office|Work|Phone|Email|User|\\(|[0-9]{2,5}$)/ {print $1": "$5}' /etc/passwd 2>/dev/null | head -5)
  [ -n "$suspicious" ] && note "review GECOS fields manually for embedded secrets: $suspicious"
  # accounts with uid 0 other than root
  uid0=$(awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd 2>/dev/null)
  [ -n "$uid0" ] && finding HIGH "gecos" "Non-root account(s) with uid 0" \
    "uid-0 accounts: $uid0" \
    "There should be exactly one uid 0 (root); remove or renumber extras and audit their activity"
}

# ---------------------------------------------------------------------------
# method: suid_shells
# ---------------------------------------------------------------------------
method_suid_shells() {
  section "shells & interpreters with SUID/SGID or odd perms"
  local s
  for s in /bin/bash /bin/dash /bin/sh /bin/zsh /usr/bin/python* /usr/bin/perl* /usr/bin/ruby* /usr/bin/node* /usr/bin/php*; do
    [ -e "$s" ] || continue
    if has_special_perm "$s" $((8#4000 | 8#2000)); then
      finding CRITICAL "suid_shells" "Shell/interpreter has SUID/SGID bit: $s" \
        "$(ls -l "$s")" \
        "chmod u-s,g-s immediately; a SUID shell/interpreter is a one-command root oracle"
    fi
  done
  # /bin/sh not root-owned?
  if [ -e /bin/sh ] && [ "$(stat -c %U /bin/sh 2>/dev/null)" != "root" ]; then
    finding HIGH "suid_shells" "/bin/sh not owned by root" \
      "$(ls -l /bin/sh)" \
      "chown root:root /bin/sh; investigate how ownership changed"
  fi
}

# ---------------------------------------------------------------------------
# method: path_hijack
# ---------------------------------------------------------------------------
method_path_hijack() {
  section "PATH hygiene"
  local IFS=':'
  local d idx=0 empty=0
  for d in $PATH; do
    idx=$((idx + 1))
    if [ -z "$d" ]; then
      empty=1
      continue
    fi
    case "$d" in
      .|./|~*|"~"*)
        finding HIGH "path_hijack" "Relative/expansion entry in PATH: position $idx = '$d'" \
          "PATH=$PATH" \
          "Remove relative/tilde PATH entries; they enable binary shadowing when cwd is attacker-influenced" ;;
      *)
        if [ ! -d "$d" ]; then
          note "PATH entry $idx does not exist: $d (dead entry — noise, and may hint typosquatting setups)"
        elif ww_dir "$d"; then
          finding HIGH "path_hijack" "World-writable PATH directory: $d" \
            "$d (position $idx) is writable by all" \
            "chmod 755 $d; shadowing a root-called binary here wins code exec whenever it runs"
        fi ;;
    esac
  done
  [ "$empty" -eq 1 ] && finding HIGH "path_hijack" "Empty PATH component (current directory)" \
    "PATH=$PATH" \
    "Empty components resolve to the current directory — remove them"
  unset IFS
}

# ---------------------------------------------------------------------------
# method: systemd_units
# ---------------------------------------------------------------------------
method_systemd_units() {
  section "systemd unit & drop-in writability"
  local dir f ov
  for dir in /etc/systemd/system /run/systemd/system /lib/systemd/system /usr/lib/systemd/system; do
    [ -d "$dir" ] || continue
    f=$(find "$dir" -maxdepth 3 \( -name '*.service' -o -name '*.timer' -o -name '*.path' -o -name '*.socket' \) -type f -perm -0002 -print 2>/dev/null | head -5)
    [ -n "$f" ] && finding CRITICAL "systemd_units" "World-writable systemd unit(s) in $dir" \
      "$(printf '%s' "$f" | join_lines)" \
      "chown root:root && chmod 644; a writable root service/timer/path unit is arbitrary code as root at next start/trigger"
    # writable drop-in overrides
    ov=$(find "$dir" -path '*.d/*.conf' -type f -perm -0002 -print 2>/dev/null | head -5)
    [ -n "$ov" ] && finding HIGH "systemd_units" "World-writable systemd drop-in(s) in $dir" \
      "$(printf '%s' "$ov" | join_lines)" \
      "chmod 644 drop-ins; ExecStart overrides there win over packaged units"
  done
}

# ---------------------------------------------------------------------------
# method: modprobe
# ---------------------------------------------------------------------------
method_modprobe() {
  section "modprobe/modules-load drop-ins"
  local dir f inst h
  for dir in /etc/modprobe.d /etc/modules-load.d /run/modprobe.d /usr/lib/modprobe.d; do
    [ -d "$dir" ] || continue
    f=$(find "$dir" -maxdepth 1 -type f -perm -0002 -print 2>/dev/null | head -5)
    [ -n "$f" ] && finding HIGH "modprobe" "World-writable modprobe/module-load config in $dir" \
      "$(printf '%s' "$f" | join_lines)" \
      "chmod 644; modprobe.d 'install' lines execute arbitrary commands as root on module load"
  done
  # install lines referencing world-writable helpers
  if ls /etc/modprobe.d/*.conf >/dev/null 2>&1; then
    inst=$(grep -RH '^install ' /etc/modprobe.d/*.conf 2>/dev/null | grep -oE '/[A-Za-z0-9_./-]+' | sort -u)
    for h in $inst; do
      if [ -e "$h" ] && [ -w "$h" ]; then
        finding HIGH "modprobe" "modprobe 'install' helper is writable: $h" \
          "/etc/modprobe.d references writable helper $h" \
          "chown root:root && chmod 755 $h; it runs as root whenever the module loads"
      fi
    done
  fi
}

# ---------------------------------------------------------------------------
# method: ssh_config
# ---------------------------------------------------------------------------
method_ssh_config() {
  section "SSH server configuration"
  if ! [ -r /etc/ssh/sshd_config ]; then
    note "sshd_config not readable by $USER_NAME"
    return
  fi
  local cfg=/etc/ssh/sshd_config effective hk perm
  effective=$(grep -vE '^\s*(#|$)' "$cfg" 2>/dev/null)
  if printf '%s\n' "$effective" | grep -qiE '^\s*PermitRootLogin\s+(yes|prohibit-password)\b'; then
    finding MEDIUM "ssh_config" "Root SSH login permitted" \
      "$(printf '%s\n' "$effective" | grep -iE '^\s*PermitRootLogin' | join_lines)" \
      "Set PermitRootLogin no; use named accounts + sudo for admin access"
  fi
  if printf '%s\n' "$effective" | grep -qiE '^\s*PasswordAuthentication\s+yes\b'; then
    finding LOW "ssh_config" "Password authentication enabled for SSH" \
      "$(printf '%s\n' "$effective" | grep -iE '^\s*PasswordAuthentication' | join_lines)" \
      "Prefer key-only auth; disable password auth and disable unused challenge-response"
  fi
  if printf '%s\n' "$effective" | grep -qiE '^\s*(PermitEmptyPasswords\s+yes|UsePAM\s+no)\b'; then
    finding HIGH "ssh_config" "Weak SSH password handling (empty passwords or no PAM)" \
      "$(printf '%s\n' "$effective" | grep -iE 'PermitEmptyPasswords|UsePAM' | join_lines)" \
      "PermitEmptyPasswords no; keep UsePAM yes unless you know exactly why not"
  fi
  if printf '%s\n' "$effective" | grep -qiE '^\s*(X11Forwarding\s+yes|ForwardAgent\s+yes)\b'; then
    note "X11/agent forwarding enabled — reduces client-side attack surface if disabled"
  fi
  # host keys world-readable? private host keys should be 600 root
  for hk in /etc/ssh/*_key; do
    [ -e "$hk" ] || continue
    perm=$(stat -c %a "$hk" 2>/dev/null)
    case "$perm" in
      *00) : ;;
      *) finding MEDIUM "ssh_config" "Weak permissions on SSH host key: $hk ($perm)" \
           "chmod candidate: 600" \
           "chmod 600 $hk; host private keys must be root-only" ;;
    esac
  done
}

# ---------------------------------------------------------------------------
# method: lxd_sock
# ---------------------------------------------------------------------------
method_lxd_sock() {
  section "LXD/LXC socket & group"
  local sock
  for sock in /var/snap/lxd/common/lxd/unix.socket /run/lxd/unix.socket /var/lib/lxd/unix.socket; do
    if [ -w "$sock" ]; then
      finding CRITICAL "lxd_sock" "Writable LXD unix socket: $sock" \
        "$sock writable by $USER_NAME" \
        "LXD socket == host root (launch privileged container with host rootfs); restrict to lxd group admins or use rootless mode"
    fi
  done
  if id -nG 2>/dev/null | tr ' ' '\n' | grep -qxE 'lxd|lxc'; then
    note "lxd/lxc group membership — see 'groups' method; socket check above is authoritative"
  fi
}

# ---------------------------------------------------------------------------
# method: acls
# ---------------------------------------------------------------------------
method_acls() {
  section "ACLs granting access on sensitive files"
  if ! have getfacl; then note "getfacl not installed (acl package)"; return; fi
  local t acl
  for t in /etc/passwd /etc/shadow /etc/sudoers /etc/crontab /etc/ld.so.preload /root; do
    [ -e "$t" ] || continue
    acl=$(getfacl -p "$t" 2>/dev/null | grep -E '^(user|group):[^:]+:.*(rw|rwx)' | head -3)
    [ -n "$acl" ] && finding MEDIUM "acls" "Non-root ACL grants on $t" \
      "$(printf '%s' "$acl" | join_lines)" \
      "getfacl $t; remove unexpected entries with setfacl -b or -x; ACL rw on shadow/sudoers is game over"
  done
}

# ---------------------------------------------------------------------------
# method: shell_rc
# ---------------------------------------------------------------------------
method_shell_rc() {
  section "writable shell startup files"
  local f ff
  # root/global and user startup files writable by others?
  for f in /etc/profile /etc/bash.bashrc /etc/zshrc /etc/profile.d/*.sh /root/.bashrc /root/.profile \
           /home/*/.bashrc /home/*/.profile /home/*/.zshrc /home/*/.bash_profile; do
    for ff in $f; do
      [ -e "$ff" ] || continue
      if ww_file "$ff"; then
        case "$ff" in
          /etc/*|/root/*)
            finding CRITICAL "shell_rc" "Root/global shell startup file writable: $ff" \
              "$(ls -l "$ff")" \
              "chown root:root && chmod 644; it executes on every login/shell spawn as its owner" ;;
          *)
            finding MEDIUM "shell_rc" "User shell startup file writable by others: $ff" \
              "$(ls -l "$ff")" \
              "chmod 644; attacker-controlled startup files run on next login" ;;
        esac
      fi
    done
  done
}

# ---------------------------------------------------------------------------
# method: env_secrets
# ---------------------------------------------------------------------------
method_env_secrets() {
  section "secrets in process environment"
  local envf=/proc/self/environ hit
  [ -r "$envf" ] || return
  hit=$(tr '\0' '\n' < "$envf" 2>/dev/null | grep -iE '^(AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|GITHUB_TOKEN|GITLAB_TOKEN|CI_JOB_TOKEN|NPM_TOKEN|DOCKER_PASSWORD|KUBECONFIG|SLACK_TOKEN|API_KEY|SECRET_KEY|PASSWORD|PASSWD|TOKEN|PRIVATE_KEY)=' | sed 's/=.*/=<redacted>/' | head -10)
  [ -n "$hit" ] && finding MEDIUM "env_secrets" "Secret-like variables present in shell environment" \
    "$(printf '%s' "$hit" | join_lines)" \
    "Move secrets to a vault or 0600 files; environment leaks via /proc, crash dumps, and child processes"
}

# ---------------------------------------------------------------------------
# method: init_scripts  (rc.local, init.d, rc.d, update-motd.d)
# ---------------------------------------------------------------------------
method_init_scripts() {
  section "boot/login scripts writability (rc.local, init.d, motd)"
  local f ff
  # root-run boot & login scripts writable by others == code as root
  for f in /etc/rc.local /etc/rc.d/rc.local /etc/init.d/* /etc/rc*.d/* \
           /etc/update-motd.d/* /etc/network/if-up.d/* /etc/network/if-pre-up.d/* \
           /etc/NetworkManager/dispatcher.d/*; do
    for ff in $f; do
      [ -e "$ff" ] || continue
      [ -L "$ff" ] && continue   # rc*.d are symlinks to init.d; checked via target above
      if ww_file "$ff"; then
        finding CRITICAL "init_scripts" "World-writable boot/login script: $ff" \
          "$(ls -l "$ff" 2>/dev/null)" \
          "chown root:root && chmod 755; these run as root at boot, network events, or login (motd)"
      fi
    done
  done
  # /etc/update-motd.d is a classic SSH-login-triggered root exec surface
  if [ -d /etc/update-motd.d ] && ww_dir /etc/update-motd.d; then
    finding HIGH "init_scripts" "Writable /etc/update-motd.d directory" \
      "attacker can drop a new motd script executed as root on each SSH login" \
      "chmod 755 /etc/update-motd.d; drop files there run as root (pam_motd)"
  fi
}

# ---------------------------------------------------------------------------
# method: ld_conf  (/etc/ld.so.conf and conf.d — library search path injection)
# ---------------------------------------------------------------------------
method_ld_conf() {
  section "ld.so.conf library search-path injection"
  local f d dir
  for f in /etc/ld.so.conf /etc/ld.so.conf.d; do
    [ -e "$f" ] || continue
    if [ -w "$f" ]; then
      finding CRITICAL "ld_conf" "Writable linker config: $f" \
        "$f writable by $USER_NAME — can add attacker-controlled library dir" \
        "chown root:root && chmod 644 (dir 755); adding a path here injects libs into every dynamic binary, incl. SUID"
    fi
  done
  # any directory *listed* in ld.so.conf.d that is world-writable -> plant a .so
  if [ -d /etc/ld.so.conf.d ]; then
    for f in /etc/ld.so.conf.d/*.conf /etc/ld.so.conf; do
      [ -r "$f" ] || continue
      while IFS= read -r dir; do
        case "$dir" in ''|'#'*|include*) continue ;; esac
        if ww_dir "$dir"; then
          finding HIGH "ld_conf" "World-writable directory in linker search path: $dir" \
            "listed in $f; writable by all" \
            "chmod 755 $dir; a malicious .so here is loaded by binaries that link its soname"
        fi
      done < "$f"
    done
  fi
}

# ---------------------------------------------------------------------------
# method: interpreter_libs  (PYTHONPATH / writable python/perl/ruby/node module dirs)
# ---------------------------------------------------------------------------
method_interpreter_libs() {
  section "interpreter library-path hijack (python/perl/ruby/node)"
  # writable env-based search paths that cron/sudo scripts may inherit
  local v
  for v in PYTHONPATH PERL5LIB RUBYLIB NODE_PATH PERLLIB; do
    if [ -n "${!v:-}" ]; then
      note "$v set in environment: ${!v} — verify no writable component is used by root scripts"
    fi
  done
  # world-writable python site-packages / dist-packages -> module shadowing for root scripts
  local d
  for d in /usr/lib/python*/dist-packages /usr/lib/python*/site-packages \
           /usr/local/lib/python*/dist-packages /usr/local/lib/python*/site-packages \
           /usr/lib/perl5 /usr/share/perl5 /usr/local/lib/site_perl \
           /usr/lib/ruby/* /usr/lib/node_modules /usr/local/lib/node_modules; do
    [ -d "$d" ] || continue
    if ww_dir "$d"; then
      finding HIGH "interpreter_libs" "World-writable interpreter module directory: $d" \
        "$(ls -ld "$d" 2>/dev/null)" \
        "chmod 755; a shadowing module here executes when a root-run script imports it"
    fi
  done
  # a writable *.py already sitting in an importable location is the classic CTF path
  local hits
  # -type f: symlinks always report 777 and must not count
  hits=$(find /usr/lib/python*/dist-packages /usr/local/lib/python*/dist-packages \
         -maxdepth 2 -type f -name '*.py' -perm -0002 2>/dev/null | head -5)
  [ -n "$hits" ] && finding HIGH "interpreter_libs" "World-writable Python modules on the import path" \
    "$(printf '%s' "$hits" | join_lines)" \
    "chmod 644; editing these runs code inside any root process that imports the module"
}

# ---------------------------------------------------------------------------
# method: container  (container detection + breakout primitives)
# ---------------------------------------------------------------------------
method_container() {
  section "container context & breakout primitives"
  local incontainer=0
  if [ -f /.dockerenv ] || [ -f /run/.containerenv ]; then
    incontainer=1
    note "container marker present (/.dockerenv or /run/.containerenv)"
  fi
  if grep -qaE '(docker|lxc|kubepods|containerd)' /proc/1/cgroup 2>/dev/null; then
    incontainer=1
    note "cgroup indicates containerized PID 1"
  fi
  [ "$incontainer" -eq 0 ] && note "no obvious container markers (may still be a VM/bare metal)"

  # privileged container: can we see host devices / have full caps?
  if [ "$incontainer" -eq 1 ]; then
    if ls /dev/sda /dev/vda /dev/nvme0n1 >/dev/null 2>&1; then
      finding HIGH "container" "Block devices visible inside container (likely --privileged)" \
        "$(ls -1 /dev/sd* /dev/vd* /dev/nvme* 2>/dev/null | join_lines)" \
        "Privileged container == host root: mount the host disk. Run without --privileged; drop caps"
    fi
    # cgroup-v1 release_agent notify-on-release breakout primitive
    if [ -w /sys/fs/cgroup ] || find /sys/fs/cgroup -maxdepth 2 -name release_agent -writable 2>/dev/null | grep -q .; then
      finding CRITICAL "container" "Writable cgroup release_agent (classic container escape)" \
        "release_agent writable under /sys/fs/cgroup" \
        "cgroup-v1 release_agent runs on the HOST as root; disable privileged mode / use cgroup v2"
    fi
  fi
  # capsh: report effective capabilities (CAP_SYS_ADMIN etc. enable escapes)
  if have capsh; then
    local caps
    caps=$(capsh --print 2>/dev/null | grep -i 'Current:' | head -1)
    note "process caps: ${caps:-unknown}"
    if printf '%s' "$caps" | grep -qiE 'cap_sys_admin|cap_sys_ptrace|cap_dac_read_search|cap_sys_module'; then
      finding HIGH "container" "Dangerous effective capabilities held by this shell" \
        "$caps" \
        "cap_sys_admin/sys_module/dac_read_search enable mount/module/file-read escapes; drop them (--cap-drop)"
    fi
  fi
}

# ---------------------------------------------------------------------------
# method: proc_cmdline  (secrets in other users' process command lines)
# ---------------------------------------------------------------------------
method_proc_cmdline() {
  section "secrets in process command lines (/proc/*/cmdline)"
  local pid cmd owner hits=""
  for pid in /proc/[0-9]*; do
    [ -r "$pid/cmdline" ] || continue
    cmd=$(tr '\0' ' ' < "$pid/cmdline" 2>/dev/null)
    [ -z "$cmd" ] && continue
    # flags that commonly carry inline credentials
    if printf '%s' "$cmd" | grep -qiE -- '(--password[= ]|--passwd[= ]|--pass[= ]|sshpass -p|mysql[^|;]* -p[^ ]|PGPASSWORD=|(^| )[a-z_]*(token|api[_-]?key|secret)=)'; then
      owner=$(stat -c %U "$pid" 2>/dev/null)
      hits+="[$owner] ${cmd:0:120}"$'\n'
    fi
  done
  if [ -n "$hits" ]; then
    finding MEDIUM "proc_cmdline" "Credentials may be exposed in process arguments" \
      "$(printf '%s' "$hits" | head -5 | join_lines)" \
      "Pass secrets via env/files/stdin, not argv; argv is world-readable in /proc/*/cmdline"
  else
    note "no obvious credential-bearing process arguments visible"
  fi
}

# ---------------------------------------------------------------------------
# method: wildcard_jobs  (tar/rsync/chown wildcard injection in cron/sudo)
# ---------------------------------------------------------------------------
method_wildcard_jobs() {
  section "wildcard-injection sinks in root jobs (tar/rsync/chown/chmod)"
  # scan cron sources for commands that pass a '*' to injectable binaries
  local srcs='/etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly'
  local hits
  # require the binary as a command word and a bare '*' as an argument
  hits=$(grep -rhE '\b(tar|rsync|chown|chmod|7z|zip)\b[^|;&#]*[[:space:]/]\*([[:space:]]|$)' $srcs 2>/dev/null \
         | grep -vE '^\s*#' | grep . | head -5)
  if [ -n "$hits" ]; then
    finding HIGH "wildcard_jobs" "Root job uses a shell wildcard with an injectable binary" \
      "$(printf '%s' "$hits" | join_lines)" \
      "tar/rsync/chown with '*' lets a crafted filename inject options (tar --checkpoint-action=exec, rsync -e). Pass './' prefix or an explicit file list; see GTFOBins"
  else
    note "no wildcard tar/rsync/chown patterns found in standard cron files"
  fi
  # a world-writable working dir implied by such jobs is the enabler — note it
  note "if found: a job running e.g. 'tar czf bak.tgz *' in a writable dir is directly exploitable"
}

# ---------------------------------------------------------------------------
# method: pam  (writable PAM config/modules, nullok)
# ---------------------------------------------------------------------------
method_pam() {
  section "PAM configuration & modules"
  local f ff
  for f in /etc/pam.d/* /etc/pam.conf; do
    for ff in $f; do
      [ -e "$ff" ] || continue
      if ww_file "$ff"; then
        finding CRITICAL "pam" "World-writable PAM config: $ff" \
          "$(ls -l "$ff" 2>/dev/null)" \
          "chown root:root chmod 644; editing PAM rules bypasses authentication entirely"
      fi
    done
  done
  # writable PAM module directory -> drop a malicious .so
  local d
  for d in /lib/security /lib64/security /usr/lib/security /lib/x86_64-linux-gnu/security; do
    [ -d "$d" ] || continue
    ww_dir "$d" && finding CRITICAL "pam" "World-writable PAM module directory: $d" \
      "$(ls -ld "$d" 2>/dev/null)" \
      "chmod 755; a malicious pam_*.so here is loaded by login/sudo/su as root"
  done
  # nullok on auth means empty passwords accepted
  if grep -rslE 'pam_unix\.so.*\bnullok\b' /etc/pam.d 2>/dev/null | head -3 | grep -q .; then
    finding MEDIUM "pam" "PAM allows empty passwords (nullok)" \
      "$(grep -rlE 'pam_unix\.so.*nullok' /etc/pam.d 2>/dev/null | join_lines)" \
      "Remove 'nullok'/'nullok_secure'; accounts with blank passwords become loginable"
  fi
}

# ---------------------------------------------------------------------------
# method: backups  (readable backup/archive files, shadow backups)
# ---------------------------------------------------------------------------
method_backups() {
  section "readable backups & credential archives"
  # /var/backups and shadow/passwd copies are classic CTF loot
  local hits
  hits=$(find /var/backups /var/tmp /tmp /opt /srv -maxdepth 3 -type f \
         \( -name 'shadow*' -o -name 'passwd*' -o -name '*.bak' -o -name '*.old' \
            -o -name '*.sql' -o -name '*.tar*' -o -name '*.tgz' -o -name '*.zip' \
            -o -name '*.kdbx' -o -name '*.pem' \) -readable 2>/dev/null | head -10)
  [ -n "$hits" ] && finding MEDIUM "backups" "Readable backup/archive files (potential loot)" \
    "$(printf '%s' "$hits" | join_lines)" \
    "Review for password hashes, keys, DB dumps; restrict to root 600; rotate anything exposed"
  # a readable shadow backup is directly crackable
  local sb
  for sb in /var/backups/shadow* /var/backups/passwd* /root/shadow* /tmp/shadow*; do
    [ -r "$sb" ] || continue
    [ -f "$sb" ] || continue
    finding HIGH "backups" "Readable shadow/passwd backup: $sb" \
      "$sb readable by $USER_NAME" \
      "Contains password hashes crackable offline (john/hashcat); delete or chmod 600 root:shadow"
  done
}

# ---------------------------------------------------------------------------
# method: cloud_creds  (cloud / orchestrator credential files)
# ---------------------------------------------------------------------------
method_cloud_creds() {
  section "cloud & orchestrator credentials"
  local k hits=""
  for k in /home/*/.aws/credentials /root/.aws/credentials \
           /home/*/.kube/config /root/.kube/config \
           /home/*/.docker/config.json /root/.docker/config.json \
           /home/*/.config/gcloud/credentials.db /home/*/.azure/accessTokens.json \
           /home/*/.config/rclone/rclone.conf /var/lib/kubelet/config.yaml; do
    [ -r "$k" ] || continue
    [ -f "$k" ] || continue
    hits+="$k"$'\n'
  done
  [ -n "$hits" ] && finding HIGH "cloud_creds" "Readable cloud/orchestrator credential files" \
    "$(printf '%s' "$hits" | join_lines)" \
    "These grant cloud/cluster access (lateral & privesc). chmod 600; rotate keys; use instance roles/short-lived tokens"
  # kubernetes service-account token inside a pod
  if [ -r /var/run/secrets/kubernetes.io/serviceaccount/token ]; then
    finding MEDIUM "cloud_creds" "Kubernetes service-account token present" \
      "/var/run/secrets/kubernetes.io/serviceaccount/token readable" \
      "Check RBAC of this SA (kubectl auth can-i --list); a permissive SA == cluster privesc"
  fi
}

# ---------------------------------------------------------------------------
# method: mount_config  (writable /etc/fstab and /etc/environment)
# ---------------------------------------------------------------------------
method_mount_config() {
  section "writable system config (fstab / environment)"
  local f
  if [ -e /etc/fstab ] && [ -w /etc/fstab ]; then
    finding HIGH "mount_config" "Writable /etc/fstab" \
      "/etc/fstab writable by $USER_NAME" \
      "chown root:root chmod 644; attacker can add a SUID-allowing mount processed at boot/mount -a"
  fi
  for f in /etc/environment /etc/profile.d /etc/security/limits.conf; do
    [ -e "$f" ] || continue
    if [ -w "$f" ]; then
      finding HIGH "mount_config" "Writable global environment config: $f" \
        "$f writable by $USER_NAME" \
        "chown root:root; /etc/environment is read by PAM for all logins (inject PATH/LD_* indirectly)"
    fi
  done
}

# ---------------------------------------------------------------------------
# method: root_sessions  (root screen/tmux sockets attachable by us)
# ---------------------------------------------------------------------------
method_root_sessions() {
  section "attachable root screen/tmux sessions"
  local s
  # old SUID screen (CVE-2017-5618) and shared sockets
  if has_special_perm /usr/bin/screen $((8#4000)) || has_special_perm /bin/screen $((8#4000)); then
    finding HIGH "root_sessions" "SUID screen binary present (CVE-2017-5618 class)" \
      "screen has the SUID bit" \
      "chmod u-s; old SUID screen (<4.5.1) allows arbitrary root file write"
  fi
  # writable sockets that belong to root sessions
  for s in /var/run/screen/S-root/* /tmp/tmux-0/* /run/tmux/tmux-0/*; do
    [ -S "$s" ] || continue
    if [ -w "$s" ]; then
      finding HIGH "root_sessions" "Writable root multiplexer socket: $s" \
        "$s writable by $USER_NAME" \
        "A writable root screen/tmux socket lets you attach to a root shell (screen -x / tmux -S attach)"
    fi
  done
}

# ---------------------------------------------------------------------------
# method: db_root  (databases / caches running as root — UDF/module LPE)
# ---------------------------------------------------------------------------
method_db_root() {
  section "databases/services running as root"
  have ps || { note "ps not available"; return; }
  local hits
  hits=$(ps -eo user,comm 2>/dev/null | awk '$1=="root" && $2 ~ /^(mysqld|mariadbd|postgres|redis-server|mongod)$/ {print $2}' | sort -u)
  if [ -n "$hits" ]; then
    finding MEDIUM "db_root" "Database/cache process running as root" \
      "$(printf '%s' "$hits" | join_lines)" \
      "Run DBs as a dedicated unprivileged user; root-owned mysqld enables UDF-based command exec, redis enables module/config write-to-disk LPE"
  else
    note "no common database daemons running as root"
  fi
}

# ---------------------------------------------------------------------------
# method: sudo_targets  (writable files/dirs behind sudo-allowed commands)
# ---------------------------------------------------------------------------
method_sudo_targets() {
  section "writable targets of sudo-allowed commands"
  have sudo || { note "sudo not installed"; return; }
  local out rules p dir
  out=$(sudo -n -l 2>/dev/null)
  rules=$(printf '%s\n' "$out" | grep -E '^\s*\(')
  if [ -z "$rules" ]; then note "no sudo command rules visible without a password"; return; fi
  for p in $(printf '%s\n' "$rules" | grep -oE '/[A-Za-z0-9_./-]+' | sort -u); do
    [ -e "$p" ] || continue
    dir=$(dirname "$p")
    if [ -w "$p" ]; then
      finding CRITICAL "sudo_targets" "Sudo-allowed command is writable by $USER_NAME: $p" \
        "$(ls -l "$p" 2>/dev/null)" \
        "chown root:root && chmod 755; a writable sudo target runs attacker code as root"
    elif [ -w "$dir" ]; then
      finding HIGH "sudo_targets" "Directory of a sudo-allowed command is writable: $dir" \
        "$(ls -ld "$dir" 2>/dev/null) holds $p" \
        "chmod 755 $dir; a writable directory lets the target be replaced or shadowed"
    fi
  done
}

# ---------------------------------------------------------------------------
# method: suid_writable  (SUID/SGID binaries we can modify or replace)
# ---------------------------------------------------------------------------
method_suid_writable() {
  section "writable SUID/SGID binaries"
  local f
  while IFS= read -r f; do
    [ -w "$f" ] || continue
    finding CRITICAL "suid_writable" "Writable SUID/SGID binary: $f" \
      "$(ls -l "$f" 2>/dev/null)" \
      "chown root:root && chmod u-w,g-w; editing a SUID binary yields root"
  done < <(find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null)
}

# ---------------------------------------------------------------------------
# method: systemd_exec  (unit ExecStart targets writable by us)
# ---------------------------------------------------------------------------
method_systemd_exec() {
  section "systemd ExecStart targets writable by this user"
  local u line exe
  for u in /etc/systemd/system/*.service /lib/systemd/system/*.service /usr/lib/systemd/system/*.service; do
    [ -f "$u" ] || continue
    while IFS= read -r line; do
      exe=$(printf '%s' "${line#*=}" | sed -E 's/^[-@+!:]+//' | awk '{print $1}')
      case "$exe" in /*) ;; *) continue ;; esac
      if [ -e "$exe" ] && [ -w "$exe" ]; then
        finding CRITICAL "systemd_exec" "Writable program run by systemd unit: $exe" \
          "$u: $line" "chown root:root && chmod 755; the unit runs it under its User= (root by default) at next start"
      elif [ -e "$exe" ] && [ -w "$(dirname "$exe")" ]; then
        finding HIGH "systemd_exec" "Directory of a systemd-run program is writable: $(dirname "$exe")" \
          "$u: $line" "chmod 755 the directory; the exec target can be replaced"
      fi
    done <<< "$(grep -E '^(ExecStart|ExecStartPre|ExecStartPost)=' "$u" 2>/dev/null)"
  done
}

# ---------------------------------------------------------------------------
# method: ssh_agent  (other users' SSH agent sockets we can connect to)
# ---------------------------------------------------------------------------
method_ssh_agent() {
  section "foreign SSH agent sockets"
  local s owner
  for s in /tmp/ssh-*/agent.* /run/user/*/keyring/ssh; do
    [ -S "$s" ] || continue
    owner=$(stat -c %U "$s" 2>/dev/null)
    if [ "$owner" != "$USER_NAME" ] && [ -w "$s" ]; then
      finding CRITICAL "ssh_agent" "Connectable SSH agent socket owned by another user: $s" \
        "owner=$owner; $USER_NAME can write to the socket" \
        "Lock down the socket directory (chmod 700); an agent with loaded keys lets others sign as that user"
    fi
  done
}

# ---------------------------------------------------------------------------
# method: ssh_authorized_keys  (other accounts' .ssh dirs / authorized_keys)
# ---------------------------------------------------------------------------
method_ssh_authorized_keys() {
  section "authorized_keys & .ssh writable for other accounts"
  local d ak
  for d in /root /home/*; do
    [ -d "$d" ] || continue
    [ "$d" = "${HOME:-}" ] && continue
    if [ -d "$d/.ssh" ] && [ -w "$d/.ssh" ]; then
      finding CRITICAL "ssh_authorized_keys" "Writable .ssh directory of another account: $d/.ssh" \
        "$(ls -ld "$d/.ssh" 2>/dev/null)" \
        "chown the account's .ssh to that user and chmod 700; an attacker can plant a key for persistence or login"
    fi
    ak="$d/.ssh/authorized_keys"
    if [ -f "$ak" ] && [ -w "$ak" ]; then
      finding CRITICAL "ssh_authorized_keys" "Writable authorized_keys of another account: $ak" \
        "$(ls -l "$ak" 2>/dev/null)" \
        "chmod 600 and chown to the account; a writable authorized_keys grants login as that user"
    fi
  done
}

# ---------------------------------------------------------------------------
# method: orphaned_files  (no owning user/group — often planted or left by deleted accounts)
# ---------------------------------------------------------------------------
method_orphaned_files() {
  section "orphaned files (owner or group missing from the account databases)"
  local hits
  hits=$(find / -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run \) -prune -o \
         \( -nouser -o -nogroup \) -print 2>/dev/null | head -10)
  if [ -n "$hits" ]; then
    finding MEDIUM "orphaned_files" "Files with no owning user or group" \
      "$(printf '%s' "$hits" | join_lines)" \
      "Often left by deleted accounts or planted artifacts; review and chown to a valid owner or remove"
  else
    note "no orphaned files on the root filesystem"
  fi
}

# ---------------------------------------------------------------------------
# method: krb_ccache  (Kerberos ticket caches of other accounts that we can read)
# ---------------------------------------------------------------------------
method_krb_ccache() {
  section "readable Kerberos ticket caches of other accounts"
  local c hits=""
  for c in /tmp/krb5cc_* /var/tmp/krb5cc_* /run/user/*/krb5cc*; do
    [ -f "$c" ] || continue
    [ -r "$c" ] || continue
    [ "$(stat -c %U "$c" 2>/dev/null)" = "$USER_NAME" ] && continue
    hits+="$c"$'\n'
  done
  if [ -n "$hits" ]; then
    finding HIGH "krb_ccache" "Readable Kerberos ticket cache of another account" \
      "$(printf '%s' "$hits" | join_lines)" \
      "chmod 600 the cache; stolen TGTs can be replayed (pass-the-ticket) until they expire"
  else
    note "no readable foreign Kerberos ticket caches"
  fi
}

# ---------------------------------------------------------------------------
# method: cron_spool  (other accounts' crontabs we can read)
# ---------------------------------------------------------------------------
method_cron_spool() {
  section "readable crontabs of other accounts"
  local f hits=""
  for f in /var/spool/cron/crontabs/* /var/spool/cron/*; do
    [ -f "$f" ] || continue
    [ -r "$f" ] || continue
    if [ "$(stat -c %U "$f" 2>/dev/null)" != "$USER_NAME" ]; then
      hits+="$f"$'\n'
    fi
  done
  if [ -n "$hits" ]; then
    finding MEDIUM "cron_spool" "Readable crontab of another account" \
      "$(printf '%s' "$hits" | join_lines)" \
      "chmod 600 crontab files; crontabs often embed credentials and reveal scheduled jobs"
  else
    note "no readable foreign crontabs"
  fi
}

# ---------------------------------------------------------------------------
# method: sudo_tokens  (sudo timestamp files: ticket reuse / foreign tickets)
# ---------------------------------------------------------------------------
method_sudo_tokens() {
  section "sudo timestamp tickets (ticket reuse)"
  local d f hits=""
  for d in /var/run/sudo/ts /var/lib/sudo/ts /run/sudo/ts; do
    [ -d "$d" ] || continue
    if [ -w "$d" ]; then
      hits+="writable sudo ts directory: $d"$'\n'
    fi
    for f in "$d"/*; do
      [ -f "$f" ] || continue
      if [ -w "$f" ] && [ "$(stat -c %U "$f" 2>/dev/null)" != "$USER_NAME" ]; then
        hits+="foreign writable ticket: $f"$'\n'
      fi
    done
  done
  if [ -n "$hits" ]; then
    finding HIGH "sudo_tokens" "Sudo timestamp directory or ticket writable by this user" \
      "$(printf '%s' "$hits" | join_lines)" \
      "Timestamp dirs must be root-owned 0700; a valid ticket lets sudo run without a password (ticket reuse)"
  else
    note "no writable sudo timestamp state"
  fi
}

# ---------------------------------------------------------------------------
# method: devices  (raw memory / disk / port devices writable by us)
# ---------------------------------------------------------------------------
method_devices() {
  section "writable raw devices (memory, disks, ports)"
  local d hits=""
  for d in /dev/mem /dev/kmem /dev/port /dev/sd? /dev/vd? /dev/xvd? /dev/nvme?n?; do
    [ -e "$d" ] || continue
    if [ -w "$d" ]; then
      hits+="$d"$'\n'
    fi
  done
  if [ -n "$hits" ]; then
    finding CRITICAL "devices" "Raw device writable by $USER_NAME" \
      "$(printf '%s' "$hits" | join_lines)" \
      "chmod/chown the device to root:disk 0660 (or remove); writing /dev/mem, /dev/kmem or a disk gives root"
  else
    note "no raw devices writable by $USER_NAME"
  fi
}

# ---------------------------------------------------------------------------
# method: kernel_modules  (writable module tree -> load a planted .ko as root)
# ---------------------------------------------------------------------------
method_kernel_modules() {
  section "writable kernel module tree"
  local hits
  if [ -w /lib/modules ] || [ -w "/lib/modules/$(uname -r)" ]; then
    finding CRITICAL "kernel_modules" "Kernel module directory writable by $USER_NAME" \
      "$(ls -ld /lib/modules "/lib/modules/$(uname -r)" 2>/dev/null | tr '\n' ' ')" \
      "chown root:root -R /lib/modules; a planted .ko is loaded by root via modprobe/insmod"
  fi
  hits=$(find /lib/modules -type f -writable 2>/dev/null | head -5)
  if [ -n "$hits" ]; then
    finding HIGH "kernel_modules" "Writable kernel module file(s)" \
      "$(printf '%s' "$hits" | join_lines)" \
      "chown root:root && chmod 644; modified .ko files execute in kernel context"
  fi
}

# ---------------------------------------------------------------------------
# method: writable_sockets  (root-service unix sockets we can write to)
# ---------------------------------------------------------------------------
method_writable_sockets() {
  section "writable unix sockets of other accounts"
  local s owner hits=""
  while IFS= read -r s; do
    [ -n "$s" ] || continue
    # container runtime sockets are covered by docker_sock
    case "$s" in *docker*|*containerd*|*crio*|*lxd*) continue ;; esac
    [ -w "$s" ] || continue
    owner=$(stat -c %U "$s" 2>/dev/null)
    if [ "$owner" != "$USER_NAME" ]; then
      hits+="$s (owner $owner)"$'\n'
    fi
  done <<< "$(find /run /var/run -xdev -type s 2>/dev/null)"
  if [ -n "$hits" ]; then
    finding HIGH "writable_sockets" "Writable unix socket owned by another account" \
      "$(printf '%s' "$hits" | head -5 | join_lines)" \
      "Restrict socket mode/group (0660 + service group); a writable root-service socket is an RPC interface into root"
  else
    note "no writable foreign unix sockets outside container runtimes"
  fi
}

# ---------------------------------------------------------------------------
# method: logrotate  (logrotate configs executed by root from cron)
# ---------------------------------------------------------------------------
method_logrotate() {
  section "logrotate configuration writability"
  local hits
  hits=$(find /etc/logrotate.conf /etc/logrotate.d -type f -writable 2>/dev/null | head -5)
  if [ -n "$hits" ]; then
    finding HIGH "logrotate" "Writable logrotate config (runs as root via cron)" \
      "$(printf '%s' "$hits" | join_lines)" \
      "chown root:root && chmod 644; pre/postrotate blocks execute as root on each rotation"
  fi
  if [ -w /etc/logrotate.d ]; then
    finding HIGH "logrotate" "Writable /etc/logrotate.d directory" \
      "$(ls -ld /etc/logrotate.d 2>/dev/null)" \
      "chmod 755 /etc/logrotate.d; a new config here can run commands as root on rotation"
  fi
}

# ---------------------------------------------------------------------------
# method: apt_hooks  (apt/dpkg config executed as root during package operations)
# ---------------------------------------------------------------------------
method_apt_hooks() {
  section "apt/dpkg hook configuration writability"
  local hits
  hits=$(find /etc/apt/apt.conf.d /etc/dpkg/dpkg.cfg.d -maxdepth 1 -type f -writable 2>/dev/null | head -5)
  if [ -n "$hits" ]; then
    finding CRITICAL "apt_hooks" "Writable apt/dpkg config (Pre-Invoke hooks run as root)" \
      "$(printf '%s' "$hits" | join_lines)" \
      "chown root:root && chmod 644; APT::Update::Pre-Invoke / DPkg::Pre-Invoke run shell commands as root on every apt/dpkg run"
  fi
  if [ -w /etc/apt/apt.conf.d ] || [ -w /etc/dpkg/dpkg.cfg.d ]; then
    finding HIGH "apt_hooks" "Writable apt/dpkg config directory" \
      "$(ls -ld /etc/apt/apt.conf.d /etc/dpkg/dpkg.cfg.d 2>/dev/null | tr '\n' ' ')" \
      "chmod 755 the directories; a new conf file can add root-executed hooks"
  fi
}

# ---------------------------------------------------------------------------
# driver
# ---------------------------------------------------------------------------
METHODS=(sudo suid capabilities cron writable_paths groups nfs kernel credentials services ld_preload misc docker_sock polkit sudo_samedit sysctl mounts home_loot gecos suid_shells path_hijack systemd_units modprobe ssh_config lxd_sock acls shell_rc env_secrets init_scripts ld_conf interpreter_libs container proc_cmdline wildcard_jobs pam backups cloud_creds mount_config root_sessions db_root sudo_targets suid_writable systemd_exec ssh_agent ssh_authorized_keys orphaned_files krb_ccache cron_spool sudo_tokens devices kernel_modules writable_sockets logrotate apt_hooks)

list_methods() { printf '%s\n' "${METHODS[@]}"; }

usage() {
  cat <<EOF
ascendscope v$VERSION — multi-method Linux privilege escalation auditor (read-only)

Usage:
  $0                run all methods, human-readable report
  $0 --json         emit JSON report
  $0 --method NAME  run one method (see --list)
  $0 --recipes      after the audit, print manual exploitation recipes per finding
  $0 --guide        after the audit, numbered escalation guide (fastest paths first) plus recipes
  $0 --no-banner    suppress the startup banner
  $0 --list         list method names
  $0 -h|--help      this help
  $0 -v|--version   version
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --json) JSON_OUT=1; shift ;;
    --method) ONLY_METHOD="${2:-}"; shift 2 ;;
    --recipes) RECIPES=1; shift ;;
    --guide) RECIPES=1; GUIDE=1; shift ;;
    --no-banner) NO_BANNER=1; shift ;;
    --list) list_methods; exit 0 ;;
    -h|--help) print_banner; usage; exit 0 ;;
    -v|--version) echo "ascendscope $VERSION"; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[ "$JSON_OUT" -eq 0 ] && {
  print_banner
  printf '%s%sascendscope v%s%s — read-only audit\n' "$C_BOLD" "$C_MAGENTA" "$VERSION" "$C_RESET"
  printf 'host: %s  user: %s (uid=%s)  date: %s\n' "$HOST_NAME" "$USER_NAME" "$UID_NUM" "$(date)"
}

for m in "${METHODS[@]}"; do
  if [ -n "$ONLY_METHOD" ] && [ "$ONLY_METHOD" != "$m" ]; then continue; fi
  "method_$m" || note "method $m failed (continuing)"
done

END_TS=$(date +%s)

if [ "$JSON_OUT" -eq 1 ]; then
  printf '{\n  "tool": "ascendscope",\n  "version": "%s",\n  "host": "%s",\n  "user": "%s",\n  "uid": %s,\n  "duration_sec": %s,\n  "findings": [\n' \
    "$VERSION" "$HOST_NAME" "$USER_NAME" "$UID_NUM" "$((END_TS - START_TS))"
  local_i=0
  for f in "${FINDINGS[@]}"; do
    IFS='|' read -r sev method title evidence remediation <<< "$f"
    local_i=$((local_i + 1))
    [ "$local_i" -gt 1 ] && printf ',\n'
    printf '    {"severity": "%s", "method": "%s", "title": "%s", "evidence": "%s", "remediation": "%s"}' \
      "$(json_esc "$sev")" "$(json_esc "$method")" "$(json_esc "$title")" "$(json_esc "$evidence")" "$(json_esc "$remediation")"
  done
  printf '\n  ],\n  "finding_count": %d\n}\n' "$FINDINGS_COUNT"
else
  echo
  printf '%s%s== summary ==%s\n' "$C_BOLD" "$C_MAGENTA" "$C_RESET"
  echo "findings: $FINDINGS_COUNT  (duration: $((END_TS - START_TS))s)"
  declare -A sev_count=([CRITICAL]=0 [HIGH]=0 [MEDIUM]=0 [LOW]=0)
  for f in "${FINDINGS[@]}"; do
    sev="${f%%|*}"
    [ -n "${sev_count[$sev]+x}" ] && sev_count[$sev]=$((sev_count[$sev] + 1))
  done
  for sev in CRITICAL HIGH MEDIUM LOW; do
    printf '  %s%s: %s%s\n' "$(sev_color "$sev")" "$sev" "${sev_count[$sev]}" "$C_RESET"
  done
  if [ "$FINDINGS_COUNT" -gt 0 ]; then
    echo "review each item; this tool reports candidates, not confirmed exploits."
  fi
  if [ "$GUIDE" -eq 1 ]; then
    print_escalation_guide
  elif [ "$RECIPES" -eq 1 ]; then
    print_recipes
  fi
fi
