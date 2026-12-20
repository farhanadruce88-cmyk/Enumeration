# IKB21403 Vulnerability Analysis — Chapter 5: Enumeration

- **Student:** Farhan
- **Attacker Machine:** Windows (`C:\Users\Farhan`, VMware) & Kali Linux (`farhan@kali`, VMware)
- **Target Machine:** Metasploitable 2 (`192.168.220.132`, VMware)
- **Date:** December 19–20, 2026
- **Scope:** Authorized lab environment — 13 enumeration challenges (Challenges 1–13)

## Executive Summary

This report documents 13 enumeration challenges executed against a Metasploitable 2 virtual machine (`192.168.220.132`) using Windows (`cmd.exe`) and Kali Linux attacker VMs. Key findings include an unauthenticated world-accessible NFS root export (`/ *`), permissive SMB null sessions with share/user disclosure, anonymous FTP login on `vsFTPd 2.3.4`, 17 open TCP ports on a fast scan, and SMTP banner/partial `VRFY` disclosure, while SNMP (`161/udp`), LDAP (`389/tcp`), and NTP (`123/udp`) were inactive or unreachable.

| # | Challenge | Command / Tool | Status | Key Finding |
|---|---|---|---|---|
| 1 | NetBIOS Enumeration | `nbtstat -a` | Success | `METASPLOITABLE` (`<00>`, `<03>`, `<20>`), `WORKGROUP` |
| 2 | Fast Nmap Scan | `nmap -F` | Success | 17 open TCP ports (FTP, SSH, Telnet, SMTP, DNS, HTTP, SMB, NFS, DBs, VNC) |
| 3 | DNS Records | `dig ANY`, `nslookup` | Partial / Caveat | `dig ANY` returned `NOTIMP`; `nslookup` appended `.localdomain` (`142.251.153.119`) |
| 4 | SNMPwalk | `nmap -sU -p 161`, `snmpwalk` | Closed / Inactive | `161/udp` closed; `snmpwalk` timed out |
| 5 | TTL OS Fingerprinting | `ping -c 4` | Success | `ttl=64` (indicates Linux/Unix) |
| 6 | Anonymous LDAP Query | `ldapsearch` | Unreachable | `Can't contact LDAP server (-1)` |
| 7 | SMTP VRFY / EXPN | `nc <IP> 25` | Partial | Postfix banner disclosed; `VRFY` returned `252`, `EXPN` returned `502` |
| 8 | NTP Enumeration | `ntpq -p` | Inactive | Socket error (`ntpd` likely not running) |
| 9 | FTP Banner | `nc <IP> 21` | Success | `220 (vsFTPd 2.3.4)` |
| 10 | Anonymous FTP Login | `ftp <IP>` | Success | `230 Login successful.` (`ls` empty) |
| 11 | SMB NSE Enumeration | `nmap --script smb-*` | Success | `Samba 3.0.20-Debian`, `localdomain`, RID user list |
| 12 | Enum4linux | `enum4linux -a` | Success | Null session, `tmp` share accessible, weak password policy, user/group dump |
| 13 | NFS Exports | `showmount -e` | **Critical** | World-accessible root export: `/ *` |

## Challenge Details & Evidence

### Challenge 1 — NetBIOS Enumeration
- **Command (Windows):** `nbtstat -a 192.168.220.132`
- **Observation:** Returned NetBIOS names `METASPLOITABLE` (`<00>` workstation, `<03>` messenger, `<20>` file server) and `WORKGROUP` (`<00>`, `<1D>`, `<1E>`), with `MAC Address = 00-00-00-00-00-00`. (Note: `Node IpAddress` shown at the top is the local interface `192.168.220.131`.)
- **Screenshot:** ![Challenge 1 NetBIOS](<images/Screenshot 2026-12-19 001901.png>)

### Challenge 2 — Fast Nmap Scan
- **Command (Windows):** `nmap -F 192.168.220.132`
- **Observation:** Host is up (`0.0013s` latency) with 82 closed ports and 17 open TCP ports: `21/tcp` (ftp), `22/tcp` (ssh), `23/tcp` (telnet), `25/tcp` (smtp), `53/tcp` (domain), `80/tcp` (http), `111/tcp` (rpcbind), `139/tcp` (netbios-ssn), `445/tcp` (microsoft-ds), `513/tcp` (login), `514/tcp` (shell), `2049/tcp` (nfs), `2121/tcp` (ccproxy-ftp), `3306/tcp` (mysql), `5432/tcp` (postgresql), `5900/tcp` (vnc), `6000/tcp` (X11), and `8009/tcp` (ajp13).
- **Screenshot:** ![Challenge 2 Fast Nmap Scan](<images/Screenshot 2026-12-19 002005.png>)

### Challenge 3 — DNS Records
- **Commands:** `dig ANY www.google.com` (Metasploitable shell) and `nslookup www.google.com` (Windows)
- **Observation:** `dig ANY www.google.com` using resolver `192.168.220.2` returned `status: NOTIMP` with 0 answers. `nslookup www.google.com` resolved via `192.168.220.2` to `142.251.153.119`, displaying `www.google.com.localdomain` due to search-suffix appending.
- **Screenshots:** ![Challenge 3 dig ANY](<images/Screenshot 2026-12-19 002447.png>) ![Challenge 3 nslookup](<images/Screenshot 2026-12-19 002514.png>)

### Challenge 4 — SNMPwalk
- **Commands (Kali):** `sudo nmap -sU -p 161 192.168.220.132` and `snmpwalk -v1 -c public 192.168.220.132`
- **Observation:** Nmap reported `161/udp closed snmp`, and `snmpwalk` timed out with `No Response from 192.168.220.132`. (`sudo service snmpd status` was checked locally on Kali rather than on the target.)
- **Screenshot:** ![Challenge 4 SNMPwalk](<images/Screenshot 2026-12-20 223610.png>)

### Challenge 5 — TTL OS Fingerprinting
- **Command (Kali):** `ping -c 4 192.168.220.132`
- **Observation:** All 4 ICMP echo replies returned `ttl=64` with `0%` packet loss (RTT `0.556–1.509 ms`), indicating a **Linux/Unix** host.
- **Screenshot:** ![Challenge 5 TTL OS Fingerprinting](<images/Screenshot 2026-12-20 224000.png>)

### Challenge 6 — Anonymous LDAP Query
- **Command (Kali):** `ldapsearch -x -H ldap://192.168.220.132 -b "dc=example,dc=com" | tee challenge6_ldap.txt`
- **Observation:** Returned `ldap_sasl_bind(SIMPLE): Can't contact LDAP server (-1)`. No LDAP directory service is reachable on TCP port 389.
- **Screenshot:** ![Challenge 6 LDAP](<images/Screenshot 2026-12-20 224135.png>)

### Challenge 7 — SMTP VRFY / EXPN
- **Command (Kali):** `nc 192.168.220.132 25` followed by `VRFY root`, `EXPN admin`, and `QUIT`
- **Observation:** Banner `220 metasploitable.localdomain ESMTP Postfix (Ubuntu)`; `VRFY root` returned `252 2.0.0 root`; `EXPN admin` returned `502 5.5.2 Error: command not recognized`; `QUIT` returned `221 2.0.0 Bye`.
- **Screenshot:** ![Challenge 7 SMTP](<images/Screenshot 2026-12-20 224344.png>)

### Challenge 8 — NTP Enumeration
- **Command (Kali):** `ntpq -p 192.168.220.132`
- **Observation:** Returned `***Socket error; probably ntpd is not running`.
- **Screenshot:** ![Challenge 8 NTP](<images/Screenshot 2026-12-20 224629.png>)

### Challenge 9 — FTP Banner
- **Command (Kali):** `nc 192.168.220.132 21`
- **Observation:** Returned `220 (vsFTPd 2.3.4)`.
- **Screenshot:** ![Challenge 9 FTP Banner](<images/Screenshot 2026-12-20 224740.png>)

### Challenge 10 — Anonymous FTP Login
- **Command (Kali):** `ftp 192.168.220.132` (`anonymous`, blank password, `ls`, `bye`)
- **Observation:** Allowed unauthenticated login (`230 Login successful.`); `ls` succeeded (`226 Directory send OK.`) with no visible entries.
- **Screenshot:** ![Challenge 10 Anonymous FTP](<images/Screenshot 2026-12-20 224936.png>)

### Challenge 11 — SMB NSE Enumeration
- **Commands (Kali):** `nmap --script smb-os-discovery -p445 192.168.220.132` and `nmap --script smb-enum-users -p445 192.168.220.132`
- **Observation:** `Unix (Samba 3.0.20-Debian)`, computer name `metasploitable`, domain `localdomain`, FQDN `metasploitable.localdomain`, plus RID-mapped local/system accounts.
- **Screenshots:** ![Challenge 11 SMB Enum Users](<images/Screenshot 2026-12-20 225213.jpg>) ![Challenge 11 SMB OS Discovery](<images/Screenshot 2026-12-20 225151.png>)

### Challenge 12 — Enum4linux
- **Command (Kali):** `enum4linux -a 192.168.220.132 | tee challenge12_enum4linux.txt`
- **Observation:** Null session allowed (`WORKGROUP`), shares `print$`, `tmp` (`oh noes!`, mapping/listing `OK`), `opt`, `IPC$`, `ADMIN$`; weak password policy; user/group dump including `Administrator`, `root`, `msfadmin`, `Domain Admins`, `Domain Users`.
- **Screenshots:** ![Challenge 12 Enum4linux 1](<images/Screenshot 2026-12-20 225414.png>) ![Challenge 12 Enum4linux 2](<images/Screenshot 2026-12-20 225430.png>) ![Challenge 12 Enum4linux 3](<images/Screenshot 2026-12-20 225526.png>) ![Challenge 12 Enum4linux 4](<images/Screenshot 2026-12-20 225621.png>) ![Challenge 12 Enum4linux 5](<images/Screenshot 2026-12-20 225641.png>)

### Challenge 13 — NFS Exports
- **Command (Kali):** `showmount -e 192.168.220.132 | tee challenge13_nfs.txt`
- **Observation:** Export list showed `/ *` (root filesystem exported to any host).
- **Screenshot:** ![Challenge 13 NFS Exports](<images/Screenshot 2026-12-20 225811.png>)

## Remediation Recommendations

1. **Restrict NFS exports (`Challenge 13`):** Limit `/etc/exports` to trusted subnets/IPs and least-privilege paths instead of `/ *`.
2. **Harden SMB & NetBIOS (`Challenges 1, 11, 12`):** Disable null sessions, restrict unnecessary shares like `tmp`, upgrade Samba, and enforce password complexity/lockout policies.
3. **Reduce exposed attack surface (`Challenge 2`):** Close or firewall unused legacy services (Telnet, rsh/rexec, VNC, X11, unauthenticated databases) on internal/lab hosts.
4. **Disable or upgrade FTP (`Challenges 9 & 10`):** Replace `vsFTPd 2.3.4` with SFTP and disable anonymous logins.
5. **Minimize SMTP exposure (`Challenge 7`):** Keep `EXPN` disabled and set `disable_vrfy_command = yes` in Postfix.
