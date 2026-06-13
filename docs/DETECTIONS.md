# Tespit Kataloğu ve ATT&CK Eşlemesi

EMBRA'nın ürettiği her alarmın MITRE ATT&CK tekniği ile eşlemesi ve hangi
testle doğrulandığı. "Güvenilirlik" = kural sayısı değil, her tespitin bir
saldırı senaryosunda ateşlendiğinin **ve** temiz durumda ateşlenmediğinin
testle kanıtlanmasıdır.

Alarm detay panelinde teknik, MITRE ATT&CK sayfasına bağlantılı bir rozet
olarak görünür.

## Tek-event tespitleri (collector etiketler)

Bu olaylar çekirdek tarafında zaten seyrekleştirilip severity'lenerek
timeline'a düşer; ATT&CK tekniği emisyon anında `Fields["technique"]` olarak
eklenir. Ayrı bir kural değil, var olan sinyalin zenginleştirilmesidir.

| Event | Teknik | Taktik | Severity koşulu |
|---|---|---|---|
| `ptrace` (POKETEXT/SETREGS/ATTACH…) | T1055.008 | Priv-Esc / Defense-Evasion | yazma=critical, attach=high |
| `setid` (uid≠0 → 0) | T1548.001 | Privilege Escalation | critical |
| `setgid` (gid≠0 → 0) | T1548.001 | Privilege Escalation | high |
| `kmod` (init/finit/delete_module) | T1547.006 | Persistence / Rootkit | high |
| `bpf` (BPF_PROG_LOAD) | T1014 | Defense-Evasion / Rootkit | high |
| `rawsock` (SOCK_RAW/AF_PACKET) | T1040 | Discovery / Credential-Access | high |
| `mount` / `namespace` | T1611 | Escape to Host | medium (user ns=high) |
| `unlink` (izlenen yol) | T1070 | Defense-Evasion | high |
| `memfd` | T1620 | Defense-Evasion | info (zincirde yükselir) |
| `net_connect` (zararlı IP) | T1071 | Command & Control | critical |
| `dns_query` (zararlı domain) | T1071.004 | Command & Control | critical |

## Çok-adımlı zincirler (correlate)

Tek event'in göremediği desenler. En yüksek fidelity / en düşük yanlış
pozitif burada — her zincir hem pozitif hem yanlış-pozitif testiyle korunur.

| Zincir | Adımlar | Teknik | Severity | Pozitif test | Yanlış-pozitif testi |
|---|---|---|---|---|---|
| `fileless_exec` | memfd → memfd/fd yolundan exec | T1620 | critical | `TestFilelessMemfdExec` | `TestProcFdExecWithoutMemfdIgnored`, `TestSystemdExecutorNotFlagged` |
| `revshell` | kabuk exec → dış bağlantı / netTool → kabuk çocuğu | T1059.004 | high | `TestShellThenConnect`, `TestNetToolSpawnsShell` | `TestShellReplacedByExecNotFlagged`, `TestShellConnectLoopbackIgnored`, `TestBrowserSpawnsShellNoAlert` |
| `privesc_shell` | root'a yükselme (setuid 0) → kabuk | T1068 | high | `TestPrivescShellChain`, `TestPrivescChildShellChain` | `TestSudoDoesNotTriggerPrivesc`, `TestPrivilegeDropDoesNotTrigger` |
| `rootkit_evasion` | gizli yükleme (kmod/bpf/rawsock) → log yolunda silme | T1014 | critical | `TestRootkitEvasionChain` | `TestUnlinkWithoutStealthIgnored`, `TestStealthThenNonLogUnlinkIgnored` |

## Sigma kuralları

İthal ve kendi yazdığımız Sigma kuralları `tags: [attack.tXXXX]` alanından
teknik türetir; eşleşen alarm aynı `technique` alanını taşır. Kural
etiketsizse tetikleyen event'in tekniği devralınır.

## Doğrulama

```bash
go test ./internal/correlate/ ./internal/detect/ ./internal/collector/...
```

Yeni bir tespit "eklendi" sayılmadan önce: (1) senaryosunu ateşleyen bir test,
(2) yakın bir temiz durumda ateşlenmediğini gösteren bir test bu dosyaya
işlenmelidir.
