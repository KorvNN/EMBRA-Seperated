# Tespit Kataloğu ve ATT&CK Eşlemesi

EMBRA'nın ürettiği her alarmın MITRE ATT&CK tekniği ile eşlemesi ve hangi
testle doğrulandığı. "Güvenilirlik" = kural sayısı değil, her tespitin bir
saldırı senaryosunda ateşlendiğinin **ve** temiz durumda ateşlenmediğinin
testle kanıtlanmasıdır.

Alarm detay panelinde teknik, MITRE ATT&CK sayfasına bağlantılı bir rozet
olarak görünür.

## Kapsam iki eksende ölçülür

**Genişlik** = kaç taktik. **Derinlik** = bir tekniği ne kadar kucakladığımız —
gerçekte kaç prosedürü yakalayıp kaçını kaçırdığımız. Hiçbir araç bir tekniğin
her prosedürünü yakalamaz; amaç yaygın olanları yakalamak ve kaçırdığını
**dürüstçe belgelemektir**.

### Genişlik — taktik kapsamı

| Taktik | Kapsam | Durum |
|---|---|---|
| Execution | revshell, fileless, downloader→geçici payload exec | 🟢 |
| Privilege Escalation | setid, privesc→shell | 🟢 |
| Defense Evasion | memfd, ptrace, unlink, bpf/kmod, rootkit+evasion | 🟢 |
| Command & Control | zararlı IP + DNS | 🟢 |
| Persistence | cron/sudoers/authorized_keys/systemd/profile.d/ld.so.preload yazımı, ATT&CK etiketli | 🟢 |
| Credential Access | shadow/ssh-key okuma + exfil zinciri | 🟢 |
| Collection / Exfiltration | kimlik-bilgisi okuma → dış bağlantı (cred_exfil) | 🟢 |
| Discovery | ham soket | 🟡 zayıf |
| Impact (ransomware/wiper) | çekirdek hız sayacı: toplu silme/rename | 🟢 |
| Lateral Movement | — | ⚪ kapsam dışı (tek host runtime) |

### Derinlik — teknik başına prosedür kapsamı

Her teknik için: yakaladığımız gerçek prosedürler ve bilinen kör noktalar.

| Teknik | Yakalanan prosedürler | Kör nokta (kabul edilen) |
|---|---|---|
| Process Injection (T1055) | ptrace POKE*/SETREGS/ATTACH | `/proc/pid/mem` yazımı, LD_PRELOAD, ptrace olmayan enjeksiyon |
| Reverse Shell (T1059.004) | bash `/dev/tcp`, `nc/ncat/socat -e`, python/perl/php/ruby/lua/openssl/awk/gawk/tclsh/expect→kabuk | çok-aşamalı stager, tamamen özel protokol |
| Priv-Esc (T1068/T1548) | `setuid(0)`→kabuk (syscall yolu) | dirtypipe/dirtycred (cred struct ezme, setuid çağırmaz), capability abuse |
| Fileless (T1620) | memfd→exec, `/proc/*/fd` exec | diske yazıp hemen silen (memfd olmayan) |
| C2 (T1071) | bilinen zararlı IP/domain (IOC eşleşme) | IOC'de olmayan yeni altyapı, DoH ile gizlenen DNS |
| Rootkit (T1014) | LKM/eBPF yükleme + log silme | kullanıcı-uzay LD_PRELOAD rootkit, syscall tablosu dışı teknik |
| Persistence (T1053/T1098/T1543/T1574) | cron/sudoers/authorized_keys/**systemd unit**/**profile.d**/**ld.so.preload** yazımı, teknik etiketli | `.bashrc` (kernel /home filtresi dışı), init.d |
| Credential Access (T1552/T1003) | shadow/ssh-key **okuma** + **okuma→exfil zinciri** | bellek kazıma, `/proc/*/environ`, tarayıcı kasası |
| Impact (T1485/T1486) | çekirdek hız sayacı: 4 sn'de 80+ silme/rename (TÜM yollar) | in-place şifreleme (silme/rename yapmayan), yavaş (düşük hızlı) fidye |

**Sonuç:** derinlik yaygın prosedürlerde 🟢. Kalan kör noktalar (bellek kazıma,
`/proc/pid/mem` enjeksiyon, DoH, dirtycred) çekirdek tarafında yeni prob gerektirir
— bilinçli olarak belgelenmiş, kapsam dışı değil ertelenmiştir.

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
| `file_open` shadow okuma | T1003.008 | Credential Access | critical |
| `file_open` ssh özel anahtar okuma | T1552.004 | Credential Access | high |
| `file_open` ld.so.preload yazma | T1574.006 | Persistence / Defense-Evasion | critical |
| `file_open` sudoers/cron/systemd/profile.d yazma | T1548.003 / T1053.003 / T1543.002 / T1546.004 | Persistence | high–critical |
| `mass_delete` (çekirdek hız sayacı) | T1485 | Impact | high |

## Çok-adımlı zincirler (correlate)

Tek event'in göremediği desenler. En yüksek fidelity / en düşük yanlış
pozitif burada — her zincir hem pozitif hem yanlış-pozitif testiyle korunur.

| Zincir | Adımlar | Teknik | Severity | Pozitif test | Yanlış-pozitif testi |
|---|---|---|---|---|---|
| `fileless_exec` | memfd → memfd/fd yolundan exec | T1620 | critical | `TestFilelessMemfdExec` | `TestProcFdExecWithoutMemfdIgnored`, `TestSystemdExecutorNotFlagged` |
| `revshell` | kabuk exec → dış bağlantı / netTool → kabuk çocuğu | T1059.004 | high | `TestShellThenConnect`, `TestNetToolSpawnsShell` | `TestShellReplacedByExecNotFlagged`, `TestShellConnectLoopbackIgnored`, `TestBrowserSpawnsShellNoAlert` |
| `privesc_shell` | root'a yükselme (setuid 0) → kabuk | T1068 | high | `TestPrivescShellChain`, `TestPrivescChildShellChain` | `TestSudoDoesNotTriggerPrivesc`, `TestPrivilegeDropDoesNotTrigger` |
| `rootkit_evasion` | gizli yükleme (kmod/bpf/rawsock) → log yolunda silme | T1014 | critical | `TestRootkitEvasionChain` | `TestUnlinkWithoutStealthIgnored`, `TestStealthThenNonLogUnlinkIgnored` |
| `cred_exfil` | shadow/ssh-key okuma → dış bağlantı | T1552 | high | `TestCredExfilChain`, `TestSSHKeyExfilChain` | `TestCredReadWithoutConnectIgnored`, `TestNonCredReadNoExfil`, `TestLoopbackExfilIgnored` |
| `download_exec` | curl/wget dış bağlantı → aynı parent altında geçici dizinden exec | T1105 | high | `TestDownloadExecSiblingChain`, `TestDownloadExecDirectReplacement` | `TestDownloadThenNormalSiblingIgnored`, `TestDownloadExecDifferentParentIgnored`, `TestDownloadExecWindowExpiry`, `TestDownloadLoopbackIgnored` |

## Çekirdek hız sayacı (Impact)

Ransomware/wiper'ı ele veren şey tek bir olay değil, kısa sürede yüzlerce
dosyayı silmesi/yeniden adlandırmasıdır. Bu yüzden `mass_delete` bir correlate
zinciri değil, **çekirdek-tarafı per-PID hız sayacıdır** (`bpf/syscall_counter.c`,
`note_destructive`): izleme listesinden bağımsız olarak (/home dahil TÜM yollar)
silme+rename sayılır; 4 saniyelik pencerede eşik (80) aşılınca timeline'a **tek**
olay basılır (her olayı raporlamak akışı boğardı), pencere başına bir alarm.

Meşru toplu işlemler de (`rm -rf`, derleme temizliği, yedek geri yükleme) bu
deseni üretebilir — bu yüzden severity `high`, mesaj "olası" ve sayaç gösterilir;
analist teyit eder. Eşik/pencere `MASS_THRESHOLD` / `MASS_WINDOW_NS` ile ayarlanır.

## Sigma kuralları

İthal ve kendi yazdığımız Sigma kuralları `tags: [attack.tXXXX]` alanından
teknik türetir; eşleşen alarm aynı `technique` alanını taşır. Kural
etiketsizse tetikleyen event'in tekniği devralınır.

## Doğrulama

```bash
go test ./internal/correlate/ ./internal/detect/ ./internal/collector/...
```

Çalışan EMBRA üzerinde collector → Sigma → SQLite API hattını zararsız `/tmp`
ve loopback senaryolarıyla uçtan uca doğrulamak için:

```bash
./scripts/simulate-detections.sh
```

Senaryoların güvenlik sınırı ve beklenen kural ID'leri:
[`SIMULATION.md`](SIMULATION.md).

Yeni bir tespit "eklendi" sayılmadan önce: (1) senaryosunu ateşleyen bir test,
(2) yakın bir temiz durumda ateşlenmediğini gösteren bir test bu dosyaya
işlenmelidir.
