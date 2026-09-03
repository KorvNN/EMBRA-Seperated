# EMBRA Collector Doğrulaması

Bu doğrulama, EMBRA'nın kendi alarmını tekrar okuyup başarılı saymaz. Ayrı bir
probe süreci syscall'ı çağırır ve gerçek dönüş kodu/errno'yu **ground truth**
olarak üretir. Runner aynı PID için EMBRA timeline'ındaki ham event'i bulur ve
şunları karşılaştırır:

- event type;
- `score_qualifier`;
- `outcome` ve hata durumunda `errno`;
- operation (`mount`, `unshare`, `unlink` gibi);
- geçerli ve `verified` executable fingerprint.

## Çalıştırma

Önce EMBRA'yı çalıştırın. Ardından normal kullanıcıyla:

```bash
./scripts/validate-coverage.sh \
  -api http://127.0.0.1:8080 \
  -output artifacts/validation/$(date -u +%Y%m%dT%H%M%SZ).json
```

Probe'lar zararsızdır: hassas dosyayı yalnız okumayı dener, kendi child
process'ine ptrace attach dener, mevcut UID/GID'yi yeniden uygular, child process
içinde namespace/raw socket/memfd oluşturmayı dener, `/tmp` hedefine tmpfs mount
dener ve var olmayan bir `/var/log/embra-validation-*` yolunu silmeyi dener.
Yetki yokluğu başarısız test değildir: kernel `EPERM/EACCES` döndürürse ground
truth `denied` olur ve EMBRA'nın da aynı outcome'u üretmesi beklenir.

## İlk sözleşme matrisi

| Senaryo | Beklenen ham sınıf | Qualifier |
|---|---|---|
| `/etc/shadow` open | `file_open` | `/etc/shadow` |
| child'a `PTRACE_ATTACH` | `ptrace` | `attach` |
| mevcut UID'ye `setuid` | `setid` | `other` veya root için `reassert` |
| mevcut GID'ye `setgid` | `setgid` | `other` veya root için `reassert` |
| `unshare(CLONE_NEWUSER)` | `namespace` | `newuser` |
| ICMP `SOCK_RAW` | `rawsock` | `sock_raw` |
| `memfd_create` | `memfd` | `-` |
| `/tmp` hedefine tmpfs mount | `mount` | `other` |
| izlenen yolda unlink | `unlink` | `unlink` |

Bu matris **kapsanan sınıfların collector sözleşmesini** ölçer; genel saldırı
kapsamı iddiası değildir. `kmod` ve `bpf` için güvenli fixture, korelasyon/Sigma
TP senaryoları, bağımsız event-count karşılaştırması ve çok-kernel/distro/
container koşumları sonraki validation rock'larıdır.

## Kanıt seviyeleri

1. Birim test: kendi fonksiyonlarımızın iç tutarlılığı.
2. Collector sözleşmesi: gerçek syscall dönüşü ile ham EMBRA event'i karşılaştırılır.
3. Detector TP/FP: ham event'ten başlayan etiketli saldırı ve benign senaryolar.
4. Ortam doğrulaması: aynı matris 2–3 kernel/distro ve container profilinde.
5. Operasyonel eşik: sensor recall, alarm/host-gün ve high/critical FP ölçülür.

Active scoring'in çalışması yalnız mekanik aktivasyon kanıtıdır. Varsayılanı
active yapma kararı 3–5 seviyeleri ölçülmeden verilmez.
