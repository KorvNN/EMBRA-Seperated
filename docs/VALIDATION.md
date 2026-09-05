# EMBRA Collector Doğrulaması

Bu doğrulama, EMBRA'nın kendi alarmını tekrar okuyup başarılı saymaz. Ayrı bir
probe süreci syscall'ı çağırır ve gerçek dönüş kodu/errno'yu **ground truth**
olarak üretir. Runner aynı PID için EMBRA timeline'ındaki ham event'i bulur ve
şunları karşılaştırır:

- event type;
- `severity_qualifier`;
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
dener, var olmayan bir `/var/log/embra-validation-*` yolunu silmeyi dener,
sıfır baytlık geçersiz bir kernel modülü ile `init_module` çağırır ve NULL
attribute/sıfır boyutla `bpf(BPF_PROG_LOAD)` çağırır. Son iki çağrı geçerli bir
modül veya BPF programı yükleyemez; yalnız enter→exit/outcome hattını sınar.
Yetki yokluğu başarısız test değildir: kernel `EPERM/EACCES` döndürürse ground
truth `denied` olur ve EMBRA'nın da aynı outcome'u üretmesi beklenir.

Kmod ve BPF tracepoint'leri çekirdeğe göre opsiyoneldir. Runner
`/api/health.probes.manifest` üzerinden enter ve exit probe'larının gerçekten
bağlı olduğunu doğrular. Destek yoksa senaryo başarılı sayılmaz; raporda
`skipped: true` ve açık gerekçeyle yer alır. Collector event'i bağlı probe'a
rağmen görülmezse normal test hatasıdır ve süreç sıfırdan farklı çıkar.

## Detector TP/FP kontrat matrisi

Shipped Sigma ruleset ve korelasyon katmanını etiketli normalize event'lerle
çalıştırmak için:

```bash
./scripts/validate-detections.sh \
  -output artifacts/validation/detector-matrix.json
```

Matris 11 true-positive beklentisini ve 11 hedefli false-positive korumasını
kapsar. Sigma tarafında dört canlı simülasyon kuralı ile p10k/Codex/pacman
filtreleri; korelasyon tarafında yedi zincirin tamamı ile systemd proc-fd,
loopback, browser→shell, sudo, farklı PID, normal sibling ve exec-replacement
negatifleri vardır. Her vaka hedef alarm kimliğinin `present` veya `absent`
olmasını makinece doğrular ve JSON raporlar.

Bu matris detector mantığının **normalize edilmiş, etiketli girdilere karşı
regresyon kontratıdır**. Collector'ın gerçek kernel olayını yakaladığını veya
normal iş yükündeki saha FP oranını tek başına kanıtlamaz. Bunları sırasıyla
`validate-coverage.sh`, canlı Sigma simülasyonu ve çok-ortam soak ölçümü kanıtlar.

## Normal-yük soak ölçümü

```bash
./scripts/fp-observe.sh 3600 > artifacts/validation/soak-1h.json
```

Rapor health sayaçlarını pencere başı/sonu karşılaştırır; bus drop, read/decode
hatası, ring-buffer drop'u, counter reset'i ve API örnek sınırına çarpma ayrı
görünür. Bunlardan biri varsa script başarısız çıkar; kayıplı örnekten FP oranı
üretilmez. Temiz pencerede event/saniye, actionable alarm/host-gün, kaynak,
severity, kural ve fingerprint farkları karşılaştırılabilir. Çok-ortam çıkış
ölçütü için aynı komut kernel/distro/container profiliyle birlikte arşivlenir.

## Kontrollü exec yükü ve bağımsız event sayımı

Çalışan ajan üzerinde bounded bir exec burst üretip child PID ground truth'unu
timeline ile bire bir karşılaştırmak için:

```bash
./scripts/validate-load.sh \
  -count 1000 \
  -concurrency 32 \
  -output artifacts/validation/load-1000.json
```

Runner yalnız sistemdeki `true` binary'sini çalıştırır. Başarılı başlatılan her
child PID'ini bağımsız listeler; `process_exec` timeline'ında aynı PID'leri ve
`verified` fingerprint'i arar. Pencere başı/sonu bus/read/decode/ring drop'u,
counter reset/regression ve 5000-event truncation da geçiş koşuludur. Böylece
"yük ürettik ve ajan kendi kayıtlarını saydı" yerine üretici sayısı ile sensör
sayısı ayrı kaynaklardan karşılaştırılır. Varsayılan 500 exec/16 concurrency'dir;
sert üst sınır 4000'dir.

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
| geçersiz sıfır bayt `init_module` | `kmod` | `load` |
| geçersiz NULL-attr `BPF_PROG_LOAD` | `bpf` | `prog_load` |

Bu matris **kapsanan sınıfların collector sözleşmesini** ölçer; genel saldırı
kapsamı iddiası değildir. Gerçek ajan raporları ile çok-kernel/distro/container
koşumları sonraki validation rock'larıdır.

## Kanıt seviyeleri

1. Birim test: kendi fonksiyonlarımızın iç tutarlılığı.
2. Collector sözleşmesi: gerçek syscall dönüşü ile ham EMBRA event'i karşılaştırılır.
3. Detector TP/FP: normalize event'ten başlayan 11 TP + 11 hedefli FP kontratı.
4. Ortam doğrulaması: aynı matris 2–3 kernel/distro ve container profilinde.
5. Operasyonel eşik: sensor recall, alarm/host-gün ve high/critical FP ölçülür.

Executable fingerprint bu doğrulamada event kimliği/bütünlüğü için kullanılır;
davranış öğrenme veya dinamik severity girdisi değildir.
