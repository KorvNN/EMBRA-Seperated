 <div align="center">


<img src="docs/assets/embra-banner.svg" alt="EMBRA — Embrace The System" width="600"/>


<br/>


**Linux sistemleriniz için canlı runtime görünürlüğü ve güvenlik sıkılaştırması — tek araçta, tek arayüzde.**


EMBRA süreçleri, sistem çağrılarını ve ağ etkinliğini gerçek zamanlı izler; bunu sistem yapılandırmasının güvenlik denetimiyle birleştirir ve size ne olup bittiğini gösterip nasıl sağlamlaştıracağınızı önerir.


</div> 

---

## Neden EMBRA

Geleneksel araçlar ya runtime izler ya da yapılandırmayı denetler; ikisini
birden, tek yerde nadiren yapar. EMBRA bu boşluğu dolduran hafif, tek-parça bir
gözlemci olarak tasarlandı:

- **Tek binary, sıfır bağımlılık.** Kendi hafif eBPF sensörü birincildir — kurmanız
  gereken harici bir agent yoktur.
  
- **İzler ve önerir, sistemi değiştirmez.** EMBRA gözlem ve tavsiye katmanıdır;
  hiçbir zaman sessizce yapılandırma değiştirmez. Müdahale her zaman sizin onayınıza bağlıdır.

---

## Tespit Yaklaşımı

- **Outcome-farkında kernel sensörü.** Güvenlik-ilgili syscall'lar (ptrace,
  setuid/setgid, kernel modülü, eBPF, mount, namespace, ham soket, izlenen
  dosya erişimi/silmesi) enter→exit korelasyonuyla izlenir: başarısız deneme
  başarılı eylemle aynı önemi almaz, alarmlar `outcome` + `errno` taşır.
- **Sigma kuralları — tek kural formatı.** SigmaHQ Linux kural seti gömülü
  gelir; yerel istisnalar upstream dosyalara dokunmadan Sigma v2 global
  filter dokümanlarıyla tanımlanır (`configs/sigma/local/`).
- **Korelasyon zincirleri.** Ters kabuk, fileless yürütme, yetki yükseltme +
  kabuk, rootkit + iz temizleme, veri imhası, kimlik bilgisi sızdırma,
  indir-ve-çalıştır desenleri çok-adımlı zincirlerle yakalanır; yalnız
  gerçekleşen (başarılı) eylemler zincire girer.
- **Telemetri dürüstlüğü.** Probe attach durumu, ring-buffer kayıpları ve
  decode hataları `/api/health`'te görünür — sensör kaybettiğini saklamaz.
- **Sırada:** ikili kimliği (parmak izi) başına yenilik puanlaması —
  "bu süreç bunu ilk kez mi yapıyor" (tasarım: [`PLAN.md`](PLAN.md) +
  [`PLAN-ADIM4.md`](PLAN-ADIM4.md)).

Opsiyonel oto-tepki (`EMBRA_AUTO_SUSPEND`) varsayılan olarak **kapalıdır** ve
yalnız çok-adımlı korelasyon teyidiyle tetiklenir; tehdit sorguları tamamen
lokaldir — bağlantı hedefleri hiçbir dış servise gönderilmez.

---

## Nasıl Çalıştırılır

Gerekenler: Go, clang + bpftool (eBPF için), Node/npm (arayüz için).

```bash
./build.sh              # arayüz + binary birlikte derlenir
sudo ./bin/embra        # eBPF için root gerekir
```

Arayüz: **<http://localhost:8080>**

Sisteminizle birlikte otomatik başlaması için `packaging/` altında systemd, OpenRC
ve runit servis dosyaları hazırdır; arayüzdeki **Ayarlar** sekmesi kurulumunuza uygun
komutları gösterir.

Ayrıntılı derleme, ortam değişkenleri ve servis kurulumu: [`docs/SETUP.md`](docs/SETUP.md).

---
