<div align="center">

<img src="docs/assets/embra-banner.svg" alt="EMBRA — Embrace The System" width="600" style="margin-bottom: 60px;"/>

**Linux sistemleriniz için canlı çalışma-zamanı görünürlüğü ve güvenlik sıkılaştırması — tek araçta, tek arayüzde.**

EMBRA süreçleri, sistem çağrılarını ve ağ etkinliğini gerçek zamanlı izler; bunu
sistem yapılandırmasının güvenlik denetimiyle birleştirir ve size ne olup bittiğini
gösterip nasıl sağlamlaştıracağınızı önerir.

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

## Öne çıkanlar

**Runtime görünürlüğü**
Süreç yaşam döngüsü, güvenlik açısından kritik sistem çağrıları ve giden ağ bağlantıları
kalıcı bir zaman çizelgesinde analiz edilir.

---

## Hızlı başlangıç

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
