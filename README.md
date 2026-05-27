<div align="center">

# EMBRA

### _Embrace The System_

**Linux sistemleriniz için canlı çalışma-zamanı görünürlüğü ve güvenlik sıkılaştırması — tek araçta, tek arayüzde.**

EMBRA süreçleri, sistem çağrılarını ve ağ etkinliğini gerçek zamanlı izler; bunu
sistem yapılandırmasının güvenlik denetimiyle birleştirir ve size ne olup bittiğini
gösterip nasıl sağlamlaştıracağınızı önerir.

</div>

---

## Neden EMBRA

Geleneksel araçlar ya çalışma-zamanı izler ya da yapılandırmayı denetler; ikisini
birden, tek yerde nadiren yapar. EMBRA bu boşluğu dolduran hafif, tek-parça bir
gözlemci olarak tasarlandı:

- **Tek binary, sıfır bağımlılık.** Kendi hafif eBPF sensörü birincildir — kurmanız
  gereken harici ajan yoktur. Tetragon/Falco gibi araçlar varsa opsiyonel olarak
  zenginleştirir, ama gerekli değildir.
- **İzler ve önerir, sistemi değiştirmez.** EMBRA gözlem ve tavsiye katmanıdır;
  hiçbir zaman sessizce yapılandırma değiştirmez. Müdahale her zaman sizin onayınıza bağlıdır.
- **Gizlilik önce.** Tehdit istihbaratı sorguları tamamen yereldir; izlediğiniz
  bağlantı hedefleri asla dışarı gönderilmez.
- **Modern arayüz.** Terminal logu değil, tam teşekküllü bir kontrol panosu:
  canlı süreç ağacı, olay akışı, ağ görünümü, anomali paneli ve tehdit istihbaratı.

## Öne çıkanlar

**Çalışma-zamanı görünürlüğü**
Süreç yaşam döngüsü (exec/exit soyağacı), güvenlik açısından kritik sistem çağrıları
(ayrıcalık yükseltme, kernel modülü yükleme, bellek-içi yürütme, namespace ve mount
manipülasyonu, iz silme) ve giden ağ bağlantıları — hepsi kalıcı bir zaman çizelgesinde.

**Akıllı tespit**
Endüstri standardı **Sigma** kurallarıyla (gömülü SigmaHQ Linux ruleset'i) tek-olay
tespiti; bunun ötesinde çok-adımlı saldırı zincirlerini yakalayan kendi korelasyon
katmanı — dosyasız yürütme ve ters kabuk gibi desenleri süreç soyağacıyla birlikte
("bash → nc → sh") raporlar.

**Tehdit istihbaratı**
Yedi güvenilir kaynaktan yarım milyondan fazla güncel tehdit göstergesi (zararlı IP
ve alan adları) otomatik indirilir ve yerel olarak eşleştirilir. DNS görünürlüğü
sayesinde zararlı bir alan adına yapılan sorgu anında yakalanır ve o adrese bağlanan
süreç kimliğiyle işaretlenir.

**Davranış profilleri**
EMBRA normal sistem davranışını öğrenir; sapmaları anomali olarak işaretler. Yanlış
alarmları tek tıkla onaylayıp "normal" olarak öğretebilirsiniz.

**Sistem sağlığı**
Canlı CPU/RAM/GPU telemetrisi, sıcaklık ve frekans — harici bağımlılık olmadan.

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

## Tasarım ilkeleri

1. **Kendi sensörümüz birincil**, harici ajanlar opsiyonel.
2. **Tek kural formatı: Sigma** — satıcı-bağımsız açık standart.
3. **Motor ≠ içerik** — kurallar ve tehdit beslemeleri kendi kadanslarında güncellenir.
4. **İzler ve önerir, değiştirmez** — sıkılaştırma önerileri; uygulama ayrı ve onaya bağlı.
5. **Gizlilik ve lisans disiplini** — yerel sorgular; referans projelerden kod kopyalanmaz.

Fazlar, tamamlananlar ve gerekçeler: [`docs/ROADMAP.md`](docs/ROADMAP.md) ·
Güncel iş panosu: [`KANBAN.md`](KANBAN.md).

## Durum

Aktif geliştirme aşamasında. Çalışma-zamanı görünürlüğü, Sigma tespit motoru,
korelasyon, tehdit istihbaratı ve DNS görünürlüğü çalışır durumda; şu an odak,
mevcut yetenekleri sağlamlaştırma (test kapsamı, ölçülmüş tespit kalitesi) üzerine.

## Teşekkür

Tetragon, Falco, Tracee ve Kunai projelerine tespit desenleri için ilham kaynağı
olarak teşekkür ederiz. EMBRA bu projelerin koddan bağımsız fikirlerini kendi Sigma
ve korelasyon katmanına taşır; kural dilleri veya kaynak kodları kopyalanmaz.
Gömülü Sigma kuralları SigmaHQ topluluğuna aittir (DRL lisansı ve yazar bilgisi korunur).
