# Canlı Tespit Simülasyonu

Bu betik EMBRA'nın `collector → Sigma → event bus → SQLite API` hattını gerçek
kernel event'leriyle, zararsız ve tekrarlanabilir biçimde doğrular.

## Önkoşullar

- EMBRA güncel binary ile çalışıyor olmalı.
- `curl`, `wget`, `chmod` ve `sh` bulunmalı.
- API varsayılan olarak `http://127.0.0.1:8080` adresinden erişilebilir olmalı.

## Çalıştırma

```bash
./scripts/simulate-detections.sh
```

Farklı API adresi için:

```bash
EMBRA_API=http://127.0.0.1:9090 ./scripts/simulate-detections.sh
```

Betik yalnız şunları yapar:

1. `/tmp/embra-sim-*` altında `exit 0` içeren geçici bir shell dosyası oluşturur
   ve executable yapar.
2. `curl` ve `wget` ile loopback üzerindeki kapalı `127.0.0.1:9` portuna en
   fazla bir saniyelik bağlantı dener.
3. Sigma'nın pipe-to-shell komut desenini çalıştırır; ağ isteği başarısız olduğu
   için shell'e içerik ulaşmaz.
4. Başlangıç zamanından sonraki alarm event'lerini API'den okuyup dört Sigma
   kural ID'sini doğrular.
5. Geçici dizini her çıkış yolunda siler.

Beklenen kurallar:

| Senaryo | Sigma kural ID |
|---|---|
| Curl/wget download + execute | `a2d9e2f3-0f43-4c7a-bcd9-9acfc0d723aa` |
| Chmod targeting sensitive directory | `6419afd1-3742-47a5-a7e6-b50386cd15f8` |
| Wget suspicious directory | `cf610c15-ed71-46e1-bdf8-2bd1a99de6c4` |
| Shell pipe to shell | `880973f3-9708-491c-a77b-2a35a1921158` |

Betik yalnız canlı EMBRA üzerinde anlamlıdır. Ünite seviyesinde aynı komut
desenlerinin yüklü Sigma kurallarıyla eşleşmesi `internal/detect` testlerinde
ayrıca doğrulanır.
