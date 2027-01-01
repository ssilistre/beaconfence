<p align="center"><img src="docs/hero.svg" width="100%" alt="BeaconFence — Claude için yerel gizlilik denetimi"></p>

[English](README.md) · [Son sürüm](https://github.com/ssilistre/beaconfence/releases/latest) · [Teknik inceleme](docs/research.md) · [Güvenlik bildirimi](SECURITY.md)

# BeaconFence

Claude Desktop’ın önbelleğinde Sift ile ilişkili kayıtları sayar. `s-cdn.anthropic.com` adresine giden yeni istekleri engellemek için sistem kuralı ve tarayıcı eklentisi sunar. Hesap, arka plan servisi, kök sertifika ve kullanım takibi yoktur.

| İhtiyacın | Araç | Kapsam |
| --- | --- | --- |
| Eski izlere bakmak | `audit` | Desteklenen yerel Claude Desktop önbellekleri |
| Masaüstü uygulamasını korumak | `block` | Sistemin hosts eşlemelerini kullanan tüm uygulamalar |
| Web sürümünü korumak | [Eklenti](#tarayıcı-eklentisi) | Eklentinin etkin olduğu Chromium profili |
| Kendi DNS yapılandırmanı kullanmak | [Hosts](https://github.com/ssilistre/beaconfence/releases/latest/download/beaconfence-hosts.txt) veya [dnsmasq](https://github.com/ssilistre/beaconfence/releases/latest/download/beaconfence-dnsmasq.conf) | Mevcut yapılandırmaya eklenecek küçük bir kural |

> [!IMPORTANT]
> Engel tek bir alan adını kapsar. Bu adresten yeni betik yüklenmesini ve bu adrese veri gönderilmesini durdurabilir. Önbellekteki kod çalışmaya devam edebilir. Başka adresler, açık bağlantılar, uzaktaki DNS çözücüleri ve sunucular arasındaki aktarım kapsam dışındadır. Giriş dahil bazı özellikler etkilenebilir.

## İlk kontrol

[beaconfence.pyz](https://github.com/ssilistre/beaconfence/releases/latest/download/beaconfence.pyz) ile [SHA256SUMS](https://github.com/ssilistre/beaconfence/releases/latest/download/SHA256SUMS) aynı klasörde olmalı. Çalıştırmadan önce dosyanın SHA-256 özetini listedeki değerle karşılaştır. Güncel bir Python 3 sürümü, tercihen 3.13 veya üzeri önerilir. Simple v5 için 3.9+, SQLite için sınırlandırma desteği sunan 3.11+ gerekir. Ek Python paketi gerekmez.

Önbellek taraması normal kullanıcıyla yapılır. Tutarlı bir sonuç için önce Claude Desktop’tan tamamen çık.

**macOS, Linux ve Unix**

```sh
shasum -a 256 beaconfence.pyz
python3 -I -S beaconfence.pyz audit
```

**Windows PowerShell**

```powershell
Get-FileHash .\beaconfence.pyz -Algorithm SHA256
py -3 -I -S .\beaconfence.pyz audit
```

Linux’ta `shasum` yoksa `sha256sum beaconfence.pyz` kullanılabilir.

- `audit --count` standart çıktıya tek bir sayı yazar. Aynı URL tekrar ederse bir kez sayılır.
- `audit --json` başlık, kullanıcı kimliği, cihaz kodu veya tam adres göstermeden toplu sonuç verir.
- `audit --cache "/yerel/yol/Cache_Data"` belirli bir klasörü tarar.
- `audit --fail-on-findings` eşleşme bulursa 1, eksik tarama yüzünden negatif sonucu doğrulayamazsa 2, taranabilen kayıtlarda eksiksiz negatif sonuç aldıysa 0 döner.

**Sonuçların anlamı** · `with_http_2xx` başarılı yanıt izi taşıyan benzersiz URL sayısıdır. `stable_hex_fields` birden fazla benzersiz kaydın tümünde aynı kalan uzun onaltılık veya UUID biçimindeki alanları sayar. Bunların bazıları birçok cihazda ortak olabilir. `response_days_utc` dosya tarihinden üretilmez, HTTP yanıtının tarihini kullanır. Sıfır eşleşme geçmişte hiç aktarım olmadığını göstermez.

## Masaüstünde engelleme ve geri alma

Önce `block` ile değişikliği gör. `--apply` açıkça verilmedikçe sistem dosyası değişmez. Yükseltilmiş yetkiyle çalıştırırken güvenilir bir Python ve doğrulanmış, başkalarının değiştiremeyeceği bir dosya kullan.

**macOS ve Linux**

```sh
python3 -I -S beaconfence.pyz block
sudo python3 -I -S beaconfence.pyz block --apply
python3 -I -S beaconfence.pyz status
python3 -I -S beaconfence.pyz verify
```

**Windows PowerShell**

```powershell
py -3 -I -S .\beaconfence.pyz block
# Yalnızca --apply satırı için Yönetici penceresi gerekir.
py -3 -I -S .\beaconfence.pyz block --apply
py -3 -I -S .\beaconfence.pyz status
py -3 -I -S .\beaconfence.pyz verify
```

Değişiklikten sonra Claude Desktop’tan tamamen çıkıp yeniden aç. `status` yerel dosyaya bakar. Yalnızca `verify` hedef alan adı için sistemin DNS çözücüsüne danışabilir. Hedefe HTTP isteği göndermez.

**Geri almak için** macOS/Linux’ta `sudo python3 -I -S beaconfence.pyz unblock --apply`, yönetici PowerShell’de `py -3 -I -S .\beaconfence.pyz unblock --apply` kullanılır. BeaconFence, başka bir aracın veya kullanıcının eklediği kayıtları silmez.

## Tarayıcı eklentisi

[Tarayıcı paketini](https://github.com/ssilistre/beaconfence/releases/latest/download/beaconfence-browser.zip) indir, özetini doğrula ve arşivi aç. Chrome’da `chrome://extensions`, Edge’de `edge://extensions`, Brave’de `brave://extensions` üzerinden geliştirici modunu aç. **Paketlenmemiş öğe yükle** ile içinde `manifest.json` olan klasörü seç. Açık sekmeleri yenile.

Eklenti yalnızca `declarativeNetRequest` izni ister. JavaScript veya sayfa okuma izni yoktur. Aynı ekrandan kapatılabilir. Ayrı çalışan Claude Desktop’a etki etmez.

## Kaynaklar ve sınırlar

[Anthropic’in açıklaması](https://support.claude.com/en/articles/19350237-chat-titles-and-location-data-erroneously-shared-with-our-fraud-prevention-provider) sohbet, proje ve artifact başlıklarını, bazı sayfa adreslerini ve izin verilen belirli mobil sürümlerdeki konum verilerini kapsar. [Sift’in gizlilik bildirimi](https://sift.com/legal-and-compliance/service-privacy-notice/) genel olarak toplanabilecek cihaz özelliklerini de sayar. Bu liste, tek bir kullanıcıdan ne alındığını göstermez.

[Gizlilik](PRIVACY.md) · [Sorun giderme](docs/troubleshooting.md) · [Katkı rehberi](CONTRIBUTING.md) · [MIT lisansı](LICENSE)

BeaconFence bağımsız bir projedir. Anthropic veya Sift ile bağlantısı yoktur.
