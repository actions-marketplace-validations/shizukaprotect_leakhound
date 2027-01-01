<p align="center">
  <img src="docs/banner.svg" alt="hushhound, iz süren bir köpek: kod ve git geçmişi için sır tarayıcı" width="100%">
</p>

<p align="center"><a href="README.md">English</a> · <b>Türkçe</b></p>

# hushhound

hushhound; dosyalarınızı, git geçmişinizin her commit'ini ve yapmak üzere olduğunuz commit'i API
anahtarları, token'lar, özel anahtarlar ve parolalar için tarar. 274 kural, kuralların
yakalamadıkları için yerleşik bir sınıflandırıcı, tek bir program. Ağa yalnızca `--verify` ile anahtar kontrolü istediğinizde çıkar.

Bu sayfa kurulumu, temel kullanımı ve yapılandırmayı anlatır. Komutların, kuralların ve
karşılaştırmalı test sonuçlarının tamamı [İngilizce README](README.md)'de.

## Hızlı başlangıç

```sh
go install github.com/shizukaprotect/hushhound@latest

hushhound scan            # şu an elinizdeki dosyalar
hushhound history         # silinmiş sırlar dahil her commit
hushhound install-hook    # gelecekteki commit'lerde sırları engelle
```

```console
$ hushhound history
HIGH settings.py:4:17  GitHub personal access token (classic)
    secret:      ghp_****** (40 chars)
    rule:        github-pat
    commit:      a5fc5a7fec24f785c3debdbb27c8cdf0a49c27bc (Ada, 2026-12-21T14:44:46+03:00)
    fingerprint: 6eeda82b0b2fedf62dc79127

1 finding(s): 1 high, 0 medium, 0 low
```

Çıkış kodları: `0` temiz, `1` sır bulundu, `2` hata. Bulunan sırlar her raporda gizlenir
(`ghp_******`, parolalarda yalnızca `******`); tamamını yalnızca `--no-redact` gösterir. Bayraklar
yoldan önce yazılır: `hushhound history --format json .`

## Kurulum

Linux, macOS ve Windows (64-bit Intel/AMD ve ARM) için hazır dosyalar
[son sürüm sayfasında](https://github.com/shizukaprotect/hushhound/releases/latest). Her dosyanın
SHA-256 özeti `SHA256SUMS` dosyasında, derleme kaynağı da GitHub üzerinden doğrulanabilir
([ayrıntılar](README.md#install)).

**Homebrew** (macOS, Linux):

```sh
brew tap shizukaprotect/hushhound https://github.com/shizukaprotect/hushhound
brew install hushhound
```

macOS dosyaları Apple Developer ID ile imzalı ve Apple onaylı değil. Tarayıcıyla indirilen dosyayı macOS
açmayabilir; ne yapılacağı [İngilizce sayfada](README.md#install) yazıyor.

**Scoop** (Windows):

```powershell
scoop bucket add hushhound https://github.com/shizukaprotect/hushhound
scoop install hushhound
```

**Go** 1.22+: `go install github.com/shizukaprotect/hushhound@latest`. `history` ve `staged`
komutları için `git` da gerekir.

**Docker** (Linux amd64 ve arm64, git dahil):

```sh
docker run --rm -v "$PWD:/repo" ghcr.io/shizukaprotect/hushhound history
```

## Pre-commit kancası

```sh
hushhound install-hook
```

Kanca yalnızca commit'lenen satırları milisaniyeler içinde tarar ve kendi kurmadığı bir kancanın
üzerine asla yazmaz. Bir commit engellendiğinde iki seçeneğiniz var: sırrı kaldırın ya da gerçekten
sır değilse satıra `hushhound:allow` ekleyin veya `.hushhound.json` dosyasına yazın. Denetimi bir
kereliğine atlamak için: `git commit --no-verify`.

[pre-commit](https://pre-commit.com) aracını kullanıyorsanız `.pre-commit-config.yaml` dosyasına:

```yaml
repos:
  - repo: https://github.com/shizukaprotect/hushhound
    rev: v0.21.0
    hooks:
      - id: hushhound
```

## GitHub Action

[GitHub Marketplace'te](https://github.com/marketplace/actions/hushhound-git-secret-scanner) de var.

```yaml
name: secrets

on:
  push:
  pull_request:

permissions:
  contents: read
  security-events: write          # yalnızca SARIF yüklemesi için gerekli

jobs:
  hushhound:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0          # mode: history için tüm geçmiş gerekir

      - uses: shizukaprotect/hushhound@v0
        with:
          mode: history

      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: hushhound.sarif
```

Bulgular pull request üzerinde **not** olarak, iş sayfasında **özet tablo** olarak ve SARIF
yüklemesiyle **Security** sekmesinde uyarı olarak görünür. Girdiler ve sürüm sabitleme için
[İngilizce README](README.md#github-action)'ye bakın.

## Yapılandırma

Tek bir satırı yorumla susturun:

```python
TEST_KEY = "AKIAIOSFODNN7EXAMPLE"  # hushhound:allow
```

<details>
<summary><b><code>.hushhound.json</code> başvurusu</b></summary>

Dosyayı deponun kök klasörüne koyun. Bütün alanlar isteğe bağlıdır. Bilinmeyen bir alan, kural
kimliği ya da önem derecesi hata sayılır; her şeyle eşleşen bir kalıp da öyle. Böylece bir yazım
hatası, neyin tarandığını sessizce değiştiremez. `scan` ve `history` nelerin dışarıda bırakıldığını
söyler: izin verilen yollar, değerler ve satırlar ile kapatılan kurallar.

```json
{
  "disable": ["jwt"],
  "allow": {
    "paths": ["docs/", "**/testdata/**", "*.min.js"],
    "regexes": ["^sk_test_"]
  },
  "rules": [
    {
      "id": "acme-api-key",
      "description": "ACME internal API key",
      "severity": "high",
      "regex": "\\b(acme_[a-z0-9]{32})\\b",
      "group": 1,
      "keywords": ["acme_"]
    }
  ],
  "max_file_size": 5242880
}
```

| Alan | Anlamı |
| --- | --- |
| `disable` | Kapatılacak kuralların kimlikleri (`hushhound rules` ile listelenir); `ml-secret` sınıflandırıcıyı kapatır |
| `allow.paths` | Atlanacak dosyalar, gitignore tarzı kalıplarla; baştaki `/`, taramanın kök klasörü demektir (`/build/`). Yalnızca `*`, `**` ve `?` özeldir: `[` olduğu gibi okunur (`pages/[id].js`), başında `!` olan bir kalıp da dosyaları geri getirmez |
| `allow.regexes` | Sır bunlardan biriyle eşleşirse bulgu elenir |
| `rules` | Kendi kurallarınız: `regex` zorunludur, `group` sırrı tutan yakalama grubunu seçer, küçük harfli `keywords` taramayı hızlandırır, `"entropy": true` ayrıca rastgele görünen bir değer ister, `when` eşleşmenin karşılaması gereken bir [koşuldur](#kendi-kurallarınız-için-koşullar-ve-kontroller), `verify` ise `--verify` seçeneğine eşleşmenin nasıl kontrol edileceğini söyler |
| `max_file_size` | Bundan büyük dosyalar atlanır, bayt cinsinden (varsayılan 5 MiB) |

</details>

### Kendi kurallarınız için koşullar ve kontroller

Bir regex çoğu zaman gereğinden fazla şeyle eşleşir. `when`, koşulu karşılamayan eşleşmeleri eler;
`verify` ise `--verify` seçeneğinin, bir eşleşmenin hâlâ geçerli olup olmadığını sizin kendi
servisinize sormasını sağlar:

```json
{
  "rules": [
    {
      "id": "acme-api-key",
      "regex": "\\bacme_[A-Za-z0-9]{32}\\b",
      "keywords": ["acme_"],
      "when": "entropy(secret) > 3.5 && !contains(path, '/fixtures/')",
      "verify": {
        "url": "https://api.acme.example/v1/me",
        "headers": { "Authorization": "Bearer {secret}" },
        "live": "status == 200 && json('user.active') == true",
        "rejected": "status == 401"
      }
    }
  ]
}
```

| | |
| --- | --- |
| `when` içindeki değerler | `secret`, `line` (sırrın geçtiği metin), `path` |
| `live` ve `rejected` içindeki değerler | `status`, `body`, `json("a.b.0")` (JSON yanıtındaki tek bir alan, yoksa `null`) |
| İşlevler | `len`, `entropy` (karakter başına bit), `lower`, `contains`, `starts_with`, `ends_with`, `matches(text, "regex")` |
| İşleçler | `&&` `\|\|` `!` `==` `!=` `<` `<=` `>` `>=` ve parantezler; metinler `"` ya da `'` içinde yazılır |

Koşuldaki bir yanlışlık, yapılandırma yüklenirken hata verir. `verify` içinde `method` ya `GET`
(varsayılan) ya da bir `body` ile birlikte `POST` olur; `{secret}` yolda, sorguda, bir başlıkta ya
da gövdede yer alabilir, ama sunucu adında asla yer alamaz. Yalnızca `https://` çalışır ve
yönlendirmeler izlenmez. `rejected` yazılmazsa 401 ve 403 reddedilmiş sayılır; iki koşulu da
karşılamayan bir yanıt `unknown` olur.

**`verify` yalnızca `--config` ile adını verdiğiniz bir yapılandırmada çalışır.** hushhound, taranan
klasörde bulduğu bir `.hushhound.json` içindeki `verify` alanını yok sayar ve bunu söyler. Aksi
hâlde bir depo, içinde bulunan sırların herhangi bir sunucuya gönderilmesini sağlayabilirdi.

<details>
<summary><b>Var olan bir depo için baseline</b></summary>

Daha önce hallettiğiniz bulguları (yenilenmiş anahtarlar, test verileri) kaydedin; tarama yalnızca
yeni sırlarda hata versin. Sağlayıcı token'ları, özel anahtarlar ve uzun rastgele değerler, değerin
özetinden (hash) tanınır; bu yüzden başka bir tanesi, nerede olursa olsun her zaman bildirilir. Bir
parolanın özeti ise tahmin listesiyle geri çözülebilir. Bu nedenle, birinin kendi seçmiş olabileceği
değerler yerlerinden tanınır: kural, dosya, atandığı ad ve kaç tane oldukları. O yerde bir tane daha
çıkarsa hushhound hepsini bildirir, çünkü hangisinin yeni olduğunu bilemez. Bunun bedeli şudur: aynı
yerde başka bir parolayla *değiştirilen* bir parolayı `scan` ve `staged` bildirmez (`history`
bildirir).

**Eski bir sürümden mi geliyorsunuz?** Baseline'ı 0.18.0 veya daha yeni bir sürümle yeniden yazın.
0.16 ve 0.17'nin baseline'ları hâlâ yüklenir, ama bazı bulgular yeni gibi görünebilir ve bu dosyalar
zayıf parolaların özetlerini içerebilir. 0.15 ve daha eskilerinki reddedilir; 0.14'e kadar olanlar
her değerin özetini tutar. Önce bulguları gözden geçirin ve yayımlanmış bir baseline'daki zayıf
parolayı sızmış sayın: eski dosya git geçmişinde kalır.

```sh
hushhound history --write-baseline .hushhound-baseline.json
git add .hushhound-baseline.json
hushhound history --baseline .hushhound-baseline.json
```

</details>

## Bir sır mı buldunuz?

> [!IMPORTANT]
> **Önce sağlayıcıda iptal edin ya da yenileyin.** Satırı silmek, hatta git geçmişini yeniden
> yazmak bile onu güvenli yapmaz: fork'larda, klonlarda, CI kayıtlarında ve önbelleklerde
> kalmış olabilir; botlar herkese açık depoları dakikalar içinde tarar.

---

<p align="center"><a href="LICENSE">MIT Lisansı</a> · <a href="NOTICE">Notice</a></p>
