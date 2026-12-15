# Crypton AD Hygiene

> Active Directory hijyen raporlayıcısı — eski hesaplar, parola yaşı, riskli UAC, ayrıcalıklı gruplar, Kerberoast envanteri.

![Crypton AD Hygiene](docs/hero.jpg)

**Salt okunur** LDAP analizi. Türkçe WPF / .NET 10. Değişiklik farkı ile ayrıcalıklı üyelik takibi.

## Öne çıkanlar

- Eski / kullanılmayan hesaplar, parola yaşı
- Riskli UAC bayrakları
- Ayrıcalıklı grup üyelikleri + anlık görüntü farkı
- Kerberoasting envanteri
- CSV / HTML / Markdown

## Hızlı başlangıç

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonADHygiene.exe
```

Ayrıntılar: [docs/KULLANIM.md](docs/KULLANIM.md)

## Güvenlik notu

AD yalnızca okunur. Farklı kimlik bilgisi kaydedilirse DPAPI (CurrentUser) ile şifrelenir; günlüğe yazılmaz.
