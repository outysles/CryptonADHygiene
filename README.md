# Crypton AD Hygiene

Active Directory hijyen raporlayıcısı (Windows, WPF, .NET 10). **Salt okunur**: eski hesaplar, parola yaşı, riskli UAC bayrakları, ayrıcalıklı grup üyelikleri (değişiklik farkıyla) ve Kerberoasting envanteri. Türkçe arayüz.

Ayrıntılı kullanım: [docs/KULLANIM.md](docs/KULLANIM.md)

## Yapı

- `src/Crypton.AD.Core` — modeller, `IDirectorySource`, saf analiz kuralları, anlık görüntü farkı, CSV/HTML/Markdown dışa aktarma, LDAP (System.DirectoryServices.Protocols) kaynağı, demo verisi
- `src/CryptonADHygiene` — WPF/MVVM arayüz
- `tests/Crypton.AD.Tests` — xUnit, uydurma veriyle

## Derleme

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1      # test + dist\CryptonADHygiene.exe (self-contained, tek dosya)
powershell -ExecutionPolicy Bypass -File .\release.ps1 "Notlar"   # derle, commit, push, GitHub sürümü
```

İkon: `assets\make-icon.ps1` (`logo.svg` ile aynı geometri).

## Güvenlik notu

Uygulama AD'yi yalnızca okur. "Farklı kimlik bilgisi" kaydedilirse Windows DPAPI (CurrentUser + ek entropi) ile şifrelenerek veri klasöründe saklanır; aynı Windows kullanıcısıyla oturum açan herkes bu bilgiyle tarama yapabilir. Kimlik bilgisi günlüğe yazılmaz ve dışa aktarılmaz; kimlik bilgisi penceresinden silinebilir.
