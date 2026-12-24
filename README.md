<p align="center">
  <img src="docs/readme-hero.png" alt="Crypton AD Hygiene" width="100%">
</p>

# Crypton AD Hygiene

> Active Directory hijyen raporu — salt okunur LDAP analizi

Crypton AD Hygiene, Active Directory'yi yalnızca LDAP arama istekleriyle okur ve saldırganların ilk baktığı zayıflıkları önem sırasına koyar: eski hesaplar, parola yaşı, riskli UAC bayrakları, ayrıcalıklı grup üyelikleri ve Kerberoasting hedefleri.

## Öne çıkanlar

- **Eski hesaplar:** `lastLogonTimestamp` eşiği (varsayılan 90 gün) ve hiç oturum açmamış hesaplar
- **Parola yaşı:** 365 günü aşan, oluşturulduğundan beri hiç değişmemiş ve `pwdLastSet=0` hesaplar
- **Riskli UAC bayrakları:** DONT_EXPIRE_PASSWORD, PASSWD_NOTREQD, ENCRYPTED_TEXT_PWD_ALLOWED, DONT_REQ_PREAUTH, DC dışı kısıtsız yetki devri, USE_DES_KEY_ONLY
- **Kerberoasting envanteri:** SPN'li etkin kullanıcılar; RC4-yalnız şifreleme ve eski parola önemi artırır
- **13 ayrıcalıklı grup** (RID/SID ile), özyinelemeli üyelik ve Protected Users; ayrıcalıklı hesapta önem bir kademe yükselir
- **Anlık görüntü farkı:** her taramada etki alanı başına snapshot; ayrıcalıklı gruba eklenen üye Yüksek bulgu olur
- **Raporlar:** CSV (formül enjeksiyonu korumalı), Markdown, HTML; dışa aktarmadan önce hassasiyet onayı

## Güvenlik ve sınırlar

- Yalnızca LDAP `SearchRequest`: dizinde ekleme, değiştirme, silme yapılmaz; Kerberos bileti istenmez
- İmza + şifreleme (389) veya LDAPS (636); telemetri yok
- İsteğe bağlı kimlik bilgisi DPAPI (CurrentUser) ile şifreli saklanır
- Raporlar hassas veri içerir ve "GİZLİ" uyarısı taşır
- Belgelere göre araç gerçek bir AD ortamında değil, birim testleri ve demo verisiyle doğrulanmıştır

## Hızlı başlangıç

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonADHygiene.exe
```

Derleme için .NET 10 SDK gerekir. Ayrıntılı kullanım: [docs/KULLANIM.md](docs/KULLANIM.md)

## Yetkili kullanım

Yalnızca size ait veya yazılı yetkiniz olan sistemlerde kullanın. Araç savunma, denetim ve farkındalık amaçlıdır; kötüye kullanım sorumluluğu kullanıcıya aittir.

---

<sub>.NET 10 · WPF · Türkçe arayüz · Crypton araç ailesinin bir parçasıdır.</sub>
