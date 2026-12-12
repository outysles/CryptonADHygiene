# Crypton AD Hygiene — Kullanım

Crypton AD Hygiene, Active Directory'deki yaygın hijyen sorunlarını **yalnızca okuyarak** raporlayan bir Windows masaüstü uygulamasıdır. Hiçbir AD nesnesini değiştirmez, Kerberos bileti istemez, saldırı yapmaz.

## Çalıştırma

`CryptonADHygiene.exe` tek dosyadır; kurulum veya .NET gerekmez (Windows 10/11 x64). Yönetici yetkisi istemez. Okuma için normal bir etki alanı kullanıcısı yeterlidir.

## Bağlanma

- **Geçerli etki alanı:** Oturum açmış kullanıcının etki alanına, kendi kimliğiyle (Kerberos/Negotiate) bağlanır.
- **Belirli DC / etki alanı:** `dc01.ornek.local` veya `ornek.local` yazın.
- **Farklı kimlik bilgisi:** kutuyu işaretleyin veya yanındaki **Düzenle** düğmesine tıklayın; açılan pencereye `ETKİALANI\kullanici` veya `kullanici@ornek.local` ve parolayı girip **Kaydet**'e basın. Kimlik bilgisi Windows DPAPI ile (geçerli Windows kullanıcısı + ek entropi) şifrelenerek veri klasöründe `credential.bin` olarak saklanır ve sonraki açılışlarda kullanılır. Pencere yeniden açıldığında kullanıcı adı dolu gelir; parola alanı boş bırakılırsa kayıtlı parola korunur. Göz simgesi parolayı geçici olarak gösterir. **Kayıtlı kimlik bilgisini sil** ile kalıcı olarak silinir. Kutunun işareti kaldırıldığında oturum açmış kullanıcıyla bağlanılır, kayıtlı bilgi silinmez.
- Bağlantı modu, DC / etki alanı değeri ve LDAPS seçimi de kaydedilir; uygulama bir sonraki açılışta aynı ayarlarla başlar.
- **LDAPS (636):** İşaretlenmezse LDAP 389 üzerinde Negotiate imzalama + şifreleme (signing/sealing) kullanılır.
- **Demo verisi:** Gerçek AD olmadan arayüzü incelemek için uydurma veri. Üst çubukta kırmızı **DEMO VERİSİ** etiketi görünür.

Bilgisayar etki alanına katılmamışsa veya DC'ye ulaşılamazsa uygulama Türkçe bir hata iletisi gösterir.

## Raporlar

| Sekme | İçerik |
|---|---|
| Özet | Önem ve kategori sayıları, krbtgt parola yaşı, rapor dışa aktarma |
| Eski hesaplar | Etkin kullanıcı/bilgisayarlarda `lastLogonTimestamp` eşikten eski (varsayılan 90 gün) veya hiç oturum açılmamış ve `whenCreated` eşikten eski |
| Parola yaşı | `pwdLastSet` eşikten eski (varsayılan 365), `pwdLastSet=0`, oluşturulduğundan beri hiç değişmemiş (pwdLastSet ≈ whenCreated, ±10 dk) |
| Hesap bayrakları | DONT_EXPIRE_PASSWORD, PASSWD_NOTREQD, tersine çevrilebilir şifreleme, DONT_REQ_PREAUTH (AS-REP), DC dışı kısıtlamasız yetki devri, USE_DES_KEY_ONLY |
| Ayrıcalıklı gruplar | Özyinelemeli üyelikler (LDAP_MATCHING_RULE_IN_CHAIN), değişiklik farkı, devre dışı üyeler, Protected Users dışındaki ayrıcalıklı kullanıcılar, adminCount=1 artıkları |
| Kerberoasting | SPN'li etkin kullanıcı hesapları (bilgisayar ve krbtgt hariç), parola yaşı, şifreleme türleri (RC4-yalnız / tanımsız işaretlenir), ayrıcalıklıysa daha yüksek önem |

Her sekmede arama, önem filtresi, sütun başlığına tıklayarak sıralama ve CSV dışa aktarma vardır. Özet sekmesinden HTML / Markdown / tüm bulgular CSV raporu alınabilir.

İzlenen gruplar: Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account Operators, Backup Operators, Server Operators, Print Operators, DnsAdmins, Group Policy Creator Owners, Key Admins, Enterprise Key Admins (+ Protected Users farkındalığı). Gruplar yerelleştirilmiş adlardan bağımsız olarak RID / iyi bilinen SID ile bulunur (DnsAdmins hariç, o `cn` ile aranır). Domain-kapsamlı gruplar için `primaryGroupID` ile üye olanlar da eklenir.

### Değişiklik izleme

Her gerçek taramada ayrıcalıklı grup üyelikleri bir anlık görüntü (JSON) olarak etki alanı başına kaydedilir ve bir önceki görüntüyle karşılaştırılır. Eklenen üyeler **Yüksek**, çıkarılanlar **Bilgi** bulgusu olur. Değişikliğin zamanı "iki tarama arasında" olarak gösterilir; tam ekleme zamanı (msDS-ReplValueMetaData) bu sürümde okunmaz.

## Ayarlar

Eşikler (gün) ve hariç tutulan hesaplar (örn. break-glass) kullanıcı başına kaydedilir. Veri klasörü: `%LOCALAPPDATA%\CryptonADHygiene` (ortam değişkeni `CRYPTON_AD_DATA_DIR` ile değiştirilebilir). Klasörde `settings.json`, `snapshots\` ve (kaydedildiyse) DPAPI ile şifreli `credential.bin` bulunur. Ayarlar sayfası sol menüde üç bölüme ayrılmıştır: **Eşikler**, **Hariç tutulan hesaplar** ve **Veri ve gizlilik**; ilk ikisinin her birinin kendi **Kaydet ve yeniden hesapla** düğmesi vardır.

## Bilinen sınırlar

- `lastLogonTimestamp` çoğaltma gecikmesi nedeniyle ~14 güne kadar geride olabilir; tam doğruluk için tüm DC'lerde `lastLogon` gerekir (bu sürümde okunmaz).
- Özyinelemeli üyelik araması bağlanılan etki alanında yapılır; ormandaki başka etki alanlarından gelen üyeler (GC gerektirir) ve yabancı güvenlik sorumluları listelenmez.
- Enterprise/Schema Admins alt etki alanından taranırken kök etki alanına erişilemezse "bulunamayan gruplar" arasında görünür.
- Uygulama gerçek bir AD ortamında değil, birim testleri ve demo verisiyle doğrulanmıştır.

## Güvenlik

- Salt okunur: yalnızca LDAP arama istekleri gönderilir.
- Farklı kimlik bilgisi yalnızca DPAPI ile şifreli olarak, Windows kullanıcısı başına saklanır. Aynı Windows kullanıcısıyla oturum açan herkes (veya o kullanıcı olarak çalışan bir program) bu bilgiyle tarama yapabilir; paylaşılan hesaplarda kaydetmeyin veya işiniz bitince silin. Kimlik bilgisi günlüğe yazılmaz, dışa aktarılmaz, raporlara girmez. Telemetri yoktur; hata ayrıntıları diske yazılmaz.
- Dışa aktarılan dosyalar **hassastır** (hesap adları ve zafiyetler). Uygulama dışa aktarmadan önce onay ister. CSV'ler formül enjeksiyonuna karşı korunur (`= + - @` ile başlayan hücrelere `'` eklenir).
- Tamamen kapanır: pencere kapatılınca süreç sonlanır.
