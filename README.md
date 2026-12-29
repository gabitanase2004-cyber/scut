# Scut

Antivirus ușor, scris de la zero în Go, doar cu biblioteca standard. Un singur motor pentru Windows, Android și router.

## Cum detectează
1. **Semnături:** compară amprenta SHA-256/MD5 cu lista publică [malicious-hash](https://github.com/romainmarcoux/malicious-hash) (MIT), care agregă MalwareBazaar, URLhaus și altele. Se actualizează singur: la 6 ore pe PC, la 24 de ore pe Android.
2. **Reguli de comportament** în stil YARA (`rules/rules.json`): ransomware, furt de parole, mineri, scripturi ascunse, botneți de router.
3. **Euristici:** extensii false, cod împachetat, injectare de cod, combinații periculoase de permisiuni Android.
4. **Arhive:** ZIP, APK, TAR, GZ, inclusiv arhive în arhive, cu limite contra „bombelor”.

Doar o potrivire exactă de semnătură se numește „confirmat” și poate fi mutată automat în carantină. Restul sunt suspiciuni și decizi tu.

## Ce nu face
Nu are driver de sistem, nu scanează memoria, nu blochează un program înainte să pornească și nu poate recunoaște malware complet nou care nu calcă nicio regulă. Păstrează Microsoft Defender pornit.

## Actualizare
Programul verifică la 12 ore dacă există o versiune nouă în [Releases](https://github.com/gabitanase2004-cyber/scut/releases). Acceptă doar versiuni semnate cu cheia autorului (Ed25519) și păstrează versiunea veche dacă cea nouă nu pornește. Pe Windows și router se instalează singur; pe Android confirmi tu instalarea.

## Windows
Pornește `Scut.exe`; interfața se deschide în browser și programul rămâne în fundal. `scut-cli.exe` este varianta pentru linia de comandă.
Programul nu are semnătură digitală plătită, deci SmartScreen poate afișa un avertisment.

## Android (7.0+, arm64)
Instalează APK-ul și permite accesul la fișiere. Nu poate vedea datele private ale altor aplicații (limită Android). Poate semnala și aplicații bune care cer multe permisiuni; citește motivul înainte să dezinstalezi.

## Router (OpenWrt)
Află arhitectura cu `uname -m`, apoi alege: aarch64 → `scut-arm64`, armv7l → `scut-armv7`, mips → `scut-mipsle` (MediaTek/Ramips) sau `scut-mips` (Atheros). Are nevoie de circa 12 MB spațiu și 50 MB RAM liberi.

    scp -O scut-arm64 root@192.168.1.1:/usr/bin/scut
    scp -O scut.init root@192.168.1.1:/etc/init.d/scut
    ssh root@192.168.1.1
    chmod +x /usr/bin/scut /etc/init.d/scut
    /etc/init.d/scut enable && /etc/init.d/scut start
    logread | grep scut        # așteaptă „domenii blocate”
    uci add_list dhcp.@dnsmasq[0].server='127.0.0.1#5353'
    uci set dhcp.@dnsmasq[0].noresolv='1'
    uci commit dhcp && /etc/init.d/dnsmasq restart

Revenire la normal:

    uci del_list dhcp.@dnsmasq[0].server='127.0.0.1#5353'
    uci delete dhcp.@dnsmasq[0].noresolv
    uci commit dhcp && /etc/init.d/dnsmasq restart

Lista de domenii vine de la [StevenBlack/hosts](https://github.com/StevenBlack/hosts) și se reînnoiește zilnic. Excepții: câte un domeniu pe linie în `/etc/scut/dns-permise.txt`, apoi repornește serviciul. Cererile permise merg la Quad9.

## Personalizare
- Reguli proprii: `reguli.json` în folderul de date, același format ca `rules/rules.json`.
- Semnături proprii: `scut import fisier` (listă, CSV, ClamAV `.hdb`/`.hsb`).

## Compilare
`sh build.sh`. Folderul `chei/` semnează APK-ul și actualizările: păstrează-l și nu îl publica.

Pentru o versiune nouă: mărește `version` în `main.go` și `versionCode`/`versionName` în `android/AndroidManifest.xml`, rulează `sh build.sh`, apoi publică tot ce e în `out/lansare` ca release cu eticheta `vX.Y`.
