# CastGate

Hotelowe castowanie bez dzielenia sieci na pokoje. Gość wpisuje na stronie kod z pokoju i jego telefon widzi **tylko ten jeden** Chromecast. Pozostałych nie widzi i nie może się z nimi połączyć.

```
VLAN 10 (telefony)              CastGate                 VLAN 20 (Chromecasty)
telefon ── kod ─────> portal ─> sesja: telefon + pokój
telefon ── mDNS ────> odpowiedź wysłana tylko do niego <── wykrywanie urządzeń
telefon ── cast ────> firewall + NAT ───────────────────> tylko jego Chromecast
```

## Zanim zainstalujesz

**Serwer:** Debian 12 lub 13 z interfejsem w każdym z dwóch VLAN-ów, każdy ze stałym adresem IPv4.

W Proxmoxie włącz „VLAN aware” na `vmbr0`, dodaj maszynie dwie karty (tag 10 i tag 20) i odznacz na nich Firewall. Przykład `/etc/network/interfaces`:

```
auto ens18
iface ens18 inet static
    address 10.0.10.5/24
    gateway 10.0.10.1
    dns-nameservers 1.1.1.1

auto ens19
iface ens19 inet static
    address 10.0.20.5/24
```

Brama domyślna może być tylko na jednym interfejsie.

**Router i Wi-Fi:**

1. Zablokuj ruch między VLAN 10 i VLAN 20.
2. Wyłącz mDNS reflector/repeater dla tych VLAN-ów. Inaczej wszyscy zobaczą wszystko.
3. Wyłącz z DHCP w VLAN 10 zakres wolnych adresów, po jednym na Chromecast, np. `10.0.10.200-10.0.10.239`.
4. Zostaw Chromecastom dostęp do internetu.
5. Jeśli używasz izolacji klientów Wi-Fi, urządzenia w obu VLAN-ach muszą mieć dostęp do serwera CastGate, także multicastem.

## Instalacja

```bash
sudo apt install -y git
git clone https://github.com/Mrozu888/mdns_proxy.git
cd mdns_proxy
sudo ./install.sh
```

Instalator zapyta o dwa interfejsy i zakres adresów, a na końcu wypisze adres panelu i hasło. Wszystkie pakiety pochodzą z repozytorium Debiana.

## Obsługa

1. Otwórz panel: `http://<IP serwera>:8080`. Chromecasty pojawiają się same, bez względu na to, skąd mają adres IP.
2. Nadaj im nazwy, np. „Pokój 203”.
3. Wydrukuj kartę z kodem QR dla każdego pokoju.
4. Po wyjeździe gościa kliknij **Wymelduj i zmień kod**. Dostęp znika od razu, a kartę trzeba wydrukować ponownie.

### Wykrywanie

Co minutę serwer sprawdza cały VLAN Chromecastów (ARP) i traktuje jako Chromecast każde urządzenie z otwartym portem 8009. Działa to także wtedy, gdy AP blokuje mDNS. Zmianę adresu z DHCP serwer rozpoznaje po MAC. Router i inne urządzenia bez tego portu są na dole panelu i nie są udostępniane gościom.

### Aktywność i logi

Strona **Aktywność i logi** pokazuje na żywo, jaka aplikacja działa na ekranie i ile danych wymienia telefon z Chromecastem, oraz dziennik: wykrycia, zmiany adresów, online/offline, wpisane kody, zapytania telefonów i zablokowane próby. Filmy z internetu idą przez router, więc ich ruchu serwer nie widzi. Dziennik zawiera adresy MAC gości i kasuje się po 14 dniach.

Panel jest zablokowany z sieci gości i Chromecastów. Wyjątki dopisuje się w `[admin] allow`; instalator dodaje tam adres, z którego jesteś połączony przez SSH. Panel działa po HTTP, więc wchodź na niego z zaufanej sieci albo przez tunel: `ssh -L 8080:127.0.0.1:8080 uzytkownik@serwer`.

| Zadanie | Polecenie |
|---|---|
| Diagnostyka | `sudo castgate doctor` |
| Logi | `sudo journalctl -u castgate -f` |
| Zmiana hasła | `sudo castgate passwd` |
| Zmiana ustawień | `sudo nano /etc/castgate/config.toml`, potem `sudo systemctl restart castgate` |
| Aktualizacja | `git pull && sudo ./install.sh` (konfiguracja, kody i sesje zostają) |
| Odinstalowanie | `sudo ./uninstall.sh` (z `--purge` usuwa też dane) |

## Gdy coś nie działa

- **Panel nie pokazuje Chromecastów:** sprawdź tag VLAN 20 na karcie serwera i izolację klientów Wi-Fi. Jeśli urządzenie jest w sekcji „Inne urządzenia”, serwer je widzi, ale port 8009 jest zamknięty.
- **Portal prosi o połączenie z Wi-Fi:** telefon używa VPN-u lub danych komórkowych albo jest w innej podsieci niż serwer.
- **Telefon połączony, ale brak ikony Cast:** zamknij aplikację całkowicie i otwórz ponownie. Na iPhonie sprawdź Ustawienia → Prywatność → Sieć lokalna.
- **Ikona jest, ale nie łączy:** sprawdź, czy inny firewall na serwerze (ufw, Docker) nie blokuje przekazywania pakietów.

## Ograniczenia

- Castowanie plików z telefonu (zdjęcia, lokalne wideo) zwykle nie zadziała, bo Chromecast sam łączy się wtedy z telefonem. YouTube, Netflix i podobne pobierają treść z internetu.
- Grupy głośników są pomijane.
- Telefon jest rozpoznawany po adresie MAC. Jeśli system go zmieni, trzeba ponownie wpisać kod. Ktoś, kto podrobi MAC i IP aktywnego gościa, przejmie jego dostęp.
- Obsługiwany jest tylko IPv4.

## Testy

```bash
python3 -m pytest tests/test_units.py   # wymaga: aiohttp jinja2 dnslib segno pytest
./tests/e2e/run.sh 13                   # Docker: instalacja na czystym Debianie i symulacja obu VLAN-ów
```
