# TS Admin – TeamSpeak szerverkezelő

Ezzel a programmal úgy látod és kezeled a TeamSpeak szervert, hogy **nem lépsz fel rá** TeamSpeak klienssel.
A program a szerver admin felületén (ServerQuery) keresztül csatlakozik, ezért a sima felhasználók nem látják, hogy fent vagy.

## Mit tud

- **Élő nézet:** csatornák és a bent lévő emberek néhány másodpercenként frissítve, a következő adatokkal:
  - szervercsoport,
  - AFK, némítás, beszéd, felvétel állapota,
  - mennyi ideje tétlen,
  - ország, IP-cím (ha van hozzá jogod), kliens platform.
- **Műveletek egy felhasználón** (jobb klikk vagy az alsó gombok):
  - infó,
  - privát üzenet,
  - poke,
  - áthelyezés másik csatornába,
  - kick a csatornából vagy a szerverről,
  - ban: 10 perc, 1 óra, 1 nap, 1 hét, 30 nap vagy végleges.
- **Banlista:** a banok megtekintése és feloldása.
- **Napló:** a szervernapló utolsó 100 sora.
- **Szerver fül:** a szerver adatai és üzenet küldése mindenkinek.
- **Több szerverprofil:** ha több szerveren is admin vagy, mindegyiknek külön profilja lehet.
- **Automatikus csatlakozás:** ha egy profilnál bepipálod, a program indításkor magától csatlakozik.
- **Saját szerver:** egy kattintással TeamSpeak szervert futtathatsz a saját gépeden (lásd lent).
- **Értesítés:** megadhatod, mely haverokat figyelje, és a program szól (Windows értesítés), ha valamelyik feljön. Minimalizálva is figyel, és ilyenkor ritkábban kérdez le, hogy alig terhelje a gépet.
- **Éjszakai mód:** fent jobbra a „🌙 Éjszakai mód” kapcsolóval sötét témára válthatsz; a program megjegyzi.

Minden része ingyenes: a program, a Python, a TeamSpeak 3 szerver (otthoni, nem kereskedelmi használatra, legfeljebb 32 fővel) és a DuckDNS is.

## Telepítés (Windows)

1. Telepítsd a Pythont a https://www.python.org/downloads/ oldalról. Telepítéskor pipáld be az **„Add python.exe to PATH”** opciót.
2. Töltsd le a `ts_admin.pyw` fájlt.
3. Indítsd el dupla kattintással.

Ha a szervered csak SSH-s ServerQuery-t enged (10022-es port), telepítsd ezt is egy parancssorban:

```
pip install paramiko
```

## Mi kell a csatlakozáshoz

Egy **ServerQuery felhasználónév és jelszó**. A sima TeamSpeak jelszavad ehhez nem jó.

- **Ha a szerveren admin vagy:** a TeamSpeak 3 kliensben az **Eszközök → ServerQuery Login** menüben generálhatsz magadnak egyet.
  - Ehhez az admin csoportodnak kell rá jog (`b_client_create_modify_serverquery_login`).
  - Ha nincs ilyen jogod, kérd a szerver tulajdonosától.
- **Ha te üzemelteted a szervert:** a `serveradmin` jelszót a szerver első indításkor írja ki.

A programban a **Profilok…** gombnál add meg a következőket:

| Mező | Mit írj be |
|---|---|
| Szerver címe | Ugyanaz, mint a TeamSpeak könyvjelzőben (a `:port` rész nélkül) |
| Protokoll | `raw` (10011-es port) vagy `ssh` (10022-es port) |
| Szerver (hang) port | A könyvjelzőben a cím utáni szám, alapból `9987` |
| Query felhasználónév / jelszó | Amit a ServerQuery Login-nál kaptál |
| Megjelenő név | Ez a név látszik, ha valakinek üzenetet vagy poke-ot küldesz |

A jelszót csak akkor menti el a program, ha bepipálod a mentést. A mentett jelszó titkosítatlanul kerül a gépedre, a `%USERPROFILE%\.ts_admin\profiles.json` fájlba.

## Jó tudni

- **Láthatóság:** a sima felhasználók nem látnak téged. A többi admin bekapcsolhatja a kliensében a ServerQuery-kliensek megjelenítését, és a szerver naplója is rögzíti a belépést.
- **Lopakodó mód:** a profilban bekapcsolhatod. Ilyenkor a program nem marad bent a szerveren, csak frissítéskor és műveleteknél lép be egy pillanatra, így a szerver kliensszámlálójában („Current Clients”) szinte soha nem látszol. Cserébe minden frissítés egy rövid belépésként kerül a szervernaplóba, ezért ebben a módban a program legalább 10 másodperces frissítést állít be.
- **Üzenetek feladója:** ha üzenetet vagy poke-ot küldesz, a címzett látja a beállított megjelenő nevedet.
- **Flood-védelem:** ha a frissítés túl sűrű, a szerver ideiglenesen kitilthatja az IP-det. Az alapértelmezett 5 másodperc általában jó, és lassabbra is állíthatod.
- **Jogosultságok:** csak azt tudod megcsinálni, amire a query fiókodnak joga van.
- **Ha nem tudsz csatlakozni:** valószínűleg a szerver kívülről nem engedi a query portot. Ezt a tulajdonos vagy a tárhelyszolgáltató tudja megnyitni.

## Saját szerver a gépeden

A **Saját szerver** fülön:

1. **Letöltés és telepítés.** A program a hivatalos TeamSpeak oldalról letölti a szervert (kb. 10 MB) a `TS Admin szerver` mappába, a felhasználói mappádon belül. A licencet egyszer el kell fogadnod.
2. **Beállítások.** Megadhatod:
   - a szerver nevét,
   - a létszámot (legfeljebb 12),
   - ha szeretnéd, egy belépési jelszót a haveroknak.
3. **Indítás.** A szerver ablak nélkül, a háttérben fut. Az admin jelszót a program maga generálja és jegyzi meg, neked semmit nem kell beírnod. A **Kezelés** gombbal ugyanúgy látod és kezeled, mint a többi szervert.
4. **Admin jog a saját kliensedben.** A program ad egy kulcsot. Lépj fel a szerverre a TeamSpeak klienseddel, majd: *Jogosultságok → Jogosultsági kulcs használata*, és illeszd be a kulcsot.

Bezáráskor a program megkérdezi, hogy leállítsa-e a szervert, vagy fusson tovább a háttérben.
Ha bepipálod a „Szerver indítása, amikor ez a program elindul” opciót, a szerver a programmal együtt indul.

Az első indításkor a Windows tűzfal rákérdezhet, hogy engedélyezed-e a szervert. Engedélyezd.
Az is előfordulhat, hogy a TeamSpeak szerver felugró ablakban kiírja a saját admin adatait. Ezt nyugodtan bezárhatod, a program ezeket nem használja.

### Mennyire terheli a gépet?

Nagyon keveset. Egy 12 fős szerver kb. 30–50 MB memóriát használ, a processzort gyakorlatilag nem terheli, a feltöltése pedig még sok egyszerre beszélő embernél is csak 1–2 Mbit/s körül van. Játék közben nem fogod érezni, és egy gigabites internethez képest ez elhanyagolható.

A szerver csak addig érhető el, amíg a géped be van kapcsolva.

### Állandó cím a haveroknak: DuckDNS (ingyenes)

Az otthoni IP-cím időnként változik. A DuckDNS-sel egy állandó nevet kapsz, például `haverok.duckdns.org`, ami mindig a géped aktuális címére mutat.

1. Menj a https://www.duckdns.org oldalra, és lépj be (például Google fiókkal).
2. Írj be egy nevet (például `haverok`), és kattints az **add domain** gombra.
3. A programban, a Saját szerver fülön írd be a nevet és az oldal tetején látható **tokent**, majd kattints a **Mentés és frissítés most** gombra.

A haverok ezt a nevet mentik el a TeamSpeakben. A program 5 percenként frissíti a címet, amíg fut.

### Router: port-továbbítás

Hogy kívülről is elérjék a szervert, a routeren két portot kell a gépedre továbbítani:

- **UDP 9987** (hang)
- **TCP 30033** (fájlátvitel, például avatarok)

Ezt kétféleképpen teheted meg:

- **Automatikusan:** az **Automatikus port-nyitás (UPnP)** gombbal. Ez akkor működik, ha a routeren be van kapcsolva az UPnP.
- **Kézzel:** a router beállításaiban (böngészőben általában a `192.168.0.1` vagy `192.168.1.1` címen) a *Port forwarding / Port-továbbítás / Virtuális szerver* menüben. A program kiírja, melyik helyi IP-címre kell továbbítani.

**CGNAT:** egyes szolgáltatók nem adnak saját nyilvános IP-címet. Ilyenkor a port-továbbítás sem segít. A program figyelmeztet, ha ezt észleli. Ilyenkor kérj nyilvános IP-címet a szolgáltatódtól.

### Ha a szerver egy másik, mindig bekapcsolt gépen (pl. laptopon) fut

Lásd a részletes, lépésről lépésre útmutatót: **[LAPTOP_SZERVER_UTMUTATO.txt](LAPTOP_SZERVER_UTMUTATO.txt)**

Röviden, a Saját szerver fül **Folyamatos üzem** részében:

- **Indulás a Windows-zal (bejelentkezés nélkül is):** a szerver a gép bekapcsolásakor magától elindul, és a DuckDNS címet is a Windows frissíti 5 percenként, a program futása nélkül is. A beállítás rendszergazdai engedélyt kér, és tűzfalszabályokat is létrehoz.
- **Kezelés másik gépről (otthoni hálózatból):** a PC-dről, titkosított SSH kapcsolaton keresztül kezelheted a laptopon futó szervert.

### Értesítés, ha egy haver feljön\n\nAz **Értesítés** fülön:\n\n1. Kapcsold be: „Szóljon, ha egy figyelt haver feljön a szerverre”.\n2. Add hozzá a haverokat: **A fent lévőkből…** (a jelenleg online emberek közül) vagy **Név szerint…**.\n3. Vagy kapcsold be a **„Szóljon, ha BÁRKI feljön”** opciót — ekkor mindenki feljövetelére szól, a figyelt-lista nem számít.\n4. **Értesítés módja:** a **Program buborék** akkor is megjelenik, ha a Windows „Ne zavarjanak” be van kapcsolva; a **Windows értesítés** ilyenkor nem jön elő. Ha a Teszt gomb nem mutat semmit, válaszd a buborékot.\n5. A program akkor szól, amikor valaki **feljön** (nem szól a már fent lévőkre).\n\nEhhez a programnak csatlakozva kell lennie arra a szerverre. A legkényelmesebb, ha a profilnál bekapcsolod az **Automatikus csatlakozás** és a **Lopakodó mód** opciót, a programot pedig minimalizálva hagyod (**Kis méret (háttérben figyel)** gomb). Minimalizálva ritkábban kérdez le, így alig használ erőforrást. A Windows értesítés a Műveletközponton át jelenik meg; ha az nem elérhető, a program egy kis buborékot mutat a képernyő sarkában.\n\n### Korlátok

- Ingyenes licenccel egy gépen egyszerre csak egy TeamSpeak szerver futhat.
- A szerver ServerQuery felülete csak a saját gépedről érhető el, kívülről nem.
