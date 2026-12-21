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
- **Üzenetek feladója:** ha üzenetet vagy poke-ot küldesz, a címzett látja a beállított megjelenő nevedet.
- **Flood-védelem:** ha a frissítés túl sűrű, a szerver ideiglenesen kitilthatja az IP-det. Az alapértelmezett 5 másodperc általában jó, és lassabbra is állíthatod.
- **Jogosultságok:** csak azt tudod megcsinálni, amire a query fiókodnak joga van.
- **Ha nem tudsz csatlakozni:** valószínűleg a szerver kívülről nem engedi a query portot. Ezt a tulajdonos vagy a tárhelyszolgáltató tudja megnyitni.
