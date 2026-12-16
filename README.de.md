# Khetem

*Khetem* ist altägyptisch für Siegel. [English](README.md)

Ein kleines Beispiel zu einer Frage: **Wie kann eine Webanwendung mit Geheimnissen arbeiten, wenn ihr eigener Server übernommen werden könnte?**

Ein Browser prüft, von welcher Adresse ein Programm kommt. Ob es noch das richtige ist, prüft er nicht. Wer den Server übernimmt, kann es austauschen, und beim nächsten Entsperren liest das falsche Programm mit.

Khetem ist eine Chrome-Erweiterung, die zwei Dinge dagegen tut:

1. **Sie lässt nur bekannte Skripte laufen.** Eine signierte Liste mit den Fingerabdrücken aller Skripte liegt an einem anderen Ort, zum Beispiel bei GitHub Pages. Die Erweiterung prüft die Unterschrift und weist Chrome an, nichts anderes auszuführen.
2. **Sie bewahrt den Tresor.** Geöffnet wird er mit deinem Hardware-Schlüssel über WebAuthn PRF. Der Passkey gehört der Erweiterung, die Webanwendung kann ihn also nicht benutzen. Sie bekommt nur ein verschlossenes Paket, das sie weiterreicht.

Das ist ein Beispiel zum Lernen und kein fertiges Produkt. Es gehört zum Konzept [Der Schlüssel bleibt bei dir](https://theaisecurityarchitect.ai/de/blog/der-schluessel-bleibt-bei-dir).

## Ausprobieren

Du brauchst Node ab Version 22 und Chrome ab Version 137.

```bash
npm ci
npm start
```

Der Befehl erzeugt frische Schlüssel, unterschreibt eine Liste, startet eine Webanwendung und einen zweiten Server mit der Liste und sagt dir, wie du die Erweiterung lädst. Ändere danach ein Zeichen in `example/public/app.js` und lade die Seite neu: Chrome führt das Skript nicht mehr aus.

## So funktioniert es

```text
dein Rechner           unterschreibt die Liste, der Schlüssel liegt auf keinem Server
GitHub Pages           hält example.com.json bereit: Fingerabdrücke, Ablauf, Unterschrift
Webserver              liefert die Webanwendung aus
Erweiterung            prüft die Liste, setzt die Regel, bewahrt den Tresor
Chrome                 setzt die Regel durch, bevor ein Skript läuft
```

Die Erweiterung ersetzt die `Content-Security-Policy` der Webanwendung durch eine, die jedes erlaubte Skript mit seinem SHA-256-Wert nennt. Chrome blockiert selbst, es gibt also keinen Moment, in dem ein falsches Skript zuerst läuft. Ohne gültige Liste lädt die Webanwendung gar nicht.

Ersetzen lässt sich die Liste nur durch eine neuere mit richtiger Unterschrift. Wer den Ort übernimmt, an dem sie liegt, kann sie zurückhalten, aber nicht fälschen.

## Wogegen es hilft und wogegen nicht

| Der Angreifer … | Ergebnis |
| --- | --- |
| tauscht ein Skript auf dem Webserver aus | Chrome führt es nicht aus |
| fügt Inline-Code, Event-Handler, `data:`-Skripte, Frames oder eine eigene Policy ein | läuft nicht |
| hat vor der Installation der Erweiterung einen Service Worker hinterlegt | die Erweiterung schließt alte Tabs und entfernt ihn |
| hinterlegt eine ältere, geänderte oder fremde Liste | abgelehnt, die letzte gute gilt bis zu ihrem Ablauf |
| lässt die Webseite beim Hardware-Schlüssel nach dem Wert für den Tresor fragen | Chrome lehnt ab, der Passkey gehört der Erweiterung |
| ändert HTML oder CSS, aber nicht die Skripte | **nicht verhindert:** Die Seite kann anders aussehen und dich anlügen |
| liest, was du in der Webanwendung eingibst oder siehst | **nicht verhindert**, das bekommt der Server ohnehin |
| übernimmt das Store-Konto der Erweiterung oder deinen Signaturschlüssel | **nicht verhindert:** Er kann eine falsche Version verteilen |
| übernimmt deinen Rechner | **nicht verhindert** |

Die Tests in `test/` spielen die meisten dieser Angriffe in einem echten Chrome durch. Den Hardware-Schlüssel simuliert dabei Chrome.

## Mit eigener Domain und GitHub Pages

```bash
npm run seal -- new-key signing.pem      # bleibt auf deinem Rechner
npm run seal -- dist --domain example.com --key signing.pem \
  --holder holder-public.pem --out docs/example.com.json
```

1. Gib jedem `<script>` seinen `integrity`-Wert. Fehlt einer, sagt der Befehl Bescheid. Inline-Skripte werden nicht unterstützt.
2. Veröffentliche `docs/` mit GitHub Pages, in einem Repository, auf das der Webserver keinen Zugriff hat.
3. Kopiere `extension/sites.example.json` nach `extension/sites.json` und trage die Adresse der Liste und den öffentlichen Schlüssel ein, den der Befehl ausgibt.
4. Ersetze `localhost` in `extension/manifest.json`: bei `host_permissions`, bei `externally_connectable` und für die Liste bei `connect-src`.

Bei einem Update veröffentlichst du zuerst eine Liste, die beide Versionen enthält (`--also <alter Ordner>`), wartest, bis die Erweiterungen sie geholt haben (sie schauen alle 15 Minuten nach), und spielst erst dann die neue Version ein. `holder-public.pem` ist der öffentliche RSA-Schlüssel des Dienstes, der Pakete öffnen darf.

## Ein Standard ist in Arbeit

Am besten bräuchte dafür niemand eine Erweiterung. Mozilla, Cloudflare und andere arbeiten an einem Standard namens **WAICT**, kurz für Web Application Integrity, Consistency and Transparency. Eine Webseite veröffentlicht die Fingerabdrücke ihres Codes in einem öffentlichen Protokoll, und der Browser lehnt Code ab, der dort nicht steht.

| | Khetem | WAICT (Entwurf) |
| --- | --- | --- |
| Wer prüft | eine Erweiterung, die du installierst | der Browser selbst |
| Wo die Fingerabdrücke liegen | in einer signierten Liste | in einem öffentlichen Protokoll, das jeder einsehen kann |
| Gleiche Version für alle | wird nicht geprüft | ein Ziel des Entwurfs |
| Verfügbar | als Beispiel für Chrome | [früher Prototyp in Firefox Nightly](https://hacks.mozilla.org/2026/05/trustworthy-javascript-for-the-open-web/), muss man erst einschalten |

Für Chrome habe ich im Dezember 2026 im [Verzeichnis der Funktionen](https://chromestatus.com/features) keinen Eintrag gefunden. Auch WAICT hat Grenzen: Bösartiger Code, der eingetragen wurde, läuft trotzdem, [hinterlässt aber eine Spur](https://blog.cloudflare.com/improving-the-trustworthiness-of-javascript-on-the-web/). Die Entwürfe sind öffentlich: [Integrität](https://github.com/waict-wg/waict-integrity-spec) und [Transparenz](https://github.com/waict-wg/waict-transparency-spec).

**Khetem ist eine Brücke, bis Browser das selbst können.** Der Tresor mit eigenem Passkey ist eine andere Frage, die WAICT nicht abdeckt.

## Andere, die daran arbeiten

- [WEBCAT](https://webcat.tech/) geht viel weiter, mit einem öffentlichen Protokoll aller Versionen. Es unterstützt Firefox und den Tor Browser.
- [Code Verify](https://github.com/facebookincubator/meta-code-verify) von Meta prüft unter anderem WhatsApp Web.

## Lizenz

Apache-2.0
