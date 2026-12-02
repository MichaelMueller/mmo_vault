# MMO Design

> **Abgelöst.** Dieses Designsystem ist durch das mmo Corporate Design im Repo
> `mmo_de` ersetzt (`docs/brand/STYLEGUIDE.md`, mit `tokens.css`, `glass.css`
> und den Schriften Space Grotesk / IBM Plex Mono). Der MMO Vault – die
> Einzeldatei-App und die Serverseiten – folgt inzwischen diesem Styleguide.
> Die Dateien hier bleiben nur zum Nachschlagen; neue Oberflächen nicht mehr
> darauf aufbauen.

Ein Stylesheet für Werkzeugoberflächen — dunkel, Amber-Akzent, Space Grotesk
über Inter. Herkunft: `michaelmuelleronline.de`, herausgelöst aus dem MMO
Vault, damit das nächste Projekt nicht wieder bei Null anfängt.

Kein Framework, kein Build-Schritt, keine Abhängigkeit. Eine Datei einbinden,
Klassen benutzen.

```
docs/design/
├── mmo.css          das Stylesheet
├── fonts/           vier woff2 (Space Grotesk 500/700, Inter 400/600)
│   └── LICENSES.txt beide OFL
└── README.md        diese Datei
```

## Einbinden

Ordner kopieren, verlinken, fertig:

```html
<link rel="stylesheet" href="/static/mmo.css">
```

Die `@font-face`-Regeln verweisen relativ auf `fonts/` — das Verzeichnis muss
also neben der CSS-Datei liegen. Wer die Schriften weglässt, bekommt den
System-Stack und verliert die Handschrift, nicht die Bedienbarkeit.

Es gibt keine inline-Styles. Damit läuft eine Seite unter

```
default-src 'none'; script-src 'self'; style-src 'self';
img-src 'self' data:; font-src 'self'; connect-src 'self';
form-action 'self'; base-uri 'none'
```

also ohne `unsafe-inline`. Ein `style="…"` im Markup wird von dieser Policy
stillschweigend verworfen — der Fehler zeigt sich nur als krummes Layout.

## Die drei Regeln, die man nicht sieht

**44 px.** Alles, was ein Daumen trifft, ist mindestens so hoch: `--touch`.
Darunter wird aus Tippen Zielen. Kästchen dürfen kleiner sein, wenn ihr Label
die Trefferfläche stellt (`.field.check`, `.checks label`).

**16 px in Eingabefeldern.** Darunter zoomt iOS beim Fokussieren hinein — und
nie wieder heraus. Deshalb `font-size: max(16px, …)`.

**Tabellen werden Karten.** Unter 720 px wird jede Zeile zu einer Karte, die
Spaltenüberschrift rückt vor den Wert. Sechs Spalten passen auf kein Telefon,
und eine Werkzeugseite scrollt nie seitwärts.

## Tokens

Der einzige Ort, an dem Farben stehen. Palette wechseln heißt: hier ändern,
sonst nirgends. Eine hart kodierte Farbe im Rest des Stylesheets ist ein
Fehler — im Vault haben sieben davon einen Palettenwechsel überlebt und
mussten einzeln nachgejagt werden.

| Token | Wert | wofür |
|---|---|---|
| `--bg-0` | `#0b0f14` | Seitengrund, Eingabefelder |
| `--bg-1` | `#10161e` | Leisten, Karten auf dem Grund |
| `--surface` | `rgba(255,255,255,.045)` | Hover, kaum sichtbar |
| `--surface-solid` | `#121923` | Panels, Dialoge |
| `--surface-border` | `rgba(255,255,255,.09)` | jeder Rahmen |
| `--text-hi` | `#e6edf3` | Überschriften, Werte |
| `--text-mid` | `#9aa7b4` | Fließtext |
| `--text-dim` | `#8494a3` | Beschriftungen, Nebensächliches |
| `--accent` | `#f59e0b` | genau ein Akzent |
| `--accent-soft` | `#fbbf24` | Hover darauf |
| `--danger` / `--ok` | `#e5707a` / `#8fd3a4` | Löschen, Erfolg |

Dazu `--radius` (16px), `--radius-sm` (10px), `--touch` (44px),
`--content-width` (68rem) und die Typo-Skala `--step--1` bis `--step-3` als
`clamp()` — die skaliert von sich aus, ohne Media Query.

## Bauteile

### Gerüst

```html
<header class="bar">
  <a class="bar-home" href="/">Projektname</a>
  <span class="muted">Verwaltung</span>
  <span class="bar-user">Name <button class="btn">Abmelden</button></span>
</header>

<div class="wrap">           <!-- .narrow für schmale Seiten (Anmeldung) -->
  <h2 class="group">Abschnitt</h2>
  <div class="panel"> … </div>
</div>
```

### Knöpfe

```html
<button class="btn">Normal</button>
<button class="btn btn-primary">Hauptaktion</button>
<button class="btn btn-danger">Löschen</button>
<button class="btn btn-block">Über die volle Breite</button>
<div class="stack"> … </div>   <!-- untereinander, je volle Breite -->
```

Zeilenaktionen als runde Symbolknöpfe, Beschriftung in `title` **und**
`aria-label` — ein Symbol allein ist kein Text:

```html
<div class="row-actions">
  <button class="icon-btn" title="Bearbeiten" aria-label="Bearbeiten">✎</button>
  <button class="icon-btn danger" title="Löschen" aria-label="Löschen">✕</button>
</div>
```

Textsymbole, keine Emoji: Emoji ignorieren `color`, ein roter Löschknopf
bliebe bunt. Bewährt: `✎ ✕ ★ ◉ ⟳ ⧉ ↺ ↩ ⇩ ⇄ ⊘ ⎋ ⏻`.

Manche davon zeichnet ein System trotzdem farbig — `✎` etwa. Ein angehängter
Variationsselektor `U+FE0E` erzwingt die Textform und damit die geerbte
Farbe: `'✎\uFE0E'`.

### Formulare

Die Beschriftung steht **über** dem Feld und bleibt dort. Ein Platzhalter ist
keine Beschriftung: er verschwindet beim Tippen, und ein schwebendes Label
schrumpft dabei auf 11 px — genau dann, wenn man es braucht.

```html
<form class="form">
  <label class="field"><span>Name</span>
    <input type="text" autocomplete="off"></label>
  <label class="field"><span>Art</span>
    <select>…</select></label>
  <label class="field wide"><span>Beschreibung</span>
    <input type="text"></label>
  <label class="field check">
    <input type="checkbox"><span>Häkchen mit Text daneben</span></label>
  <div class="actions wide">
    <button class="btn btn-primary">Anlegen</button>
  </div>
</form>
```

`.form` ist einspaltig, ab 720 px zweispaltig; `.wide` überspannt beide.

### Meldungen

```html
<div id="message" class="msg"></div>
```

`.msg.show` zeigt sie, `.error` und `.ok` färben den linken Balken. Auf dem
Telefon rutscht sie an den unteren Rand — dorthin, wo das Auge ist, nicht an
den Kopf einer Seite, an dem man längst vorbeigescrollt ist.

### Tabellen

Jede Zelle braucht ihre Spaltenüberschrift in `data-label`, sonst steht sie in
der Kartenansicht ohne Bezeichnung da:

```html
<table class="list">
  <thead><tr><th>Name</th><th>Rolle</th><th class="right">Aktionen</th></tr></thead>
  <tbody>
    <tr>
      <td data-label="Name">Kollege</td>
      <td data-label="Rolle">Benutzer</td>
      <td class="right"><div class="row-actions">…</div></td>
    </tr>
  </tbody>
</table>
```

### Dialoge

Das native `<dialog>`, mit CSS gestaltet. `showModal()` bringt Fokusfalle,
Escape und `::backdrop` mit; ein Formular mit `method="dialog"` schließt von
selbst und verrät über `returnValue`, welcher Knopf es war.

```html
<dialog id="pick">
  <form method="dialog" class="dialog-body">
    <h2>Titel</h2>
    <p class="note">Ein Satz, der die Frage erklärt.</p>
    <div class="checks">
      <label><input type="checkbox" value="a"><span>Erste
        <span class="kind">Zusatz unter dem Namen</span></span></label>
    </div>
    <div class="dialog-actions">
      <button class="btn" value="cancel">Abbrechen</button>
      <button class="btn btn-primary" value="save">Speichern</button>
    </div>
  </form>
</dialog>
```

```js
function ask(dialog){
  return new Promise(resolve => {
    dialog.addEventListener('close', () => resolve(dialog.returnValue), { once: true });
    dialog.showModal();
  });
}

if(await ask(document.getElementById('pick')) === 'save'){ … }
```

Damit braucht es kein `prompt()` mehr. Das ist der Punkt: ein `prompt()` kann
nur eine Zeile Text, also erfindet man eine Syntax — und die rät niemand,
schon gar nicht auf einem Telefon, wo sie in ein einzeiliges Systemfenster
getippt und nicht korrigiert werden kann.

Für „Liste bearbeiten" gibt es `.entries` / `.entry` / `.entry-add`, für
„welche von diesen" `.checks`. Ein breiter Dialog (Tabelle darin):
`<dialog class="wide">`.

## Was nicht dabei ist

Animationen beim Scrollen, Heldenbilder, Parallaxe. In einem Werkzeug stehen
sie im Weg — dieselbe Begründung wie in der `admin.css` der Website.

Auch keinen Hellmodus: `color-scheme: dark`, und die Tokens sind darauf
gerechnet.
