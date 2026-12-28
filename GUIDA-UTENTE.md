# Guida Utente — AQ-Pass (`v1.3.0`)

Benvenuto in **AQ-Pass**, il password manager desktop **100% offline e locale** per uso personale e familiare.
Non esiste alcun account cloud, nessun server esterno e nessuna telemetria: i tuoi dati restano sempre e solo sotto il tuo controllo.

---

## 1. Come si avvia (Portable — Nessuna installazione)

AQ-Pass è distribuito volutamente come **singolo file eseguibile portable (`aq-pass.exe`, ~14 MB)** per Windows 10/11 (usa Edge WebView2 già presente in Windows):

- **Non si installa:** non richiede privilegi di amministratore, non modifica il registro di sistema, non installa servizi in background né aggiornamenti automatici.
- **Come avviarlo:** scarica `aq-pass.exe` dalla pagina **Releases** di GitHub, mettilo nella cartella che preferisci e fai doppio clic.
- **Collegamento sul Desktop (opzionale):** tasto destro su `aq-pass.exe` → *Mostra altre opzioni* → *Invia a* → *Desktop (crea collegamento)* (oppure trascinalo sul Desktop tenendo premuto `Alt`).
- **A cosa serve `SHA256SUMS.txt`:** è **opzionale** e **non serve per far funzionare l'app**. Serve solo se vuoi verificare da PowerShell che il file scaricato sia integro:
  ```powershell
  (Get-FileHash -Algorithm SHA256 .\aq-pass.exe).Hash.ToLowerInvariant()
  ```

---

## 2. Primo avvio e Creazione del Vault (la tua "registrazione" locale)

In AQ-Pass non ti registri a un servizio online: crei un **Vault cifrato** (un file con estensione `.aqp`) sul tuo PC.

1. Nella schermata iniziale scegli **Nuovo Vault** e indica dove salvare il file `.aqp` (es. `C:\Users\<nome>\Documents\mio-vault.aqp`).
2. Imposta una **Master Password** robusta (è la chiave principale: non esiste recupero online se la dimentichi!).
3. *(Consigliato)* Associa un **Keyfile**: un file locale aggiuntivo (puoi generarne uno nuovo o usarne uno esistente, compatibile anche con KeePass).
4. *(Opzionale)* Attiva la **2FA / TOTP** sul vault:
   - Genera un segreto TOTP da inquadrare con la tua app Authenticator sullo smartphone.
   - **IMPORTANTE:** salva in un posto sicuro (es. stampata o su supporto offline separato) la **Emergency Recovery Key (`AQ-ERK-v1-...`)** e i codici di recupero mostrati al termine della configurazione.

---

## 3. Sblocco quotidiano e Opzioni "Ricorda percorso"

Ogni volta che apri AQ-Pass:
- **File Vault (`.aqp`):** seleziona il tuo file `.aqp`. Puoi attivare l'opzione **"Ricorda percorso file vault (.aqp)"** (disattivata di default) per non doverlo riselezionare ogni volta.
- **Keyfile:** se il vault lo richiede, puoi trascinare il file oppure cliccare **`Seleziona da disco...`**. **Nota:** l'opzione **"Ricorda percorso Keyfile (protetto)"** (disattivata di default) compare **quando usi `Seleziona da disco...`** (oppure a vault aperto dentro *Sicurezza & MFA*), perché il trascinamento/caricamento in RAM non espone il percorso del file. Il percorso viene cifrato localmente con **Windows DPAPI** e a schermo bloccato vedrai solo il badge `Keyfile memorizzato (protetto)` con i pulsanti **Cambia** o **Dimentica**.
- **Master Password** (e codice **TOTP** a 6 cifre, se hai attivato la 2FA sul vault).
- **Nuovo PC con vault condiviso e 2FA attiva:** se il vault richiede la 2FA ma questo PC non è ancora stato autorizzato, vedrai l'avviso **`PC non ancora autorizzato — usa la Chiave di Emergenza (AQ-ERK-v1) per associare questo PC`** con il pulsante rapido per associarlo una tantum (vedi Sezione 6).

---

## 4. Gestione Credenziali, Generatore Password e 2FA per singola voce

Una volta sbloccato il vault:
- **Aggiunta / Modifica voci:** salva titolo, username, password, URL e note.
- **Generatore integrato:** crea password casuali o passphrase direttamente in locale.
- **Copia sicura negli appunti:** quando copi una password o un codice TOTP, AQ-Pass li marca per **escluderli dalla cronologia di Windows (`Win+V`) e dalla sincronizzazione cloud** e svuota automaticamente gli appunti dopo il timeout configurato.
- **2FA / TOTP integrata per ogni sito:**
  - Puoi aggiungere il segreto TOTP di un sito caricando l'immagine del QR Code da file locale o incollandola (`Ctrl+V` / drag-and-drop) — tutto decodificato offline, con possibilità di distruzione sicura (*shred*) del file immagine originale.
  - Nella scheda della voce vedi il codice TOTP a 6 cifre in tempo reale con conto alla rovescia.
  - Il pulsante **Mostra QR Code** (nascosto di default) ti permette di visualizzare il QR Code su richiesta per trasferire l'autenticatore su un nuovo smartphone.
  - Puoi salvare i **Codici di recupero** del sito incollando sia un codice per riga sia elenchi multi-colonna/numerati (es. copia-incolla a 2 colonne di Google/Microsoft): AQ-Pass li separa automaticamente mostrandoti un'**anteprima live** prima del salvataggio. Dal cassetto della voce puoi **Modificare**, **Eliminare** (anche se già usati), **Ripristinare** o **Svuotare tutti** i codici e ricevere un avviso quando ne restano `<= 2`.

---

## 5. Importazione da altri Gestori ed Export

Nella sezione **Import / Export** puoi:
- **Importare** credenziali da 7 gestori (11 formati):
  - **Google Password Manager** (CSV)
  - **iCloud Keychain** (CSV)
  - **KeePass** (`.kdbx` 3/4 e XML 2.x)
  - **Bitwarden** (JSON / CSV)
  - **1Password** (`.1pux` / CSV)
  - **Dashlane** (JSON / CSV)
  - **Chrome / Edge** (CSV, con importazione isolata e distruzione sicura *shred* del file CSV in chiaro al termine)
- **Esportare** il tuo vault in formato cifrato nativo **`.aqp`** o **`.kdbx`** (KeePass 4).

---

## 6. Backup, Ripristino e Uso su più PC (Multi-Device Pairing con OneDrive)

- **Backup cifrati (`.aqbackup`):** crea snapshot locali cifrati dalla sezione **Backup & Ripristino**. Prima di ogni ripristino, AQ-Pass crea automaticamente una copia di sicurezza `pre-restore-*.aqp.bak`.
- **Vault senza 2FA sul vault (Master Password + eventuale Keyfile):** puoi aprire lo stesso file `.aqp` da qualsiasi PC (per massima sicurezza, evita di salvare il Keyfile nella stessa cartella cloud del file `.aqp`).
- **Multi-Device Pairing per Vault con 2FA / TOTP attiva (2+ PC + OneDrive + `AQ-ERK-v1`):**
  Dalla versione **`v1.2.2`** puoi usare lo **stesso file `.aqp` con 2FA/TOTP attiva su 2 o più PC Windows** (ad esempio tramite OneDrive o cartella di rete), senza mai salvare segreti DPAPI o in chiaro nel file condiviso e senza invalidare il PC originale:
  1. **Su PC 1 (vault creato o preparato con `v1.2.2`):**
     - Salva il file `.aqp` nella cartella sincronizzata (es. OneDrive). La protezione MFA locale resta cifrata nel Windows DPAPI di PC 1, mentre i dati di pairing restano cifrati dentro il payload AEAD del vault.
     - *Se il vault era stato creato in `v1.2.1`:* sbloccalo normalmente su **PC 1**, apri **Sicurezza & MFA** → clicca **"Prepara vault v1.2.1 per Multi-Device"** (oppure salva una modifica qualsiasi nel vault) e attendi che OneDrive sincronizzi il file `.aqp` aggiornato.
  2. **Primo accesso su PC 2 (e successivi):**
     - Seleziona lo stesso file `.aqp` sincronizzato. AQ-Pass mostrerà l'avviso **`PC non ancora autorizzato — usa la Chiave di Emergenza (AQ-ERK-v1) per associare questo PC`**.
     - Clicca **"Associa questo PC con ERK"** (o apri la scheda **Ripristino Emergenza (ERK)**), inserisci **Master Password**, eventuale **Keyfile** e la tua **`AQ-ERK-v1-...`**, lasciando selezionata la spunta **"Autorizza questo PC (Multi-Device Pairing)"**.
     - Il PC 2 sblocca il vault e salva la propria autorizzazione nel **proprio Windows DPAPI locale** **senza riscrivere il file `.aqp`** (nessun conflitto OneDrive, PC 1 resta perfettamente funzionante).
     - *Nota retrocompatibilità `v1.2.1`:* se provi ad associare su PC 2 un vault `v1.2.1` non ancora aggiornato da PC 1, lo sblocco di emergenza riesce comunque in sola sessione ERK con un avviso che ti ricorda di prepararlo da PC 1.
  3. **Accessi successivi su PC 1 e PC 2:**
     - Da quel momento, entrambi i PC sbloccano lo stesso `.aqp` normalmente con **Master Password + (opz. Keyfile) + lo stesso codice TOTP a 6 cifre** della tua app Authenticator sullo smartphone.
- **Comportamento per-dispositivo (Codici di recupero e anti-replay TOTP):**
  - I contatori anti-replay TOTP (finestra da 30s) e i tentativi falliti sono **locali per singolo PC**: usare un codice TOTP su PC 1 non impedisce l'accesso su PC 2 nello stesso intervallo.
  - Anche lo stato dei **codici di recupero monouso del vault** è salvato nello store DPAPI locale di ciascun PC al momento del pairing (senza sincronizzazione automatica tra PC finché non viene eseguita una rotazione MFA).
- **Rimuovere l'autorizzazione da un PC o ruotare la MFA:**
  - In **Sicurezza & MFA** puoi cliccare **"Rimuovi autorizzazione da questo PC"** per eliminare **solo** il record DPAPI locale di quel PC (utile prima di dismettere o cedere un computer), senza toccare il file `.aqp` condiviso né gli altri PC.
  - Se invece esegui una **Rotazione MFA** o **Disattiva MFA** su un PC, gli altri PC dovranno riallinearsi usando la nuova `AQ-ERK-v1-...` al successivo accesso.

---

## 7. Blocco automatico

Per sicurezza, AQ-Pass blocca automaticamente il vault e ripulisce i segreti dalla memoria quando:
- scade il timer di inattività;
- blocchi la sessione di Windows (`Win + L`) o metti il PC in sospensione.
