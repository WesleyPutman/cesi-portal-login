# cesi-portal-login

Connexion automatique et sécurisée au portail du CESI (FortiGate) : `wifi.viacesi.fr` pour le Wi-Fi « CESI Hotspot », `lan.viacesi.fr` pour les prises réseau.

Tu saisis ton identifiant et ton mot de passe **une seule fois**. Ensuite, à chaque ouverture de session, l'appli démarre dans la barre des tâches, détecte le portail et t'authentifie toute seule. Plus besoin d'ouvrir le navigateur.

| OS | Coffre utilisé pour le mot de passe | Démarrage auto |
|---|---|---|
| Linux (Ubuntu…) | Secret Service (GNOME Keyring / KWallet) | `~/.config/autostart/` |
| Windows 10/11 | Gestionnaire d'identifiants Windows | clé `HKCU\…\Run` |
| macOS | Trousseau (Keychain) | LaunchAgent |

Aucun droit administrateur n'est nécessaire.

## Sécurité : ce qui est protégé, et comment

| Risque | Protection |
|---|---|
| Mot de passe lu sur le disque | Il n'est **jamais** écrit dans un fichier ni dans le code. Il va dans le coffre chiffré de l'OS. Si aucun coffre sûr n'existe, l'appli refuse de l'enregistrer. |
| Interception sur le Wi-Fi (faux point d'accès, ARP spoofing) | Le mot de passe part **uniquement en HTTPS avec certificat vérifié**. Si le portail est auto-signé, son empreinte SHA-256 est épinglée. Un certificat différent fait couper la connexion **avant** l'envoi du moindre octet. L'ancien script faisait `curl -k`, qui désactive cette vérification. |
| Fausse redirection injectée dans la sonde HTTP | On ne garde de la réponse HTTP que le jeton `magic` (hexadécimal, validé). L'adresse du portail vient de la config, jamais de la réponse. |
| Formulaire qui renvoie le mot de passe ailleurs | Toute action de formulaire hors du portail détecté (en HTTPS) fait tout avorter. |
| Portail d'un autre réseau (gare, hôtel…) | L'appli n'agit que si la redirection pointe vers un hôte de la liste `portal_hosts` (`lan.viacesi.fr`, `wifi.viacesi.fr`), en HTTPS. |
| Mot de passe visible dans `ps` / les logs | Pas de processus `curl` avec arguments, et le mot de passe n'est jamais journalisé. |
| Verrouillage du compte | Si le mot de passe est refusé, l'appli **arrête** de réessayer jusqu'à ce que tu le corriges. |

Les choix sont détaillés dans [DECISIONS.md](DECISIONS.md).

## Installation (utilisateur)

Télécharge l'archive de ton OS dans l'onglet **Releases** du dépôt.

- **Windows** : dézippe, lance `cesi-portal-login.exe`. SmartScreen peut afficher « Windows a protégé votre ordinateur » (exécutable non signé) : clique sur *Informations complémentaires*, puis sur *Exécuter quand même*.
- **macOS** : dézippe, glisse `cesi-portal-login.app` dans *Applications*. Au premier lancement, fais clic droit, puis *Ouvrir* (Gatekeeper : appli non signée).
- **Linux** : `tar -xzf cesi-portal-login-linux.tar.gz && ./cesi-portal-login`. Sous GNOME, l'icône de la barre système nécessite l'extension AppIndicator (présente par défaut sur Ubuntu).

## Première utilisation (à faire sur le Wi-Fi CESI)

1. Saisis ton identifiant et ton mot de passe, puis clique sur **Enregistrer**.
2. Clique sur **Vérifier le certificat du portail**.
   - S'il est signé par une autorité reconnue : rien à faire.
   - S'il est auto-signé, l'appli affiche son empreinte SHA-256. **Compare-la avec celle d'un camarade** (obtenue sur un autre appareil) avant d'accepter. C'est la seule étape où tu dois faire confiance au réseau.
3. Coche **Lancer automatiquement à l'ouverture de session**.
4. Ferme la fenêtre : l'appli reste dans la barre des tâches.

Couleur de l'icône : vert = en ligne, gris = pas sur le réseau CESI ou identifiants à saisir, rouge = action requise (mot de passe refusé, certificat).

## Développement

Python 3.11 ou plus récent.

```bash
git clone https://github.com/<organisation>/cesi-portal-login.git
cd cesi-portal-login
python3 -m venv .venv
source .venv/bin/activate          # Windows : .venv\Scripts\activate
pip install -e ".[dev]"
pytest -q                          # 28 tests
ruff check src tests
python -m cesi_portal              # lancer l'appli
```

Structure :

```
src/cesi_portal/
  portal.py       logique du portail FortiGate (sans interface)
  tls.py          vérification TLS + épinglage du certificat
  credentials.py  coffre à secrets de l'OS (keyring)
  config.py       réglages non secrets (JSON)
  autostart.py    démarrage auto Linux / Windows / macOS
  gui.py          fenêtre PySide6 + icône barre des tâches
tests/            pytest (FortiGate simulé + vrai serveur HTTPS local)
packaging/        point d'entrée PyInstaller
```

Publier une version : `git tag v0.1.0 && git push --tags`. La CI construit les trois exécutables et les attache à la release.

### Config avancée

Le fichier `config.json` (dans le dossier de config de l'OS) contient `portal_hosts` (hôtes de portail autorisés), `pins` (empreintes épinglées par portail), `probe_url` (doit être un endpoint qui répond **204**), `check_interval_s`. Il ne contient jamais le mot de passe.

## Limites connues

- L'authentification se fait à l'ouverture de session, pas avant (voir ADR-003). Pour une machine sans session graphique, comme le serveur du projet, il faut garder un service systemd.
- Testé sur un faux portail en local. **Le scénario réel doit être validé sur le Wi-Fi CESI** (charte, puis login).
- macOS : non testé sur machine réelle.
