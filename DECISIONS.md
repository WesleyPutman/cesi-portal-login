# Décisions d'architecture

Format court : contexte, décision, conséquences. Une entrée par vrai arbitrage.

---

## ADR-001 : Python + PySide6

**Contexte.** Il faut une interface graphique sur Linux, Windows et macOS, et accéder au coffre à secrets de chaque OS. L'outil doit être livré vite pour l'équipe.

**Décision.** Python 3.11+, PySide6 (Qt, licence LGPL) pour l'interface, `keyring` pour les secrets, `requests` pour le HTTP. Un exécutable par OS est produit par PyInstaller en CI.

**Alternatives écartées.**
- Rust + egui : binaire léger, mais trop long à écrire pour un outil d'équipe.
- .NET + Avalonia : aucun coffre multi-OS intégré, il faudrait du code par plateforme.

**Conséquences.** Exécutables lourds (~70 Mo, Qt embarqué), mais un seul code pour les trois OS.

---

## ADR-002 : mot de passe dans le coffre de l'OS, jamais dans un fichier

**Contexte.** L'ancien script avait `PASS=""` en dur dans un fichier.

**Décision.** Le mot de passe passe par `keyring` (Gestionnaire d'identifiants Windows, Trousseau macOS, Secret Service sous Linux). Le fichier `config.json` ne contient que des réglages non secrets. Si `keyring` tombe sur un backend non sûr (`fail`, `null`, `keyrings.alt` en clair), l'appli refuse d'enregistrer.

**Conséquences.** Le secret est chiffré par l'OS et lié à la session de l'utilisateur. Un autre compte de la machine ne peut pas le lire. En revanche, un programme malveillant qui tourne sous **ta** session peut le demander au coffre : aucune appli ne protège contre ça.

---

## ADR-003 : connexion à l'ouverture de session, pas au boot

**Contexte.** « Au démarrage du PC » peut vouloir dire avant ou après le login.

**Décision.** L'appli démarre à l'ouverture de session (XDG autostart, clé `Run` HKCU, LaunchAgent).

**Pourquoi.** Avant le login, le coffre de l'utilisateur est verrouillé. Un service système devrait donc stocker le mot de passe chiffré avec une clé machine, ce qui revient à le rendre lisible par tout administrateur. Il faudrait aussi des droits admin pour l'installer.

**Conséquences.** Pas de réseau avant le login, ce qui n'a aucun impact sur un PC perso. Le serveur sans interface reste sur le service systemd.

---

## ADR-004 : TLS vérifié, avec épinglage si le certificat est auto-signé

**Contexte.** L'ancien script utilisait `curl -k`. Sur un Wi-Fi partagé, n'importe qui pouvait se faire passer pour `lan.viacesi.fr` et récupérer les mots de passe en clair.

**Décision.**
1. Par défaut, vérification TLS standard (chaîne de certification + nom d'hôte).
2. Si le portail est auto-signé : épinglage de l'empreinte SHA-256 du certificat, en mode *trust on first use*. L'utilisateur la compare avec une autre source avant d'accepter. Ensuite, seul ce certificat est accepté. urllib3 compare l'empreinte juste après la poignée de main, **avant** d'envoyer la requête.
3. Jamais de mode « vérification désactivée ».

**Conséquences.** Si le CESI renouvelle son certificat, l'appli se bloque. Elle affiche alors la nouvelle empreinte avec un avertissement. C'est voulu : on ne peut pas distinguer ce cas d'une attaque sans vérifier.

---

## ADR-005 : la réponse HTTP de la sonde n'est pas digne de confiance

**Contexte.** La détection du portail passe forcément par HTTP en clair, donc falsifiable.

**Décision.** On n'en extrait que le jeton `magic`, avec la regex `[0-9a-f]{4,64}`. L'URL du portail vient toujours de la config. Si la redirection pointe vers un autre hôte que le portail configuré, on ne fait rien. Toute action de formulaire hors de `https://<portail détecté>` fait avorter la connexion (voir aussi ADR-008).

**Conséquences.** Un attaquant peut au pire nous empêcher de nous connecter. Il ne peut pas détourner les identifiants.

---

## ADR-006 : sonde `generate_204` à la place de l'IP en dur

**Contexte.** L'ancien script sondait `http://34.223.124.45`, une IP AWS qui peut changer de propriétaire. Il considérait aussi « pas de réponse » comme « en ligne ».

**Décision.** La sonde par défaut est `http://connectivitycheck.gstatic.com/generate_204`, configurable. Elle a trois états distincts : en ligne (204), portail CESI (fgtauth), hors ligne ou inconnu.

**Conséquences.** Si le FortiGate laissait passer ce domaine sans authentification, il faudrait remettre l'ancienne sonde dans `config.json`, avec une URL qui répond 204.

---

## ADR-007 : arrêt des tentatives après un refus du mot de passe

**Décision.** Si le portail réaffiche le formulaire de login après l'envoi des identifiants, l'appli se met en pause et prévient l'utilisateur. Elle ne réessaie pas toutes les 60 s.

**Pourquoi.** Des essais répétés avec un mauvais mot de passe (par exemple après un changement de mot de passe CESI) peuvent verrouiller le compte côté annuaire.

---

## ADR-008 : liste blanche de portails plutôt qu'un portail unique

**Contexte.** Premier test réel (27/11/2026) : sur le Wi-Fi « CESI Hotspot », le FortiGate redirige vers `wifi.viacesi.fr` et non vers `lan.viacesi.fr` (le portail des prises réseau, utilisé par le serveur). Le garde-fou de l'ADR-005 a donc refusé, à raison, un hôte qu'il ne connaissait pas.

**Décision.** La config contient une liste `portal_hosts` (`lan.viacesi.fr`, `wifi.viacesi.fr`). Le portail utilisé est celui de la redirection, **à condition** que son hôte soit dans la liste et qu'il soit en HTTPS. Le port est repris de la redirection, puisque TLS vérifie de toute façon l'identité du serveur. Les empreintes épinglées sont stockées par `hôte:port`.

**Conséquences.** Un nouveau portail CESI demande d'ajouter une ligne dans la config. C'est voulu : on ne veut pas faire confiance à « tout ce qui finit par viacesi.fr » sur la seule foi d'une réponse HTTP falsifiable.
