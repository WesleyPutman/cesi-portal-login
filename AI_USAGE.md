# Usage de l'IA sur ce projet

| Élément | Qui |
|---|---|
| Script bash d'origine (`auth-cesi.sh`) et reverse du portail (charte, puis login) | Équipe |
| Choix : langage, coffre de l'OS, connexion à l'ouverture de session | Équipe, sur propositions de Claude |
| Code de l'appli, tests, CI, README, ADR | Claude (Anthropic), novembre 2026 |
| Relecture, validation sur le vrai Wi-Fi CESI | Équipe |

Ce que l'IA ne pouvait pas vérifier seule : le comportement réel du FortiGate (noms exacts des champs, certificat auto-signé ou non). Les tests utilisent un portail simulé, d'après le script d'origine.
