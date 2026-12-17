# Composants et dépendances de sec-veille

Ce document liste tout ce qui doit être installé pour faire tourner l'outil, avec les versions et les licences. Il est écrit pour la GRC et pour l'équipe qui installe la VM.

L'outil est volontairement léger : pas de base de données, pas de serveur applicatif, pas d'agent installé sur les équipements, aucun secret dans le dépôt.

## En bref

| Couche | Nombre de composants | Où ça s'installe |
|---|---|---|
| Hôte Debian | 6 | La VM, par `apt` |
| Images de conteneur | 2 | Docker, dans `/opt/sec-veille` |
| Paquets Python | 8 (3 directs, 5 indirects) | Dans l'image `builder`, jamais sur l'hôte |

## 1. Hôte : la VM Debian

VM Debian sans interface graphique, dans la Security Zone de Paris-1. Dimensionnement : 2 vCPU, 4 Go de RAM, 40 Go de disque.

| Composant | Rôle | Licence | Version |
|---|---|---|---|
| Debian 12 ou 13 | Système | Licences libres diverses (Debian) | À relever : `cat /etc/os-release` |
| Docker Engine | Exécute les conteneurs | Apache-2.0 | À relever : `docker --version` |
| Plugin Docker Compose | Décrit et lance les 2 services | Apache-2.0 | À relever : `docker compose version` |
| git | Récupère le dépôt (`git pull`) | GPL-2.0 | À relever : `git --version` |
| ca-certificates | Valide les connexions HTTPS vers les sources | MPL-2.0 et GPL-2.0 ou plus | Version du paquet Debian |
| curl | Outils d'installation | Licence curl (de type MIT) | Version du paquet Debian |

L'ordonnancement utilise `systemd`, déjà présent sur Debian : un timer toutes les 2 h.

Les versions de cette table sont celles que `apt` installe le jour de l'installation. Elles sont à relever sur la VM et à noter dans l'inventaire de l'outil lui-même (la VM `sec-veille` est un équipement comme les autres).

## 2. Images de conteneur

| Image | Rôle | Contenu principal | Licence |
|---|---|---|---|
| `python:3.13-slim` | Service `builder` : collecte, calcul, génération des pages, puis arrêt | Python 3.13 sur Debian allégé | Python : PSF-2.0 ; paquets Debian : licences libres diverses |
| `caddy:2-alpine` | Service `web` : sert les pages en HTTPS avec mot de passe | Caddy 2 sur Alpine Linux | Caddy : Apache-2.0 ; Alpine : licences libres diverses |

Points d'attention :
- Les deux étiquettes (`3.13-slim`, `2-alpine`) sont **flottantes** : elles pointent vers la dernière version publiée. Pour une installation reproductible, il faut relever l'empreinte de chaque image après la première installation validée et la noter ici : `docker image inspect --format '{{index .RepoDigests 0}}' python:3.13-slim` (idem pour `caddy:2-alpine`).
- Les empreintes ne sont pas encore relevées : elles se relèvent sur la VM, avec Docker, après le premier téléchargement.
- Chaque image apporte ses propres paquets système (Debian ou Alpine). Pour les lister avec leurs vulnérabilités, scanner l'image avec Trivy : `trivy image python:3.13-slim` et `trivy image caddy:2-alpine`.

## 3. Paquets Python (dans l'image `builder`)

Versions testées, figées dans [requirements.lock](../requirements.lock). Python minimum : 3.11 (image : 3.13).

| Paquet | Version | Licence | Type | Rôle |
|---|---|---|---|---|
| PyYAML | 6.0.5 | MIT | direct | Lire les fichiers YAML (inventaire, acteurs, paramètres) |
| jsonschema | 4.26.0 | MIT | direct | Vérifier le format des YAML avant déploiement |
| Jinja2 | 3.1.6 | BSD-3-Clause | direct | Générer les pages HTML |
| MarkupSafe | 3.0.4 | BSD-3-Clause | indirect (Jinja2) | Échappement du HTML |
| attrs | 26.1.0 | MIT | indirect (jsonschema) | |
| jsonschema-specifications | 2025.9.1 | MIT | indirect (jsonschema) | |
| referencing | 0.37.0 | MIT | indirect (jsonschema) | |
| rpds-py | 2026.9.1 | MIT | indirect (referencing) | |

Remarques :
- Tout le reste du code utilise la bibliothèque standard de Python (réseau, JSON, CSV, XML). Il n'y a pas de client HTTP tiers.
- `typing-extensions` n'est requis que sur Python inférieur à 3.13. Il n'est pas installé dans l'image.
- Vérification faite : les 8 paquets existent en version précompilée pour Python 3.13 sous Linux x86_64. La construction réelle de l'image n'a pas été testée sur ce poste (Docker non démarré) : à valider sur la VM.

### Outils utilisés seulement pour le développement et le contrôle automatique

Ne sont **pas** installés sur la VM.

| Outil | Rôle | Licence |
|---|---|---|
| pytest | Tests automatiques | MIT |
| GitHub Actions | Contrôle du format des YAML et tests à chaque modification | Service GitHub |

## 4. Services externes consommés (aucune installation)

L'outil télécharge ses données de veille. Chaque source est un service public ; aucune ne reçoit d'information sur l'inventaire autre que les noms de produits interrogés sur le NVD.

| Source | Usage | Accès |
|---|---|---|
| CISA KEV | Vulnérabilités exploitées (États-Unis) | Public |
| ENISA / EUVD | Vulnérabilités exploitées (Europe) | Public |
| NVD (NIST) | CVE, scores CVSS, produits affectés | Public ; clé facultative |
| Avis ICS de la CISA (CSAF) | Avis industriels avec versions affectées | Public (GitHub) |
| CERT-FR | Alertes et avis en français | Public |
| FIRST (EPSS) | Probabilité d'exploitation | Public |

Toutes les sorties passent par le proxy de la zone Exchange (variables `HTTPS_PROXY`, `NO_PROXY`). Les flux réseau à demander sont dans [installation.md](installation.md).

## 4 bis. Tunnel Cloudflare (fourni par l'équipe réseau)

| Composant | Rôle | Licence | À confirmer |
|---|---|---|---|
| `cloudflared` | Tunnel HTTPS qui rend le site joignable pour l'équipe | Apache-2.0 | Où il tourne (sur la VM ou ailleurs), sa version, qui le met à jour |

Le serveur web écoute en HTTP sur `127.0.0.1:8080` pour ce tunnel (joignable seulement depuis la VM) et le mot de passe du site reste exigé. Détails dans [installation.md](installation.md), section « Tunnel Cloudflare ». Ce composant n'est pas installé par `install-debian.sh`.

## 5. Ce qui n'est pas dans l'outil

- Pas de base de données : tout est dans des fichiers YAML et JSON versionnés par Git.
- Pas d'agent sur les équipements, pas de scan : l'outil ne se connecte à aucun équipement.
- Pas d'application de correctifs.
- Aucun secret dans le dépôt : le mot de passe des pages et la clé NVD facultative sont dans `/opt/sec-veille/.env`, jamais dans Git.

## 6. Mettre à jour et surveiller

- **L'outil dans sa propre veille.** La VM, Docker, Caddy et Python peuvent être décrits dans l'inventaire (`inventory/assets/`), pour que l'outil détecte ses propres vulnérabilités.
- **Mise à jour des paquets Python.** Dans un environnement vierge : `pip install PyYAML jsonschema Jinja2`, relever les versions installées avec `pip freeze`, mettre à jour `requirements.lock` et ce document, lancer `pytest`, puis publier.
- **Mise à jour des images.** `docker compose pull` puis `docker compose up -d web`, et reconstruire `builder`. Relever les nouvelles empreintes.
- **Contrôle régulier.** Scanner les deux images avec Trivy après chaque mise à jour, et à intervalles réguliers entre deux mises à jour.

## 7. Licences : résumé

Tout est sous licence libre. Aucun composant n'est soumis à une licence commerciale. Les licences de l'hôte et des images système (Debian, Alpine) sont multiples ; la liste complète se génère avec l'outil de scan d'image ci-dessus si la GRC l'exige.
