# Relever les versions et les composants

L'outil compare ce que l'inventaire déclare aux vulnérabilités publiées. Sans versions dans l'inventaire, il ne sait que dire « produit à vérifier ». Ce document explique comment les relever sans rien casser : côté IT de Paris par un script en lecture seule, côté OT de Normandy-4 sans aucun scan actif en production.

Règle commune : **l'outil ne se connecte à aucun équipement.** Un humain relève, puis saisit le résultat dans `inventory/assets/*.yml` ([editer-inventaire.md](editer-inventaire.md)). Chaque composant garde la trace de sa provenance :

| `source` | `confidence` habituelle | Origine |
|---|---|---|
| `script` | `confirmed` | script de relevé exécuté sur la machine |
| `manual` | `confirmed` | lu à la main sur la machine (console, interface web du pare-feu) |
| `docs` | `declared` ou `assumed` | documentation, intégrateur, plaque signalétique |
| `passive` | `declared` ou `confirmed` | écoute passive du trafic |
| `active-window` | `confirmed` | interrogation en lecture seule pendant une fenêtre de maintenance |

## Ce que nous allons faire

Relever un serveur Windows et un serveur Linux de Paris-1, puis choisir comment relever les automates de Normandy-4.

## Côté IT, Paris-1 : par script, via la console Guacamole

Les serveurs de Paris-1 s'administrent depuis le bastion Guacamole (RDP pour Windows, SSH pour Linux). Deux scripts en lecture seule sont dans `deploy/releve/`. Ils n'écrivent rien sur le système (le seul fichier à poser est le script lui-même) et n'envoient rien sur le réseau : ils affichent du YAML dans la console.

### Windows : `releve-windows.ps1`

Il relève l'OS (édition, version, build), les logiciels installés (lecture du registre, sans passer par `Win32_Product` qui peut déclencher des réparations) et la liste des correctifs installés.

1. Dans Guacamole, ouvrir la session RDP du serveur, puis ouvrir PowerShell.
2. Déposer `releve-windows.ps1` sur le serveur (lecteur partagé de la session RDP, ou copier-coller du contenu dans un fichier temporaire). Le supprimer à la fin.
3. Lancer :

```
powershell -NoProfile -ExecutionPolicy Bypass -File .\releve-windows.ps1
```

   Par défaut seuls les logiciels d'une liste de produits industriels et de sécurité courants sont repris. Pour tout lister : `-Tout`.
4. Sélectionner le texte affiché dans la console (Guacamole le copie dans le presse-papiers local) et le coller dans le fichier de l'inventaire, sous le `components:` de l'équipement.

Exemple de sortie (valeurs d'un poste de test, pas du lab) :

```yaml
components:
  - { id: os, type: os, vendor: microsoft, product: windows_11, version: "26H2", source: script, confidence: confirmed, observed: 2026-12-17, note: "Microsoft Windows 11 Professionnel, build 10.0.26300.10248" }
  - { id: google-chrome, type: application, vendor: null, product: google-chrome, version: "158.0.8127.108", source: script, confidence: confirmed, observed: 2026-12-17, note: "editeur declare : Google LLC ; nom exact : Google Chrome" }
```

### Linux : `releve-linux.sh`

Il relève l'OS (`/etc/os-release`), le noyau et les paquets installés (`dpkg` ou `rpm`).

1. Dans Guacamole, ouvrir la session SSH.
2. Sans créer de fichier, coller le script dans un `bash -s` (le `--` sépare les motifs de paquets) :

```
bash -s -- nginx tomcat <<'FIN'
... coller ici le contenu de releve-linux.sh ...
FIN
```

   ou déposer le fichier et lancer `bash releve-linux.sh nginx tomcat`. Sans motif, une liste de paquets courants est reprise (`openssl`, `openssh-server`, `nginx`, `elasticsearch`, `guacamole`...). `--tout` liste tous les paquets.
3. Copier la sortie dans l'inventaire.

### Ce qu'il reste à faire à la main

Les scripts laissent `vendor: null` pour les logiciels : un nom de logiciel n'est pas un identifiant d'éditeur fiable. Pour chaque logiciel utile, compléter `vendor` et `product` avec le vocabulaire du dictionnaire CPE du NVD (https://nvd.nist.gov/products/cpe/search). Tant qu'un composant n'a ni `vendor` ni `product`, il est un angle mort. Supprimer les lignes sans intérêt : on décrit ce qui sert au rapprochement, pas tout le système.

### Équipements réseau et sécurité (pare-feu, SIEM, proxy)

Pas de script : lire la version dans l'interface d'administration (par exemple la console web du pare-feu) et la saisir avec `source: manual`, `confidence: confirmed`, `observed` à la date du jour. Pour les pare-feu de Paris-1, le firmware est actuellement `vendor: null` : c'est le premier relevé à faire, car ces équipements de bordure sont des cibles fréquentes.

## Côté OT, Normandy-4 : pas de scan actif en production

Un automate ou un équipement de sécurité peut mal réagir à un balayage de ports ou à des requêtes inattendues : arrêt, redémarrage, perte de communication. Sur un site de production d'hydrogène, c'est un risque de sécurité des personnes et du process. **On ne lance donc aucun scan sur le réseau de Normandy-4 pendant que la production tourne.** Quatre méthodes, de la moins intrusive à la plus intrusive. Les trois premières se font en production ; la dernière demande une fenêtre.

### 1. Documentaire (`source: docs`)

Dossier de l'intégrateur, schémas, bons de livraison, plaques signalétiques, contrats de maintenance. On y trouve la marque, le modèle, parfois la version du firmware au moment de la mise en service. Saisir `confidence: declared`. C'est la version « à l'installation » : elle peut avoir changé depuis, d'où `declared` et non `confirmed`.

### 2. Poste d'ingénierie `ENG-N4-WKS01` (`source: manual`)

C'est le poste qui programme les automates : c'est la source privilégiée des versions de firmware. Deux usages à bien séparer :

- **Lire un projet hors ligne** (la configuration matérielle enregistrée) : sans risque, ne touche pas les automates. À saisir comme `declared`.
- **Se connecter en ligne aux automates** pour lire leur identification : cela interroge l'automate. À faire seulement en fenêtre de maintenance (méthode 4).

On relève aussi sur ce poste lui-même : l'OS, l'outil d'ingénierie et sa version (composants `os` et `eng-tool` de `eng-n4-wks01`). Le script Windows ci-dessus peut s'y exécuter, via un accès contrôlé.

### 3. Écoute passive (`source: passive`)

On reçoit une copie du trafic du réseau (port miroir sur un switch ou prise réseau passive, par exemple côté `SW-N4-05`) et on lit ce que les équipements annoncent d'eux-mêmes : adresses, constructeur, parfois modèle et version, selon les protocoles. On n'émet aucun paquet. Deux précautions :

- configurer un port miroir est une modification de l'équipement réseau : à demander à l'équipe réseau, comme tout changement ;
- tout le trafic copié est sensible : le stockage de la capture est protégé et limité dans le temps.

Limite : ce qui n'est pas dit sur le réseau n'est pas vu. Beaucoup de versions de firmware ne circulent pas spontanément.

### 4. Interrogation en lecture seule, en fenêtre de maintenance (`source: active-window`)

Quand les trois méthodes ne suffisent pas, on interroge les équipements, mais **uniquement dans une fenêtre de maintenance planifiée avec arrêt de la production**. Dans le cadre du TP, la fenêtre et l'arrêt sont simulés : on suit le protocole comme en réel et on écrit dans le journal que la production est simulée.

**Avant la fenêtre**

1. **Autorisation écrite** du responsable d'exploitation du site et du responsable sécurité : périmètre (liste d'équipements), horaires, personnes présentes.
2. **Sauvegarde** des programmes et des configurations de chaque automate concerné, vérifiée (on sait la relire).
3. **Retour arrière** décrit : comment remettre chaque équipement dans son état de départ, qui décide d'arrêter, qui rétablit.
4. Outil et requêtes choisis et **testés sur un équipement hors production** ou de rechange.

**Pendant la fenêtre**

5. La production est arrêtée selon la procédure du site.
6. **Ordre** : d'abord les équipements du process (les automates de chaque unité), un par un. L'**automate de sécurité** (`pss-n4-su01`) et son poste (`saf-n4-su01`) passent **en dernier**, avec le responsable safety présent, ou sont **exclus** de la fenêtre et relevés par la documentation. Au moindre doute, on l'exclut.
7. **Requêtes d'identité seulement** : demander à l'équipement qui il est (fabricant, modèle, version). Selon le protocole, ce sont des requêtes d'identification en lecture, par exemple « Read Device Identification » en Modbus, « List Identity » en EtherNet/IP, la lecture d'identification du module côté Siemens S7, `GetEndpoints` en OPC UA. **Jamais** d'écriture, de changement de mode (marche, arrêt), de téléchargement de programme, ni de balayage de ports ou de plages d'adresses.
8. **Débit limité** : une requête à la fois, une pause entre deux équipements, aucun traitement en parallèle.
9. **Arrêt immédiat** au moindre comportement inattendu (défaut, changement d'état, perte de communication) : on applique le retour arrière.
10. **Journal de la fenêtre**, tenu en direct : heure, équipement, outil, requête envoyée, réponse, personne présente. Il est conservé avec le rapport.

**Après la fenêtre**

11. Remise en service selon la procédure du site, vérification que chaque équipement est dans l'état d'avant.
12. Saisie dans l'inventaire (`source: active-window`, `confidence: confirmed`, `observed` à la date de la fenêtre).
13. Relecture du journal et signature par le responsable d'exploitation.

### Saisir le résultat

Après le relevé d'un automate de l'unité EMU, par exemple (valeurs d'exemple) :

```yaml
- id: plc-n4-emu01
  ...
  components:
    - { id: firmware, type: firmware, vendor: siemens, product: simatic_s7-1500, version: "V2.9", source: active-window, confidence: confirmed, observed: 2026-12-18, note: "Fenêtre du 18/12, journal joint au rapport" }
```

Garder la `note` courte et renvoyer au journal pour le détail.

## Fréquence

`observed` de plus de 90 jours : l'outil signale « relevé ancien » dans les angles morts. En IT, rejouer le script à chaque cycle de patch. En OT, les versions changent peu : les rejouer à chaque arrêt de maintenance prévu (l'écoute passive peut se faire en continu).
