# FUXA Check, un original OVIA

## OVIA Inc Studio Lab

OVIA est un studio et un laboratoire qui conçoit, construit et exploite la technologie pour tout le monde, dans tout domaine : des systèmes qui répondent, apprennent, créent, immergent, sécurisent et durent, le tout géré de bout en bout.

Ce dépôt contient le vérificateur SCADA/HMI FUXA, construit par OVIA à partir de la veille CVE : un vérificateur local et hors ligne pour le groupe de vulnérabilités frangoteam FUXA publié par Cisco Talos, mené par CVE-2026-42922 à CVSS 9.8. Les verdicts proviennent uniquement des faits fournis par l'opérateur, et rien de ce qui est fourni au vérificateur ne quitte la machine.

Ce vérificateur est la porte d'entrée gratuite. La couverture de parc sous licence, avec des versions mises à jour et un triage sur un parc complet, est la couche payante qui se trouve derrière.

## Histoire

Le groupe Talos contre la version FUXA 1.3.2-2809 est une défaillance d'autorisation au sommet de l'échelle de gravité : la signature est vérifiée, l'identité ne l'est jamais. Les parcs SCADA et HMI sont exactement les endroits où un vérificateur ne doit jamais sonder, récupérer ni balayer, donc l'outil a été construit en mode local uniquement dès la première ligne : des options en ligne de commande pour une instance, ou un fichier d'inventaire fourni par l'opérateur pour le parc.

# Vérificateur SCADA/HMI FUXA, le groupe CVE-2026-42922

Un vérificateur local et hors ligne pour le groupe de vulnérabilités
frangoteam FUXA publié par Cisco Talos sur la version 1.3.2-2809 :
CVE-2026-42922 (CVSS 3.1 **9.8**) avec les partenaires de groupe
CVE-2026-42949 (5.6) et CVE-2026-40063 (5.3). Python 3, bibliothèque standard
uniquement.

**Local uniquement par conception.** Les outils cyber s'exécutent sur le parc
de l'opérateur, et le vérificateur ne fait aucun appel réseau d'aucune sorte :
aucun sondage, aucune récupération, aucun balayage. Les verdicts proviennent
uniquement des faits fournis par l'opérateur : des options en ligne de
commande pour une instance, ou un fichier d'inventaire JSON/CSV fourni par
l'opérateur. Rien de ce qui est fourni au vérificateur ne quitte la machine.

## Le groupe

### CVE-2026-42922, signature vérifiée, identité jamais vérifiée (9.8)

- Avis : TALOS-2026-2419 ; faiblesse CWE-285 (autorisation incorrecte)
- Version affectée au dossier : FUXA **1.3.2-2809**
- Détail : le rappel `allowDashboard` qui garde `/nodered` vérifie la
  signature du JWT et n'inspecte jamais l'identité décodée ni le niveau de
  permission. La route `/api/heartbeat` émet des jetons invités valides pour
  les utilisateurs non authentifiés. La chaîne publiée se déroule ainsi : un
  utilisateur non authentifié prend un JWT invité depuis `/api/heartbeat`,
  présente le jeton à `/nodered`, déploie des flux Node-RED malveillants, et
  exécute des commandes arbitraires sur l'hôte HMI.
- Node-RED est une intégration FUXA facultative, désactivée sauf activation
  explicite. L'activation est le fait dont dépend le verdict.

### CVE-2026-42949, incohérence d'autorisation runscript (5.6)

- Avis : TALOS-2026-2417
- Détail : une incohérence entre autorisation et exécution dans
  `/api/runscript`, sur la même version, permet à un attaquant non
  authentifié d'exécuter un script privilégié. Le chemin runscript ne dépend
  **pas** de l'intégration Node-RED, donc désactiver Node-RED ne ferme jamais
  le groupe sur une version affectée.

### CVE-2026-40063, divulgation d'identifiants de scripts (5.3)

- Avis : TALOS-2026-2418 ; faiblesse CWE-200
- Détail : `/nodered/fuxa/scripts` laisse fuir des informations sur les
  scripts vers une requête non authentifiée spécialement construite : les
  identifiants dont la chaîne runscript a besoin.

### État du correctif, les sources sont partagées, et les rapports le disent

La fiche CVE pour CVE-2026-42922 ne liste **aucune version corrigée**. La
note du fournisseur Talos indique que la faille a été traitée dans FUXA
**v1.3.3** : l'intergiciel rejette les JWT invités et les jetons
d'actualisation et exige un utilisateur authentifié non invité ou une clé API
valide. Le vérificateur encode les deux énoncés, nomme le verdict corrigé
PATCHED-PER-TALOS, et imprime la réserve sur les sources partagées avec
chaque verdict corrigé au lieu de trancher une question que les sources
laissent ouverte.

État au 27 novembre 2026 : aucune inscription au catalogue CISA Known
Exploited Vulnerabilities, aucune exploitation dans la nature signalée dans
les sources consultées, EPSS de 0.55% pour CVE-2026-42922. Les rapports du
vérificateur ne prétendent jamais le contraire.

## Utilisation

Mode instance unique, faits tirés des options :

```bash
python3 fuxa_check.py --version 1.3.2-2809 --nodered true --guest-tokens true --exposure internet --name plant-a-hmi-01
python3 fuxa_check.py --version 1.3.3 --nodered true
```

Options : `--version` (version FUXA, suffixe de version inclus quand il est
connu), `--nodered` (`true` / `false` / `unknown`), `--guest-tokens` (`true`
/ `false` / `unknown`, selon que l'émission de jetons invités
`/api/heartbeat` est activée ou a été observée), `--exposure` (`internet` /
`lan-only` / `localhost` / `unknown`, contexte de gravité uniquement, jamais
une barrière), `--name` (étiquette de l'instance), `--json` (sortie lisible
par machine).

Mode inventaire, un fichier JSON ou CSV fourni par l'opérateur :

```bash
python3 fuxa_check.py --inventory samples/exposed-inventory.json
python3 fuxa_check.py --inventory samples/exposed-inventory.csv
python3 fuxa_check.py --inventory samples/patched-disabled-inventory.json
```

La forme JSON est une liste d'objets d'instance, ou un objet avec une liste
`instances`. La forme CSV prend une ligne d'en-tête. Clés reconnues : `name`,
`fuxa_version` (alias `version`), `nodered_enabled` (alias `nodered`),
`guest_token_issuance` (alias `guest_tokens`), `network_exposure` (alias
`exposure`). Les valeurs à trois états acceptent les booléens et les formes
habituelles (`true/yes/enabled`, `false/no/disabled`, `unknown`) ; tout ce
qui n'est pas reconnu compte comme inconnu, jamais comme faux.

Codes de sortie : `1` quand une instance vérifiée renvoie EXPOSED, `0` quand
aucune ne le fait, `2` en cas d'erreur d'utilisation ou d'entrée.

Exemple de sortie, mode instance unique sur une instance exposée :

```text
Instance: plant-a-hmi-01
CVE: CVE-2026-42922 (FUXA Node-RED authorization bypass)
VERDICT: EXPOSED
Chain: Chain step confirmed on supplied facts: /api/heartbeat guest
token issuance is enabled or observed, so the unauthenticated entry
point of the published chain is open -- an unauthenticated user can
mint a guest JWT and present the token to /nodered.
```

## Verdicts

Classes de versions encodées dans le vérificateur :

- **Affectée** : exactement `1.3.2-2809`, la version au dossier. Les sources
  n'énoncent aucune plage affectée, donc aucune plage n'est devinée : les
  versions antérieures, les autres versions 1.3.2, et un `1.3.2` nu sans
  suffixe de version se classent tous comme inconnus.
- **Corrigée selon Talos** : version de base à `1.3.3` ou au-delà.
- **Inconnue** : tout le reste, y compris les chaînes non analysables.

| Classe de version | Node-RED activé | Verdict |
|---|---|---|
| 1.3.2-2809 (affectée) | true | EXPOSED |
| 1.3.2-2809 (affectée) | false | NOT EXPOSED VIA THIS PATH, plus une ligne CLUSTER RISK pour CVE-2026-42949 |
| 1.3.2-2809 (affectée) | unknown | UNKNOWN-NEEDS-MANUAL-CHECK |
| 1.3.3 ou ultérieure | quelconque | PATCHED-PER-TALOS, avec la réserve sur les sources partagées |
| Toute autre version, ou non analysable | quelconque | UNKNOWN-NEEDS-MANUAL-CHECK |

L'émission de jetons invités ne conditionne jamais le verdict EXPOSED : la
faille du rappel limité à la signature tient d'elle-même. Une valeur `true`
confirme la chaîne non authentifiée publiée de bout en bout et relève le
libellé d'urgence ; une valeur `false` resserre le point d'entrée et la
sortie le dit ; une valeur `unknown` laisse l'étape de la chaîne marquée non
vérifiée. L'exposition réseau ne change de même jamais un verdict : un HMI
tourné vers Internet ne fait que relever l'urgence.

Correction jointe à chaque verdict :

- **EXPOSED** : passer à 1.3.3 ou une version ultérieure selon la note du
  fournisseur Talos ; d'ici là, désactiver l'intégration Node-RED ou
  restreindre la joignabilité de `/nodered` et `/api/heartbeat` aux réseaux
  d'opérateurs de confiance ; exiger des utilisateurs authentifiés non
  invités ou des clés API valides ; passer en revue chaque flux Node-RED
  déployé à la recherche de flux inconnus et retirer tout flux dont personne
  ne peut rendre compte.
- **NOT EXPOSED VIA THIS PATH** : Node-RED désactivé ferme le chemin 42922 ;
  garder l'intégration désactivée sauf si les opérations l'exigent,
  restreindre la joignabilité de `/api/runscript` (CVE-2026-42949 n'a pas
  besoin de Node-RED), et mettre à niveau au cycle normal.
- **PATCHED-PER-TALOS** : aucune action pour le groupe selon la note Talos ;
  garder l'avis au dossier à côté de la fiche CVE, et confirmer le
  comportement de l'intergiciel corrigé (jetons invités et d'actualisation
  rejetés) là où l'accès le permet.
- **UNKNOWN-NEEDS-MANUAL-CHECK** : confirmer à la main la version exacte, y
  compris le suffixe de version, l'activation de Node-RED et l'émission de
  jetons invités, puis relancer ; restreindre la joignabilité de `/nodered`,
  `/api/heartbeat` et `/api/runscript` par précaution jusqu'à ce que les
  faits se fixent.

## Limites

- **Faits fournis uniquement.** Le vérificateur ne sonde jamais une instance
  FUXA en cours d'exécution. Un verdict vaut exactement ce que valent les
  faits de version, d'activation et d'émission fournis ; un fait erroné
  produit un verdict erroné, sans aucun moyen pour le vérificateur de
  repérer l'erreur.
- **Sources de correctif partagées.** Le verdict corrigé repose sur la seule
  note du fournisseur Talos ; la fiche CVE ne liste aucune version corrigée.
  Les opérateurs qui ont besoin d'un énoncé de correctif confirmé par le
  fournisseur devraient porter la question directement à frangoteam.
- **Une seule version au dossier.** Seule 1.3.2-2809 est encodée comme
  affectée, parce que les avis nomment cette version et n'énoncent aucune
  plage. Les déploiements sur d'autres versions renvoient
  UNKNOWN-NEEDS-MANUAL-CHECK plutôt qu'un verdict deviné.
- **La couverture du groupe est liée à la version.** Les lignes des
  partenaires du groupe s'impriment pour la version affectée. Un verdict
  corrigé selon Talos ne couvre le groupe que dans la mesure où la note de
  correctif Talos couvre la faille /nodered ; les partenaires runscript et
  divulgation ne portent aucun énoncé de correctif distinct dans les sources
  consultées.
- **Aucune affirmation d'exploitation.** Aucune inscription au CISA KEV et
  aucun signalement dans la nature ne figurent au dossier au 27 novembre
  2026, et aucune sortie du vérificateur ne suggère le contraire.

## Tests

Les tests unitaires hors ligne couvrent la matrice complète des verdicts
(exposé avec chaîne invitée confirmée, resserrée et non vérifiée ; Node-RED
désactivé avec la ligne de risque de groupe ; Node-RED inconnu ; plancher
corrigé et versions ultérieures ; versions inconnues), l'analyse des
versions, y compris le suffixe de version `1.3.2-2809`, la normalisation des
trois états et de l'exposition, le mode inventaire en JSON et en CSV contre
les deux fichiers d'exemple, les codes de sortie de l'interface en ligne de
commande, et un test de garde confirmant qu'aucun module réseau ou de
sous-processus n'apparaît dans le code source du vérificateur :

```bash
python3 -m unittest test_fuxa_check -v
```

## Sources

- Cisco Talos, TALOS-2026-2419 (CVE-2026-42922) : https://www.talosintelligence.com/vulnerability_reports/TALOS-2026-2419
- Cisco Talos, TALOS-2026-2417 (CVE-2026-42949) : https://www.talosintelligence.com/vulnerability_reports/TALOS-2026-2417
- Cisco Talos, TALOS-2026-2418 (CVE-2026-40063) : https://www.talosintelligence.com/vulnerability_reports/TALOS-2026-2418
- Rapid7, CVE-2026-42922 : https://www.rapid7.com/db/vulnerabilities/cve-2026-42922/
- Rapid7, CVE-2026-42949 : https://www.rapid7.com/db/vulnerabilities/cve-2026-42949/
- Rapid7, CVE-2026-40063 : https://www.rapid7.com/db/vulnerabilities/cve-2026-40063/
- NVD, CVE-2026-42922 : https://nvd.nist.gov/vuln/detail/CVE-2026-42922
- NVD, CVE-2026-42949 : https://nvd.nist.gov/vuln/detail/CVE-2026-42949
- NVD, CVE-2026-40063 : https://nvd.nist.gov/vuln/detail/CVE-2026-40063

Des questions ?

Licence : gratuit à exécuter et à lire. Toute personne peut télécharger, exécuter et lire cet outil, y compris au sein d'une entreprise, sans frais. La redistribution, la revente, l'hébergement en tant que service et l'intégration dans un produit payant requièrent une licence écrite d'OVIA. La couverture de parc sous licence, les versions mises à jour et le triage sur l'ensemble d'un parc sont payants. Copyright OVIA. Tous les autres droits réservés.
