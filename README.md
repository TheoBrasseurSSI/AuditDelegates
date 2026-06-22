Auteur : Théo Brasseur | https://github.com/TheoBrasseurSSI | https://linkedin.com/in/tbrasseur
---
Outil PowerShell d'audit et de révocation des délégations de boîtes mail Microsoft 365. Il permet à un administrateur de vérifier qui a accès à une boîte donnée (FullAccess, SendAs, SendOnBehalf, droits calendrier), ou de rechercher sur tout le tenant où un délégué précis dispose d'un accès — utile pour détecter une persistance laissée par un attaquant après compromission.
---
⚠ La révocation d'un accès est immédiate et irréversible sans reconfiguration manuelle.
---
Prérequis
* Compte Microsoft 365 avec au moins l'un des rôles suivants :
* Global Administrator
* ou Exchange Administrator
* ⚠ Ne pas exécuter dans PowerShell ISE
---
Périmètre de l'audit
* **Mode 1** : toutes les délégations d'une boîte précise, saisie manuellement
* **Mode 2** : recherche d'un délégué précis sur tout le tenant
* **Mode 3** : aide intégrée expliquant chaque type de délégation
* Les types de délégation vérifiés :
* FullAccess
* SendAs
* SendOnBehalf
* Droits calendrier (compatible tenant en français ou en anglais)
---
Authentification
* Le script se connecte via Exchange Online (Connect-ExchangeOnline), avec la fenêtre de connexion Microsoft standard.
* ✅ Permet de choisir librement le compte à chaque exécution, quel que soit le tenant ciblé.
* ⚠ Le compte utilisé doit avoir les droits suffisants pour lire et modifier les permissions de boîtes sur le tenant ciblé.
---
Saisie utilisateur
Lors de l'exécution, le script demande :
* Le mode d'audit (1, 2, 3 ou Q pour quitter)
* En mode 1 : l'adresse email de la boîte à auditer
* En mode 2 : l'adresse email du délégué à rechercher sur le tenant
* Pour toute révocation : confirmation explicite avant suppression
---
Lancement
* Créez un raccourci de Launcher.bat → clic-droit → Créer un raccourci.
* Le fichier .bat :
* applique une ExecutionPolicy Bypass (temporaire, pour la session uniquement)
* exécute ensuite le script AuditDelegates.ps1
* ⚠ Le fichier Launcher.bat et le fichier AuditDelegates.ps1 doivent rester dans le même dossier.
* Un fichier .ico est fourni pour l'icône de votre raccourci.
---
Exécution manuelle
Le script peut aussi être lancé directement depuis PowerShell :
powershell.exe -ep Bypass -File .\AuditDelegates.ps1
Le bypass est temporaire et n'applique aucune modification permanente sur le poste.
---
Logs
* Un fichier de log est automatiquement généré à chaque exécution.
* Le dossier logs\ est créé automatiquement au premier lancement, aucune action manuelle nécessaire.
* Les logs sont stockés dans le dossier logs\ à la racine du projet.
* Chaque fichier est nommé avec le timestamp de la session : AuditDelegates_2026-06-16_08-40.log
* Le log contient : compte admin utilisé, boîte ou délégué audité, délégations trouvées, résultat de chaque révocation (succès/échec).
* ⚠ Le dossier logs\ est exclu du dépôt Git (.gitignore) — vos logs restent locaux.