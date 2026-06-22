Clear-Host
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$WarningPreference = "SilentlyContinue"

$banner = @"
      >>                    >=>       >=>   >====>                >=>                                   >=>                     
     >>=>                   >=>  >>   >=>   >=>   >=>             >=>                                   >=>                     
    >> >=>     >=>  >=>     >=>     >=>>==> >=>    >=>   >==>     >=>   >==>       >=>       >=> >=>  >=>>==>   >==>     >===>  
   >=>  >=>    >=>  >=>  >=>>=> >=>   >=>   >=>    >=> >>   >=>   >=> >>   >=>   >=>  >=>  >=>   >=>    >=>   >>   >=>  >=>     
  >=====>>=>   >=>  >=> >>  >=> >=>   >=>   >=>    >=> >>===>>=>  >=> >>===>>=> >=>   >=> >=>    >=>    >=>   >>===>>=>   >==>  
 >=>      >=>  >=>  >=> >>  >=> >=>   >=>   >=>   >=>  >>         >=> >>         >=>  >=>  >=>   >=>    >=>   >>            >=> 
>=>        >=>   >==>=>  >=>>=> >=>    >=>  >====>      >====>   >==>  >====>        >=>    >==>>>==>    >=>   >====>   >=> >=> 
                                                                                   >=>
"@
Write-Host $banner -ForegroundColor Cyan
Write-Host "[Exchange Online - Audit et revocation des delegations de boites mail]" -ForegroundColor DarkGray
Write-Host ""

# =========================
# Preparation environnement
# =========================
Write-Host "Preparation de l'environnement PowerShell..." -ForegroundColor Yellow

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

if (-not (Get-PackageProvider -Name NuGet -ErrorAction SilentlyContinue)) {
    Write-Host "Installation du fournisseur NuGet..."
    Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force
}

if (-not (Get-Module -ListAvailable -Name ExchangeOnlineManagement)) {
    Write-Host "Installation du module ExchangeOnlineManagement..."
    Install-Module ExchangeOnlineManagement -Scope CurrentUser -Force -AllowClobber
}

Import-Module ExchangeOnlineManagement

# =========================
# Connexion
# =========================
Write-Host "Connexion a Exchange Online..." -ForegroundColor Yellow

try {
    Connect-ExchangeOnline -ShowBanner:$false -ErrorAction Stop
}
catch {
    Write-Host "Erreur : impossible de se connecter. Verifiez vos droits." -ForegroundColor Red
    Write-Host ""
    Write-Host "Appuyez sur ESPACE pour quitter"
    do { $key = [System.Console]::ReadKey($true) } until ($key.Key -eq "Spacebar")
    exit
}

# =========================
# Initialisation log
# =========================
$timestamp = Get-Date -Format "yyyy-MM-dd_HH-mm-ss"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$logDir    = Join-Path $scriptDir "..\logs"
if (-not (Test-Path $logDir)) {
    New-Item -ItemType Directory -Path $logDir | Out-Null
}
$logFile = Join-Path $logDir "AuditDelegates_$timestamp.log"

function Write-Log {
    param([string]$message)
    $line = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $message"
    Add-Content -Path $script:logFile -Value $line -Encoding UTF8 -ErrorAction SilentlyContinue
}

Write-Log "=== Nouvelle session AuditDelegates ==="
Write-Log "Compte admin : $($env:USERNAME)"

# =========================
# Fonction : recuperer toutes les delegations d'une boite
# =========================
function Get-BoiteDelegations {
    param([string]$mailbox)

    $resultats = @()

    # FullAccess
    try {
        $fullAccess = Get-MailboxPermission -Identity $mailbox -ErrorAction SilentlyContinue |
            Where-Object { $_.User -notlike "NT AUTHORITY*" -and $_.User -notlike "S-1-5*" -and $_.IsInherited -eq $false -and $_.AccessRights -contains "FullAccess" }
        foreach ($acc in $fullAccess) {
            $resultats += [PSCustomObject]@{ Type = "FullAccess"; Delegue = $acc.User }
        }
    } catch {}

    # Send As
    try {
        $sendAs = Get-RecipientPermission -Identity $mailbox -ErrorAction SilentlyContinue |
            Where-Object { $_.Trustee -notlike "NT AUTHORITY*" -and $_.Trustee -notlike "S-1-5*" }
        foreach ($acc in $sendAs) {
            $resultats += [PSCustomObject]@{ Type = "SendAs"; Delegue = $acc.Trustee }
        }
    } catch {}

    # Send on Behalf
    try {
        $sob = (Get-Mailbox -Identity $mailbox -ErrorAction SilentlyContinue).GrantSendOnBehalfTo
        foreach ($acc in $sob) {
            $nomResolu = $acc
            try {
                $resolu = Get-Recipient -Identity $acc -ErrorAction SilentlyContinue
                if ($resolu) { $nomResolu = $resolu.PrimarySmtpAddress }
            } catch {}
            $resultats += [PSCustomObject]@{ Type = "SendOnBehalf"; Delegue = $nomResolu }
        }
    } catch {}

    # Droits calendrier (compatible tenant FR ou EN)
    foreach ($nomDossier in @("Calendrier", "Calendar")) {
        try {
            $calRights = Get-MailboxFolderPermission -Identity "${mailbox}:\$nomDossier" -ErrorAction SilentlyContinue |
                Where-Object { $_.User.DisplayName -ne "Default" -and $_.User.DisplayName -ne "Anonymous" -and $_.AccessRights -notcontains "None" }
            if ($calRights) {
                foreach ($acc in $calRights) {
                    $resultats += [PSCustomObject]@{ Type = "Calendrier ($($acc.AccessRights -join ','))"; Delegue = $acc.User.DisplayName }
                }
                break
            }
        } catch {}
    }

    return $resultats
}

# =========================
# Boucle menu principal
# =========================
while ($true) {

    Write-Host ""
    Write-Host "Mode d'audit :" -ForegroundColor Yellow
    Write-Host "  [1] Toutes les delegations d'une boite"
    Write-Host "  [2] Recherche d'un delegue sur tout le tenant"
    Write-Host "  [3] Aide - comprendre les types de delegation"
    Write-Host "  [Q] Quitter"
    Write-Host ""
    $mode = Read-Host "Votre choix"

    if ($mode -eq "Q" -or $mode -eq "q") {
        break
    }

    # =========================
    # MODE 3 : Aide
    # =========================
    elseif ($mode -eq "3") {
        Write-Host ""
        Write-Host "=== Types de delegation expliques ===" -ForegroundColor Cyan
        Write-Host ""
        Write-Host "FullAccess" -ForegroundColor Yellow
        Write-Host "  Acces complet a la boite : lecture de tous les emails, dossiers,"
        Write-Host "  calendrier, contacts. Le delegue peut ouvrir la boite comme la sienne,"
        Write-Host "  mais ne peut pas envoyer de mail sous cette identite sans SendAs en plus."
        Write-Host ""
        Write-Host "SendAs" -ForegroundColor Yellow
        Write-Host "  Le delegue peut envoyer des mails qui apparaissent comme venant"
        Write-Host "  DIRECTEMENT de la boite ciblee, sans aucune mention. Le destinataire"
        Write-Host "  ne peut pas distinguer le vrai proprietaire de l'usurpateur. C'est"
        Write-Host "  le niveau d'acces le plus discret et donc le plus a risque."
        Write-Host ""
        Write-Host "SendOnBehalf" -ForegroundColor Yellow
        Write-Host "  Le delegue peut envoyer des mails au nom du proprietaire. Le"
        Write-Host "  destinataire verra 'Untel au nom de Truc' dans l'expediteur."
        Write-Host "  Moins discret que SendAs, souvent utilise pour des assistants."
        Write-Host ""
        Write-Host "Calendrier (droits)" -ForegroundColor Yellow
        Write-Host "  Acces specifique au calendrier uniquement, avec un niveau precis"
        Write-Host "  affiche entre parentheses (lecture, edition, proprietaire...)."
        Write-Host "  Moins critique mais peut reveler des habitudes ou faciliter du"
        Write-Host "  social engineering."
        Write-Host ""
        Write-Host "Ce qu'il faut verifier" -ForegroundColor Yellow
        Write-Host "  Une delegation n'est pas forcement malveillante. Le but de cet"
        Write-Host "  outil est de vous permettre de verifier que chaque acces trouve"
        Write-Host "  est attendu et legitime. Si vous ne reconnaissez pas le delegue"
        Write-Host "  ou si l'acces ne correspond a aucun besoin metier connu, cela"
        Write-Host "  merite une investigation, surtout apres une suspicion de"
        Write-Host "  compromission."
        Write-Host ""
        continue
    }

    # =========================
    # MODE 1 : delegations d'une boite
    # =========================
    elseif ($mode -eq "1") {

        $mailbox = Read-Host "Entrez l'adresse email de la boite"
        if ([string]::IsNullOrWhiteSpace($mailbox)) {
            Write-Host "Adresse non valide." -ForegroundColor Red
            continue
        }

        Write-Log "Mode : Audit boite | Cible : $mailbox"
        Write-Host "Recherche des delegations pour $mailbox" -NoNewline

        $delegations = Get-BoiteDelegations -mailbox $mailbox

        Write-Host ""

        if (-not $delegations -or $delegations.Count -eq 0) {
            Write-Host "Aucune delegation trouvee pour cette boite." -ForegroundColor Yellow
            Write-Log "Aucune delegation trouvee pour $mailbox"
            $retour = Read-Host "Retour au menu ? (OUI pour continuer, toute autre valeur pour quitter)"
            if ($retour -eq "OUI") { continue } else { break }
        }

        Write-Host "Delegations trouvees : $($delegations.Count)" -ForegroundColor Cyan
        Write-Host ""

        $i = 1
        foreach ($d in $delegations) {
            Write-Host "  [$i] Type : $($d.Type)  -  Delegue : $($d.Delegue)" -ForegroundColor White
            Write-Log "Delegation $i : Type=$($d.Type) | Delegue=$($d.Delegue)"
            $i++
        }

        Write-Host ""
        $supprimer = Read-Host "Voulez-vous revoquer un acces ? (OUI pour continuer, NON pour retourner au menu, toute autre valeur pour quitter)"
        if ($supprimer -eq "NON") { continue }
        if ($supprimer -ne "OUI") { break }

        $numero = Read-Host "Entrez le numero de la delegation a revoquer"
        $index  = 0
        if (-not [int]::TryParse($numero, [ref]$index) -or $index -lt 1 -or $index -gt $delegations.Count) {
            Write-Host "Numero invalide." -ForegroundColor Red
            continue
        }

        $cible = $delegations[$index - 1]

        Write-Host ""
        Write-Host "ATTENTION : L'acces '$($cible.Type)' de '$($cible.Delegue)' va etre revoque sur $mailbox." -ForegroundColor Red
        Write-Host ""
        $confirm = Read-Host "Confirmer la revocation ? (OUI pour confirmer, toute autre valeur pour annuler)"
        if ($confirm -ne "OUI") {
            Write-Host "Revocation annulee." -ForegroundColor Yellow
            Write-Log "Revocation annulee par l'operateur"
            continue
        }

        try {
            switch -Wildcard ($cible.Type) {
                "FullAccess" {
                    Remove-MailboxPermission -Identity $mailbox -User $cible.Delegue -AccessRights FullAccess -Confirm:$false -ErrorAction Stop
                }
                "SendAs" {
                    Remove-RecipientPermission -Identity $mailbox -Trustee $cible.Delegue -AccessRights SendAs -Confirm:$false -ErrorAction Stop
                }
                "SendOnBehalf" {
                    Set-Mailbox -Identity $mailbox -GrantSendOnBehalfTo @{Remove=$cible.Delegue} -ErrorAction Stop
                }
                "Calendrier*" {
                    $ok = $false
                    foreach ($nomDossier in @("Calendrier", "Calendar")) {
                        try {
                            Remove-MailboxFolderPermission -Identity "${mailbox}:\$nomDossier" -User $cible.Delegue -Confirm:$false -ErrorAction Stop
                            $ok = $true
                            break
                        } catch {}
                    }
                    if (-not $ok) { throw "Impossible de revoquer l'acces calendrier" }
                }
            }
            Write-Host "Acces revoque avec succes." -ForegroundColor Green
            Write-Log "Succes : acces '$($cible.Type)' de '$($cible.Delegue)' revoque sur $mailbox"
        }
        catch {
            Write-Host "Erreur lors de la revocation." -ForegroundColor Red
            Write-Host $_.Exception.Message -ForegroundColor DarkRed
            Write-Log "ERREUR revocation : $($_.Exception.Message)"
        }
    }

    # =========================
    # MODE 2 : recherche par delegue sur tout le tenant
    # =========================
    elseif ($mode -eq "2") {

        $delegueRecherche = Read-Host "Entrez l'adresse email du delegue a rechercher"
        if ([string]::IsNullOrWhiteSpace($delegueRecherche)) {
            Write-Host "Adresse non valide." -ForegroundColor Red
            continue
        }

        Write-Log "Mode : Recherche par delegue | Cible : $delegueRecherche"
        Write-Host "Recuperation de toutes les boites du tenant" -NoNewline

        try {
            $boites = Get-Mailbox -ResultSize Unlimited -ErrorAction Stop
        }
        catch {
            Write-Host ""
            Write-Host "Erreur : impossible de recuperer les boites." -ForegroundColor Red
            Write-Log "ERREUR recuperation boites : $($_.Exception.Message)"
            continue
        }

        Write-Host ""
        Write-Host "Scan en cours" -NoNewline

        $trouvees = @()

        foreach ($boite in $boites) {
            Write-Host "." -NoNewline
            $delegations = Get-BoiteDelegations -mailbox $boite.PrimarySmtpAddress
            $match = $delegations | Where-Object { $_.Delegue -like "*$delegueRecherche*" }
            foreach ($m in $match) {
                $trouvees += [PSCustomObject]@{
                    Boite   = $boite.PrimarySmtpAddress
                    Type    = $m.Type
                    Delegue = $m.Delegue
                }
            }
        }

        Write-Host ""

        if ($trouvees.Count -eq 0) {
            Write-Host "Aucune delegation trouvee pour '$delegueRecherche'." -ForegroundColor Yellow
            Write-Log "Aucune delegation trouvee pour $delegueRecherche"
            $retour = Read-Host "Retour au menu ? (OUI pour continuer, toute autre valeur pour quitter)"
            if ($retour -eq "OUI") { continue } else { break }
        }

        Write-Host "Delegations trouvees : $($trouvees.Count)" -ForegroundColor Cyan
        Write-Host ""
        $idx = 1
        foreach ($t in $trouvees) {
            Write-Host "  [$idx] Boite : $($t.Boite)  -  Type : $($t.Type)  -  Delegue : $($t.Delegue)" -ForegroundColor White
            $idx++
        }
        Write-Host ""
        Write-Log "Delegations trouvees ($($trouvees.Count)) pour $delegueRecherche"

        Write-Host "Entrez les numeros des delegations a revoquer separes par des virgules (ex: 1,3)" -ForegroundColor DarkGray
        $choix = Read-Host "ou TOUT pour toutes, NON pour retourner au menu, toute autre valeur pour quitter"

        if ($choix -eq "NON") { continue }
        if ([string]::IsNullOrWhiteSpace($choix)) { break }

        if ($choix -eq "TOUT") {
            $cibles = $trouvees
        }
        else {
            try {
                $indices = $choix -split "," | ForEach-Object { [int]$_.Trim() - 1 }
                $cibles  = $indices | ForEach-Object { $trouvees[$_] }
            }
            catch {
                Write-Host "Choix invalide." -ForegroundColor Red
                continue
            }
        }

        Write-Host ""
        Write-Host "ATTENTION : $($cibles.Count) delegation(s) vont etre revoquees." -ForegroundColor Red
        Write-Host ""
        $confirm = Read-Host "Confirmer ? (OUI pour confirmer, toute autre valeur pour annuler)"
        if ($confirm -ne "OUI") {
            Write-Host "Revocation annulee." -ForegroundColor Yellow
            Write-Log "Revocation annulee par l'operateur"
            continue
        }

        Write-Log "Revocation confirmee par l'operateur"

        $succes = 0
        $echecs = 0

        foreach ($cible in $cibles) {
            try {
                switch -Wildcard ($cible.Type) {
                    "FullAccess" {
                        Remove-MailboxPermission -Identity $cible.Boite -User $cible.Delegue -AccessRights FullAccess -Confirm:$false -ErrorAction Stop
                    }
                    "SendAs" {
                        Remove-RecipientPermission -Identity $cible.Boite -Trustee $cible.Delegue -AccessRights SendAs -Confirm:$false -ErrorAction Stop
                    }
                    "SendOnBehalf" {
                        Set-Mailbox -Identity $cible.Boite -GrantSendOnBehalfTo @{Remove=$cible.Delegue} -ErrorAction Stop
                    }
                    "Calendrier*" {
                        $ok = $false
                        foreach ($nomDossier in @("Calendrier", "Calendar")) {
                            try {
                                Remove-MailboxFolderPermission -Identity "$($cible.Boite):\$nomDossier" -User $cible.Delegue -Confirm:$false -ErrorAction Stop
                                $ok = $true
                                break
                            } catch {}
                        }
                        if (-not $ok) { throw "Impossible de revoquer l'acces calendrier" }
                    }
                }
                Write-Host "  $($cible.Boite) [$($cible.Type)] - OK" -ForegroundColor Green
                Write-Log "Succes : '$($cible.Type)' de '$($cible.Delegue)' revoque sur $($cible.Boite)"
                $succes++
            }
            catch {
                Write-Host "  $($cible.Boite) [$($cible.Type)] - ECHEC" -ForegroundColor Red
                Write-Log "ECHEC : $($cible.Boite) - $($_.Exception.Message)"
                $echecs++
            }
        }

        Write-Host ""
        Write-Host "Revocation terminee" -ForegroundColor Green
        Write-Host "  Succes : $succes" -ForegroundColor Green
        if ($echecs -gt 0) {
            Write-Host "  Echecs : $echecs" -ForegroundColor Red
        }
        Write-Log "Bilan - Succes : $succes | Echecs : $echecs"
    }

    else {
        Write-Host "Choix invalide." -ForegroundColor Red
    }
}

Write-Log "=== Fin de session ==="
Write-Host ""
Write-Host "Appuyez sur ESPACE pour quitter"

do {
    $key = [System.Console]::ReadKey($true)
} until ($key.Key -eq "Spacebar")

exit