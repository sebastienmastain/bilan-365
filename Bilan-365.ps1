<#PSScriptInfo
.VERSION 1.4.7
.GUID 25ee63a4-b719-4f3c-a76b-7151bb4487ff
.AUTHOR Sébastien Mastain
.COMPANYNAME Pactio
.COPYRIGHT (c) 2026 Sebastien Mastain - Tous droits reserves (Pactio). Gratuit, usage libre y compris chez vos clients. Revente et redistribution interdites.
.TAGS Microsoft365 M365 Intune Entra Audit Security Bilan French Sysadmin MSP
.LICENSEURI https://github.com/sebastienmastain/bilan-365/blob/main/LICENCE.txt
.PROJECTURI https://github.com/sebastienmastain/bilan-365
.RELEASENOTES 1.4.7 - après la connexion, le bilan demande « C'est bien le bon tenant ? » avec le nom de l'organisation lue (Oui / Non) ; Non = déconnexion et arrêt, aucun contrôle ni rapport (un prestataire qui lancerait le bilan sur le mauvais client le voit avant le rapport). 1.4.6 - connexion Microsoft annulée ou trop longue : message clair (« Relancez et, si Microsoft le propose, répondez “Non, cette application uniquement” ») au lieu d'une fenêtre qui se ferme ; si elle s'est fermée pendant la connexion, le lancement suivant le dit. Phrase affichée au-dessus du bouton. 1.4.5 - « Double authentification » et « Mot de passe oublié » : le rapport Microsoft des méthodes enregistrées n'est recalculé qu'environ une fois par jour ; les comptes actifs créés depuis n'y figurent pas et la 1.4.4 les oubliait sans le dire (nombre d'utilisateurs trop bas, et « OK » possible alors que ces comptes n'ont rien enregistré). La date du rapport Microsoft est maintenant affichée, les comptes actifs absents du rapport sont comptés, nommés et notés « non vérifiés », et le contrôle ne peut plus être « OK » tant qu'il en reste.
1.4.4 - correction « Protection des connexions » : avec 2 règles d'accès conditionnel ou plus, la 1.4.3 mélangeait les règles et pouvait annoncer à tort « double authentification imposée à tous » ; une règle en mode rapport ou réservée aux administrateurs ne compte plus pour tous, les exclusions sont nommées ; une règle « tous les utilisateurs » restreinte (lieux, plateformes, types de clients, niveau de risque, applications, invités, groupe ou rôle exclu) donne « à améliorer » avec ses réserves. Même correction de fond pour la lecture des propriétaires de groupes et des mots de passe LAPS.
1.4.3 - « Protection des connexions » : une règle d'accès conditionnel ne compte que si elle IMPOSE la double authentification (contrôle MFA ou force d'authentification) ; cible et comptes exclus affichés ; règles en mode rapport seul signalées (idée de misterPentakill sur r/Sysadmin_Fr).
1.4.2 - mention de droits en bas du rapport ; numéro de version du pied corrigé.
1.4.1 - sécurité : le module Microsoft n'est plus installé sans accord (question O/N).
1.4.0 - deux contrôles en plus (idées de Ludo1377) : groupes Microsoft 365, équipes Teams et groupes de sécurité cloud sans propriétaire actif ; comptes actifs sous licence sans connexion depuis 30 jours. 1.3.5 - SMTP AUTH : l'appareil annoncé par le client SMTP (souvent le modèle du copieur, ex. « RICOH IM C3000 ») est affiché à côté du compte et sert à repérer les copieurs (idée de Ludo1377). 1.3.4 - changement interne sans effet pour l'utilisateur (enchaînement avec d'autres outils Pactio sans se reconnecter). 1.3.3 - mention de copyright et licence ajoutées. 1.3.2 - licences d'essai reconnues (abonnements lus dans directory/subscriptions, même méthode que le Pack M365) : « Licences payées non attribuées » devient « Licences non attribuées », une licence libre d'essai est signalée « essai, gratuit jusqu'au JJ/MM/AAAA » et ne met pas le contrôle en orange ; « Licences sur comptes désactivés » et « Comptes inactifs » ne disent plus « payée » pour une licence d'essai. 1.3.1 - SMTP AUTH : licence Entra ID P1/P2 vérifiée avant de lire le journal des connexions, période réellement analysée affichée (7 jours sans P1 : jamais de conclusion « on peut couper »), comptes de copieur / scanner / application repérés avec leur adresse IP (retour de Ludo1377). Correction : nombre de PC, de règles de conformité, d'anneaux de mise à jour et d'accès conditionnel faux (et contrôle « PC qui ne donnent plus de nouvelles » en erreur) dès que le tenant en avait plusieurs. 1.3.0 - licences sur comptes désactivés, réinitialisation du mot de passe en libre-service (SSPR), rôles admin permanents ou éligibles (PIM), usage de SMTP AUTH sur 30 jours, « non vérifiable » qui distingue licence et droit manquants (idées de Ludo1377 sur r/Sysadmin_Fr). 1.2.0 - licences en dépassement ou abonnements en alerte, stockage SharePoint + OneDrive utilisé (idées de ppx32). 1.1.0 - première version publique.
#>

<#
.SYNOPSIS
    Pactio · Bilan 365 (gratuit) : bilan de sécurité d'un tenant Microsoft 365, en lecture seule.

.DESCRIPTION
    Analyse un tenant Microsoft 365 et produit un rapport HTML clair (vert / orange / rouge).
    Lecture seule : rien n'est modifié dans le tenant.
        .\Bilan-365.ps1
        .\Bilan-365.ps1 -Compte admin@entreprise.fr

    Vérifie : administrateurs généraux, rôles admin permanents ou éligibles (PIM), double
    authentification (admins compris), réinitialisation du mot de passe en libre-service, paramètres
    de sécurité par défaut ou accès conditionnel, comptes inactifs, invités, groupes sans propriétaire,
    usage de SMTP AUTH,
    inscription automatique dans Intune, utilisateurs administrateurs de leur PC, LAPS, chiffrement
    BitLocker, conformité et synchronisation des PC, règle de conformité, mises à jour Windows
    pilotées, licences libres, licences sur comptes désactivés, comptes sous licence inactifs depuis
    30 jours, licences en dépassement ou
    abonnements en alerte, stockage SharePoint + OneDrive utilisé.

.PARAMETER Compte
    Compte administrateur du tenant (ex. admin@entreprise.fr). Sans ce paramètre, une fenêtre le demande.

.NOTES
    Pactio · Bilan 365 — v1.4.7 (gratuit)
    Prérequis : Windows 10 / 11, PowerShell 5.1. Le module Microsoft.Graph.Authentication est
                proposé à l'installation pour l'utilisateur s'il manque (question O/N, rien sans accord).
    Droits    : un compte administrateur du tenant ; Microsoft demande d'accepter des droits de
                LECTURE uniquement (Directory, AuditLog, Policy, Intune en lecture, LAPS en lecture
                de base, rapports d'usage, rôles en lecture).
    Licence   : gratuit, usage libre y compris chez vos clients. Revente et redistribution interdites.
    Copyright : (c) 2026 Sebastien Mastain - Tous droits reserves. Diffuse sous la marque Pactio.
#>
# ==============================================================================
# (c) 2026 Sebastien Mastain - Tous droits reserves. Diffuse sous la marque Pactio.
# Licence : outil gratuit, usage libre y compris chez vos clients.
# Interdit : revendre ou redistribuer ce script ailleurs que depuis ses pages officielles.
# Contact : contact@serenit38.fr
# ==============================================================================
[CmdletBinding()]
param([string]$Compte)

$ErrorActionPreference = "Stop"
# Mode chef d'orchestre (État des lieux 365) : connexion, question et ouverture du rapport faites par l'orchestre
$Orchestre = ($env:PACTIO_ORCHESTRE -eq '1')
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
$Police = New-Object System.Drawing.Font("Segoe UI", 10)

# ================= Compte administrateur =================
if ($Orchestre -and -not $Compte) { $Compte = (Get-MgContext).Account }
if (-not $Compte) {
    $Fd = New-Object System.Windows.Forms.Form
    $Fd.Text = "Pactio - Bilan 365 (lecture seule)"; $Fd.Size = New-Object System.Drawing.Size(540, 290); $Fd.StartPosition = "CenterScreen"
    $Fd.Font = $Police; $Fd.FormBorderStyle = "FixedDialog"; $Fd.MaximizeBox = $false; $Fd.TopMost = $true; $Fd.BackColor = [System.Drawing.Color]::White
    $L1 = New-Object System.Windows.Forms.Label; $L1.Text = "Compte administrateur Microsoft 365 (ex : admin@entreprise.fr)"; $L1.Location = "20,20"; $L1.AutoSize = $true
    $T1 = New-Object System.Windows.Forms.TextBox; $T1.Location = "20,50"; $T1.Width = 480
    $L2 = New-Object System.Windows.Forms.Label; $L2.Text = "Lecture seule : ce bilan ne modifie rien dans votre tenant."; $L2.Location = "20,85"; $L2.AutoSize = $true; $L2.ForeColor = [System.Drawing.Color]::DarkGreen
    $L3 = New-Object System.Windows.Forms.Label; $L3.Text = "Microsoft vous demandera d'accepter des droits de lecture."; $L3.Location = "20,108"; $L3.AutoSize = $true; $L3.ForeColor = [System.Drawing.Color]::DimGray
    $B1 = New-Object System.Windows.Forms.Button; $B1.Text = "Lancer le bilan"; $B1.Location = "270,195"; $B1.Size = "140,32"; $B1.DialogResult = "OK"
    $B2 = New-Object System.Windows.Forms.Button; $B2.Text = "Annuler"; $B2.Location = "420,195"; $B2.Size = "80,32"; $B2.DialogResult = "Cancel"
    # 1.4.6 : la phrase à répondre si Microsoft propose de connecter toutes les applications de l'appareil (connexion Windows, WAM)
    $L4 = New-Object System.Windows.Forms.Label; $L4.Text = "Si Microsoft propose de vous connecter à toutes les applications de cet appareil, répondez « Non, cette application uniquement »."; $L4.Location = "20,135"; $L4.AutoSize = $true; $L4.MaximumSize = New-Object System.Drawing.Size(490, 0); $L4.ForeColor = [System.Drawing.Color]::FromArgb(0, 90, 160)
    $Fd.Controls.AddRange(@($L1, $T1, $L2, $L3, $L4, $B1, $B2)); $Fd.AcceptButton = $B1; $Fd.CancelButton = $B2
    if ($Fd.ShowDialog() -ne "OK" -or -not $T1.Text.Trim()) { Write-Host "Annulé." -ForegroundColor Red; return }
    $Compte = $T1.Text.Trim()
}
if ($Compte -notmatch "^[^@\s]+@[^@\s]+\.[^@\s]+$") { Write-Host "Adresse invalide : $Compte" -ForegroundColor Red; return }
$Domaine = ($Compte -split "@")[-1]

# ================= Connexion (lecture seule) =================
if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    # Jamais d'installation sans accord (sécurité, 1.4.1) : on demande, sinon on s'arrête avec la commande à taper
    $rep = Read-Host 'Le module gratuit Microsoft.Graph.Authentication est absent. L''installer pour votre compte (PowerShell Gallery) ? (O/N)'
    if ($rep -notmatch '^[oOyY]') { Write-Host 'Arrêt : module requis. Pour l''installer vous-même : Install-Module Microsoft.Graph.Authentication -Scope CurrentUser' -ForegroundColor Yellow; return }
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Force -AllowClobber
}
Import-Module Microsoft.Graph.Authentication
$Droits = @("Directory.Read.All", "AuditLog.Read.All", "Policy.Read.All", "Policy.Read.DeviceConfiguration",
            "DeviceManagementManagedDevices.Read.All", "DeviceManagementConfiguration.Read.All", "DeviceLocalCredential.ReadBasic.All",
            "Reports.Read.All", "RoleManagement.Read.Directory")
if (-not $Orchestre) {
Write-Host "Connexion : choisissez le compte $Compte (la fenêtre Microsoft peut être cachée : Alt+Tab)." -ForegroundColor Cyan
# 1.4.6 : connexion annulée, trop longue, ou fenêtre fermée pendant la connexion → message clair, jamais une fenêtre qui disparaît
# sans rien dire. Une trace est posée avant la connexion et retirée après : encore là au lancement suivant = la fenêtre s'est
# fermée pendant la connexion (plantage de la connexion Windows, WAM), et on le dit.
$TraceCnx = Join-Path $env:TEMP 'Pactio_connexion_Bilan-365.txt'
$PhraseCnx = "La connexion à Microsoft a été annulée ou a pris trop de temps. Relancez et, si Microsoft le propose, répondez « Non, cette application uniquement »."
if (Test-Path -LiteralPath $TraceCnx) {
    Write-Host "Le lancement précédent s'est arrêté pendant la connexion à Microsoft (la fenêtre s'est fermée)." -ForegroundColor Yellow
    Write-Host $PhraseCnx -ForegroundColor Yellow
    Remove-Item -LiteralPath $TraceCnx -Force -ErrorAction SilentlyContinue
}
Write-Host "Si Microsoft propose de vous connecter à toutes les applications de cet appareil, répondez « Non, cette application uniquement »." -ForegroundColor Cyan
try { Set-Content -LiteralPath $TraceCnx -Value (Get-Date -Format 'dd/MM/yyyy HH:mm:ss') -ErrorAction Stop } catch { }
try { Connect-MgGraph -TenantId $Domaine -Scopes $Droits -NoWelcome -ErrorAction Stop }
catch {
    Remove-Item -LiteralPath $TraceCnx -Force -ErrorAction SilentlyContinue
    Write-Host $PhraseCnx -ForegroundColor Red
    Write-Host "Détail : $($_.Exception.Message)" -ForegroundColor DarkGray
    [void][System.Windows.Forms.MessageBox]::Show($PhraseCnx, "Connexion à Microsoft non faite", "OK", "Warning")
    return
}
Remove-Item -LiteralPath $TraceCnx -Force -ErrorAction SilentlyContinue
}
$Ctx = Get-MgContext
if (-not $Orchestre -and $Ctx.Account -ne $Compte) {
    [void][System.Windows.Forms.MessageBox]::Show("Vous êtes connecté avec $($Ctx.Account) au lieu de $Compte.`r`nRelancez et choisissez le bon compte.", "Mauvais compte", "OK", "Error")
    & { $WarningPreference = "SilentlyContinue"; Disconnect-MgGraph -ErrorAction SilentlyContinue 3>$null | Out-Null }; return
}

$G1 = "https://graph.microsoft.com/v1.0"; $GB = "https://graph.microsoft.com/beta"
function Lire([string]$Uri) { Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType Hashtable }
# Toutes les pages d'une liste Graph. Les éléments sortent UN PAR UN : l'appelant écrit TOUJOURS $x = @(Lire-Tout ...).
# (1.4.4 : la 1.4.3 renvoyait « , tableau » ET certains appels l'entouraient de @( ) : tableau emballé deux fois,
# propriétés de plusieurs règles mélangées, faux « OK » sur l'accès conditionnel.)
function Lire-Tout([string]$Uri, [int]$MaxPages = 0) {
    $Res = New-Object System.Collections.Generic.List[object]; $P = 0
    while ($Uri) {
        $R = Lire $Uri; foreach ($V in $R.value) { $Res.Add($V) }; $Uri = $R.'@odata.nextLink'
        $P++; if ($MaxPages -and $P -ge $MaxPages) { break }
    }
    return $Res.ToArray()
}

# ================= Résultats =================
$Res = New-Object System.Collections.Generic.List[object]
function Ajouter([string]$Theme, [string]$Controle, [string]$Etat, [string]$Constat, [string]$Conseil = "", [string[]]$Detail = @()) {
    $Res.Add([pscustomobject]@{ Theme = $Theme; Controle = $Controle; Etat = $Etat; Constat = $Constat; Conseil = $Conseil; Detail = $Detail })
    $Coul = @{ OK = "Green"; ORANGE = "Yellow"; ROUGE = "Red"; GRIS = "DarkGray" }[$Etat]
    Write-Host ("  [{0,-6}] {1} : {2}" -f $Etat, $Controle, $Constat) -ForegroundColor $Coul
}
# « Non vérifiable » : on dit si c'est une LICENCE Microsoft qui manque au tenant, ou un DROIT qui manque au compte.
function Raison($Err) {
    $M = "$($Err.Exception.Message) $($Err.ErrorDetails.Message)"
    if ($M -match "NonPremium|PremiumLicense|Premium|licen|SKU|\bP1\b|\bP2\b|not licensed|subscription") {
        return "non vérifiable : licence manquante dans le tenant (fonction réservée à une licence Microsoft supérieure, ex. Entra ID P1/P2)"
    }
    if ($M -match "Authorization_RequestDenied|Insufficient privileges|Forbidden|\b403\b|\b401\b|Unauthorized|AccessDenied|Access is denied|scope|consent") {
        return "non vérifiable : droit manquant (le compte n'a pas le rôle admin nécessaire, ou l'accord de lecture n'a pas été donné)"
    }
    return "non vérifiable ($($M.Trim().Split("`n")[0]))"
}
$Il_y_a90 = (Get-Date).AddDays(-90)

Write-Host ""
Write-Host "=== Bilan 365 - $Domaine ===" -ForegroundColor Cyan
$Org = $null; try { $Org = (Lire "$G1/organization?`$select=displayName").value[0] } catch { }
$NomOrg = if ($Org) { $Org.displayName } else { $Domaine }

# 1.4.7 : garde-fou, même question que le Pack M365 (01/02/06) : ne jamais faire le bilan du mauvais tenant
# (ex. le compte « connecté à Windows » proposé par Microsoft, ou le tenant d'un autre client).
if (-not $Orchestre) {
    $Rep = [System.Windows.Forms.MessageBox]::Show("Tenant connecté : $NomOrg`r`nCompte : $($Ctx.Account)`r`n`r`nC'est bien le bon tenant ?", "Pactio - Bilan 365 : bon tenant ?", "YesNo", "Question")
    if ($Rep -ne "Yes") {
        & { $WarningPreference = "SilentlyContinue"; Disconnect-MgGraph -ErrorAction SilentlyContinue 3>$null | Out-Null }
        $Stop = "Arrêt : aucun contrôle n'a été lancé, aucun rapport n'est écrit. Session Microsoft fermée : au prochain lancement, Microsoft redemandera le compte (dans « Choisir un compte », prendre « Utiliser un autre compte »)."
        Write-Host $Stop -ForegroundColor Yellow
        [void][System.Windows.Forms.MessageBox]::Show($Stop, "Bilan arrêté", "OK", "Information")
        return
    }
}

# Lectures partagées par plusieurs contrôles (une erreur ici est traitée dans chaque contrôle)
$Skus = $null; try { $Skus = @(Lire-Tout "$G1/subscribedSkus?`$select=skuId,skuPartNumber,prepaidUnits,consumedUnits,capabilityStatus,servicePlans") } catch { $ErrSkus = $_ }
$NomsSku = @{ SPB = "Microsoft 365 Business Premium"; O365_BUSINESS_PREMIUM = "Microsoft 365 Business Standard"; O365_BUSINESS_ESSENTIALS = "Microsoft 365 Business Basic"
    O365_BUSINESS = "Microsoft 365 Apps for business"; SMB_BUSINESS = "Microsoft 365 Apps for business"; ENTERPRISEPACK = "Office 365 E3"; STANDARDPACK = "Office 365 E1"
    SPE_E3 = "Microsoft 365 E3"; SPE_E5 = "Microsoft 365 E5"; EXCHANGESTANDARD = "Exchange Online (Plan 1)"; EXCHANGEENTERPRISE = "Exchange Online (Plan 2)"
    INTUNE_A = "Microsoft Intune Plan 1"; AAD_PREMIUM = "Microsoft Entra ID P1"; AAD_PREMIUM_P2 = "Microsoft Entra ID P2"; Microsoft_365_Business_Premium_Donation_Non_Profit = "Business Premium (associations)" }
function NomLicence([string]$P) { if ($NomsSku.ContainsKey($P)) { $NomsSku[$P] } else { $P } }
# Licence Entra ID P1/P2 présente ? (lue dans les abonnements, sans se fier au texte des erreurs Microsoft)
$AvecP1 = $null
if ($Skus) {
    $AvecP1 = @($Skus | Where-Object { $_.capabilityStatus -eq "Enabled" -and [int]$_.prepaidUnits.enabled -gt 0 } | ForEach-Object { $_.servicePlans } |
        Where-Object { $_.servicePlanName -match "^AAD_PREMIUM(_P2)?$" -and $_.provisioningStatus -ne "Disabled" }).Count -gt 0
}
# Abonnements d'essai (même méthode que le Pack M365, script 01) : gratuits tant que l'essai court.
# Clé = skuId. Partiel = l'abonnement mélange essai et payant (les licences libres peuvent alors être payées).
$Essais = @{}; $ErrEssais = $null
if ($Skus) {
    try {
        $Subs = @(Lire-Tout "$G1/directory/subscriptions")
        foreach ($S in $Skus) {
            $Miens = @($Subs | Where-Object { "$($_.skuId)" -eq "$($S.skuId)" -and $_.status -ne "Deleted" })
            $Essai = @($Miens | Where-Object { $_.isTrial }); $Payes = @($Miens | Where-Object { -not $_.isTrial })
            if (-not $Essai.Count) { continue }
            $Fins = @($Essai | Where-Object { $_.nextLifecycleDateTime } | ForEach-Object { [datetime]$_.nextLifecycleDateTime } | Sort-Object)
            $Essais["$($S.skuId)"] = [pscustomobject]@{ Unites = [int](@($Essai | ForEach-Object { [int]$_.totalLicenses }) | Measure-Object -Sum).Sum; Fin = $(if ($Fins.Count) { $Fins[0] } else { $null }); Partiel = [bool]$Payes.Count }
        }
    } catch { $ErrEssais = $_ }
}
function EstEssai([string]$SkuId) { $Essais.ContainsKey($SkuId) -and -not $Essais[$SkuId].Partiel }
function TexteEssai([string]$SkuId) { $E = $Essais[$SkuId]; "essai, gratuit" + $(if ($E.Fin) { " jusqu'au " + $E.Fin.ToString('dd/MM/yyyy') } else { " pour l'instant" }) }

# ---- 1. Administrateurs généraux
$Adm = @()
try {
    $Adm = @(Lire-Tout "$G1/directoryRoles(roleTemplateId='62e90394-69f5-4237-9190-012177145e10')/members?`$select=id,displayName,userPrincipalName")
    $N = $Adm.Count; $Noms = @($Adm | ForEach-Object { "$($_.displayName) ($($_.userPrincipalName))" })
    if ($N -eq 0) { Ajouter "Comptes" "Administrateurs généraux" "ROUGE" "aucun administrateur général actif trouvé" "Vérifier les rôles dans Entra (si PIM est utilisé, voir le contrôle « Rôles admin permanents »)." }
    elseif ($N -eq 1) { Ajouter "Comptes" "Administrateurs généraux" "ORANGE" "1 seul administrateur général" "Prévoir un 2e compte admin de secours, sinon personne ne peut réparer si ce compte est bloqué." $Noms }
    elseif ($N -le 4) { Ajouter "Comptes" "Administrateurs généraux" "OK" "$N administrateurs généraux" "" $Noms }
    else { Ajouter "Comptes" "Administrateurs généraux" "ORANGE" "$N administrateurs généraux (trop)" "Microsoft conseille moins de 5 : chaque compte admin est une porte d'entrée." $Noms }
} catch { Ajouter "Comptes" "Administrateurs généraux" "GRIS" (Raison $_) }

# ---- 1b. Rôles admin permanents ou éligibles (PIM)
try {
    if (-not $Skus) { throw $ErrSkus }
    $AvecP2 = @($Skus | Where-Object { $_.capabilityStatus -eq "Enabled" } | ForEach-Object { $_.servicePlans } |
        Where-Object { $_.servicePlanName -match "^AAD_PREMIUM_P2$|IDENTITY_GOVERNANCE" }).Count -gt 0
    if (-not $AvecP2) {
        Ajouter "Comptes" "Rôles admin permanents ou éligibles (PIM)" "GRIS" "non vérifiable : licence manquante dans le tenant (PIM demande Entra ID P2 ou ID Governance) ; tous les rôles admin sont donc permanents" "Sans PIM, garder peu d'administrateurs généraux et des comptes admin séparés des comptes de tous les jours."
    } else {
        $GA = "62e90394-69f5-4237-9190-012177145e10"
        $ActifsPim = @(Lire-Tout "$G1/roleManagement/directory/roleAssignmentScheduleInstances?`$filter=roleDefinitionId eq '$GA'")
        $Elig = @(Lire-Tout "$G1/roleManagement/directory/roleEligibilityScheduleInstances?`$filter=roleDefinitionId eq '$GA'")
        $Perm = @($ActifsPim | Where-Object { $_.assignmentType -eq "Assigned" -and -not $_.endDateTime })
        $Noms = @{}; foreach ($A in $Adm) { if ($A.id) { $Noms[$A.id] = $A.userPrincipalName } }
        function NomPrincipal($Id) {
            if ($Noms.ContainsKey($Id)) { return $Noms[$Id] }
            try { $O = Lire "$G1/directoryObjects/$Id`?`$select=displayName,userPrincipalName"; if ($O.userPrincipalName) { return $O.userPrincipalName } else { return "$($O.displayName) (groupe ou application)" } } catch { return $Id }
        }
        $Det = @($Perm | ForEach-Object { "$(NomPrincipal $_.principalId) : permanent" }) + @($Elig | ForEach-Object { "$(NomPrincipal $_.principalId) : éligible (activation à la demande)" })
        if ($Perm.Count -gt 2) { Ajouter "Comptes" "Rôles admin permanents ou éligibles (PIM)" "ORANGE" "$($Perm.Count) administrateurs généraux permanents, $($Elig.Count) éligible(s)" "PIM est disponible : ne garder en permanent que 1 ou 2 comptes de secours, les autres en éligible (activation limitée dans le temps)." $Det }
        elseif ($Elig.Count -eq 0 -and $Perm.Count -gt 1) { Ajouter "Comptes" "Rôles admin permanents ou éligibles (PIM)" "ORANGE" "PIM disponible mais pas utilisé ($($Perm.Count) administrateurs généraux permanents)" "Passer les comptes admin du quotidien en éligible, garder 1 compte de secours permanent." $Det }
        else { Ajouter "Comptes" "Rôles admin permanents ou éligibles (PIM)" "OK" "$($Perm.Count) permanent(s), $($Elig.Count) éligible(s)" "" $Det }
    }
} catch { Ajouter "Comptes" "Rôles admin permanents ou éligibles (PIM)" "GRIS" (Raison $_) }

# ---- 2. Double authentification
$Reg = $null
# 1.4.5 : le rapport Microsoft (userRegistrationDetails) n'est recalculé qu'environ une fois par jour. Les comptes actifs créés
# depuis n'y sont pas : on donne la date du rapport, on les compte à part (« non vérifiés ») et le contrôle ne peut plus être OK.
$RegDate = ""; $RegAbsents = @(); $SuiteReg = ""
try {
    $Reg = @(Lire-Tout "$G1/reports/authenticationMethods/userRegistrationDetails?`$select=id,userPrincipalName,isMfaRegistered,isAdmin,userType,isSsprEnabled,isSsprRegistered,lastUpdatedDateTime")
    try {
        $Dates = @($Reg | Where-Object { $_.lastUpdatedDateTime } | ForEach-Object { [datetime]$_.lastUpdatedDateTime } | Sort-Object)
        if ($Dates.Count) { $D0 = $Dates[0]; if ($D0.Kind -eq 'Utc') { $D0 = $D0.ToLocalTime() }; $RegDate = $D0.ToString('dd/MM/yyyy HH:mm') }
        $IdsReg = @{}; foreach ($R in $Reg) { $IdsReg["$($R.id)"] = 1 }
        $RegAbsents = @(Lire-Tout "$G1/users?`$select=id,userPrincipalName,accountEnabled,userType&`$top=999" | Where-Object { $_.accountEnabled -and $_.userType -ne "Guest" -and -not $IdsReg.ContainsKey("$($_.id)") })
    } catch { $RegAbsents = @() }
    $SuiteReg = $(if ($RegAbsents.Count) { " ; ATTENTION : $($RegAbsents.Count) compte(s) actif(s) absent(s) du rapport Microsoft" + $(if ($RegDate) { " du $RegDate" } else { "" }) + " (créés ou réactivés depuis), non vérifiés" } elseif ($RegDate) { " (rapport Microsoft du $RegDate)" } else { "" })
    $DetAbs = @($RegAbsents | ForEach-Object { "$($_.userPrincipalName) : absent du rapport Microsoft, non vérifié" })
    $Membres = @($Reg | Where-Object { $_.userType -ne "guest" })
    $Sans = @($Membres | Where-Object { -not $_.isMfaRegistered })
    $AdmSans = @($Sans | Where-Object { $_.isAdmin })
    if ($Membres.Count -eq 0 -and -not $RegAbsents.Count) { Ajouter "Comptes" "Double authentification" "GRIS" "aucun utilisateur trouvé" }
    elseif ($AdmSans.Count) { Ajouter "Comptes" "Double authentification" "ROUGE" (("{0} admin(s) sans double authentification, {1}/{2} utilisateurs sans" -f $AdmSans.Count, $Sans.Count, $Membres.Count) + $SuiteReg) "Un compte admin sans double authentification, c'est la cible n°1 des pirates : à corriger tout de suite." (@($Sans | ForEach-Object { $_.userPrincipalName + $(if ($_.isAdmin) { " (ADMIN)" } else { "" }) }) + $DetAbs) }
    elseif ($Sans.Count) { Ajouter "Comptes" "Double authentification" "ORANGE" (("{0}/{1} utilisateurs sans double authentification" -f $Sans.Count, $Membres.Count) + $SuiteReg) "Faire enregistrer Microsoft Authenticator à chaque utilisateur." (@($Sans | ForEach-Object { $_.userPrincipalName }) + $DetAbs) }
    elseif ($RegAbsents.Count) { Ajouter "Comptes" "Double authentification" "ORANGE" (("tous les utilisateurs du rapport Microsoft ({0}) l'ont enregistrée" -f $Membres.Count) + $SuiteReg) "Les comptes absents du rapport Microsoft n'ont peut-être rien enregistré : relancer le bilan demain, ou vérifier ces comptes dans Entra (Méthodes d'authentification)." $DetAbs }
    else { Ajouter "Comptes" "Double authentification" "OK" (("tous les utilisateurs ({0}) l'ont enregistrée" -f $Membres.Count) + $SuiteReg) }
} catch { Ajouter "Comptes" "Double authentification" "GRIS" (Raison $_) }

# ---- 3. Paramètres de sécurité par défaut / accès conditionnel
# On ne se contente plus de « une règle existe » : on regarde si une règle active IMPOSE vraiment
# la double authentification (contrôle « mfa » ou force d'authentification), pour qui, et qui en est exclu.
# Un compte peut avoir enregistré une méthode sans jamais qu'on la lui demande (idée de misterPentakill, r/Sysadmin_Fr).
try {
    $SD = Lire "$G1/policies/identitySecurityDefaultsEnforcementPolicy"
    if ($SD.isEnabled) { Ajouter "Comptes" "Protection des connexions" "OK" "paramètres de sécurité par défaut activés : double authentification exigée de tous les comptes (à chaque connexion pour les administrateurs, quand Microsoft le juge utile pour les autres)" }
    else {
        $ToutCA = $null
        try { $ToutCA = @(Lire-Tout "$G1/identity/conditionalAccess/policies?`$select=displayName,state,conditions,grantControls") } catch { $ErrCA = $_ }
        if ($null -eq $ToutCA) { Ajouter "Comptes" "Protection des connexions" "GRIS" ("paramètres de sécurité par défaut désactivés ; accès conditionnel " + (Raison $ErrCA)) }
        else {
            # Noms des comptes exclus : liste lue au contrôle 2, sinon lecture de l'objet dans l'annuaire (lecture seule), sinon l'identifiant
            $Noms = @{}; if ($Reg) { foreach ($R in $Reg) { $Noms["$($R.id)"] = $R.userPrincipalName } }
            $NomDe = { param($Id)
                if (-not $Noms.ContainsKey("$Id")) {
                    $Noms["$Id"] = "$Id"
                    try { $O = Lire "$G1/directoryObjects/$Id`?`$select=displayName,userPrincipalName"; if ($O.userPrincipalName) { $Noms["$Id"] = $O.userPrincipalName } elseif ($O.displayName) { $Noms["$Id"] = $O.displayName } } catch { }
                }
                $Noms["$Id"] }
            # Analyse d'UNE règle (jamais d'un tableau de règles : défaut de la 1.4.3).
            # Une règle ne compte « pour tous » que si elle est ACTIVÉE (state = enabled ; le mode rapport n'oblige personne),
            # vise All users, exige la MFA ou une force d'authentification (sans « OU » un autre contrôle qui permettrait
            # de l'éviter), sur toutes les applications (ou Office 365). Exclusions (comptes, groupes, rôles) comptées et nommées.
            # Relecture 1.4.4 : toute condition qui restreint la règle (Office 365 seul, applications exclues, types de clients,
            # plateformes, lieux, niveaux de risque, filtre d'appareils, flux d'authentification, invités exclus) est une
            # « réserve » ; une règle avec réserve, groupe ou rôle exclu, ou plus de 2 comptes exclus ne donne jamais OK.
            $Analyser = { param($P)
                if ($P -is [array]) { throw "format inattendu : plusieurs règles d'accès conditionnel lues comme une seule" }
                $G = $P.grantControls; $Cd = $P.conditions; $U = $Cd.users; $Etat = "$($P.state)"
                $Ctl = @($G.builtInControls | Where-Object { $_ })
                $Apps = @($Cd.applications.includeApplications | Where-Object { $_ })
                $ToutesApps = ($Apps -contains 'All') -or ($Apps -contains 'Office365')
                # Force d'authentification : compte comme MFA sauf si Microsoft dit qu'elle ne satisfait pas la MFA
                $Force = $G.authenticationStrength
                $ForceMfa = [bool]$Force -and (-not $Force.requirementsSatisfied -or ("$($Force.requirementsSatisfied)" -eq 'mfa'))
                $DemandeMfa = [bool]$G -and (($Ctl -contains 'mfa') -or $ForceMfa)
                $Autres = @($Ctl | Where-Object { $_ -ne 'mfa' }) + @($G.customAuthenticationFactors | Where-Object { $_ }) + @(@($G.termsOfUse | Where-Object { $_ }) | ForEach-Object { "conditions d'utilisation" })
                if ($Force -and -not $ForceMfa) { $Autres += "force d'authentification sans MFA" }
                $Ou = $DemandeMfa -and ("$($G.operator)" -eq 'OR') -and ($Autres.Count -gt 0)
                $Inc = @($U.includeUsers | Where-Object { $_ }); $Roles = @($U.includeRoles | Where-Object { $_ }); $Grps = @($U.includeGroups | Where-Object { $_ })
                $ExU = @($U.excludeUsers | Where-Object { $_ }); $ExG = @($U.excludeGroups | Where-Object { $_ }); $ExR = @($U.excludeRoles | Where-Object { $_ })
                $Tous = $Inc -contains 'All'
                $Cible = if ($Tous) { "tous les utilisateurs" } else {
                    $C = @(); if ($Roles.Count) { $C += "$($Roles.Count) rôle(s) admin" }; if ($Inc.Count) { $C += "$($Inc.Count) compte(s) choisi(s)" }; if ($Grps.Count) { $C += "$($Grps.Count) groupe(s) choisi(s)" }
                    if ($C.Count) { $C -join ", " } else { "personne" } }
                # Réserves : conditions qui laissent des connexions sans double authentification
                $Restr = @()
                if (($Apps -contains 'Office365') -and -not ($Apps -contains 'All')) { $Restr += "Office 365 seulement (portails d'administration Azure et Entra non couverts)" }
                $ExApps = @($Cd.applications.excludeApplications | Where-Object { $_ }); if ($ExApps.Count) { $Restr += "$($ExApps.Count) application(s) exclue(s)" }
                $Cli = @($Cd.clientAppTypes | Where-Object { $_ })
                if ($Cli.Count -and -not ($Cli -contains 'all') -and -not (($Cli -contains 'browser') -and ($Cli -contains 'mobileAppsAndDesktopClients'))) { $Restr += "types de clients limités à : " + ($Cli -join ", ") }
                $InP = @($Cd.platforms.includePlatforms | Where-Object { $_ }); $ExP = @($Cd.platforms.excludePlatforms | Where-Object { $_ })
                if ($InP.Count -and -not ($InP -contains 'all')) { $Restr += "plateformes limitées à : " + ($InP -join ", ") }
                if ($ExP.Count) { $Restr += "plateformes exclues : " + ($ExP -join ", ") }
                $InL = @($Cd.locations.includeLocations | Where-Object { $_ }); $ExL = @($Cd.locations.excludeLocations | Where-Object { $_ })
                if ($InL.Count -and -not ($InL -contains 'All')) { $Restr += "seulement depuis $($InL.Count) lieu(x) choisi(s)" }
                if ($ExL.Count) { $Restr += "$($ExL.Count) lieu(x) exclu(s)" + $(if ($ExL -contains 'AllTrusted') { " (dont tous les lieux de confiance)" } else { "" }) + ", sans double authentification depuis ces lieux" }
                foreach ($K in @(@('userRiskLevels', 'risque utilisateur'), @('signInRiskLevels', 'risque de connexion'), @('insiderRiskLevels', 'risque interne'), @('servicePrincipalRiskLevels', "risque d'application"))) {
                    $V = @($Cd.($K[0]) | Where-Object { $_ }); if ($V.Count) { $Restr += "seulement en cas de $($K[1]) ($($V -join ', '))" } }
                if ($Cd.devices -and ($Cd.devices.deviceFilter -or @($Cd.devices.includeDevices | Where-Object { $_ }).Count -or @($Cd.devices.excludeDevices | Where-Object { $_ }).Count)) { $Restr += "filtre d'appareils" }
                if (@($Cd.authenticationFlows.transferMethods | Where-Object { $_ -and $_ -ne 'none' }).Count) { $Restr += "flux d'authentification limités" }
                if ($U.excludeGuestsOrExternalUsers -or ($ExU -contains 'GuestsOrExternalUsers')) { $Restr += "invités et utilisateurs externes exclus (tout ou partie)" }
                $ExU = @($ExU | Where-Object { $_ -ne 'GuestsOrExternalUsers' })
                $TxtExcl = @()
                if ($ExU.Count) { $TxtExcl += "$($ExU.Count) compte(s) exclu(s) : " + (@($ExU | ForEach-Object { & $NomDe $_ }) -join ", ") }
                if ($ExG.Count) { $TxtExcl += "$($ExG.Count) groupe(s) exclu(s) : " + (@($ExG | ForEach-Object { & $NomDe $_ }) -join ", ") }
                if ($ExR.Count) { $TxtExcl += "$($ExR.Count) rôle(s) exclu(s)" }
                $SuiteExcl = if ($TxtExcl.Count) { " ; " + ($TxtExcl -join " ; ") } else { " ; aucune exclusion" }
                $SuiteRestr = if ($Restr.Count) { " ; RÉSERVES : " + ($Restr -join " ; ") } else { "" }
                $Texte = if ($Etat -eq 'enabledForReportingButNotEnforced') { "en mode rapport seul, n'oblige personne" + $(if ($DemandeMfa) { " (règle MFA pour $Cible)" } else { "" }) }
                    elseif ($Etat -ne 'enabled') { "désactivée" }
                    elseif (-not $DemandeMfa) { $Lst = @($Ctl) + @(if ($Force) { "force d'authentification « $($Force.displayName) » sans MFA" }); "active, n'exige pas la double authentification (contrôle : " + $(if ($Lst.Count) { $Lst -join ", " } else { "aucun" }) + ")" }
                    elseif ($Ou) { "active, mais la double authentification peut être remplacée par : " + ($Autres -join ", ") + " (opérateur OU), pour $Cible" + $SuiteExcl + $SuiteRestr }
                    elseif (-not $ToutesApps) { "active, double authentification pour certaines applications seulement, pour $Cible" + $SuiteExcl + $SuiteRestr }
                    else { "active, double authentification imposée à $Cible" + $SuiteExcl + $SuiteRestr }
                $Mfa = $DemandeMfa -and -not $Ou -and $ToutesApps
                $NbExcl = $ExU.Count + $ExG.Count + $ExR.Count
                $Reserve = @(); if ($NbExcl) { $Reserve += "$NbExcl exclusion(s) (" + ($TxtExcl -join " ; ") + ")" }; $Reserve += $Restr
                [pscustomobject]@{ Active = ($Etat -eq 'enabled'); Rapport = ($Etat -eq 'enabledForReportingButNotEnforced')
                    Mfa = $Mfa; MfaOu = $Ou; Tous = $Tous; Cible = $Cible; NbExcl = $NbExcl; TxtExcl = ($TxtExcl -join " ; ")
                    Propre = ($Mfa -and $Tous -and -not $Restr.Count -and -not $ExG.Count -and -not $ExR.Count -and $ExU.Count -le 2)
                    Reserve = ("« $($P.displayName) » : " + ($Reserve -join " ; ")); Ligne = "« $($P.displayName) » : $Texte" }
            }
            $Regles  = @(foreach ($P in $ToutCA) { & $Analyser $P })
            $Actives = @($Regles | Where-Object { $_.Active })
            $MfaOn   = @($Actives | Where-Object { $_.Mfa })
            $Pour    = @($MfaOn | Where-Object { $_.Tous })
            $Propres = @($Pour | Where-Object { $_.Propre } | Sort-Object NbExcl)
            $MfaOu   = @($Actives | Where-Object { $_.MfaOu })
            $Rapport = @($Regles | Where-Object { $_.Rapport })
            $Det     = @($Regles | ForEach-Object { $_.Ligne })
            $SuiteRapport = if ($Rapport.Count) { " ; $($Rapport.Count) règle(s) en mode rapport seul, qui n'oblige(nt) personne" } else { "" }
            if ($Propres.Count) {
                # Une seule règle sans réserve suffit (l'accès conditionnel applique TOUTES les règles qui visent la connexion)
                $B = $Propres[0]
                Ajouter "Comptes" "Protection des connexions" "OK" ("double authentification imposée à tous par l'accès conditionnel" + $(if ($B.NbExcl) { " (sauf $($B.NbExcl) exclusion(s), à garder seulement pour les comptes de secours : $($B.TxtExcl))" } else { "" })) "" $Det
            }
            elseif ($Pour.Count) {
                $Res3 = @($Pour | ForEach-Object { $_.Reserve }) -join " / "
                Ajouter "Comptes" "Protection des connexions" "ORANGE" ("double authentification imposée à tous, mais AVEC RÉSERVES : $Res3" + $SuiteRapport) "Chaque compte, groupe ou rôle exclu, et chaque condition (lieux, plateformes, types de clients, niveau de risque, applications) laisse passer des connexions sans double authentification. Un groupe exclu peut contenir beaucoup de comptes : vérifier son contenu. Ne garder exclus que 1 ou 2 comptes de secours. Plusieurs règles qui se complètent ne sont pas additionnées par le Bilan : les vérifier dans Entra." $Det
            }
            elseif ($MfaOn.Count) {
                $Qui = @($MfaOn | ForEach-Object { $_.Cible + $(if ($_.TxtExcl) { " (" + $_.TxtExcl + ")" } else { "" }) }) -join " / "
                Ajouter "Comptes" "Protection des connexions" "ORANGE" ("double authentification PAS imposée à tous : seulement à $Qui" + $SuiteRapport) "Les comptes hors de ces règles peuvent avoir une méthode enregistrée sans qu'elle leur soit jamais demandée : étendre la règle à tous les utilisateurs (All users), en mode « Activé » et pas seulement « Rapport »." $Det
            }
            elseif ($MfaOu.Count) {
                Ajouter "Comptes" "Protection des connexions" "ORANGE" ("double authentification PAS imposée : les règles actives l'acceptent OU un autre contrôle à la place" + $SuiteRapport) "Avec l'opérateur « OU », un appareil conforme (ou un autre contrôle) suffit et la double authentification n'est pas demandée : passer à « ET », ou faire une règle MFA à part pour tous les utilisateurs." $Det
            }
            else {
                $Constat = if ($Actives.Count) { "$($Actives.Count) règle(s) d'accès conditionnel active(s), mais aucune n'impose la double authentification sur toutes les applications" } elseif ($Regles.Count) { "ni paramètres de sécurité par défaut, ni règle d'accès conditionnel activée" } else { "ni paramètres de sécurité par défaut, ni accès conditionnel" }
                Ajouter "Comptes" "Protection des connexions" "ROUGE" ($Constat + $SuiteRapport) "Rien n'oblige la double authentification à la connexion, même pour les comptes qui l'ont enregistrée : activer les paramètres de sécurité par défaut, ou une règle d'accès conditionnel qui l'exige pour tous." $Det
            }
        }
    }
} catch { Ajouter "Comptes" "Protection des connexions" "GRIS" (Raison $_) }

# ---- 4. Comptes inactifs
$Us = $null
try {
    try { $Us = @(Lire-Tout "$G1/users?`$select=id,displayName,userPrincipalName,accountEnabled,userType,assignedLicenses,createdDateTime,signInActivity") ; $AvecConnexion = $true }
    catch { $ErrConnexion = $_; $Us = @(Lire-Tout "$G1/users?`$select=id,displayName,userPrincipalName,accountEnabled,userType,assignedLicenses,createdDateTime"); $AvecConnexion = $false }
    $Actifs = @($Us | Where-Object { $_.accountEnabled -and $_.userType -ne "Guest" })
    $Invites = @($Us | Where-Object { $_.userType -eq "Guest" })
    if (-not $AvecConnexion) { Ajouter "Comptes" "Comptes inactifs" "GRIS" ("date de dernière connexion " + (Raison $ErrConnexion)) }
    else {
        $Inactifs = @(); $Recents90 = 0
        foreach ($U in $Actifs) {
            if ($U.createdDateTime -and ([datetime]$U.createdDateTime -gt $Il_y_a90)) { $Recents90++; continue }   # compte récent : pas encore jugeable
            $Dates = @($U.signInActivity.lastSignInDateTime, $U.signInActivity.lastNonInteractiveSignInDateTime) | Where-Object { $_ } | ForEach-Object { [datetime]$_ }
            $Der = $Dates | Sort-Object -Descending | Select-Object -First 1
            # Licence du compte : « payée », sauf si toutes ses licences sont d'essai
            $TxtLic = ""
            if ($U.assignedLicenses.Count) { $TxtLic = if (@($U.assignedLicenses | Where-Object { -not (EstEssai "$($_.skuId)") }).Count) { " (licence payée)" } else { " (licence d'essai)" } }
            if (-not $Der) { $Inactifs += "$($U.userPrincipalName) : jamais connecté" + $TxtLic }
            elseif ($Der -lt $Il_y_a90) { $Inactifs += "$($U.userPrincipalName) : dernière connexion le $($Der.ToString('dd/MM/yyyy'))" + $TxtLic }
        }
        if ($Inactifs.Count) { Ajouter "Comptes" "Comptes inactifs" "ORANGE" "$($Inactifs.Count) compte(s) actif(s) sans connexion depuis plus de 90 jours" "Bloquer les comptes des personnes parties : un compte oublié est une porte ouverte (et souvent une licence payée pour rien)." $Inactifs }
        else { Ajouter "Comptes" "Comptes inactifs" "OK" ("aucun compte de plus de 90 jours resté sans connexion" + $(if ($Recents90) { " ($Recents90 compte(s) créé(s) il y a moins de 90 jours, pas encore jugé(s))" } else { "" })) }
    }
    if ($Invites.Count) { Ajouter "Comptes" "Invités externes" "ORANGE" "$($Invites.Count) invité(s) externe(s)" "Vérifier qu'ils ont encore besoin d'accès." @($Invites | ForEach-Object { $_.userPrincipalName }) }
    else { Ajouter "Comptes" "Invités externes" "OK" "aucun invité externe" }
} catch { Ajouter "Comptes" "Comptes inactifs" "GRIS" (Raison $_) }

# ---- 4b. Réinitialisation du mot de passe en libre-service (SSPR)
try {
    if (-not $Reg) { $Reg = @(Lire-Tout "$G1/reports/authenticationMethods/userRegistrationDetails?`$select=id,userPrincipalName,isAdmin,userType,isSsprEnabled,isSsprRegistered") }
    $Cibles = @($Reg | Where-Object { $_.userType -ne "guest" })
    if ($Us) { $IdsActifs = @{}; foreach ($U in $Us) { if ($U.accountEnabled -and $U.userType -ne "Guest") { $IdsActifs[$U.id] = 1 } }; $Cibles = @($Cibles | Where-Object { $IdsActifs.ContainsKey($_.id) }) }
    $AdminsSspr = $null; try { $AdminsSspr = (Lire "$G1/policies/authorizationPolicy").allowedToUseSSPR } catch { }
    $LigneAdm = switch ($AdminsSspr) { $true { "Administrateurs : réinitialisation en libre-service autorisée (réglage Microsoft par défaut)" } $false { "Administrateurs : réinitialisation en libre-service interdite" } default { "Administrateurs : réglage non lisible" } }
    $Ouverts = @($Cibles | Where-Object { $_.isSsprEnabled })
    $NonEnr = @($Ouverts | Where-Object { -not $_.isSsprRegistered })
    $DetAbs = @($RegAbsents | ForEach-Object { "$($_.userPrincipalName) : absent du rapport Microsoft, non vérifié" })
    if ($Cibles.Count -eq 0 -and -not $RegAbsents.Count) { Ajouter "Comptes" "Mot de passe oublié (libre-service)" "GRIS" "aucun utilisateur trouvé" }
    elseif ($Ouverts.Count -eq 0) { Ajouter "Comptes" "Mot de passe oublié (libre-service)" "ORANGE" ("désactivé pour les utilisateurs" + $SuiteReg) "Chaque mot de passe oublié passe par l'administrateur. Si on l'active : exiger 2 méthodes de vérification." (@($LigneAdm) + $DetAbs) }
    elseif ($NonEnr.Count) { Ajouter "Comptes" "Mot de passe oublié (libre-service)" "ORANGE" (("activé pour {0}/{1} utilisateurs, dont {2} sans méthode enregistrée" -f $Ouverts.Count, $Cibles.Count, $NonEnr.Count) + $SuiteReg) "Ces utilisateurs ne pourront pas réinitialiser seuls : leur faire enregistrer une méthode (Authenticator ou téléphone)." (@($LigneAdm) + @($NonEnr | ForEach-Object { "$($_.userPrincipalName) : aucune méthode enregistrée" + $(if ($_.isAdmin) { " (ADMIN)" } else { "" }) }) + $DetAbs) }
    elseif ($RegAbsents.Count) { Ajouter "Comptes" "Mot de passe oublié (libre-service)" "ORANGE" (("activé et prêt pour {0}/{1} utilisateurs du rapport Microsoft" -f $Ouverts.Count, $Cibles.Count) + $SuiteReg) "Les comptes absents du rapport Microsoft ne sont pas vérifiés : relancer le bilan demain." (@($LigneAdm) + $DetAbs) }
    else { Ajouter "Comptes" "Mot de passe oublié (libre-service)" "OK" (("activé et prêt pour {0}/{1} utilisateurs" -f $Ouverts.Count, $Cibles.Count) + $SuiteReg) "" @($LigneAdm) }
} catch { Ajouter "Comptes" "Mot de passe oublié (libre-service)" "GRIS" (Raison $_) }

# ---- 4c. SMTP AUTH réellement utilisé (journal des connexions)
# Conservation Microsoft du journal des connexions : 30 jours avec Entra ID P1/P2, 7 jours sans.
$NomSmtp = "SMTP AUTH (envoi par identifiant et mot de passe)"
try {
    $Jours = if ($AvecP1 -eq $true) { 30 } else { 7 }
    $Debut = (Get-Date).AddDays(-$Jours)
    $Periode = "période analysée : du $($Debut.ToString('dd/MM/yyyy')) au $((Get-Date).ToString('dd/MM/yyyy')), soit $Jours jours"
    $Depuis = $Debut.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $Smtp = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($Client in @("Authenticated SMTP", "SMTP")) {
            $F = [uri]::EscapeDataString("clientAppUsed eq '$Client' and createdDateTime ge $Depuis")
            $Sel = "userPrincipalName,userDisplayName,createdDateTime,status,ipAddress"
            # userAgent (modèle du copieur) n'existe que dans l'API beta : sinon, lecture v1.0 sans lui
            try { $Lus = @(Lire-Tout "$GB/auditLogs/signIns?`$filter=$F&`$top=500&`$select=$Sel,userAgent" 10) }
            catch { $Lus = @(Lire-Tout "$G1/auditLogs/signIns?`$filter=$F&`$top=500&`$select=$Sel" 10) }
            foreach ($S in $Lus) { if ($S -and $S.createdDateTime) { $Smtp.Add($S) } }
        }
    } catch {
        if ($AvecP1 -eq $false) { throw "licence : pas d'Entra ID P1/P2 dans le tenant, Microsoft ne donne pas accès au journal des connexions (et ne le garde que 7 jours)" }
        throw
    }
    # Comptes qui ressemblent à un copieur, un scanner ou une application (scan vers mail, alertes...)
    $Machine = "scan|copieur|copy|photocop|imprim|print|mfp|multifonction|noreply|no-reply|ne-pas-repondre|smtp|relay|alerte|alert|notif|canon|ricoh|konica|kyocera|xerox|sharp|brother|lexmark|toshiba|epson"
    $ParCompte = @(); $Copieurs = 0
    foreach ($G in @($Smtp | Where-Object { [int]$_.status.errorCode -eq 0 } | Group-Object userPrincipalName | Sort-Object Count -Descending)) {
        $Der = ($G.Group | ForEach-Object { [datetime]$_.createdDateTime } | Sort-Object -Descending | Select-Object -First 1).ToString('dd/MM/yyyy')
        $Ips = @($G.Group | ForEach-Object { $_.ipAddress } | Where-Object { $_ } | Select-Object -Unique)
        $TexteIp = if ($Ips.Count -le 3) { $Ips -join ", " } else { "$(($Ips | Select-Object -First 3) -join ', ') et $($Ips.Count - 3) autre(s)" }
        # Appareil annoncé par le client SMTP (souvent le modèle du copieur) : idée de Ludo1377
        $Agents = @($G.Group | ForEach-Object { "$($_.userAgent)".Trim() } | Where-Object { $_ } | Select-Object -Unique)
        $TexteAgent = if ($Agents.Count) { ", appareil annoncé : " + ((@($Agents | Select-Object -First 2) | ForEach-Object { if ($_.Length -gt 60) { $_.Substring(0, 60) + '…' } else { $_ } }) -join " / ") } else { "" }
        $EstMachine = ("$($G.Name) $($G.Group[0].userDisplayName) $($Agents -join ' ')" -match $Machine)
        if ($EstMachine) { $Copieurs++ }
        $ParCompte += "$($G.Name) : $($G.Count) envoi(s) réussi(s), dernier le $Der, depuis $TexteIp$TexteAgent" + $(if ($EstMachine) { " → probablement un copieur, un scanner ou une application" } else { "" })
    }
    $Ko = @($Smtp | Where-Object { [int]$_.status.errorCode -ne 0 })
    $Echecs = @($Ko | Group-Object userPrincipalName | Sort-Object Count -Descending | Select-Object -First 15 | ForEach-Object {
        "$($_.Name) : $($_.Count) tentative(s) refusée(s) depuis $(@($_.Group | ForEach-Object { $_.ipAddress } | Select-Object -Unique).Count) adresse(s) IP" })
    $Avant = "Avant toute coupure : repérer le copieur (scan vers mail) et les logiciels qui envoient des mails, souvent avec un compte que plus personne ne connaît. C'est le premier truc qui casse. Le réglage SMTP AUTH lui-même (par boîte ou pour le tenant) ne se lit qu'avec le module Exchange Online, pas en lecture seule Graph."
    if ($ParCompte.Count) {
        $Txt = "$($ParCompte.Count) compte(s) l'utilisent" + $(if ($Copieurs) { ", dont $Copieurs qui ressemble(nt) à un copieur, un scanner ou une application" } else { "" }) + " ($Periode)"
        Ajouter "Comptes" $NomSmtp "ORANGE" $Txt "Ce protocole ne passe pas par la double authentification : le garder seulement sur ces comptes (mot de passe long, accès conditionnel), ou mieux, basculer le copieur sur un connecteur d'envoi, puis le couper ailleurs. $Avant" (@($ParCompte) + @($Echecs))
    }
    elseif ($Ko.Count) { Ajouter "Comptes" $NomSmtp "ORANGE" "aucun envoi réussi, mais $($Ko.Count) tentative(s) refusée(s) ($Periode)" "Des robots testent des mots de passe par ce biais. $(if ($Jours -lt 30) { 'Sur 7 jours seulement, on ne peut pas conclure que personne ne s''en sert.' } else { 'Personne ne s''en sert sur 30 jours : il peut sans doute être désactivé pour tout le tenant.' }) $Avant" $Echecs }
    elseif ($Jours -lt 30) { Ajouter "Comptes" $NomSmtp "GRIS" "non concluant : aucune connexion SMTP AUTH vue, mais seulement 7 jours de journal ($Periode, pas de licence Entra ID P1/P2)" "Un copieur qui scanne une fois par mois n'apparaît pas forcément : ne pas couper SMTP AUTH sur ce seul résultat. $Avant" }
    else { Ajouter "Comptes" $NomSmtp "OK" "aucune connexion SMTP AUTH ($Periode)" "Il peut sans doute être désactivé pour tout le tenant. $Avant" }
} catch {
    if ("$($_.Exception.Message)" -like "licence : *") { Ajouter "Comptes" $NomSmtp "GRIS" ("non vérifiable : " + "$($_.Exception.Message)".Substring(10)) "Sans journal des connexions, impossible de savoir qui utilise SMTP AUTH : ne pas le couper à l'aveugle (copieur, logiciels métier)." }
    else { Ajouter "Comptes" $NomSmtp "GRIS" (Raison $_) }
}

# ---- 4d. Groupes sans propriétaire (idée de Ludo1377)
try {
    try { $Grp = @(Lire-Tout "$G1/groups?`$select=id,displayName,groupTypes,mailEnabled,securityEnabled,onPremisesSyncEnabled,resourceProvisioningOptions&`$expand=owners(`$select=id)") }
    catch {   # repli : propriétaires lus groupe par groupe
        $Grp = @(Lire-Tout "$G1/groups?`$select=id,displayName,groupTypes,mailEnabled,securityEnabled,onPremisesSyncEnabled,resourceProvisioningOptions")
        foreach ($Gr in $Grp) { $Gr.owners = @(Lire-Tout "$G1/groups/$($Gr.id)/owners?`$select=id") }
    }
    # Groupes gérés dans 365 : groupes Microsoft 365 (et équipes Teams) + groupes de sécurité cloud.
    # Exclus : groupes venant de l'AD (gérés dans l'AD) et listes de diffusion (gérées dans Exchange).
    $Cloud = @($Grp | Where-Object { -not $_.onPremisesSyncEnabled -and ((@($_.groupTypes) -contains "Unified") -or ($_.securityEnabled -and -not $_.mailEnabled)) })
    $EtatCompte = @{}; if ($Us) { foreach ($U in $Us) { $EtatCompte["$($U.id)"] = [bool]$U.accountEnabled } }
    $SansProp = @()
    foreach ($Gr in $Cloud) {
        $Type = if (@($Gr.groupTypes) -contains "Unified") { if (@($Gr.resourceProvisioningOptions) -contains "Team") { "équipe Teams" } else { "groupe Microsoft 365" } } else { "groupe de sécurité" }
        $Prop = @($Gr.owners | Where-Object { $_ -and $_.id })
        $Actifs2 = @($Prop | Where-Object { -not $EtatCompte.ContainsKey("$($_.id)") -or $EtatCompte["$($_.id)"] })
        if (-not $Prop.Count) { $SansProp += "$($Gr.displayName) ($Type) : aucun propriétaire" }
        elseif (-not $Actifs2.Count) { $SansProp += "$($Gr.displayName) ($Type) : $($Prop.Count) propriétaire(s), tous avec un compte désactivé" }
    }
    if (-not $Cloud.Count) { Ajouter "Comptes" "Groupes sans propriétaire" "OK" "aucun groupe Microsoft 365 ou de sécurité géré dans le cloud" }
    elseif ($SansProp.Count) { Ajouter "Comptes" "Groupes sans propriétaire" "ORANGE" "$($SansProp.Count) groupe(s) sur $($Cloud.Count) sans propriétaire actif" "Nommer au moins un propriétaire (idéalement deux) par groupe : c'est lui qui sait qui doit y avoir accès. Sans propriétaire, personne ne valide les accès et seul l'administrateur peut gérer le groupe." $SansProp }
    else { Ajouter "Comptes" "Groupes sans propriétaire" "OK" "les $($Cloud.Count) groupe(s) gérés dans le cloud ont au moins un propriétaire actif" }
} catch { Ajouter "Comptes" "Groupes sans propriétaire" "GRIS" (Raison $_) }

# ---- 5. Inscription automatique Intune
try {
    $MDM = Lire "$GB/policies/mobileDeviceManagementPolicies/0000000a-0000-0000-c000-000000000000"
    switch ($MDM.appliesTo) {
        "all"      { Ajouter "Postes" "Inscription automatique dans Intune" "OK" "activée pour tous les utilisateurs" }
        "selected" { Ajouter "Postes" "Inscription automatique dans Intune" "ORANGE" "activée pour certains utilisateurs seulement" "Vérifier que tous les utilisateurs de PC sont dans le groupe choisi." }
        default    { Ajouter "Postes" "Inscription automatique dans Intune" "ROUGE" "désactivée" "Les PC joints à Microsoft 365 ne sont pas gérés : aucun réglage de sécurité ne peut leur être appliqué." }
    }
} catch { Ajouter "Postes" "Inscription automatique dans Intune" "GRIS" (Raison $_) }

# ---- 6. Droits admin à la jonction + LAPS activé
try {
    $DRP = Lire "$GB/policies/deviceRegistrationPolicy"
    $Type = "$($DRP.azureADJoin.localAdmins.registeringUsers.'@odata.type')"
    if ($Type -match "noDeviceRegistrationMembership") { Ajouter "Postes" "Utilisateurs administrateurs de leur PC" "OK" "l'utilisateur qui joint un PC n'en devient pas administrateur" }
    else { Ajouter "Postes" "Utilisateurs administrateurs de leur PC" "ROUGE" "l'utilisateur qui joint un PC en devient administrateur" "Un utilisateur admin installe n'importe quoi, virus compris : passer ce réglage à « Aucun » dans Entra." }
    if ($DRP.localAdminPassword.isEnabled) { Ajouter "Postes" "LAPS activé dans Entra" "OK" "oui" }
    else { Ajouter "Postes" "LAPS activé dans Entra" "ROUGE" "non" "Sans LAPS, le mot de passe admin local est souvent le même partout : un PC piraté = tous les PC." }
} catch { Ajouter "Postes" "Réglages de jonction des PC" "GRIS" (Raison $_) }

# ---- 7. PC gérés : chiffrement, conformité, synchro, LAPS par PC
try {
    $PCs = @(Lire-Tout "$G1/deviceManagement/managedDevices?`$select=deviceName,operatingSystem,complianceState,isEncrypted,lastSyncDateTime,userPrincipalName,azureADDeviceId" | Where-Object { $_.operatingSystem -eq "Windows" })
    if ($PCs.Count -eq 0) { Ajouter "Postes" "PC Windows gérés par Intune" "ROUGE" "aucun PC Windows géré" "Les PC ne sont pas dans Intune : aucune règle de sécurité ne s'applique." }
    else {
        Ajouter "Postes" "PC Windows gérés par Intune" "OK" "$($PCs.Count) PC"
        $NonChiffres = @($PCs | Where-Object { -not $_.isEncrypted })
        if ($NonChiffres.Count) { Ajouter "Postes" "Chiffrement BitLocker" "ROUGE" "$($NonChiffres.Count)/$($PCs.Count) PC non chiffré(s)" "Un portable volé non chiffré = toutes les données lisibles." @($NonChiffres | ForEach-Object { $_.deviceName }) }
        else { Ajouter "Postes" "Chiffrement BitLocker" "OK" "tous les PC sont chiffrés" }
        $NonConf = @($PCs | Where-Object { $_.complianceState -ne "compliant" })
        if ($NonConf.Count) { Ajouter "Postes" "Conformité des PC" "ORANGE" "$($NonConf.Count)/$($PCs.Count) PC non conforme(s)" "Voir dans Intune ce qui manque sur ces PC." @($NonConf | ForEach-Object { "$($_.deviceName) ($($_.complianceState))" }) }
        else { Ajouter "Postes" "Conformité des PC" "OK" "tous les PC sont conformes" }
        $Muets = @($PCs | Where-Object { $_.lastSyncDateTime -and ([datetime]$_.lastSyncDateTime -lt (Get-Date).AddDays(-30)) })
        if ($Muets.Count) { Ajouter "Postes" "PC qui ne donnent plus de nouvelles" "ORANGE" "$($Muets.Count) PC sans synchronisation depuis 30 jours" "PC perdu, éteint ou cassé ? Il ne reçoit plus les mises à jour de sécurité." @($Muets | ForEach-Object { "$($_.deviceName) (dernier contact $(([datetime]$_.lastSyncDateTime).ToString('dd/MM/yyyy')))" }) }
        else { Ajouter "Postes" "PC qui ne donnent plus de nouvelles" "OK" "tous les PC se sont synchronisés dans les 30 derniers jours" }
        try {
            $Laps = @(Lire-Tout "$G1/directory/deviceLocalCredentials?`$select=deviceName,lastBackupDateTime")
            $AvecLaps = @($Laps | ForEach-Object { $_.deviceName })
            $SansLaps = @($PCs | Where-Object { $AvecLaps -notcontains $_.deviceName })
            if ($SansLaps.Count) { Ajouter "Postes" "Mot de passe admin local (LAPS) sauvegardé" "ROUGE" "$($SansLaps.Count)/$($PCs.Count) PC sans mot de passe LAPS dans Entra" "Créer une stratégie Windows LAPS dans Intune. Pour un PC joint à un domaine Active Directory, le mot de passe peut être sauvegardé dans l'AD local plutôt que dans Entra : le vérifier là-bas avant de conclure." @($SansLaps | ForEach-Object { $_.deviceName }) }
            else { Ajouter "Postes" "Mot de passe admin local (LAPS) sauvegardé" "OK" "tous les PC" }
        } catch { Ajouter "Postes" "Mot de passe admin local (LAPS) sauvegardé" "GRIS" (Raison $_) }
    }
} catch { Ajouter "Postes" "PC Windows gérés par Intune" "GRIS" (Raison $_) }

# ---- 8. Règles de conformité et mises à jour
try {
    $Comp = @(Lire-Tout "$GB/deviceManagement/deviceCompliancePolicies?`$select=displayName" | Where-Object { $_.'@odata.type' -match "windows10CompliancePolicy" })
    if ($Comp.Count) { Ajouter "Postes" "Règle de conformité Windows" "OK" "$($Comp.Count) règle(s)" "" @($Comp | ForEach-Object { $_.displayName }) }
    else { Ajouter "Postes" "Règle de conformité Windows" "ORANGE" "aucune" "Sans règle, Intune ne sait pas dire si un PC est à risque (non chiffré, sans antivirus...)." }
} catch { Ajouter "Postes" "Règle de conformité Windows" "GRIS" (Raison $_) }
try {
    $WU = @(Lire-Tout "$GB/deviceManagement/deviceConfigurations?`$select=displayName" | Where-Object { $_.'@odata.type' -match "windowsUpdateForBusinessConfiguration" })
    if ($WU.Count) { Ajouter "Postes" "Mises à jour Windows pilotées" "OK" "$($WU.Count) anneau(x) de mise à jour" "" @($WU | ForEach-Object { $_.displayName }) }
    else { Ajouter "Postes" "Mises à jour Windows pilotées" "ORANGE" "aucun anneau de mise à jour" "Chaque PC fait comme il veut : certains peuvent rester des mois sans correctif." }
} catch { Ajouter "Postes" "Mises à jour Windows pilotées" "GRIS" (Raison $_) }

# ---- 9. Licences inutilisées
try {
    if (-not $Skus) { throw $ErrSkus }
    $Libres = @($Skus | Where-Object { $_.capabilityStatus -eq "Enabled" -and ($_.prepaidUnits.enabled - $_.consumedUnits) -gt 0 -and $_.prepaidUnits.enabled -lt 10000 })
    $TotLibres = 0; $TotEssai = 0
    foreach ($S in $Libres) { $N = $S.prepaidUnits.enabled - $S.consumedUnits; $TotLibres += $N; if (EstEssai "$($S.skuId)") { $TotEssai += $N } }
    $TotPayees = $TotLibres - $TotEssai
    $Det = @($Libres | ForEach-Object {
        $Ligne = "{0} : {1} libre(s) sur {2}" -f (NomLicence $_.skuPartNumber), ($_.prepaidUnits.enabled - $_.consumedUnits), $_.prepaidUnits.enabled
        if (EstEssai "$($_.skuId)") { $Ligne += " ($(TexteEssai "$($_.skuId)"))" }
        elseif ($Essais.ContainsKey("$($_.skuId)")) { $Ligne += " (abonnement en partie d'essai : une partie des licences libres peut être payée)" }
        $Ligne })
    $NomCtl = "Licences non attribuées"
    $SansType = if ($ErrEssais) { " Le type des abonnements (essai ou payant) n'a pas pu être lu : une licence d'essai serait gratuite pour l'instant." } else { "" }
    if (-not $Libres.Count) { Ajouter "Licences" $NomCtl "OK" "aucune licence libre" }
    elseif ($TotPayees -eq 0) { Ajouter "Licences" $NomCtl "OK" "$TotLibres licence(s) libre(s), toutes d'essai (gratuites pour l'instant)" "Avant la fin de l'essai : n'acheter que les licences réellement utilisées." $Det }
    else {
        $Txt = "$TotPayees licence(s) libre(s) payée(s)" + $(if ($TotEssai) { ", plus $TotEssai d'essai (gratuites pour l'instant)" } else { "" })
        Ajouter "Licences" $NomCtl "ORANGE" $Txt ("Des licences payées chaque mois sans utilisateur : à réduire si personne n'arrive." + $SansType) $Det
    }
} catch { Ajouter "Licences" "Licences non attribuées" "GRIS" (Raison $_) }

# ---- 9b. Licences attribuées à des comptes désactivés
try {
    if (-not $Us) { $Us = @(Lire-Tout "$G1/users?`$select=id,userPrincipalName,accountEnabled,userType,assignedLicenses") }
    $NomParId = @{}; if ($Skus) { foreach ($S in $Skus) { $NomParId["$($S.skuId)"] = NomLicence $S.skuPartNumber } }
    $Bloques = @($Us | Where-Object { -not $_.accountEnabled -and $_.assignedLicenses.Count })
    $NbLic = 0; foreach ($U in $Bloques) { $NbLic += $U.assignedLicenses.Count }
    $NbEssai = 0; foreach ($U in $Bloques) { foreach ($A in $U.assignedLicenses) { if (EstEssai "$($A.skuId)") { $NbEssai++ } } }
    if ($Bloques.Count) {
        $DebutConseil = if ($NbEssai -eq $NbLic) { "Licences d'essai (gratuites pour l'instant) attribuées à des comptes bloqués" }
                 elseif ($NbEssai) { "Licences payées ($NbEssai d'essai, gratuites pour l'instant) pour des comptes bloqués" }
                 else { "Licences payées pour des comptes bloqués" }
        Ajouter "Licences" "Licences sur comptes désactivés" "ORANGE" "$($Bloques.Count) compte(s) désactivé(s) gardent $NbLic licence(s)" "$DebutConseil : les retirer (sauf besoin voulu, ex. boîte partagée de plus de 50 Go ou archivage)." @($Bloques | ForEach-Object {
            $L = @($_.assignedLicenses | ForEach-Object {
                $Nom = if ($NomParId.ContainsKey("$($_.skuId)")) { $NomParId["$($_.skuId)"] } else { "$($_.skuId)" }
                if (EstEssai "$($_.skuId)") { "$Nom ($(TexteEssai "$($_.skuId)"))" } else { $Nom } }) -join ", "
            "$($_.userPrincipalName) : $L" })
    } else { Ajouter "Licences" "Licences sur comptes désactivés" "OK" "aucun compte désactivé ne garde de licence" }
} catch { Ajouter "Licences" "Licences sur comptes désactivés" "GRIS" (Raison $_) }

# ---- 9c. Comptes sous licence qui ne se connectent plus depuis 30 jours (idée de Ludo1377)
try {
    if (-not $Us) { throw "liste des comptes non lue" }
    if (-not $AvecConnexion) { Ajouter "Licences" "Comptes sous licence inactifs (30 jours)" "GRIS" ("date de dernière connexion " + (Raison $ErrConnexion)) }
    else {
        $Il_y_a30 = (Get-Date).AddDays(-30)
        if (-not $NomParId) { $NomParId = @{}; if ($Skus) { foreach ($S in $Skus) { $NomParId["$($S.skuId)"] = NomLicence $S.skuPartNumber } } }
        $Dormants = @(); $NbPayes = 0; $Recents30 = 0
        foreach ($U in @($Us | Where-Object { $_.accountEnabled -and $_.userType -ne "Guest" -and $_.assignedLicenses.Count })) {
            if ($U.createdDateTime -and ([datetime]$U.createdDateTime -gt $Il_y_a30)) { $Recents30++; continue }   # compte récent : pas encore jugeable
            $Dates = @($U.signInActivity.lastSignInDateTime, $U.signInActivity.lastNonInteractiveSignInDateTime, $U.signInActivity.lastSuccessfulSignInDateTime) | Where-Object { $_ } | ForEach-Object { [datetime]$_ }
            $Der = $Dates | Sort-Object -Descending | Select-Object -First 1
            if ($Der -and $Der -ge $Il_y_a30) { continue }
            $Payee = @($U.assignedLicenses | Where-Object { -not (EstEssai "$($_.skuId)") }).Count -gt 0
            if ($Payee) { $NbPayes++ }
            $L = @($U.assignedLicenses | ForEach-Object {
                $Nom = if ($NomParId.ContainsKey("$($_.skuId)")) { $NomParId["$($_.skuId)"] } else { "$($_.skuId)" }
                if (EstEssai "$($_.skuId)") { "$Nom (essai)" } else { $Nom } }) -join ", "
            $Quand = if ($Der) { "dernière connexion le $($Der.ToString('dd/MM/yyyy')) ($([int]((Get-Date) - $Der).TotalDays) jours)" } else { "jamais connecté" }
            $Dormants += "$($U.userPrincipalName) : $Quand - $L"
        }
        if ($NbPayes) { Ajouter "Licences" "Comptes sous licence inactifs (30 jours)" "ORANGE" "$($Dormants.Count) compte(s) actif(s) avec licence sans connexion depuis 30 jours ou plus" "Faire le point avec le responsable : personne partie (bloquer le compte, retirer la licence), absence longue, ou compte technique (une licence est-elle vraiment utile ?). Chaque licence dormante est payée chaque mois." $Dormants }
        elseif ($Dormants.Count) { Ajouter "Licences" "Comptes sous licence inactifs (30 jours)" "OK" "$($Dormants.Count) compte(s) inactif(s) depuis 30 jours, avec seulement des licences d'essai (gratuites pour l'instant)" "Avant la fin de l'essai : ne pas acheter de licence pour ces comptes s'ils ne servent pas." $Dormants }
        else { Ajouter "Licences" "Comptes sous licence inactifs (30 jours)" "OK" ("aucun compte sous licence resté 30 jours sans connexion" + $(if ($Recents30) { " ($Recents30 compte(s) créé(s) il y a moins de 30 jours, pas encore jugé(s))" } else { "" })) }
    }
} catch { Ajouter "Licences" "Comptes sous licence inactifs (30 jours)" "GRIS" (Raison $_) }

# ---- 10. Licences en dépassement / abonnements en alerte
try {
    if (-not $Skus) { throw $ErrSkus }
    $Pb = @()
    foreach ($S in $Skus) {
        $Nom = NomLicence $S.skuPartNumber
        $Ach = [int]$S.prepaidUnits.enabled; $Uti = [int]$S.consumedUnits
        $Av = [int]$S.prepaidUnits.warning; $Su = [int]$S.prepaidUnits.suspended
        if ($Uti -gt ($Ach + $Av + $Su) -and ($Ach + $Av + $Su) -gt 0) { $Pb += "$Nom : $Uti attribuée(s) pour $($Ach + $Av + $Su) achetée(s) (dépassement de $($Uti - $Ach - $Av - $Su))" }
        if ($Av -gt 0) { $Pb += "$Nom : $Av licence(s) en période de grâce (abonnement expiré ou non renouvelé)" }
        if ($Su -gt 0) { $Pb += "$Nom : $Su licence(s) suspendue(s) (bientôt supprimées)" }
    }
    if ($Pb.Count) { Ajouter "Licences" "Licences en dépassement ou en alerte" "ROUGE" "$($Pb.Count) problème(s) de licences" "Des utilisateurs risquent de perdre l'accès à leur messagerie ou à leurs fichiers : vérifier la facturation dans le centre d'administration." $Pb }
    else { Ajouter "Licences" "Licences en dépassement ou en alerte" "OK" "aucun dépassement, aucun abonnement en alerte" }
} catch { Ajouter "Licences" "Licences en dépassement ou en alerte" "GRIS" (Raison $_) }

# ---- 11. Stockage SharePoint + OneDrive utilisé
function Taille([double]$O) { if ($O -ge 1TB) { "{0:N2} To" -f ($O / 1TB) } elseif ($O -ge 1GB) { "{0:N1} Go" -f ($O / 1GB) } else { "{0:N0} Mo" -f ($O / 1MB) } }
function Dernier-Stockage([string]$Rapport) {
    $R = Lire "$GB/reports/$Rapport(period='D7')?`$format=application/json"
    $L = @($R.value | Where-Object { $_.storageUsedInBytes -ne $null } | Sort-Object { [datetime]$_.reportDate } -Descending)
    if (-not $L.Count) { return $null }
    return $L[0]
}
try {
    $SP = Dernier-Stockage "getSharePointSiteUsageStorage"; $OD = Dernier-Stockage "getOneDriveUsageStorage"
    if (-not $SP -and -not $OD) { Ajouter "Stockage" "Stockage SharePoint + OneDrive" "GRIS" "aucune donnée de stockage (tenant récent : Microsoft met 2 à 3 jours à les produire)" }
    else {
        $OSP = if ($SP) { [double]$SP.storageUsedInBytes } else { 0 }; $OOD = if ($OD) { [double]$OD.storageUsedInBytes } else { 0 }
        $Date = if ($SP) { ([datetime]$SP.reportDate).ToString('dd/MM/yyyy') } else { ([datetime]$OD.reportDate).ToString('dd/MM/yyyy') }
        Ajouter "Stockage" "Stockage SharePoint + OneDrive" "OK" ("{0} utilisés au total (relevé Microsoft du {1})" -f (Taille ($OSP + $OOD)), $Date) "Le quota du tenant n'est pas lisible en lecture seule : le comparer dans le centre d'administration SharePoint > Stockage." @("SharePoint (sites et Teams) : $(Taille $OSP)", "OneDrive (tous les utilisateurs) : $(Taille $OOD)")
    }
} catch { Ajouter "Stockage" "Stockage SharePoint + OneDrive" "GRIS" (Raison $_) }

if (-not $Orchestre) { try { & { $WarningPreference = "SilentlyContinue"; Disconnect-MgGraph -ErrorAction SilentlyContinue 3>$null | Out-Null } } catch { } }

# ================= Rapport HTML =================
function E([string]$T) { [System.Net.WebUtility]::HtmlEncode($T) }
$NbOK = @($Res | Where-Object Etat -eq "OK").Count; $NbOr = @($Res | Where-Object Etat -eq "ORANGE").Count
$NbRo = @($Res | Where-Object Etat -eq "ROUGE").Count; $NbGr = @($Res | Where-Object Etat -eq "GRIS").Count
$Verdict = if ($NbRo) { "Des risques importants sont à corriger." } elseif ($NbOr) { "Bonne base, quelques points à améliorer." } else { "Très bonne configuration." }
$Lignes = ""
foreach ($Theme in @("Comptes", "Postes", "Licences", "Stockage")) {
    $Lignes += "<h2>$(E $Theme)</h2>"
    foreach ($R in @($Res | Where-Object Theme -eq $Theme)) {
        $Lib = @{ OK = "OK"; ORANGE = "À améliorer"; ROUGE = "Risque"; GRIS = "Non vérifiable" }[$R.Etat]
        $Det = ""
        if ($R.Detail.Count) { $Det = "<details><summary>Voir le détail ($($R.Detail.Count))</summary><ul>" + (($R.Detail | ForEach-Object { "<li>$(E $_)</li>" }) -join "") + "</ul></details>" }
        $Cons = if ($R.Conseil) { "<p class='cons'>$(E $R.Conseil)</p>" } else { "" }
        $Lignes += "<div class='c $($R.Etat)'><div class='t'><span class='b'>$Lib</span><b>$(E $R.Controle)</b></div><p>$(E $R.Constat)</p>$Cons$Det</div>"
    }
}
$Date = Get-Date -Format "dd/MM/yyyy HH:mm"
$Html = @"
<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Bilan 365 - $(E $NomOrg)</title>
<style>
body{font-family:'Segoe UI',Arial,sans-serif;background:#f4f6f9;color:#1d2733;margin:0}
header{background:#1F3A5F;color:#fff;padding:24px 32px}header h1{margin:0;font-size:26px}header p{margin:6px 0 0;opacity:.85}
main{max-width:900px;margin:0 auto;padding:24px 16px}
.score{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:8px}.score div{flex:1;min-width:120px;background:#fff;border-radius:10px;padding:14px;text-align:center;box-shadow:0 1px 3px rgba(0,0,0,.08)}
.score b{display:block;font-size:30px}.v b{color:#1e8e3e}.o b{color:#d97a00}.r b{color:#c62828}.g b{color:#777}
.verdict{font-size:18px;margin:16px 0}
h2{margin:28px 0 10px;font-size:20px;color:#1F3A5F}
.c{background:#fff;border-radius:10px;padding:14px 18px;margin:10px 0;border-left:6px solid #999;box-shadow:0 1px 3px rgba(0,0,0,.06)}
.c p{margin:6px 0}.c .cons{color:#444;font-style:italic}.t{display:flex;gap:10px;align-items:center}
.b{font-size:12px;font-weight:600;padding:3px 8px;border-radius:10px;color:#fff;background:#999;white-space:nowrap}
.OK{border-color:#1e8e3e}.OK .b{background:#1e8e3e}.ORANGE{border-color:#d97a00}.ORANGE .b{background:#d97a00}
.ROUGE{border-color:#c62828}.ROUGE .b{background:#c62828}.GRIS .b{background:#888}
details{margin-top:6px}summary{cursor:pointer;color:#1F3A5F}ul{margin:6px 0 0 18px;padding:0}
footer{max-width:900px;margin:0 auto;padding:16px;color:#666;font-size:13px;border-top:1px solid #dde}
a{color:#1F3A5F}
</style></head><body>
<header><h1>Bilan 365 - $(E $NomOrg)</h1><p>Tenant $(E $Domaine) - analysé le $Date par $(E $Compte) - lecture seule, rien n'a été modifié</p></header>
<main>
<div class="score"><div class="v"><b>$NbOK</b>OK</div><div class="o"><b>$NbOr</b>À améliorer</div><div class="r"><b>$NbRo</b>Risques</div><div class="g"><b>$NbGr</b>Non vérifiables</div></div>
<p class="verdict">$Verdict</p>
$Lignes
</main>
<footer>Bilan 365 v1.4.5 (gratuit) - Pactio. Pour corriger ces points en une fois (BitLocker, LAPS, administrateurs, OneDrive, sécurité, imprimantes) : <a href="https://pactiofr.gumroad.com">pactiofr.gumroad.com</a>.<br>Ce bilan donne une photographie à la date indiquée ; il ne remplace pas un audit complet.</footer>
<p><small>&copy; 2026 S&eacute;bastien Mastain</small></p></body></html>
"@
$DossierSortie = if ($Orchestre) { (Get-Location).Path } else { [Environment]::GetFolderPath("Desktop") }
$Sortie = Join-Path $DossierSortie ("Bilan365_{0}_{1}.html" -f ($Domaine -replace '[^\w\.-]', '_'), (Get-Date -Format "yyyy-MM-dd_HH-mm"))
[System.IO.File]::WriteAllText($Sortie, $Html, (New-Object System.Text.UTF8Encoding($true)))
Write-Host ""
Write-Host ("Résultat : {0} OK, {1} à améliorer, {2} risque(s), {3} non vérifiable(s)" -f $NbOK, $NbOr, $NbRo, $NbGr) -ForegroundColor Cyan
Write-Host "Rapport : $Sortie" -ForegroundColor Cyan
if (-not $Orchestre) { Start-Process $Sortie }
