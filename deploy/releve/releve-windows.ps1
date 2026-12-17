<#
Releve d'inventaire en LECTURE SEULE pour Windows (PowerShell 5.1 ou plus).
N'ecrit rien sur le systeme, n'ouvre aucune connexion reseau : tout part sur la sortie standard.

Usage (console PowerShell, par exemple via le bastion) :
    powershell -NoProfile -ExecutionPolicy Bypass -File .\releve-windows.ps1
    powershell -NoProfile -ExecutionPolicy Bypass -File .\releve-windows.ps1 -Tout   (tous les logiciels)

La sortie est du YAML a coller dans la liste "components" de l'equipement (inventory/assets/*.yml).
Par defaut, seuls les logiciels de la liste $Courants sont repris ; -Tout reprend tout.
#>
param([switch]$Tout)

$ErrorActionPreference = 'Stop'
$Courants = @('SQL Server', 'IIS', 'Apache', 'Tomcat', 'Java', 'OpenSSL', 'OpenSSH', 'PuTTY', 'WinSCP', 'Python',
              'Wonderware', 'WinCC', 'Ignition', 'FactoryTalk', 'TIA Portal', 'STEP 7', 'Citect', 'iFIX', 'AVEVA',
              'PI ', 'Historian', 'VMware', 'Veeam', 'Adobe', 'Chrome', 'Firefox', '7-Zip', 'Notepad++')

function Slug([string]$s) { (($s.ToLower()) -replace '[^a-z0-9._-]+', '-').Trim('-') }
function Q([string]$s) { '"' + ($s -replace '\\', '\\' -replace '"', '\"') + '"' }

$today = Get-Date -Format 'yyyy-MM-dd'
$host_name = $env:COMPUTERNAME
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$ubr = $cv.UBR
$display = $cv.DisplayVersion
if (-not $display) { $display = $cv.ReleaseId }
$build = "$($os.Version)" + $(if ($ubr) { ".$ubr" } else { '' })

if ($os.Caption -match 'Server\s+(\d{4})') { $product = 'windows_server'; $version = $Matches[1] }
elseif ($os.Caption -match 'Windows\s+(10|11)') { $product = 'windows_' + $Matches[1]; $version = $display }
else { $product = 'windows'; $version = $os.Version }

"# Releve de $host_name le $today par releve-windows.ps1 (lecture seule)."
"# Completer vendor (editeur) pour les logiciels : il est a null tant qu'il n'est pas confirme."
"# Coller sous 'components:' de l'equipement concerne."
'components:'
$osNote = Q("$($os.Caption), build $build")
"  - { id: os, type: os, vendor: microsoft, product: $product, version: $(Q "$version"), source: script, confidence: confirmed, observed: $today, note: $osNote }"

# Logiciels installes : lecture des cles de desinstallation du registre (pas de Win32_Product, qui peut declencher des reparations MSI).
$keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
          'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
$apps = foreach ($k in $keys) {
    Get-ItemProperty -Path $k -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -and -not $_.SystemComponent } |
        Select-Object DisplayName, DisplayVersion, Publisher
}
$apps = $apps | Sort-Object DisplayName, DisplayVersion -Unique
$used = @{}
foreach ($a in $apps) {
    if (-not $Tout) {
        $keep = $false
        foreach ($c in $Courants) { if ($a.DisplayName -like "*$c*") { $keep = $true; break } }
        if (-not $keep) { continue }
    }
    $short = ($a.DisplayName -replace '\s*\(.*?\)', '' -replace '\s+v?\d[\d.]*.*$', '').Trim()
    if (-not $short) { $short = $a.DisplayName }
    $id = Slug $short
    if ($id.Length -gt 60) { $id = $id.Substring(0, 60).Trim('-') }
    if ($used.ContainsKey($id)) { $used[$id]++; $id = "$id-$($used[$id])" } else { $used[$id] = 1 }
    $ver = if ($a.DisplayVersion) { Q "$($a.DisplayVersion)" } else { 'null' }
    $pub = if ($a.Publisher) { $a.Publisher } else { 'inconnu' }
    "  - { id: $id, type: application, vendor: null, product: $id, version: $ver, source: script, confidence: confirmed, observed: $today, note: $(Q "editeur declare : $pub ; nom exact : $($a.DisplayName)") }"
}

# Correctifs installes (lecture du service WMI/CIM, comme Get-HotFix) : en commentaire, pour le rapport et le controle.
''
'# Correctifs Windows installes (KB), du plus recent au plus ancien :'
Get-CimInstance -ClassName Win32_QuickFixEngineering |
    Sort-Object { if ($_.InstalledOn) { [datetime]$_.InstalledOn } else { [datetime]'1970-01-01' } } -Descending |
    ForEach-Object { "#   $($_.HotFixID)  $(if ($_.InstalledOn) { ([datetime]$_.InstalledOn).ToString('yyyy-MM-dd') } else { 'date inconnue' })" }
