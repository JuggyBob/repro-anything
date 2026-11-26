$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root

$expectedModel = 'opencode-go/hy4-flash-free#high'
$currentContractVersion = '1.1.0'
$grandfatheredContractVersions = @('1.0.0','1.1.0')
if ($env:CHECK_HANDOFFS_CONTRACT_VERSION -and $env:CHECK_HANDOFFS_CONTRACT_VERSION -ne $currentContractVersion) {
    Write-Output "DEFECT: wrapper contract version $($env:CHECK_HANDOFFS_CONTRACT_VERSION) does not match $currentContractVersion"
    exit 1
}
$requiredKeys = @(
    'role','wave','model','sessionID','headSha','contractVersion',
    'status','ownerGlob','inputsSha256','files','commands',
    'evidenceFingerprint','evidence','openRequests'
)
$scalarKeys = @(
    'role','wave','model','sessionID','headSha','contractVersion',
    'status','evidenceFingerprint'
)
$defects = [System.Collections.Generic.List[string]]::new()

function Unquote([string] $value) {
    if ($null -eq $value) { return $null }
    $value = $value.Trim()
    if ($value.Length -lt 2) { return $value }
    if ($value.StartsWith("'") -and $value.EndsWith("'")) {
        return $value.Substring(1, $value.Length - 2).Replace("''", "'")
    }
    if ($value.StartsWith('"') -and $value.EndsWith('"')) {
        $inner = $value.Substring(1, $value.Length - 2)
        $inner = $inner.Replace('\\', '\').Replace('\"', '"')
        return $inner
    }
    return $value
}

function Get-Frontmatter([string] $path) {
    $lines = [IO.File]::ReadAllLines($path)
    if ($lines.Count -lt 2 -or $lines[0] -ne '---') { throw 'missing opening frontmatter fence' }
    $end = [Array]::IndexOf($lines, '---', 1)
    if ($end -lt 1) { throw 'missing closing frontmatter fence' }
    return ($lines[1..($end - 1)] -join "`n")
}

function Get-FmValue([string] $fm, [string] $key) {
    $m = [regex]::Match($fm, '(?m)^' + [regex]::Escape($key) + ':\s*(.*)$')
    if (-not $m.Success) { return $null }
    return Unquote $m.Groups[1].Value
}

function Get-FmBlock([string] $fm, [string] $startKey) {
    $pattern = '(?ms)^' + [regex]::Escape($startKey) + ':[ \t]*\r?\n?(.*?)(?=^[A-Za-z][A-Za-z0-9]*:|\z)'
    $m = [regex]::Match($fm, $pattern)
    if (-not $m.Success) { return '' }
    return $m.Groups[1].Value
}

function Get-FmList([string] $fm, [string] $key) {
    $block = Get-FmBlock $fm $key
    $items = [System.Collections.Generic.List[string]]::new()
    if ($block.Trim() -eq '[]') { return @() }
    foreach ($m in [regex]::Matches($block, '(?m)^  - (.*)$')) {
        $items.Add((Unquote $m.Groups[1].Value))
    }
    return $items.ToArray()
}

function Get-FmMap([string] $fm, [string] $key) {
    $block = Get-FmBlock $fm $key
    $map = [ordered]@{}
    foreach ($m in [regex]::Matches($block, '(?m)^  ([^\s-][^:]*):\s*(.*)$')) {
        $map[$m.Groups[1].Value.Trim()] = Unquote $m.Groups[2].Value
    }
    return $map
}

function Get-FmStructured([string] $fm, [string] $key) {
    $block = Get-FmBlock $fm $key
    if ($block -match '(?m)^  - ') { return ,(Get-FmList $fm $key) }
    if ($block -match '(?m)^  [^\s-][^:]*:') { return ,(Get-FmMap $fm $key) }
    return Unquote (Get-FmValue $fm $key)
}

function Get-FmCommands([string] $fm) {
    $block = Get-FmBlock $fm 'commands'
    $commands = [System.Collections.Generic.List[object]]::new()
    $current = $null
    $pending = $false
    foreach ($line in ($block -split "`n")) {
        $m = [regex]::Match($line, '^\s*- command:\s*(.*)$')
        if ($m.Success) {
            if ($null -ne $current) { $commands.Add($current) }
            $value = $m.Groups[1].Value.Trim()
            $current = [pscustomobject]@{ command = ''; exitCode = $null; logPath = '' }
            $pending = $false
            if ($value -in @('>-','>','|-','|')) { $pending = $true }
            else { $current.command = Unquote $value }
            continue
        }
        if ($pending -and $line -match '^      (.*)$') {
            $text = $Matches[1]
            if ($current.command -eq '') { $current.command = $text }
            else { $current.command += "`n" + $text }
            continue
        }
        if ($null -eq $current) { continue }
        if ($line -match '^\s*exitCode:\s*(\d+)') { $current.exitCode = [int]$Matches[1]; continue }
        if ($line -match '^\s*logPath:\s*(\S+)') { $current.logPath = Unquote $Matches[1] }
    }
    if ($null -ne $current) { $commands.Add($current) }
    return $commands.ToArray()
}

function Get-FmEvidence([string] $fm) {
    $block = Get-FmBlock $fm 'evidence'
    $items = [System.Collections.Generic.List[string]]::new()
    $current = $null
    foreach ($line in ($block -split "`n")) {
        $m = [regex]::Match($line, '^\s*-\s+(.*)$')
        if ($m.Success) {
            if ($null -ne $current) { $items.Add("o:$($current.path)|$($current.sha256)|$($current.bytes)"); $current = $null }
            $value = $m.Groups[1].Value.Trim()
            if ($value -match '^path:\s*(.*)$') {
                $current = [pscustomobject]@{ path = Unquote $Matches[1]; sha256 = ''; bytes = '' }
            } else {
                $items.Add("s:$(Unquote $value)")
            }
            continue
        }
        if ($null -ne $current) {
            if ($line -match '^\s+sha256:\s*(.*)$') { $current.sha256 = Unquote $Matches[1]; continue }
            if ($line -match '^\s+bytes:\s*(.*)$') { $current.bytes = Unquote $Matches[1] }
        }
    }
    if ($null -ne $current) { $items.Add("o:$($current.path)|$($current.sha256)|$($current.bytes)") }
    return $items.ToArray()
}

function Get-ReceiptEvidence($receipt) {
    $items = [System.Collections.Generic.List[string]]::new()
    foreach ($item in @($receipt.evidence)) {
        if ($item -is [string]) { $items.Add("s:$item") }
        else { $items.Add("o:$($item.path)|$($item.sha256)|$($item.bytes)") }
    }
    return $items.ToArray()
}

function Get-OpenRequestIds([string] $fm) {
    if ($fm -match '(?m)^openRequests:\s*\[\]\s*(?:\r?\n|$)') { return @() }
    $block = Get-FmBlock $fm 'openRequests'
    $ids = [System.Collections.Generic.List[string]]::new()
    foreach ($m in [regex]::Matches($block, '(?m)^\s*-\s+(\S.*)$')) {
        $ids.Add((Unquote $m.Groups[1].Value))
    }
    return $ids.ToArray()
}

function Test-Equal([string] $a, [string] $b) { return ([string]$a -ceq [string]$b) }

function Test-StructuredMirror($structured, $receiptValue) {
    if ($null -eq $receiptValue) { return $false }
    if ($structured -is [System.Collections.IDictionary]) {
        foreach ($key in $structured.Keys) {
            $prop = $receiptValue.PSObject.Properties[$key]
            if ($null -eq $prop) { return $false }
            if (-not (Test-Equal ([string]$structured[$key]) ([string]$prop.Value))) { return $false }
        }
        return $true
    }
    if ($structured -is [array]) {
        $values = @($receiptValue)
        if ($structured.Count -ne $values.Count) { return $false }
        for ($i = 0; $i -lt $structured.Count; $i++) {
            if (-not (Test-Equal ([string]$structured[$i]) ([string]$values[$i]))) { return $false }
        }
        return $true
    }
    return (Test-Equal ([string]$structured) ([string]$receiptValue))
}

$handoffs = @()
foreach ($waveDir in (Get-ChildItem -LiteralPath (Join-Path $root 'handoff') -Directory | Where-Object { $_.Name -match '^W\d' })) {
    $handoffs += @(Get-ChildItem -LiteralPath $waveDir.FullName -Filter '*.done.md' -File -ErrorAction SilentlyContinue)
}
$handoffs = @($handoffs | Sort-Object FullName)

foreach ($handoffFile in $handoffs) {
    $relative = $handoffFile.FullName.Substring($root.Length + 1).Replace('\','/')
    $isLocation = ($handoffFile.Name -eq 'location.done.md')
    try { $fm = Get-Frontmatter $handoffFile.FullName }
    catch { $defects.Add("${relative}: $($_.Exception.Message)"); continue }

    foreach ($key in $requiredKeys) {
        $count = [regex]::Matches($fm, '(?m)^' + [regex]::Escape($key) + ':').Count
        if ($count -ne 1) { $defects.Add("${relative}: required key $key appears $count times") }
    }

    $role = Get-FmValue $fm 'role'
    $wave = Get-FmValue $fm 'wave'
    $model = Get-FmValue $fm 'model'
    $contractVersion = Get-FmValue $fm 'contractVersion'
    $headSha = Get-FmValue $fm 'headSha'
    $status = Get-FmValue $fm 'status'
    $fmFingerprint = Get-FmValue $fm 'evidenceFingerprint'

    if ($wave -eq 'W0' -or $wave -like 'W1*') {
        if ($grandfatheredContractVersions -notcontains $contractVersion) {
            $defects.Add("${relative}: W0/W1 contractVersion must be 1.0.0 or 1.1.0, found $contractVersion")
        }
    } elseif ($contractVersion -ne $currentContractVersion) {
        $defects.Add("${relative}: W2+ contractVersion must be $currentContractVersion, found $contractVersion")
    }

    if ($wave -ne 'W0' -and $model -ne $expectedModel) {
        $defects.Add("${relative}: expected model $expectedModel, found $model")
    }

    if ($headSha -notmatch '^[0-9a-f]{40}$') {
        $defects.Add("${relative}: malformed headSha $headSha")
    } else {
        & git cat-file -e "$headSha^{commit}"
        if ($LASTEXITCODE -ne 0) { $defects.Add("${relative}: headSha does not resolve to a commit") }
        else {
            & git merge-base --is-ancestor $headSha HEAD
            if ($LASTEXITCODE -ne 0) { $defects.Add("${relative}: headSha is not an ancestor of HEAD") }
        }
    }

    $receipt = $null
    if (-not $isLocation) {
        $receiptPath = Join-Path $root ("handoff/receipts/$wave/$role.json")
        if (-not (Test-Path -LiteralPath $receiptPath)) {
            $defects.Add("${relative}: receipt $receiptPath is missing")
        } else {
            try { $receipt = Get-Content -Raw -LiteralPath $receiptPath | ConvertFrom-Json }
            catch { $defects.Add("${relative}: receipt is not valid JSON") }
        }
    }

    if ($null -ne $receipt) {
        foreach ($key in $scalarKeys) {
            $fv = Get-FmValue $fm $key
            $prop = $receipt.PSObject.Properties[$key]
            if ($null -eq $prop) { $defects.Add("${relative}: receipt lacks $key"); continue }
            if (-not (Test-Equal $fv ([string]$prop.Value))) { $defects.Add("${relative}: receipt $key mismatch") }
        }
        foreach ($key in @('ownerGlob','inputsSha256')) {
            $structured = Get-FmStructured $fm $key
            $prop = $receipt.PSObject.Properties[$key]
            if (-not (Test-StructuredMirror $structured $prop.Value)) {
                $defects.Add("${relative}: receipt $key mismatch")
            }
        }

        $fFiles = @(Get-FmList $fm 'files')
        if (-not (Test-StructuredMirror $fFiles $receipt.files)) { $defects.Add("${relative}: files mirror mismatch") }

        $fEvidence = @(Get-FmEvidence $fm)
        $rEvidence = @(Get-ReceiptEvidence $receipt)
        if ($fEvidence.Count -ne $rEvidence.Count) { $defects.Add("${relative}: evidence count mismatch") }
        else {
            for ($i = 0; $i -lt $fEvidence.Count; $i++) {
                if (-not (Test-Equal $fEvidence[$i] $rEvidence[$i])) { $defects.Add("${relative}: evidence[$i] mismatch") }
            }
        }

        $fCommands = @(Get-FmCommands $fm)
        $rCommands = @($receipt.commands)
        if ($fCommands.Count -ne $rCommands.Count) { $defects.Add("${relative}: commands count mismatch") }
        else {
            for ($i = 0; $i -lt $fCommands.Count; $i++) {
                if (-not (Test-Equal $fCommands[$i].command ([string]$rCommands[$i].command))) { $defects.Add("${relative}: commands[$i].command mismatch") }
                if ([int]$fCommands[$i].exitCode -ne [int]$rCommands[$i].exitCode) { $defects.Add("${relative}: commands[$i].exitCode mismatch") }
                if (-not (Test-Equal $fCommands[$i].logPath ([string]$rCommands[$i].logPath))) { $defects.Add("${relative}: commands[$i].logPath mismatch") }
            }
        }
    }

    if ($null -ne $receipt) {
        $fingerprintCommands = @($receipt.commands | ForEach-Object { [string]$_.command })
        $fingerprintExits = @($receipt.commands | ForEach-Object { [int]$_.exitCode })
        $fingerprintPaths = @($receipt.commands | ForEach-Object { [string]$_.logPath })
        $rCommands = @($receipt.commands)
    } else {
        $fc = @(Get-FmCommands $fm)
        $fingerprintCommands = @($fc | ForEach-Object { [string]$_.command })
        $fingerprintExits = @($fc | ForEach-Object { [int]$_.exitCode })
        $fingerprintPaths = @($fc | ForEach-Object { [string]$_.logPath })
        $rCommands = $fc
    }

    $fingerprintBytes = @()
    for ($i = 0; $i -lt $fingerprintPaths.Count; $i++) {
        $logPath = $fingerprintPaths[$i]
        $fullLog = Join-Path $root $logPath
        if (-not (Test-Path -LiteralPath $fullLog)) {
            $defects.Add("${relative}: log $logPath is missing")
            $fingerprintBytes += 0
            continue
        }
        $item = Get-Item -LiteralPath $fullLog
        $fingerprintBytes += [int64]$item.Length
        $logBytesProp = $rCommands[$i].PSObject.Properties['logBytes']
        if ($null -ne $logBytesProp -and [int]$logBytesProp.Value -ne [int64]$item.Length) {
            $defects.Add("${relative}: logBytes[$i] mismatch")
        }
        $lines = [IO.File]::ReadAllLines($fullLog)
        if ($lines.Count -gt 200) { $defects.Add("${relative}: log $logPath has $($lines.Count) lines") }
        $text = [IO.File]::ReadAllText($fullLog)
        if ($text -match '(?i)(BEGIN .*PRIVATE KEY|sk-[A-Za-z0-9]|ghp_|AKIA)') {
            $defects.Add("${relative}: log $logPath contains a secret-shaped string")
        }
    }

    $payload = [ordered]@{
        commands = $fingerprintCommands
        exitCodes = $fingerprintExits
        logBytes = $fingerprintBytes
        logPaths = $fingerprintPaths
    }
    $opts = [System.Text.Json.JsonSerializerOptions]::new()
    $opts.Encoder = [System.Text.Encodings.Web.JavaScriptEncoder]::UnsafeRelaxedJsonEscaping
    $opts.WriteIndented = $false
    $canonical = [System.Text.Json.JsonSerializer]::Serialize($payload, $opts)
    $digest = [BitConverter]::ToString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($canonical))).Replace('-', '').ToLowerInvariant()
    if ($digest -ne [string]$fmFingerprint) { $defects.Add("${relative}: handoff fingerprint does not recompute") }
    if ($null -ne $receipt -and $digest -ne [string]$receipt.evidenceFingerprint) {
        $defects.Add("${relative}: receipt fingerprint does not recompute")
    }

    $openRequests = @(Get-OpenRequestIds $fm)
    foreach ($id in $openRequests) {
        if ($id -notmatch '^(DECISION|BUG)-[A-Za-z0-9-]+$') { $defects.Add("${relative}: malformed openRequest $id"); continue }
        if (-not (Test-Path -LiteralPath (Join-Path $root "orchestration/$id.md"))) {
            $defects.Add("${relative}: openRequest $id has no orchestration file")
        }
    }
    if ($status -eq 'DONE' -and @($defects | Where-Object { $_ -like "${relative}: openRequest*" }).Count -gt 0) {
        $defects.Add("${relative}: DONE with invalid openRequests")
    }

    if (@($defects | Where-Object { $_ -like "${relative}: *" }).Count -eq 0) {
        Write-Output "${relative}: VALID"
    } else {
        Write-Output "${relative}: INVALID"
    }
}

if ($defects.Count -gt 0) {
    foreach ($defect in $defects) { Write-Output "DEFECT: $defect" }
    exit 1
}

Write-Output "model_pin=$expectedModel"
Write-Output 'required_keys=unique'
Write-Output 'headSha=resolved_and_ancestor'
Write-Output 'fingerprint=JCS_recomputed'
Write-Output 'logs=existent_and_at_most_200_lines'
Write-Output 'receipts=mirrored'
Write-Output 'W0=grandfathered_for_model_only'
Write-Output "contract_version=W0/W1 1.0.0 grandfathered; W2+ $currentContractVersion required"
Write-Output 'check-handoffs=valid'
