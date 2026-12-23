param(
    [string]$OutputPath = '.\windows-events.jsonl',
    [ValidateRange(1, 720)][int]$Hours = 24,
    [ValidateRange(1, 10000)][int]$MaxEvents = 1000,
    [switch]$CheckOnly,
    [ValidateSet('Security', 'System')][string]$LogName = 'Security'
)
$ErrorActionPreference = 'Stop'
if ($CheckOnly -and $PSBoundParameters.ContainsKey('OutputPath')) {
    throw 'CheckOnly does not write a file. Omit OutputPath.'
}
if ($CheckOnly -and -not $PSBoundParameters.ContainsKey('MaxEvents')) { $MaxEvents = 100 }
if ($LogName -eq 'System' -and -not $CheckOnly) { throw 'System is available for check-only validation.' }
if (-not $CheckOnly -and (Test-Path -LiteralPath $OutputPath)) { throw 'Choose a new output file.' }

# Restrict the fields we read. Never render free-form Windows messages or export raw XML.
function ConvertTo-AlertLanternEvent {
    param($Record)
    [xml]$eventXml = $Record.ToXml()
    $fields = @{}
    foreach ($field in $eventXml.Event.EventData.Data) {
        if ($field.Name) { $fields[[string]$field.Name] = [string]$field.'#text' }
    }
    $utc = $Record.TimeCreated.ToUniversalTime()
    $account = $fields['TargetUserName']
    if (-not $account -and $Record.Id -eq 4688) { $account = $fields['SubjectUserName'] }
    $event = @{
        timestamp = $utc.ToString('o')
        source = 'windows'; host = $Record.MachineName; event_id = $Record.Id
        provider = $Record.ProviderName; channel = $LogName
        user = $account; src_ip = $fields['IpAddress']
        process = $fields['NewProcessName']; command = $fields['CommandLine']
        message = "Windows $LogName event $($Record.Id)"
        idempotency_key = "windows-$($Record.MachineName)-$($Record.RecordId)-$($utc.Ticks)"
    }
    if ($Record.Id -eq 4688) {
        # Event 4688 names the new process NewProcessId and the program that started it ProcessId.
        $event.parent_process = $fields['ParentProcessName']
        $event.process_id = $fields['NewProcessId']; $event.parent_process_id = $fields['ProcessId']
    }
    foreach ($name in 'TargetSid','ServiceFileName','ImagePath') {
        if ($fields[$name]) { $event[$name] = $fields[$name] }
    }
    $event | ConvertTo-Json -Compress
}

$filter = @{LogName=$LogName; StartTime=(Get-Date).AddHours(-$Hours)}
if ($LogName -eq 'Security') { $filter.Id = 4624, 4625, 4688, 1102, 4697, 4728, 4732, 4756 }
$readCount = 0
try {
    $records = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents | ForEach-Object {
        $readCount += 1
        ConvertTo-AlertLanternEvent -Record $_
    })
} catch {
    throw "Cannot read $LogName. Check access and event availability. Records read: $readCount."
}
if ($CheckOnly) {
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    $records | python -I -S -B (Join-Path $PSScriptRoot 'review.py')
    if ($LASTEXITCODE -ne 0) { throw 'Offline verification failed.' }
} else {
    $records | Out-File -LiteralPath $OutputPath -Encoding utf8 -NoClobber
    Write-Host 'Security events exported locally. Review the file before forwarding it.'
}
