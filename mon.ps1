<#
.SYNOPSIS
    Reports sign-in success / failure counts for the members of one or more Entra ID groups,
    using the SigninLogs table in a Log Analytics (Microsoft Sentinel) workspace.

.DESCRIPTION
    1. Resolves the (transitive) user members of the supplied Entra ID group(s) via Microsoft Graph.
    2. Queries SigninLogs (and optionally AADNonInteractiveUserSignInLogs) in the workspace for
       those users over a configurable period.
    3. Outputs one row per user with SuccessCount / FailedCount and MfaSuccessCount / MfaFailedCount
       (users with no sign-ins show 0).

    A sign-in is counted as a success when ResultType == "0"; every other ResultType is a failure
    (this includes interrupts such as 50074 "MFA required" and 50140 "keep me signed in").

    MFA success = a successful sign-in (ResultType "0") where AuthenticationRequirement was
    "multiFactorAuthentication". This includes sign-ins where MFA was satisfied by an existing
    MFA claim in the token, not only fresh prompts.
    MFA failed  = a sign-in whose ResultType is in -MfaFailureCodes (default 500121, 50158, 50088).
    The 50074 / 50076 "MFA required" interrupts are not counted as MFA failures, because they are
    normally followed by the MFA prompt itself.

.PARAMETER GroupId
    Object ID(s) of the Entra ID group(s) whose members should be checked. Nested groups are expanded.
    Use either -GroupId or -User.

.PARAMETER User
    UPN(s) of individual user(s) to check instead of a group, e.g. -User 'jane@contoso.com'.

.PARAMETER WorkspaceId
    The Log Analytics workspace ID (the "Workspace ID" GUID on the workspace overview, not the resource ID).

.PARAMETER Lookback
    How far back from now to search. Default '7d'. Ignored if -StartTime is used.
    Accepts a number plus a unit, which can be combined:
        m = minutes, h = hours, d = days, w = weeks      e.g. '30m', '12h', '7d', '2w', '1d12h'
    A plain number is treated as days ('14' = 14 days), and a .NET TimeSpan string also works ('1.12:00:00').

.PARAMETER StartTime / EndTime
    Explicit search window (local time is converted to UTC). EndTime defaults to now.

.PARAMETER IncludeNonInteractive
    Also include AADNonInteractiveUserSignInLogs (token refreshes, background app sign-ins, etc.).

.PARAMETER MfaFailureCodes
    ResultType codes counted as MFA failures. Default:
        500121 - Authentication failed during strong authentication request (denied / timed out / wrong code)
        50158  - External security challenge (e.g. third-party MFA / custom control) not satisfied
        50088  - Limit on telecom MFA calls reached

.PARAMETER OutputCsv
    Optional path to export the results as CSV.

.PARAMETER PassThru
    Emit the result objects to the pipeline, e.g. $r = .\mon.ps1 ... -PassThru

.PARAMETER TenantId
    Optional tenant ID used when connecting to Graph / Azure.

.EXAMPLE
    .\mon.ps1 -GroupId 'a1b2c3d4-...' -WorkspaceId 'e5f6...' -Lookback 12h

.EXAMPLE
    .\mon.ps1 -User 'jane@contoso.com' -WorkspaceId 'e5f6...' -Lookback 24h

.EXAMPLE
    .\mon.ps1 -GroupId 'a1b2...','c3d4...' -WorkspaceId 'e5f6...' -StartTime '2026-11-01' -EndTime '2026-11-15' -IncludeNonInteractive -OutputCsv .\signins.csv

.NOTES
    Requires modules: Microsoft.Graph.Groups, Microsoft.Graph.Users, Az.Accounts, Az.OperationalInsights
        Install-Module Microsoft.Graph.Groups, Microsoft.Graph.Users, Az.Accounts, Az.OperationalInsights -Scope CurrentUser
    Permissions: Graph GroupMember.Read.All + User.Read.All; Log Analytics Reader (or Sentinel Reader) on the workspace.
#>
[CmdletBinding(DefaultParameterSetName = 'Lookback')]
param(
    [string[]]$GroupId,

    [string[]]$User,

    [Parameter(Mandatory)]
    [string]$WorkspaceId,

    [Parameter(ParameterSetName = 'Lookback')]
    [string]$Lookback = '7d',

    [Parameter(ParameterSetName = 'Range', Mandatory)]
    [datetime]$StartTime,

    [Parameter(ParameterSetName = 'Range')]
    [datetime]$EndTime = (Get-Date),

    [switch]$IncludeNonInteractive,

    [string[]]$MfaFailureCodes = @('500121', '50158', '50088'),

    [string]$OutputCsv,

    [string]$TenantId,

    # Number of user IDs per KQL query (keeps query text well under service limits)
    [ValidateRange(50, 2000)]
    [int]$BatchSize = 500,

    # Also emit the result objects to the pipeline (for piping / capturing in a variable)
    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'

if ([bool]$GroupId -eq [bool]$User) {
    throw 'Specify either -GroupId or -User (but not both).'
}

function ConvertTo-LookbackTimeSpan {
    param([Parameter(Mandatory)][string]$Value)

    $v = $Value.Trim().ToLowerInvariant()

    # Plain number = days
    if ($v -match '^\d+(\.\d+)?$') { $span = [timespan]::FromDays([double]$v) }
    # One or more <number><unit> pairs, e.g. 30m, 12h, 7d, 2w, 1d12h
    elseif ($v -match '^(\s*\d+(\.\d+)?\s*[mhdw]\s*)+$') {
        $span = [timespan]::Zero
        foreach ($m in [regex]::Matches($v, '(\d+(?:\.\d+)?)\s*([mhdw])')) {
            $n = [double]$m.Groups[1].Value
            $span += switch ($m.Groups[2].Value) {
                'm' { [timespan]::FromMinutes($n) }
                'h' { [timespan]::FromHours($n) }
                'd' { [timespan]::FromDays($n) }
                'w' { [timespan]::FromDays($n * 7) }
            }
        }
    }
    else {
        $parsed = [timespan]::Zero
        if (-not [timespan]::TryParse($Value, [ref]$parsed)) {
            throw "Invalid -Lookback value '$Value'. Use e.g. '30m', '12h', '7d', '2w', '1d12h' or a TimeSpan like '1.12:00:00'."
        }
        $span = $parsed
    }

    if ($span -le [timespan]::Zero)        { throw "-Lookback must be greater than zero." }
    if ($span -gt [timespan]::FromDays(730)) { throw "-Lookback cannot exceed 730 days." }
    return $span
}

#region Modules / connections
foreach ($m in 'Microsoft.Graph.Groups', 'Microsoft.Graph.Users', 'Az.Accounts', 'Az.OperationalInsights') {
    if (-not (Get-Module -ListAvailable -Name $m)) {
        throw "Required module '$m' is not installed. Run: Install-Module $m -Scope CurrentUser"
    }
}
Import-Module Microsoft.Graph.Groups, Microsoft.Graph.Users, Az.Accounts, Az.OperationalInsights

if (-not (Get-MgContext)) {
    $mgParams = @{ Scopes = 'GroupMember.Read.All', 'User.Read.All'; NoWelcome = $true }
    if ($TenantId) { $mgParams.TenantId = $TenantId }
    Connect-MgGraph @mgParams | Out-Null
}

if (-not (Get-AzContext)) {
    $azParams = @{}
    if ($TenantId) { $azParams.Tenant = $TenantId }
    Connect-AzAccount @azParams | Out-Null
}
#endregion

#region Time window
if ($PSCmdlet.ParameterSetName -eq 'Range') {
    $startUtc = $StartTime.ToUniversalTime()
    $endUtc   = $EndTime.ToUniversalTime()
    if ($startUtc -ge $endUtc) { throw 'StartTime must be earlier than EndTime.' }
}
else {
    $endUtc   = (Get-Date).ToUniversalTime()
    $lookbackSpan = ConvertTo-LookbackTimeSpan -Value $Lookback
    $startUtc = $endUtc.Subtract($lookbackSpan)
}
$startKql = $startUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
$endKql   = $endUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
# API-level timespan must cover the window (measured back from now); the KQL filter is the precise one.
$apiTimespan = (New-TimeSpan -Start $startUtc -End (Get-Date).ToUniversalTime()).Add([timespan]::FromHours(1))
#endregion

#region Resolve target users
$users = @{}
if ($User) {
    Write-Host "Resolving $($User.Count) user(s)..." -ForegroundColor Cyan
    $members = foreach ($upn in $User) {
        try {
            Get-MgUser -UserId $upn -Property 'id,displayName,userPrincipalName'
        }
        catch {
            Write-Warning "User '$upn' not found in Entra ID: $($_.Exception.Message)"
        }
    }
}
else {
    Write-Host "Resolving members of $($GroupId.Count) group(s)..." -ForegroundColor Cyan
    $members = foreach ($gid in $GroupId) {
        Get-MgGroupTransitiveMemberAsUser -GroupId $gid -All -Property 'id,displayName,userPrincipalName'
    }
}
foreach ($u in $members) {
    if ($u -and -not $users.ContainsKey($u.Id)) {
        $users[$u.Id] = [pscustomobject]@{
            Id                = $u.Id
            DisplayName       = $u.DisplayName
            UserPrincipalName = $u.UserPrincipalName
        }
    }
}
if ($users.Count -eq 0) {
    Write-Warning $(if ($User) { 'None of the supplied users could be resolved.' } else { 'No user members found in the supplied group(s).' })
    return
}
Write-Host "Found $($users.Count) unique user(s)." -ForegroundColor Cyan
#endregion

#region Query Log Analytics
$table = if ($IncludeNonInteractive) {
    'union isfuzzy=true SigninLogs, AADNonInteractiveUserSignInLogs'
} else {
    'SigninLogs'
}

$stats  = @{}
$allIds = @($users.Keys)
for ($i = 0; $i -lt $allIds.Count; $i += $BatchSize) {
    $batch  = $allIds[$i..([math]::Min($i + $BatchSize, $allIds.Count) - 1)]
    $idList = ($batch | ForEach-Object { "'$_'" }) -join ','
    $mfaFailList = ($MfaFailureCodes | ForEach-Object { "'$_'" }) -join ','

    $query = @"
let targetUsers = dynamic([$idList]);
let mfaFailCodes = dynamic([$mfaFailList]);
$table
| where TimeGenerated between (datetime($startKql) .. datetime($endKql))
| where UserId in (targetUsers)
| extend ResultType = tostring(ResultType)
| extend IsMfaSuccess = ResultType == "0" and AuthenticationRequirement == "multiFactorAuthentication",
         IsMfaFailure = ResultType in (mfaFailCodes)
| summarize SuccessCount    = countif(ResultType == "0"),
            FailedCount     = countif(ResultType != "0"),
            MfaSuccessCount = countif(IsMfaSuccess),
            MfaFailedCount  = countif(IsMfaFailure),
            LastSuccess     = maxif(TimeGenerated, ResultType == "0"),
            LastFailure     = maxif(TimeGenerated, ResultType != "0"),
            LastMfaFailure  = maxif(TimeGenerated, IsMfaFailure)
          by UserId
"@

    Write-Host ("Querying sign-ins for users {0}-{1} of {2}..." -f ($i + 1), ($i + $batch.Count), $allIds.Count) -ForegroundColor Cyan
    $resp = Invoke-AzOperationalInsightsQuery -WorkspaceId $WorkspaceId -Query $query -Timespan $apiTimespan
    if ($resp.Error) { Write-Warning "Query returned a (partial) error: $($resp.Error | Out-String)" }

    foreach ($row in $resp.Results) { $stats[$row.UserId] = $row }
}
#endregion

#region Build output
$results = foreach ($u in $users.Values) {
    $s = $stats[$u.Id]
    [pscustomobject]@{
        DisplayName       = $u.DisplayName
        UserPrincipalName = $u.UserPrincipalName
        SuccessCount      = if ($s) { [int]$s.SuccessCount } else { 0 }
        FailedCount       = if ($s) { [int]$s.FailedCount }  else { 0 }
        TotalCount        = if ($s) { [int]$s.SuccessCount + [int]$s.FailedCount } else { 0 }
        MfaSuccessCount   = if ($s) { [int]$s.MfaSuccessCount } else { 0 }
        MfaFailedCount    = if ($s) { [int]$s.MfaFailedCount }  else { 0 }
        LastSuccess       = if ($s -and $s.LastSuccess) { [datetime]$s.LastSuccess } else { $null }
        LastFailure       = if ($s -and $s.LastFailure) { [datetime]$s.LastFailure } else { $null }
        LastMfaFailure    = if ($s -and $s.LastMfaFailure) { [datetime]$s.LastMfaFailure } else { $null }
    }
}
$results = $results | Sort-Object -Property @{ Expression = 'MfaFailedCount'; Descending = $true }, @{ Expression = 'FailedCount'; Descending = $true }, UserPrincipalName

Write-Host ("`nSign-in summary {0} -> {1} (UTC){2}" -f $startKql, $endKql, $(if ($IncludeNonInteractive) { ' incl. non-interactive' } else { '' })) -ForegroundColor Green
$results | Format-Table DisplayName, UserPrincipalName, SuccessCount, FailedCount, MfaSuccessCount, MfaFailedCount, TotalCount -AutoSize | Out-Host

$tot = $results | Measure-Object SuccessCount, FailedCount, MfaSuccessCount, MfaFailedCount -Sum
Write-Host ("Totals: {0} success, {1} failed, {2} MFA success, {3} MFA failed across {4} user(s)." -f $tot[0].Sum, $tot[1].Sum, $tot[2].Sum, $tot[3].Sum, $results.Count) -ForegroundColor Green

if ($OutputCsv) {
    $results | Export-Csv -Path $OutputCsv -NoTypeInformation -Encoding UTF8
    Write-Host "Results exported to $OutputCsv" -ForegroundColor Green
}

if ($PassThru) { $results }
#endregion
