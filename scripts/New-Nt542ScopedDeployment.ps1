param(
    [Parameter(Mandatory)][string]$Configuration,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$PythonExe = 'python'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$templatePath = Join-Path $root 'lambda/nt542-scoped-remediation.json'
$template = Get-Content -LiteralPath $templatePath -Raw -Encoding UTF8 | ConvertFrom-Json
$config = Get-Content -LiteralPath $Configuration -Raw -Encoding UTF8 | ConvertFrom-Json
if ($config -isnot [pscustomobject]) { throw 'Expected a JSON configuration object.' }

$definitions = $template.Parameters.PSObject.Properties
foreach ($item in $config.PSObject.Properties) {
    if ($item.Name -ceq 'ArtifactKey' -or $item.Name -cnotin $definitions.Name) {
        throw "Unsupported configuration parameter: $($item.Name)"
    }
}

$parameters = [ordered]@{}
foreach ($item in $definitions) {
    $name = $item.Name
    if ($name -eq 'ArtifactKey') { continue }
    $definition = $item.Value
    $specified = $config.PSObject.Properties[$name]
    $value = if ($null -ne $specified) { $specified.Value } else { $definition.Default }
    if ($null -eq $value) { throw "Missing configuration parameter: $name" }
    if ($definition.Type -eq 'Number') {
        [int]$number = 0
        if (![int]::TryParse([string]$value, [ref]$number) -or
            $number -lt $definition.MinValue -or $number -gt $definition.MaxValue) {
            throw "Invalid integer value for $name."
        }
    } elseif ($value -isnot [string]) {
        throw "Expected a string value for $name."
    }
    if ($definition.AllowedValues -and $value -cnotin $definition.AllowedValues) {
        throw "Unsupported value for $name."
    }
    if ($definition.AllowedPattern -and [string]$value -cnotmatch $definition.AllowedPattern) {
        throw "Invalid format for $name."
    }
    $parameters[$name] = [string]$value
}

if ($parameters.ControlId -eq '4.2') {
    if (!$parameters.TrailName -or $parameters.SecurityGroupId) {
        throw 'CIS 4.2 requires one TrailName and an empty SecurityGroupId.'
    }
} elseif (!$parameters.SecurityGroupId -or $parameters.TrailName) {
    throw 'CIS 6.4 and 6.5 require one SecurityGroupId and an empty TrailName.'
}
if ($parameters.ExecutionMode -eq 'remediate' -and $parameters.EnableAuditEvents -eq 'true') {
    throw 'EnableAuditEvents is read-only. Set it to false for a writer.'
}
if ($parameters.EnableRemediationEvents -eq 'true' -and
    ($parameters.ExecutionMode -ne 'remediate' -or $parameters.EnableAuditEvents -ne 'false')) {
    throw 'EnableRemediationEvents requires remediate mode and EnableAuditEvents=false.'
}
if ($parameters.ManagementPorts) {
    foreach ($port in $parameters.ManagementPorts.Split(',')) {
        if ([int]$port -lt 1 -or [int]$port -gt 65535) { throw 'ManagementPorts must contain ports from 1 to 65535.' }
    }
}
if ($parameters.ControlId -eq '6.4' -and $parameters.ExecutionMode -eq 'remediate' -and
    ($parameters.ManagementPathReviewed -ne 'true' -or !$parameters.ManagementPorts)) {
    throw 'A 6.4 writer requires a reviewed management path and port catalogue.'
}
if ((!$parameters.Sender -xor !$parameters.Recipient) -or
    ($parameters.TopicName -and ($parameters.Sender -or $parameters.Recipient))) {
    throw 'Configure either a standard SNS topic or both SES values.'
}
if ($parameters.ReportUploadEnabled -eq 'true' -and !$parameters.ReportBucket) {
    throw 'ReportUploadEnabled=true requires an approved ReportBucket.'
}

$directory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$archive = Join-Path $directory 'remediation.zip'
$parameterFile = Join-Path $directory 'parameters.json'
$manifestFile = Join-Path $directory 'deployment-manifest.json'
foreach ($path in @($archive, $parameterFile, $manifestFile)) {
    if (Test-Path -LiteralPath $path) { throw "Deployment output already exists: $path" }
}
[void][IO.Directory]::CreateDirectory($directory)
& $PythonExe -B (Join-Path $PSScriptRoot 'build_lambda_zip.py') --target remediation --output $archive | Out-Host
if ($LASTEXITCODE -ne 0) { throw 'Remediation ZIP build failed.' }
$hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
$parameters['ArtifactKey'] = "nt542/scoped-remediation/$hash.zip"
$rows = @(
    foreach ($name in $parameters.Keys) {
        @{ParameterKey=$name; ParameterValue=$parameters[$name]}
    }
)
[IO.File]::WriteAllText($parameterFile, (ConvertTo-Json -InputObject $rows -Depth 4))

$manifest = [ordered]@{
    template = 'lambda/nt542-scoped-remediation.json'
    parameter_file = 'parameters.json'
    archive = 'remediation.zip'
    sha256 = $hash
    artifact_bucket = $parameters.ArtifactBucket
    artifact_key = $parameters.ArtifactKey
    control_id = $parameters.ControlId
    execution_mode = $parameters.ExecutionMode
    eventbridge_observation = ($parameters.EnableAuditEvents -eq 'true')
    eventbridge_remediation = ($parameters.EnableRemediationEvents -eq 'true')
    report_upload_enabled = ($parameters.ReportUploadEnabled -eq 'true')
    report_bucket = $parameters.ReportBucket
    report_prefix = $parameters.ReportPrefix
}
[IO.File]::WriteAllText($manifestFile, ($manifest | ConvertTo-Json))
Write-Output $manifestFile
