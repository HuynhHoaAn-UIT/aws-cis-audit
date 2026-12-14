param(
    [Parameter(Mandatory)][string]$Sender,
    [string]$Recipient,
    [string]$RoleArn,
    [string]$TopicArn,
    [ValidateSet('true','false')][string]$AuditDiscovery = 'true',
    [string]$EnabledControls,
    [string]$AuditRegions,
    [string]$AuditManagementPorts,
    [ValidateSet('true','false')][string]$AuditClassicElb,
    [ValidateSet('true','false')][string]$ReportUploadEnabled,
    [ValidatePattern('^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$')][string]$ReportBucket,
    [ValidatePattern('^[a-z0-9][a-z0-9_-]{0,31}(/[a-z0-9][a-z0-9_-]{0,31}){0,3}$')][string]$ReportPrefix,
    [ValidateRange(1,900)][int]$TimeoutSeconds = 60,
    [string]$PythonExe = 'python'
)
$ErrorActionPreference = 'Stop'
if (-not $Recipient) { $Recipient = $Sender }
$region = 'us-east-1'
$name = 'nt542-cis-audit'
function Run-Aws([string[]]$CliArgs) {
    $out = & aws @CliArgs --region $region --no-cli-pager
    if ($LASTEXITCODE -ne 0) { throw "AWS CLI failed: $($CliArgs[0]) $($CliArgs[1])" }
    return $out
}

function Assert-ReportingWriteAccess([string]$ApprovedRole, [string]$Bucket, [string]$Prefix, [string]$ContextPath) {
    $context = @(
        @{ContextKeyName='s3:ResourceAccount'; ContextKeyValues=@($account); ContextKeyType='string'}
        @{ContextKeyName='s3:x-amz-server-side-encryption'; ContextKeyValues=@('AES256'); ContextKeyType='string'}
        @{ContextKeyName='s3:if-none-match'; ContextKeyValues=@('*'); ContextKeyType='string'}
        @{ContextKeyName='aws:SecureTransport'; ContextKeyValues=@('true'); ContextKeyType='boolean'}
        @{ContextKeyName='aws:RequestedRegion'; ContextKeyValues=@($region); ContextKeyType='string'}
    )
    [IO.File]::WriteAllText($ContextPath, (ConvertTo-Json -InputObject $context -Depth 4))
    $day = [DateTime]::UtcNow.ToString('yyyy-MM-dd')
    $arnPrefix = "arn:aws:s3:::$Bucket/$Prefix/audit/$account/$day/preflight"
    $objects = @('audit-report.html','audit-report.json','manifest.json','notification.json') |
        ForEach-Object { "$arnPrefix/$_" }
    $outside = @('remediation','compliance') |
        ForEach-Object { "arn:aws:s3:::$Bucket/$Prefix/$_/$account/$day/preflight/manifest.json" }
    try {
        $request = @('iam','simulate-principal-policy','--policy-source-arn',$ApprovedRole,
            '--action-names','s3:PutObject','--resource-arns') + $objects + $outside +
            @('--context-entries',"file://$ContextPath",'--output','json')
        $result = ((Run-Aws $request) -join [Environment]::NewLine) | ConvertFrom-Json
    } catch {
        throw "Cannot verify s3:PutObject for $ApprovedRole. Ask the IAM owner to review the scoped reporting policy and run preflight with iam:SimulatePrincipalPolicy, or deploy with reporting disabled."
    }
    foreach ($object in $objects) {
        $match = @($result.EvaluationResults | Where-Object { $_.EvalResourceName -ceq $object })
        if ($match.Count -ne 1 -or $match[0].EvalActionName -cne 's3:PutObject' -or $match[0].EvalDecision -cne 'allowed') {
            throw "Role $ApprovedRole is missing s3:PutObject at $arnPrefix. Ask the IAM owner to attach the approved audit-prefix policy, or deploy with reporting disabled."
        }
    }
    foreach ($object in $outside) {
        $match = @($result.EvaluationResults | Where-Object { $_.EvalResourceName -ceq $object })
        if ($match.Count -ne 1 -or $match[0].EvalDecision -cnotin @('implicitDeny','explicitDeny')) {
            throw "Role $ApprovedRole has unverified or excessive s3:PutObject outside the audit prefix. Ask the IAM owner to review its attached policies."
        }
    }
    Write-Host "Reporting role verified by IAM simulation: $ApprovedRole, s3://$Bucket/$Prefix/audit/$account/"
}

$account = Run-Aws @('sts','get-caller-identity','--query','Account','--output','text')
if ($account -ne '841502303434') { throw 'Select the AWS profile for the nt542 lab.' }
$explicitRole = $PSBoundParameters.ContainsKey('RoleArn') -and -not [string]::IsNullOrWhiteSpace($RoleArn)
if (-not $RoleArn) { $RoleArn = "arn:aws:iam::${account}:role/LabRole" }

$tmp = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString()))
try {
    $zip = Join-Path $tmp.FullName 'audit.zip'
    $envFile = Join-Path $tmp.FullName 'environment.json'
    $contextFile = Join-Path $tmp.FullName 'report-context.json'
    $existing = Run-Aws @('lambda','list-functions','--query',"Functions[?FunctionName=='$name'].FunctionName",'--output','text')
    $variables = @{}
    if ($existing -contains $name) {
        $raw = Run-Aws @('lambda','get-function-configuration','--function-name',$name,
            '--query','{Role:Role,Variables:Environment.Variables,Timeout:Timeout}','--output','json')
        $current = ($raw -join [Environment]::NewLine) | ConvertFrom-Json
        if ($explicitRole -and $current.Role -cne $RoleArn) {
            throw "Current execution role '$($current.Role)' does not match approved role '$RoleArn'. Ask the Lambda owner to align the execution role separately. No code or configuration was updated."
        }
        if ($null -ne $current.Variables) {
            foreach ($property in $current.Variables.PSObject.Properties) {
                $variables[$property.Name] = $property.Value
            }
        }
        if (!$PSBoundParameters.ContainsKey('TimeoutSeconds')) { $TimeoutSeconds = $current.Timeout }
    }
    $variables.AUDIT_DISCOVERY = $AuditDiscovery
    $variables.SENDER = $Sender
    $variables.RECIPIENT = $Recipient
    $variables.DB_ID = 'hoaan-cis-db'
    $variables.TRAIL_ARN = "arn:aws:cloudtrail:${region}:${account}:trail/hoaan-cis-trail"
    $variables.AUDIT_EXPECTED_ACCOUNT = $account
    if ($PSBoundParameters.ContainsKey('TopicArn')) {
        if ($TopicArn) { $variables.AUDIT_TOPIC_ARN = $TopicArn }
        else { $variables.Remove('AUDIT_TOPIC_ARN') }
    }
    if ($PSBoundParameters.ContainsKey('EnabledControls')) { $variables.ENABLED_CONTROLS = $EnabledControls }
    if ($PSBoundParameters.ContainsKey('AuditRegions')) { $variables.AUDIT_REGIONS = $AuditRegions }
    if ($PSBoundParameters.ContainsKey('AuditManagementPorts')) { $variables.AUDIT_MANAGEMENT_PORTS = $AuditManagementPorts }
    if ($PSBoundParameters.ContainsKey('AuditClassicElb')) { $variables.AUDIT_CLASSIC_ELB = $AuditClassicElb }
    if ($PSBoundParameters.ContainsKey('ReportUploadEnabled')) { $variables.REPORT_UPLOAD_ENABLED = $ReportUploadEnabled }
    if ($PSBoundParameters.ContainsKey('ReportBucket')) { $variables.REPORT_BUCKET = $ReportBucket }
    if ($PSBoundParameters.ContainsKey('ReportPrefix')) { $variables.REPORT_PREFIX = $ReportPrefix }
    if ($variables.REPORT_UPLOAD_ENABLED -ceq 'true') {
        if (-not $explicitRole -or $RoleArn -cnotmatch "^arn:aws:iam::${account}:role/[A-Za-z0-9_+=,.@/-]+$") {
            throw 'ReportUploadEnabled=true requires explicit -RoleArn for the approved role in the deployment account.'
        }
        $prefix = if ($variables.ContainsKey('REPORT_PREFIX')) { $variables.REPORT_PREFIX } else { 'nt542' }
        if ($variables.REPORT_BUCKET -cnotmatch '^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$' -or
            $prefix -cnotmatch '^[a-z0-9][a-z0-9_-]{0,31}(/[a-z0-9][a-z0-9_-]{0,31}){0,3}$') {
            throw 'ReportUploadEnabled=true requires an approved ReportBucket and valid ReportPrefix.'
        }
        Assert-ReportingWriteAccess $RoleArn $variables.REPORT_BUCKET $prefix $contextFile
    }
    & $PythonExe -B (Join-Path $PSScriptRoot 'build_lambda_zip.py') --target audit --output $zip | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'Audit ZIP build failed.' }
    [IO.File]::WriteAllText($envFile, (@{Variables=$variables} | ConvertTo-Json -Depth 3))

    if ($existing -contains $name) {
        Run-Aws @('lambda','update-function-code','--function-name',$name,'--zip-file',"fileb://$zip",'--query','FunctionArn','--output','text')
        Run-Aws @('lambda','wait','function-updated-v2','--function-name',$name)
        Run-Aws @('lambda','update-function-configuration','--function-name',$name,'--handler','handler.handler','--timeout',[string]$TimeoutSeconds,'--environment',"file://$envFile",'--query','FunctionArn','--output','text')
        Run-Aws @('lambda','wait','function-updated-v2','--function-name',$name)
    } else {
        Run-Aws @('lambda','create-function','--function-name',$name,'--runtime','python3.12','--handler','handler.handler','--role',$RoleArn,'--timeout',[string]$TimeoutSeconds,'--zip-file',"fileb://$zip",'--environment',"file://$envFile",'--query','FunctionArn','--output','text')
        Run-Aws @('lambda','wait','function-active-v2','--function-name',$name)
    }
    Write-Host "Ready: $name ($region)"
} finally {
    foreach ($path in @($zip, $envFile, $contextFile)) {
        if ($path -and (Test-Path -LiteralPath $path -PathType Leaf)) { Remove-Item -LiteralPath $path -Force }
    }
    Remove-Item -LiteralPath $tmp.FullName
}
