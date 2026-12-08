[CmdletBinding(DefaultParameterSetName='Relative')]
param(
    [Parameter(Mandatory,ParameterSetName='Fixed')][string]$RunAtVietnam,
    [Parameter(ParameterSetName='Relative')][ValidateRange(2,1440)][int]$InMinutes = 5,
    [string]$Email = 'hoaan176@gmail.com'
)
$ErrorActionPreference = 'Stop'
$region = 'us-east-1'
$account = '841502303434'
$fn = 'nt542-cis-audit'
$when = $null
if ($RunAtVietnam) {
    $when = [DateTimeOffset]::ParseExact("$RunAtVietnam +07:00", 'yyyy-MM-dd HH:mm zzz', [Globalization.CultureInfo]::InvariantCulture)
}
function Invoke-AwsCli([string[]]$CliArgs) {
    $outputLines = & aws @CliArgs --region $region --no-cli-pager
    if ($LASTEXITCODE -ne 0) { throw "AWS CLI failed: $($CliArgs[0..1] -join ' ')" }
    return $outputLines
}
function Assert-TimeRemaining {
    if ($null -ne $when -and [DateTimeOffset]::UtcNow -ge $when) {
        throw "Scheduled time $RunAtVietnam (Vietnam) has passed. Supply a future -RunAtVietnam to set the rule."
    }
}
Assert-TimeRemaining
if ((Invoke-AwsCli @('sts','get-caller-identity','--query','Account','--output','text')) -ne $account) {
    throw 'Wrong AWS account.'
}
# Verify the live Terraform targets before changing the notification pipeline.
Invoke-AwsCli @('rds','describe-db-instances','--db-instance-identifier','hoaan-cis-db','--query','DBInstances[0].{DB:DBInstanceIdentifier,Status:DBInstanceStatus,Encrypted:StorageEncrypted,AutoMinor:AutoMinorVersionUpgrade}','--output','table')
Invoke-AwsCli @('cloudtrail','get-trail','--name','hoaan-cis-trail','--query','Trail.{Trail:Name,KmsKeyId:KmsKeyId}','--output','table')
$topic = Invoke-AwsCli @('sns','create-topic','--name','nt542-audit-hoaan176','--query','TopicArn','--output','text')
function Get-Subscription {
    $raw = Invoke-AwsCli @('sns','list-subscriptions-by-topic','--topic-arn',$topic,'--output','json')
    return (($raw -join "`n") | ConvertFrom-Json).Subscriptions | Where-Object { $_.Protocol -eq 'email' -and $_.Endpoint -eq $Email } | Select-Object -First 1
}
if (-not (Get-Subscription)) {
    Invoke-AwsCli @('sns','subscribe','--topic-arn',$topic,'--protocol','email','--notification-endpoint',$Email)
}
Write-Host "Open $Email and confirm the SNS subscription if requested."
& (Join-Path $PSScriptRoot 'Deploy-Nt542Audit.ps1') -Sender $Email -TopicArn $topic
Assert-TimeRemaining
function Get-Cron([DateTimeOffset]$time) {
    $utc = $time.UtcDateTime
    return "cron($($utc.Minute) $($utc.Hour) $($utc.Day) $($utc.Month) ? $($utc.Year))"
}
$rule = 'nt542-audit-mail'
$initial = if ($when) { $when } else { [DateTimeOffset]::UtcNow.AddMinutes($InMinutes) }
$expr = Get-Cron $initial
$fnArn = "arn:aws:lambda:${region}:${account}:function:$fn"
Assert-TimeRemaining
$ruleArn = Invoke-AwsCli @('events','put-rule','--name',$rule,'--schedule-expression',$expr,'--state','DISABLED','--query','RuleArn','--output','text')
$sid = "invoke-$rule"
$originalErrorAction = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $raw = & aws lambda add-permission --function-name $fn --statement-id $sid --action lambda:InvokeFunction --principal events.amazonaws.com --source-arn $ruleArn --region $region --no-cli-pager 2>&1
    $permissionCode = $LASTEXITCODE
} finally { $ErrorActionPreference = $originalErrorAction }
if ($permissionCode -ne 0) {
    if (($raw | Out-String) -notmatch 'ResourceConflictException') { throw ($raw | Out-String) }
    $json = Invoke-AwsCli @('lambda','get-policy','--function-name',$fn,'--query','Policy','--output','text')
    $stmt = (($json -join "`n") | ConvertFrom-Json).Statement | Where-Object Sid -eq $sid
    if ($stmt.Principal.Service -ne 'events.amazonaws.com' -or $stmt.Condition.ArnLike.'AWS:SourceArn' -ne $ruleArn -or $stmt.Action -ne 'lambda:InvokeFunction' -or $stmt.Effect -ne 'Allow') { throw 'Existing Lambda permission differs from the expected rule.' }
}
$file = New-TemporaryFile
try {
    $target = @{ Id='Audit'; Arn=$fnArn; Input='{"mode":"scheduled"}' }
    [IO.File]::WriteAllText($file.FullName,(ConvertTo-Json -InputObject @($target) -Depth 4))
    $failed = Invoke-AwsCli @('events','put-targets','--rule',$rule,'--targets',"file://$($file.FullName)",'--query','FailedEntryCount','--output','text')
    if ($failed -ne '0') { throw 'EventBridge could not attach the Lambda target.' }
    Write-Host "Installed Lambda, topic and rule $rule (DISABLED until email confirmation)."
    $deadline = [DateTimeOffset]::UtcNow.AddMinutes(5)
    while ((Get-Subscription).SubscriptionArn -notlike 'arn:aws:sns:*') {
        Assert-TimeRemaining
        Write-Host "PendingConfirmation: $Email. SNS console > topic nt542-audit-hoaan176 > subscription > Request confirmation."
        if ([DateTimeOffset]::UtcNow -ge $deadline) {
            throw "Rule installed but DISABLED. Confirm the email and rerun the same command."
        }
        Start-Sleep -Seconds 10
    }
    Assert-TimeRemaining
    if ($null -eq $when) {
        $desired = [DateTimeOffset]::UtcNow.ToOffset([TimeSpan]::FromHours(7)).AddMinutes($InMinutes)
        $when = $desired.AddTicks(-($desired.Ticks % [TimeSpan]::TicksPerMinute))
        if ($when -lt $desired) { $when = $when.AddMinutes(1) }
        $RunAtVietnam = $when.ToString('yyyy-MM-dd HH:mm')
    }
    $expr = Get-Cron $when
    Invoke-AwsCli @('events','put-rule','--name',$rule,'--schedule-expression',$expr,'--state','ENABLED','--query','RuleArn','--output','text')
    Invoke-AwsCli @('events','describe-rule','--name',$rule,'--query','[Name,State,ScheduleExpression]','--output','table')
    Write-Host "Configured $RunAtVietnam (Vietnam) -> $fn -> $Email."
} finally { Remove-Item -LiteralPath $file.FullName }
