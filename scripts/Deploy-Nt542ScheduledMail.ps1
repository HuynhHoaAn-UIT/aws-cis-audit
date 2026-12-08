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
$deadline = [DateTimeOffset]::UtcNow.AddMinutes(5)
while ($true) {
    $subscription = Get-Subscription
    if ($subscription.SubscriptionArn -like 'arn:aws:sns:*') { break }
    $status = if ($subscription) { $subscription.SubscriptionArn } else { 'not listed yet' }
    Write-Host "[$(Get-Date -Format HH:mm:ss)] SNS $Email = $status. Open Gmail (including Spam) and click Confirm subscription."
    Assert-TimeRemaining
    if ([DateTimeOffset]::UtcNow -ge $deadline) { throw 'Confirm the SNS subscription, then rerun before the scheduled time.' }
    Start-Sleep -Seconds 10
}
Write-Host "SNS confirmed for $Email."
if ($null -eq $when) {
    $now = [DateTimeOffset]::UtcNow.ToOffset([TimeSpan]::FromHours(7))
    $when = $now.AddMinutes($InMinutes)
    $when = $when.AddTicks(-($when.Ticks % [TimeSpan]::TicksPerMinute))
    if ($when -lt $now.AddMinutes($InMinutes)) { $when = $when.AddMinutes(1) }
    $RunAtVietnam = $when.ToString('yyyy-MM-dd HH:mm')
}
$utc = $when.UtcDateTime
$rule = 'nt542-audit-' + $utc.ToString('yyyyMMdd-HHmm')
Write-Host "Configuring EventBridge for $RunAtVietnam (Vietnam)."
$expr = "cron($($utc.Minute) $($utc.Hour) $($utc.Day) $($utc.Month) ? $($utc.Year))"
$fnArn = "arn:aws:lambda:${region}:${account}:function:$fn"
Assert-TimeRemaining
$ruleArn = Invoke-AwsCli @('events','put-rule','--name',$rule,'--schedule-expression',$expr,'--state','DISABLED','--query','RuleArn','--output','text')
$sid = "invoke-$rule"
$raw = & aws lambda add-permission --function-name $fn --statement-id $sid --action lambda:InvokeFunction --principal events.amazonaws.com --source-arn $ruleArn --region $region --no-cli-pager 2>&1
if ($LASTEXITCODE -ne 0) {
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
    Assert-TimeRemaining
    Invoke-AwsCli @('events','enable-rule','--name',$rule)
    Invoke-AwsCli @('events','describe-rule','--name',$rule,'--query','[Name,State,ScheduleExpression]','--output','table')
    Write-Host "Configured $RunAtVietnam (Vietnam) -> $fn -> $Email."
} finally { Remove-Item -LiteralPath $file.FullName }
