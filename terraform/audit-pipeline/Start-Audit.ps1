[CmdletBinding()]
param(
    [string]$Email = $env:TF_VAR_email,
    [ValidateSet('demo','daily')][string]$Mode = 'demo',
    [string]$Region = 'us-east-1',
    [ValidateRange(2,1440)][int]$DelayMinutes = 3
)
$ErrorActionPreference = 'Stop'
Get-Command terraform -ErrorAction Stop | Out-Null
if ([string]::IsNullOrWhiteSpace($Email)) { $Email = Read-Host 'SNS email' }
Push-Location $PSScriptRoot
try {
    terraform init -input=false
    if ($LASTEXITCODE -ne 0) { throw 'Terraform init failed.' }
    $options = @('apply', "-var=email=$($Email.Trim())", "-var=mode=$($Mode.ToLowerInvariant())",
        "-var=region=$Region", "-var=delay_minutes=$DelayMinutes")
    if ($Mode -eq 'demo') { $options += '-replace=time_static.demo[0]' }
    Write-Host 'Review the plan. Confirm the AWS SNS subscription in your inbox on first deployment.'
    terraform @options
    if ($LASTEXITCODE -ne 0) { throw 'Terraform apply failed.' }
    Write-Host "Check SNS email confirmation now. CloudWatch Logs in $Region : /aws/lambda/nt542-audit-pipeline"
} finally {
    Pop-Location
}
