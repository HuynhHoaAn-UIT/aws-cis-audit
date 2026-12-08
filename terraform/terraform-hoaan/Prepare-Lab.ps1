param(
    [Parameter(Mandatory)][ValidatePattern('^hoaan-cis-logs-[a-z0-9-]+$')][string]$Bucket,
    [string]$VpcId
)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$region = 'us-east-1'
function Read-AwsJson([string[]]$CliArgs) {
    $result = & aws @CliArgs --region $region --output json --no-cli-pager
    if ($LASTEXITCODE -ne 0) { throw "AWS CLI failed: $($CliArgs[0..1] -join ' ')" }
    return (($result -join "`n") | ConvertFrom-Json)
}
$account = (Read-AwsJson @('sts','get-caller-identity')).Account
& aws s3api head-bucket --bucket $Bucket --expected-bucket-owner $account --region $region --no-cli-pager
if ($LASTEXITCODE -ne 0) { throw "Could not verify the dedicated lab bucket in this account. Check its name and access before continuing." }
if (-not $VpcId) {
    $vpcs = Read-AwsJson @('ec2','describe-vpcs','--filters','Name=is-default,Values=true')
    $VpcId = $vpcs.Vpcs | Select-Object -First 1 -ExpandProperty VpcId
    if (-not $VpcId) { throw 'No default VPC. Run again with -VpcId and the ID of a lab VPC.' }
}
$result = Read-AwsJson @('ec2','describe-subnets','--filters',"Name=vpc-id,Values=$VpcId",'Name=state,Values=available')
$subnets = @($result.Subnets | Where-Object { $_.AvailableIpAddressCount -gt 0 -and -not $_.Ipv6Native } |
    Sort-Object MapPublicIpOnLaunch, SubnetId | Group-Object AvailabilityZone |
    Select-Object -First 2 | ForEach-Object { $_.Group[0].SubnetId })
if ($subnets.Count -lt 2) { throw "Need two subnets in distinct AZs. Choose another lab VPC with -VpcId." }
$config = [ordered]@{region=$region; existing_subnet_ids=$subnets; existing_log_bucket=$Bucket} | ConvertTo-Json
$file = Join-Path $PSScriptRoot 'academy.auto.tfvars.json'
if ((Test-Path $file) -and ((Get-Content $file -Raw).Trim() -ne $config.Trim())) {
    throw "Review existing $file before changing the selected resources."
}
[IO.File]::WriteAllText($file, $config)
Write-Host "Prepared $file for account $account, VPC $VpcId, subnets $($subnets -join ', '), bucket $Bucket."
