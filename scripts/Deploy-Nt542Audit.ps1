param(
    [Parameter(Mandatory)][string]$Sender,
    [string]$Recipient,
    [string]$RoleArn,
    [string]$TopicArn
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
$account = Run-Aws @('sts','get-caller-identity','--query','Account','--output','text')
if ($account -ne '841502303434') { throw 'Select the AWS profile for the nt542 lab.' }
if (-not $RoleArn) { $RoleArn = "arn:aws:iam::${account}:role/LabRole" }

$src = Join-Path (Split-Path $PSScriptRoot) 'lambda/audit'
$tmp = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString()))
try {
    $stage = New-Item -ItemType Directory -Path (Join-Path $tmp.FullName 'src')
    $controls = New-Item -ItemType Directory -Path (Join-Path $stage.FullName 'controls')
    Copy-Item "$src/*.py" $stage.FullName
    Copy-Item "$src/controls/*.py" $controls.FullName
    $zip = Join-Path $tmp.FullName 'audit.zip'
    # ZIP entries must use forward slashes for Lambda's Linux runtime.
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::Open($zip, 'Create')
    try {
        foreach ($f in Get-ChildItem $stage.FullName -Recurse -File) {
            $entry = $f.FullName.Substring($stage.FullName.Length + 1).Replace('\','/')
            [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $f.FullName, $entry)
        }
    } finally { $archive.Dispose() }

    $envFile = Join-Path $tmp.FullName 'environment.json'
    $config = @{Variables=@{SENDER=$Sender; RECIPIENT=$Recipient; DB_ID='hoaan-cis-db';
        TRAIL_ARN="arn:aws:cloudtrail:${region}:${account}:trail/hoaan-cis-trail"}}
    if ($TopicArn) { $config.Variables.AUDIT_TOPIC_ARN = $TopicArn }
    [IO.File]::WriteAllText($envFile, ($config | ConvertTo-Json -Depth 3))

    $existing = Run-Aws @('lambda','list-functions','--query',"Functions[?FunctionName=='$name'].FunctionName",'--output','text')
    if ($existing -contains $name) {
        Run-Aws @('lambda','update-function-code','--function-name',$name,'--zip-file',"fileb://$zip",'--query','FunctionArn','--output','text')
        Run-Aws @('lambda','wait','function-updated-v2','--function-name',$name)
        Run-Aws @('lambda','update-function-configuration','--function-name',$name,'--handler','handler.handler','--timeout','60','--environment',"file://$envFile",'--query','FunctionArn','--output','text')
        Run-Aws @('lambda','wait','function-updated-v2','--function-name',$name)
    } else {
        Run-Aws @('lambda','create-function','--function-name',$name,'--runtime','python3.12','--handler','handler.handler','--role',$RoleArn,'--timeout','60','--zip-file',"fileb://$zip",'--environment',"file://$envFile",'--query','FunctionArn','--output','text')
        Run-Aws @('lambda','wait','function-active-v2','--function-name',$name)
    }
    Write-Host "Ready: $name ($region)"
} finally { Remove-Item -LiteralPath $tmp.FullName -Recurse -Force }
