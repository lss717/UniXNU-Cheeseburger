[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Serial,
    [Parameter(Mandatory = $true)][string]$Image,
    [Parameter(Mandatory = $true)][string]$RunDir,
    [string]$FastbootPath = 'fastboot',
    [switch]$Simulated,
    [string]$SimulatedOutput = '',
    [string]$SimulatedError = '',
    [int]$SimulatedExitCode = 0
)

$ErrorActionPreference = 'Stop'
$resolvedImage = (Resolve-Path -LiteralPath $Image).Path
if (-not (Test-Path -LiteralPath $resolvedImage -PathType Leaf)) {
    throw "image not found: $resolvedImage"
}
if (-not (Test-Path -LiteralPath $RunDir)) {
    New-Item -ItemType Directory -Path $RunDir -Force | Out-Null
}
$utf8 = [System.Text.UTF8Encoding]::new($false)
$imageInfo = Get-Item -LiteralPath $resolvedImage
$imageHash = (Get-FileHash -LiteralPath $resolvedImage -Algorithm SHA256).Hash.ToLowerInvariant()
$started = [DateTime]::UtcNow
$elapsedMs = 0
$stdout = ''
$stderr = ''

if ($Simulated) {
    $stdout = $SimulatedOutput
    $stderr = $SimulatedError
    $exitCode = $SimulatedExitCode
    $command = "simulated fastboot -s $Serial boot $resolvedImage"
} else {
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $FastbootPath
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    foreach ($arg in @('-s', $Serial, 'boot', $resolvedImage)) {
        [void]$psi.ArgumentList.Add($arg)
    }
    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $psi
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    if (-not $process.Start()) { throw 'failed to start fastboot' }
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $process.WaitForExit()
    $stdout = $stdoutTask.GetAwaiter().GetResult()
    $stderr = $stderrTask.GetAwaiter().GetResult()
    $exitCode = $process.ExitCode
    $stopwatch.Stop()
    $elapsedMs = [int][Math]::Round($stopwatch.Elapsed.TotalMilliseconds)
    $command = "$FastbootPath -s $Serial boot $resolvedImage"
    $process.Dispose()
}

$ended = [DateTime]::UtcNow
if ($Simulated) {
    $elapsedMs = [int][Math]::Round(($ended - $started).TotalMilliseconds)
}

function Split-CapturedLines([string]$Text) {
    if ([string]::IsNullOrEmpty($Text)) { return @() }
    $normalized = $Text -replace "`r`n", "`n"
    if ($normalized.EndsWith("`n")) {
        $normalized = $normalized.Substring(0, $normalized.Length - 1)
    }
    return @($normalized -split "`n")
}

$stdoutLines = @(Split-CapturedLines $stdout)
$stderrLines = @(Split-CapturedLines $stderr)
$outputLines = [System.Collections.Generic.List[string]]::new()
$stdoutPath = Join-Path $RunDir 'fastboot-boot.stdout.txt'
$stderrPath = Join-Path $RunDir 'fastboot-boot.stderr.txt'
[System.IO.File]::WriteAllText($stdoutPath, $stdout, $utf8)
[System.IO.File]::WriteAllText($stderrPath, $stderr, $utf8)

$lines = [System.Collections.Generic.List[string]]::new()
$lines.Add("command=$command")
$lines.Add("image_sha256=$imageHash")
$lines.Add("started_at=$($started.ToString('o'))")
$lines.Add("ended_at=$($ended.ToString('o'))")
$lines.Add("elapsed_ms=$elapsedMs")
$lines.Add("exit_code=$exitCode")
foreach ($line in $stdoutLines) {
    $text = "stdout=$line"
    $lines.Add($text)
    $outputLines.Add($text)
}
foreach ($line in $stderrLines) {
    $text = "stderr=$line"
    $lines.Add($text)
    $outputLines.Add($text)
}

$record = [ordered]@{
    schema = 1
    kind = 'fastboot-boot-record'
    serial = $Serial
    image = $resolvedImage
    image_sha256 = $imageHash
    image_bytes = [int64]$imageInfo.Length
    command = $command
    started_at = $started.ToString('o')
    ended_at = $ended.ToString('o')
    elapsed_ms = $elapsedMs
    exit_code = $exitCode
    simulated = [bool]$Simulated
    stdout_lines = $stdoutLines
    stderr_lines = $stderrLines
    output = $outputLines.ToArray()
}
$jsonPath = Join-Path $RunDir 'fastboot-boot.json'
$textPath = Join-Path $RunDir 'fastboot-boot.txt'
$exitPath = Join-Path $RunDir 'fastboot-boot.exit.txt'
[System.IO.File]::WriteAllLines($textPath, $lines.ToArray(), $utf8)
[System.IO.File]::WriteAllText($jsonPath, (($record | ConvertTo-Json -Depth 6) + [Environment]::NewLine), $utf8)
[System.IO.File]::WriteAllText($exitPath, ("{0}{1}" -f $exitCode, [Environment]::NewLine), $utf8)
exit $exitCode
