function Invoke-Repacls {
    [CmdletBinding(PositionalBinding = $false)]
    param(
        [Parameter(ValueFromRemainingArguments)][string[]]$Arguments,
        [string]$Program = $ExePath
    )

    $start = [Diagnostics.ProcessStartInfo]::new($Program)
    $start.UseShellExecute = $false
    $start.WorkingDirectory = (Get-Location).Path
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }

    # Drain both pipes concurrently and bound hung native operations.
    $process = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(60000)) {
            $process.Kill($true)
            $process.WaitForExit()
            throw "$Program exceeded the regression timeout."
        }
        $output = $stdout.GetAwaiter().GetResult()
        [PSCustomObject]@{
            ExitCode = $process.ExitCode
            Output = $output + $stderr.GetAwaiter().GetResult()
            RawOut = $output
        }
    } finally {
        $process.Dispose()
    }
}
