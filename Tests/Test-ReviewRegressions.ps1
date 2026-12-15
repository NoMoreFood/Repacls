#Requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ExePath,
    [Parameter(Mandatory)][string]$NativeExePath
)

Set-StrictMode -Version Latest
. "$PSScriptRoot\Invoke-Repacls.ps1"
$ErrorActionPreference = 'Stop'
$ExePath = (Resolve-Path -LiteralPath $ExePath).Path
$NativeExePath = (Resolve-Path -LiteralPath $NativeExePath).Path
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('RepaclsRegression_' + [guid]::NewGuid().ToString('N'))
New-Item -Path $testRoot -ItemType Directory | Out-Null
$script:checks = 0

function Assert-That([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
    $script:checks++
    Write-Host "PASS: $Message"
}

try {
    # Native tests use Windows ACL APIs and capture privileged storage boundaries.
    $native = Invoke-Repacls -Program $NativeExePath $testRoot
    Write-Host $native.Output
    Assert-That ($native.ExitCode -eq 0) 'Native ACL and descriptor regressions pass'

    $fixtures = Join-Path $testRoot 'fixtures'
    New-Item -Path $fixtures -ItemType Directory | Out-Null
    $textFile = Join-Path $fixtures 'a.txt'
    $logFile = Join-Path $fixtures 'b.log'
    $lines = @('alpha "quoted", value', 'alpha ""', 'alpha café, 日本語')
    [IO.File]::WriteAllLines($textFile, $lines, [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($logFile, 'log')

    # Quoted text must round-trip through a real CSV reader.
    $textReport = Join-Path $testRoot 'text.csv'
    $result = Invoke-Repacls '/Path' $textFile '/LocateText' $textReport '.*:alpha' '/Threads' '1'
    Assert-That ($result.ExitCode -eq 0) 'LocateText succeeds'
    $rows = @(Import-Csv -LiteralPath $textReport)
    Assert-That ($rows.Count -eq $lines.Count) 'CSV retains every matched line'
    for ($index = 0; $index -lt $lines.Count; $index++) {
        Assert-That ($rows[$index].'Matched Line' -ceq $lines[$index] -and
            $rows[$index].'Line Number' -eq ($index + 1)) "CSV preserves line $($index + 1) exactly"
    }

    # Delimiters inside a pattern are part of the filter.
    $colonFile = Join-Path $testRoot 'colon.txt'
    [IO.File]::WriteAllLines($colonFile, @('port:one', 'port:two'))
    $result = Invoke-Repacls '/Path' $colonFile '/LocateText' $textReport '(?:colon|other)\.txt:^port:one$'
    $rows = @(Import-Csv -LiteralPath $textReport)
    Assert-That ($result.ExitCode -eq 0 -and $rows.Count -eq 1 -and $rows[0].'Matched Line' -ceq 'port:one') `
        'LocateText preserves colons in both expressions'

    # A bad filter must leave existing data intact.
    $saved = [IO.File]::ReadAllText($textReport)
    foreach ($filter in @(@('/Locate', '['), @('/LocateHash', '.*:bad'), @('/LocateText', '.*:['),
            @('/Report', '.*:bad'), @('/LocateShortcut', '['))) {
        $result = Invoke-Repacls '/Path' $textFile $filter[0] $textReport $filter[1]
        Assert-That ($result.ExitCode -ne 0 -and [IO.File]::ReadAllText($textReport) -ceq $saved) `
            "$($filter[0]) preserves the report when the filter is invalid"
    }

    # Repeated commands share one report and initialize it only once.
    $sharedReport = Join-Path $testRoot 'shared.csv'
    [IO.File]::WriteAllText($sharedReport, 'stale report content')
    Push-Location $testRoot
    try {
        $result = Invoke-Repacls '/Path' $fixtures '/Locate' $sharedReport '.*\.txt' `
            '/Locate' '.\shared.csv' '.*\.log' '/Threads' '1'
    } finally {
        Pop-Location
    }
    $rows = @(Import-Csv -LiteralPath $sharedReport)
    Assert-That ($result.ExitCode -eq 0 -and $rows.Count -eq 2) 'Relative and absolute report paths share one output'
    Assert-That (@($rows | Where-Object { $_.Path -match '\\a\.txt$' }).Count -eq 1 -and
        @($rows | Where-Object { $_.Path -match '\\b\.log$' }).Count -eq 1) `
        'Shared reports retain both command results'

    # The same file can have distinct directory entries.
    $aliasPath = Join-Path $testRoot 'alias.csv'
    New-Item -ItemType HardLink -Path $aliasPath -Target $sharedReport | Out-Null
    $result = Invoke-Repacls '/Path' $fixtures '/Locate' $sharedReport '.*\.txt' '/Locate' $aliasPath '.*\.log'
    Assert-That ($result.ExitCode -eq 0 -and @(Import-Csv -LiteralPath $sharedReport).Count -eq 2) `
        'Hard-linked report names retain both rows'

    # Named streams share an NTFS file ID but must receive independent reports.
    $result = Invoke-Repacls '/Path' $fixtures '/Locate' "$($sharedReport):text" '.*\.txt' `
        '/Locate' "$($sharedReport):logs" '.*\.log'
    $textRows = @(Get-Content -LiteralPath $sharedReport -Stream text | ConvertFrom-Csv)
    $logRows = @(Get-Content -LiteralPath $sharedReport -Stream logs | ConvertFrom-Csv)
    Assert-That ($result.ExitCode -eq 0 -and $textRows.Count -eq 1 -and $textRows[0].Path.EndsWith('a.txt') -and
        $logRows.Count -eq 1 -and $logRows[0].Path.EndsWith('b.log')) 'Separate named streams retain their own rows'

    # Different report schemas are rejected without truncating the first header.
    $result = Invoke-Repacls '/Path' $textFile '/Locate' $sharedReport '.*' `
        '/LocateText' $sharedReport '.*:alpha' '/Threads' '1'
    Assert-That ($result.ExitCode -ne 0 -and $result.Output -match 'mismatching') 'Incompatible report reuse fails'
    Assert-That ((Get-Content -LiteralPath $sharedReport -First 1) -match 'Creation Time') `
        'Rejected reuse preserves the first report'

    # Account searches work identically for identities and explicit ACL entries.
    $report = Join-Path $testRoot 'owner.csv'
    $owner = (Get-Acl -LiteralPath $textFile).Owner
    $ownerPattern = [regex]::Escape(($owner -split '\\')[-1])
    $result = Invoke-Repacls '/Path' $textFile '/Report' $report ("${ownerPattern}:OWNER")
    $rows = @(Import-Csv -LiteralPath $report)
    Assert-That ($result.ExitCode -eq 0 -and $rows.Count -eq 1 -and
        $rows[0].'Account Name' -eq $owner -and $rows[0].'Descriptor Part' -eq 'OWNER' -and
        $rows[0].'Object Type' -eq 'Leaf') 'Partial owner searches return a complete report row'

    # Every digest must work together, including returning to an earlier algorithm.
    $hashReport = Join-Path $testRoot 'hashes.csv'
    $hashArguments = [Collections.Generic.List[string]]::new()
    $hashArguments.AddRange([string[]]@('/Path', $textFile, '/Threads', '1'))
    $expectedHashes = foreach ($algorithm in @('MD5', 'SHA1', 'SHA256', 'SHA384', 'SHA512', 'MD5')) {
        $hash = (Get-FileHash -LiteralPath $textFile -Algorithm $algorithm).Hash
        $hashArguments.AddRange([string[]]@('/LocateHash', $hashReport, ".*:$hash"))
        $hash
    }
    $result = Invoke-Repacls -Arguments ($hashArguments.ToArray())
    $rows = @(Import-Csv -LiteralPath $hashReport)
    Assert-That ($result.ExitCode -eq 0 -and $rows.Count -eq $expectedHashes.Count) `
        'Mixed hash algorithms complete in one scan'
    for ($index = 0; $index -lt $expectedHashes.Count; $index++) {
        Assert-That ($rows[$index].Hash -eq $expectedHashes[$index]) `
            "Hash result $($index + 1) matches Windows hashing"
    }

    foreach ($size in @('-1', '10bytes', '9223372036854775808', '1:extra')) {
        $result = Invoke-Repacls '/Path' $textFile '/LocateHash' $hashReport ".*:$($expectedHashes[0]):$size"
        Assert-That ($result.ExitCode -ne 0 -and @(Import-Csv -LiteralPath $hashReport).Count -eq 6) `
            "Reject invalid hash size $size without replacing the report"
    }

    # Filter protected child files and directories without hiding single-attribute files.
    $protectedFile = Join-Path $fixtures 'protected.txt'
    $protectedDirectory = Join-Path $fixtures 'protected-directory'
    $hiddenFile = Join-Path $fixtures 'hidden-only.txt'
    $systemFile = Join-Path $fixtures 'system-only.txt'
    New-Item -Path $protectedDirectory -ItemType Directory | Out-Null
    foreach ($path in @($protectedFile, (Join-Path $protectedDirectory 'inside.txt'), $hiddenFile, $systemFile)) {
        [IO.File]::WriteAllText($path, 'fixture')
    }
    $protectedAttributes = [IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System
    [IO.File]::SetAttributes($protectedFile, $protectedAttributes)
    [IO.File]::SetAttributes($protectedDirectory, $protectedAttributes -bor [IO.FileAttributes]::Directory)
    [IO.File]::SetAttributes($hiddenFile, [IO.FileAttributes]::Hidden)
    [IO.File]::SetAttributes($systemFile, [IO.FileAttributes]::System)
    $discoveryReport = Join-Path $testRoot 'discovery.csv'
    $result = Invoke-Repacls '/Path' $fixtures '/Locate' $discoveryReport '.*' '/Threads' '5'
    $allRows = @(Import-Csv -LiteralPath $discoveryReport)
    Assert-That ($result.ExitCode -eq 0 -and
        @($allRows | Where-Object { $_.Path -match 'protected|inside' }).Count -eq 3) `
        'Unfiltered scan includes protected descendants'
    $result = Invoke-Repacls '/Path' $fixtures '/Locate' $discoveryReport '.*' '/NoHiddenSystem' '/Threads' '5'
    $rows = @(Import-Csv -LiteralPath $discoveryReport)
    Assert-That ($result.ExitCode -eq 0 -and
        @($rows | Where-Object { $_.Path -match 'protected|inside' }).Count -eq 0) `
        'NoHiddenSystem excludes protected descendants'
    Assert-That (@($rows | Where-Object { $_.Path -match 'hidden-only|system-only' }).Count -eq 2) `
        'Single-attribute files remain eligible'
    $result = Invoke-Repacls '/Path' $protectedDirectory '/Locate' $discoveryReport '.*' `
        '/NoHiddenSystem' '/Threads' '1'
    Assert-That ($result.ExitCode -eq 0 -and @(Import-Csv -LiteralPath $discoveryReport).Count -eq 0) `
        'Protected scan roots remain excluded'

    # A real sharing violation must propagate to the process exit status even in quiet mode.
    $locked = [IO.File]::Open($textFile, 'Open', 'ReadWrite', 'None')
    try {
        $result = Invoke-Repacls '/Path' $textFile '/LocateText' $textReport '.*:alpha' '/Quiet' '/Threads' '1'
        Assert-That ($result.ExitCode -ne 0 -and $result.Output -match 'Unable to open file') `
            'Operation failures return a failing exit status'
    } finally {
        $locked.Dispose()
    }

    # Decode long lines and supplementary Unicode characters across input chunk boundaries.
    foreach ($encoding in @([Text.UTF8Encoding]::new($true), [Text.UnicodeEncoding]::new($false, $true))) {
        $boundaryFile = Join-Path $testRoot 'boundary.txt'
        $boundaryLines = @(('alpha ' + ('x' * 65523) + 'é😀'), 'alpha second', 'alpha final')
        [IO.File]::WriteAllText($boundaryFile, ($boundaryLines -join "`r`n"), $encoding)
        $result = Invoke-Repacls '/Path' $boundaryFile '/LocateText' $textReport '.*:alpha' '/Threads' '1'
        $rows = @(Import-Csv -LiteralPath $textReport)
        Assert-That ($result.ExitCode -eq 0 -and $rows.Count -eq $boundaryLines.Count) `
            "Text search handles chunk boundaries with $($encoding.WebName)"
        for ($index = 0; $index -lt $rows.Count; $index++) {
            Assert-That ($rows[$index].'Matched Line' -ceq $boundaryLines[$index] -and
                $rows[$index].'Line Number' -eq ($index + 1)) `
                "Preserve $($encoding.WebName) line $($index + 1)"
        }
    }

    # UTF-8 path lists support Windows names containing surrogate pairs.
    $unicodePath = Join-Path $testRoot 'unicode-😀.txt'
    [IO.File]::WriteAllText($unicodePath, 'fixture')
    $pathList = Join-Path $testRoot 'paths.txt'
    [IO.File]::WriteAllText($pathList, $unicodePath, [Text.UTF8Encoding]::new($true))
    $result = Invoke-Repacls '/PathList' $pathList '/Locate' $discoveryReport '.*' '/Threads' '1'
    $rows = @(Import-Csv -LiteralPath $discoveryReport)
    Assert-That ($result.ExitCode -eq 0 -and $rows.Count -eq 1 -and $rows[0].Path.EndsWith('unicode-😀.txt')) `
        'Path lists retain supplementary Unicode characters'

    # Invalid text after valid input must fail before a partial scan or permission update.
    foreach ($command in @('/PathList', '/ReplaceMap', '/CopyMap', '/RestoreSecurity')) {
        $inputFile = Join-Path $testRoot 'invalid-utf8.txt'
        [IO.File]::WriteAllBytes($inputFile, [byte[]]@(0xEF, 0xBB, 0xBF, 0xFF, 0x0A))
        $result = Invoke-Repacls '/Path' $textFile $command $inputFile '/WhatIf'
        Assert-That ($result.ExitCode -ne 0 -and $result.Output -match 'Unable to read UTF-8 input file') `
            "$command rejects undecodable input"
    }

    foreach ($suffix in @(@(0, 65), @(26, 65), @(0xC3), @(0xFF))) {
        [IO.File]::WriteAllBytes($pathList, [Text.Encoding]::UTF8.GetBytes($textFile) + [byte[]]$suffix)
        $result = Invoke-Repacls '/PathList' $pathList '/WhatIf'
        Assert-That ($result.ExitCode -ne 0 -and $result.Output -notmatch 'Initial Scan Details') `
            "Reject a path with a corrupt suffix ($suffix) before scanning"
    }

    # Stream deletion must leave all attributes on the containing file intact.
    $streamFile = Join-Path $testRoot 'streams.txt'
    $streamAttributes = [IO.FileAttributes]::ReadOnly -bor [IO.FileAttributes]::Hidden -bor
        [IO.FileAttributes]::System -bor [IO.FileAttributes]::Archive
    [IO.File]::WriteAllText($streamFile, 'main data')
    [IO.File]::WriteAllText($streamFile + ':target', 'stream data')
    [IO.File]::WriteAllText($streamFile + ':keep', 'retained data')
    [IO.File]::SetAttributes($streamFile, $streamAttributes)
    $result = Invoke-Repacls '/Path' $streamFile '/RemoveStreamsByName' '.*target.*' '/WhatIf' '/Threads' '1'
    Assert-That ($result.ExitCode -eq 0 -and [IO.File]::ReadAllText($streamFile + ':target') -eq 'stream data' -and
        [IO.File]::GetAttributes($streamFile) -eq $streamAttributes) 'WhatIf preserves streams and file attributes'
    $result = Invoke-Repacls '/Path' $streamFile '/RemoveStreamsByName' '.*target.*' '/Threads' '1'
    Assert-That ($result.ExitCode -eq 0 -and -not (Test-Path -LiteralPath ($streamFile + ':target')) -and
        [IO.File]::ReadAllText($streamFile + ':keep') -eq 'retained data' -and
        [IO.File]::GetAttributes($streamFile) -eq $streamAttributes) 'Stream deletion preserves other streams and attributes'
    [IO.File]::SetAttributes($streamFile, [IO.FileAttributes]::Normal)

    # A colon in a stream filter must not turn it into a wildcard.
    $result = Invoke-Repacls '/Path' $streamFile '/RemoveStreamsByName' '.*:missing:.*'
    Assert-That ($result.ExitCode -eq 0 -and [IO.File]::ReadAllText($streamFile + ':keep') -eq 'retained data') `
        'A colon-delimited stream expression cannot delete unrelated streams'

    # Parsing invalid permissions must not apply the valid prefix to an actual file.
    $before = (Get-Acl -LiteralPath $textFile).Sddl
    foreach ($permissions in @('(R)garbage', '(R)(W', '(R) (W)', '(R):extra', '(CI)')) {
        $result = Invoke-Repacls '/Path' $textFile '/GrantPerms' "S-1-1-0:$permissions" '/Threads' '1'
        Assert-That ($result.ExitCode -ne 0 -and (Get-Acl -LiteralPath $textFile).Sddl -eq $before) `
            "Malformed permissions $permissions leave security unchanged"
    }

    foreach ($options in @(@('/MaxDepth', 'bogus'), @('/MaxDepth', '4294967296'), @('/Threads', '1misc'),
            @('/SetOwner', 'S-1-5-11:DACL'), @('/RemoveAccount', 'S-1-1-0:'), @('/FindAccount', 'S-1-1-0:DACL,'))) {
        $result = Invoke-Repacls '/Path' $textFile $options[0] $options[1] '/WhatIf'
        Assert-That ($result.ExitCode -ne 0 -and $result.Output -notmatch 'Initial Scan Details') `
            "Reject invalid option $options before scanning"
    }

    # A grant made through the full-control alias is visible to later operations in the same preview.
    $result = Invoke-Repacls '/Path' $textFile '/AddAccountIfMissing' 'S-1-1-0' '/FindAccount' 'S-1-1-0:DACL' '/WhatIf'
    Assert-That ($result.ExitCode -eq 0 -and $result.Output -match 'Found identifier' -and
        (Get-Acl -LiteralPath $textFile).Sddl -eq $before) 'WhatIf exposes pending grants without persisting them'

    # Exercise the real Windows DACL commit boundary without needing ownership or audit privileges.
    $aclFile = Join-Path $testRoot 'permissions.txt'
    [IO.File]::WriteAllText($aclFile, 'fixture')
    $result = Invoke-Repacls '/Path' $aclFile '/GrantPerms' 'S-1-5-32-546:(R)' `
        '/ReplaceAccount' 'S-1-5-32-546:S-1-5-11:DACL'
    $rules = (Get-Acl -LiteralPath $aclFile).GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier])
    Assert-That ($result.ExitCode -eq 0 -and $result.Output -match 'Update Successes: 1' -and
        @($rules | Where-Object { $_.IdentityReference.Value -eq 'S-1-5-32-546' }).Count -eq 0 -and
        @($rules | Where-Object { $_.IdentityReference.Value -eq 'S-1-5-11' -and
            [int]$_.FileSystemRights -eq 0x120089 }).Count -eq 1) 'Grant and replacement persist in one DACL update'
    $result = Invoke-Repacls '/Path' $aclFile '/GrantPerms' 'S-1-5-11:(R)'
    Assert-That ($result.ExitCode -eq 0 -and $result.Output -match 'Update Successes: 0') `
        'Repeating a persisted grant avoids an unnecessary write'

    # Orphan removal must spare resolvable accounts that a full domain removal would delete.
    foreach ($case in @(@('-removeorphans', 'S-1-5-32', 'S-1-5-32-544', $true),
            @('/RemoveDomain', 'S-1-5-32', 'S-1-5-32-544', $false),
            @('/RemoveOrphans', 'S-1-5-21-111-222-333', 'S-1-5-21-111-222-333-1001', $false))) {
        $command, $domain, $sid, $keep = $case
        $result = Invoke-Repacls '/Path' $textFile '/GrantPerms' "${sid}:(R)" `
            $command "${domain}:DACL" '/FindAccount' "${sid}:DACL" '/WhatIf'
        Assert-That ($result.ExitCode -eq 0 -and $result.Output -match 'Granting' -and
            ($result.Output -match 'Found identifier') -eq $keep) "$command applies the correct domain filter to $sid"
    }

    # A depth-limited scan does not need permission to list excluded children.
    $depthDirectory = Join-Path $testRoot 'depth-limited'
    New-Item -Path $depthDirectory -ItemType Directory | Out-Null
    $depthAcl = Get-Acl -LiteralPath $depthDirectory
    $restrictedAcl = Get-Acl -LiteralPath $depthDirectory
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $restrictedAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $identity, 'ListDirectory', 'None', 'None', 'Deny'))
    Set-Acl -LiteralPath $depthDirectory -AclObject $restrictedAcl
    try {
        $result = Invoke-Repacls '/Path' $depthDirectory '/MaxDepth' '0' '/Locate' $discoveryReport '.*' '/Threads' '5'
        Assert-That ($result.ExitCode -eq 0 -and @(Import-Csv -LiteralPath $discoveryReport).Count -eq 1) `
            'MaxDepth zero avoids unnecessary directory enumeration'
    } finally {
        Set-Acl -LiteralPath $depthDirectory -AclObject $depthAcl
    }

    # Real registry roots and children must be openable without administrative privileges.
    $subkey = 'Software\RepaclsReview_' + [guid]::NewGuid().ToString('N')
    $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("$subkey\child")
    $key.Dispose()
    try {
        $result = Invoke-Repacls '/PathMode' 'Registry' '/Path' "hkcu\$subkey" '/Locate' $discoveryReport '.*'
        $rows = @(Import-Csv -LiteralPath $discoveryReport)
        Assert-That ($result.ExitCode -eq 0 -and $rows.Count -eq 2 -and
            $rows.Path -contains "CURRENT_USER\$subkey\child" -and
            @($rows | Where-Object { -not $_.'Modified Time' -or $_.'Modified Time' -like '1601-*' }).Count -eq 0) `
            'Registry scans report real modification times for the root and its child'
    } finally {
        [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($subkey)
    }

    # A real malformed shortcut must propagate failure to the caller.
    $badShortcut = Join-Path $testRoot 'broken.lnk'
    [IO.File]::WriteAllText($badShortcut, 'invalid shortcut')
    $result = Invoke-Repacls '/Path' $badShortcut '/LocateShortcut' $discoveryReport '.*' '/Threads' '1'
    Assert-That ($result.ExitCode -ne 0 -and $result.Output -match 'Could not read ShellLink') `
        'Shortcut read failures return a failing exit status'

    # Distinct roots and queued descendants are each scanned exactly once under load.
    $parallelRoot = Join-Path $testRoot 'parallel'
    foreach ($index in 1..80) {
        $directory = Join-Path $parallelRoot "$index\child"
        New-Item -Path $directory -ItemType Directory -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $directory 'item.txt'), 'fixture')
    }
    $result = Invoke-Repacls '/Path' $parallelRoot '/Path' $textFile '/Locate' $discoveryReport '.*' '/Threads' '16'
    $rows = @(Import-Csv -LiteralPath $discoveryReport)
    Assert-That ($result.ExitCode -eq 0 -and $rows.Count -eq 242 -and
        @($rows.Path | Sort-Object -Unique).Count -eq 242) 'Concurrent scans complete every queued item exactly once'

    Write-Host "All $script:checks regression checks passed."
} finally {
    # Remove only the unique fixture directory created by this run.
    $resolvedRoot = [IO.Path]::GetFullPath($testRoot)
    $tempDirectory = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    if (-not $resolvedRoot.StartsWith($tempDirectory, [StringComparison]::OrdinalIgnoreCase) -or
        [IO.Path]::GetFileName($resolvedRoot) -notlike 'RepaclsRegression_*') {
        throw 'Regression cleanup path is outside its temporary directory.'
    }
    Remove-Item -LiteralPath $resolvedRoot -Recurse -Force
}
