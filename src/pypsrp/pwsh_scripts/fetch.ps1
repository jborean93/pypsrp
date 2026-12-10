# Copyright: (c) 2019, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

# Need to output as base64 strings as PS Runspaces will create individual byte objects for each byte in a byte
# array which has way more overhead than a single base64 string. The file is output in chunks followed by the
# SHA1 hash of the whole file as the last output object.

$ErrorActionPreference = 'Stop'
$raw_src_path = $MyInvocation.UnboundArguments[0]
$expand_variables = $MyInvocation.UnboundArguments[1]
if ($expand_variables -eq $true) {
    $raw_src_path = [System.Environment]::ExpandEnvironmentVariables($raw_src_path)
}
$src_path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($raw_src_path)

if (Test-Path -LiteralPath $src_path -PathType Container) {
    throw "The path at '$src_path' is a directory, src must be a file"
} elseif (-not (Test-Path -LiteralPath $src_path)) {
    throw "The path at '$src_path' does not exist"
}

$algo = [System.Security.Cryptography.SHA1CryptoServiceProvider]::Create()
$src = New-Object -TypeName System.IO.FileInfo -ArgumentList $src_path
# Each chunk is output as its own base64 string so the file is never fully
# held in memory and the client can write it out as it arrives.
$buffer = New-Object -TypeName byte[] -ArgumentList 1048576
$fs = $src.OpenRead()
try {
    while ($true) {
        $read = $fs.Read($buffer, 0, $buffer.Length)
        if ($read -eq 0) {
            break
        }

        $algo.TransformBlock($buffer, 0, $read, $buffer, 0) > $null
        Write-Output -InputObject ([System.Convert]::ToBase64String($buffer, 0, $read))
    }
} finally {
    $fs.Dispose()
}

# Output the actual hash of the file so the client can validate the fetch data isn't mangled.
$algo.TransformFinalBlock($buffer, 0, 0) > $null
$hash = [System.BitConverter]::ToString($algo.Hash)
$hash.Replace("-", "").ToLowerInvariant()
