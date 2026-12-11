# Copyright: (c) 2019, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

# Need to output as base64 strings as PS Runspaces will create individual byte objects for each byte in a byte
# array which has way more overhead than a single base64 string. The first output is the format of the data, 'raw'
# or 'deflate', followed by the file in base64 chunks and then the SHA256 hash of the uncompressed file as the last
# output object. The third argument is the requested compression, 'none', 'deflate', or 'default'. With 'default' the
# first block is compressed on its own first, the file is only sent as a raw Deflate stream if that made the block
# smaller.

$ErrorActionPreference = 'Stop'
$raw_src_path = $MyInvocation.UnboundArguments[0]
$expand_variables = $MyInvocation.UnboundArguments[1]
$compression = $MyInvocation.UnboundArguments[2]
if (@('none', 'deflate', 'default') -notcontains $compression) {
    throw "Unsupported compression '$compression'"
}
$file_share = [System.IO.FileShare][int]$MyInvocation.UnboundArguments[3]
if ($expand_variables -eq $true) {
    $raw_src_path = [System.Environment]::ExpandEnvironmentVariables($raw_src_path)
}
$src_path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($raw_src_path)

if (Test-Path -LiteralPath $src_path -PathType Container) {
    throw "The path at '$src_path' is a directory, src must be a file"
} elseif (-not (Test-Path -LiteralPath $src_path)) {
    throw "The path at '$src_path' does not exist"
}

Function New-DeflateStream {
    Param ([System.IO.Stream]$Stream)

    New-Object -TypeName System.IO.Compression.DeflateStream -ArgumentList @(
        $Stream, [System.IO.Compression.CompressionMode]::Compress, $true)
}

$algo = New-Object -TypeName System.Security.Cryptography.SHA256CryptoServiceProvider
# Each chunk is output as its own base64 string so the file is never fully
# held in memory and the client can write it out as it arrives.
$buffer = New-Object -TypeName byte[] -ArgumentList 1048576
# The share mode is what other processes can do with the file while it is read, it defaults to Read. With Write the
# file is read until the end so if it changes while it is read the data can be a mix of the old and new contents.
$fs = New-Object -TypeName System.IO.FileStream -ArgumentList $src_path, 'Open', 'Read', $file_share
try {
    $read = $fs.Read($buffer, 0, $buffer.Length)

    # .NET Framework writes nothing, not even an empty Deflate block, when no data was compressed so an empty file is
    # always sent raw.
    $use_deflate = $compression -eq 'deflate' -and $read -gt 0
    if ($compression -eq 'default' -and $read -gt 0) {
        $trial = New-Object -TypeName System.IO.MemoryStream
        $trial_deflate = New-DeflateStream -Stream $trial
        $trial_deflate.Write($buffer, 0, $read)
        $trial_deflate.Dispose()
        $use_deflate = $trial.Length -lt $read
    }

    $deflate = $null
    if ($use_deflate) {
        $compressed = New-Object -TypeName System.IO.MemoryStream
        $deflate = New-DeflateStream -Stream $compressed
    }

    if ($deflate) {
        'deflate'
    }
    else {
        'raw'
    }

    while ($read -gt 0) {
        $algo.TransformBlock($buffer, 0, $read, $buffer, 0) > $null
        if ($deflate) {
            $deflate.Write($buffer, 0, $read)
            if ($compressed.Length -ge $buffer.Length) {
                [System.Convert]::ToBase64String($compressed.GetBuffer(), 0, [int]$compressed.Length)
                $compressed.SetLength(0)
            }
        }
        else {
            [System.Convert]::ToBase64String($buffer, 0, $read)
        }

        $read = $fs.Read($buffer, 0, $buffer.Length)
    }

    if ($deflate) {
        $deflate.Dispose()
        if ($compressed.Length -gt 0) {
            [System.Convert]::ToBase64String($compressed.GetBuffer(), 0, [int]$compressed.Length)
        }
    }
} finally {
    $fs.Dispose()
}

# Output the actual hash of the file so the client can validate the fetch data isn't mangled.
$algo.TransformFinalBlock($buffer, 0, 0) > $null
$hash = [System.BitConverter]::ToString($algo.Hash)
$hash.Replace("-", "").ToLowerInvariant()
