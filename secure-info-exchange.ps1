param(
    [string]$Message,
    [int]$PrivateKeyA,
    [int]$PrivateKeyB
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$p = [System.Numerics.BigInteger]199
$g = [System.Numerics.BigInteger]127

function Get-AsciiHexString {
    param([string]$Text)

    ([Text.Encoding]::ASCII.GetBytes($Text) | ForEach-Object { $_.ToString('X2') }) -join ' '
}

function Get-BlockHexString {
    param([byte[]]$Bytes)

    ($Bytes | ForEach-Object { $_.ToString('X2') }) -join ' '
}

function Read-IntegerInput {
    param([string]$Prompt)

    while ($true) {
        $value = Read-Host $Prompt
        try {
            return [int]$value
        }
        catch {
            Write-Host 'Please enter a valid integer value.'
        }
    }
}

function Split-IntoBlocks {
    param(
        [string]$Text,
        [int]$BlockSize = 16
    )

    for ($offset = 0; $offset -lt $Text.Length; $offset += $BlockSize) {
        $length = [Math]::Min($BlockSize, $Text.Length - $offset)
        $block = $Text.Substring($offset, $length)
        if ($block.Length -lt $BlockSize) {
            $block += '@' * ($BlockSize - $block.Length)
        }

        [pscustomobject]@{
            Text = $block
            Hex  = Get-AsciiHexString $block
        }
    }
}

function Get-DhPublicValue {
    param([int]$PrivateKey)

    [System.Numerics.BigInteger]::ModPow($g, $PrivateKey, $p)
}

function Get-DhSharedKey {
    param(
        [int]$OtherPublicValue,
        [int]$PrivateKey
    )

    [System.Numerics.BigInteger]::ModPow([System.Numerics.BigInteger]$OtherPublicValue, $PrivateKey, $p)
}

function Get-AesKeyBytesFromSharedKey {
    param([System.Numerics.BigInteger]$SharedKey)

    $sharedText = $SharedKey.ToString()

    switch ($sharedText.Length) {
        1 { $pattern = $sharedText + 'C'; $repeatCount = 8 }
        2 { $pattern = $sharedText + 'DD'; $repeatCount = 4 }
        3 { $pattern = $sharedText + 'F'; $repeatCount = 4 }
        default {
            throw "Unsupported shared key length: $($sharedText.Length)."
        }
    }

    $expanded = ($pattern * $repeatCount)
    [Text.Encoding]::ASCII.GetBytes($expanded)
}

function New-AesCipher {
    param([byte[]]$KeyBytes)

    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.Mode = [System.Security.Cryptography.CipherMode]::ECB
    $aes.Padding = [System.Security.Cryptography.PaddingMode]::None
    $aes.BlockSize = 128
    $aes.KeySize = 128
    $aes.Key = $KeyBytes
    $aes
}

function Encrypt-Block {
    param(
        [string]$Block,
        [byte[]]$KeyBytes
    )

    $aes = New-AesCipher -KeyBytes $KeyBytes
    try {
        $bytes = [Text.Encoding]::ASCII.GetBytes($Block)
        $encryptor = $aes.CreateEncryptor()
        try {
            $cipherBytes = $encryptor.TransformFinalBlock($bytes, 0, $bytes.Length)
        }
        finally {
            $encryptor.Dispose()
        }

        [pscustomobject]@{
            CipherBytes = $cipherBytes
            CipherHex    = Get-BlockHexString $cipherBytes
        }
    }
    finally {
        $aes.Dispose()
    }
}

function Decrypt-Block {
    param(
        [byte[]]$CipherBytes,
        [byte[]]$KeyBytes
    )

    $aes = New-AesCipher -KeyBytes $KeyBytes
    try {
        $decryptor = $aes.CreateDecryptor()
        try {
            $plainBytes = $decryptor.TransformFinalBlock($CipherBytes, 0, $CipherBytes.Length)
        }
        finally {
            $decryptor.Dispose()
        }

        [Text.Encoding]::ASCII.GetString($plainBytes)
    }
    finally {
        $aes.Dispose()
    }
}

if (-not $PSBoundParameters.ContainsKey('Message')) {
    $Message = Read-Host 'Enter the message'
}
if (-not $PSBoundParameters.ContainsKey('PrivateKeyA')) {
    $PrivateKeyA = Read-IntegerInput 'Enter private key for User A (decimal ASCII value)'
}
if (-not $PSBoundParameters.ContainsKey('PrivateKeyB')) {
    $PrivateKeyB = Read-IntegerInput 'Enter private key for User B (decimal ASCII value)'
}

$publicA = Get-DhPublicValue -PrivateKey $PrivateKeyA
$publicB = Get-DhPublicValue -PrivateKey $PrivateKeyB
$sharedA = Get-DhSharedKey -OtherPublicValue $publicB -PrivateKey $PrivateKeyA
$sharedB = Get-DhSharedKey -OtherPublicValue $publicA -PrivateKey $PrivateKeyB

if ($sharedA -ne $sharedB) {
    throw 'Shared keys do not match.'
}

$keyBytes = Get-AesKeyBytesFromSharedKey -SharedKey $sharedA
$blocks = Split-IntoBlocks -Text $Message -BlockSize 16

Write-Host 'Secure Information Exchange Program Simulation'
Write-Host ''
Write-Host 'Step 1: User Input'
Write-Host ('  Message: "{0}"' -f $Message)
Write-Host ('  User A private key: {0}' -f $PrivateKeyA)
Write-Host ('  User B private key: {0}' -f $PrivateKeyB)
Write-Host ''
Write-Host 'Step 2: Diffie-Hellman'
Write-Host ('  Prime (p) = {0}' -f $p)
Write-Host ('  Generator (g) = {0}' -f $g)
Write-Host ('User A private key: {0}' -f $PrivateKeyA)
Write-Host ('User A public value: {0}' -f $publicA)
Write-Host ('User B private key: {0}' -f $PrivateKeyB)
Write-Host ('User B public value: {0}' -f $publicB)
Write-Host ('Shared key: {0}' -f $sharedA)
Write-Host ''
Write-Host 'Step 3: Transform Shared Key to 128-bit AES Key'
Write-Host ('  Shared key as text: {0}' -f $sharedA)
Write-Host ('  AES-128 key material: {0}' -f ([Text.Encoding]::ASCII.GetString($keyBytes)))
Write-Host ('  AES-128 key bytes : {0}' -f (Get-BlockHexString $keyBytes))
Write-Host ''
Write-Host 'Step 4: Message Blocking and Padding'
Write-Host ('  Message length: {0} characters' -f $Message.Length)
Write-Host ('  Block size: {0} characters' -f 16)
Write-Host ('  Total blocks: {0}' -f $blocks.Count)
Write-Host ''
Write-Host 'Step 5: AES-128 Encryption (ECB mode, no padding)'

$encryptedBlocks = New-Object System.Collections.Generic.List[object]
$index = 1
foreach ($block in $blocks) {
    $encrypted = Encrypt-Block -Block $block.Text -KeyBytes $keyBytes
    $encryptedBlocks.Add($encrypted) | Out-Null

    Write-Host ('Sub-message{0}: "{1}"' -f $index, $block.Text)
    Write-Host ('  ASCII hex : [{0}]' -f $block.Hex)
    Write-Host ('  Cipher hex: [{0}]' -f $encrypted.CipherHex)
    $index++
}

Write-Host ''
Write-Host 'Step 6: Concatenated Encrypted Message'
$cipherTextHex = ($encryptedBlocks | ForEach-Object { $_.CipherHex }) -join "`n  "
Write-Host ('  Total encrypted length: {0} bytes ({1} bits)' -f ($encryptedBlocks.Count * 16), ($encryptedBlocks.Count * 16 * 8))
Write-Host ('  {0}' -f $cipherTextHex)
Write-Host ''
Write-Host 'Step 7: Decryption Check'
$recovered = foreach ($cipher in $encryptedBlocks) {
    Decrypt-Block -CipherBytes $cipher.CipherBytes -KeyBytes $keyBytes
}

$original = ($recovered -join '') -replace '@+$', ''
Write-Host ('  Decrypted message: {0}' -f $original)
Write-Host ''
Write-Host 'Simulation complete. Encrypted data ready for transmission.'
Write-Host ('Receiver can decrypt using the shared key ({0}) and AES key ({1}).' -f $sharedA, ([Text.Encoding]::ASCII.GetString($keyBytes)))
