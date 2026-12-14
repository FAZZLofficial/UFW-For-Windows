$script:JsonSchemaVersion = 1

function ConvertTo-UfwJsonText($Value) {
    $text = ConvertTo-Json -InputObject $Value -Depth 10 -Compress
    return [regex]::Replace($text, '[^\x20-\x7E]', { param($m) '\u{0:x4}' -f [int][char]$m.Value })
}

function Write-UfwJson {
    param([string]$Command, $Data = $null, $ErrorInfo = $null)
    $envelope = [ordered]@{
        schemaVersion = $script:JsonSchemaVersion
        tool          = 'ufw'
        toolVersion   = $script:UfwVersion
        command       = $Command
        success       = ($null -eq $ErrorInfo)
        data          = $Data
        error         = $ErrorInfo
        warnings      = @($script:Warnings.ToArray())
    }
    [Console]::Out.WriteLine((ConvertTo-UfwJsonText $envelope))
}
