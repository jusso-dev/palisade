# One fresh document process per launch. The parent times from process creation to readiness.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Document, [switch]$Headless)
$ErrorActionPreference = 'Stop'
$text = [IO.File]::ReadAllText($Document)
if ($text.Length -eq 0) { throw 'The reference document is empty' }
if ($Headless) {
    [Console]::WriteLine([Diagnostics.Stopwatch]::GetTimestamp())
    exit 0
}
Add-Type -AssemblyName System.Windows.Forms
$form = New-Object Windows.Forms.Form
try {
    $box = New-Object Windows.Forms.TextBox
    $box.Multiline = $true
    $box.Dock = 'Fill'
    $box.Text = $text
    $form.Controls.Add($box)
    $form.Add_Shown({
        $form.Refresh()
        [Console]::WriteLine([Diagnostics.Stopwatch]::GetTimestamp())
        $form.Close()
    })
    [Windows.Forms.Application]::Run($form)
} finally {
    $form.Dispose()
}
