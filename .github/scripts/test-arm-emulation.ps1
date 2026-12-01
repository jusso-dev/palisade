# Runs in the native Windows 11 ARM64 test job.
$ErrorActionPreference = 'Stop'
$source = Join-Path $env:RUNNER_TEMP 'palisade_machine_probe.rs'
$fixture = Join-Path $env:RUNNER_TEMP 'palisade_machine_probe.exe'
# The parent test holds stdin open while inspecting the process.
'fn main() { let _ = std::io::stdin().read_line(&mut String::new()); }' | Set-Content -Encoding ascii $source
try {
    rustup target add x86_64-pc-windows-msvc
    if ($LASTEXITCODE -ne 0) { throw "Failed to install the x64 target ($LASTEXITCODE)." }
    rustc --target x86_64-pc-windows-msvc $source -o $fixture
    if ($LASTEXITCODE -ne 0) { throw "Failed to compile the x64 fixture ($LASTEXITCODE)." }
    $env:PALISADE_TEST_X64_PROCESS = $fixture
    cargo nextest run --locked -p palisade-agent --test platform --run-ignored only --no-tests fail -E 'test(x64_child_on_arm64_reports_emulation)'
    if ($LASTEXITCODE -ne 0) { throw "The x64 emulation check failed ($LASTEXITCODE)." }
} finally {
    Remove-Item Env:PALISADE_TEST_X64_PROCESS -ErrorAction SilentlyContinue
    Remove-Item $fixture, $source -Force -ErrorAction SilentlyContinue
}
