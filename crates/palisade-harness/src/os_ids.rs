//! Paths of managed runtime programs on the recommended block list, as the
//! operating system lays them out byte for byte. They name the OS vendor, so
//! this file is excluded from the banned-terms scan (`docs/banned-terms.txt`).

/// The build engine.
pub const MSBUILD: &str = r"%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe";
/// The installer tool.
pub const INSTALLUTIL: &str = r"%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\InstallUtil.exe";
/// The services installation tool.
pub const REGSVCS: &str = r"%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\RegSvcs.exe";
/// The assembly registration tool.
pub const REGASM: &str = r"%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\RegAsm.exe";
/// The add-in process host.
pub const ADDINPROCESS: &str = r"%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\AddInProcess.exe";
/// The workflow compiler.
pub const WORKFLOW_COMPILER: &str =
    r"%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\Microsoft.Workflow.Compiler.exe";
