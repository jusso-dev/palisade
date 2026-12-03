// Keep each declared workload alive until Windows identifies its image.
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

public sealed class HostedPilotProcess
{
    public uint Id { get; private set; }
    public string ImagePath { get; private set; }
    public DateTime StartUtc { get; private set; }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfo
    {
        internal uint Size;
        internal IntPtr Reserved, Desktop, Title;
        internal uint X, Y, XSize, YSize, XChars, YChars, Fill, Flags;
        internal ushort ShowWindow, ReservedSize;
        internal IntPtr ReservedBytes, StdInput, StdOutput, StdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInfo
    {
        internal IntPtr Process, Thread;
        internal uint ProcessId, ThreadId;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool CreateProcessW(string application, StringBuilder commandLine,
        IntPtr processAttributes, IntPtr threadAttributes, bool inheritHandles, uint flags,
        IntPtr environment, string directory, ref StartupInfo startup, out ProcessInfo process);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags,
        StringBuilder image, ref uint length);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(IntPtr process, out long created, out long exited,
        out long kernel, out long user);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint ResumeThread(IntPtr thread);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);

    [DllImport("kernel32.dll")]
    private static extern bool TerminateProcess(IntPtr process, uint exitCode);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    private static Win32Exception Error(string operation)
    {
        int code = Marshal.GetLastWin32Error();
        return new Win32Exception(code, operation + " failed with Windows error " + code);
    }

    public static HostedPilotProcess Observe(string path, string arguments)
    {
        // A hidden console lets the fixtures write ordinary console output.
        const uint startUseShowWindow = 1, createSuspended = 4, createNewConsole = 16;
        var startup = new StartupInfo { Size = (uint)Marshal.SizeOf<StartupInfo>(), Flags = startUseShowWindow };
        var command = new StringBuilder("\"" + path + "\" " + arguments);
        ProcessInfo child;
        if (!CreateProcessW(path, command, IntPtr.Zero, IntPtr.Zero, false,
            createSuspended | createNewConsole, IntPtr.Zero, Path.GetDirectoryName(path), ref startup, out child))
            throw Error("CreateProcessW");

        bool exited = false;
        try
        {
            var image = new StringBuilder(32768);
            uint length = (uint)image.Capacity;
            if (!QueryFullProcessImageNameW(child.Process, 0, image, ref length))
                throw Error("QueryFullProcessImageNameW");
            string observed = image.ToString();
            if (!string.Equals(path, observed, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Unexpected launched image.");

            long created, unusedExit, kernel, user;
            if (!GetProcessTimes(child.Process, out created, out unusedExit, out kernel, out user))
                throw Error("GetProcessTimes");
            if (ResumeThread(child.Thread) == uint.MaxValue)
                throw Error("ResumeThread");

            uint wait = WaitForSingleObject(child.Process, 30000);
            if (wait == 258)
                throw new TimeoutException("Timed out waiting for declared launch.");
            if (wait != 0)
                throw Error("WaitForSingleObject");
            exited = true;
            uint exitCode;
            if (!GetExitCodeProcess(child.Process, out exitCode))
                throw Error("GetExitCodeProcess");
            if (exitCode != 0)
                throw new InvalidOperationException("Declared launch returned " + exitCode);

            return new HostedPilotProcess { Id = child.ProcessId, ImagePath = observed,
                StartUtc = DateTime.FromFileTimeUtc(created) };
        }
        finally
        {
            if (!exited)
                TerminateProcess(child.Process, 1);
            CloseHandle(child.Thread);
            CloseHandle(child.Process);
        }
    }
}
