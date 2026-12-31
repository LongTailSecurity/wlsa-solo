using System;
using System.Runtime.InteropServices;
using System.Text;

// このアセンブリが呼ぶネイティブ DLL は Windows 標準のものだけ。アプリと同じフォルダに
// 置かれた同名の偽 DLL を読み込まないよう、検索先を System32 に限定する。
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace Solo.Core.Live.Windows;

internal static class NativeMethods
{
    internal const int AfInet = 2;
    internal const int AfInet6 = 23;

    /// <summary>TCP_TABLE_OWNER_PID_CONNECTIONS。待ち受けポートを含まない種類。</summary>
    internal const int TcpTableOwnerPidConnections = 4;

    internal const int SystemProcessInformation = 5;
    internal const int ProcessCommandLineInformation = 60;
    internal const uint ProcessQueryLimitedInformation = 0x1000;

    internal const int WtsUserName = 5;
    internal const int WtsDomainName = 7;
    internal const int WtsClientProtocolType = 16;
    internal const int WtsSessionInfo = 24;

    internal const uint ScManagerConnect = 0x1;
    internal const uint ScManagerEnumerateService = 0x4;
    internal const uint ServiceQueryConfig = 0x1;
    internal const int ServiceWin32 = 0x30;
    internal const int ServiceDriver = 0x0B;
    internal const int ServiceStateAll = 3;

    [DllImport("iphlpapi.dll")]
    internal static extern int GetExtendedTcpTable(
        IntPtr table, ref int size, [MarshalAs(UnmanagedType.Bool)] bool order, int addressFamily, int tableClass, int reserved);

    [DllImport("ntdll.dll")]
    internal static extern int NtQuerySystemInformation(int infoClass, IntPtr buffer, int size, out int needed);

    [DllImport("ntdll.dll")]
    internal static extern int NtQueryInformationProcess(
        IntPtr process, int infoClass, IntPtr buffer, int size, out int needed);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern IntPtr OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, int processId);

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool GetProcessTimes(
        IntPtr process, out long creation, out long exit, out long kernel, out long user);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "QueryFullProcessImageNameW")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool QueryFullProcessImageName(
        IntPtr process, int flags, StringBuilder path, ref int length);

    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "WTSEnumerateSessionsW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool WTSEnumerateSessions(
        IntPtr server, int reserved, int version, out IntPtr sessions, out int count);

    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "WTSQuerySessionInformationW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool WTSQuerySessionInformation(
        IntPtr server, int sessionId, int infoClass, out IntPtr buffer, out int size);

    [DllImport("wtsapi32.dll")]
    internal static extern void WTSFreeMemory(IntPtr memory);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "OpenSCManagerW", SetLastError = true)]
    internal static extern IntPtr OpenSCManager(string? machine, string? database, uint access);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "OpenServiceW", SetLastError = true)]
    internal static extern IntPtr OpenService(IntPtr manager, string name, uint access);

    [DllImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool CloseServiceHandle(IntPtr handle);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "EnumServicesStatusExW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool EnumServicesStatusEx(
        IntPtr manager, int infoLevel, int serviceType, int serviceState,
        IntPtr buffer, int size, out int needed, out int count, ref int resume, string? group);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "QueryServiceConfigW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool QueryServiceConfig(IntPtr service, IntPtr buffer, int size, out int needed);
}
