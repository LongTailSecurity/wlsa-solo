using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace Solo.Core.Live.Windows;

/// <summary>
/// Windows API で現在の状態を読み取る。
/// </summary>
/// <remarks>
/// <list type="bullet">
///   <item>外部コマンドも WMI も使わない（調査対象の PC に余計な痕跡を増やさない）。</item>
///   <item>他プロセスのメモリは読まない（PROCESS_VM_READ を要求しない）。</item>
///   <item>待ち受けポートは取得しない。</item>
/// </list>
/// 構造体のオフセットは 64 ビット版 Windows のもの（配布形式は win-x64 のみ）。
/// </remarks>
[SupportedOSPlatform("windows")]
public sealed class WindowsLiveStateReader : ILiveStateReader
{
    private const int ErrorInsufficientBuffer = 122;
    private const int ErrorMoreData = 234;
    private const int StatusInfoLengthMismatch = unchecked((int)0xC0000004);

    /// <summary>取得中に件数が増えたときにやり直す回数。</summary>
    private const int MaxAttempts = 8;

    public WindowsLiveStateReader()
    {
        if (!Environment.Is64BitProcess)
        {
            throw new PlatformNotSupportedException("64 ビット版でのみ動作します。");
        }
    }

    // ---- 接続 --------------------------------------------------------------

    /// <inheritdoc />
    public LiveReadResult<LiveConnection> ReadConnections()
    {
        var items = new List<LiveConnection>();
        ReadTcpTable(NativeMethods.AfInet, rowSize: 24, row => AddConnection(
            items,
            state: Marshal.ReadInt32(row, 0),
            localAddress: ReadAddress(row, 4, 4),
            localPort: ReadPort(row, 8),
            remoteAddress: ReadAddress(row, 12, 4),
            remotePort: ReadPort(row, 16),
            processId: Marshal.ReadInt32(row, 20)));
        ReadTcpTable(NativeMethods.AfInet6, rowSize: 56, row => AddConnection(
            items,
            state: Marshal.ReadInt32(row, 48),
            localAddress: ReadAddress(row, 0, 16),
            localPort: ReadPort(row, 20),
            remoteAddress: ReadAddress(row, 24, 16),
            remotePort: ReadPort(row, 44),
            processId: Marshal.ReadInt32(row, 52)));
        return new LiveReadResult<LiveConnection>(items, 0);
    }

    private static void AddConnection(
        List<LiveConnection> items,
        int state,
        string localAddress,
        int localPort,
        string remoteAddress,
        int remotePort,
        int processId)
    {
        const int synSent = 3;
        const int established = 5;
        if (state is synSent or established)
        {
            items.Add(new LiveConnection(
                localAddress, localPort, remoteAddress, remotePort, state == established, processId));
        }
    }

    private static void ReadTcpTable(int addressFamily, int rowSize, Action<IntPtr> onRow)
    {
        var size = 0;
        for (var attempt = 0; attempt < MaxAttempts; attempt++)
        {
            var buffer = size == 0 ? IntPtr.Zero : Marshal.AllocHGlobal(size);
            try
            {
                var error = NativeMethods.GetExtendedTcpTable(
                    buffer, ref size, false, addressFamily, NativeMethods.TcpTableOwnerPidConnections, 0);
                if (error == 0 && buffer != IntPtr.Zero)
                {
                    var count = Marshal.ReadInt32(buffer);
                    for (var i = 0; i < count; i++)
                    {
                        onRow(buffer + 4 + (i * rowSize));
                    }
                    return;
                }
                if (error != ErrorInsufficientBuffer)
                {
                    throw new Win32Exception(error);
                }
                size += rowSize * 32; // 次の呼び出しまでに増える分の余裕
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        throw new Win32Exception(ErrorInsufficientBuffer);
    }

    private static string ReadAddress(IntPtr row, int offset, int length)
    {
        var bytes = new byte[length];
        Marshal.Copy(row + offset, bytes, 0, length);
        return new IPAddress(bytes).ToString();
    }

    private static int ReadPort(IntPtr row, int offset) =>
        (Marshal.ReadByte(row, offset) << 8) | Marshal.ReadByte(row, offset + 1);

    // ---- プロセス ----------------------------------------------------------

    /// <inheritdoc />
    public LiveReadResult<LiveProcess> ReadProcesses()
    {
        var items = new List<LiveProcess>();
        var unreadable = 0;
        var size = 1024 * 1024;

        for (var attempt = 0; attempt < MaxAttempts; attempt++)
        {
            var buffer = Marshal.AllocHGlobal(size);
            try
            {
                var status = NativeMethods.NtQuerySystemInformation(
                    NativeMethods.SystemProcessInformation, buffer, size, out var needed);
                if (status == StatusInfoLengthMismatch)
                {
                    size = Math.Max(needed, size) + (256 * 1024);
                    continue;
                }
                if (status != 0)
                {
                    throw new InvalidOperationException($"NtQuerySystemInformation failed: 0x{status:X8}");
                }

                var entry = buffer;
                while (true)
                {
                    var id = (int)Marshal.ReadInt64(entry, 0x50);
                    if (id != 0) // System Idle Process は実体がない
                    {
                        var process = ReadProcess(entry, id);
                        items.Add(process);
                        if (process.Path is null)
                        {
                            unreadable++;
                        }
                    }

                    var next = Marshal.ReadInt32(entry);
                    if (next == 0)
                    {
                        return new LiveReadResult<LiveProcess>(items, unreadable);
                    }
                    entry += next;
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        throw new InvalidOperationException("プロセス一覧の大きさが定まりませんでした。");
    }

    private static LiveProcess ReadProcess(IntPtr entry, int id)
    {
        // 開始時刻・親 ID・名前はシステム全体の一覧に入っており、一般権限でも全プロセス分を読める。
        var createTime = Marshal.ReadInt64(entry, 0x20);
        var nameLength = (ushort)Marshal.ReadInt16(entry, 0x38);
        var nameBuffer = Marshal.ReadIntPtr(entry, 0x40);
        var name = nameBuffer == IntPtr.Zero
            ? string.Empty
            : Marshal.PtrToStringUni(nameBuffer, nameLength / 2) ?? string.Empty;
        var parentId = (int)Marshal.ReadInt64(entry, 0x58);
        DateTimeOffset? startTime = createTime > 0
            ? new DateTimeOffset(DateTime.FromFileTimeUtc(createTime))
            : null;

        string? path = null;
        string? commandLine = null;
        var handle = NativeMethods.OpenProcess(NativeMethods.ProcessQueryLimitedInformation, false, id);
        if (handle != IntPtr.Zero)
        {
            try
            {
                // 一覧を取った後に PID が再利用されていたら、別のプロセスの情報を混ぜない。
                if (NativeMethods.GetProcessTimes(handle, out var created, out _, out _, out _) &&
                    created == createTime)
                {
                    path = ReadImagePath(handle);
                    commandLine = ReadCommandLine(handle);
                }
            }
            finally
            {
                NativeMethods.CloseHandle(handle);
            }
        }

        return new LiveProcess(id, parentId, name, path, startTime, commandLine);
    }

    private static string? ReadImagePath(IntPtr process)
    {
        var builder = new StringBuilder(32 * 1024);
        var length = builder.Capacity;
        return NativeMethods.QueryFullProcessImageName(process, 0, builder, ref length)
            ? builder.ToString()
            : null;
    }

    private static string? ReadCommandLine(IntPtr process)
    {
        // 将来の Windows で使えなくなる可能性がある。その場合は「不明」として続ける。
        _ = NativeMethods.NtQueryInformationProcess(
            process, NativeMethods.ProcessCommandLineInformation, IntPtr.Zero, 0, out var size);
        if (size is <= 16 or > 1024 * 1024)
        {
            return null;
        }

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (NativeMethods.NtQueryInformationProcess(
                    process, NativeMethods.ProcessCommandLineInformation, buffer, size, out _) != 0)
            {
                return null;
            }
            var length = (ushort)Marshal.ReadInt16(buffer);
            var text = Marshal.ReadIntPtr(buffer, 8);
            return text == IntPtr.Zero ? null : Marshal.PtrToStringUni(text, length / 2);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    // ---- セッション --------------------------------------------------------

    /// <inheritdoc />
    public LiveReadResult<LiveSession> ReadSessions()
    {
        if (!NativeMethods.WTSEnumerateSessions(IntPtr.Zero, 0, 1, out var sessions, out var count))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }

        var items = new List<LiveSession>();
        try
        {
            const int entrySize = 24; // SessionId(4) + 詰め物(4) + 名前(8) + 状態(4) + 詰め物(4)
            const int stateActive = 0;
            const int protocolRemoteDesktop = 2;
            for (var i = 0; i < count; i++)
            {
                var entry = sessions + (i * entrySize);
                var id = Marshal.ReadInt32(entry);
                var user = QuerySession(id, NativeMethods.WtsUserName, (p, _) => Marshal.PtrToStringUni(p));
                if (string.IsNullOrEmpty(user))
                {
                    continue; // サービス用や待機中のセッションには利用者がいない
                }

                var (logonTime, connectTime) =
                    QuerySession<(DateTimeOffset?, DateTimeOffset?)>(id, NativeMethods.WtsSessionInfo, ReadSessionTimes);
                items.Add(new LiveSession(
                    id,
                    user,
                    QuerySession(id, NativeMethods.WtsDomainName, (p, _) => Marshal.PtrToStringUni(p)),
                    Marshal.ReadInt32(entry, 16) == stateActive,
                    QuerySession<int?>(id, NativeMethods.WtsClientProtocolType, (p, _) => Marshal.ReadInt16(p))
                        == protocolRemoteDesktop,
                    logonTime,
                    connectTime));
            }
        }
        finally
        {
            NativeMethods.WTSFreeMemory(sessions);
        }
        return new LiveReadResult<LiveSession>(items, 0);
    }

    /// <summary>WTSINFOW から、ログオン時刻と最後に接続した時刻を読む。</summary>
    private static (DateTimeOffset? Logon, DateTimeOffset? Connect) ReadSessionTimes(IntPtr info, int size)
    {
        const int connectTimeOffset = 176;
        const int logonTimeOffset = 200;
        return (Read(logonTimeOffset), Read(connectTimeOffset));

        DateTimeOffset? Read(int offset)
        {
            if (size < offset + 8)
            {
                return null;
            }
            var fileTime = Marshal.ReadInt64(info, offset);
            return fileTime > 0 ? new DateTimeOffset(DateTime.FromFileTimeUtc(fileTime)) : null;
        }
    }

    private static T? QuerySession<T>(int sessionId, int infoClass, Func<IntPtr, int, T?> read)
    {
        if (!NativeMethods.WTSQuerySessionInformation(
                IntPtr.Zero, sessionId, infoClass, out var buffer, out var size))
        {
            return default;
        }
        try
        {
            return read(buffer, size);
        }
        finally
        {
            NativeMethods.WTSFreeMemory(buffer);
        }
    }

    // ---- サービス ----------------------------------------------------------

    /// <inheritdoc />
    public LiveReadResult<LiveService> ReadServices()
    {
        var manager = NativeMethods.OpenSCManager(
            null, null, NativeMethods.ScManagerConnect | NativeMethods.ScManagerEnumerateService);
        if (manager == IntPtr.Zero)
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }

        try
        {
            var items = new List<LiveService>();
            EnumerateServices(manager, NativeMethods.ServiceWin32, isDriver: false, items);
            EnumerateServices(manager, NativeMethods.ServiceDriver, isDriver: true, items);
            return new LiveReadResult<LiveService>(items, items.Count(s => s.CommandLine is null));
        }
        finally
        {
            NativeMethods.CloseServiceHandle(manager);
        }
    }

    private static void EnumerateServices(IntPtr manager, int serviceType, bool isDriver, List<LiveService> items)
    {
        const int entrySize = 56;
        const int sharedProcessFlag = 0x20;
        var size = 0;
        for (var attempt = 0; attempt < MaxAttempts; attempt++)
        {
            var buffer = size == 0 ? IntPtr.Zero : Marshal.AllocHGlobal(size);
            try
            {
                var resume = 0;
                if (NativeMethods.EnumServicesStatusEx(
                        manager, 0, serviceType, NativeMethods.ServiceStateAll,
                        buffer, size, out var needed, out var count, ref resume, null))
                {
                    for (var i = 0; i < count; i++)
                    {
                        var entry = buffer + (i * entrySize);
                        var name = Marshal.PtrToStringUni(Marshal.ReadIntPtr(entry)) ?? string.Empty;
                        var (startType, commandLine) = ReadServiceConfig(manager, name);
                        items.Add(new LiveService(
                            name,
                            Marshal.PtrToStringUni(Marshal.ReadIntPtr(entry, 8)) ?? name,
                            isDriver,
                            !isDriver && (Marshal.ReadInt32(entry, 16) & sharedProcessFlag) != 0,
                            (LiveServiceState)Marshal.ReadInt32(entry, 20),
                            Marshal.ReadInt32(entry, 44),
                            startType,
                            commandLine));
                    }
                    return;
                }

                var error = Marshal.GetLastPInvokeError();
                if (error != ErrorMoreData)
                {
                    throw new Win32Exception(error);
                }
                size += needed + 4096;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        throw new Win32Exception(ErrorMoreData);
    }

    private static (LiveServiceStartType? StartType, string? CommandLine) ReadServiceConfig(
        IntPtr manager, string name)
    {
        var service = NativeMethods.OpenService(manager, name, NativeMethods.ServiceQueryConfig);
        if (service == IntPtr.Zero)
        {
            return (null, null);
        }

        try
        {
            NativeMethods.QueryServiceConfig(service, IntPtr.Zero, 0, out var size);
            if (size <= 0)
            {
                return (null, null);
            }
            var buffer = Marshal.AllocHGlobal(size);
            try
            {
                return NativeMethods.QueryServiceConfig(service, buffer, size, out _)
                    ? ((LiveServiceStartType)Marshal.ReadInt32(buffer, 4),
                        Marshal.PtrToStringUni(Marshal.ReadIntPtr(buffer, 16)))
                    : (null, null);
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        finally
        {
            NativeMethods.CloseServiceHandle(service);
        }
    }
}
