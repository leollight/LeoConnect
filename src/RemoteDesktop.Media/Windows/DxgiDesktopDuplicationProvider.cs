using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace RemoteDesktop.Media.Windows;

[SupportedOSPlatform("windows")]
public sealed class DxgiDesktopDuplicationProvider : IScreenCapture
{
    private static readonly Guid IID_IDXGIFactory1 = new("770AAE78-F26F-4DBA-A829-253C83D1B387");
    private static readonly Guid IID_IDXGIOutput1 = new("00CDDEA8-939B-4B83-A340-A685226666CC");

    private const int DXGI_ERROR_WAIT_TIMEOUT = unchecked((int)0x887A0027);
    private const int DXGI_ERROR_ACCESS_LOST = unchecked((int)0x887A0026);
    private const int DXGI_ERROR_SESSION_DISCONNECTED = unchecked((int)0x887A0028);
    private const int DXGI_ERROR_MODE_CHANGE_IN_PROGRESS = unchecked((int)0x887A0025);
    private const int E_ACCESSDENIED = unchecked((int)0x80070005);

    private readonly object _syncLock = new();
    private D3D11CaptureHelper? _d3d;
    private IntPtr _duplication;
    private volatile bool _isDisposed;
    private int _monitorIndex;
    private int _lastWidth;
    private int _lastHeight;
    private long _capturedFrames;
    private string? _lastError;
    private bool _sessionUnavailable;

    /// <summary>
    /// On Windows 10 2004+ (Build 19041+) and Windows 11 with DWM composition, DXGI Output Duplication
    /// honors WDA_EXCLUDEFROMCAPTURE so excluded windows are omitted from captured frames cleanly.
    /// Earlier builds rely on WindowCaptureExclusionHelper.ShouldRenderLocalPreview fallback suppression.
    /// </summary>
    public bool SupportsDisplayAffinityExclusion =>
        OperatingSystem.IsWindowsVersionAtLeast(10, 0, WindowCaptureExclusionHelper.MinimumExcludeFromCaptureOsBuild);

    public string ProviderName => "DxgiDesktopDuplication";

    public bool IsSupported() => OperatingSystem.IsWindows();

    public IReadOnlyList<MonitorInfo> EnumerateMonitors() => Win32MonitorEnumerator.EnumerateMonitors();

    public Task InitializeAsync(int monitorIndex, CancellationToken cancellationToken) =>
        InitializeAsync(new CaptureOptions(monitorIndex), cancellationToken);

    public async Task InitializeAsync(CaptureOptions options, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await DisposeAsync();

        if (!Win32MonitorEnumerator.IsInputDesktopAvailable())
        {
            _sessionUnavailable = true;
            _lastError = "Interactive desktop is locked or on secure desktop.";
            throw new CaptureSessionUnavailableException(_lastError);
        }

        _isDisposed = false;
        _sessionUnavailable = false;
        _lastError = null;
        _capturedFrames = 0;

        try
        {
            InitializeDxgiUnsafe(options, cancellationToken);
        }
        catch
        {
            await DisposeAsync();
            throw;
        }
    }

    private unsafe void InitializeDxgiUnsafe(CaptureOptions options, CancellationToken cancellationToken)
    {
        var targetMonitor = Win32MonitorEnumerator.ResolveMonitor(options.MonitorIndex);
        _monitorIndex = targetMonitor.Index;
        _lastWidth = targetMonitor.Width;
        _lastHeight = targetMonitor.Height;

        var iidFactory = IID_IDXGIFactory1;
        var hrFactory = CreateDXGIFactory1(&iidFactory, out var factoryPtr);
        if (hrFactory < 0 || factoryPtr == IntPtr.Zero)
            throw new ExternalException($"CreateDXGIFactory1 failed (0x{hrFactory:X8}).", hrFactory);

        try
        {
            var factoryVtbl = *(IntPtr**)factoryPtr;
            var enumAdapters1 = (delegate* unmanaged[Stdcall]<IntPtr, uint, out IntPtr, int>)factoryVtbl[12];

            for (uint adapterIdx = 0; enumAdapters1(factoryPtr, adapterIdx, out var adapterPtr) >= 0; adapterIdx++)
            {
                try
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var adapterVtbl = *(IntPtr**)adapterPtr;
                    var enumOutputs = (delegate* unmanaged[Stdcall]<IntPtr, uint, out IntPtr, int>)adapterVtbl[7];

                    for (uint outIdx = 0; enumOutputs(adapterPtr, outIdx, out var outputPtr) >= 0; outIdx++)
                    {
                        try
                        {
                            var outVtbl = *(IntPtr**)outputPtr;
                            var getDesc = (delegate* unmanaged[Stdcall]<IntPtr, DXGI_OUTPUT_DESC*, int>)outVtbl[7];
                            DXGI_OUTPUT_DESC desc;
                            if (getDesc(outputPtr, &desc) < 0)
                                continue;

                            if (desc.Monitor.ToInt64() != targetMonitor.HandleValue)
                                continue;

                            var iidOutput1 = IID_IDXGIOutput1;
                            var hrQi = Marshal.QueryInterface(outputPtr, in iidOutput1, out var output1Ptr);
                            if (hrQi < 0 || output1Ptr == IntPtr.Zero)
                                continue;

                            try
                            {
                                _d3d = new D3D11CaptureHelper(adapterPtr);
                                var out1Vtbl = *(IntPtr**)output1Ptr;
                                var duplicateOutput = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr, out IntPtr, int>)out1Vtbl[22];
                                var hrDup = duplicateOutput(output1Ptr, _d3d.DevicePtr, out _duplication);
                                if (hrDup is DXGI_ERROR_SESSION_DISCONNECTED
                                    || (!Win32MonitorEnumerator.IsInputDesktopAvailable()
                                        && hrDup is DXGI_ERROR_ACCESS_LOST or DXGI_ERROR_MODE_CHANGE_IN_PROGRESS or E_ACCESSDENIED))
                                {
                                    _sessionUnavailable = true;
                                    _lastError = $"DXGI DuplicateOutput denied/lost on locked desktop (0x{hrDup:X8}).";
                                    throw new CaptureSessionUnavailableException(_lastError);
                                }
                                if (hrDup is E_ACCESSDENIED or DXGI_ERROR_ACCESS_LOST or DXGI_ERROR_MODE_CHANGE_IN_PROGRESS)
                                {
                                    _lastError = $"DXGI DuplicateOutput unavailable on unlocked display/session (0x{hrDup:X8}).";
                                    throw new InvalidOperationException(_lastError);
                                }
                                if (hrDup < 0 || _duplication == IntPtr.Zero)
                                    throw new ExternalException($"IDXGIOutput1::DuplicateOutput failed (0x{hrDup:X8}).", hrDup);

                                return;
                            }
                            finally
                            {
                                D3D11CaptureHelper.ReleaseCom(ref output1Ptr);
                            }
                        }
                        finally
                        {
                            D3D11CaptureHelper.ReleaseCom(ref outputPtr);
                        }
                    }
                }
                finally
                {
                    D3D11CaptureHelper.ReleaseCom(ref adapterPtr);
                }
            }
        }
        finally
        {
            D3D11CaptureHelper.ReleaseCom(ref factoryPtr);
        }

        throw new InvalidOperationException($"Monitor index {options.MonitorIndex} could not be matched to a DXGI output.");
    }

    public Task<VideoFrame?> CaptureNextFrameAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (_isDisposed)
            throw new ObjectDisposedException(nameof(DxgiDesktopDuplicationProvider));

        if (!Win32MonitorEnumerator.IsInputDesktopAvailable())
        {
            _sessionUnavailable = true;
            _lastError = "Interactive desktop is locked or switched to secure desktop.";
            throw new CaptureSessionUnavailableException(_lastError);
        }

        return Task.FromResult(CaptureFrameUnsafe());
    }

    private unsafe VideoFrame? CaptureFrameUnsafe()
    {
        lock (_syncLock)
        {
            if (_isDisposed || _duplication == IntPtr.Zero || _d3d is null)
                throw new InvalidOperationException("DxgiDesktopDuplicationProvider is not initialized.");

            var duplVtbl = *(IntPtr**)_duplication;
            var acquireNextFrame = (delegate* unmanaged[Stdcall]<IntPtr, uint, DXGI_OUTDUPL_FRAME_INFO*, out IntPtr, int>)duplVtbl[8];
            var releaseFrame = (delegate* unmanaged[Stdcall]<IntPtr, int>)duplVtbl[14];

            DXGI_OUTDUPL_FRAME_INFO frameInfo;
            var hr = acquireNextFrame(_duplication, 100, &frameInfo, out var desktopResource);

            if (hr == DXGI_ERROR_WAIT_TIMEOUT)
                return null;

            if (hr is DXGI_ERROR_SESSION_DISCONNECTED
                || (hr == E_ACCESSDENIED && !Win32MonitorEnumerator.IsInputDesktopAvailable()))
            {
                _sessionUnavailable = true;
                _lastError = $"DXGI duplication access denied/disconnected (0x{hr:X8}).";
                throw new CaptureSessionUnavailableException(_lastError);
            }

            if (hr is DXGI_ERROR_ACCESS_LOST or DXGI_ERROR_MODE_CHANGE_IN_PROGRESS or E_ACCESSDENIED)
            {
                if (!Win32MonitorEnumerator.IsInputDesktopAvailable())
                {
                    _sessionUnavailable = true;
                    _lastError = $"DXGI duplication lost on locked/unavailable desktop (0x{hr:X8}).";
                    throw new CaptureSessionUnavailableException(_lastError);
                }

                _lastError = $"DXGI duplication interrupted by display mode or driver state on unlocked desktop (0x{hr:X8}); reinitializing.";
                throw new InvalidOperationException(_lastError);
            }

            if (hr < 0 || desktopResource == IntPtr.Zero)
                throw new ExternalException($"AcquireNextFrame failed (0x{hr:X8}).", hr);

            if (frameInfo.LastPresentTime == 0 && frameInfo.AccumulatedFrames == 0)
            {
                D3D11CaptureHelper.ReleaseCom(ref desktopResource);
                releaseFrame(_duplication);
                return null;
            }

            IntPtr texturePtr = IntPtr.Zero;
            try
            {
                var iidTex = D3D11CaptureHelper.IID_ID3D11Texture2D;
                var hrTex = Marshal.QueryInterface(desktopResource, in iidTex, out texturePtr);
                if (hrTex < 0 || texturePtr == IntPtr.Zero)
                    throw new ExternalException($"QueryInterface ID3D11Texture2D failed (0x{hrTex:X8}).", hrTex);

                var bgra = _d3d.ReadBgraTexture(texturePtr, out var width, out var height, out var stride);
                var resolutionChanged = width != _lastWidth || height != _lastHeight;
                _lastWidth = width;
                _lastHeight = height;
                _capturedFrames++;
                _sessionUnavailable = false;
                _lastError = null;

                return new VideoFrame(
                    width,
                    height,
                    Stopwatch.GetTimestamp() * 1000 / Stopwatch.Frequency,
                    bgra,
                    stride,
                    _monitorIndex,
                    resolutionChanged);
            }
            finally
            {
                D3D11CaptureHelper.ReleaseCom(ref texturePtr);
                D3D11CaptureHelper.ReleaseCom(ref desktopResource);
                releaseFrame(_duplication);
            }
        }
    }

    public CaptureDiagnostics GetDiagnostics() => new(
        ProviderName,
        _monitorIndex,
        _lastWidth,
        _lastHeight,
        _capturedFrames,
        0,
        _sessionUnavailable ? "SessionUnavailable" : (_duplication != IntPtr.Zero && !_isDisposed ? "Capturing" : "Idle"),
        _lastError,
        _sessionUnavailable);

    public ValueTask DisposeAsync()
    {
        lock (_syncLock)
        {
            _isDisposed = true;
            D3D11CaptureHelper.ReleaseCom(ref _duplication);
            _d3d?.Dispose();
            _d3d = null;
        }
        return ValueTask.CompletedTask;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private unsafe struct DXGI_OUTPUT_DESC
    {
        public fixed char DeviceName[32];
        public RECT DesktopCoordinates;
        public int AttachedToDesktop;
        public int Rotation;
        public IntPtr Monitor;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT
    {
        public int left;
        public int top;
        public int right;
        public int bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DXGI_OUTDUPL_FRAME_INFO
    {
        public long LastPresentTime;
        public long LastMouseUpdateTime;
        public uint AccumulatedFrames;
        public int RectsCoalesced;
        public int ProtectedContentMaskedOut;
        public long PointerPositionX;
        public long PointerPositionY;
        public int PointerVisible;
        public uint TotalMetadataBufferSize;
        public uint PointerShapeBufferSize;
    }

    [DllImport("dxgi.dll", CallingConvention = CallingConvention.StdCall)]
    private static unsafe extern int CreateDXGIFactory1(Guid* riid, out IntPtr ppFactory);
}
