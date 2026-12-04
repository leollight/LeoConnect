using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Windows.Foundation.Metadata;
using Windows.Graphics.Capture;
using Windows.Graphics.DirectX;
using Windows.Graphics.DirectX.Direct3D11;
using WinRT;

namespace RemoteDesktop.Media.Windows;

[SupportedOSPlatform("windows")]
public sealed class WindowsGraphicsCaptureProvider : IScreenCapture
{
    private static readonly Guid IID_IGraphicsCaptureItemInterop = new("3628E81B-3CAC-4C60-B7F4-23CE0E0C3356");
    private static readonly Guid IID_IGraphicsCaptureItem = new("79C3F95B-31F7-4EC2-A464-632EF5D30760");
    private static readonly Guid IID_IDirect3DDxgiInterfaceAccess = new("A9B3D012-3DF2-4EE3-B8D1-8695F457D3C1");

    private readonly object _disposeLock = new();
    private readonly Func<bool>? _isOsBuildSupportedOverride;
    private readonly Func<bool>? _isWinRtWgcSupportedOverride;
    private D3D11CaptureHelper? _d3d;
    private IDisposable? _wgcState;
    private SemaphoreSlim? _frameSignal;
    private volatile bool _itemClosed;
    private volatile bool _isDisposed;

    private int _monitorIndex;
    private int _lastWidth;
    private int _lastHeight;
    private long _capturedFrames;
    private string? _lastError;
    private bool _sessionUnavailable;

    public WindowsGraphicsCaptureProvider()
        : this(null, null)
    {
    }

    internal WindowsGraphicsCaptureProvider(
        Func<bool>? isOsBuildSupportedOverride,
        Func<bool>? isWinRtWgcSupportedOverride)
    {
        _isOsBuildSupportedOverride = isOsBuildSupportedOverride;
        _isWinRtWgcSupportedOverride = isWinRtWgcSupportedOverride;
    }

    /// <summary>
    /// Windows Graphics Capture honors WDA_EXCLUDEFROMCAPTURE natively on Windows 10 2004+ (Build 19041+).
    /// </summary>
    public bool SupportsDisplayAffinityExclusion =>
        OperatingSystem.IsWindowsVersionAtLeast(10, 0, WindowCaptureExclusionHelper.MinimumExcludeFromCaptureOsBuild);

    public string ProviderName => "WindowsGraphicsCapture";

    public bool IsSupported()
    {
        if (_isOsBuildSupportedOverride is not null)
        {
            if (!_isOsBuildSupportedOverride())
                return false;

            if (_isWinRtWgcSupportedOverride is not null)
                return _isWinRtWgcSupportedOverride();

            if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 19041))
                return false;

            try
            {
                return IsWgcSessionSupportedNoInline();
            }
            catch
            {
                return false;
            }
        }

        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 19041))
            return false;

        try
        {
            return _isWinRtWgcSupportedOverride is not null
                ? _isWinRtWgcSupportedOverride()
                : IsWgcSessionSupportedNoInline();
        }
        catch
        {
            return false;
        }
    }

    [SupportedOSPlatform("windows10.0.19041.0")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static bool IsWgcSessionSupportedNoInline() => GraphicsCaptureSession.IsSupported();

    public IReadOnlyList<MonitorInfo> EnumerateMonitors() => Win32MonitorEnumerator.EnumerateMonitors();

    public Task InitializeAsync(int monitorIndex, CancellationToken cancellationToken) =>
        InitializeAsync(new CaptureOptions(monitorIndex), cancellationToken);

    public async Task InitializeAsync(CaptureOptions options, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await DisposeAsync();

        if (!IsSupported())
        {
            _lastError = "Windows Graphics Capture is not supported on this Windows build or graphics environment (requires Windows 10 build 19041+).";
            throw new PlatformNotSupportedException(_lastError);
        }

        if (!Win32MonitorEnumerator.IsInputDesktopAvailable())
        {
            _sessionUnavailable = true;
            _lastError = "Interactive desktop is locked or on secure desktop.";
            throw new CaptureSessionUnavailableException(_lastError);
        }

        _isDisposed = false;
        _sessionUnavailable = false;
        _lastError = null;
        _itemClosed = false;
        _capturedFrames = 0;

        try
        {
            if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 19041))
                throw new PlatformNotSupportedException("Windows Graphics Capture requires Windows 10 build 19041 or later.");

            InitializeWgcSessionNoInline(options, cancellationToken);
        }
        catch
        {
            await DisposeAsync();
            throw;
        }
    }

    [SupportedOSPlatform("windows10.0.19041.0")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void InitializeWgcSessionNoInline(CaptureOptions options, CancellationToken cancellationToken)
    {
        var monitor = Win32MonitorEnumerator.ResolveMonitor(options.MonitorIndex);
        _monitorIndex = monitor.Index;

        _d3d = new D3D11CaptureHelper();
        var state = new WgcRuntimeState();

        var iidDxgiDevice = D3D11CaptureHelper.IID_IDXGIDevice;
        var hrQi = Marshal.QueryInterface(_d3d.DevicePtr, in iidDxgiDevice, out var dxgiDevicePtr);
        if (hrQi < 0 || dxgiDevicePtr == IntPtr.Zero)
            throw new ExternalException($"QueryInterface IDXGIDevice failed (0x{hrQi:X8}).", hrQi);

        IntPtr winrtDevicePtr = IntPtr.Zero;
        try
        {
            var hrCreate = CreateDirect3D11DeviceFromDXGIDevice(dxgiDevicePtr, out winrtDevicePtr);
            if (hrCreate < 0 || winrtDevicePtr == IntPtr.Zero)
                throw new ExternalException($"CreateDirect3D11DeviceFromDXGIDevice failed (0x{hrCreate:X8}).", hrCreate);

            state.WinRtDevice = MarshalInterface<IDirect3DDevice>.FromAbi(winrtDevicePtr);
        }
        finally
        {
            D3D11CaptureHelper.ReleaseCom(ref winrtDevicePtr);
            D3D11CaptureHelper.ReleaseCom(ref dxgiDevicePtr);
        }

        state.Item = CreateCaptureItemForMonitor(new IntPtr(monitor.HandleValue));
        state.Item.Closed += OnCaptureItemClosed;

        _lastWidth = state.Item.Size.Width;
        _lastHeight = state.Item.Size.Height;

        _frameSignal = new SemaphoreSlim(0, 4);
        state.FramePool = Direct3D11CaptureFramePool.CreateFreeThreaded(
            state.WinRtDevice,
            DirectXPixelFormat.B8G8R8A8UIntNormalized,
            2,
            state.Item.Size);
        state.FramePool.FrameArrived += OnFrameArrived;

        cancellationToken.ThrowIfCancellationRequested();
        state.Session = state.FramePool.CreateCaptureSession(state.Item);
        if (ApiInformation.IsPropertyPresent("Windows.Graphics.Capture.GraphicsCaptureSession", "IsCursorCaptureEnabled"))
        {
            state.Session.IsCursorCaptureEnabled = options.IncludeCursor;
        }
        state.Session.StartCapture();
        _wgcState = state;
    }

    public async Task<VideoFrame?> CaptureNextFrameAsync(CancellationToken cancellationToken)
    {
        if (_isDisposed)
            throw new ObjectDisposedException(nameof(WindowsGraphicsCaptureProvider));

        if (!Win32MonitorEnumerator.IsInputDesktopAvailable())
        {
            _sessionUnavailable = true;
            _lastError = "Interactive desktop is locked or switched to secure desktop.";
            throw new CaptureSessionUnavailableException(_lastError);
        }

        if (_itemClosed)
        {
            _lastError = "Monitor capture item closed due to display removal or layout change.";
            throw new InvalidOperationException(_lastError);
        }

        var signal = _frameSignal;
        if (signal is null || !OperatingSystem.IsWindowsVersionAtLeast(10, 0, 19041))
            throw new InvalidOperationException("WindowsGraphicsCaptureProvider is not initialized.");

        return await CaptureNextWgcFrameNoInline(signal, cancellationToken);
    }

    [SupportedOSPlatform("windows10.0.19041.0")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private async Task<VideoFrame?> CaptureNextWgcFrameNoInline(SemaphoreSlim signal, CancellationToken cancellationToken)
    {
        var frame = TryDequeueFrameUnderLock();
        if (frame is null)
        {
            if (!await signal.WaitAsync(250, cancellationToken))
                return null;

            frame = TryDequeueFrameUnderLock();
            if (frame is null || _isDisposed)
                return null;
        }

        using (frame)
        {
            return ReadFrameUnderLock(frame);
        }
    }

    [SupportedOSPlatform("windows10.0.19041.0")]
    private unsafe VideoFrame? ReadFrameUnderLock(Direct3D11CaptureFrame frame)
    {
        lock (_disposeLock)
        {
            if (_isDisposed || _d3d is null || _wgcState is not WgcRuntimeState state || state.FramePool is null || state.WinRtDevice is null)
                return null;

            var contentSize = frame.ContentSize;
            var resolutionChanged = contentSize.Width != _lastWidth || contentSize.Height != _lastHeight;

            var surfacePtr = MarshalInterface<IDirect3DSurface>.FromManaged(frame.Surface);
            if (surfacePtr == IntPtr.Zero)
                return null;

            IntPtr accessPtr = IntPtr.Zero;
            IntPtr texPtr = IntPtr.Zero;
            try
            {
                var iidAccess = IID_IDirect3DDxgiInterfaceAccess;
                var hr = Marshal.QueryInterface(surfacePtr, in iidAccess, out accessPtr);
                if (hr < 0 || accessPtr == IntPtr.Zero)
                    throw new ExternalException($"QueryInterface IDirect3DDxgiInterfaceAccess failed (0x{hr:X8}).", hr);

                var vtbl = *(IntPtr**)accessPtr;
                var getInterface = (delegate* unmanaged[Stdcall]<IntPtr, Guid*, out IntPtr, int>)vtbl[3];
                var iidTex = D3D11CaptureHelper.IID_ID3D11Texture2D;
                hr = getInterface(accessPtr, &iidTex, out texPtr);
                if (hr < 0 || texPtr == IntPtr.Zero)
                    throw new ExternalException($"IDirect3DDxgiInterfaceAccess::GetInterface failed (0x{hr:X8}).", hr);

                var bgra = _d3d.ReadBgraTexture(texPtr, out var width, out var height, out var stride);
                _capturedFrames++;
                _sessionUnavailable = false;
                _lastError = null;

                if (resolutionChanged && contentSize.Width > 0 && contentSize.Height > 0 && !_itemClosed)
                {
                    _lastWidth = contentSize.Width;
                    _lastHeight = contentSize.Height;
                    state.FramePool.Recreate(state.WinRtDevice, DirectXPixelFormat.B8G8R8A8UIntNormalized, 2, contentSize);
                }

                return new VideoFrame(width, height, Stopwatch.GetTimestamp() * 1000 / Stopwatch.Frequency, bgra, stride, _monitorIndex, resolutionChanged);
            }
            finally
            {
                D3D11CaptureHelper.ReleaseCom(ref texPtr);
                D3D11CaptureHelper.ReleaseCom(ref accessPtr);
                D3D11CaptureHelper.ReleaseCom(ref surfacePtr);
            }
        }
    }

    [SupportedOSPlatform("windows10.0.19041.0")]
    private Direct3D11CaptureFrame? TryDequeueFrameUnderLock()
    {
        lock (_disposeLock)
        {
            if (_isDisposed || _wgcState is not WgcRuntimeState state || state.FramePool is null)
                return null;

            return state.FramePool.TryGetNextFrame();
        }
    }

    public CaptureDiagnostics GetDiagnostics() => new(
        ProviderName,
        _monitorIndex,
        _lastWidth,
        _lastHeight,
        _capturedFrames,
        0,
        _sessionUnavailable ? "SessionUnavailable" : (_wgcState is not null && !_isDisposed ? "Capturing" : "Idle"),
        _lastError,
        _sessionUnavailable);

    [SupportedOSPlatform("windows10.0.19041.0")]
    private void OnFrameArrived(Direct3D11CaptureFramePool sender, object args)
    {
        lock (_disposeLock)
        {
            if (_isDisposed || _frameSignal is null)
                return;

            try
            {
                if (_frameSignal.CurrentCount < 4)
                    _frameSignal.Release();
            }
            catch
            {
                // Ignore semaphore race during teardown.
            }
        }
    }

    [SupportedOSPlatform("windows10.0.19041.0")]
    private void OnCaptureItemClosed(GraphicsCaptureItem sender, object args) => _itemClosed = true;

    [SupportedOSPlatform("windows10.0.19041.0")]
    private static unsafe GraphicsCaptureItem CreateCaptureItemForMonitor(IntPtr hMonitor)
    {
        const string className = "Windows.Graphics.Capture.GraphicsCaptureItem";
        var hrStr = WindowsCreateString(className, (uint)className.Length, out var hString);
        if (hrStr < 0)
            throw new ExternalException($"WindowsCreateString failed (0x{hrStr:X8}).", hrStr);

        IntPtr interopPtr = IntPtr.Zero;
        IntPtr itemPtr = IntPtr.Zero;
        try
        {
            var iidInterop = IID_IGraphicsCaptureItemInterop;
            var hrFactory = RoGetActivationFactory(hString, &iidInterop, out interopPtr);
            if (hrFactory < 0 || interopPtr == IntPtr.Zero)
                throw new ExternalException($"RoGetActivationFactory for GraphicsCaptureItem failed (0x{hrFactory:X8}).", hrFactory);

            var vtbl = *(IntPtr**)interopPtr;
            var createForMonitor = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr, Guid*, out IntPtr, int>)vtbl[4];
            var iidItem = IID_IGraphicsCaptureItem;
            var hrItem = createForMonitor(interopPtr, hMonitor, &iidItem, out itemPtr);
            if (hrItem < 0 || itemPtr == IntPtr.Zero)
                throw new ExternalException($"IGraphicsCaptureItemInterop::CreateForMonitor failed (0x{hrItem:X8}).", hrItem);

            return GraphicsCaptureItem.FromAbi(itemPtr);
        }
        finally
        {
            D3D11CaptureHelper.ReleaseCom(ref itemPtr);
            D3D11CaptureHelper.ReleaseCom(ref interopPtr);
            WindowsDeleteString(hString);
        }
    }

    public ValueTask DisposeAsync()
    {
        lock (_disposeLock)
        {
            _isDisposed = true;
            if (OperatingSystem.IsWindowsVersionAtLeast(10, 0, 19041))
            {
                DisposeWgcStateNoInline();
            }
            else
            {
                _wgcState?.Dispose();
                _wgcState = null;
            }

            _frameSignal?.Dispose();
            _frameSignal = null;
            _d3d?.Dispose();
            _d3d = null;
        }
        return ValueTask.CompletedTask;
    }

    [SupportedOSPlatform("windows10.0.19041.0")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void DisposeWgcStateNoInline()
    {
        if (_wgcState is WgcRuntimeState state)
        {
            if (state.FramePool is not null)
                state.FramePool.FrameArrived -= OnFrameArrived;
            if (state.Item is not null)
                state.Item.Closed -= OnCaptureItemClosed;
        }

        _wgcState?.Dispose();
        _wgcState = null;
    }

    [SupportedOSPlatform("windows10.0.19041.0")]
    private sealed class WgcRuntimeState : IDisposable
    {
        public IDirect3DDevice? WinRtDevice { get; set; }
        public GraphicsCaptureItem? Item { get; set; }
        public Direct3D11CaptureFramePool? FramePool { get; set; }
        public GraphicsCaptureSession? Session { get; set; }

        public void Dispose()
        {
            FramePool?.Dispose();
            FramePool = null;
            Session?.Dispose();
            Session = null;
            Item = null;
            (WinRtDevice as IDisposable)?.Dispose();
            WinRtDevice = null;
        }
    }

    [DllImport("d3d11.dll", CallingConvention = CallingConvention.StdCall)]
    private static extern int CreateDirect3D11DeviceFromDXGIDevice(IntPtr dxgiDevice, out IntPtr graphicsDevice);

    [DllImport("api-ms-win-core-winrt-l1-1-0.dll", CallingConvention = CallingConvention.StdCall)]
    private static unsafe extern int RoGetActivationFactory(IntPtr activatableClassId, Guid* iid, out IntPtr factory);

    [DllImport("api-ms-win-core-winrt-string-l1-1-0.dll", CharSet = CharSet.Unicode, CallingConvention = CallingConvention.StdCall)]
    private static extern int WindowsCreateString(string sourceString, uint length, out IntPtr hstring);

    [DllImport("api-ms-win-core-winrt-string-l1-1-0.dll", CallingConvention = CallingConvention.StdCall)]
    private static extern int WindowsDeleteString(IntPtr hstring);
}
