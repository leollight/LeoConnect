using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using RemoteDesktop.Contracts.Input;
using RemoteDesktop.Media.Audio;

namespace RemoteDesktop.Media.Windows;

internal static class CoreAudioInterop
{
    public const int ERender = 0;
    public const int EConsole = 0;
    public const int AudclntShareModeShared = 0;
    public const uint AudclntStreamFlagsLoopback = 0x0002_0000;
    public const uint AudclntBufferFlagsSilent = 0x0002;

    public const int AudclntEAudioDeviceInvalidated = unchecked((int)0x88890004);

    public static readonly Guid ClsidMMDeviceEnumerator = new("BCDE0395-E52F-467C-8E3D-C4579291692E");
    public static readonly Guid IidIAudioClient = new("1CB9AD4C-DBFA-4c32-B178-C2F568A703B2");
    public static readonly Guid IidIAudioCaptureClient = new("C8ADBD64-E71E-48a0-A4DE-185C395CD317");
    public static readonly Guid IidIAudioRenderClient = new("F294ACFC-3146-4483-A7BF-ADDCA7C260E2");

    public static readonly Guid SubtypeIeeeFloat = new("00000003-0000-0010-8000-00aa00389b71");
    public static readonly Guid SubtypePcm = new("00000001-0000-0010-8000-00aa00389b71");

    public static bool TryReadWaveFormat(IntPtr ptr, out int sampleRate, out int channels, out bool isFloat, out int blockAlign)
    {
        sampleRate = 0;
        channels = 0;
        isFloat = false;
        blockAlign = 0;
        if (ptr == IntPtr.Zero)
            return false;

        var fmt = Marshal.PtrToStructure<WAVEFORMATEX>(ptr);
        sampleRate = (int)fmt.nSamplesPerSec;
        channels = fmt.nChannels;
        blockAlign = fmt.nBlockAlign;

        if (fmt.wFormatTag == 3)
        {
            isFloat = true;
            return fmt.wBitsPerSample == 32;
        }

        if (fmt.wFormatTag == 1)
        {
            isFloat = false;
            return fmt.wBitsPerSample == 16;
        }

        if (fmt.wFormatTag == 0xFFFE && fmt.cbSize >= 22)
        {
            var ext = Marshal.PtrToStructure<WAVEFORMATEXTENSIBLE>(ptr);
            if (ext.SubFormat == SubtypeIeeeFloat && fmt.wBitsPerSample == 32)
            {
                isFloat = true;
                return true;
            }
            if (ext.SubFormat == SubtypePcm && fmt.wBitsPerSample == 16)
            {
                isFloat = false;
                return true;
            }
        }

        return false;
    }

    public static bool ProbeDefaultRenderEndpoint()
    {
        if (!OperatingSystem.IsWindows())
            return false;

        IMMDeviceEnumerator? enumerator = null;
        IMMDevice? device = null;
        try
        {
            var type = Type.GetTypeFromCLSID(ClsidMMDeviceEnumerator);
            if (type is null)
                return false;

            enumerator = (IMMDeviceEnumerator?)Activator.CreateInstance(type);
            if (enumerator is null)
                return false;

            var hr = enumerator.GetDefaultAudioEndpoint(ERender, EConsole, out device);
            return hr == 0 && device is not null;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (device is not null) Marshal.ReleaseComObject(device);
            if (enumerator is not null) Marshal.ReleaseComObject(enumerator);
        }
    }

    [ComImport]
    [Guid("A95664D2-9614-4F35-A746-DE8DB63617E6")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface IMMDeviceEnumerator
    {
        [PreserveSig]
        int EnumAudioEndpoints(int dataFlow, int stateMask, out IntPtr devices);
        [PreserveSig]
        int GetDefaultAudioEndpoint(int dataFlow, int role, out IMMDevice endpoint);
        [PreserveSig]
        int GetDevice([MarshalAs(UnmanagedType.LPWStr)] string id, out IMMDevice device);
        [PreserveSig]
        int RegisterEndpointNotificationCallback(IntPtr client);
        [PreserveSig]
        int UnregisterEndpointNotificationCallback(IntPtr client);
    }

    [ComImport]
    [Guid("D666063F-1587-4E43-81F1-B948E807363F")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface IMMDevice
    {
        [PreserveSig]
        int Activate(ref Guid iid, uint clsCtx, IntPtr activationParams, [MarshalAs(UnmanagedType.IUnknown)] out object interfacePtr);
        [PreserveSig]
        int OpenPropertyStore(uint stgmAccess, out IntPtr properties);
        [PreserveSig]
        int GetId([MarshalAs(UnmanagedType.LPWStr)] out string id);
        [PreserveSig]
        int GetState(out uint state);
    }

    [ComImport]
    [Guid("1CB9AD4C-DBFA-4c32-B178-C2F568A703B2")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface IAudioClient
    {
        [PreserveSig]
        int Initialize(int shareMode, uint streamFlags, long hnsBufferDuration, long hnsPeriodicity, IntPtr format, ref Guid audioSessionGuid);
        [PreserveSig]
        int GetBufferSize(out uint numBufferFrames);
        [PreserveSig]
        int GetStreamLatency(out long hnsLatency);
        [PreserveSig]
        int GetCurrentPadding(out uint numPaddingFrames);
        [PreserveSig]
        int IsFormatSupported(int shareMode, IntPtr format, out IntPtr closestMatch);
        [PreserveSig]
        int GetMixFormat(out IntPtr deviceFormat);
        [PreserveSig]
        int GetDevicePeriod(out long defaultDevicePeriod, out long minimumDevicePeriod);
        [PreserveSig]
        int Start();
        [PreserveSig]
        int Stop();
        [PreserveSig]
        int Reset();
        [PreserveSig]
        int SetEventHandle(IntPtr eventHandle);
        [PreserveSig]
        int GetService(ref Guid iid, [MarshalAs(UnmanagedType.IUnknown)] out object service);
    }

    [ComImport]
    [Guid("C8ADBD64-E71E-48a0-A4DE-185C395CD317")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface IAudioCaptureClient
    {
        [PreserveSig]
        int GetBuffer(out IntPtr data, out uint numFramesToRead, out uint flags, out ulong devicePosition, out ulong qpcPosition);
        [PreserveSig]
        int ReleaseBuffer(uint numFramesRead);
        [PreserveSig]
        int GetNextPacketSize(out uint numFramesInNextPacket);
    }

    [ComImport]
    [Guid("F294ACFC-3146-4483-A7BF-ADDCA7C260E2")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface IAudioRenderClient
    {
        [PreserveSig]
        int GetBuffer(uint numFramesRequested, out IntPtr data);
        [PreserveSig]
        int ReleaseBuffer(uint numFramesWritten, uint flags);
    }

    [StructLayout(LayoutKind.Sequential, Pack = 2)]
    public struct WAVEFORMATEX
    {
        public ushort wFormatTag;
        public ushort nChannels;
        public uint nSamplesPerSec;
        public uint nAvgBytesPerSec;
        public ushort nBlockAlign;
        public ushort wBitsPerSample;
        public ushort cbSize;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 2)]
    public struct WAVEFORMATEXTENSIBLE
    {
        public WAVEFORMATEX Format;
        public ushort Samples;
        public uint dwChannelMask;
        public Guid SubFormat;
    }
}

/// <summary>
/// Captures Windows system playback audio via WASAPI loopback (eRender + AUDCLNT_STREAMFLAGS_LOOPBACK),
/// strictly excluding microphone capture and holding zero persistent storage.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WasapiLoopbackCaptureSource : IAudioCaptureSource
{
    private long _framesCaptured;
    private long _framesDropped;
    private string _status = "Idle";
    private string? _lastError;
    private volatile bool _isActive;
    private int _disposed;

    public AudioCaptureSourceKind SourceKind => AudioCaptureSourceKind.SystemPlaybackLoopback;

    public bool IsSupported() =>
        Volatile.Read(ref _disposed) == 0 && CoreAudioInterop.ProbeDefaultRenderEndpoint();

    public AudioDiagnostics GetDiagnostics() =>
        new(
            IsAvailable: IsSupported(),
            IsActive: _isActive,
            SourceKind: SourceKind,
            CodecName: "Opus",
            SampleRate: AudioFormatSpec.SampleRate,
            Channels: AudioFormatSpec.Channels,
            FramesCapturedOrReceived: Interlocked.Read(ref _framesCaptured),
            FramesEncodedOrPlayed: Interlocked.Read(ref _framesCaptured),
            FramesDropped: Interlocked.Read(ref _framesDropped),
            PacketLossCount: 0,
            Status: _status,
            LastError: _lastError);

    public async Task StartAsync(
        Func<PcmAudioFrame, CancellationToken, Task> onFrame,
        Action<AudioDiagnostics>? onDiagnostics,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(onFrame);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        CoreAudioInterop.IMMDeviceEnumerator? enumerator = null;
        CoreAudioInterop.IMMDevice? device = null;
        CoreAudioInterop.IAudioClient? audioClient = null;
        CoreAudioInterop.IAudioCaptureClient? captureClient = null;
        IntPtr mixFormatPtr = IntPtr.Zero;

        try
        {
            var enumType = Type.GetTypeFromCLSID(CoreAudioInterop.ClsidMMDeviceEnumerator)
                ?? throw new PlatformNotSupportedException("CoreAudio MMDeviceEnumerator CLSID unavailable.");
            enumerator = (CoreAudioInterop.IMMDeviceEnumerator?)Activator.CreateInstance(enumType)
                ?? throw new PlatformNotSupportedException("Failed to create MMDeviceEnumerator.");

            var hr = enumerator.GetDefaultAudioEndpoint(CoreAudioInterop.ERender, CoreAudioInterop.EConsole, out device);
            if (hr != 0 || device is null)
                throw new InvalidOperationException($"No default system playback audio device available (HRESULT=0x{hr:X8}).");

            var audioClientIid = CoreAudioInterop.IidIAudioClient;
            hr = device.Activate(ref audioClientIid, 0x17 /* CLSCTX_ALL */, IntPtr.Zero, out var audioObj);
            if (hr != 0)
                throw new InvalidOperationException($"Failed to activate WASAPI audio client (HRESULT=0x{hr:X8}).");
            audioClient = (CoreAudioInterop.IAudioClient)audioObj;

            hr = audioClient.GetMixFormat(out mixFormatPtr);
            if (hr != 0 || !CoreAudioInterop.TryReadWaveFormat(mixFormatPtr, out var devRate, out var devChannels, out var isFloat, out var blockAlign))
                throw new NotSupportedException($"Unsupported WASAPI mix format (HRESULT=0x{hr:X8}).");

            var emptySession = Guid.Empty;
            const long bufferDuration100Ns = 1_000_000; // 100ms shared loopback buffer
            hr = audioClient.Initialize(
                CoreAudioInterop.AudclntShareModeShared,
                CoreAudioInterop.AudclntStreamFlagsLoopback,
                bufferDuration100Ns,
                0,
                mixFormatPtr,
                ref emptySession);
            if (hr != 0)
                throw new InvalidOperationException($"Failed to initialize WASAPI loopback capture (HRESULT=0x{hr:X8}).");

            var capIid = CoreAudioInterop.IidIAudioCaptureClient;
            hr = audioClient.GetService(ref capIid, out var capObj);
            if (hr != 0)
                throw new InvalidOperationException($"Failed to obtain IAudioCaptureClient (HRESULT=0x{hr:X8}).");
            captureClient = (CoreAudioInterop.IAudioCaptureClient)capObj;

            hr = audioClient.Start();
            if (hr != 0)
                throw new InvalidOperationException($"Failed to start WASAPI loopback stream (HRESULT=0x{hr:X8}).");

            _isActive = true;
            _status = $"Capturing ({devRate}Hz/{devChannels}ch)";
            _lastError = null;
            onDiagnostics?.Invoke(GetDiagnostics());

            var clock = Stopwatch.StartNew();
            var accumulator = new List<short>(AudioFormatSpec.SamplesPerFrame * 2);

            while (!cancellationToken.IsCancellationRequested && Volatile.Read(ref _disposed) == 0)
            {
                hr = captureClient.GetNextPacketSize(out var packetFrames);
                if (hr == CoreAudioInterop.AudclntEAudioDeviceInvalidated)
                    throw new IOException("Playback audio device invalidated or removed.");
                if (hr != 0)
                    throw new InvalidOperationException($"WASAPI GetNextPacketSize failed (0x{hr:X8}).");

                if (packetFrames == 0)
                {
                    await Task.Delay(10, cancellationToken).ConfigureAwait(false);
                    continue;
                }

                while (packetFrames > 0 && !cancellationToken.IsCancellationRequested && Volatile.Read(ref _disposed) == 0)
                {
                    hr = captureClient.GetBuffer(out var dataPtr, out var numFrames, out var flags, out _, out _);
                    if (hr == CoreAudioInterop.AudclntEAudioDeviceInvalidated)
                        throw new IOException("Playback audio device invalidated or removed.");
                    if (hr != 0)
                        throw new InvalidOperationException($"WASAPI GetBuffer failed (0x{hr:X8}).");

                    try
                    {
                        if (numFrames > 0)
                        {
                            if ((flags & CoreAudioInterop.AudclntBufferFlagsSilent) != 0 || dataPtr == IntPtr.Zero)
                            {
                                var targetCount = Math.Max(1, (int)Math.Round(numFrames * ((double)AudioFormatSpec.SampleRate / devRate)));
                                for (var i = 0; i < targetCount; i++)
                                    accumulator.Add(0);
                            }
                            else
                            {
                                var byteCount = checked((int)numFrames * blockAlign);
                                var tmp = new byte[byteCount];
                                Marshal.Copy(dataPtr, tmp, 0, byteCount);
                                var converted = OpusAudioCodecAdapter.DownmixAndResampleFloatToMonoPcm16(tmp, devRate, devChannels, isFloat);
                                accumulator.AddRange(converted);
                            }
                        }
                    }
                    finally
                    {
                        captureClient.ReleaseBuffer(numFrames);
                    }

                    while (accumulator.Count >= AudioFormatSpec.SamplesPerFrame)
                    {
                        var frameSamples = new short[AudioFormatSpec.SamplesPerFrame];
                        accumulator.CopyTo(0, frameSamples, 0, AudioFormatSpec.SamplesPerFrame);
                        accumulator.RemoveRange(0, AudioFormatSpec.SamplesPerFrame);

                        var seq = Interlocked.Increment(ref _framesCaptured);
                        await onFrame(
                            new PcmAudioFrame(seq, clock.ElapsedMilliseconds, AudioFormatSpec.SampleRate, AudioFormatSpec.Channels, frameSamples),
                            cancellationToken).ConfigureAwait(false);
                    }

                    hr = captureClient.GetNextPacketSize(out packetFrames);
                    if (hr != 0)
                        break;
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            _status = "Stopped";
        }
        catch (Exception ex)
        {
            _lastError = ex.Message;
            _status = "Unavailable";
            Interlocked.Increment(ref _framesDropped);
            onDiagnostics?.Invoke(GetDiagnostics());
            throw;
        }
        finally
        {
            _isActive = false;
            try { audioClient?.Stop(); } catch { }
            if (mixFormatPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(mixFormatPtr);
            if (captureClient is not null) Marshal.ReleaseComObject(captureClient);
            if (audioClient is not null) Marshal.ReleaseComObject(audioClient);
            if (device is not null) Marshal.ReleaseComObject(device);
            if (enumerator is not null) Marshal.ReleaseComObject(enumerator);
            onDiagnostics?.Invoke(GetDiagnostics());
        }
    }

    public ValueTask DisposeAsync()
    {
        Interlocked.Exchange(ref _disposed, 1);
        _isActive = false;
        _status = "Disposed";
        return ValueTask.CompletedTask;
    }
}

/// <summary>
/// Plays decoded 48 kHz mono PCM16 remote audio via shared-mode WASAPI on the Controller workstation.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WasapiAudioPlaybackSink : IAudioPlaybackSink
{
    private readonly object _sync = new();
    private CoreAudioInterop.IMMDeviceEnumerator? _enumerator;
    private CoreAudioInterop.IMMDevice? _device;
    private CoreAudioInterop.IAudioClient? _audioClient;
    private CoreAudioInterop.IAudioRenderClient? _renderClient;
    private int _devSampleRate;
    private int _devChannels;
    private bool _devIsFloat;
    private uint _bufferFrames;
    private long _framesPlayed;
    private long _framesDropped;
    private string _status = "Idle";
    private string? _lastError;
    private int _disposed;

    public bool IsSupported() =>
        Volatile.Read(ref _disposed) == 0 && CoreAudioInterop.ProbeDefaultRenderEndpoint();

    public Task InitializeAsync(int sampleRate, int channels, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            CleanupComUnlocked();

            IntPtr mixFormatPtr = IntPtr.Zero;
            try
            {
                var enumType = Type.GetTypeFromCLSID(CoreAudioInterop.ClsidMMDeviceEnumerator)
                    ?? throw new PlatformNotSupportedException("CoreAudio MMDeviceEnumerator CLSID unavailable.");
                _enumerator = (CoreAudioInterop.IMMDeviceEnumerator?)Activator.CreateInstance(enumType)
                    ?? throw new PlatformNotSupportedException("Failed to create MMDeviceEnumerator.");

                var hr = _enumerator.GetDefaultAudioEndpoint(CoreAudioInterop.ERender, CoreAudioInterop.EConsole, out _device);
                if (hr != 0 || _device is null)
                    throw new InvalidOperationException($"No default audio output device available (0x{hr:X8}).");

                var iidClient = CoreAudioInterop.IidIAudioClient;
                hr = _device.Activate(ref iidClient, 0x17, IntPtr.Zero, out var objClient);
                if (hr != 0)
                    throw new InvalidOperationException($"Failed to activate WASAPI playback client (0x{hr:X8}).");
                _audioClient = (CoreAudioInterop.IAudioClient)objClient;

                hr = _audioClient.GetMixFormat(out mixFormatPtr);
                if (hr != 0 || !CoreAudioInterop.TryReadWaveFormat(mixFormatPtr, out _devSampleRate, out _devChannels, out _devIsFloat, out _))
                    throw new NotSupportedException($"Unsupported WASAPI playback mix format (0x{hr:X8}).");

                var emptySession = Guid.Empty;
                const long bufferDuration100Ns = 1_500_000; // 150ms shared playback buffer
                hr = _audioClient.Initialize(CoreAudioInterop.AudclntShareModeShared, 0, bufferDuration100Ns, 0, mixFormatPtr, ref emptySession);
                if (hr != 0)
                    throw new InvalidOperationException($"Failed to initialize WASAPI playback client (0x{hr:X8}).");

                hr = _audioClient.GetBufferSize(out _bufferFrames);
                if (hr != 0)
                    throw new InvalidOperationException($"WASAPI GetBufferSize failed (0x{hr:X8}).");

                var iidRender = CoreAudioInterop.IidIAudioRenderClient;
                hr = _audioClient.GetService(ref iidRender, out var objRender);
                if (hr != 0)
                    throw new InvalidOperationException($"Failed to obtain IAudioRenderClient (0x{hr:X8}).");
                _renderClient = (CoreAudioInterop.IAudioRenderClient)objRender;

                hr = _audioClient.Start();
                if (hr != 0)
                    throw new InvalidOperationException($"Failed to start WASAPI playback stream (0x{hr:X8}).");

                _status = $"Playing ({_devSampleRate}Hz/{_devChannels}ch)";
                _lastError = null;
            }
            catch (Exception ex)
            {
                _status = "Unavailable";
                _lastError = ex.Message;
                CleanupComUnlocked();
                throw;
            }
            finally
            {
                if (mixFormatPtr != IntPtr.Zero)
                    Marshal.FreeCoTaskMem(mixFormatPtr);
            }
        }

        return Task.CompletedTask;
    }

    public unsafe void SubmitPcm16(ReadOnlySpan<short> pcm16Samples)
    {
        if (pcm16Samples.IsEmpty || Volatile.Read(ref _disposed) != 0)
            return;

        lock (_sync)
        {
            if (_audioClient is null || _renderClient is null)
                return;

            var outputFrameCount = _devSampleRate == AudioFormatSpec.SampleRate
                ? pcm16Samples.Length
                : Math.Max(1, (int)Math.Round(pcm16Samples.Length * ((double)_devSampleRate / AudioFormatSpec.SampleRate)));

            var hr = _audioClient.GetCurrentPadding(out var padding);
            if (hr != 0)
            {
                _lastError = $"WASAPI GetCurrentPadding failed (0x{hr:X8}).";
                _status = "DeviceError";
                Interlocked.Increment(ref _framesDropped);
                return;
            }

            var available = (int)_bufferFrames - (int)padding;
            if (available < outputFrameCount)
            {
                Interlocked.Increment(ref _framesDropped);
                return;
            }

            hr = _renderClient.GetBuffer((uint)outputFrameCount, out var renderPtr);
            if (hr != 0 || renderPtr == IntPtr.Zero)
            {
                Interlocked.Increment(ref _framesDropped);
                return;
            }

            try
            {
                var ratio = (double)(pcm16Samples.Length - 1) / Math.Max(1, outputFrameCount - 1);
                if (_devIsFloat)
                {
                    var dst = (float*)renderPtr;
                    for (var i = 0; i < outputFrameCount; i++)
                    {
                        var sampleF = SampleResampledNormalized(pcm16Samples, i, ratio, outputFrameCount);
                        for (var ch = 0; ch < _devChannels; ch++)
                            dst[(i * _devChannels) + ch] = sampleF;
                    }
                }
                else
                {
                    var dst = (short*)renderPtr;
                    for (var i = 0; i < outputFrameCount; i++)
                    {
                        var sampleS = (short)Math.Clamp(Math.Round(SampleResampledNormalized(pcm16Samples, i, ratio, outputFrameCount) * 32767.0f), -32768, 32767);
                        for (var ch = 0; ch < _devChannels; ch++)
                            dst[(i * _devChannels) + ch] = sampleS;
                    }
                }

                _renderClient.ReleaseBuffer((uint)outputFrameCount, 0);
                Interlocked.Increment(ref _framesPlayed);
            }
            catch (Exception ex)
            {
                _lastError = ex.Message;
                _status = "RenderError";
                Interlocked.Increment(ref _framesDropped);
            }
        }
    }

    private static float SampleResampledNormalized(ReadOnlySpan<short> src, int idx, double ratio, int outLen)
    {
        if (src.Length == outLen)
            return src[idx] / 32768.0f;

        var pos = idx * ratio;
        var i0 = Math.Clamp((int)pos, 0, src.Length - 1);
        var i1 = Math.Clamp(i0 + 1, 0, src.Length - 1);
        var frac = (float)(pos - i0);
        var s = src[i0] + ((src[i1] - src[i0]) * frac);
        return s / 32768.0f;
    }

    public AudioDiagnostics GetDiagnostics()
    {
        lock (_sync)
        {
            return new AudioDiagnostics(
                IsAvailable: IsSupported(),
                IsActive: _renderClient is not null && Volatile.Read(ref _disposed) == 0,
                SourceKind: AudioCaptureSourceKind.SystemPlaybackLoopback,
                CodecName: "Opus",
                SampleRate: AudioFormatSpec.SampleRate,
                Channels: AudioFormatSpec.Channels,
                FramesCapturedOrReceived: Interlocked.Read(ref _framesPlayed),
                FramesEncodedOrPlayed: Interlocked.Read(ref _framesPlayed),
                FramesDropped: Interlocked.Read(ref _framesDropped),
                PacketLossCount: 0,
                Status: _status,
                LastError: _lastError);
        }
    }

    private void CleanupComUnlocked()
    {
        try { _audioClient?.Stop(); } catch { }
        if (_renderClient is not null) { Marshal.ReleaseComObject(_renderClient); _renderClient = null; }
        if (_audioClient is not null) { Marshal.ReleaseComObject(_audioClient); _audioClient = null; }
        if (_device is not null) { Marshal.ReleaseComObject(_device); _device = null; }
        if (_enumerator is not null) { Marshal.ReleaseComObject(_enumerator); _enumerator = null; }
    }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return ValueTask.CompletedTask;

        lock (_sync)
        {
            CleanupComUnlocked();
            _status = "Disposed";
        }

        return ValueTask.CompletedTask;
    }
}
