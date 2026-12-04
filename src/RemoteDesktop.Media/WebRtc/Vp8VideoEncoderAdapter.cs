using SIPSorceryMedia.Abstractions;
using Vpx.Net;

namespace RemoteDesktop.Media.WebRtc;

public sealed record DecodedVideoFrame(
    int Width,
    int Height,
    byte[] PixelData,
    VideoPixelFormatsEnum PixelFormat);

/// <summary>
/// Thread-safe adapter around managed <see cref="VP8Codec"/> implementing <see cref="RemoteDesktop.Media.IVideoEncoder"/>.
/// </summary>
public sealed class Vp8VideoEncoderAdapter : RemoteDesktop.Media.IVideoEncoder
{
    private readonly object _sync = new();
    private readonly VP8Codec _codec = new();
    private byte[] _i420Scratch = Array.Empty<byte>();
    private int _currentQuantizerIndex = 36;
    private int _disposed;

    public Vp8VideoEncoderAdapter(int keyframeIntervalFrames = 60)
    {
        if (keyframeIntervalFrames > 0)
            _codec.KeyframeIntervalFrames = keyframeIntervalFrames;
    }

    public static VideoFormat CanonicalVp8Format { get; } =
        new(VideoCodecsEnum.VP8, 96, VideoFormat.DEFAULT_CLOCK_RATE, string.Empty);

    public string CodecName => "VP8";

    public bool IsHardwareAccelerated => false;

    public IReadOnlyList<VideoFormat> SupportedFormats
    {
        get
        {
            if (Volatile.Read(ref _disposed) != 0)
                return Array.Empty<VideoFormat>();

            // Return canonical VP8 RTP format directly (VP8Codec.SupportedFormats reports H263 in upstream metadata).
            return [CanonicalVp8Format];
        }
    }

    public int CurrentQuantizerIndex => Volatile.Read(ref _currentQuantizerIndex);

    public bool IsAvailable() =>
        Volatile.Read(ref _disposed) == 0;

    public void ForceKeyFrame()
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            _codec.ForceKeyFrame();
        }
    }

    public byte[] EncodeI420(int width, int height, byte[] i420Buffer, int targetBitrateKbps = 2500)
    {
        ArgumentNullException.ThrowIfNull(i420Buffer);
        var expected = VideoFrameConverter.GetI420BufferSize(width, height);
        if (i420Buffer.Length < expected)
            throw new ArgumentException($"I420 buffer length {i420Buffer.Length} is less than required {expected}.", nameof(i420Buffer));

        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            ApplyQualityTuning(targetBitrateKbps);
            return _codec.EncodeVideo(width, height, i420Buffer, VideoPixelFormatsEnum.I420, VideoCodecsEnum.VP8);
        }
    }

    public ReadOnlyMemory<byte> EncodeFrame(VideoFrame frame, int targetBitrateKbps) =>
        EncodeFrame(frame, targetBitrateKbps, maxWidth: 0, maxHeight: 0);

    public byte[] EncodeFrame(VideoFrame frame, int targetBitrateKbps, int maxWidth, int maxHeight) =>
        EncodeFrame(frame, targetBitrateKbps, maxWidth, maxHeight, quantizerIndex: null);

    public byte[] EncodeFrame(VideoFrame frame, int targetBitrateKbps, int maxWidth, int maxHeight, int? quantizerIndex)
    {
        ArgumentNullException.ThrowIfNull(frame);

        var (targetW, targetH) = VideoFrameConverter.ComputeScaledDimensions(
            frame.Width,
            frame.Height,
            maxWidth,
            maxHeight,
            alignment: 16);
        var requiredBytes = VideoFrameConverter.GetI420BufferSize(targetW, targetH);

        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            if (_i420Scratch.Length < requiredBytes)
                _i420Scratch = new byte[requiredBytes];

            VideoFrameConverter.ConvertBgraToI420(frame, targetW, targetH, _i420Scratch.AsSpan(0, requiredBytes));

            // VP8Codec.EncodeVideo reads exactly width*height*3/2 bytes for I420; pass exact-sized array if larger scratch exists.
            var encodeInput = _i420Scratch.Length == requiredBytes
                ? _i420Scratch
                : _i420Scratch.AsSpan(0, requiredBytes).ToArray();

            ApplyQualityTuning(targetBitrateKbps, quantizerIndex);
            return _codec.EncodeVideo(targetW, targetH, encodeInput, VideoPixelFormatsEnum.I420, VideoCodecsEnum.VP8);
        }
    }

    private void ApplyQualityTuning(int targetBitrateKbps, int? quantizerOverride = null)
    {
        // Map target bitrate onto VP8 BaseQIndex (lower index = higher visual quality).
        var q = quantizerOverride is int explicitQ
            ? Math.Clamp(explicitQ, 4, 63)
            : AdaptiveQualityController.ComputeQuantizerIndex(targetBitrateKbps, 300, 6000);

        _codec.BaseQIndex = q;
        Volatile.Write(ref _currentQuantizerIndex, q);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        lock (_sync)
        {
            _codec.Dispose();
            _i420Scratch = Array.Empty<byte>();
        }
    }
}

/// <summary>
/// Thread-safe VP8 decoder wrapper. Vpx.Net.VP8Codec outputs packed 24-bit BGR ([B,G,R], stride = width * 3).
/// </summary>
public sealed class Vp8VideoDecoderAdapter : IDisposable
{
    private readonly object _sync = new();
    private readonly VP8Codec _codec = new();
    private int _disposed;

    public IReadOnlyList<DecodedVideoFrame> DecodeFrame(
        byte[] encodedVp8Frame,
        VideoPixelFormatsEnum outputFormat = VideoPixelFormatsEnum.Bgr)
    {
        ArgumentNullException.ThrowIfNull(encodedVp8Frame);
        if (encodedVp8Frame.Length == 0)
            return Array.Empty<DecodedVideoFrame>();

        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            var decoded = new List<DecodedVideoFrame>();
            foreach (var sample in _codec.DecodeVideo(encodedVp8Frame, outputFormat, VideoCodecsEnum.VP8))
            {
                if (sample.Sample is { Length: > 0 } && sample.Width > 0 && sample.Height > 0)
                {
                    var width = checked((int)sample.Width);
                    var height = checked((int)sample.Height);
                    // Verified against Vpx.Net.VP8Codec 10.0.11: decoded 24-bit output uses BGR byte order ([B,G,R]) even though VideoSample tags it as Rgb.
                    var reportedFormat = sample.Sample.Length == width * height * 3
                        ? VideoPixelFormatsEnum.Bgr
                        : sample.PixelFormat;

                    decoded.Add(new DecodedVideoFrame(
                        width,
                        height,
                        sample.Sample,
                        reportedFormat));
                }
            }

            return decoded;
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        lock (_sync)
        {
            _codec.Dispose();
        }
    }
}
