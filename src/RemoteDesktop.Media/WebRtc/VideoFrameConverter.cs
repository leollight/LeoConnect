namespace RemoteDesktop.Media.WebRtc;

/// <summary>
/// Converts BGRA desktop frames to even-dimension I420 (YUV420p) buffers suitable for WebRTC VP8 encoding,
/// supporting arbitrary row stride and aspect-preserving downscaling.
/// </summary>
public static class VideoFrameConverter
{
    public static (int Width, int Height) ComputeScaledDimensions(
        int sourceWidth,
        int sourceHeight,
        int maxWidth,
        int maxHeight,
        int alignment = 2)
    {
        if (sourceWidth <= 0)
            throw new ArgumentOutOfRangeException(nameof(sourceWidth), "Source width must be positive.");
        if (sourceHeight <= 0)
            throw new ArgumentOutOfRangeException(nameof(sourceHeight), "Source height must be positive.");
        if (alignment < 2 || (alignment & 1) != 0)
            throw new ArgumentOutOfRangeException(nameof(alignment), "Alignment must be an even integer >= 2.");

        var boundW = maxWidth > 0 ? maxWidth : sourceWidth;
        var boundH = maxHeight > 0 ? maxHeight : sourceHeight;

        var scale = Math.Min(1.0, Math.Min((double)boundW / sourceWidth, (double)boundH / sourceHeight));
        var scaledW = (int)Math.Floor(sourceWidth * scale);
        var scaledH = (int)Math.Floor(sourceHeight * scale);

        // Align down to macroblock boundary (default 16 for Vpx.Net.VP8Codec, minimum 2/alignment).
        var alignedW = Math.Max(alignment, (scaledW / alignment) * alignment);
        var alignedH = Math.Max(alignment, (scaledH / alignment) * alignment);
        return (alignedW, alignedH);
    }

    public static int GetI420BufferSize(int width, int height)
    {
        if (width <= 0 || (width & 1) != 0)
            throw new ArgumentOutOfRangeException(nameof(width), "I420 width must be a positive even integer.");
        if (height <= 0 || (height & 1) != 0)
            throw new ArgumentOutOfRangeException(nameof(height), "I420 height must be a positive even integer.");

        return (width * height * 3) / 2;
    }

    public static byte[] ConvertBgraToI420(VideoFrame frame, int maxWidth = 0, int maxHeight = 0)
    {
        ArgumentNullException.ThrowIfNull(frame);
        var (targetW, targetH) = ComputeScaledDimensions(frame.Width, frame.Height, maxWidth, maxHeight);
        var output = new byte[GetI420BufferSize(targetW, targetH)];
        ConvertBgraToI420(frame, targetW, targetH, output);
        return output;
    }

    public static int ConvertBgraToI420(
        VideoFrame frame,
        int targetWidth,
        int targetHeight,
        Span<byte> destination)
    {
        ArgumentNullException.ThrowIfNull(frame);
        if (frame.Width <= 0 || frame.Height <= 0)
            throw new ArgumentException("Frame dimensions must be positive.", nameof(frame));

        var requiredSize = GetI420BufferSize(targetWidth, targetHeight);
        if (destination.Length < requiredSize)
            throw new ArgumentException($"Destination span ({destination.Length} bytes) is smaller than required I420 buffer ({requiredSize} bytes).", nameof(destination));

        var stride = frame.EffectiveStride;
        var minRowBytes = frame.Width * 4;
        if (stride < minRowBytes)
            throw new ArgumentException($"Frame stride {stride} is smaller than minimum BGRA row width {minRowBytes}.", nameof(frame));

        var minBufferBytes = (frame.Height - 1) * stride + minRowBytes;
        if (frame.BgraData.Length < minBufferBytes)
            throw new ArgumentException($"Frame BGRA buffer ({frame.BgraData.Length} bytes) is shorter than expected ({minBufferBytes} bytes).", nameof(frame));

        var src = frame.BgraData.Span;
        var yPlaneSize = targetWidth * targetHeight;
        var uvWidth = targetWidth / 2;
        var uvHeight = targetHeight / 2;
        var uOffset = yPlaneSize;
        var vOffset = yPlaneSize + (uvWidth * uvHeight);

        var ySpan = destination[..yPlaneSize];
        var uSpan = destination.Slice(uOffset, uvWidth * uvHeight);
        var vSpan = destination.Slice(vOffset, uvWidth * uvHeight);

        var sameSize = targetWidth == frame.Width && targetHeight == frame.Height;

        if (sameSize)
        {
            for (var y = 0; y < targetHeight; y += 2)
            {
                var row0 = src.Slice(y * stride, minRowBytes);
                var row1 = src.Slice((y + 1) * stride, minRowBytes);
                var yOut0 = ySpan.Slice(y * targetWidth, targetWidth);
                var yOut1 = ySpan.Slice((y + 1) * targetWidth, targetWidth);
                var uvRow = (y / 2) * uvWidth;

                for (var x = 0; x < targetWidth; x += 2)
                {
                    var p00 = x * 4;
                    var p01 = p00 + 4;

                    int b00 = row0[p00], g00 = row0[p00 + 1], r00 = row0[p00 + 2];
                    int b01 = row0[p01], g01 = row0[p01 + 1], r01 = row0[p01 + 2];
                    int b10 = row1[p00], g10 = row1[p00 + 1], r10 = row1[p00 + 2];
                    int b11 = row1[p01], g11 = row1[p01 + 1], r11 = row1[p01 + 2];

                    yOut0[x] = RgbToY(r00, g00, b00);
                    yOut0[x + 1] = RgbToY(r01, g01, b01);
                    yOut1[x] = RgbToY(r10, g10, b10);
                    yOut1[x + 1] = RgbToY(r11, g11, b11);

                    var avgR = (r00 + r01 + r10 + r11 + 2) >> 2;
                    var avgG = (g00 + g01 + g10 + g11 + 2) >> 2;
                    var avgB = (b00 + b01 + b10 + b11 + 2) >> 2;

                    var uvIdx = uvRow + (x >> 1);
                    uSpan[uvIdx] = RgbToU(avgR, avgG, avgB);
                    vSpan[uvIdx] = RgbToV(avgR, avgG, avgB);
                }
            }
        }
        else
        {
            var srcWidth = frame.Width;
            var srcHeight = frame.Height;

            for (var y = 0; y < targetHeight; y += 2)
            {
                var sy0 = (int)((long)y * srcHeight / targetHeight);
                var sy1 = Math.Min(srcHeight - 1, (int)((long)(y + 1) * srcHeight / targetHeight));
                var row0 = src.Slice(sy0 * stride, minRowBytes);
                var row1 = src.Slice(sy1 * stride, minRowBytes);
                var yOut0 = ySpan.Slice(y * targetWidth, targetWidth);
                var yOut1 = ySpan.Slice((y + 1) * targetWidth, targetWidth);
                var uvRow = (y / 2) * uvWidth;

                for (var x = 0; x < targetWidth; x += 2)
                {
                    var sx0 = (int)((long)x * srcWidth / targetWidth);
                    var sx1 = Math.Min(srcWidth - 1, (int)((long)(x + 1) * srcWidth / targetWidth));
                    var p0 = sx0 * 4;
                    var p1 = sx1 * 4;

                    int b00 = row0[p0], g00 = row0[p0 + 1], r00 = row0[p0 + 2];
                    int b01 = row0[p1], g01 = row0[p1 + 1], r01 = row0[p1 + 2];
                    int b10 = row1[p0], g10 = row1[p0 + 1], r10 = row1[p0 + 2];
                    int b11 = row1[p1], g11 = row1[p1 + 1], r11 = row1[p1 + 2];

                    yOut0[x] = RgbToY(r00, g00, b00);
                    yOut0[x + 1] = RgbToY(r01, g01, b01);
                    yOut1[x] = RgbToY(r10, g10, b10);
                    yOut1[x + 1] = RgbToY(r11, g11, b11);

                    var avgR = (r00 + r01 + r10 + r11 + 2) >> 2;
                    var avgG = (g00 + g01 + g10 + g11 + 2) >> 2;
                    var avgB = (b00 + b01 + b10 + b11 + 2) >> 2;

                    var uvIdx = uvRow + (x >> 1);
                    uSpan[uvIdx] = RgbToU(avgR, avgG, avgB);
                    vSpan[uvIdx] = RgbToV(avgR, avgG, avgB);
                }
            }
        }

        return requiredSize;
    }

    private static byte RgbToY(int r, int g, int b)
    {
        var y = ((66 * r + 129 * g + 25 * b + 128) >> 8) + 16;
        return (byte)Math.Clamp(y, 0, 255);
    }

    private static byte RgbToU(int r, int g, int b)
    {
        var u = ((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128;
        return (byte)Math.Clamp(u, 0, 255);
    }

    private static byte RgbToV(int r, int g, int b)
    {
        var v = ((112 * r - 94 * g - 18 * b + 128) >> 8) + 128;
        return (byte)Math.Clamp(v, 0, 255);
    }
}
