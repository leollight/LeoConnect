using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace RemoteDesktop.Media.Windows;

[SupportedOSPlatform("windows")]
internal sealed unsafe class D3D11CaptureHelper : IDisposable
{
    private const int D3D_DRIVER_TYPE_HARDWARE = 1;
    private const int D3D_DRIVER_TYPE_UNKNOWN = 0;
    private const uint D3D11_CREATE_DEVICE_BGRA_SUPPORT = 0x20;
    private const uint D3D11_SDK_VERSION = 7;
    private const uint D3D11_USAGE_STAGING = 3;
    private const uint D3D11_CPU_ACCESS_READ = 0x20000;
    private const uint D3D11_MAP_READ = 1;

    private const uint DXGI_FORMAT_R8G8B8A8_UNORM = 28;
    private const uint DXGI_FORMAT_R8G8B8A8_UNORM_SRGB = 29;
    private const uint DXGI_FORMAT_B8G8R8A8_UNORM = 87;
    private const uint DXGI_FORMAT_B8G8R8X8_UNORM = 88;
    private const uint DXGI_FORMAT_B8G8R8A8_UNORM_SRGB = 91;
    private const uint DXGI_FORMAT_B8G8R8X8_UNORM_SRGB = 93;

    internal static readonly Guid IID_ID3D11Texture2D = new("6F15AAF2-D208-4E89-9AB4-489535D34F9C");
    internal static readonly Guid IID_IDXGIDevice = new("54EC77FA-1377-44E6-8C32-88FD5F44C84C");

    private IntPtr _device;
    private IntPtr _context;
    private IntPtr _stagingTexture;
    private int _stagingWidth;
    private int _stagingHeight;
    private uint _stagingFormat;
    private bool _disposed;

    public IntPtr DevicePtr => _device;

    public D3D11CaptureHelper(IntPtr adapterPtr = default)
    {
        var driverType = adapterPtr == IntPtr.Zero ? D3D_DRIVER_TYPE_HARDWARE : D3D_DRIVER_TYPE_UNKNOWN;
        var featureLevels = new uint[] { 0xb100, 0xb000, 0xa100, 0xa000 };

        var hr = D3D11CreateDevice(
            adapterPtr,
            driverType,
            IntPtr.Zero,
            D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            featureLevels,
            (uint)featureLevels.Length,
            D3D11_SDK_VERSION,
            out _device,
            out _,
            out _context);

        if (hr < 0 || _device == IntPtr.Zero || _context == IntPtr.Zero)
        {
            ReleaseCom(ref _context);
            ReleaseCom(ref _device);
            throw new ExternalException($"D3D11CreateDevice failed with HRESULT 0x{hr:X8}.", hr);
        }
    }

    public ReadOnlyMemory<byte> ReadBgraTexture(IntPtr sourceTexturePtr, out int width, out int height, out int stride)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (sourceTexturePtr == IntPtr.Zero)
            throw new ArgumentException("Source D3D11 texture pointer cannot be null.", nameof(sourceTexturePtr));

        D3D11_TEXTURE2D_DESC srcDesc;
        var texVtbl = *(IntPtr**)sourceTexturePtr;
        var getDesc = (delegate* unmanaged[Stdcall]<IntPtr, D3D11_TEXTURE2D_DESC*, void>)texVtbl[10];
        getDesc(sourceTexturePtr, &srcDesc);

        if (srcDesc.Width == 0 || srcDesc.Height == 0 || srcDesc.Width > 16384 || srcDesc.Height > 16384)
            throw new InvalidOperationException($"Captured D3D11 texture has invalid dimensions ({srcDesc.Width}x{srcDesc.Height}).");

        var format = srcDesc.Format == 0 ? DXGI_FORMAT_B8G8R8A8_UNORM : srcDesc.Format;
        ValidateSupported32BitFormat(format);

        width = (int)srcDesc.Width;
        height = (int)srcDesc.Height;
        stride = checked(width * 4);

        EnsureStagingTexture(width, height, format);

        var ctxVtbl = *(IntPtr**)_context;
        var copyResource = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr, IntPtr, void>)ctxVtbl[47];
        copyResource(_context, _stagingTexture, sourceTexturePtr);

        D3D11_MAPPED_SUBRESOURCE mapped;
        var map = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr, uint, uint, uint, D3D11_MAPPED_SUBRESOURCE*, int>)ctxVtbl[14];
        var hr = map(_context, _stagingTexture, 0, D3D11_MAP_READ, 0, &mapped);
        if (hr < 0)
            throw new ExternalException($"ID3D11DeviceContext::Map failed with HRESULT 0x{hr:X8}.", hr);

        try
        {
            if (mapped.pData == IntPtr.Zero || mapped.RowPitch < (uint)stride)
                throw new InvalidOperationException($"Mapped D3D11 staging surface returned invalid pitch/pointer (RowPitch={mapped.RowPitch}, ExpectedStride={stride}).");

            var requiredSize = checked(stride * height);
            var frameBytes = new byte[requiredSize];

            var srcBase = (byte*)mapped.pData;
            fixed (byte* dstBase = frameBytes)
            {
                if (mapped.RowPitch == (uint)stride)
                {
                    Buffer.MemoryCopy(srcBase, dstBase, requiredSize, requiredSize);
                }
                else
                {
                    for (var y = 0; y < height; y++)
                    {
                        Buffer.MemoryCopy(
                            srcBase + (y * (long)mapped.RowPitch),
                            dstBase + (y * (long)stride),
                            stride,
                            stride);
                    }
                }
            }

            NormalizePixelsToBgra(frameBytes.AsSpan(), format);
            return frameBytes;
        }
        finally
        {
            var unmap = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr, uint, void>)ctxVtbl[15];
            unmap(_context, _stagingTexture, 0);
        }
    }

    private static void ValidateSupported32BitFormat(uint format)
    {
        var supported = format is DXGI_FORMAT_B8G8R8A8_UNORM
            or DXGI_FORMAT_B8G8R8A8_UNORM_SRGB
            or DXGI_FORMAT_B8G8R8X8_UNORM
            or DXGI_FORMAT_B8G8R8X8_UNORM_SRGB
            or DXGI_FORMAT_R8G8B8A8_UNORM
            or DXGI_FORMAT_R8G8B8A8_UNORM_SRGB;

        if (!supported)
        {
            throw new NotSupportedException(
                $"Unsupported DXGI texture pixel format {format}. Expected 32-bit 8bpc BGRA, BGRX, or RGBA surface.");
        }
    }

    private static void NormalizePixelsToBgra(Span<byte> pixels, uint format)
    {
        if (format is DXGI_FORMAT_R8G8B8A8_UNORM or DXGI_FORMAT_R8G8B8A8_UNORM_SRGB)
        {
            for (var i = 0; i <= pixels.Length - 4; i += 4)
            {
                (pixels[i], pixels[i + 2]) = (pixels[i + 2], pixels[i]);
            }
        }
        else if (format is DXGI_FORMAT_B8G8R8X8_UNORM or DXGI_FORMAT_B8G8R8X8_UNORM_SRGB)
        {
            for (var i = 3; i < pixels.Length; i += 4)
            {
                pixels[i] = 0xFF;
            }
        }
    }

    private void EnsureStagingTexture(int width, int height, uint format)
    {
        if (_stagingTexture != IntPtr.Zero
            && _stagingWidth == width
            && _stagingHeight == height
            && _stagingFormat == format)
        {
            return;
        }

        ReleaseCom(ref _stagingTexture);

        var desc = new D3D11_TEXTURE2D_DESC
        {
            Width = (uint)width,
            Height = (uint)height,
            MipLevels = 1,
            ArraySize = 1,
            Format = format,
            SampleDesc = new DXGI_SAMPLE_DESC { Count = 1, Quality = 0 },
            Usage = D3D11_USAGE_STAGING,
            BindFlags = 0,
            CPUAccessFlags = D3D11_CPU_ACCESS_READ,
            MiscFlags = 0
        };

        var devVtbl = *(IntPtr**)_device;
        var createTexture2D = (delegate* unmanaged[Stdcall]<IntPtr, D3D11_TEXTURE2D_DESC*, IntPtr, out IntPtr, int>)devVtbl[5];
        var hr = createTexture2D(_device, &desc, IntPtr.Zero, out _stagingTexture);
        if (hr < 0 || _stagingTexture == IntPtr.Zero)
            throw new ExternalException($"ID3D11Device::CreateTexture2D staging failed with HRESULT 0x{hr:X8}.", hr);

        _stagingWidth = width;
        _stagingHeight = height;
        _stagingFormat = format;
    }

    internal static void ReleaseCom(ref IntPtr ptr)
    {
        if (ptr != IntPtr.Zero)
        {
            Marshal.Release(ptr);
            ptr = IntPtr.Zero;
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        ReleaseCom(ref _stagingTexture);
        ReleaseCom(ref _context);
        ReleaseCom(ref _device);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DXGI_SAMPLE_DESC
    {
        public uint Count;
        public uint Quality;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct D3D11_TEXTURE2D_DESC
    {
        public uint Width;
        public uint Height;
        public uint MipLevels;
        public uint ArraySize;
        public uint Format;
        public DXGI_SAMPLE_DESC SampleDesc;
        public uint Usage;
        public uint BindFlags;
        public uint CPUAccessFlags;
        public uint MiscFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct D3D11_MAPPED_SUBRESOURCE
    {
        public IntPtr pData;
        public uint RowPitch;
        public uint DepthPitch;
    }

    [DllImport("d3d11.dll", CallingConvention = CallingConvention.StdCall)]
    private static extern int D3D11CreateDevice(
        IntPtr pAdapter,
        int driverType,
        IntPtr software,
        uint flags,
        [In] uint[]? pFeatureLevels,
        uint featureLevels,
        uint sdkVersion,
        out IntPtr ppDevice,
        out uint pFeatureLevel,
        out IntPtr ppImmediateContext);
}
