using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using RemoteDesktop.Contracts.Devices;

namespace RemoteDesktop.Host.Service;

/// <summary>
/// Provides JSON deserialization matching RemoteDesktop.Backend controller serialization
/// (camelCase web defaults with string enum conversion) specifically for /api/devices/enrol responses.
/// </summary>
public static class EnrolmentResponseJson
{
    public static JsonSerializerOptions SerializerOptions { get; } = CreateSerializerOptions();

    private static JsonSerializerOptions CreateSerializerOptions()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        options.Converters.Add(new JsonStringEnumConverter());
        return options;
    }

    public static Task<DeviceDto?> ReadDeviceDtoAsync(HttpContent content, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(content);
        return content.ReadFromJsonAsync<DeviceDto>(SerializerOptions, cancellationToken);
    }
}
