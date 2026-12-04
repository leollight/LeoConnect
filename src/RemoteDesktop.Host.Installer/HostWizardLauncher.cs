using System.Windows;

namespace RemoteDesktop.Host.Installer;

public static class HostWizardLauncher
{
    public static bool TryParseInvitationLink(string? rawInput, out string? serverUrl, out string? token)
    {
        serverUrl = null;
        token = null;

        if (string.IsNullOrWhiteSpace(rawInput))
            return false;

        if (!Uri.TryCreate(rawInput.Trim(), UriKind.Absolute, out var uri))
            return false;

        var query = uri.Query;
        if (string.IsNullOrWhiteSpace(query))
            return false;

        var pairs = query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries);
        foreach (var pair in pairs)
        {
            var eq = pair.IndexOf('=');
            if (eq <= 0) continue;
            var key = Uri.UnescapeDataString(pair[..eq]);
            var val = Uri.UnescapeDataString(pair[(eq + 1)..]);
            if (key.Equals("server", StringComparison.OrdinalIgnoreCase))
                serverUrl = val;
            else if (key.Equals("token", StringComparison.OrdinalIgnoreCase) || key.Equals("code", StringComparison.OrdinalIgnoreCase))
                token = val;
        }

        return !string.IsNullOrWhiteSpace(serverUrl) || !string.IsNullOrWhiteSpace(token);
    }

    public static int RunWizard(string[] args)
    {
        var exitCode = 0;
        Exception? captured = null;

        var thread = new Thread(() =>
        {
            try
            {
                var app = Application.Current ?? new Application();
                var window = new HostSetupWizardWindow(args);
                app.Run(window);
                exitCode = window.ExitCode;
            }
            catch (Exception ex)
            {
                captured = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();

        if (captured is not null)
        {
            Console.Error.WriteLine($"Could not open setup window: {captured.Message}");
            return 1;
        }

        return exitCode;
    }
}
