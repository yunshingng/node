using System.Net;
using System.Net.Http;
using System.Net.Quic;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;

internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        Console.WriteLine($"RUNTIME={RuntimeInformation.FrameworkDescription}");
        Console.WriteLine($"QUIC_SUPPORTED={QuicListener.IsSupported}");

        if (args.Length == 2 && args[0] == "server")
        {
            await RunServerAsync(args[1]);
            return 0;
        }

        if (args.Length == 2 && args[0] == "client")
        {
            await RunClientAsync(args[1]);
            return 0;
        }

        throw new ArgumentException("Usage: server <certificate.pem> | client <connected-marker>");
    }

    private static async Task RunServerAsync(string certificatePath)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Listen(IPAddress.Loopback, 4568, listen =>
            {
                listen.Protocols = HttpProtocols.Http3;
                listen.UseHttps(certificatePath);
            });
        });

        var app = builder.Build();
        app.MapGet("/", async (HttpContext context) =>
        {
            context.Response.ContentType = "text/plain";
            context.Response.Headers["X-E2E-HTTP-Version"] = "3";
            await context.Response.StartAsync(context.RequestAborted);

            byte[] chunk = Encoding.ASCII.GetBytes("http3-server-stream-active\n");
            try
            {
                while (!context.RequestAborted.IsCancellationRequested)
                {
                    await context.Response.Body.WriteAsync(chunk, context.RequestAborted);
                    await context.Response.Body.FlushAsync(context.RequestAborted);
                    await Task.Delay(250, context.RequestAborted);
                }
            }
            catch (OperationCanceledException) { }
            catch (IOException) { }
        });

        Console.WriteLine("SERVER_STARTING");
        await app.StartAsync();
        Console.WriteLine("SERVER_READY");
        await app.WaitForShutdownAsync();
    }

    private static async Task RunClientAsync(string markerPath)
    {
        if (!QuicListener.IsSupported)
            throw new InvalidOperationException("System.Net.Quic reports QUIC unsupported.");

        using var handler = new SocketsHttpHandler { UseProxy = false };
        using var client = new HttpClient(handler)
        {
            DefaultRequestVersion = HttpVersion.Version30,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Timeout = Timeout.InfiniteTimeSpan
        };

        using var request = new HttpRequestMessage(HttpMethod.Get, "https://127.0.0.1:4567/");
        Console.WriteLine("CLIENT_HTTP3_REQUEST_START");
        using HttpResponseMessage response = await client.SendAsync(
            request, HttpCompletionOption.ResponseHeadersRead);

        Console.WriteLine($"CLIENT_HTTP_VERSION={response.Version}");
        Console.WriteLine($"CLIENT_HTTP_STATUS={(int)response.StatusCode}");
        if (response.Version.Major != 3)
            throw new InvalidOperationException("The request did not use HTTP/3.");

        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(markerPath))!);
        File.WriteAllText(markerPath, DateTimeOffset.UtcNow.ToString("O"));
        Console.WriteLine("CLIENT_HTTP3_HEADERS_RECEIVED");

        await using Stream body = await response.Content.ReadAsStreamAsync();
        byte[] buffer = new byte[1024];
        long bytes = 0;
        while (true)
        {
            int read = await body.ReadAsync(buffer);
            if (read == 0) break;
            bytes += read;
        }
        Console.WriteLine($"CLIENT_HTTP3_BODY_EOF bytes={bytes}");
    }
}
