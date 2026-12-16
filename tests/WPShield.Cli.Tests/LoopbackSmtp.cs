using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace WPShield.Cli.Tests;

/// <summary>
/// A mail server on the loopback address and a port of its own, for tests of what the sender refuses. It offers AUTH and never
/// STARTTLS, or, with <c>tls</c>, speaks TLS from the first byte with a certificate nobody trusts. It never takes a mail: no
/// test sends one off this computer, and none sends one at all.
/// </summary>
internal sealed class LoopbackSmtp : IDisposable
{
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);
    private readonly X509Certificate2? certificate;
    private readonly CancellationTokenSource stop = new();
    private readonly List<string> heard = [];
    private readonly Task serving;

    internal LoopbackSmtp(bool tls)
    {
        if (tls) certificate = Untrusted();
        listener.Start();
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        serving = Task.Run(Serve);
    }

    internal int Port { get; }

    /// <summary>Every line the server heard, in order.</summary>
    internal IReadOnlyList<string> Heard
    {
        get
        {
            lock (heard) return [.. heard];
        }
    }

    private async Task Serve()
    {
        while (!stop.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(stop.Token);
            }
            catch (Exception exception) when (exception is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                return;
            }
            using (client)
            {
                try
                {
                    await Converse(client.GetStream());
                }
                catch (Exception exception) when (exception is IOException or System.Security.Authentication.AuthenticationException or
                    OperationCanceledException or ObjectDisposedException)
                {
                    // The client refused the certificate, or hung up: what it heard is what the test reads.
                }
            }
        }
    }

    private async Task Converse(Stream network)
    {
        Stream stream = network;
        if (certificate is not null)
        {
            var ssl = new SslStream(network);
            await ssl.AuthenticateAsServerAsync(certificate, clientCertificateRequired: false, checkCertificateRevocation: false);
            stream = ssl;
        }
        using var reader = new StreamReader(stream, Encoding.ASCII);
        using var writer = new StreamWriter(stream, Encoding.ASCII) { NewLine = "\r\n", AutoFlush = true };
        await writer.WriteLineAsync("220 loopback.example ESMTP");
        while (await reader.ReadLineAsync(stop.Token) is { } line)
        {
            lock (heard) heard.Add(line);
            if (line.StartsWith("EHLO", StringComparison.OrdinalIgnoreCase))
                await writer.WriteAsync("250-loopback.example\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME\r\n");
            else if (line.StartsWith("QUIT", StringComparison.OrdinalIgnoreCase))
            {
                await writer.WriteLineAsync("221 bye");
                return;
            }
            else await writer.WriteLineAsync("502 not here");
        }
    }

    /// <summary>A certificate for the loopback address that no authority signed. Its key lives as long as this server.</summary>
    private static X509Certificate2 Untrusted()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=loopback.example", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        using var made = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        // SChannel serves only a key it can find again, so the certificate goes through PKCS #12 once.
        return X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pkcs12), null);
    }

    public void Dispose()
    {
        stop.Cancel();
        listener.Stop();
        try
        {
            serving.Wait(TimeSpan.FromSeconds(5));
        }
        catch (AggregateException)
        {
        }
        certificate?.Dispose();
        stop.Dispose();
    }
}
