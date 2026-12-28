using System.IO;
using System.Net.Security;
using System.Net.Sockets;
using MailKit;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;
using MimeKit.Utils;

namespace WPShield.Cli.Notify;

/// <summary>Sends one mail. A seam, so that the run is tested without a mail server.</summary>
internal interface IMailSender
{
    /// <summary>Sends <paramref name="text"/> once, over TLS only.</summary>
    /// <returns><see langword="null"/> once the server accepted the mail; otherwise a stable code for why not.</returns>
    Task<string?> SendAsync(MailSettings settings, string password, MailText text, CancellationToken cancellation);
}

/// <summary>
/// The only code that talks to a mail server (ADR 0017), and the only file that names the SMTP client: a test says so.
/// <b>It sends and never reads:</b> no reply, no message waiting on the server, nothing that arrives is ever an order.
/// </summary>
/// <remarks>
/// TLS always. Port 465 speaks TLS from the first byte; any other port must switch to TLS before the password is sent, and a
/// server that does not offer that is refused. The certificate is checked the way Windows checks it, revocation included, and
/// never skipped: these are MailKit's defaults, written out so that no later edit changes them by omission.
/// <para>
/// <b>Nothing in the mail names this computer.</b> Left alone, the client would greet the server with this computer's own
/// address and the message would carry its host name in <c>Message-Id</c> and its time zone in <c>Date</c>. The greeting names
/// the loopback address, the identifier takes the sender's domain, and the date is in UTC.
/// </para>
/// What fails is reported as a code, never in the server's own words, which nobody here chose.
/// </remarks>
internal sealed class MailSender(TimeSpan? timeout = null) : IMailSender
{
    internal static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    /// <summary>What the client greets the server with: an address literal that says nothing about this computer.</summary>
    internal const string Greeting = "127.0.0.1";

    /// <summary>
    /// Every code <see cref="SendAsync"/> returns. The command line and the desktop put each in words, and a test compares this
    /// list with what the method returns: a new code is added here.
    /// </summary>
    internal static readonly IReadOnlyList<string> Codes = ["no-tls", "certificate", "auth", "refused", "timeout", "connect", "address"];

    /// <summary>The mail as it is sent: plain text, three addresses, a subject, and headers that name nothing here.</summary>
    internal static MimeMessage Message(MailSettings settings, MailText text, DateTimeOffset now)
    {
        var from = MailboxAddress.Parse(settings.From);
        var message = new MimeMessage
        {
            Date = now.ToUniversalTime(),
            MessageId = MimeUtils.GenerateMessageId(from.Domain),
            Subject = text.Subject,
            Body = new TextPart("plain") { Text = text.Body }
        };
        message.From.Add(from);
        foreach (var to in settings.To) message.To.Add(MailboxAddress.Parse(to));
        return message;
    }

    /// <summary>The certificate is accepted only when Windows found nothing wrong with it: its name, its chain and its revocation.</summary>
    internal static bool Valid(object sender, System.Security.Cryptography.X509Certificates.X509Certificate? certificate,
        System.Security.Cryptography.X509Certificates.X509Chain? chain, SslPolicyErrors errors) => errors == SslPolicyErrors.None;

    public async Task<string?> SendAsync(MailSettings settings, string password, MailText text, CancellationToken cancellation)
    {
        using var client = new SmtpClient
        {
            Timeout = (int)(timeout ?? Timeout).TotalMilliseconds,
            LocalDomain = Greeting,
            CheckCertificateRevocation = true,
            ServerCertificateValidationCallback = Valid
        };
        try
        {
            var message = Message(settings, text, DateTimeOffset.UtcNow);
            var security = settings.Security == MailSecurity.Tls ? SecureSocketOptions.SslOnConnect : SecureSocketOptions.StartTls;
            await client.ConnectAsync(settings.Host, settings.Port, security, cancellation).ConfigureAwait(false);
            await client.AuthenticateAsync(settings.User, password, cancellation).ConfigureAwait(false);
            await client.SendAsync(message, cancellation).ConfigureAwait(false);
            await client.DisconnectAsync(quit: true, cancellation).ConfigureAwait(false);
            return null;
        }
        catch (NotSupportedException)
        {
            return "no-tls";
        }
        catch (SslHandshakeException)
        {
            return "certificate";
        }
        catch (AuthenticationException)
        {
            return "auth";
        }
        catch (SmtpCommandException)
        {
            return "refused";
        }
        catch (Exception exception) when (exception is TimeoutException or OperationCanceledException && !cancellation.IsCancellationRequested)
        {
            return "timeout";
        }
        catch (Exception exception) when (exception is SocketException or IOException or SmtpProtocolException or ServiceNotConnectedException)
        {
            return "connect";
        }
        catch (ParseException)
        {
            return "address";
        }
    }
}
