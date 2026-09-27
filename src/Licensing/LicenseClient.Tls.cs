using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;

namespace CodeGuard;

internal static partial class LicenseClient
{
    private const int DefaultPort = 9773;
    private const int ConnectTimeoutMs = 3000;
    private const int IoTimeoutMs = 15000;

    private sealed class Connection(TcpClient client, SslStream stream) : IDisposable
    {
        public SslStream Stream => stream;

        public void Dispose()
        {
            stream.Dispose();
            client.Dispose();
        }
    }

    /// <summary>
    /// Взаимный TLS. Сертификат сервера принимается, только если он побайтно равен переданному;
    /// цепочка доверия и имя хоста не используются.
    /// </summary>
    private static Connection Connect(string server, X509Certificate2 serverCertificate, X509Certificate2 clientCertificate)
    {
        var (host, port) = ParseServer(server);

        var client = new TcpClient();
        try
        {
            if (!client.ConnectAsync(host, port).Wait(ConnectTimeoutMs))
                throw new IOException("Сервер лицензий " + server + " недоступен");
        }
        catch (AggregateException ex)
        {
            client.Dispose();
            throw new IOException("Сервер лицензий " + server + " недоступен: " + ex.GetBaseException().Message, ex);
        }
        catch
        {
            client.Dispose();
            throw;
        }

        client.NoDelay = true;
        var network = client.GetStream();
        network.ReadTimeout = IoTimeoutMs;
        network.WriteTimeout = IoTimeoutMs;

        var pinned = serverCertificate.RawData;
        var ssl = new SslStream(network, leaveInnerStreamOpen: false,
            (_, presented, _, _) => presented != null && presented.GetRawCertData().AsSpan().SequenceEqual(pinned));

        var options = new SslClientAuthenticationOptions
        {
            TargetHost = host,
            ClientCertificates = new X509CertificateCollection { clientCertificate },
            LocalCertificateSelectionCallback = (_, _, _, _, _) => clientCertificate,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
        };

        try
        {
            if (!ssl.AuthenticateAsClientAsync(options).Wait(IoTimeoutMs))
                throw new IOException("TLS с сервером лицензий: таймаут рукопожатия");
        }
        catch (AggregateException ex)
        {
            ssl.Dispose();
            client.Dispose();
            throw new IOException("TLS с сервером лицензий не установлен (сертификат сервера не совпал с переданным " +
                "или сервер не принял клиентский сертификат): " + ex.GetBaseException().Message, ex);
        }
        catch
        {
            ssl.Dispose();
            client.Dispose();
            throw;
        }

        return new Connection(client, ssl);
    }

    /// <summary>хост[:порт]; допускается префикс tls://. Открытый TCP не поддерживается.</summary>
    private static (string Host, int Port) ParseServer(string server)
    {
        if (string.IsNullOrWhiteSpace(server))
            throw new ArgumentException("Не задан адрес сервера лицензий (СерверЛицензий)");

        var text = server.Trim();
        if (text.StartsWith("tls://", StringComparison.OrdinalIgnoreCase))
            text = text["tls://".Length..];
        else if (text.Contains("://", StringComparison.Ordinal))
            throw new ArgumentException("Сервер лицензий доступен только по TLS: укажите хост:порт или tls://хост:порт");

        var colon = text.LastIndexOf(':');
        if (colon <= 0)
            return (text, DefaultPort);

        var port = int.TryParse(text[(colon + 1)..], out var parsed) && parsed is > 0 and < 65536 ? parsed : DefaultPort;
        return (text[..colon], port);
    }
}
