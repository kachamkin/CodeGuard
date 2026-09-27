using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CodeGuard.LicenseServer.Licensing;

namespace CodeGuard.LicenseServer;

/// <summary>
/// Слушатель протокола выдачи (только взаимный TLS). Клиента определяет его сертификат из рукопожатия.
/// Протокол описан в README.md, раздел «Протокол».
/// </summary>
public sealed partial class LicenseListenerService(LeaseManager leases, LicenseCatalog licenses, ProductCatalog products,
    ServerState state, X509Certificate2 serverCertificate, LicenseServerOptions options, ILogger<LicenseListenerService> logger)
    : BackgroundService
{
    private static readonly TimeSpan HandshakeTimeout = TimeSpan.FromSeconds(10);

    // Защита от исчерпания ресурсов: ограничение одновременных соединений всего и с одного адреса
    private int _activeConnections;
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, int> _perAddress = new();

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var address = options.BindAny ? IPAddress.Any : IPAddress.Loopback;
        var listener = new TcpListener(address, options.Port);
        try
        {
            listener.Start();
        }
        catch (SocketException ex)
        {
            logger.LogError("Не удалось открыть порт {Port}: {Error}", options.Port, ex.Message);
            return;
        }

        logger.LogInformation("Слушаю {Address}:{Port} (TLS, сертификат {Subject}, отпечаток {Thumbprint})",
            address, options.Port, serverCertificate.Subject, serverCertificate.Thumbprint);

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                var client = await listener.AcceptTcpClientAsync(stoppingToken);
                _ = HandleClientAsync(client, stoppingToken);
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            listener.Stop();
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken stoppingToken)
    {
        var remote = client.Client.RemoteEndPoint?.ToString() ?? "?";
        var address = (client.Client.RemoteEndPoint as IPEndPoint)?.Address.ToString() ?? remote;

        // Лимиты соединений — до дорогого TLS-рукопожатия; при превышении соединение сразу закрывается
        if (Interlocked.Increment(ref _activeConnections) > options.MaxConnectionsTotal)
        {
            Interlocked.Decrement(ref _activeConnections);
            logger.LogWarning("Отклонено соединение с {Remote}: превышен лимит одновременных соединений ({Max})", remote, options.MaxConnectionsTotal);
            client.Dispose();
            return;
        }

        if (_perAddress.AddOrUpdate(address, 1, (_, n) => n + 1) > options.MaxConnectionsPerAddress)
        {
            ReleaseAddress(address);
            Interlocked.Decrement(ref _activeConnections);
            logger.LogWarning("Отклонено соединение с {Remote}: превышен лимит соединений с одного адреса ({Max})", remote, options.MaxConnectionsPerAddress);
            client.Dispose();
            return;
        }

        try
        {
            using (client)
            {
                client.NoDelay = true;
                await using var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false,
                    (_, certificate, _, _) => certificate != null);

                using (var handshake = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken))
                {
                    handshake.CancelAfter(HandshakeTimeout);
                    try
                    {
                        await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                        {
                            ServerCertificate = serverCertificate,
                            ClientCertificateRequired = true,
                            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                        }, handshake.Token);
                    }
                    catch (Exception ex)
                    {
                        logger.LogWarning("TLS-рукопожатие с {Remote} не удалось: {Error}", remote, ex.Message);
                        return;
                    }
                }

                if (ssl.RemoteCertificate == null)
                    return;

                string keyId;
                string? clientCertError;
                using (var clientCertificate = new X509Certificate2(ssl.RemoteCertificate))
                {
                    keyId = Convert.ToHexString(SHA256.HashData(clientCertificate.PublicKey.ExportSubjectPublicKeyInfo()));
                    clientCertError = ClientCertValidity(clientCertificate);
                }

                await ServeAsync(ssl, keyId, clientCertError, remote, stoppingToken);
            }
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException)
        {
        }
        catch (Exception ex)
        {
            logger.LogWarning("Ошибка обработки клиента {Remote}: {Error}", remote, ex.Message);
        }
        finally
        {
            ReleaseAddress(address);
            Interlocked.Decrement(ref _activeConnections);
        }
    }

    /// <summary>Срок действия клиентского сертификата (сервер проверяет сам, не только компонента). null — годен.</summary>
    private static string? ClientCertValidity(X509Certificate2 certificate)
    {
        var now = DateTime.Now;
        if (now < certificate.NotBefore)
            return "клиентский сертификат ещё не действует (с " + certificate.NotBefore.ToString("dd.MM.yyyy") + ")";
        if (now > certificate.NotAfter)
            return "срок действия клиентского сертификата истёк " + certificate.NotAfter.ToString("dd.MM.yyyy");
        return null;
    }

    private void ReleaseAddress(string address)
    {
        // Уменьшаем счётчик адреса, удаляя запись при нуле (иначе словарь рос бы на каждый новый адрес)
        while (_perAddress.TryGetValue(address, out var current))
        {
            if (current <= 1)
            {
                if (((ICollection<KeyValuePair<string, int>>)_perAddress).Remove(new KeyValuePair<string, int>(address, current)))
                    break;
            }
            else if (_perAddress.TryUpdate(address, current - 1, current))
            {
                break;
            }
        }
    }
}
