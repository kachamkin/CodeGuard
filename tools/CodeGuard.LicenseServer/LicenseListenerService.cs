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
                using (var clientCertificate = new X509Certificate2(ssl.RemoteCertificate))
                    keyId = Convert.ToHexString(SHA256.HashData(clientCertificate.PublicKey.ExportSubjectPublicKeyInfo()));

                await ServeAsync(ssl, keyId, remote, stoppingToken);
            }
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException)
        {
        }
        catch (Exception ex)
        {
            logger.LogWarning("Ошибка обработки клиента {Remote}: {Error}", remote, ex.Message);
        }
    }
}
