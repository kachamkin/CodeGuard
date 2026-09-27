# Get-Product: запрашивает продукт у сервера лицензий по взаимному TLS (как это делает компонента).
# Клиентский сертификат берётся из PFX; сертификат сервера строго сверяется с server.cer (пиннинг).
# Возвращает содержимое продукта (byte[]) или бросает исключение с ответом сервера.
function Get-Product([int]$port, [string]$serverCerPath, [string]$clientPfx, [string]$clientPassword, [string]$product) {
    $pinned = [System.IO.File]::ReadAllBytes($serverCerPath)
    $client = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($clientPfx, $clientPassword,
        [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet)
    $tcp = New-Object System.Net.Sockets.TcpClient("127.0.0.1", $port)
    try {
        $callback = [System.Net.Security.RemoteCertificateValidationCallback] {
            param($sender, $cert, $chain, $errors)
            return $cert -ne $null -and [System.Linq.Enumerable]::SequenceEqual([byte[]]$cert.GetRawCertData(), [byte[]]$pinned)
        }
        $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, $callback)
        $certs = New-Object System.Security.Cryptography.X509Certificates.X509CertificateCollection
        [void]$certs.Add($client)
        $ssl.AuthenticateAsClient("codeguard", $certs, [System.Security.Authentication.SslProtocols]::Tls12, $false)
        $request = [System.Text.Encoding]::UTF8.GetBytes("GET`t$product`ttls-client`n")
        $ssl.Write($request, 0, $request.Length); $ssl.Flush()
        $line = New-Object System.Collections.Generic.List[byte]
        while (($b = $ssl.ReadByte()) -ge 0 -and $b -ne 10) { $line.Add([byte]$b) }
        $parts = ([System.Text.Encoding]::UTF8.GetString($line.ToArray())) -split "`t"
        if ($parts[0] -ne "OK") { throw "server answered: $($parts -join ' ')" }
        $length = [int]$parts[8]
        $content = New-Object byte[] $length
        $read = 0
        while ($read -lt $length) { $n = $ssl.Read($content, $read, $length - $read); if ($n -le 0) { break }; $read += $n }
        # Освобождаем аренду, как это делает компонента (иначе каждый вызов занимал бы отдельный слот)
        try {
            $release = [System.Text.Encoding]::UTF8.GetBytes("RELEASE`t$($parts[1])`n")
            $ssl.Write($release, 0, $release.Length); $ssl.Flush()
            while (($b = $ssl.ReadByte()) -ge 0 -and $b -ne 10) { }
        } catch { }
        return ,$content
    }
    finally {
        $tcp.Close()
        $client.Reset()
    }
}
