using System.Text;

namespace CodeGuard;

internal static partial class LicenseClient
{
    private static LeaseResponse ParseLease(string[] parts) => parts[0] switch
    {
        "OK" when parts.Length >= 5 => new LeaseResponse(true, parts[1], ParseInt(parts[2]), ParseInt(parts[3]), ParseInt(parts[4]), "OK"),
        "DENY" => new LeaseResponse(false, null, 0, 0, 0, parts.Length > 1 ? parts[1] : "Отказано"),
        "ERR" => new LeaseResponse(false, null, 0, 0, 0, "Ошибка сервера лицензий: " + (parts.Length > 1 ? parts[1] : "?")),
        _ => new LeaseResponse(false, null, 0, 0, 0, "Неожиданный ответ сервера лицензий"),
    };

    private static void WriteLine(Stream stream, string line)
    {
        var bytes = Encoding.UTF8.GetBytes(line + "\n");
        stream.Write(bytes, 0, bytes.Length);
        stream.Flush();
    }

    private static string ReadLine(Stream stream)
    {
        var buffer = new List<byte>(128);
        var one = new byte[1];
        while (stream.Read(one, 0, 1) == 1 && one[0] != (byte)'\n')
        {
            if (one[0] != (byte)'\r')
                buffer.Add(one[0]);
            if (buffer.Count > 4096)
                throw new IOException("Слишком длинный ответ сервера лицензий");
        }

        return Encoding.UTF8.GetString(buffer.ToArray());
    }

    private static int ParseInt(string value) => int.TryParse(value, out var result) ? result : 0;

    private static string Clean(string value) => value.Replace('\t', ' ').Replace('\n', ' ').Replace('\r', ' ');
}
