using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace CodeGuard.Setup;

/// <summary>
/// Доступ к закрытому ключу сервера в TPM (CNG). По умолчанию ключ доступен администраторам и SYSTEM; чтобы
/// служба работала не под LocalSystem, а под своей виртуальной учётной записью, ей нужно выдать доступ к ключу.
/// </summary>
internal static partial class TpmKeyAccess
{
    private const string SecurityDescriptorProperty = "Security Descr";
    private const int DaclSecurityInformation = 0x00000004;
    private const int GenericRead = unchecked((int)0x80000000);

    [LibraryImport("ncrypt.dll")]
    private static partial int NCryptGetProperty(SafeNCryptKeyHandle key, [MarshalAs(UnmanagedType.LPWStr)] string property,
        byte[]? output, int outputSize, out int resultSize, int flags);

    [LibraryImport("ncrypt.dll")]
    private static partial int NCryptSetProperty(SafeNCryptKeyHandle key, [MarshalAs(UnmanagedType.LPWStr)] string property,
        byte[] input, int inputSize, int flags);

    /// <summary>
    /// Добавляет учётной записи account право читать/использовать ключ (не трогая существующие записи —
    /// администраторы и SYSTEM остаются). Идемпотентно: повторный вызов не дублирует запись.
    /// </summary>
    public static void Grant(CngKey key, SecurityIdentifier account)
    {
        using var handle = key.Handle;

        var status = NCryptGetProperty(handle, SecurityDescriptorProperty, null, 0, out var size, DaclSecurityInformation);
        if (status != 0 || size <= 0)
            throw new CryptographicException("Не удалось прочитать дескриптор безопасности ключа TPM (0x" + status.ToString("X8") + ")");

        var buffer = new byte[size];
        status = NCryptGetProperty(handle, SecurityDescriptorProperty, buffer, size, out _, DaclSecurityInformation);
        if (status != 0)
            throw new CryptographicException("Не удалось прочитать DACL ключа TPM (0x" + status.ToString("X8") + ")");

        var descriptor = new RawSecurityDescriptor(buffer, 0);
        var dacl = descriptor.DiscretionaryAcl ?? new RawAcl(GenericAclRevision, 1);

        // Уже есть разрешающая запись для этой учётки — ничего не делаем
        foreach (var ace in dacl.OfType<CommonAce>())
            if (ace.AceType == AceType.AccessAllowed && ace.SecurityIdentifier == account)
                return;

        dacl.InsertAce(dacl.Count, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, GenericRead, account, false, null));
        descriptor.DiscretionaryAcl = dacl;

        var updated = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(updated, 0);

        status = NCryptSetProperty(handle, SecurityDescriptorProperty, updated, updated.Length, DaclSecurityInformation);
        if (status != 0)
            throw new CryptographicException("Не удалось выдать доступ к ключу TPM учётной записи " + account.Value + " (0x" + status.ToString("X8") + ")");
    }

    private static byte GenericAclRevision => 2; // ACL_REVISION
}
