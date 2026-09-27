using System.Text;

namespace CodeGuard.Pack;

/// <summary>
/// Скрытый ввод пароля с консоли (без эха): пароль не попадает ни в командную строку, ни в журнал оболочки.
/// Без интерактивной консоли (ввод перенаправлен) — ошибка с подсказкой передать --password.
/// </summary>
internal static class PasswordInput
{
    public static string Read(string prompt, bool confirm)
    {
        if (Console.IsInputRedirected)
            throw new InvalidOperationException("Нет консоли для ввода пароля — укажите --password");

        while (true)
        {
            var first = ReadHidden(prompt);
            if (!confirm)
                return first;

            if (first.Length < 12)
            {
                Console.WriteLine("Пароль короче 12 символов — задайте длиннее.");
                continue;
            }

            if (ReadHidden("Повторите пароль: ") == first)
                return first;

            Console.WriteLine("Пароли не совпали, попробуйте ещё раз.");
        }
    }

    private static string ReadHidden(string prompt)
    {
        Console.Write(prompt);
        var text = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                Console.WriteLine();
                return text.ToString();
            }

            if (key.Key == ConsoleKey.Backspace)
            {
                if (text.Length > 0)
                    text.Length--;
                continue;
            }

            if (!char.IsControl(key.KeyChar))
                text.Append(key.KeyChar);
        }
    }
}
