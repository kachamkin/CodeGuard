using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace CodeGuard;

public enum PromptResult
{
    Ok,
    Cancelled,
    /// <summary>Диалог показать нельзя (нет интерактивного рабочего стола — например, на сервере 1С).</summary>
    Unavailable,
}

/// <summary>
/// Собственный модальный диалог ввода пароля в стиле Windows 11 (Fluent), нарисованный средствами Win32
/// прямо в компоненте:
///   — визуальные стили ComCtl32 v6 через собственный контекст активации (не зависят от манифеста процесса);
///   — белая область с иконкой, полужирным заголовком и текстом, серый нижний блок с кнопками;
///   — поле пароля в стиле Fluent (скругление, подсказка внутри, акцентная линия при фокусе);
///   — кнопки рисуются вручную: основная — системным акцентным цветом, кольцо фокуса только с клавиатуры;
///   — флажок «Показать пароль», строка ошибки красным, скруглённые углы окна (DWM, Windows 11).
/// Пароль не проходит через код 1С — он живёт только в буфере компоненты и стирается сразу после использования.
/// </summary>
internal static unsafe class PasswordPrompt
{
    private const int MaxPassword = 256;

    // Стили окон и элементов
    private const uint WS_POPUP = 0x80000000;
    private const uint WS_CAPTION = 0x00C00000;
    private const uint WS_SYSMENU = 0x00080000;
    private const uint WS_CLIPCHILDREN = 0x02000000;
    private const uint WS_VISIBLE = 0x10000000;
    private const uint WS_CHILD = 0x40000000;
    private const uint WS_TABSTOP = 0x00010000;
    private const uint WS_EX_DLGMODALFRAME = 0x00000001;
    private const uint ES_PASSWORD = 0x00000020;
    private const uint ES_AUTOHSCROLL = 0x00000080;
    private const uint BS_AUTOCHECKBOX = 0x00000003;
    private const uint BS_OWNERDRAW = 0x0000000B;

    // Сообщения
    private const uint WM_DESTROY = 0x0002;
    private const uint WM_PAINT = 0x000F;
    private const uint WM_CLOSE = 0x0010;
    private const uint WM_ERASEBKGND = 0x0014;
    private const uint WM_SETFONT = 0x0030;
    private const uint WM_DRAWITEM = 0x002B;
    private const uint WM_COMMAND = 0x0111;
    private const uint WM_CTLCOLOREDIT = 0x0133;
    private const uint WM_CTLCOLORSTATIC = 0x0138;
    private const uint WM_PRINTCLIENT = 0x0318;
    private const uint EM_SETPASSWORDCHAR = 0x00CC;
    private const uint EM_SETCUEBANNER = 0x1501;
    private const uint BM_GETCHECK = 0x00F0;
    private const int EN_SETFOCUS = 0x0100;
    private const int EN_KILLFOCUS = 0x0200;
    private const uint ODS_SELECTED = 0x0001;
    private const uint ODS_FOCUS = 0x0010;
    private const uint ODS_NOFOCUSRECT = 0x0200;

    // Идентификаторы элементов
    private const int IDOK = 1;
    private const int IDCANCEL = 2;
    private const int IDSHOW = 3;
    private const int IDEDIT = 4;

    // Прочее
    private const int GWLP_USERDATA = -21;
    private const int SW_SHOW = 5;
    private const char MaskChar = '●'; // ● — маска пароля ComCtl32 v6
    private const uint DT_CENTER = 0x0001;
    private const uint DT_VCENTER = 0x0004;
    private const uint DT_WORDBREAK = 0x0010;
    private const uint DT_SINGLELINE = 0x0020;
    private const uint DT_CALCRECT = 0x0400;
    private const uint DT_NOPREFIX = 0x0800;
    private const int TRANSPARENT = 1;
    private const uint DI_NORMAL = 0x0003;
    private const int WHITE_BRUSH = 0;
    private const int NULL_BRUSH = 5;
    private const int DEFAULT_GUI_FONT = 17;
    private const int PS_SOLID = 0;
    private const int LOGPIXELSY = 90;
    private const uint SPI_GETICONTITLELOGFONT = 0x001F;
    private const uint SPI_GETWORKAREA = 0x0030;
    private const int UOI_FLAGS = 1;
    private const int WSF_VISIBLE = 0x0001;
    private const int IDC_ARROW = 32512;
    private const uint LR_DEFAULTCOLOR = 0x0000;
    private const uint ICON_RESOURCE_VERSION = 0x00030000;
    private const uint ICC_STANDARD_CLASSES = 0x00004000;
    private const uint DWMWA_WINDOW_CORNER_PREFERENCE = 33;
    private const int DWMWCP_ROUND = 2;
    private const uint RRF_RT_REG_BINARY = 0x00000008;

    // Палитра светлой темы Windows 11 (COLORREF = 0x00BBGGRR)
    private const uint White = 0x00FFFFFF;
    private const uint FooterFill = 0x00F3F3F3;
    private const uint Separator = 0x00E5E5E5;
    private const uint TextPrimary = 0x001B1B1B;
    private const uint TextSecondary = 0x00606060;
    private const uint ErrorText = 0x001C2BC4;       // #C42B1C
    private const uint Stroke = 0x00D1D1D1;
    private const uint StrokeStrong = 0x008A8A8A;
    private const uint ButtonFill = 0x00FBFBFB;
    private const uint ButtonPressedFill = 0x00F5F5F5;
    private const uint ButtonPressedText = 0x005D5D5D;
    private const uint FocusRing = 0x00000000;
    private const uint DefaultAccent = 0x00B85F00;   // #005FB8 — акцент Windows 11 по умолчанию

    private const string ClassName = "CodeGuardPasswordDialog";

    private const string CommonControlsManifest =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>" +
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">" +
        "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" " +
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>" +
        "</dependentAssembly></dependency></assembly>";

    private static bool s_classRegistered;
    private static bool s_activationContextTried;
    private static IntPtr s_activationContext;

    /// <summary>Что рисуется в окне. Диалог модальный, поэтому на поток приходится не больше одного.</summary>
    [ThreadStatic]
    private static Visual? t_visual;

    private sealed class Visual
    {
        public IntPtr BodyFont, HeadingFont, Icon, Edit;
        public int IconSize, IconX, IconY, FooterTop, Radius;
        public string Heading = string.Empty, Body = string.Empty, Detail = string.Empty, Error = string.Empty;
        public RECT HeadingRect, BodyRect, DetailRect, ErrorRect, BoxRect;
        public uint Accent, AccentPressed;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DialogState
    {
        public IntPtr Edit;
        public int Result;         // 0 — нет, 1 — OK, 2 — отмена
        public int PasswordLength;
        public fixed char Password[MaxPassword + 1];
    }

    /// <summary>
    /// Показывает диалог. heading — заголовок, body — основной текст, detail — вторичная подпись (файл ключа),
    /// error — строка ошибки (красным). Возвращает Ok (пароль в password, вызывающий обязан обнулить),
    /// Cancelled или Unavailable (нет интерактивного рабочего стола).
    /// </summary>
    public static PromptResult Show(string caption, string heading, string body, string? detail, string? error, out char[] password)
    {
        password = Array.Empty<char>();

        if (!IsInteractive())
            return PromptResult.Unavailable;

        var activated = ActivateVisualStyles(out var cookie);
        try
        {
            var instance = GetModuleHandleW(null);
            if (!EnsureClassRegistered(instance))
                return PromptResult.Unavailable;

            CreateFonts(out var bodyFont, out var headingFont);
            var accent = AccentColor();
            var visual = new Visual
            {
                BodyFont = bodyFont,
                HeadingFont = headingFont,
                Heading = heading,
                Body = body,
                Detail = detail ?? string.Empty,
                Error = error ?? string.Empty,
                Accent = accent,
                AccentPressed = Lighten(accent, 0.2),
            };

            try
            {
                return ShowCore(caption, visual, instance, out password);
            }
            finally
            {
                if (visual.Icon != IntPtr.Zero)
                    DestroyIcon(visual.Icon);
                DeleteObject(headingFont);
                DeleteObject(bodyFont);
            }
        }
        finally
        {
            if (activated)
                DeactivateActCtx(0, cookie);
        }
    }

    private static PromptResult ShowCore(string caption, Visual v, IntPtr instance, out char[] password)
    {
        password = Array.Empty<char>();

        Metrics(v.BodyFont, out var avg, out var lineHeight);
        var dpi = SystemDpi();
        int S(double px) => (int)Math.Round(px * dpi / 96.0);

        // Раскладка по сетке Windows 11: поля 24, иконка 32, поле ввода и кнопки высотой 32
        var pad = S(24);
        v.IconSize = S(32);
        v.Radius = S(4);
        var textX = pad + v.IconSize + S(16);
        var textWidth = Math.Max(avg * 48, S(340));

        var y = pad;
        var headingHeight = MeasureText(v.HeadingFont, v.Heading, textWidth);
        v.HeadingRect = Rect(textX, y, textWidth, headingHeight);
        v.IconX = pad;
        v.IconY = pad;
        y += headingHeight + S(8);

        var bodyHeight = MeasureText(v.BodyFont, v.Body, textWidth);
        v.BodyRect = Rect(textX, y, textWidth, bodyHeight);
        y += bodyHeight;

        if (v.Detail.Length > 0)
        {
            y += S(4);
            var detailHeight = MeasureText(v.BodyFont, v.Detail, textWidth);
            v.DetailRect = Rect(textX, y, textWidth, detailHeight);
            y += detailHeight;
        }

        y += S(16);
        var boxHeight = S(32);
        v.BoxRect = Rect(textX, y, textWidth, boxHeight);
        var editHeight = lineHeight + S(2);
        var editY = y + (boxHeight - editHeight) / 2;
        y += boxHeight + S(8);

        var checkText = "Показать пароль";
        var checkHeight = Math.Max(lineHeight + S(4), S(20));
        var checkWidth = MeasureWidth(v.BodyFont, checkText) + S(28);
        var checkY = y;
        y += checkHeight;

        if (v.Error.Length > 0)
        {
            y += S(8);
            var errorHeight = MeasureText(v.BodyFont, v.Error, textWidth);
            v.ErrorRect = Rect(textX, y, textWidth, errorHeight);
            y += errorHeight;
        }

        y += pad;
        v.FooterTop = y;

        var footerPad = S(20);
        var buttonHeight = S(32);
        var buttonWidth = Math.Max(avg * 12, S(100));
        var clientWidth = textX + textWidth + pad;
        var clientHeight = y + footerPad * 2 + buttonHeight;
        var buttonsY = y + footerPad;
        var cancelX = clientWidth - pad - buttonWidth;
        var okX = cancelX - S(8) - buttonWidth;

        v.Icon = LoadEmbeddedIcon(v.IconSize, v.IconSize);

        var style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
        var rect = new RECT { left = 0, top = 0, right = clientWidth, bottom = clientHeight };
        AdjustWindowRectEx(&rect, style, 0, WS_EX_DLGMODALFRAME);
        var windowWidth = rect.right - rect.left;
        var windowHeight = rect.bottom - rect.top;

        var owner = OwnerWindow();
        CenterOnOwner(owner, windowWidth, windowHeight, out var x, out var wy);

        IntPtr hwnd;
        fixed (char* pClass = ClassName)
        fixed (char* pCaption = caption)
        {
            hwnd = CreateWindowExW(WS_EX_DLGMODALFRAME, pClass, pCaption, style,
                x, wy, windowWidth, windowHeight, owner, IntPtr.Zero, instance, null);
        }

        if (hwnd == IntPtr.Zero)
            return PromptResult.Unavailable;

        var corner = DWMWCP_ROUND;
        DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &corner, sizeof(int)); // Windows 10: без эффекта

        // Порядок создания задаёт порядок обхода по Tab
        var edit = CreateControl(hwnd, instance, "EDIT", null,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
            textX + S(10), editY, textWidth - S(20), editHeight, IDEDIT, v.BodyFont);
        fixed (char* cue = "Пароль")
            SendMessageW(edit, EM_SETCUEBANNER, (IntPtr)1, (IntPtr)cue);
        CreateControl(hwnd, instance, "BUTTON", checkText,
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
            textX, checkY, checkWidth, checkHeight, IDSHOW, v.BodyFont);
        CreateControl(hwnd, instance, "BUTTON", "ОК",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
            okX, buttonsY, buttonWidth, buttonHeight, IDOK, v.BodyFont);
        CreateControl(hwnd, instance, "BUTTON", "Отмена",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
            cancelX, buttonsY, buttonWidth, buttonHeight, IDCANCEL, v.BodyFont);

        v.Edit = edit;
        t_visual = v;

        var state = default(DialogState);
        state.Edit = edit;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (IntPtr)(&state));

        try
        {
            if (owner != IntPtr.Zero)
                EnableWindow(owner, 0);

            ShowWindow(hwnd, SW_SHOW);
            SetForegroundWindow(hwnd);
            SetFocus(edit);

            RunMessageLoop(hwnd);

            if (owner != IntPtr.Zero)
            {
                EnableWindow(owner, 1);
                SetForegroundWindow(owner);
            }

            if (state.Result == 1)
            {
                var length = Math.Clamp(state.PasswordLength, 0, MaxPassword);
                password = new char[length];
                for (var i = 0; i < length; i++)
                    password[i] = state.Password[i];
                return PromptResult.Ok;
            }

            return PromptResult.Cancelled;
        }
        finally
        {
            t_visual = null;
            for (var i = 0; i <= MaxPassword; i++)
                state.Password[i] = '\0';
        }
    }

    private static void RunMessageLoop(IntPtr hwnd)
    {
        MSG msg;
        while (GetMessageW(&msg, IntPtr.Zero, 0, 0) > 0)
        {
            if (IsDialogMessageW(hwnd, &msg) == 0)
            {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }

    // ---------------------------------------------------------------- окно

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static IntPtr WndProc(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam)
    {
        switch (msg)
        {
            case WM_COMMAND:
            {
                var id = (int)(wParam.ToInt64() & 0xFFFF);
                var code = (int)((wParam.ToInt64() >> 16) & 0xFFFF);
                var state = (DialogState*)GetWindowLongPtrW(hwnd, GWLP_USERDATA);

                if (id == IDOK || id == IDCANCEL)
                {
                    if (state != null)
                    {
                        if (id == IDOK)
                            state->PasswordLength = GetWindowTextW(state->Edit, state->Password, MaxPassword + 1);
                        state->Result = id == IDOK ? 1 : 2;
                    }

                    DestroyWindow(hwnd);
                    return IntPtr.Zero;
                }

                if (id == IDSHOW && state != null)
                {
                    var shown = SendMessageW(GetDlgItem(hwnd, IDSHOW), BM_GETCHECK, IntPtr.Zero, IntPtr.Zero) != IntPtr.Zero;
                    SendMessageW(state->Edit, EM_SETPASSWORDCHAR, (IntPtr)(shown ? 0 : MaskChar), IntPtr.Zero);
                    InvalidateRect(state->Edit, null, 1);
                    SetFocus(state->Edit);
                    return IntPtr.Zero;
                }

                if (id == IDEDIT && (code == EN_SETFOCUS || code == EN_KILLFOCUS))
                {
                    // Перерисовать рамку поля: акцентная линия появляется только при фокусе
                    var visual = t_visual;
                    if (visual != null)
                    {
                        var box = visual.BoxRect;
                        InvalidateRect(hwnd, &box, 1);
                    }

                    return IntPtr.Zero;
                }

                break;
            }

            case WM_ERASEBKGND:
                Paint(hwnd, wParam);
                return (IntPtr)1;

            case WM_PRINTCLIENT: // фон для тематических элементов (DrawThemeParentBackground)
                Paint(hwnd, wParam);
                return IntPtr.Zero;

            case WM_PAINT:
            {
                PAINTSTRUCT ps;
                var hdc = BeginPaint(hwnd, &ps);
                Paint(hwnd, hdc);
                EndPaint(hwnd, &ps);
                return IntPtr.Zero;
            }

            case WM_CTLCOLORSTATIC:
            case WM_CTLCOLOREDIT:
                SetTextColor(wParam, TextPrimary);
                SetBkColor(wParam, White);
                return GetStockObject(WHITE_BRUSH);

            case WM_DRAWITEM:
                DrawButton((DRAWITEMSTRUCT*)lParam);
                return (IntPtr)1;

            case WM_CLOSE:
            {
                var state = (DialogState*)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
                if (state != null)
                    state->Result = 2;
                DestroyWindow(hwnd);
                return IntPtr.Zero;
            }

            case WM_DESTROY:
                PostQuitMessage(0);
                return IntPtr.Zero;
        }

        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    // ------------------------------------------------------------ отрисовка

    private static void Paint(IntPtr hwnd, IntPtr hdc)
    {
        RECT client;
        GetClientRect(hwnd, &client);

        var v = t_visual;
        if (v == null)
        {
            FillColor(hdc, client, White);
            return;
        }

        FillColor(hdc, new RECT { left = 0, top = 0, right = client.right, bottom = v.FooterTop }, White);
        FillColor(hdc, new RECT { left = 0, top = v.FooterTop, right = client.right, bottom = client.bottom }, FooterFill);
        FillColor(hdc, new RECT { left = 0, top = v.FooterTop, right = client.right, bottom = v.FooterTop + 1 }, Separator);

        if (v.Icon != IntPtr.Zero)
            DrawIconEx(hdc, v.IconX, v.IconY, v.Icon, v.IconSize, v.IconSize, 0, IntPtr.Zero, DI_NORMAL);

        SetBkMode(hdc, TRANSPARENT);
        DrawTextIn(hdc, v.HeadingFont, v.Heading, v.HeadingRect, TextPrimary);
        DrawTextIn(hdc, v.BodyFont, v.Body, v.BodyRect, TextPrimary);
        if (v.Detail.Length > 0)
            DrawTextIn(hdc, v.BodyFont, v.Detail, v.DetailRect, TextSecondary);
        if (v.Error.Length > 0)
            DrawTextIn(hdc, v.BodyFont, v.Error, v.ErrorRect, ErrorText);

        // Поле ввода в стиле Fluent: скруглённая рамка, линия снизу (акцентная и толще при фокусе)
        var focused = v.Edit != IntPtr.Zero && GetFocus() == v.Edit;
        RoundedRect(hdc, v.BoxRect, v.Radius, White, true, Stroke, 1);
        var thickness = focused ? Math.Max(2, v.Radius / 2) : 1;
        FillColor(hdc, new RECT
        {
            left = v.BoxRect.left + v.Radius,
            right = v.BoxRect.right - v.Radius,
            top = v.BoxRect.bottom - thickness,
            bottom = v.BoxRect.bottom,
        }, focused ? v.Accent : StrokeStrong);
    }

    private static void DrawButton(DRAWITEMSTRUCT* item)
    {
        var v = t_visual;
        if (v == null)
            return;

        var hdc = item->hDC;
        var rc = item->rcItem;
        var primary = item->CtlID == IDOK;
        var pressed = (item->itemState & ODS_SELECTED) != 0;
        var focused = (item->itemState & ODS_FOCUS) != 0 && (item->itemState & ODS_NOFOCUSRECT) == 0;

        FillColor(hdc, rc, FooterFill);

        // Тело кнопки с отступом под кольцо фокуса
        var inset = Math.Max(2, v.Radius / 2);
        var body = new RECT { left = rc.left + inset, top = rc.top + inset, right = rc.right - inset, bottom = rc.bottom - inset };
        var fill = primary ? (pressed ? v.AccentPressed : v.Accent) : (pressed ? ButtonPressedFill : ButtonFill);
        RoundedRect(hdc, body, v.Radius, fill, true, primary ? fill : Stroke, 1);

        if (focused)
        {
            var ring = new RECT { left = rc.left + 1, top = rc.top + 1, right = rc.right - 1, bottom = rc.bottom - 1 };
            RoundedRect(hdc, ring, v.Radius + inset - 1, 0, false, FocusRing, 2);
        }

        var text = stackalloc char[64];
        var length = GetWindowTextW(item->hwndItem, text, 64);
        SetBkMode(hdc, TRANSPARENT);
        var previous = SelectObject(hdc, v.BodyFont);
        SetTextColor(hdc, primary ? White : pressed ? ButtonPressedText : TextPrimary);
        DrawTextW(hdc, text, length, &body, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
        SelectObject(hdc, previous);
    }

    private static void DrawTextIn(IntPtr hdc, IntPtr font, string text, RECT rect, uint color)
    {
        var previous = SelectObject(hdc, font);
        SetTextColor(hdc, color);
        fixed (char* pText = text)
            DrawTextW(hdc, pText, text.Length, &rect, DT_WORDBREAK | DT_NOPREFIX);
        SelectObject(hdc, previous);
    }

    private static void FillColor(IntPtr hdc, RECT rect, uint color)
    {
        var brush = CreateSolidBrush(color);
        FillRect(hdc, &rect, brush);
        DeleteObject(brush);
    }

    private static void RoundedRect(IntPtr hdc, RECT rect, int radius, uint fill, bool filled, uint border, int borderWidth)
    {
        var brush = filled ? CreateSolidBrush(fill) : GetStockObject(NULL_BRUSH);
        var pen = CreatePen(PS_SOLID, borderWidth, border);
        var oldBrush = SelectObject(hdc, brush);
        var oldPen = SelectObject(hdc, pen);
        RoundRect(hdc, rect.left, rect.top, rect.right, rect.bottom, radius * 2, radius * 2);
        SelectObject(hdc, oldBrush);
        SelectObject(hdc, oldPen);
        DeleteObject(pen);
        if (filled)
            DeleteObject(brush);
    }

    // ------------------------------------------------------------- ресурсы

    /// <summary>
    /// Контекст активации с ComCtl32 v6: флажок и поле ввода получают современную отрисовку даже в процессе
    /// без соответствующего манифеста. Манифест пишется во временный файл, а после создания контекста удаляется.
    /// </summary>
    private static bool ActivateVisualStyles(out IntPtr cookie)
    {
        cookie = IntPtr.Zero;
        if (!s_activationContextTried)
        {
            s_activationContextTried = true;
            var path = Path.Combine(Path.GetTempPath(), "CodeGuard-" + Path.GetRandomFileName() + ".manifest");
            try
            {
                File.WriteAllText(path, CommonControlsManifest);
                fixed (char* source = path)
                {
                    var context = new ACTCTXW { cbSize = (uint)sizeof(ACTCTXW), lpSource = source };
                    var handle = CreateActCtxW(&context);
                    if (handle != new IntPtr(-1))
                        s_activationContext = handle;
                }
            }
            catch
            {
                // без визуальных стилей диалог всё равно работает
            }
            finally
            {
                try { File.Delete(path); } catch { /* временный файл */ }
            }
        }

        if (s_activationContext == IntPtr.Zero)
            return false;

        IntPtr activated;
        if (ActivateActCtx(s_activationContext, &activated) == 0)
            return false;

        cookie = activated;
        var controls = new INITCOMMONCONTROLSEX { dwSize = (uint)sizeof(INITCOMMONCONTROLSEX), dwICC = ICC_STANDARD_CLASSES };
        InitCommonControlsEx(&controls);
        return true;
    }

    /// <summary>Акцентный цвет пользователя (AccentDark1 — им Windows 11 заливает основные кнопки в светлой теме).</summary>
    private static uint AccentColor()
    {
        var palette = stackalloc byte[32];
        uint size = 32;
        var currentUser = new IntPtr(unchecked((int)0x80000001));
        fixed (char* key = @"Software\Microsoft\Windows\CurrentVersion\Explorer\Accent")
        fixed (char* value = "AccentPalette")
        {
            if (RegGetValueW(currentUser, key, value, RRF_RT_REG_BINARY, null, palette, &size) == 0 && size >= 20)
                return (uint)(palette[16] | palette[17] << 8 | palette[18] << 16);
        }

        return DefaultAccent;
    }

    private static uint Lighten(uint color, double amount)
    {
        uint Channel(int shift)
        {
            var c = (int)((color >> shift) & 0xFF);
            return (uint)(c + (255 - c) * amount) << shift;
        }

        return Channel(0) | Channel(8) | Channel(16);
    }

    private static bool EnsureClassRegistered(IntPtr instance)
    {
        if (s_classRegistered)
            return true;

        fixed (char* pClass = ClassName)
        {
            var wc = new WNDCLASSEXW
            {
                cbSize = (uint)sizeof(WNDCLASSEXW),
                lpfnWndProc = (IntPtr)(delegate* unmanaged[Stdcall]<IntPtr, uint, IntPtr, IntPtr, IntPtr>)&WndProc,
                hInstance = instance,
                hCursor = LoadCursorW(IntPtr.Zero, IDC_ARROW),
                hbrBackground = GetStockObject(WHITE_BRUSH),
                hIcon = LoadEmbeddedIcon(32, 32),
                hIconSm = LoadEmbeddedIcon(16, 16),
                lpszClassName = pClass,
            };

            // 0 при ошибке; повторная регистрация того же класса допустима (ERROR_CLASS_ALREADY_EXISTS)
            s_classRegistered = RegisterClassExW(&wc) != 0 || Marshal.GetLastPInvokeError() == 1410;
        }

        return s_classRegistered;
    }

    private static IntPtr CreateControl(IntPtr parent, IntPtr instance, string className, string? text, uint style,
        int x, int y, int w, int h, IntPtr id, IntPtr font)
    {
        IntPtr control;
        fixed (char* pClass = className)
        fixed (char* pText = text)
        {
            control = CreateWindowExW(0, pClass, pText, style, x, y, w, h, parent, id, instance, null);
        }

        if (control != IntPtr.Zero && font != IntPtr.Zero)
            SendMessageW(control, WM_SETFONT, font, (IntPtr)1);

        return control;
    }

    /// <summary>Загружает встроенную иконку CodeGuard.ico нужного размера (образ выбирается из ICONDIR).</summary>
    private static IntPtr LoadEmbeddedIcon(int cx, int cy)
    {
        var bytes = ReadIconResource();
        if (bytes == null || bytes.Length < 6)
            return IntPtr.Zero;

        int count = BitConverter.ToUInt16(bytes, 4);
        int chosenOffset = -1, chosenSize = 0, chosenScore = int.MaxValue;
        for (var i = 0; i < count; i++)
        {
            var e = 6 + i * 16;
            if (e + 16 > bytes.Length)
                break;

            var dim = bytes[e] == 0 ? 256 : bytes[e];
            var sizeInRes = BitConverter.ToInt32(bytes, e + 8);
            var offset = BitConverter.ToInt32(bytes, e + 12);
            if (offset < 0 || sizeInRes <= 0 || (long)offset + sizeInRes > bytes.Length)
                continue;

            // Ближе к желаемому размеру, образ не меньше желаемого предпочтительнее
            var score = dim >= cx ? dim - cx : cx - dim + 1000;
            if (score < chosenScore)
            {
                chosenScore = score;
                chosenOffset = offset;
                chosenSize = sizeInRes;
            }
        }

        if (chosenOffset < 0)
            return IntPtr.Zero;

        fixed (byte* p = bytes)
            return CreateIconFromResourceEx(p + chosenOffset, (uint)chosenSize, 1, ICON_RESOURCE_VERSION, cx, cy, LR_DEFAULTCOLOR);
    }

    private static byte[]? ReadIconResource()
    {
        try
        {
            using var stream = typeof(PasswordPrompt).Assembly.GetManifestResourceStream("CodeGuard.ico");
            if (stream == null)
                return null;

            var bytes = new byte[stream.Length];
            stream.ReadExactly(bytes);
            return bytes;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>Шрифт текста (системный, Segoe UI) и заголовка (в 5/3 крупнее, полужирный).</summary>
    private static void CreateFonts(out IntPtr body, out IntPtr heading)
    {
        LOGFONTW logfont;
        if (SystemParametersInfoW(SPI_GETICONTITLELOGFONT, (uint)sizeof(LOGFONTW), &logfont, 0) != 0)
        {
            body = CreateFontIndirectW(&logfont);
            var headingFont = logfont;
            headingFont.lfHeight = logfont.lfHeight * 5 / 3;
            headingFont.lfWeight = 600;
            heading = CreateFontIndirectW(&headingFont);
            if (body != IntPtr.Zero && heading != IntPtr.Zero)
                return;
        }

        body = GetStockObject(DEFAULT_GUI_FONT);
        heading = body;
    }

    private static int SystemDpi()
    {
        var dc = GetDC(IntPtr.Zero);
        var dpi = GetDeviceCaps(dc, LOGPIXELSY);
        ReleaseDC(IntPtr.Zero, dc);
        return dpi > 0 ? dpi : 96;
    }

    private static void Metrics(IntPtr font, out int avgCharWidth, out int lineHeight)
    {
        var dc = GetDC(IntPtr.Zero);
        var previous = SelectObject(dc, font);
        TEXTMETRICW tm;
        GetTextMetricsW(dc, &tm);
        avgCharWidth = tm.tmAveCharWidth;
        lineHeight = tm.tmHeight;
        SelectObject(dc, previous);
        ReleaseDC(IntPtr.Zero, dc);
    }

    private static int MeasureText(IntPtr font, string text, int width)
    {
        var rect = new RECT { left = 0, top = 0, right = width, bottom = 0 };
        CalcRect(font, text, &rect, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
        return rect.bottom - rect.top;
    }

    private static int MeasureWidth(IntPtr font, string text)
    {
        var rect = new RECT();
        CalcRect(font, text, &rect, DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX);
        return rect.right - rect.left;
    }

    private static void CalcRect(IntPtr font, string text, RECT* rect, uint format)
    {
        var dc = GetDC(IntPtr.Zero);
        var previous = SelectObject(dc, font);
        fixed (char* pText = text)
            DrawTextW(dc, pText, text.Length, rect, format);
        SelectObject(dc, previous);
        ReleaseDC(IntPtr.Zero, dc);
    }

    private static RECT Rect(int x, int y, int width, int height) =>
        new() { left = x, top = y, right = x + width, bottom = y + height };

    private static void CenterOnOwner(IntPtr owner, int width, int height, out int x, out int y)
    {
        RECT area;
        if ((owner != IntPtr.Zero && GetWindowRect(owner, &area) != 0) ||
            SystemParametersInfoW(SPI_GETWORKAREA, 0, &area, 0) != 0)
        {
            x = area.left + (area.right - area.left - width) / 2;
            y = area.top + (area.bottom - area.top - height) / 2;
        }
        else
        {
            x = 100;
            y = 100;
        }
    }

    /// <summary>Активное окно потока, иначе первое видимое окно верхнего уровня — чтобы диалог был модальным над 1С.</summary>
    private static IntPtr OwnerWindow()
    {
        var active = GetActiveWindow();
        if (active != IntPtr.Zero)
            return active;

        IntPtr found = IntPtr.Zero;
        EnumThreadWindows(GetCurrentThreadId(), &FindVisibleWindow, (IntPtr)(&found));
        return found;
    }

    [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvStdcall) })]
    private static int FindVisibleWindow(IntPtr hwnd, IntPtr state)
    {
        if (IsWindowVisible(hwnd) == 0)
            return 1;

        *(IntPtr*)state = hwnd;
        return 0;
    }

    /// <summary>Есть ли интерактивный рабочий стол (на сервере 1С/в службе — нет, окно показывать некому).</summary>
    private static bool IsInteractive()
    {
        var station = GetProcessWindowStation();
        if (station == IntPtr.Zero)
            return false;

        USEROBJECTFLAGS flags;
        uint needed;
        if (GetUserObjectInformationW(station, UOI_FLAGS, &flags, (uint)sizeof(USEROBJECTFLAGS), &needed) == 0)
            return false;

        return (flags.dwFlags & WSF_VISIBLE) != 0;
    }

    // ------------------------------------------------------------- P/Invoke

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT { public int left, top, right, bottom; }

    [StructLayout(LayoutKind.Sequential)]
    private struct MSG
    {
        public IntPtr hwnd;
        public uint message;
        public IntPtr wParam;
        public IntPtr lParam;
        public uint time;
        public int ptX;
        public int ptY;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PAINTSTRUCT
    {
        public IntPtr hdc;
        public int fErase;
        public RECT rcPaint;
        public int fRestore;
        public int fIncUpdate;
        public fixed byte rgbReserved[32];
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DRAWITEMSTRUCT
    {
        public uint CtlType;
        public uint CtlID;
        public uint itemID;
        public uint itemAction;
        public uint itemState;
        public IntPtr hwndItem;
        public IntPtr hDC;
        public RECT rcItem;
        public IntPtr itemData;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct USEROBJECTFLAGS
    {
        public int fInherit;
        public int fReserved;
        public int dwFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ACTCTXW
    {
        public uint cbSize;
        public uint dwFlags;
        public char* lpSource;
        public ushort wProcessorArchitecture;
        public ushort wLangId;
        public char* lpAssemblyDirectory;
        public char* lpResourceName;
        public char* lpApplicationName;
        public IntPtr hModule;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct INITCOMMONCONTROLSEX
    {
        public uint dwSize;
        public uint dwICC;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WNDCLASSEXW
    {
        public uint cbSize;
        public uint style;
        public IntPtr lpfnWndProc;
        public int cbClsExtra;
        public int cbWndExtra;
        public IntPtr hInstance;
        public IntPtr hIcon;
        public IntPtr hCursor;
        public IntPtr hbrBackground;
        public char* lpszMenuName;
        public char* lpszClassName;
        public IntPtr hIconSm;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct LOGFONTW
    {
        public int lfHeight, lfWidth, lfEscapement, lfOrientation, lfWeight;
        public byte lfItalic, lfUnderline, lfStrikeOut, lfCharSet, lfOutPrecision, lfClipPrecision, lfQuality, lfPitchAndFamily;
        public fixed char lfFaceName[32];
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct TEXTMETRICW
    {
        public int tmHeight, tmAscent, tmDescent, tmInternalLeading, tmExternalLeading, tmAveCharWidth,
            tmMaxCharWidth, tmWeight, tmOverhang, tmDigitizedAspectX, tmDigitizedAspectY;
        public char tmFirstChar, tmLastChar, tmDefaultChar, tmBreakChar;
        public byte tmItalic, tmUnderlined, tmStruckOut, tmPitchAndFamily, tmCharSet;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "GetModuleHandleW")]
    private static extern IntPtr GetModuleHandleW(char* name);

    [DllImport("kernel32.dll", EntryPoint = "GetCurrentThreadId")]
    private static extern uint GetCurrentThreadId();

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "CreateActCtxW")]
    private static extern IntPtr CreateActCtxW(ACTCTXW* context);

    [DllImport("kernel32.dll", EntryPoint = "ActivateActCtx")]
    private static extern int ActivateActCtx(IntPtr context, IntPtr* cookie);

    [DllImport("kernel32.dll", EntryPoint = "DeactivateActCtx")]
    private static extern int DeactivateActCtx(uint flags, IntPtr cookie);

    [DllImport("comctl32.dll", EntryPoint = "InitCommonControlsEx")]
    private static extern int InitCommonControlsEx(INITCOMMONCONTROLSEX* controls);

    [DllImport("dwmapi.dll", EntryPoint = "DwmSetWindowAttribute")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, uint attribute, void* value, int size);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "RegGetValueW")]
    private static extern int RegGetValueW(IntPtr key, char* subKey, char* value, uint flags, uint* type, void* data, uint* size);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "RegisterClassExW", SetLastError = true)]
    private static extern ushort RegisterClassExW(WNDCLASSEXW* wc);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "CreateWindowExW", SetLastError = true)]
    private static extern IntPtr CreateWindowExW(uint exStyle, char* className, char* windowName, uint style,
        int x, int y, int width, int height, IntPtr parent, IntPtr menu, IntPtr instance, void* param);

    [DllImport("user32.dll", EntryPoint = "DestroyWindow")]
    private static extern int DestroyWindow(IntPtr hwnd);

    [DllImport("user32.dll", EntryPoint = "DefWindowProcW")]
    private static extern IntPtr DefWindowProcW(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "SendMessageW")]
    private static extern IntPtr SendMessageW(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", EntryPoint = "ShowWindow")]
    private static extern int ShowWindow(IntPtr hwnd, int cmd);

    [DllImport("user32.dll", EntryPoint = "EnableWindow")]
    private static extern int EnableWindow(IntPtr hwnd, int enable);

    [DllImport("user32.dll", EntryPoint = "SetForegroundWindow")]
    private static extern int SetForegroundWindow(IntPtr hwnd);

    [DllImport("user32.dll", EntryPoint = "SetFocus")]
    private static extern IntPtr SetFocus(IntPtr hwnd);

    [DllImport("user32.dll", EntryPoint = "GetFocus")]
    private static extern IntPtr GetFocus();

    [DllImport("user32.dll", EntryPoint = "GetMessageW")]
    private static extern int GetMessageW(MSG* msg, IntPtr hwnd, uint filterMin, uint filterMax);

    [DllImport("user32.dll", EntryPoint = "TranslateMessage")]
    private static extern int TranslateMessage(MSG* msg);

    [DllImport("user32.dll", EntryPoint = "DispatchMessageW")]
    private static extern IntPtr DispatchMessageW(MSG* msg);

    [DllImport("user32.dll", EntryPoint = "IsDialogMessageW")]
    private static extern int IsDialogMessageW(IntPtr hwnd, MSG* msg);

    [DllImport("user32.dll", EntryPoint = "PostQuitMessage")]
    private static extern void PostQuitMessage(int exitCode);

    [DllImport("user32.dll", EntryPoint = "SetWindowLongPtrW")]
    private static extern IntPtr SetWindowLongPtrW(IntPtr hwnd, int index, IntPtr value);

    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW")]
    private static extern IntPtr GetWindowLongPtrW(IntPtr hwnd, int index);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "GetWindowTextW")]
    private static extern int GetWindowTextW(IntPtr hwnd, char* text, int maxCount);

    [DllImport("user32.dll", EntryPoint = "GetDlgItem")]
    private static extern IntPtr GetDlgItem(IntPtr hwnd, int id);

    [DllImport("user32.dll", EntryPoint = "InvalidateRect")]
    private static extern int InvalidateRect(IntPtr hwnd, RECT* rect, int erase);

    [DllImport("user32.dll", EntryPoint = "GetClientRect")]
    private static extern int GetClientRect(IntPtr hwnd, RECT* rect);

    [DllImport("user32.dll", EntryPoint = "BeginPaint")]
    private static extern IntPtr BeginPaint(IntPtr hwnd, PAINTSTRUCT* paint);

    [DllImport("user32.dll", EntryPoint = "EndPaint")]
    private static extern int EndPaint(IntPtr hwnd, PAINTSTRUCT* paint);

    [DllImport("user32.dll", EntryPoint = "FillRect")]
    private static extern int FillRect(IntPtr hdc, RECT* rect, IntPtr brush);

    [DllImport("user32.dll", EntryPoint = "DrawIconEx")]
    private static extern int DrawIconEx(IntPtr hdc, int x, int y, IntPtr icon, int cx, int cy, uint step, IntPtr brush, uint flags);

    [DllImport("user32.dll", EntryPoint = "DestroyIcon")]
    private static extern int DestroyIcon(IntPtr icon);

    [DllImport("user32.dll", EntryPoint = "CreateIconFromResourceEx")]
    private static extern IntPtr CreateIconFromResourceEx(byte* bits, uint size, int icon, uint version, int cx, int cy, uint flags);

    [DllImport("user32.dll", EntryPoint = "GetWindowRect")]
    private static extern int GetWindowRect(IntPtr hwnd, RECT* rect);

    [DllImport("user32.dll", EntryPoint = "AdjustWindowRectEx")]
    private static extern int AdjustWindowRectEx(RECT* rect, uint style, int menu, uint exStyle);

    [DllImport("user32.dll", EntryPoint = "GetActiveWindow")]
    private static extern IntPtr GetActiveWindow();

    [DllImport("user32.dll", EntryPoint = "EnumThreadWindows")]
    private static extern int EnumThreadWindows(uint threadId, delegate* unmanaged[Stdcall]<IntPtr, IntPtr, int> callback, IntPtr param);

    [DllImport("user32.dll", EntryPoint = "IsWindowVisible")]
    private static extern int IsWindowVisible(IntPtr hwnd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "LoadCursorW")]
    private static extern IntPtr LoadCursorW(IntPtr instance, int cursor);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "SystemParametersInfoW")]
    private static extern int SystemParametersInfoW(uint action, uint param, void* pvParam, uint winIni);

    [DllImport("user32.dll", EntryPoint = "GetDC")]
    private static extern IntPtr GetDC(IntPtr hwnd);

    [DllImport("user32.dll", EntryPoint = "ReleaseDC")]
    private static extern int ReleaseDC(IntPtr hwnd, IntPtr dc);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "DrawTextW")]
    private static extern int DrawTextW(IntPtr dc, char* text, int count, RECT* rect, uint format);

    [DllImport("user32.dll", EntryPoint = "GetProcessWindowStation")]
    private static extern IntPtr GetProcessWindowStation();

    [DllImport("user32.dll", EntryPoint = "GetUserObjectInformationW")]
    private static extern int GetUserObjectInformationW(IntPtr obj, int index, void* info, uint length, uint* needed);

    [DllImport("gdi32.dll", CharSet = CharSet.Unicode, EntryPoint = "CreateFontIndirectW")]
    private static extern IntPtr CreateFontIndirectW(LOGFONTW* logfont);

    [DllImport("gdi32.dll", EntryPoint = "GetStockObject")]
    private static extern IntPtr GetStockObject(int obj);

    [DllImport("gdi32.dll", EntryPoint = "SelectObject")]
    private static extern IntPtr SelectObject(IntPtr dc, IntPtr obj);

    [DllImport("gdi32.dll", EntryPoint = "DeleteObject")]
    private static extern int DeleteObject(IntPtr obj);

    [DllImport("gdi32.dll", EntryPoint = "CreateSolidBrush")]
    private static extern IntPtr CreateSolidBrush(uint color);

    [DllImport("gdi32.dll", EntryPoint = "CreatePen")]
    private static extern IntPtr CreatePen(int style, int width, uint color);

    [DllImport("gdi32.dll", EntryPoint = "RoundRect")]
    private static extern int RoundRect(IntPtr dc, int left, int top, int right, int bottom, int width, int height);

    [DllImport("gdi32.dll", EntryPoint = "SetBkMode")]
    private static extern int SetBkMode(IntPtr dc, int mode);

    [DllImport("gdi32.dll", EntryPoint = "SetBkColor")]
    private static extern uint SetBkColor(IntPtr dc, uint color);

    [DllImport("gdi32.dll", EntryPoint = "SetTextColor")]
    private static extern uint SetTextColor(IntPtr dc, uint color);

    [DllImport("gdi32.dll", EntryPoint = "GetDeviceCaps")]
    private static extern int GetDeviceCaps(IntPtr dc, int index);

    [DllImport("gdi32.dll", CharSet = CharSet.Unicode, EntryPoint = "GetTextMetricsW")]
    private static extern int GetTextMetricsW(IntPtr dc, TEXTMETRICW* tm);
}
