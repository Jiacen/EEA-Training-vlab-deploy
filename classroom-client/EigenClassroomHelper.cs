// EigenClassroomHelper.cs - Native .NET 4 Minimal Hidden Auto-Popup Password Filler for Local VMware Classroom (v3.3)
// Design:
//   - Installed silently inside the single golden VMware image (C:\ProgramData\SiemensClassroomHelper\schhelper.exe)
//   - Shows ONLY a minimal password autofill card (no email, no OTP) when EigenEngineeringAgent launches (or Ctrl+Alt+E)
//   - Fetches the shared classroom Eigen password on demand from AWS (/api/classroom/pwd) using vps_master_token
//   - Zero clipboard, zero plaintext display, zero disk persistence:
//       (1) Strictly locked to EigenEngineeringAgent.exe visible window
//       (2) Strictly verified UI Automation IsPassword == true control
//       (3) Atomic SendInput Unicode injection + instant Enter submit + immediate Array.Clear

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Automation;
using System.Windows.Forms;

namespace SiemensClassroomHelper
{
    internal class ClassroomConfig
    {
        public string server_url { get; set; }
        public string master_token { get; set; }
        public string classroom_token { get; set; }
        public string[] watch_processes { get; set; }
        public int auto_hide_seconds { get; set; }

        public string EffectiveToken()
        {
            if (!string.IsNullOrWhiteSpace(master_token)) return master_token.Trim();
            if (!string.IsNullOrWhiteSpace(classroom_token)) return classroom_token.Trim();
            return "";
        }
    }

    internal static class NativeMethods
    {
        public const int WM_HOTKEY = 0x0312;
        public const int WM_NCLBUTTONDOWN = 0x00A1;
        public const int HTCAPTION = 0x0002;
        public const int WS_EX_TOOLWINDOW = 0x00000080;
        public const uint MOD_ALT = 0x0001;
        public const uint MOD_CONTROL = 0x0002;
        public const int SW_SHOWNOACTIVATE = 4;
        public const int SW_RESTORE = 9;

        public const uint INPUT_KEYBOARD = 1;
        public const uint KEYEVENTF_KEYUP = 0x0002;
        public const uint KEYEVENTF_UNICODE = 0x0004;
        public const ushort VK_BACK = 0x08;
        public const ushort VK_RETURN = 0x0D;
        public const ushort VK_SHIFT = 0x10;
        public const ushort VK_CONTROL = 0x11;
        public const ushort VK_MENU = 0x12;
        public const ushort VK_A = 0x41;

        public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [StructLayout(LayoutKind.Sequential)]
        public struct INPUT
        {
            public uint type;
            public InputUnion u;
        }

        [StructLayout(LayoutKind.Explicit)]
        public struct InputUnion
        {
            [FieldOffset(0)]
            public MOUSEINPUT mi;
            [FieldOffset(0)]
            public KEYBDINPUT ki;
            [FieldOffset(0)]
            public HARDWAREINPUT hi;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct MOUSEINPUT
        {
            public int dx;
            public int dy;
            public uint mouseData;
            public uint dwFlags;
            public uint time;
            public IntPtr dwExtraInfo;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct KEYBDINPUT
        {
            public ushort wVk;
            public ushort wScan;
            public uint dwFlags;
            public uint time;
            public IntPtr dwExtraInfo;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct HARDWAREINPUT
        {
            public uint uMsg;
            public ushort wParamL;
            public ushort wParamH;
        }

        [DllImport("user32.dll")]
        public static extern bool SetProcessDPIAware();

        [DllImport("user32.dll")]
        public static extern bool RegisterHotKey(IntPtr hWnd, int id, uint fsModifiers, uint vk);

        [DllImport("user32.dll")]
        public static extern bool UnregisterHotKey(IntPtr hWnd, int id);

        [DllImport("user32.dll")]
        public static extern bool ReleaseCapture();

        [DllImport("user32.dll")]
        public static extern IntPtr SendMessage(IntPtr hWnd, int msg, int wParam, int lParam);

        [DllImport("user32.dll")]
        public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

        [DllImport("user32.dll")]
        public static extern bool IsIconic(IntPtr hWnd);

        [DllImport("user32.dll")]
        public static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll")]
        public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll")]
        public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll")]
        public static extern bool SetForegroundWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        public static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll", SetLastError = true)]
        public static extern uint SendInput(uint nInputs, INPUT[] pInputs, int cbSize);

        private static INPUT KeyEvent(ushort vk, ushort scan, uint flags)
        {
            INPUT inp = new INPUT();
            inp.type = INPUT_KEYBOARD;
            inp.u.ki.wVk = vk;
            inp.u.ki.wScan = scan;
            inp.u.ki.dwFlags = flags;
            return inp;
        }

        public static void SendClearTypeAndSubmit(char[] passwordChars)
        {
            List<INPUT> inputs = new List<INPUT>(passwordChars.Length * 2 + 12);
            inputs.Add(KeyEvent(VK_SHIFT, 0, KEYEVENTF_KEYUP));
            inputs.Add(KeyEvent(VK_CONTROL, 0, KEYEVENTF_KEYUP));
            inputs.Add(KeyEvent(VK_MENU, 0, KEYEVENTF_KEYUP));

            inputs.Add(KeyEvent(VK_CONTROL, 0, 0));
            inputs.Add(KeyEvent(VK_A, 0, 0));
            inputs.Add(KeyEvent(VK_A, 0, KEYEVENTF_KEYUP));
            inputs.Add(KeyEvent(VK_CONTROL, 0, KEYEVENTF_KEYUP));
            inputs.Add(KeyEvent(VK_BACK, 0, 0));
            inputs.Add(KeyEvent(VK_BACK, 0, KEYEVENTF_KEYUP));

            for (int i = 0; i < passwordChars.Length; i++)
            {
                char ch = passwordChars[i];
                inputs.Add(KeyEvent(0, ch, KEYEVENTF_UNICODE));
                inputs.Add(KeyEvent(0, ch, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP));
            }

            inputs.Add(KeyEvent(VK_RETURN, 0, 0));
            inputs.Add(KeyEvent(VK_RETURN, 0, KEYEVENTF_KEYUP));

            SendInput((uint)inputs.Count, inputs.ToArray(), Marshal.SizeOf(typeof(INPUT)));
        }
    }

    internal static class SimpleLogger
    {
        private static readonly object LockObj = new object();
        private static string _logPath;

        public static void Init(string dir)
        {
            try { _logPath = Path.Combine(dir, "helper.log"); } catch { }
        }

        public static void Info(string msg) { Write("INFO", msg); }
        public static void Warn(string msg) { Write("WARN", msg); }

        private static void Write(string level, string msg)
        {
            if (string.IsNullOrEmpty(_logPath)) return;
            lock (LockObj)
            {
                try
                {
                    if (File.Exists(_logPath) && new FileInfo(_logPath).Length > 200 * 1024)
                    {
                        File.WriteAllText(_logPath, "", Encoding.UTF8);
                    }
                    File.AppendAllText(
                        _logPath,
                        string.Format("{0:yyyy-MM-dd HH:mm:ss} [{1}] {2}{3}", DateTime.Now, level, msg, Environment.NewLine),
                        Encoding.UTF8);
                }
                catch { }
            }
        }
    }

    internal static class EigenPasswordAutofiller
    {
        private static readonly string[] SubmitButtonLabels = new[]
        {
            "log in", "login", "sign in", "continue", "next", "submit",
            "登录", "登陆", "继续", "下一步", "提交"
        };

        public static bool TryFillPasswordIntoEigen(
            string[] allowedProcessNames,
            char[] passwordChars,
            out string statusMsg)
        {
            statusMsg = "";
            if (passwordChars == null || passwordChars.Length == 0)
            {
                statusMsg = "未获取到密码";
                return false;
            }

            HashSet<string> allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (allowedProcessNames != null)
            {
                foreach (string name in allowedProcessNames)
                {
                    if (!string.IsNullOrWhiteSpace(name))
                    {
                        allowed.Add(name.Trim().Replace(".exe", ""));
                    }
                }
            }
            if (allowed.Count == 0) allowed.Add("EigenEngineeringAgent");

            List<IntPtr> eigenWindows = FindVisibleProcessWindows(allowed);
            if (eigenWindows.Count == 0)
            {
                SimpleLogger.Warn("Autofill aborted: no visible EigenEngineeringAgent window found.");
                statusMsg = "未打开 Eigen";
                return false;
            }

            IntPtr matchedTopHwnd = IntPtr.Zero;
            AutomationElement matchedPwElem = null;

            for (int attempt = 0; attempt < 3 && matchedPwElem == null; attempt++)
            {
                if (attempt > 0) Thread.Sleep(300);
                foreach (IntPtr hWnd in eigenWindows)
                {
                    try
                    {
                        AutomationElement root = AutomationElement.FromHandle(hWnd);
                        if (root == null) continue;
                        Condition cond = new AndCondition(
                            new PropertyCondition(AutomationElement.IsPasswordProperty, true),
                            new PropertyCondition(AutomationElement.IsEnabledProperty, true),
                            new PropertyCondition(AutomationElement.IsOffscreenProperty, false)
                        );
                        AutomationElement found = root.FindFirst(TreeScope.Descendants, cond);
                        if (found != null)
                        {
                            matchedTopHwnd = hWnd;
                            matchedPwElem = found;
                            break;
                        }
                    }
                    catch (Exception ex)
                    {
                        SimpleLogger.Warn("UIA scan error: " + ex.Message);
                    }
                }
            }

            if (matchedPwElem == null || matchedTopHwnd == IntPtr.Zero)
            {
                SimpleLogger.Warn("Autofill aborted: no active IsPassword box inside EigenEngineeringAgent.");
                statusMsg = "请先进入密码页";
                return false;
            }

            try
            {
                if (NativeMethods.IsIconic(matchedTopHwnd))
                {
                    NativeMethods.ShowWindow(matchedTopHwnd, NativeMethods.SW_RESTORE);
                    Thread.Sleep(120);
                }

                NativeMethods.SetForegroundWindow(matchedTopHwnd);
                Thread.Sleep(60);
                matchedPwElem.SetFocus();
                Thread.Sleep(90);

                IntPtr fgHwnd = NativeMethods.GetForegroundWindow();
                if (!IsHwndInAllowedProcesses(fgHwnd, allowed))
                {
                    SimpleLogger.Warn("Autofill BLOCKED: foreground window switched away from Eigen.");
                    statusMsg = "窗口切换已拦截";
                    return false;
                }

                AutomationElement focused = AutomationElement.FocusedElement;
                if (focused == null || !focused.Current.IsPassword)
                {
                    SimpleLogger.Warn("Autofill BLOCKED: focused element IsPassword != true.");
                    statusMsg = "焦点非密码框";
                    return false;
                }

                SimpleLogger.Info("Autofill verified. Injecting password without clipboard.");
                NativeMethods.SendClearTypeAndSubmit(passwordChars);

                Thread.Sleep(220);
                try
                {
                    if (!matchedPwElem.Current.IsOffscreen && matchedPwElem.Current.IsEnabled)
                    {
                        TryInvokeSubmitButton(matchedTopHwnd);
                    }
                }
                catch { }

                statusMsg = "已填入 ✓";
                return true;
            }
            catch (Exception ex)
            {
                SimpleLogger.Warn("Autofill failed: " + ex.Message);
                statusMsg = "填入失败";
                return false;
            }
        }

        private static void TryInvokeSubmitButton(IntPtr eigenTopHwnd)
        {
            try
            {
                AutomationElement root = AutomationElement.FromHandle(eigenTopHwnd);
                if (root == null) return;
                Condition btnCond = new AndCondition(
                    new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Button),
                    new PropertyCondition(AutomationElement.IsEnabledProperty, true),
                    new PropertyCondition(AutomationElement.IsOffscreenProperty, false)
                );
                AutomationElementCollection buttons = root.FindAll(TreeScope.Descendants, btnCond);
                if (buttons == null) return;
                foreach (AutomationElement btn in buttons)
                {
                    string name = (btn.Current.Name ?? "").Trim().ToLowerInvariant();
                    if (string.IsNullOrEmpty(name)) continue;
                    foreach (string kw in SubmitButtonLabels)
                    {
                        if (name == kw || name.Contains(kw))
                        {
                            object patObj;
                            if (btn.TryGetCurrentPattern(InvokePattern.Pattern, out patObj))
                            {
                                ((InvokePattern)patObj).Invoke();
                                return;
                            }
                        }
                    }
                }
            }
            catch { }
        }

        private static List<IntPtr> FindVisibleProcessWindows(HashSet<string> allowedProcesses)
        {
            List<IntPtr> result = new List<IntPtr>();
            NativeMethods.EnumWindows((hWnd, lParam) =>
            {
                if (!NativeMethods.IsWindowVisible(hWnd)) return true;
                if (IsHwndInAllowedProcesses(hWnd, allowedProcesses)) result.Add(hWnd);
                return true;
            }, IntPtr.Zero);
            return result;
        }

        private static bool IsHwndInAllowedProcesses(IntPtr hWnd, HashSet<string> allowedProcesses)
        {
            if (hWnd == IntPtr.Zero) return false;
            uint pid;
            NativeMethods.GetWindowThreadProcessId(hWnd, out pid);
            if (pid == 0) return false;
            try
            {
                using (Process p = Process.GetProcessById((int)pid))
                {
                    return allowedProcesses.Contains(p.ProcessName ?? "");
                }
            }
            catch { return false; }
        }
    }

    internal sealed class MinimalPwdCardForm : Form
    {
        private static readonly Color BgCard = Color.FromArgb(14, 24, 38);
        private static readonly Color BgRow = Color.FromArgb(20, 34, 52);
        private static readonly Color BorderCol = Color.FromArgb(42, 68, 96);
        private static readonly Color AccentTeal = Color.FromArgb(0, 196, 179);
        private static readonly Color TextPrimary = Color.FromArgb(238, 245, 250);
        private static readonly Color TextMuted = Color.FromArgb(148, 168, 188);
        private static readonly Color OkGreen = Color.FromArgb(61, 214, 140);
        private static readonly Color WarnAmber = Color.FromArgb(255, 196, 61);

        private readonly ClassroomConfig _cfg;
        private readonly bool _demoMode;
        private readonly float _dpiScale;

        private readonly Label _lblMask;
        private readonly Button _btnFill;
        private readonly Label _lblHint;
        private readonly System.Windows.Forms.Timer _watchTimer;
        private readonly System.Windows.Forms.Timer _hideTimer;

        private bool _wasEigenRunning = false;
        private DateTime _autoHideDeadline = DateTime.MinValue;
        private const int HotkeyId = 0x51C1;

        public MinimalPwdCardForm(ClassroomConfig cfg, bool demoMode)
        {
            _cfg = cfg;
            _demoMode = demoMode;
            using (Graphics g = CreateGraphics()) { _dpiScale = Math.Max(1.0f, g.DpiX / 96.0f); }

            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.Manual;
            ShowInTaskbar = false;
            TopMost = true;
            DoubleBuffered = true;
            BackColor = BgCard;
            ClientSize = new Size(S(364), S(118));
            Text = "SIEMENS Eigen 密码助手";

            Paint += (s, e) =>
            {
                using (Pen p = new Pen(BorderCol, 1f))
                {
                    e.Graphics.DrawRectangle(p, 0, 0, ClientSize.Width - 1, ClientSize.Height - 1);
                }
            };

            Font fontBrand = new Font("Microsoft YaHei UI", 9.0f, FontStyle.Bold);
            Font fontSmall = new Font("Microsoft YaHei UI", 8.5f, FontStyle.Regular);
            Font fontMono = new Font("Consolas", 10.0f, FontStyle.Regular);

            Panel header = new Panel
            {
                Bounds = new Rectangle(1, 1, ClientSize.Width - 2, S(34)),
                BackColor = Color.FromArgb(18, 35, 54),
                Cursor = Cursors.SizeAll
            };
            header.MouseDown += OnHeaderDrag;

            Label lblBrand = new Label
            {
                Text = _demoMode ? "Eigen 密码助手 · 预览" : "SIEMENS Eigen 密码助手",
                Font = fontBrand,
                ForeColor = AccentTeal,
                AutoSize = true,
                Location = new Point(S(12), S(9))
            };
            lblBrand.MouseDown += OnHeaderDrag;

            Button btnClose = new Button
            {
                Text = "×",
                Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
                ForeColor = TextMuted,
                BackColor = Color.FromArgb(18, 35, 54),
                FlatStyle = FlatStyle.Flat,
                Bounds = new Rectangle(header.Width - S(32), S(3), S(28), S(28)),
                Cursor = Cursors.Hand,
                TabStop = false
            };
            btnClose.FlatAppearance.BorderSize = 0;
            btnClose.Click += (s, e) => { Hide(); };

            header.Controls.Add(lblBrand);
            header.Controls.Add(btnClose);
            Controls.Add(header);

            Panel pwdRow = new Panel
            {
                Bounds = new Rectangle(S(14), S(44), ClientSize.Width - S(28), S(38)),
                BackColor = BgRow
            };
            pwdRow.Paint += (s, e) =>
            {
                using (Pen p = new Pen(Color.FromArgb(34, 54, 78), 1f))
                {
                    e.Graphics.DrawRectangle(p, 0, 0, pwdRow.Width - 1, pwdRow.Height - 1);
                }
            };

            Label lblPrefix = new Label
            {
                Text = "密码",
                Font = fontSmall,
                ForeColor = TextMuted,
                AutoSize = true,
                Location = new Point(S(10), S(10))
            };

            _lblMask = new Label
            {
                Text = "••••••••••••",
                Font = fontMono,
                ForeColor = TextPrimary,
                AutoEllipsis = true,
                Bounds = new Rectangle(S(48), S(10), S(186), S(20))
            };

            _btnFill = new Button
            {
                Text = "自动填密",
                Font = fontSmall,
                BackColor = Color.FromArgb(0, 128, 128),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Bounds = new Rectangle(pwdRow.Width - S(94), S(5), S(86), S(28)),
                Cursor = Cursors.Hand,
                TabStop = false
            };
            _btnFill.FlatAppearance.BorderSize = 0;
            _btnFill.Click += (s, e) => TriggerAutoFill();

            pwdRow.Controls.Add(lblPrefix);
            pwdRow.Controls.Add(_lblMask);
            pwdRow.Controls.Add(_btnFill);
            Controls.Add(pwdRow);

            _lblHint = new Label
            {
                Text = "进入 Eigen 密码页后点「自动填密」 · Ctrl+Alt+E 呼出",
                Font = new Font("Microsoft YaHei UI", 7.8f, FontStyle.Regular),
                ForeColor = TextMuted,
                AutoEllipsis = true,
                Bounds = new Rectangle(S(14), S(90), ClientSize.Width - S(28), S(20))
            };
            Controls.Add(_lblHint);

            PositionBottomRight();

            _watchTimer = new System.Windows.Forms.Timer { Interval = 1500 };
            _watchTimer.Tick += OnWatchTick;
            _watchTimer.Start();

            _hideTimer = new System.Windows.Forms.Timer { Interval = 1000 };
            _hideTimer.Tick += OnHideTick;
            _hideTimer.Start();

            _wasEigenRunning = IsEigenRunning();
        }

        private int S(int px) { return (int)Math.Round(px * _dpiScale); }

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                cp.ExStyle |= NativeMethods.WS_EX_TOOLWINDOW;
                return cp;
            }
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            NativeMethods.RegisterHotKey(Handle, HotkeyId, NativeMethods.MOD_CONTROL | NativeMethods.MOD_ALT, (uint)Keys.E);
        }

        protected override void OnHandleDestroyed(EventArgs e)
        {
            try { NativeMethods.UnregisterHotKey(Handle, HotkeyId); } catch { }
            base.OnHandleDestroyed(e);
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == NativeMethods.WM_HOTKEY && m.WParam.ToInt32() == HotkeyId)
            {
                if (Visible) Hide();
                else ShowPopup();
                return;
            }
            base.WndProc(ref m);
        }

        private void OnHeaderDrag(object sender, MouseEventArgs e)
        {
            if (e.Button == MouseButtons.Left)
            {
                NativeMethods.ReleaseCapture();
                NativeMethods.SendMessage(Handle, NativeMethods.WM_NCLBUTTONDOWN, NativeMethods.HTCAPTION, 0);
            }
        }

        private void PositionBottomRight()
        {
            Rectangle wa = Screen.PrimaryScreen.WorkingArea;
            Location = new Point(wa.Right - Width - S(18), wa.Bottom - Height - S(18));
        }

        public void ShowPopup()
        {
            PositionBottomRight();
            _autoHideDeadline = DateTime.MinValue;
            if (!Visible)
            {
                NativeMethods.ShowWindow(Handle, NativeMethods.SW_SHOWNOACTIVATE);
                Visible = true;
            }
            TopMost = true;
        }

        private void OnWatchTick(object sender, EventArgs e)
        {
            bool running = IsEigenRunning();
            if (!_demoMode)
            {
                if (running && !_wasEigenRunning)
                {
                    SimpleLogger.Info("Detected EigenEngineeringAgent launch; showing minimal classroom card.");
                    ShowPopup();
                }
                else if (!running && _wasEigenRunning)
                {
                    SimpleLogger.Info("EigenEngineeringAgent exited; hiding minimal classroom card.");
                    Hide();
                }
            }
            _wasEigenRunning = running;
        }

        private void OnHideTick(object sender, EventArgs e)
        {
            // Disabled in v3.3: card stays visible until user clicks close (×), toggles Ctrl+Alt+E, or closes EigenEngineeringAgent.
        }

        private bool IsEigenRunning()
        {
            string[] names = (_cfg != null && _cfg.watch_processes != null && _cfg.watch_processes.Length > 0)
                ? _cfg.watch_processes
                : new[] { "EigenEngineeringAgent" };
            foreach (string raw in names)
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                try
                {
                    Process[] procs = Process.GetProcessesByName(raw.Trim().Replace(".exe", ""));
                    bool any = procs.Length > 0;
                    foreach (Process p in procs) p.Dispose();
                    if (any) return true;
                }
                catch { }
            }
            return false;
        }

        private void TriggerAutoFill()
        {
            _autoHideDeadline = DateTime.UtcNow.AddSeconds(90);
            _btnFill.Enabled = false;
            _btnFill.Text = "拉取中...";
            _lblHint.Text = "正在向云端校验并直填 Eigen 密码框...";
            _lblHint.ForeColor = AccentTeal;

            ThreadPool.QueueUserWorkItem(_ =>
            {
                char[] pwdChars = null;
                string feedback = "";
                bool ok = false;
                bool isDirectServerMsg = false;
                try
                {
                    if (_demoMode)
                    {
                        pwdChars = "DemoPreviewPwd!".ToCharArray();
                    }
                    else
                    {
                        string fetchErr;
                        pwdChars = FetchPasswordFromAws(_cfg.server_url, _cfg.EffectiveToken(), out fetchErr, out isDirectServerMsg);
                        if (pwdChars == null || pwdChars.Length == 0)
                        {
                            feedback = fetchErr;
                        }
                    }

                    if (pwdChars != null && pwdChars.Length > 0)
                    {
                        ok = EigenPasswordAutofiller.TryFillPasswordIntoEigen(
                            _cfg != null ? _cfg.watch_processes : null,
                            pwdChars,
                            out feedback);
                    }
                }
                catch (Exception ex)
                {
                    SimpleLogger.Warn("TriggerAutoFill error: " + ex.Message);
                    feedback = "执行异常";
                }
                finally
                {
                    if (pwdChars != null) Array.Clear(pwdChars, 0, pwdChars.Length);
                }

                try
                {
                    BeginInvoke((Action)(() =>
                    {
                        if (IsDisposed) return;
                        _btnFill.Enabled = true;
                        _btnFill.Text = ok ? "已填入 ✓" : "自动填密";
                        _lblHint.Text = ok
                            ? "已自动填入并提交。"
                            : (isDirectServerMsg ? feedback : (feedback + "，请确认网络或停在密码页"));
                        _lblHint.ForeColor = ok ? OkGreen : WarnAmber;

                        System.Windows.Forms.Timer resetTimer = new System.Windows.Forms.Timer { Interval = isDirectServerMsg ? 4500 : 2600 };
                        resetTimer.Tick += (ts, te) =>
                        {
                            resetTimer.Stop();
                            resetTimer.Dispose();
                            if (!IsDisposed)
                            {
                                _btnFill.Text = "自动填密";
                                _lblHint.Text = "进入 Eigen 密码页后点「自动填密」 · Ctrl+Alt+E 呼出";
                                _lblHint.ForeColor = TextMuted;
                            }
                        };
                        resetTimer.Start();
                    }));
                }
                catch { }
            });
        }

        private static char[] FetchPasswordFromAws(string serverUrl, string token, out string errorMsg, out bool isDirectServerMsg)
        {
            errorMsg = "";
            isDirectServerMsg = false;
            string url = (serverUrl ?? "").Trim().TrimEnd('/') + "/api/classroom/pwd";
            JavaScriptSerializer js = new JavaScriptSerializer();
            Dictionary<string, object> body = new Dictionary<string, object>();
            body["hostname"] = Environment.MachineName;
            byte[] data = Encoding.UTF8.GetBytes(js.Serialize(body));

            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "POST";
            req.ContentType = "application/json; charset=utf-8";
            req.Headers["Authorization"] = "Bearer " + (token ?? "").Trim();
            req.Timeout = 10000;
            req.ReadWriteTimeout = 10000;
            req.CachePolicy = new System.Net.Cache.RequestCachePolicy(System.Net.Cache.RequestCacheLevel.NoCacheNoStore);
            req.ContentLength = data.Length;

            using (Stream st = req.GetRequestStream()) { st.Write(data, 0, data.Length); }

            try
            {
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                {
                    Dictionary<string, object> obj = js.Deserialize<Dictionary<string, object>>(sr.ReadToEnd());
                    string pw = (obj != null && obj.ContainsKey("login_password")) ? Convert.ToString(obj["login_password"]) : "";
                    if (string.IsNullOrEmpty(pw))
                    {
                        errorMsg = "服务端未配置密码";
                        return null;
                    }
                    return pw.ToCharArray();
                }
            }
            catch (WebException wex)
            {
                if (wex.Response != null)
                {
                    try
                    {
                        using (HttpWebResponse er = (HttpWebResponse)wex.Response)
                        {
                            int code = (int)er.StatusCode;
                            string serverMsg = "";
                            try
                            {
                                using (Stream errStream = er.GetResponseStream())
                                {
                                    if (errStream != null)
                                    {
                                        using (StreamReader sr = new StreamReader(errStream, Encoding.UTF8))
                                        {
                                            Dictionary<string, object> errObj = js.Deserialize<Dictionary<string, object>>(sr.ReadToEnd());
                                            if (errObj != null && errObj.ContainsKey("message"))
                                            {
                                                serverMsg = (Convert.ToString(errObj["message"]) ?? "").Trim();
                                            }
                                        }
                                    }
                                }
                            }
                            catch { }

                            if (!string.IsNullOrEmpty(serverMsg))
                            {
                                errorMsg = serverMsg;
                                isDirectServerMsg = true;
                            }
                            else
                            {
                                errorMsg = "服务端拒绝 (HTTP " + code + ")";
                            }
                            SimpleLogger.Warn("FetchPasswordFromAws HTTP " + code + (string.IsNullOrEmpty(serverMsg) ? "" : (": " + serverMsg)));
                            return null;
                        }
                    }
                    catch { }
                }
                errorMsg = "无法连接服务器";
                SimpleLogger.Warn("FetchPasswordFromAws network error: " + wex.Message);
                return null;
            }
        }
    }

    internal sealed class SilentClassroomContext : ApplicationContext
    {
        private readonly MinimalPwdCardForm _form;

        public SilentClassroomContext(ClassroomConfig cfg, bool demoMode)
        {
            _form = new MinimalPwdCardForm(cfg, demoMode);
            IntPtr h = _form.Handle; // Create HWND so global hotkey works while hidden
            if (demoMode)
            {
                _form.ShowPopup();
                _form.FormClosed += (s, e) => ExitThread();
            }
            else
            {
                _form.Hide();
            }
        }
    }

    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            try { NativeMethods.SetProcessDPIAware(); } catch { }
            ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | SecurityProtocolType.Tls12;
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            bool demoMode = false;
            string configPath = "";
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--demo") demoMode = true;
                else if (args[i] == "--config" && i + 1 < args.Length) configPath = args[++i];
            }

            string exeDir = AppDomain.CurrentDomain.BaseDirectory;
            SimpleLogger.Init(exeDir);

            bool createdNew;
            string mutexName = demoMode ? "Global\\SiemensClassroomHelperDemo" : "Global\\SiemensClassroomHelperV1";
            using (Mutex mutex = new Mutex(true, mutexName, out createdNew))
            {
                if (!createdNew) return 0;

                ClassroomConfig cfg = new ClassroomConfig
                {
                    watch_processes = new[] { "EigenEngineeringAgent" },
                    auto_hide_seconds = 90
                };

                if (!demoMode)
                {
                    if (string.IsNullOrEmpty(configPath)) configPath = Path.Combine(exeDir, "config.json");
                    if (!File.Exists(configPath))
                    {
                        SimpleLogger.Warn("Config not found: " + configPath);
                        return 1;
                    }
                    try
                    {
                        string raw = File.ReadAllText(configPath, Encoding.UTF8);
                        cfg = new JavaScriptSerializer().Deserialize<ClassroomConfig>(raw);
                        if (cfg == null || string.IsNullOrWhiteSpace(cfg.server_url) || string.IsNullOrWhiteSpace(cfg.EffectiveToken()))
                        {
                            SimpleLogger.Warn("Invalid config.json (need server_url and master_token).");
                            return 1;
                        }
                    }
                    catch (Exception ex)
                    {
                        SimpleLogger.Warn("Failed to read config.json: " + ex.Message);
                        return 1;
                    }
                }

                SimpleLogger.Info("Started EigenClassroomHelper v3.3 (demo=" + demoMode + ").");
                Application.Run(new SilentClassroomContext(cfg, demoMode));
                return 0;
            }
        }
    }
}
