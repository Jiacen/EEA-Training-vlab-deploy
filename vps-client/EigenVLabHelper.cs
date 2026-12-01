// EigenVLabHelper.cs - Native .NET 4 Windows Hidden Auto-Popup Client (v3.3)
// Updates in v3.3:
//   - Security: REMOVED password clipboard copy completely (students can NEVER paste password to Notepad)
//   - Added Windows UI Automation zero-clipboard password autofill + auto-submit strictly locked to:
//       (1) Foreground window owned by EigenEngineeringAgent.exe ONLY
//       (2) Focused UIA element with IsPassword == true ONLY
//       (3) Atomic SendInput Unicode injection + instant Enter/Submit (<20ms, zero clipboard, zero disk)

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

namespace SiemensVLabHelper
{
    internal class ClientConfig
    {
        public string server_url { get; set; }
        public string master_token { get; set; }
        public string account_id { get; set; }
        public string token { get; set; }
        public string remotelab_userinfo_url { get; set; }
        public string[] watch_processes { get; set; }
        public int auto_hide_seconds { get; set; }
        public int post_copy_hide_seconds { get; set; }
    }

    internal class RemoteState
    {
        public string AccountId;
        public string DemoName;
        public string Email;
        public string LoginPassword;
        public string Status; // waiting | ready | expired
        public string Code;
        public long ReceivedAt;
        public int TtlSeconds;
        public long ServerTime;
        public int Uid;
        public bool ImapConnected;
        public bool Attested;
        public string StatusHint;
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

            // Release any held modifiers so Ctrl/Alt/Shift don't corrupt typed chars
            inputs.Add(KeyEvent(VK_SHIFT, 0, KEYEVENTF_KEYUP));
            inputs.Add(KeyEvent(VK_CONTROL, 0, KEYEVENTF_KEYUP));
            inputs.Add(KeyEvent(VK_MENU, 0, KEYEVENTF_KEYUP));

            // Clear any stray text in the password field: Ctrl+A then Backspace
            inputs.Add(KeyEvent(VK_CONTROL, 0, 0));
            inputs.Add(KeyEvent(VK_A, 0, 0));
            inputs.Add(KeyEvent(VK_A, 0, KEYEVENTF_KEYUP));
            inputs.Add(KeyEvent(VK_CONTROL, 0, KEYEVENTF_KEYUP));
            inputs.Add(KeyEvent(VK_BACK, 0, 0));
            inputs.Add(KeyEvent(VK_BACK, 0, KEYEVENTF_KEYUP));

            // Inject Unicode password characters atomically (zero clipboard)
            for (int i = 0; i < passwordChars.Length; i++)
            {
                char ch = passwordChars[i];
                inputs.Add(KeyEvent(0, ch, KEYEVENTF_UNICODE));
                inputs.Add(KeyEvent(0, ch, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP));
            }

            // Immediately submit via Enter so there is no window to click any "reveal password" eye icon
            inputs.Add(KeyEvent(VK_RETURN, 0, 0));
            inputs.Add(KeyEvent(VK_RETURN, 0, KEYEVENTF_KEYUP));

            SendInput((uint)inputs.Count, inputs.ToArray(), Marshal.SizeOf(typeof(INPUT)));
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
                statusMsg = "未配置密码";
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
            if (allowed.Count == 0)
            {
                allowed.Add("EigenEngineeringAgent");
            }

            List<IntPtr> eigenWindows = FindVisibleProcessWindows(allowed);
            if (eigenWindows.Count == 0)
            {
                SimpleLogger.Warn("Autofill aborted: no visible EigenEngineeringAgent window found.");
                statusMsg = "未打开 Eigen";
                return false;
            }

            // Up to 3 scans to wake up lazy Chromium/WebView2 UI Automation tree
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
                        SimpleLogger.Warn("UIA scan attempt " + attempt + " error: " + ex.Message);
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

                // STRICT ANTI-HIJACK VERIFICATION BEFORE TYPING A SINGLE CHARACTER:
                // 1) Foreground window MUST belong to an allowed Eigen process (NEVER Notepad/Edge/Chrome)
                IntPtr fgHwnd = NativeMethods.GetForegroundWindow();
                if (!IsHwndInAllowedProcesses(fgHwnd, allowed))
                {
                    SimpleLogger.Warn("Autofill BLOCKED: foreground window is no longer EigenEngineeringAgent.");
                    statusMsg = "窗口切换已拦截";
                    return false;
                }

                // 2) Currently focused UIA element MUST be a masked password control (IsPassword == true)
                AutomationElement focused = AutomationElement.FocusedElement;
                if (focused == null || !focused.Current.IsPassword)
                {
                    SimpleLogger.Warn("Autofill BLOCKED: focused element IsPassword != true.");
                    statusMsg = "焦点非密码框";
                    return false;
                }

                SimpleLogger.Info(string.Format(
                    "Autofill verified: ControlType={0}, Framework={1}. Injecting password without clipboard.",
                    focused.Current.ControlType != null ? focused.Current.ControlType.ProgrammaticName : "?",
                    focused.Current.FrameworkId ?? "?"));

                // Atomic zero-clipboard injection + instant Enter submit
                NativeMethods.SendClearTypeAndSubmit(passwordChars);

                // Fallback submit click if Enter did not navigate away within 220ms
                Thread.Sleep(220);
                try
                {
                    if (!matchedPwElem.Current.IsOffscreen && matchedPwElem.Current.IsEnabled)
                    {
                        TryInvokeSubmitButton(matchedTopHwnd);
                    }
                }
                catch
                {
                    // ElementAlreadyNotAvailable means Enter already navigated past password screen (ideal!)
                }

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
                                SimpleLogger.Info("Autofill fallback invoked submit button: " + btn.Current.Name);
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
                if (IsHwndInAllowedProcesses(hWnd, allowedProcesses))
                {
                    result.Add(hWnd);
                }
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
            catch
            {
                return false;
            }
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

        public static void Info(string message) { Write("INFO", message); }
        public static void Warn(string message) { Write("WARN", message); }

        private static void Write(string level, string message)
        {
            if (string.IsNullOrEmpty(_logPath)) return;
            lock (LockObj)
            {
                try
                {
                    if (File.Exists(_logPath) && new FileInfo(_logPath).Length > 200 * 1024)
                    {
                        string old = _logPath + ".old";
                        if (File.Exists(old)) File.Delete(old);
                        File.Move(_logPath, old);
                    }
                    string line = string.Format("{0:yyyy-MM-dd HH:mm:ss} [{1}] {2}{3}",
                        DateTime.Now, level, message, Environment.NewLine);
                    File.AppendAllText(_logPath, line, Encoding.UTF8);
                }
                catch { }
            }
        }
    }

    internal sealed class HelperPopupForm : Form
    {
        private const int HOTKEY_ID = 0x5178;
        private const string DEFAULT_USERINFO_URL = "https://www.ad.siemens.com.cn/Remotelab/api/services/app/VideoPlatformService/GetUserInfo";

        private readonly ClientConfig _cfg;
        private readonly bool _demoMode;
        private readonly float _dpiScale;

        // Colors (Siemens dark navy + teal)
        private static readonly Color BgColor = Color.FromArgb(14, 27, 42);
        private static readonly Color PanelColor = Color.FromArgb(10, 20, 32);
        private static readonly Color RowColor = Color.FromArgb(20, 37, 56);
        private static readonly Color BorderNormal = Color.FromArgb(35, 62, 92);
        private static readonly Color BorderFlash = Color.FromArgb(0, 196, 179);
        private static readonly Color AccentTeal = Color.FromArgb(0, 196, 179);
        private static readonly Color TextPrimary = Color.FromArgb(238, 245, 250);
        private static readonly Color TextMuted = Color.FromArgb(143, 166, 188);
        private static readonly Color OkGreen = Color.FromArgb(16, 185, 129);
        private static readonly Color WarnAmber = Color.FromArgb(245, 158, 11);

        // Pre-allocated fonts (zero GDI leaks)
        private Font _fontBrand;
        private Font _fontSmall;
        private Font _fontFooter;
        private Font _fontMono;
        private Font _fontOtpDigits;
        private Font _fontOtpStatus;

        // UI Controls
        private Label _lblBrand;
        private Label _lblConn;
        private Button _btnRefresh;
        private Button _btnHide;
        private Label _lblEmail;
        private Button _btnCopyEmail;
        private Label _lblPwdMask;
        private Button _btnCopyPwd;
        private Panel _otpBox;
        private Label _lblOtpTitle;
        private Label _lblOtpCode;
        private Label _lblOtpMeta;
        private Label _lblFooter;
        private Button _btnExitDemo;

        // Timers
        private readonly System.Windows.Forms.Timer _uiTimer;
        private readonly System.Windows.Forms.Timer _flashTimer;
        private readonly System.Windows.Forms.Timer _demoTimer;

        // State
        private RemoteState _state = new RemoteState { Status = "waiting", TtlSeconds = 300 };
        private bool _wasEigenRunning = false;
        private bool _flashActive = false;
        private int _flashTicks = 0;
        private DateTime _autoHideAt = DateTime.MaxValue;
        private long _serverClockOffsetSec = 0;
        private int _demoStep = 0;

        // Background worker & shared session
        private readonly ManualResetEventSlim _stopEvent = new ManualResetEventSlim(false);
        private readonly object _sessionLock = new object();
        private string _activeSessionToken = null;
        private Thread _workerThread;
        private int _lastNotifiedUid = -1;
        private bool _initialSyncDone = false;

        protected override bool ShowWithoutActivation { get { return true; } }

        protected override CreateParams CreateParams
        {
            get
            {
                CreateParams cp = base.CreateParams;
                cp.ExStyle |= NativeMethods.WS_EX_TOOLWINDOW;
                return cp;
            }
        }

        public HelperPopupForm(ClientConfig cfg, bool demoMode)
        {
            _cfg = cfg;
            _demoMode = demoMode;
            using (Graphics g = CreateGraphics())
            {
                _dpiScale = Math.Max(1.0f, g.DpiX / 96.0f);
            }

            DoubleBuffered = true;
            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.Manual;
            ShowInTaskbar = false;
            TopMost = true;
            BackColor = BgColor;
            ForeColor = TextPrimary;
            ClientSize = new Size(S(404), S(demoMode ? 372 : 342));

            InitFonts();
            BuildUi();
            PositionBottomRight();

            IntPtr h = this.Handle;
            if (!NativeMethods.RegisterHotKey(h, HOTKEY_ID, NativeMethods.MOD_CONTROL | NativeMethods.MOD_ALT, (uint)Keys.E))
            {
                SimpleLogger.Warn("RegisterHotKey Ctrl+Alt+E failed (may already be in use).");
            }

            _uiTimer = new System.Windows.Forms.Timer();
            _uiTimer.Interval = 1000;
            _uiTimer.Tick += OnUiTick;
            _uiTimer.Start();

            _flashTimer = new System.Windows.Forms.Timer();
            _flashTimer.Interval = 220;
            _flashTimer.Tick += OnFlashTick;

            if (_demoMode)
            {
                _state = new RemoteState
                {
                    AccountId = "vlab01",
                    DemoName = "Eigen_Demo1",
                    Email = "your-lab+vlab01@gmail.com",
                    LoginPassword = "DemoPassword#2026",
                    Status = "waiting",
                    TtlSeconds = 300,
                    ImapConnected = true,
                    Attested = true,
                    StatusHint = "预览模式"
                };
                RefreshUi();
                ShowCard(120);

                _demoTimer = new System.Windows.Forms.Timer();
                _demoTimer.Interval = 3500;
                _demoTimer.Tick += OnDemoTick;
                _demoTimer.Start();
            }
            else
            {
                _wasEigenRunning = IsTargetProcessRunning();
                _workerThread = new Thread(NetworkWorkerLoop)
                {
                    IsBackground = true,
                    Name = "vlab-otp-worker"
                };
                _workerThread.Start();
            }
        }

        private int S(int px) { return (int)Math.Round(px * _dpiScale); }

        private void InitFonts()
        {
            _fontBrand = new Font("Microsoft YaHei UI", S(12), FontStyle.Bold, GraphicsUnit.Pixel);
            _fontSmall = new Font("Microsoft YaHei UI", S(12), FontStyle.Regular, GraphicsUnit.Pixel);
            _fontFooter = new Font("Microsoft YaHei UI", S(11), FontStyle.Regular, GraphicsUnit.Pixel);
            _fontMono = new Font("Consolas", S(13), FontStyle.Regular, GraphicsUnit.Pixel);
            _fontOtpDigits = new Font("Consolas", S(36), FontStyle.Bold, GraphicsUnit.Pixel);
            _fontOtpStatus = new Font("Microsoft YaHei UI", S(15), FontStyle.Regular, GraphicsUnit.Pixel);
        }

        private void BuildUi()
        {
            Panel header = new Panel
            {
                Bounds = new Rectangle(1, 1, ClientSize.Width - 2, S(38)),
                BackColor = Color.FromArgb(18, 35, 54),
                Cursor = Cursors.SizeAll
            };
            header.MouseDown += OnHeaderDrag;

            _lblBrand = new Label
            {
                Text = _demoMode ? "Eigen_vlab01 · 预览" : "SIEMENS Eigen 登录助手",
                Font = _fontBrand,
                ForeColor = AccentTeal,
                AutoSize = true,
                Location = new Point(S(12), S(11))
            };
            _lblBrand.MouseDown += OnHeaderDrag;

            _lblConn = new Label
            {
                Text = "● 连接中",
                Font = _fontSmall,
                ForeColor = WarnAmber,
                AutoSize = true,
                Location = new Point(S(188), S(11))
            };
            _lblConn.MouseDown += OnHeaderDrag;

            _btnRefresh = new Button
            {
                Text = "刷新",
                Font = _fontSmall,
                ForeColor = AccentTeal,
                BackColor = Color.Transparent,
                FlatStyle = FlatStyle.Flat,
                Bounds = new Rectangle(ClientSize.Width - S(118), S(6), S(48), S(26)),
                Cursor = Cursors.Hand,
                TabStop = false
            };
            _btnRefresh.FlatAppearance.BorderSize = 0;
            _btnRefresh.FlatAppearance.MouseOverBackColor = Color.FromArgb(32, 55, 80);
            _btnRefresh.Click += (s, e) => TriggerManualRefresh();

            _btnHide = new Button
            {
                Text = "收起 ×",
                Font = _fontSmall,
                ForeColor = TextMuted,
                BackColor = Color.Transparent,
                FlatStyle = FlatStyle.Flat,
                Bounds = new Rectangle(ClientSize.Width - S(68), S(6), S(58), S(26)),
                Cursor = Cursors.Hand,
                TabStop = false
            };
            _btnHide.FlatAppearance.BorderSize = 0;
            _btnHide.FlatAppearance.MouseOverBackColor = Color.FromArgb(32, 55, 80);
            _btnHide.Click += (s, e) => HideCard();

            header.Controls.Add(_lblBrand);
            header.Controls.Add(_lblConn);
            header.Controls.Add(_btnRefresh);
            header.Controls.Add(_btnHide);
            Controls.Add(header);

            // Row 1: Email
            Panel emailRow = MakeRowPanel(S(14), S(48), ClientSize.Width - S(28), S(36));
            Label lblEPrefix = new Label
            {
                Text = "账号",
                Font = _fontSmall,
                ForeColor = TextMuted,
                AutoSize = true,
                Location = new Point(S(10), S(9))
            };
            _lblEmail = new Label
            {
                Text = "正在自动识别实验台...",
                Font = _fontMono,
                ForeColor = TextPrimary,
                AutoEllipsis = true,
                Bounds = new Rectangle(S(46), S(10), S(238), S(20))
            };
            _btnCopyEmail = MakeMiniButton("复制邮箱", emailRow.Width - S(84), S(5), S(76), S(26), _fontSmall);
            _btnCopyEmail.Click += (s, e) => CopyWithFeedback(_state.Email, _btnCopyEmail, "复制邮箱");
            emailRow.Controls.Add(lblEPrefix);
            emailRow.Controls.Add(_lblEmail);
            emailRow.Controls.Add(_btnCopyEmail);
            Controls.Add(emailRow);

            // Row 2: Password (masked, ZERO clipboard - direct UIA autofill into EigenEngineeringAgent)
            Panel pwdRow = MakeRowPanel(S(14), S(92), ClientSize.Width - S(28), S(36));
            Label lblPPrefix = new Label
            {
                Text = "密码",
                Font = _fontSmall,
                ForeColor = TextMuted,
                AutoSize = true,
                Location = new Point(S(10), S(9))
            };
            _lblPwdMask = new Label
            {
                Text = "••••••••••••",
                Font = _fontMono,
                ForeColor = TextMuted,
                AutoEllipsis = true,
                Bounds = new Rectangle(S(46), S(10), S(226), S(20))
            };
            _btnCopyPwd = MakeMiniButton("自动填密", pwdRow.Width - S(94), S(5), S(86), S(26), _fontSmall);
            _btnCopyPwd.BackColor = Color.FromArgb(0, 128, 128);
            _btnCopyPwd.ForeColor = Color.White;
            _btnCopyPwd.Click += (s, e) => TriggerAutoFillPassword();
            pwdRow.Controls.Add(lblPPrefix);
            pwdRow.Controls.Add(_lblPwdMask);
            pwdRow.Controls.Add(_btnCopyPwd);
            Controls.Add(pwdRow);

            // Prominent step guide callout (triggers Siemens Email OTP)
            Panel guideBox = new Panel
            {
                Bounds = new Rectangle(S(14), S(136), ClientSize.Width - S(28), S(48)),
                BackColor = Color.FromArgb(40, 33, 18)
            };
            guideBox.Paint += (s, e) =>
            {
                using (Pen p = new Pen(Color.FromArgb(120, 88, 24), 1f))
                {
                    e.Graphics.DrawRectangle(p, 0, 0, guideBox.Width - 1, guideBox.Height - 1);
                }
                using (SolidBrush br = new SolidBrush(WarnAmber))
                {
                    e.Graphics.FillRectangle(br, 0, 0, S(3), guideBox.Height);
                }
            };
            Label lblGuide1 = new Label
            {
                Text = "★ 获取邮件验证码步骤（输完密码点继续后）：",
                Font = _fontBrand,
                ForeColor = WarnAmber,
                AutoSize = true,
                Location = new Point(S(10), S(6))
            };
            Label lblGuide2 = new Label
            {
                Text = "在 Eigen 中依次点「尝试其他方法」→「电子邮件」触发发码",
                Font = _fontSmall,
                ForeColor = Color.FromArgb(255, 243, 214),
                AutoSize = true,
                Location = new Point(S(10), S(25))
            };
            guideBox.Controls.Add(lblGuide1);
            guideBox.Controls.Add(lblGuide2);
            Controls.Add(guideBox);

            // OTP Panel (clean display-only for manual entry in Eigen)
            _otpBox = new Panel
            {
                Bounds = new Rectangle(S(14), S(194), ClientSize.Width - S(28), S(106)),
                BackColor = PanelColor
            };
            _otpBox.Paint += (s, e) =>
            {
                using (Pen p = new Pen(_flashActive ? BorderFlash : BorderNormal, _flashActive ? 2f : 1f))
                {
                    e.Graphics.DrawRectangle(p, 0, 0, _otpBox.Width - 1, _otpBox.Height - 1);
                }
            };

            _lblOtpTitle = new Label
            {
                Text = "邮件验证码（请在 Eigen 中手动输入）",
                Font = _fontFooter,
                ForeColor = TextMuted,
                TextAlign = ContentAlignment.MiddleCenter,
                Bounds = new Rectangle(S(8), S(8), _otpBox.Width - S(16), S(18))
            };

            _lblOtpCode = new Label
            {
                Text = "等待接收验证码...",
                Font = _fontOtpStatus,
                ForeColor = TextMuted,
                TextAlign = ContentAlignment.MiddleCenter,
                Bounds = new Rectangle(S(8), S(28), _otpBox.Width - S(16), S(48))
            };

            _lblOtpMeta = new Label
            {
                Text = "点「电子邮件」后，2～10 秒内自动显示最新验证码",
                Font = _fontSmall,
                ForeColor = TextMuted,
                TextAlign = ContentAlignment.MiddleCenter,
                Bounds = new Rectangle(S(8), S(78), _otpBox.Width - S(16), S(20))
            };

            _otpBox.Controls.Add(_lblOtpTitle);
            _otpBox.Controls.Add(_lblOtpCode);
            _otpBox.Controls.Add(_lblOtpMeta);
            Controls.Add(_otpBox);

            // Footer
            _lblFooter = new Label
            {
                Text = "快捷键 Ctrl+Alt+E 随时呼出/收起 · 仅限西门子阿里云实验环境",
                Font = _fontFooter,
                ForeColor = Color.FromArgb(106, 130, 152),
                TextAlign = ContentAlignment.MiddleCenter,
                Bounds = new Rectangle(S(10), S(308), ClientSize.Width - S(20), S(24))
            };
            Controls.Add(_lblFooter);

            if (_demoMode)
            {
                _btnExitDemo = MakeMiniButton("退出本机预览", ClientSize.Width - S(120), S(336), S(106), S(26), _fontSmall);
                _btnExitDemo.Click += (s, e) => CloseAndExit();
                Controls.Add(_btnExitDemo);
            }
        }

        private Panel MakeRowPanel(int x, int y, int w, int h)
        {
            Panel p = new Panel { Bounds = new Rectangle(x, y, w, h), BackColor = RowColor };
            p.Paint += (s, e) =>
            {
                using (Pen pen = new Pen(BorderNormal, 1f))
                {
                    e.Graphics.DrawRectangle(pen, 0, 0, p.Width - 1, p.Height - 1);
                }
            };
            return p;
        }

        private Button MakeMiniButton(string text, int x, int y, int w, int h, Font font)
        {
            Button b = new Button
            {
                Text = text,
                Font = font,
                ForeColor = AccentTeal,
                BackColor = Color.FromArgb(15, 32, 49),
                FlatStyle = FlatStyle.Flat,
                Bounds = new Rectangle(x, y, w, h),
                Cursor = Cursors.Hand,
                TabStop = false
            };
            b.FlatAppearance.BorderColor = BorderNormal;
            b.FlatAppearance.BorderSize = 1;
            b.FlatAppearance.MouseOverBackColor = Color.FromArgb(24, 52, 76);
            return b;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            using (Pen pen = new Pen(_flashActive ? BorderFlash : BorderNormal, _flashActive ? 2f : 1f))
            {
                e.Graphics.DrawRectangle(pen, 0, 0, ClientSize.Width - 1, ClientSize.Height - 1);
            }
        }

        private void OnHeaderDrag(object sender, MouseEventArgs e)
        {
            if (e.Button == MouseButtons.Left)
            {
                NativeMethods.ReleaseCapture();
                NativeMethods.SendMessage(this.Handle, NativeMethods.WM_NCLBUTTONDOWN, NativeMethods.HTCAPTION, 0);
            }
        }

        private void PositionBottomRight()
        {
            Rectangle wa = Screen.PrimaryScreen.WorkingArea;
            Location = new Point(wa.Right - Width - S(18), wa.Bottom - Height - S(18));
        }

        private static string FormatSpacedOtp(string code)
        {
            if (string.IsNullOrEmpty(code)) return "";
            if (code.Length == 6)
            {
                return string.Format("{0} {1} {2}  {3} {4} {5}",
                    code[0], code[1], code[2], code[3], code[4], code[5]);
            }
            return string.Join(" ", code.ToCharArray());
        }

        private void TriggerAutoFillPassword()
        {
            string rawPwd = _state.LoginPassword;
            if (string.IsNullOrEmpty(rawPwd)) return;

            ExtendAutoHide(90);
            _btnCopyPwd.Enabled = false;
            _btnCopyPwd.Text = "定位中...";
            _lblPwdMask.Text = "正在向 Eigen 密码框直填...";
            _lblPwdMask.ForeColor = AccentTeal;

            char[] pwdChars = rawPwd.ToCharArray();
            string[] watchProcs = _cfg != null ? _cfg.watch_processes : null;

            ThreadPool.QueueUserWorkItem(_ =>
            {
                string feedback = "";
                bool ok = false;
                try
                {
                    ok = EigenPasswordAutofiller.TryFillPasswordIntoEigen(watchProcs, pwdChars, out feedback);
                }
                catch (Exception ex)
                {
                    SimpleLogger.Warn("TriggerAutoFillPassword exception: " + ex.Message);
                    feedback = "填入失败";
                }
                finally
                {
                    Array.Clear(pwdChars, 0, pwdChars.Length);
                }

                try
                {
                    BeginInvoke((Action)(() =>
                    {
                        if (IsDisposed) return;
                        _btnCopyPwd.Enabled = !string.IsNullOrEmpty(_state.LoginPassword);
                        _btnCopyPwd.Text = ok ? "已填入 ✓" : "自动填密";
                        _lblPwdMask.Text = ok
                            ? "已自动填入并提交"
                            : (feedback + "，请确认停在密码页");
                        _lblPwdMask.ForeColor = ok ? OkGreen : WarnAmber;

                        System.Windows.Forms.Timer t = new System.Windows.Forms.Timer { Interval = 2600 };
                        t.Tick += (ts, te) =>
                        {
                            t.Stop();
                            t.Dispose();
                            if (!IsDisposed)
                            {
                                _btnCopyPwd.Text = "自动填密";
                                bool hasP = !string.IsNullOrEmpty(_state.LoginPassword);
                                _lblPwdMask.Text = hasP ? "••••••••••••" : "（未配置登录密码）";
                                _lblPwdMask.ForeColor = hasP ? TextPrimary : TextMuted;
                            }
                        };
                        t.Start();
                    }));
                }
                catch { }
            });
        }

        private void CopyWithFeedback(string text, Button btn, string originalText)
        {
            if (string.IsNullOrEmpty(text)) return;
            try
            {
                Clipboard.SetDataObject(text, true, 6, 50);
                btn.Text = "已复制 ✓";
                Color prevFore = btn.ForeColor;
                btn.ForeColor = OkGreen;
                ExtendAutoHide(60);

                System.Windows.Forms.Timer t = new System.Windows.Forms.Timer { Interval = 1800 };
                t.Tick += (s, e) =>
                {
                    t.Stop();
                    t.Dispose();
                    if (!IsDisposed)
                    {
                        btn.Text = originalText;
                        btn.ForeColor = prevFore;
                    }
                };
                t.Start();
            }
            catch (Exception ex)
            {
                SimpleLogger.Warn("Clipboard copy failed: " + ex.Message);
            }
        }

        private void TriggerManualRefresh()
        {
            ExtendAutoHide(90);
            if (_demoMode)
            {
                long nowEpoch = ToUnixSeconds(DateTime.UtcNow);
                _state.Status = "ready";
                _state.Code = new Random().Next(100000, 999999).ToString();
                _state.ReceivedAt = nowEpoch;
                _state.ServerTime = nowEpoch;
                RefreshUi();
                TriggerFlash();
                return;
            }

            _btnRefresh.Text = "...";
            _btnRefresh.Enabled = false;
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    string sess;
                    lock (_sessionLock) { sess = _activeSessionToken; }
                    if (!string.IsNullOrEmpty(sess))
                    {
                        string baseUrl = (_cfg.server_url ?? "").Trim().TrimEnd('/');
                        HttpStatusCode code;
                        string respBody = HttpGet(baseUrl + "/api/vps/state?wait=0", sess, 8000, false, out code);
                        if (code == HttpStatusCode.OK)
                        {
                            Dictionary<string, object> data = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(respBody);
                            HandleServerState(data);
                        }
                    }
                }
                catch (Exception ex)
                {
                    SimpleLogger.Warn("Manual refresh error: " + ex.Message);
                }
                finally
                {
                    InvokeOnUi(() =>
                    {
                        _btnRefresh.Text = "刷新";
                        _btnRefresh.Enabled = true;
                        RefreshUi();
                    });
                }
            });
        }

        private void ShowCard(int hideAfterSeconds)
        {
            if (IsDisposed) return;
            PositionBottomRight();
            if (!Visible)
            {
                NativeMethods.ShowWindow(this.Handle, NativeMethods.SW_SHOWNOACTIVATE);
                Visible = true;
            }
            TopMost = true;
            ExtendAutoHide(hideAfterSeconds);
            RefreshUi();
        }

        private void HideCard()
        {
            if (IsDisposed) return;
            Visible = false;
            _autoHideAt = DateTime.MaxValue;
        }

        private void ExtendAutoHide(int seconds)
        {
            // Disabled in v3.3: card stays visible until user clicks close (×), toggles Ctrl+Alt+E, or closes EigenEngineeringAgent.
            _autoHideAt = DateTime.MaxValue;
        }

        private void TriggerFlash()
        {
            _flashTicks = 0;
            _flashActive = true;
            Invalidate();
            _otpBox.Invalidate();
            _flashTimer.Start();
        }

        private void OnFlashTick(object sender, EventArgs e)
        {
            _flashTicks++;
            _flashActive = (_flashTicks % 2 == 1);
            if (_flashTicks >= 8)
            {
                _flashTimer.Stop();
                _flashActive = false;
            }
            Invalidate();
            _otpBox.Invalidate();
        }

        private void OnDemoTick(object sender, EventArgs e)
        {
            _demoStep++;
            if (_demoStep == 1)
            {
                long nowEpoch = ToUnixSeconds(DateTime.UtcNow);
                _state.Status = "ready";
                _state.Code = "285381";
                _state.ReceivedAt = nowEpoch;
                _state.ServerTime = nowEpoch;
                _state.Uid = 999;
                ShowCard(120);
                TriggerFlash();
            }
            else
            {
                _demoTimer.Stop();
            }
        }

        private bool IsTargetProcessRunning()
        {
            string[] names = (_cfg.watch_processes != null && _cfg.watch_processes.Length > 0)
                ? _cfg.watch_processes
                : new[] { "EigenEngineeringAgent" };

            foreach (string rawName in names)
            {
                if (string.IsNullOrWhiteSpace(rawName)) continue;
                string name = rawName.Trim();
                if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                {
                    name = name.Substring(0, name.Length - 4);
                }
                try
                {
                    Process[] procs = Process.GetProcessesByName(name);
                    bool found = procs != null && procs.Length > 0;
                    if (procs != null)
                    {
                        foreach (Process p in procs) p.Dispose();
                    }
                    if (found) return true;
                }
                catch { }
            }
            return false;
        }

        private void OnUiTick(object sender, EventArgs e)
        {
            bool running = IsTargetProcessRunning();
            if (!_demoMode)
            {
                if (running && !_wasEigenRunning)
                {
                    SimpleLogger.Info("Detected EigenEngineeringAgent launch; showing login helper card.");
                    int hideSec = _cfg.auto_hide_seconds > 0 ? _cfg.auto_hide_seconds : 90;
                    ShowCard(hideSec);
                }
                else if (!running && _wasEigenRunning)
                {
                    SimpleLogger.Info("EigenEngineeringAgent exited; hiding card.");
                    HideCard();
                }
            }
            else
            {
                _lblFooter.Text = running
                    ? "已检测到本机 EigenEngineeringAgent 运行中 · 按 Ctrl+Alt+E 切换"
                    : "未检测到 Eigen 运行（打开 Eigen 可测试检测）· 按 Ctrl+Alt+E 切换";
            }
            _wasEigenRunning = running;

            if (Visible && _autoHideAt != DateTime.MaxValue && DateTime.Now >= _autoHideAt)
            {
                if (!Bounds.Contains(Cursor.Position))
                {
                    HideCard();
                }
                else
                {
                    _autoHideAt = DateTime.Now.AddSeconds(15);
                }
            }

            if (Visible)
            {
                RefreshOtpDisplayOnly();
            }
        }

        private void RefreshUi()
        {
            if (IsDisposed) return;

            if (_demoMode)
            {
                _lblBrand.Text = "Eigen_vlab01 · 预览";
                _lblConn.Text = "● 预览正常";
                _lblConn.ForeColor = OkGreen;
            }
            else
            {
                _lblBrand.Text = !string.IsNullOrEmpty(_state.AccountId)
                    ? ("Eigen_" + _state.AccountId)
                    : "SIEMENS Eigen 登录助手";

                if (_state.Attested && _state.ImapConnected)
                {
                    _lblConn.Text = "● 安全就绪";
                    _lblConn.ForeColor = OkGreen;
                }
                else if (_state.Attested)
                {
                    _lblConn.Text = "● 邮箱重连";
                    _lblConn.ForeColor = WarnAmber;
                }
                else
                {
                    _lblConn.Text = "● " + (string.IsNullOrEmpty(_state.StatusHint) ? "识别中..." : _state.StatusHint);
                    _lblConn.ForeColor = WarnAmber;
                }
            }

            _lblEmail.Text = string.IsNullOrEmpty(_state.Email)
                ? (string.IsNullOrEmpty(_state.StatusHint) ? "正在自动识别实验台..." : _state.StatusHint)
                : _state.Email;
            _btnCopyEmail.Enabled = !string.IsNullOrEmpty(_state.Email);

            bool hasPwd = !string.IsNullOrEmpty(_state.LoginPassword);
            _lblPwdMask.Text = hasPwd ? "••••••••••••" : "（未配置登录密码）";
            _lblPwdMask.ForeColor = hasPwd ? TextPrimary : TextMuted;
            _btnCopyPwd.Enabled = hasPwd;

            RefreshOtpDisplayOnly();
        }

        private void RefreshOtpDisplayOnly()
        {
            if (IsDisposed) return;

            if (_state.Status == "ready" && !string.IsNullOrEmpty(_state.Code))
            {
                long nowEpoch = ToUnixSeconds(DateTime.UtcNow) + _serverClockOffsetSec;
                long age = Math.Max(0, nowEpoch - _state.ReceivedAt);
                int ttl = _state.TtlSeconds > 0 ? _state.TtlSeconds : 300;
                long remain = ttl - age;

                if (remain <= 0)
                {
                    if (_lblOtpCode.Font != _fontOtpStatus) _lblOtpCode.Font = _fontOtpStatus;
                    _lblOtpCode.ForeColor = TextMuted;
                    _lblOtpCode.Text = "上一条验证码已过期";
                    _lblOtpMeta.Text = "请在 Eigen 重新获取验证码，收到后自动更新";
                    return;
                }

                if (_lblOtpCode.Font != _fontOtpDigits) _lblOtpCode.Font = _fontOtpDigits;
                _lblOtpCode.ForeColor = Color.White;
                _lblOtpCode.Text = FormatSpacedOtp(_state.Code);

                DateTime localRecv = FromUnixSeconds(_state.ReceivedAt).ToLocalTime();
                string ageText = age < 60
                    ? string.Format("{0} 秒前", age)
                    : string.Format("{0} 分 {1} 秒前", age / 60, age % 60);
                _lblOtpMeta.Text = string.Format("{0:HH:mm:ss} 收到（{1}）· 剩余约 {2} 分钟",
                    localRecv, ageText, Math.Max(1, (int)Math.Ceiling(remain / 60.0)));
            }
            else if (_state.Status == "expired")
            {
                if (_lblOtpCode.Font != _fontOtpStatus) _lblOtpCode.Font = _fontOtpStatus;
                _lblOtpCode.ForeColor = TextMuted;
                _lblOtpCode.Text = "等待新验证码（旧码已过期）";
                _lblOtpMeta.Text = "点「尝试其他方法」→「电子邮件」触发新验证码";
            }
            else
            {
                if (_lblOtpCode.Font != _fontOtpStatus) _lblOtpCode.Font = _fontOtpStatus;
                _lblOtpCode.ForeColor = TextMuted;
                _lblOtpCode.Text = _state.Attested ? "等待接收验证码..." : "正在进行阿里云环境校验...";
                _lblOtpMeta.Text = _state.Attested
                    ? "请先在 Eigen 点「尝试其他方法」→「电子邮件」"
                    : "仅限西门子授权的阿里云实验 VPS 使用";
            }
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == NativeMethods.WM_HOTKEY && m.WParam.ToInt32() == HOTKEY_ID)
            {
                if (Visible) HideCard();
                else ShowCard(_cfg.auto_hide_seconds > 0 ? _cfg.auto_hide_seconds : 90);
                return;
            }
            base.WndProc(ref m);
        }

        public void CloseAndExit()
        {
            _stopEvent.Set();
            try { NativeMethods.UnregisterHotKey(this.Handle, HOTKEY_ID); } catch { }
            _uiTimer.Stop();
            _flashTimer.Stop();
            if (_demoTimer != null) _demoTimer.Stop();
            Application.Exit();
        }

        // -------------------------------------------------------------------
        // Background Aliyun Attestation + RemoteLab Demo ID + Long-Polling
        // -------------------------------------------------------------------

        private void NetworkWorkerLoop()
        {
            JavaScriptSerializer json = new JavaScriptSerializer();
            string baseUrl = (_cfg.server_url ?? "").Trim().TrimEnd('/');
            string sessionToken = null;
            int backoffSec = 3;

            while (!_stopEvent.IsSet)
            {
                try
                {
                    if (string.IsNullOrEmpty(sessionToken))
                    {
                        PostStatusHint(false, "校验中...");
                        sessionToken = AttestWithAliyun(baseUrl, json);
                        lock (_sessionLock) { _activeSessionToken = sessionToken; }
                        backoffSec = 3;
                    }

                    // 10s long-poll: instant wakeup on new OTP, resilient through Cloudflare/NPM
                    string url = baseUrl + "/api/vps/state?wait=10";
                    if (_lastNotifiedUid >= 0)
                    {
                        url += "&last_uid=" + _lastNotifiedUid;
                    }

                    HttpStatusCode code;
                    string respBody = HttpGet(url, sessionToken, 18000, false, out code);
                    if (code == HttpStatusCode.Unauthorized)
                    {
                        SimpleLogger.Info("Session expired (401); re-attesting...");
                        sessionToken = null;
                        lock (_sessionLock) { _activeSessionToken = null; }
                        continue;
                    }
                    if (code != HttpStatusCode.OK)
                    {
                        throw new Exception("HTTP " + (int)code);
                    }

                    Dictionary<string, object> data = json.Deserialize<Dictionary<string, object>>(respBody);
                    HandleServerState(data);
                    backoffSec = 3;
                }
                catch (Exception ex)
                {
                    SimpleLogger.Warn("Worker error: " + ex.Message);
                    sessionToken = null;
                    lock (_sessionLock) { _activeSessionToken = null; }
                    string hint = ex.Message.Contains("account_not_mapped") ? "等待预约匹配" : "重连中";
                    PostStatusHint(false, hint);
                    _stopEvent.Wait(backoffSec * 1000);
                    backoffSec = Math.Min(backoffSec * 2, 15);
                }
            }
        }

        private string QueryRemoteLabDemoName(string vmPublicIp, JavaScriptSerializer json)
        {
            if (string.IsNullOrWhiteSpace(vmPublicIp)) return "";
            string endpoint = string.IsNullOrWhiteSpace(_cfg.remotelab_userinfo_url)
                ? DEFAULT_USERINFO_URL
                : _cfg.remotelab_userinfo_url.Trim();

            try
            {
                Dictionary<string, object> payload = new Dictionary<string, object>
                {
                    { "id", 0 },
                    { "Ip", null },
                    { "Port", 0 },
                    { "LoginName", null },
                    { "LoginPwd", null },
                    { "PI_IPADDR", vmPublicIp.Trim() }
                };
                HttpStatusCode st;
                string body = HttpPostJson(endpoint, json.Serialize(payload), 6000, out st);
                if (st != HttpStatusCode.OK || string.IsNullOrWhiteSpace(body)) return "";

                Dictionary<string, object> root = json.Deserialize<Dictionary<string, object>>(body);
                if (root == null || !root.ContainsKey("result") || root["result"] == null) return "";
                Dictionary<string, object> result = root["result"] as Dictionary<string, object>;
                if (result == null) return "";
                if (GetStr(result, "pO_MSG") == "未查询到数据") return "";
                string dname = GetStr(result, "pO_DNAME").Trim();
                if (!string.IsNullOrEmpty(dname))
                {
                    SimpleLogger.Info("Resolved Siemens RemoteLab pO_DNAME=" + dname + " for IP=" + vmPublicIp);
                }
                return dname;
            }
            catch (Exception ex)
            {
                SimpleLogger.Warn("RemoteLab GetUserInfo lookup skipped (" + ex.Message + ")");
                return "";
            }
        }

        private string AttestWithAliyun(string baseUrl, JavaScriptSerializer json)
        {
            HttpStatusCode st;
            string chBody = HttpPostJson(baseUrl + "/api/vps/challenge", "{}", 15000, out st);
            if (st != HttpStatusCode.OK)
            {
                throw new Exception("Challenge failed HTTP " + (int)st);
            }
            Dictionary<string, object> chObj = json.Deserialize<Dictionary<string, object>>(chBody);
            string nonce = GetStr(chObj, "nonce");
            string fallbackClientIp = GetStr(chObj, "client_ip");
            if (string.IsNullOrEmpty(nonce))
            {
                throw new Exception("Empty nonce from server");
            }

            string imdsToken = null;
            try
            {
                HttpWebRequest tokReq = (HttpWebRequest)WebRequest.Create("http://100.100.100.200/latest/api/token");
                tokReq.Method = "PUT";
                tokReq.Proxy = null;
                tokReq.Timeout = 4000;
                tokReq.ReadWriteTimeout = 4000;
                tokReq.Headers["X-aliyun-ecs-metadata-token-ttl-seconds"] = "60";
                tokReq.ContentLength = 0;
                using (HttpWebResponse resp = (HttpWebResponse)tokReq.GetResponse())
                using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                {
                    imdsToken = sr.ReadToEnd().Trim();
                }
            }
            catch { imdsToken = null; }

            string rawDoc = HttpGetImds("http://100.100.100.200/latest/dynamic/instance-identity/document", imdsToken);
            string rawPkcs7 = HttpGetImds("http://100.100.100.200/latest/dynamic/instance-identity/pkcs7?audience=" + Uri.EscapeDataString(nonce), imdsToken);

            string vmPublicIp = "";
            try { vmPublicIp = HttpGetImds("http://100.100.100.200/latest/meta-data/eipv4", imdsToken).Trim(); }
            catch { vmPublicIp = ""; }
            if (string.IsNullOrEmpty(vmPublicIp)) vmPublicIp = fallbackClientIp;

            string demoName = "";
            bool hasExplicitAccount = !string.IsNullOrWhiteSpace(_cfg.account_id) &&
                                      !string.Equals(_cfg.account_id.Trim(), "auto", StringComparison.OrdinalIgnoreCase);
            if (!hasExplicitAccount)
            {
                demoName = QueryRemoteLabDemoName(vmPublicIp, json);
            }

            Dictionary<string, object> payload = new Dictionary<string, object>
            {
                { "master_token", _cfg.master_token ?? "" },
                { "account_id", hasExplicitAccount ? _cfg.account_id.Trim() : "" },
                { "token", _cfg.token ?? "" },
                { "demo_name", demoName },
                { "nonce", nonce },
                { "document", rawDoc },
                { "pkcs7", rawPkcs7 }
            };
            string authBody = HttpPostJson(baseUrl + "/api/vps/auth", json.Serialize(payload), 15000, out st);
            if (st != HttpStatusCode.OK)
            {
                throw new Exception("Aliyun auth failed HTTP " + (int)st + ": " + authBody);
            }

            Dictionary<string, object> authObj = json.Deserialize<Dictionary<string, object>>(authBody);
            string sessToken = GetStr(authObj, "session_token");
            string resolvedAccountId = GetStr(authObj, "account_id");
            string email = GetStr(authObj, "email");
            string pwd = GetStr(authObj, "login_password");
            string instId = GetStr(authObj, "instance_id");
            string matchedBy = GetStr(authObj, "matched_by");

            SimpleLogger.Info("Aliyun attestation OK: account=" + resolvedAccountId +
                " matched_by=" + matchedBy + " demo=" + demoName + " instance=" + instId);

            InvokeOnUi(() =>
            {
                _state.Attested = true;
                _state.AccountId = resolvedAccountId;
                _state.DemoName = demoName;
                _state.Email = email;
                _state.LoginPassword = pwd;
                RefreshUi();
            });

            return sessToken;
        }

        private void HandleServerState(Dictionary<string, object> data)
        {
            string accountId = GetStr(data, "account_id");
            string status = GetStr(data, "status");
            string code = GetStr(data, "code");
            string email = GetStr(data, "email");
            string pwd = GetStr(data, "login_password");
            long receivedAt = GetLong(data, "received_at");
            long serverTime = GetLong(data, "server_time");
            int ttl = (int)GetLong(data, "ttl_seconds");
            int uid = (int)GetLong(data, "uid");
            bool imapOk = GetBool(data, "imap_connected");

            long localNow = ToUnixSeconds(DateTime.UtcNow);
            long offset = serverTime > 0 ? (serverTime - localNow) : 0;

            bool isNewFreshCode = false;
            if (status == "ready" && !string.IsNullOrEmpty(code) && uid > 0)
            {
                if (!_initialSyncDone)
                {
                    long age = serverTime > 0 ? (serverTime - receivedAt) : 999;
                    if (age >= 0 && age <= 60) isNewFreshCode = true;
                }
                else if (uid != _lastNotifiedUid)
                {
                    isNewFreshCode = true;
                }
                _lastNotifiedUid = uid;
            }
            _initialSyncDone = true;

            InvokeOnUi(() =>
            {
                bool changed = (_state.Code != code || _state.Status != status || _state.Uid != uid || _state.ImapConnected != imapOk);
                _serverClockOffsetSec = offset;
                _state.Attested = true;
                if (!string.IsNullOrEmpty(accountId)) _state.AccountId = accountId;
                _state.ImapConnected = imapOk;
                _state.Email = email;
                _state.LoginPassword = pwd;
                _state.Status = status;
                _state.Code = code;
                _state.ReceivedAt = receivedAt;
                _state.ServerTime = serverTime;
                _state.TtlSeconds = ttl > 0 ? ttl : 300;
                _state.Uid = uid;

                if (isNewFreshCode)
                {
                    SimpleLogger.Info("New OTP arrived (uid=" + uid + "); popping up card.");
                    ShowCard(120);
                    TriggerFlash();
                }
                else if (Visible || changed)
                {
                    RefreshUi();
                }
            });
        }

        private void PostStatusHint(bool attested, string hint)
        {
            InvokeOnUi(() =>
            {
                _state.Attested = attested;
                _state.StatusHint = hint;
                if (Visible) RefreshUi();
            });
        }

        private void InvokeOnUi(Action action)
        {
            if (IsDisposed || !IsHandleCreated) return;
            try { BeginInvoke(action); } catch { }
        }

        private static string HttpGetImds(string url, string imdsToken)
        {
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "GET";
            req.Proxy = null;
            req.Timeout = 5000;
            req.ReadWriteTimeout = 5000;
            if (!string.IsNullOrEmpty(imdsToken))
            {
                req.Headers["X-aliyun-ecs-metadata-token"] = imdsToken;
            }
            using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
            using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
            {
                return sr.ReadToEnd();
            }
        }

        private static string HttpGet(string url, string bearerToken, int timeoutMs, bool bypassProxy, out HttpStatusCode status)
        {
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "GET";
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = timeoutMs;
            if (bypassProxy) req.Proxy = null;
            if (!string.IsNullOrEmpty(bearerToken))
            {
                req.Headers["Authorization"] = "Bearer " + bearerToken;
            }
            return ExecuteRequest(req, out status);
        }

        private static string HttpPostJson(string url, string jsonBody, int timeoutMs, out HttpStatusCode status)
        {
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = "POST";
            req.ContentType = "application/json; charset=utf-8";
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = timeoutMs;
            byte[] bytes = Encoding.UTF8.GetBytes(jsonBody);
            req.ContentLength = bytes.Length;
            using (Stream reqStream = req.GetRequestStream())
            {
                reqStream.Write(bytes, 0, bytes.Length);
            }
            return ExecuteRequest(req, out status);
        }

        private static string ExecuteRequest(HttpWebRequest req, out HttpStatusCode status)
        {
            try
            {
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                {
                    status = resp.StatusCode;
                    return sr.ReadToEnd();
                }
            }
            catch (WebException wex)
            {
                HttpWebResponse errResp = wex.Response as HttpWebResponse;
                if (errResp != null)
                {
                    using (errResp)
                    using (StreamReader sr = new StreamReader(errResp.GetResponseStream(), Encoding.UTF8))
                    {
                        status = errResp.StatusCode;
                        return sr.ReadToEnd();
                    }
                }
                throw;
            }
        }

        private static string GetStr(Dictionary<string, object> d, string key)
        {
            object v;
            return (d != null && d.TryGetValue(key, out v) && v != null) ? Convert.ToString(v) : "";
        }

        private static long GetLong(Dictionary<string, object> d, string key)
        {
            object v;
            if (d == null || !d.TryGetValue(key, out v) || v == null) return 0;
            long n;
            return long.TryParse(Convert.ToString(v), out n) ? n : 0;
        }

        private static bool GetBool(Dictionary<string, object> d, string key)
        {
            object v;
            if (d == null || !d.TryGetValue(key, out v) || v == null) return false;
            bool b;
            return bool.TryParse(Convert.ToString(v), out b) && b;
        }

        private static long ToUnixSeconds(DateTime utc)
        {
            return (long)(utc - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
        }

        private static DateTime FromUnixSeconds(long seconds)
        {
            return new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(seconds);
        }
    }

    internal sealed class SilentAppContext : ApplicationContext
    {
        private readonly HelperPopupForm _form;
        public SilentAppContext(ClientConfig cfg, bool demoMode)
        {
            _form = new HelperPopupForm(cfg, demoMode);
        }
    }

    internal static class Program
    {
        [STAThread]
        public static int Main(string[] args)
        {
            try { NativeMethods.SetProcessDPIAware(); } catch { }
            ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | SecurityProtocolType.Tls12;
            ServicePointManager.DefaultConnectionLimit = 32;
            ServicePointManager.Expect100Continue = false;
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            bool demoMode = false;
            string configPath = null;
            for (int i = 0; i < args.Length; i++)
            {
                if (string.Equals(args[i], "--demo", StringComparison.OrdinalIgnoreCase))
                {
                    demoMode = true;
                }
                else if (string.Equals(args[i], "--config", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                {
                    configPath = args[++i];
                }
            }

            string mutexName = demoMode
                ? "Local\\SiemensVLabEigenHelper_Demo"
                : "Local\\SiemensVLabEigenHelper_Prod";

            bool createdNew;
            using (Mutex mutex = new Mutex(true, mutexName, out createdNew))
            {
                if (!createdNew) return 0;

                string exeDir = AppDomain.CurrentDomain.BaseDirectory;
                SimpleLogger.Init(exeDir);

                ClientConfig cfg;
                if (demoMode)
                {
                    cfg = new ClientConfig
                    {
                        account_id = "vlab01",
                        watch_processes = new[] { "EigenEngineeringAgent" },
                        auto_hide_seconds = 120,
                        post_copy_hide_seconds = 25
                    };
                }
                else
                {
                    if (string.IsNullOrEmpty(configPath))
                    {
                        configPath = Path.Combine(exeDir, "config.json");
                    }
                    if (!File.Exists(configPath))
                    {
                        SimpleLogger.Warn("Config not found: " + configPath);
                        return 1;
                    }
                    try
                    {
                        string raw = File.ReadAllText(configPath, Encoding.UTF8);
                        cfg = new JavaScriptSerializer().Deserialize<ClientConfig>(raw);
                        bool hasMaster = cfg != null && !string.IsNullOrWhiteSpace(cfg.master_token);
                        bool hasExplicit = cfg != null && !string.IsNullOrWhiteSpace(cfg.account_id) && !string.IsNullOrWhiteSpace(cfg.token);
                        if (cfg == null || string.IsNullOrWhiteSpace(cfg.server_url) || (!hasMaster && !hasExplicit))
                        {
                            SimpleLogger.Warn("Invalid config.json (need server_url and master_token or account_id+token).");
                            return 1;
                        }
                    }
                    catch (Exception ex)
                    {
                        SimpleLogger.Warn("Failed to load config.json: " + ex.Message);
                        return 1;
                    }
                }

                SimpleLogger.Info("Started EigenVLabHelper v3.3 (demo=" + demoMode + ").");
                Application.Run(new SilentAppContext(cfg, demoMode));
                return 0;
            }
        }
    }
}
