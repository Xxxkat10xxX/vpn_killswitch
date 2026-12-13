// VPN Kill Switch — блокирует запуск и сетевой доступ выбранного приложения,
// пока на устройстве нет заданного IP-адреса VPN.
// Язык: C# 5 (компилируется встроенным в Windows csc.exe из .NET Framework 4.x).

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: System.Reflection.AssemblyTitle("VPN Kill Switch")]
[assembly: System.Reflection.AssemblyProduct("VpnKillSwitch")]
[assembly: System.Reflection.AssemblyVersion("1.0.0.0")]
[assembly: System.Reflection.AssemblyFileVersion("1.0.0.0")]

namespace VpnKillSwitch
{
    // ------------------------------------------------------------------ константы
    static class Const
    {
        public const string AppName = "VpnKillSwitch";
        public const string TaskName = "VpnKillSwitch";
        public const string FwRule = "VpnKillSwitch";
        public const string IfeoRoot = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
        public const string RegRoot = @"SOFTWARE\VpnKillSwitch";
        public const string FilterPrefix = "VpnKillSwitch_";

        public static readonly string DataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), AppName);
        public static readonly string ConfigPath = Path.Combine(DataDir, "config.ini");
        public static readonly string LogPath = Path.Combine(DataDir, "log.txt");
        public static readonly string InstallDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), AppName);
        public static readonly string InstalledExe = Path.Combine(InstallDir, AppName + ".exe");
    }

    // ------------------------------------------------------------------ точка входа
    static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            string mode = args.Length > 0 ? args[0].ToLowerInvariant() : "";
            bool fromTask = args.Any(a => a.Equals("--task", StringComparison.OrdinalIgnoreCase));

            // Сюда попадаем через IFEO, когда кто-то пытается запустить заблокированный exe.
            if (mode == "--blocked") { Blocked.Show(args); return 0; }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            // Двойной щелчок по exe, который ещё не установлен (лежит в «Загрузках», на флешке и т. п.) = установка.
            if (mode == "" && !Application.ExecutablePath.Equals(Const.InstalledExe, StringComparison.OrdinalIgnoreCase))
                mode = "--install";

            if (mode == "--install") return Installer.Install();
            if (mode == "--uninstall") return Installer.Uninstall();

            // Ярлык в меню «Пуск» / поиск Windows / повторный запуск установленного exe — открыть окно
            if (mode == "--settings" || mode == "") return Ipc.OpenSettings();

            bool show = args.Any(a => a.Equals("--show", StringComparison.OrdinalIgnoreCase));

            if (!Util.IsAdmin())
            {
                // Из Планировщика без прав администратора — не спамим запросом UAC каждую минуту
                if (fromTask) { Log.Write("Запуск из задачи без прав администратора — защита не может работать. Пользователю нужны права администратора."); return 4; }
                return Util.RelaunchElevated("--run" + (show ? " --show" : "")) ? 0 : 1;
            }

            // Сторож: отдельный маленький процесс, сразу перезапускает основной, если его закрыли
            if (mode == "--watchdog") return Watchdog.Run(args);

            bool created;
            using (var mtx = new Mutex(true, @"Global\VpnKillSwitch_Main", out created))
            {
                if (!created) { if (show) Ipc.Signal(); return 0; } // уже запущен

                Application.SetUnhandledExceptionMode(UnhandledExceptionMode.ThrowException);
                AppDomain.CurrentDomain.UnhandledException += (s, e) =>
                {
                    Log.Write("FATAL: " + e.ExceptionObject);
                    // fail-closed: перед падением оставляем приложение заблокированным
                    if (KillSwitch.Instance != null) KillSwitch.Instance.EmergencyLock();
                    Environment.Exit(3); // планировщик перезапустит процесс
                };

                Log.Write("=== старт, PID " + Process.GetCurrentProcess().Id);
                var ks = new KillSwitch();
                Ipc.Listen(ks);            // открытие окна по ярлыку из «Пуска»
                Watchdog.Guard();          // сторож и наблюдение за ним
                if (show) ks.ShowSettings();
                Application.Run(ks);
                GC.KeepAlive(mtx);
            }
            return 0;
        }
    }

    // ------------------------------------------------------------------ конфигурация
    class Config
    {
        public List<string> Targets = new List<string>();
        public List<string> TargetNames = new List<string>();
        public List<IPAddress> AllowedIPs = new List<IPAddress>();
        public string Adapter = "";
        public List<IPAddress> PublicIPs = new List<IPAddress>();
        public List<string> PublicIPCheckUrls = new List<string> { "https://api.ipify.org", "https://icanhazip.com", "https://ifconfig.me/ip" };
        public int PublicIPIntervalSec = 10;
        public bool RequireDefaultRoute = true;
        public IPAddress RouteCheckHost = IPAddress.Parse("1.1.1.1");
        public bool Firewall = true;
        public bool KillDescendants = true;
        public bool FileLock = true;
        public int PollMs = 1000;
        public int UnlockDelayMs = 1500;
        public double NotifySeconds = 2;
        public bool LockOnWinL = true;
        public List<string> Errors = new List<string>();

        public const string Template =
@"# ================= VPN Kill Switch =================
# После правки: значок в трее -> ""Применить настройки"".

# IP-адрес, который должен быть у устройства, когда VPN подключён
# Это адрес VPN-АДАПТЕРА из ipconfig (обычно частный: 10.x / 172.16-31.x / 192.168.x),
# а НЕ внешний IP VPN-сервера, который показывают сайты ""мой IP"". Можно несколько через запятую.
# Пример: AllowedIP=10.8.0.2
AllowedIP=

# (необязательно) Имя или описание VPN-адаптера (ipconfig / ncpa.cpl). Если задано, IP должен быть
# именно на этом адаптере — защита от совпадения адреса на другом интерфейсе.
Adapter=

# (необязательно) ВНЕШНИЙ IP, с которым устройство выходит в интернет через VPN
# (то, что показывают сайты ""мой IP""). Можно несколько через запятую.
# Проверяется HTTP-запросом к сервисам ниже (напрямую, мимо системного прокси)
# сразу при любом изменении сети, после сна и каждые PublicIPIntervalSec секунд.
# Если сервисы недоступны или IP другой — блокировка.
PublicIP=
PublicIPCheckUrl=https://api.ipify.org;https://icanhazip.com;https://ifconfig.me/ip
PublicIPIntervalSec=10

# Что блокировать. Папка = все .exe внутри неё (рекурсивно), либо путь к .exe,
# либо просто имя exe без пути (например CalculatorApp.exe) — тогда блокируется exe
# с таким именем в любой папке (нужно для приложений из Microsoft Store).
# Имя процесса смотрите в Диспетчере задач -> Подробности.
# Несколько значений — через ; или несколькими строками Target=
# Пример: Target=C:\Program Files\ExampleApp
Target=

# Блокировать ВСЕ процессы с таким именем, как в Диспетчере задач (вкладка ""Процессы"").
# Сравнивается с описанием файла, названием продукта и именем exe; регистр не важен,
# можно шаблоны: * — любые символы, ? — один символ. Несколько — через ; или строками TargetName=
# Примеры: TargetName=Telegram Desktop    TargetName=Google Chrome    TargetName=*Discord*
# Процессы из папки Windows по этому правилу не блокируются (защита от слишком общих шаблонов).
# Найденные exe запоминаются: для них тоже включаются запрет запуска и правила брандмауэра.
TargetName=

# Требовать, чтобы маршрут в интернет (к RouteCheckHost) шёл через интерфейс с AllowedIP.
RequireDefaultRoute=true
RouteCheckHost=1.1.1.1

# Правила брандмауэра Windows: сетевой трафик таргета разрешён ТОЛЬКО с адреса AllowedIP.
# Работают на уровне ядра, даже если сама программа не запущена.
Firewall=true

# При блокировке завершать также все процессы, порождённые таргетом
# (в т.ч. сторонние, например открытый им браузер).
KillDescendants=true

# Запрет запуска на уровне файла: в права exe добавляется ""Запретить выполнение — Все"".
# Windows не может создать процесс никаким способом (в т.ч. приложения из Microsoft Store,
# на которые запрет через реестр не действует). При разблокировке запрет снимается.
FileLock=true

# Интервал резервного опроса сети (мс). Основная реакция — по событию смены адреса.
PollMs=1000
# Сколько VPN должен быть стабильно активен перед разблокировкой (мс).
UnlockDelayMs=1500

# Через сколько секунд скрывать уведомления Windows от программы (0 = не показывать вообще).
NotifySeconds=2

# Блокировать доступ при блокировке экрана (Win+L). После входа доступ откроется
# только после повторной проверки IP (локального и внешнего, если задан PublicIP).
LockOnWinL=true
";

        public static Config Load()
        {
            var c = new Config();
            if (!File.Exists(Const.ConfigPath))
            {
                Directory.CreateDirectory(Const.DataDir);
                File.WriteAllText(Const.ConfigPath, Template, Encoding.UTF8);
            }
            string text = ReadText(Const.ConfigPath);
            try { c.Added = AddMissingKeys(Const.ConfigPath, ref text); }
            catch (Exception ex) { c.Errors.Add("не удалось дописать недостающие параметры: " + ex.Message); }

            foreach (string raw in text.Split(new[] { "\r\n", "\n" }, StringSplitOptions.None))
            {
                string line = raw.Trim();
                if (line.Length == 0 || line.StartsWith("#") || line.StartsWith(";")) continue;
                int eq = line.IndexOf('=');
                if (eq <= 0) continue;
                string key = line.Substring(0, eq).Trim().ToLowerInvariant();
                string val = line.Substring(eq + 1).Trim();
                switch (key)
                {
                    case "allowedip":
                        foreach (string s in val.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
                        {
                            IPAddress ip;
                            if (IPAddress.TryParse(s, out ip)) c.AllowedIPs.Add(ip);
                            else c.Errors.Add("неверный AllowedIP: " + s);
                        }
                        break;
                    case "targetname":
                        foreach (string s in val.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
                        {
                            string p = s.Trim().Trim('"');
                            if (p.Replace("*", "").Replace("?", "").Trim().Length < 3)
                                c.Errors.Add("TargetName=" + p + " слишком общий шаблон (нужно минимум 3 обычных символа), пропущен");
                            else c.TargetNames.Add(p);
                        }
                        break;
                    case "target":
                        foreach (string s in val.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
                            if (s.Trim().Length > 0) c.Targets.Add(s.Trim().Trim('"'));
                        break;
                    case "adapter": c.Adapter = val.Trim('"'); break;
                    case "publicip":
                        foreach (string s in val.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
                        {
                            IPAddress pip;
                            if (IPAddress.TryParse(s, out pip)) c.PublicIPs.Add(pip);
                            else c.Errors.Add("неверный PublicIP: " + s);
                        }
                        break;
                    case "publicipcheckurl":
                        var urls = val.Split(new[] { ';', ',', ' ' }, StringSplitOptions.RemoveEmptyEntries)
                                      .Where(u => u.StartsWith("http", StringComparison.OrdinalIgnoreCase)).ToList();
                        if (urls.Count > 0) c.PublicIPCheckUrls = urls;
                        break;
                    case "publicipintervalsec": c.PublicIPIntervalSec = Math.Max(3, ParseInt(val, 10)); break;
                    case "requiredefaultroute": c.RequireDefaultRoute = ParseBool(val, true); break;
                    case "routecheckhost":
                        IPAddress h;
                        if (IPAddress.TryParse(val, out h) && h.AddressFamily == AddressFamily.InterNetwork)
                        {
                            byte[] b = h.GetAddressBytes();
                            bool priv = b[0] == 10 || b[0] == 127 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                                        (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254);
                            if (priv) c.Errors.Add("RouteCheckHost=" + val + " — локальный адрес, проверка маршрута бессмысленна; используется 1.1.1.1");
                            else c.RouteCheckHost = h;
                        }
                        break;
                    case "firewall": c.Firewall = ParseBool(val, true); break;
                    case "killdescendants": c.KillDescendants = ParseBool(val, true); break;
                    case "filelock": c.FileLock = ParseBool(val, true); break;
                    case "pollms": c.PollMs = Math.Max(250, ParseInt(val, 1000)); break;
                    case "unlockdelayms": c.UnlockDelayMs = Math.Max(0, ParseInt(val, 1500)); break;
                    case "notifyseconds":
                        double ns;
                        if (double.TryParse(val.Replace(',', '.'), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out ns))
                            c.NotifySeconds = Math.Max(0, Math.Min(60, ns));
                        break;
                    case "lockonwinl": c.LockOnWinL = ParseBool(val, true); break;
                }
            }
            return c;
        }

        public List<string> Added = new List<string>();

        /// <summary>Записывает значения в config.ini: меняет только строки "Ключ=…", комментарии и порядок сохраняются.
        /// Повторяющиеся строки одного ключа (например несколько Target=) сводятся в одну.</summary>
        public static void Save(IDictionary<string, string> values)
        {
            Load(); // создать файл и дописать недостающие ключи
            SaveTo(Const.ConfigPath, values);
        }

        static void SaveTo(string path, IDictionary<string, string> values)
        {
            var lines = ReadText(path).Split(new[] { "\r\n", "\n" }, StringSplitOptions.None).ToList();
            var map = values.ToDictionary(kv => kv.Key.ToLowerInvariant(), kv => kv);
            var done = new HashSet<string>();
            for (int i = 0; i < lines.Count; i++)
            {
                string key = KeyOf(lines[i]);
                if (key == null || !map.ContainsKey(key)) continue;
                if (done.Contains(key)) { lines.RemoveAt(i); i--; continue; }
                int eq = lines[i].IndexOf('=');
                lines[i] = lines[i].Substring(0, eq).Trim() + "=" + map[key].Value;
                done.Add(key);
            }
            while (lines.Count > 0 && lines[lines.Count - 1].Trim().Length == 0) lines.RemoveAt(lines.Count - 1);
            foreach (var kv in map) if (!done.Contains(kv.Key)) lines.Add(kv.Value.Key + "=" + kv.Value.Value);
            File.WriteAllText(path, string.Join("\r\n", lines) + "\r\n", new UTF8Encoding(true));
        }

        static string KeyOf(string line)
        {
            string t = line.Trim();
            if (t.Length == 0 || t.StartsWith("#") || t.StartsWith(";")) return null;
            int eq = t.IndexOf('=');
            return eq <= 0 ? null : t.Substring(0, eq).Trim().ToLowerInvariant();
        }

        /// <summary>Дописывает в конец файла параметры из шаблона, которых в нём нет, вместе с их комментариями.
        /// Существующие строки и значения не трогает. Возвращает список добавленных ключей.</summary>
        static List<string> AddMissingKeys(string path, ref string text)
        {
            string[] lines = text.Split(new[] { "\r\n", "\n" }, StringSplitOptions.None);
            var present = new HashSet<string>(lines.Select(KeyOf).Where(k => k != null));

            var add = new List<string>();
            var addedKeys = new List<string>();
            var comments = new List<string>();      // комментарии непосредственно перед ключом
            var groupComments = new List<string>(); // комментарии группы (ключи без пустой строки между ними)
            bool groupEmitted = false;

            foreach (string line in Template.Split(new[] { "\r\n", "\n" }, StringSplitOptions.None))
            {
                string t = line.Trim();
                if (t.Length == 0) { comments.Clear(); groupComments.Clear(); groupEmitted = false; continue; }
                if (t.StartsWith("#")) { comments.Add(line); continue; }
                string key = KeyOf(line);
                if (key == null) continue;

                if (groupComments.Count == 0 && comments.Count > 0) { groupComments.AddRange(comments); comments.Clear(); groupEmitted = false; }

                if (!present.Contains(key))
                {
                    if (!groupEmitted || comments.Count > 0) add.Add(""); // параметры одной группы — без пустой строки
                    if (!groupEmitted) { add.AddRange(groupComments); groupEmitted = true; }
                    add.AddRange(comments);
                    add.Add(line);
                    addedKeys.Add(line.Substring(0, line.IndexOf('=')));
                }
                comments.Clear();
            }
            if (addedKeys.Count == 0) return addedKeys;

            text = text.TrimEnd() + "\r\n\r\n# ---- добавлено автоматически " + DateTime.Now.ToString("yyyy-MM-dd HH:mm") + " ----" +
                   string.Join("\r\n", add) + "\r\n";
            File.WriteAllText(path, text, new UTF8Encoding(true));
            return addedKeys;
        }

        /// <summary>Читает файл как UTF-8 (с BOM или без), а если это не UTF-8 — как ANSI (Windows-1251),
        /// чтобы кириллица работала при любом варианте сохранения в Блокноте.</summary>
        public static string ReadText(string path)
        {
            byte[] b = File.ReadAllBytes(path);
            if (b.Length >= 2 && b[0] == 0xFF && b[1] == 0xFE) return Encoding.Unicode.GetString(b, 2, b.Length - 2);
            if (b.Length >= 2 && b[0] == 0xFE && b[1] == 0xFF) return Encoding.BigEndianUnicode.GetString(b, 2, b.Length - 2);
            int start = (b.Length >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF) ? 3 : 0;
            try { return new UTF8Encoding(false, true).GetString(b, start, b.Length - start); }
            catch (DecoderFallbackException) { return Encoding.Default.GetString(b); }
        }

        static bool ParseBool(string s, bool def)
        {
            s = s.ToLowerInvariant();
            if (s == "1" || s == "true" || s == "yes" || s == "да") return true;
            if (s == "0" || s == "false" || s == "no" || s == "нет") return false;
            return def;
        }
        static int ParseInt(string s, int def) { int v; return int.TryParse(s, out v) ? v : def; }
    }

    // ------------------------------------------------------------------ основная логика
    class KillSwitch : ApplicationContext
    {
        public static KillSwitch Instance;

        Config cfg;
        volatile List<string> exes = new List<string>();
        volatile HashSet<string> exeSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        volatile List<string> dirs = new List<string>();

        volatile bool locked = true;      // по умолчанию — заблокировано
        bool lidClosed;
        bool sessionLocked;
        string reason = "запуск";
        string vpnIp = "";
        DateTime? okSince;
        int tick;
        DateTime lastBalloon = DateTime.MinValue;

        readonly string debuggerCmd;
        readonly Control ui;
        readonly NotifyIcon tray;
        readonly ToolStripMenuItem statusItem;
        readonly Icon iconLocked, iconOpen;
        readonly ProcessGuard guard;
        readonly PublicIpChecker pub;
        readonly PowerWindow power;
        readonly System.Windows.Forms.Timer timer;
        readonly System.Windows.Forms.Timer rescanTimer;
        readonly List<FileSystemWatcher> watchers = new List<FileSystemWatcher>();
        readonly object fwLock = new object();

        public KillSwitch()
        {
            Instance = this;
            ui = new Control();
            IntPtr forceHandle = ui.Handle; // для BeginInvoke из других потоков

            debuggerCmd = "\"" + Application.ExecutablePath + "\" --blocked";

            iconLocked = Util.MakeIcon(Color.FromArgb(215, 45, 45), true);
            iconOpen = Util.MakeIcon(Color.FromArgb(40, 170, 70), false);

            var menu = new ContextMenuStrip();
            statusItem = new ToolStripMenuItem("...") { Enabled = false };
            menu.Items.Add(statusItem);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Проверить сейчас", null, (s, e) =>
            {
                var p = SelfCheck(true);
                okSince = null; Evaluate();
                Balloon(p.Count == 0 ? "Самопроверка пройдена. " + StatusText() : "Исправлено: " + string.Join("; ", p), ToolTipIcon.Info, true);
            });
            var settingsItem = new ToolStripMenuItem("Настройки…", null, (s, e) => ShowSettings());
            settingsItem.Font = new Font(settingsItem.Font, FontStyle.Bold);
            menu.Items.Add(settingsItem);
            menu.Items.Add("Журнал", null, (s, e) => Util.StartNoWait("notepad.exe", "\"" + Const.LogPath + "\""));

            tray = new NotifyIcon { Icon = iconLocked, Text = "VPN Kill Switch", ContextMenuStrip = menu, Visible = true };
            tray.DoubleClick += (s, e) => ShowSettings();

            guard = new ProcessGuard(IsTarget, () => locked, () => cfg != null && cfg.KillDescendants, OnKilled);
            pub = new PublicIpChecker(() => cfg, OnPublicResult);

            rescanTimer = new System.Windows.Forms.Timer { Interval = 1500 };
            rescanTimer.Tick += (s, e) => { rescanTimer.Stop(); Rescan(); };

            LoadConfig();          // сразу ставит блокировку
            guard.Start();
            guard.Sweep();

            power = new PowerWindow(OnLid, OnSuspend, OnResume, OnSessionLock);

            // При любом изменении сети: мгновенная локальная проверка + немедленная перепроверка внешнего IP
            NetworkChange.NetworkAddressChanged += (s, e) => Post(OnNetworkChanged);
            NetworkChange.NetworkAvailabilityChanged += (s, e) => Post(OnNetworkChanged);

            timer = new System.Windows.Forms.Timer { Interval = cfg.PollMs };
            timer.Tick += OnTick;
            timer.Start();

            Evaluate();
        }

        // ---------- конфигурация и таргеты
        void LoadConfig()
        {
            try { cfg = Config.Load(); }
            catch (Exception ex) { Log.Write("Ошибка чтения конфига: " + ex.Message); if (cfg == null) cfg = new Config(); }
            foreach (string e in cfg.Errors) Log.Write("Конфиг: " + e);
            if (cfg.Added.Count > 0) Log.Write("Конфиг: дописаны недостающие параметры: " + string.Join(", ", cfg.Added));
            if (timer != null) timer.Interval = cfg.PollMs;

            namePatterns = cfg.TargetNames.Select(p => new System.Text.RegularExpressions.Regex(
                "^" + System.Text.RegularExpressions.Regex.Escape(p).Replace("\\*", ".*").Replace("\\?", ".") + "$",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant)).ToList();
            lock (matchCache) matchCache.Clear();
            FileLock.Enabled = cfg.FileLock;
            ScanTargets();
            LearnFromRunning();
            locked = true; okSince = null; reason = "применение настроек";
            pub.Reset("внешний IP ещё не проверен");
            if (cfg.PublicIPs.Count > 0) pub.CheckAsync();
            try { Ifeo.Cleanup(exes); Ifeo.Apply(exes, true, debuggerCmd); }
            catch (Exception ex) { Log.Write("IFEO: " + ex.Message); }
            guard.Sweep();
            SetupWatchers();
            SyncFirewallAsync();
            Log.Write("Настройки: IP=" + string.Join(",", cfg.AllowedIPs) + "; PublicIP=" + string.Join(",", cfg.PublicIPs) +
                      "; таргетов exe=" + exes.Count + " (exe по имени: " + string.Join(",", names) + ")" +
                      "; TargetName=" + string.Join(";", cfg.TargetNames) +
                      "; папок=" + dirs.Count + "; firewall=" + cfg.Firewall);
            UpdateTray();
        }

        void ScanTargets()
        {
            var ex = new List<string>();
            var ds = new List<string>();
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\');
            string self = Application.ExecutablePath;

            var nm = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string t in cfg.Targets)
            {
                // Только имя exe без пути (например CalculatorApp.exe) — блокируется в любом месте диска.
                // Нужно для приложений из Microsoft Store, у которых путь меняется при каждом обновлении.
                if (t.IndexOfAny(new[] { '\\', '/', ':' }) < 0 && t.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                {
                    if (CriticalExes.Contains(t) || t.Equals(Const.AppName + ".exe", StringComparison.OrdinalIgnoreCase))
                        Log.Write("Опасный Target пропущен: " + t);
                    else { nm.Add(t); ex.Add(t); }
                    continue;
                }

                string full;
                try { full = Path.GetFullPath(Environment.ExpandEnvironmentVariables(t)).TrimEnd('\\'); }
                catch { Log.Write("Неверный путь Target: " + t); continue; }

                bool isExe = full.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !Directory.Exists(full);
                bool inWin = full.Equals(win, StringComparison.OrdinalIgnoreCase) ||
                             full.StartsWith(win + "\\", StringComparison.OrdinalIgnoreCase);

                // Папки внутри Windows и корни дисков запрещены целиком; отдельный exe из Windows — можно,
                // кроме системно-критичных процессов.
                if (full.Length <= 3 || (inWin && !isExe) ||
                    (isExe && CriticalExes.Contains(Path.GetFileName(full))) ||
                    full.StartsWith(Const.InstallDir, StringComparison.OrdinalIgnoreCase))
                {
                    Log.Write("Опасный Target пропущен: " + full);
                    continue;
                }

                if (isExe)
                    ex.Add(full);
                else
                {
                    ds.Add(full);
                    if (Directory.Exists(full)) ex.AddRange(Util.FindExes(full));
                }
            }
            // exe, найденные ранее по TargetName: оставляем только существующие и всё ещё подходящие под шаблоны
            List<string> keepLearned;
            lock (learned)
            {
                keepLearned = learned.Where(p => File.Exists(p) && (MatchesName(p) || nm.Contains(Path.GetFileName(p)))).ToList();
                if (keepLearned.Count != learned.Count) { learned.Clear(); learned.UnionWith(keepLearned); SaveLearned(); }
            }
            ex.AddRange(keepLearned);

            var list = ex.Where(p => !p.Equals(self, StringComparison.OrdinalIgnoreCase))
                         .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            exeSet = new HashSet<string>(list, StringComparer.OrdinalIgnoreCase);
            names = nm;
            dirs = ds;
            exes = list;
        }

        volatile HashSet<string> names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        static readonly HashSet<string> CriticalExes = new HashSet<string>(new[]
        {
            "explorer.exe", "svchost.exe", "csrss.exe", "winlogon.exe", "lsass.exe", "services.exe", "smss.exe",
            "wininit.exe", "dwm.exe", "conhost.exe", "sihost.exe", "ctfmon.exe", "fontdrvhost.exe", "taskhostw.exe",
            "runtimebroker.exe", "userinit.exe", "logonui.exe", "consent.exe", "dllhost.exe", "rundll32.exe"
        }, StringComparer.OrdinalIgnoreCase);

        bool IsTarget(string path)
        {
            if (exeSet.Contains(path)) return true;
            // exe по имени: запоминаем путь, чтобы и на него ставился запрет выполнения файла
            if (names.Count > 0 && names.Contains(Path.GetFileName(path))) { Learn(path); return true; }
            foreach (string d in dirs)
                if (path.StartsWith(d + "\\", StringComparison.OrdinalIgnoreCase)) return true;
            if (MatchesName(path)) { Learn(path); return true; }
            return false;
        }

        // ---------- таргеты по имени из Диспетчера задач (TargetName)
        volatile List<System.Text.RegularExpressions.Regex> namePatterns = new List<System.Text.RegularExpressions.Regex>();
        readonly Dictionary<string, bool> matchCache = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        readonly HashSet<string> learned = new HashSet<string>(LoadLearned(), StringComparer.OrdinalIgnoreCase);
        static readonly string WinDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";

        bool MatchesName(string path)
        {
            var pats = namePatterns;
            if (pats.Count == 0) return false;
            bool r;
            lock (matchCache) if (matchCache.TryGetValue(path, out r)) return r;

            r = false;
            string file = Path.GetFileName(path);
            if (!path.StartsWith(WinDir, StringComparison.OrdinalIgnoreCase) &&
                !path.StartsWith(Const.InstallDir + "\\", StringComparison.OrdinalIgnoreCase) &&
                !CriticalExes.Contains(file))
            {
                var cand = new List<string> { file, Path.GetFileNameWithoutExtension(path) };
                try
                {
                    var vi = FileVersionInfo.GetVersionInfo(path);   // то, что Диспетчер задач показывает как имя процесса
                    if (!string.IsNullOrEmpty(vi.FileDescription)) cand.Add(vi.FileDescription.Trim());
                    if (!string.IsNullOrEmpty(vi.ProductName)) cand.Add(vi.ProductName.Trim());
                }
                catch { }
                // Приложения из Microsoft Store: Диспетчер задач показывает локализованное имя
                // из AppxManifest.xml (например «Калькулятор»), а в exe записано английское
                cand.AddRange(PackageNames.Get(path));
                r = cand.Any(c => pats.Any(p => p.IsMatch(c)));
            }
            lock (matchCache) { if (matchCache.Count > 5000) matchCache.Clear(); matchCache[path] = r; }
            return r;
        }

        void Learn(string path)
        {
            if (exeSet.Contains(path)) return;
            lock (learned) { if (!learned.Add(path)) return; SaveLearned(); }
            Log.Write("Найден таргет по имени: " + path);
            Post(ScheduleRescan);   // добавит exe в IFEO и брандмауэр
        }

        void LearnFromRunning()
        {
            if (namePatterns.Count == 0) return;
            foreach (var p in Native.Snapshot())
            {
                string path = Native.GetPath(p[0]);
                if (path != null && MatchesName(path)) Learn(path);
            }
        }

        static string[] LoadLearned()
        {
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(Const.RegRoot))
                    return (k == null ? null : k.GetValue("Learned") as string[]) ?? new string[0];
            }
            catch { return new string[0]; }
        }

        void SaveLearned()
        {
            try
            {
                using (var k = Registry.LocalMachine.CreateSubKey(Const.RegRoot))
                    k.SetValue("Learned", learned.ToArray(), RegistryValueKind.MultiString);
            }
            catch (Exception ex) { Log.Write("Сохранение найденных таргетов: " + ex.Message); }
        }

        void SetupWatchers()
        {
            foreach (var w in watchers) w.Dispose();
            watchers.Clear();
            foreach (string d in dirs)
            {
                if (!Directory.Exists(d)) continue;
                try
                {
                    var w = new FileSystemWatcher(d, "*.exe") { IncludeSubdirectories = true, NotifyFilter = NotifyFilters.FileName };
                    w.Created += (s, e) => Post(ScheduleRescan);
                    w.Renamed += (s, e) => Post(ScheduleRescan);
                    w.EnableRaisingEvents = true;
                    watchers.Add(w);
                }
                catch (Exception ex) { Log.Write("FileSystemWatcher " + d + ": " + ex.Message); }
            }
        }

        void ScheduleRescan() { rescanTimer.Stop(); rescanTimer.Start(); }

        void Rescan()
        {
            ScanTargets();
            try { Ifeo.Cleanup(exes); Ifeo.Apply(exes, locked, debuggerCmd); }
            catch (Exception ex) { Log.Write("IFEO: " + ex.Message); }
            SyncFirewallAsync();
            if (locked) guard.Sweep();
            Log.Write("Пересканированы таргеты: exe=" + exes.Count);
        }

        void SyncFirewallAsync()
        {
            // правила брандмауэра завязаны на локальный адрес туннеля, без AllowedIP они бы заблокировали всё
            var e = exes.Where(x => x.Contains("\\")).ToList(); // правилу брандмауэра нужен полный путь
            var ips = cfg.AllowedIPs; bool on = cfg.Firewall && cfg.AllowedIPs.Count > 0;
            ThreadPool.QueueUserWorkItem(_ =>
            {
                lock (fwLock)
                {
                    try { Fw.Sync(e, ips, on); }
                    catch (Exception ex) { Log.Write("Брандмауэр: " + ex.Message); }
                }
            });
        }

        // ---------- основной цикл
        void OnNetworkChanged()
        {
            Evaluate();
            if (cfg.PublicIPs.Count > 0 && !lidClosed) pub.CheckAsync();
        }

        void OnPublicResult()
        {
            Post(() =>
            {
                if (pub.Changed) Log.Write("Внешний IP: " + (pub.Ok ? pub.Ip + " — OK" : pub.Why));
                Evaluate();
            });
        }

        void OnTick(object s, EventArgs e)
        {
            tick++;
            if (cfg.PublicIPs.Count > 0 && !lidClosed &&
                (DateTime.UtcNow - pub.LastStart).TotalSeconds >= cfg.PublicIPIntervalSec) pub.CheckAsync();
            Evaluate();
            if (locked && tick % 5 == 0) guard.Sweep();   // страховка, если WMI пропустил событие
            if (tick % 30 == 0) SelfCheck(false);
        }

        void Evaluate()
        {
            string why = "", ip = "";
            bool ok = true;
            if (lidClosed) { ok = false; why = "крышка закрыта"; }
            else if (sessionLocked) { ok = false; why = "экран заблокирован (Win+L)"; }
            else if (cfg.AllowedIPs.Count == 0 && cfg.PublicIPs.Count == 0) { ok = false; why = "не задан ни AllowedIP, ни PublicIP"; }
            else
            {
                // 1) локальный адрес туннеля — мгновенная проверка, реагирует на события сети
                if (cfg.AllowedIPs.Count > 0) ok = Net.Check(cfg, out why, out ip);
                // 2) внешний IP, с которым устройство реально выходит в интернет
                if (ok && cfg.PublicIPs.Count > 0)
                {
                    if (!pub.Ok) { ok = false; why = pub.Why; }
                    else ip = pub.Ip;
                }
            }

            if (!ok)
            {
                okSince = null;
                if (!locked) Lock(why);
                else if (why != reason) { reason = why; UpdateTray(); }
                return;
            }

            vpnIp = ip;
            if (!locked) return;
            if (okSince == null) okSince = DateTime.UtcNow;
            if ((DateTime.UtcNow - okSince.Value).TotalMilliseconds >= cfg.UnlockDelayMs) Unlock();
            else if (reason != "VPN найден, проверка стабильности") { reason = "VPN найден, проверка стабильности"; UpdateTray(); }
        }

        void Lock(string why)
        {
            bool wasOpen = !locked;
            locked = true;                         // 1) монитор процессов сразу начинает убивать новые
            int n = guard.Sweep();                 // 2) СНАЧАЛА завершаем запущенное (важно при закрытии крышки:
                                                   //    до перехода в ждущий режим остаются считанные секунды)
            try { Ifeo.Apply(exes, true, debuggerCmd); }  // 3) запрет запуска (IFEO + права на файл)
            catch (Exception ex) { Log.Write("IFEO lock: " + ex.Message); }
            n += guard.Sweep();                    // 4) добиваем то, что успело стартовать между шагами
            reason = why;
            Log.Write("БЛОКИРОВКА: " + why + (n > 0 ? "; завершено процессов: " + n : ""));
            UpdateTray();
            if (wasOpen) Balloon("Заблокировано: " + why, ToolTipIcon.Warning, true);
        }

        void Unlock()
        {
            try { Ifeo.Apply(exes, false, debuggerCmd); }
            catch (Exception ex) { Log.Write("IFEO unlock: " + ex.Message); reason = "ошибка снятия блокировки"; UpdateTray(); return; }
            locked = false;
            reason = "";
            Log.Write("Разблокировано, VPN " + vpnIp);
            UpdateTray();
            Balloon("VPN активен (" + vpnIp + "), запуск разрешён", ToolTipIcon.Info, true);
        }

        public void EmergencyLock()
        {
            try { locked = true; Ifeo.Apply(exes, true, debuggerCmd); guard.Sweep(); } catch { }
        }

        // ---------- самопроверка
        List<string> SelfCheck(bool full)
        {
            var problems = new List<string>();
            if (!guard.Alive)
            {
                guard.Start();
                if (guard.Alive) problems.Add("перезапущен монитор процессов");
                else if (full) problems.Add("монитор процессов не запускается (см. журнал)");
            }
            try { if (Ifeo.Apply(exes, locked, debuggerCmd)) problems.Add("восстановлены записи IFEO"); }
            catch (Exception ex) { problems.Add("IFEO: " + ex.Message); }
            if (!timer.Enabled) { timer.Start(); problems.Add("перезапущен таймер"); }
            tray.Visible = true;
            guard.Prune();

            if (full)
            {
                power.Register();
                SetupWatchers();
                lock (fwLock) { try { Fw.ResetSigIfMissing(); } catch { } }
                SyncFirewallAsync();
                ThreadPool.QueueUserWorkItem(_ =>
                {
                    try
                    {
                        if (!Installer.TaskExists())
                        {
                            bool ok = Installer.CreateTask(Application.ExecutablePath, WindowsIdentity.GetCurrent().Name);
                            Log.Write("Задача автозапуска отсутствовала, пересоздана: " + ok);
                        }
                        if (!File.Exists(Installer.ShortcutPath) && Application.ExecutablePath.Equals(Const.InstalledExe, StringComparison.OrdinalIgnoreCase))
                        {
                            Installer.CreateShortcut(Application.ExecutablePath);
                            Log.Write("Ярлык в меню «Пуск» восстановлен");
                        }
                    }
                    catch (Exception ex) { Log.Write("Проверка задачи: " + ex.Message); }
                });
            }
            if (full || problems.Count > 0)
                Log.Write("Самопроверка" + (full ? " (полная)" : "") + ": " + (problems.Count == 0 ? "OK" : string.Join("; ", problems)));
            return problems;
        }

        // ---------- питание / крышка
        void OnLid(bool open)
        {
            if (!open)
            {
                lidClosed = true;
                pub.Reset("внешний IP не проверен после закрытия крышки");
                Lock("крышка закрыта");
            }
            else if (lidClosed)
            {
                lidClosed = false;
                Log.Write("Крышка открыта — самопроверка");
                var p = SelfCheck(true);
                okSince = null;
                if (cfg.PublicIPs.Count > 0) pub.CheckAsync();
                Evaluate();
                Balloon(p.Count == 0 ? "Крышка открыта: защита активна" : "Крышка открыта, исправлено: " + string.Join("; ", p), ToolTipIcon.Info, true);
            }
        }

        void OnSessionLock(bool isLocked)
        {
            if (isLocked)
            {
                if (!cfg.LockOnWinL) return;
                Log.Write("Экран заблокирован (Win+L)");
                sessionLocked = true;
                pub.Reset("внешний IP не проверен после блокировки экрана");
                Lock("экран заблокирован (Win+L)");
            }
            else if (sessionLocked)
            {
                Log.Write("Экран разблокирован — повторная проверка IP");
                sessionLocked = false;
                okSince = null;                       // заново выдержать UnlockDelayMs
                pub.Reset("проверка внешнего IP после входа");
                if (cfg.PublicIPs.Count > 0) pub.CheckAsync();
                Evaluate();                           // доступ откроется только после успешной проверки
            }
        }

        void OnSuspend() { pub.Reset("внешний IP не проверен после сна"); Lock("сон / гибернация"); }

        void OnResume()
        {
            Log.Write("Выход из сна — самопроверка");
            SelfCheck(true);
            okSince = null;
            pub.Reset("внешний IP не проверен после сна");
            if (cfg.PublicIPs.Count > 0) pub.CheckAsync();
            Evaluate();
        }

        void OnKilled(string path)
        {
            Post(() => Balloon("Запуск заблокирован: " + Path.GetFileName(path), ToolTipIcon.Warning, false));
        }

        // ---------- UI
        void Post(Action a)
        {
            try { if (!ui.IsDisposed) ui.BeginInvoke(a); } catch { }
        }

        // ---------- для окна настроек
        SettingsUi settings;
        public bool IsLocked { get { return locked; } }
        public string Reason { get { return reason; } }
        public string VpnIp { get { return vpnIp; } }
        public int ExeCount { get { return exes.Count; } }

        public void ShowSettings()
        {
            try
            {
                if (settings == null || !settings.IsOpen) { settings = new SettingsUi(this); settings.ShowModeless(); }
                else settings.Activate();
            }
            catch (Exception ex) { Log.Write("Окно настроек: " + ex); MessageBox.Show("Не удалось открыть окно настроек: " + ex.Message, "VPN Kill Switch"); }
        }

        public void ApplyNow() { LoadConfig(); Evaluate(); }

        public void PostShowSettings() { Post(ShowSettings); }

        public void Notify(string text) { Balloon(text, ToolTipIcon.Info, true); }

        public string CheckNow()
        {
            var p = SelfCheck(true);
            okSince = null;
            Evaluate();
            return p.Count == 0 ? "Самопроверка пройдена, защита активна.\n\n" + StatusText() : "Исправлено: " + string.Join("; ", p);
        }

        string StatusText()
        {
            return locked ? "ЗАБЛОКИРОВАНО: " + reason : "Разрешено — VPN " + vpnIp;
        }

        void UpdateTray()
        {
            tray.Icon = locked ? iconLocked : iconOpen;
            string t = "VPN Kill Switch\n" + StatusText();
            tray.Text = t.Length > 63 ? t.Substring(0, 63) : t;
            statusItem.Text = StatusText();
        }

        void Balloon(string text, ToolTipIcon icon, bool force)
        {
            if (cfg == null || cfg.NotifySeconds <= 0) return;
            if (!force && (DateTime.UtcNow - lastBalloon).TotalSeconds < 5) return;
            lastBalloon = DateTime.UtcNow;
            tray.ShowBalloonTip((int)(cfg.NotifySeconds * 1000), "VPN Kill Switch", text, icon);

            // Windows 10/11 игнорирует таймаут и держит уведомление ~5 с. Убираем его принудительно:
            // если на мгновение скрыть значок в трее, Windows удаляет и его уведомление.
            if (hideTimer == null)
            {
                hideTimer = new System.Windows.Forms.Timer();
                hideTimer.Tick += (s, e) =>
                {
                    hideTimer.Stop();
                    tray.Visible = false;
                    tray.Visible = true;
                };
            }
            hideTimer.Stop();
            hideTimer.Interval = Math.Max(100, (int)(cfg.NotifySeconds * 1000));
            hideTimer.Start();
        }

        System.Windows.Forms.Timer hideTimer;
    }

    // ------------------------------------------------------------------ проверка сети
    static class Net
    {
        public static bool Check(Config c, out string why, out string ip)
        {
            why = ""; ip = "";
            int vpnIndex = -1;
            NetworkInterface[] all;
            try { all = NetworkInterface.GetAllNetworkInterfaces(); }
            catch (Exception ex) { why = "ошибка чтения сети: " + ex.Message; return false; }

            foreach (var ni in all)
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                if (c.Adapter.Length > 0 &&
                    !ni.Name.Equals(c.Adapter, StringComparison.OrdinalIgnoreCase) &&
                    !ni.Description.Equals(c.Adapter, StringComparison.OrdinalIgnoreCase)) continue;
                IPInterfaceProperties p;
                try { p = ni.GetIPProperties(); } catch { continue; }
                foreach (var ua in p.UnicastAddresses)
                {
                    if (!c.AllowedIPs.Any(a => a.Equals(ua.Address))) continue;
                    ip = ua.Address.ToString();
                    vpnIndex = IfIndex(p);
                    break;
                }
                if (vpnIndex != -1 || ip.Length > 0) break;
            }

            if (ip.Length == 0)
            {
                why = "нет IP " + string.Join(",", c.AllowedIPs) + (c.Adapter.Length > 0 ? " на адаптере " + c.Adapter : "") + " (VPN отключён)";
                return false;
            }

            if (c.RequireDefaultRoute)
            {
                uint best;
                uint dest = BitConverter.ToUInt32(c.RouteCheckHost.GetAddressBytes(), 0);
                int r = Native.GetBestInterface(dest, out best);
                if (r != 0) { why = "нет маршрута в интернет"; return false; }
                if ((int)best != vpnIndex) { why = "трафик идёт не через VPN"; return false; }
            }
            return true;
        }

        static int IfIndex(IPInterfaceProperties p)
        {
            try { var v4 = p.GetIPv4Properties(); if (v4 != null) return v4.Index; } catch { }
            try { var v6 = p.GetIPv6Properties(); if (v6 != null) return v6.Index; } catch { }
            return -2;
        }
    }

    // ------------------------------------------------------------------ проверка внешнего IP
    class PublicIpChecker
    {
        readonly Func<Config> cfg;
        readonly Action onResult;
        readonly object sync = new object();
        bool busy, pending;
        string lastSummary = "";

        public volatile bool Ok;
        public volatile string Ip = "";
        public volatile string Why = "внешний IP ещё не проверен";
        public volatile bool Changed;
        public DateTime LastStart = DateTime.MinValue;

        public PublicIpChecker(Func<Config> cfg, Action onResult)
        {
            this.cfg = cfg; this.onResult = onResult;
            // .NET 4.x по умолчанию может не включать TLS 1.2
            ServicePointManager.SecurityProtocol |= (SecurityProtocolType)3072 | (SecurityProtocolType)768;
        }

        public void Reset(string why) { Ok = false; Why = why; }

        public void CheckAsync()
        {
            lock (sync)
            {
                LastStart = DateTime.UtcNow;
                if (busy) { pending = true; return; } // пересчитаем сразу после текущей проверки
                busy = true;
            }
            ThreadPool.QueueUserWorkItem(_ => Loop());
        }

        void Loop()
        {
            while (true)
            {
                try { CheckOnce(); }
                catch (Exception ex) { Ok = false; Why = "ошибка проверки внешнего IP: " + ex.Message; }
                string summary = Ok + "|" + Ip + "|" + Why;
                Changed = summary != lastSummary;
                lastSummary = summary;
                onResult();
                lock (sync)
                {
                    if (!pending) { busy = false; return; }
                    pending = false;
                    LastStart = DateTime.UtcNow;
                }
            }
        }

        void CheckOnce()
        {
            Config c = cfg();
            string err;
            IPAddress ip = Fetch(c.PublicIPCheckUrls, out err);
            if (ip == null) { Ok = false; Why = "не удалось узнать внешний IP (" + err + ")"; return; }
            Ip = ip.ToString();
            if (c.PublicIPs.Any(a => a.Equals(ip))) { Ok = true; Why = ""; }
            else { Ok = false; Why = "внешний IP " + Ip + " не совпадает с PublicIP"; }
        }

        /// <summary>Узнаёт внешний IP у первого ответившего сервиса (напрямую, мимо системного прокси).</summary>
        public static IPAddress Fetch(IEnumerable<string> urls, out string error)
        {
            ServicePointManager.SecurityProtocol |= (SecurityProtocolType)3072 | (SecurityProtocolType)768;
            error = "";
            foreach (string url in urls)
            {
                try
                {
                    var req = (HttpWebRequest)WebRequest.Create(url);
                    req.Proxy = null;                 // проверяем реальный маршрут, а не системный прокси
                    req.Timeout = 5000;
                    req.ReadWriteTimeout = 5000;
                    req.UserAgent = "curl/8";         // эти сервисы отдают голый IP для curl
                    req.KeepAlive = false;
                    req.CachePolicy = new System.Net.Cache.RequestCachePolicy(System.Net.Cache.RequestCacheLevel.NoCacheNoStore);
                    string body;
                    using (var resp = req.GetResponse())
                    using (var sr = new StreamReader(resp.GetResponseStream()))
                        body = sr.ReadToEnd().Trim();
                    IPAddress ip;
                    if (IPAddress.TryParse(body, out ip)) return ip;
                    error = url + ": неожиданный ответ";
                }
                catch (Exception ex) { error = url + ": " + ex.Message; }
            }
            return null;
        }
    }

    // ------------------------------------------------------------------ запрет выполнения на уровне файла
    // В DACL exe-файла добавляется ACE "Deny FILE_EXECUTE — Everyone". Ядро не может открыть образ
    // для исполнения, поэтому процесс не создаётся вообще — в том числе для приложений из Store,
    // которые запускаются системной службой в обход IFEO. Список изменённых файлов хранится в реестре,
    // чтобы снять запрет при разблокировке, смене настроек и удалении программы.
    static class FileLock
    {
        public static volatile bool Enabled = true;
        const int FILE_EXECUTE = 0x20;
        static readonly SecurityIdentifier Everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        static readonly HashSet<string> reported = new HashSet<string>();
        static bool privileges;

        public static bool Apply(IList<string> files, bool block)
        {
            bool want = block && Enabled;
            bool changed = false;
            var tracked = Load();
            foreach (string f in files)
            {
                try
                {
                    if (Set(f, want)) changed = true;
                    if (want) tracked.Add(f); else tracked.Remove(f);
                }
                catch (Exception ex) { Report(f, ex); }
            }
            Save(tracked);
            return changed;
        }

        public static void Cleanup(IList<string> keep)
        {
            var k = new HashSet<string>(keep, StringComparer.OrdinalIgnoreCase);
            var tracked = Load();
            foreach (string f in tracked.ToList())
            {
                if (k.Contains(f) && Enabled) continue;
                try { Set(f, false); tracked.Remove(f); }
                catch (Exception ex) { Report(f, ex); if (!File.Exists(f)) tracked.Remove(f); }
            }
            Save(tracked);
        }

        static void Report(string f, Exception ex)
        {
            lock (reported) if (!reported.Add(f + ex.Message)) return; // без повторов каждые 30 с
            Log.Write("Запрет выполнения " + f + ": " + ex.Message);
        }

        /// <summary>Ставит/снимает запрет. Возвращает true, если права пришлось менять.</summary>
        static bool Set(string path, bool deny)
        {
            if (!File.Exists(path)) return false;
            if (!privileges)
            {
                // SeRestore + backup semantics дают WRITE_DAC даже на файлы TrustedInstaller (WindowsApps, System32)
                Native.EnablePrivilege("SeRestorePrivilege");
                Native.EnablePrivilege("SeBackupPrivilege");
                privileges = true;
            }
            using (var h = Native.CreateFile(path, Native.READ_CONTROL | Native.WRITE_DAC, 7, IntPtr.Zero, 3, Native.FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero))
            {
                if (h.IsInvalid) throw new Win32Exception();
                var sd = new RawSecurityDescriptor(Native.GetSecurity(h, Native.DACL_SECURITY_INFORMATION), 0);
                RawAcl acl = sd.DiscretionaryAcl;
                if (acl == null) { if (!deny) return false; acl = new RawAcl(GenericAcl.AclRevision, 1); }

                int idx = -1;
                for (int i = 0; i < acl.Count; i++)
                {
                    var a = acl[i] as CommonAce;
                    if (a != null && a.AceQualifier == AceQualifier.AccessDenied && a.SecurityIdentifier == Everyone &&
                        a.AccessMask == FILE_EXECUTE && (a.AceFlags & AceFlags.Inherited) == 0) { idx = i; break; }
                }
                if (deny == (idx >= 0)) return false;

                if (deny) acl.InsertAce(0, new CommonAce(AceFlags.None, AceQualifier.AccessDenied, FILE_EXECUTE, Everyone, false, null));
                else acl.RemoveAce(idx);
                sd.DiscretionaryAcl = acl;
                sd.SetFlags(sd.ControlFlags | ControlFlags.DiscretionaryAclPresent);

                byte[] bin = new byte[sd.BinaryLength];
                sd.GetBinaryForm(bin, 0);
                if (!Native.SetKernelObjectSecurity(h, Native.DACL_SECURITY_INFORMATION, bin)) throw new Win32Exception();
                Log.Write((deny ? "Запрещено выполнение: " : "Разрешено выполнение: ") + path);
                return true;
            }
        }

        static HashSet<string> Load()
        {
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(Const.RegRoot))
                {
                    var v = k == null ? null : k.GetValue("FileLocked") as string[];
                    return new HashSet<string>(v ?? new string[0], StringComparer.OrdinalIgnoreCase);
                }
            }
            catch { return new HashSet<string>(StringComparer.OrdinalIgnoreCase); }
        }

        static void Save(HashSet<string> s)
        {
            try
            {
                using (var k = Registry.LocalMachine.CreateSubKey(Const.RegRoot))
                {
                    var cur = k.GetValue("FileLocked") as string[] ?? new string[0];
                    if (cur.Length == s.Count && cur.All(s.Contains)) return;
                    k.SetValue("FileLocked", s.ToArray(), RegistryValueKind.MultiString);
                }
            }
            catch { }
        }
    }

    // ------------------------------------------------------------------ имена Store-приложений
    static class PackageNames
    {
        static readonly Dictionary<string, List<string>> cache = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);

        /// <summary>Локализованные названия пакета и его приложений, если exe лежит в пакете MSIX/AppX.</summary>
        public static List<string> Get(string exePath)
        {
            var result = new List<string>();
            if (exePath.IndexOf("\\WindowsApps\\", StringComparison.OrdinalIgnoreCase) < 0) return result;

            // корень пакета — ближайшая папка вверх с AppxManifest.xml
            string dir = Path.GetDirectoryName(exePath), root = null;
            for (int i = 0; i < 6 && dir != null; i++, dir = Path.GetDirectoryName(dir))
                if (File.Exists(Path.Combine(dir, "AppxManifest.xml"))) { root = dir; break; }
            if (root == null) return result;

            lock (cache) if (cache.TryGetValue(root, out result)) return result;
            result = new List<string>();
            try
            {
                var doc = new System.Xml.XmlDocument();
                doc.Load(Path.Combine(root, "AppxManifest.xml"));
                var idNode = doc.SelectSingleNode("//*[local-name()='Identity']/@Name");
                string name = idNode != null ? idNode.Value : "";
                string full = Path.GetFileName(root);

                var raw = new List<string>();
                foreach (System.Xml.XmlNode n in doc.SelectNodes("//*[local-name()='Properties']/*[local-name()='DisplayName']")) raw.Add(n.InnerText);
                foreach (System.Xml.XmlNode n in doc.SelectNodes("//*[local-name()='VisualElements']/@DisplayName")) raw.Add(n.Value);

                foreach (string v in raw)
                {
                    string s = Resolve(v.Trim(), name, full);
                    if (!string.IsNullOrEmpty(s) && !result.Contains(s)) result.Add(s);
                }
            }
            catch (Exception ex) { Log.Write("Манифест " + root + ": " + ex.Message); }
            lock (cache) cache[root] = result;
            return result;
        }

        static string Resolve(string v, string name, string full)
        {
            if (!v.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase)) return v;
            string r = v.Substring("ms-resource:".Length);
            string uri = r.StartsWith("//") ? "ms-resource:" + r
                       : r.Contains("/") ? "ms-resource://" + name + "/" + r.TrimStart('/')
                       : "ms-resource://" + name + "/Resources/" + r;
            var sb = new StringBuilder(512);
            return Native.SHLoadIndirectString("@{" + full + "?" + uri + "}", sb, sb.Capacity, IntPtr.Zero) == 0 ? sb.ToString().Trim() : null;
        }
    }

    // ------------------------------------------------------------------ IFEO (запрет запуска)
    // Для каждого exe таргета создаётся запись Image File Execution Options с фильтром по полному пути
    // (UseFilter + FilterFullPath), поэтому одноимённые exe в других папках не затрагиваются.
    // Пока стоит значение Debugger, Windows вместо таргета запускает "VpnKillSwitch.exe --blocked".
    static class Ifeo
    {
        const string OwnedKey = "VpnKillSwitchOwned";
        const string OwnedFilter = "VpnKillSwitchUseFilter";
        const string NameMarker = "VpnKillSwitchDebugger";

        static string Sub(string exe) { return Const.FilterPrefix + Util.Hash(exe.ToLowerInvariant()); }

        static RegistryKey OpenRoot(bool writable)
        {
            using (var b = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                return b.OpenSubKey(Const.IfeoRoot, writable);
        }

        /// <summary>Приводит записи к нужному состоянию. Возвращает true, если что-то пришлось менять.</summary>
        public static bool Apply(IList<string> exes, bool block, string debugger)
        {
            bool changed = false;
            using (var root = OpenRoot(true))
            {
                foreach (string exe in exes)
                {
                    string name = Path.GetFileName(exe);
                    RegistryKey k = root.OpenSubKey(name, true);
                    if (k == null)
                    {
                        k = root.CreateSubKey(name);
                        k.SetValue(OwnedKey, 1, RegistryValueKind.DWord);
                        changed = true;
                    }
                    using (k)
                    {
                        if (!exe.Contains("\\"))
                        {
                            // таргет по имени: Debugger прямо на ключе, без фильтра по пути
                            string curN = k.GetValue("Debugger") as string;
                            bool mine = k.GetValue(NameMarker) != null;
                            if (curN != null && !mine) { Log.Write("IFEO: у " + name + " уже есть чужой Debugger, пропуск"); continue; }
                            if (block && curN != debugger)
                            {
                                k.SetValue("Debugger", debugger);
                                k.SetValue(NameMarker, 1, RegistryValueKind.DWord);
                                changed = true;
                            }
                            if (!block && curN != null) { k.DeleteValue("Debugger", false); changed = true; }
                            if (!block && mine) k.DeleteValue(NameMarker, false);
                            if (block && !mine) k.SetValue(NameMarker, 1, RegistryValueKind.DWord);
                            continue;
                        }

                        object uf = k.GetValue("UseFilter");
                        if (uf == null || Convert.ToInt32(uf) != 1)
                        {
                            if (uf == null) k.SetValue(OwnedFilter, 1, RegistryValueKind.DWord);
                            k.SetValue("UseFilter", 1, RegistryValueKind.DWord);
                            changed = true;
                        }
                        using (var s = k.CreateSubKey(Sub(exe)))
                        {
                            if (!exe.Equals(s.GetValue("FilterFullPath") as string, StringComparison.OrdinalIgnoreCase))
                            { s.SetValue("FilterFullPath", exe); changed = true; }

                            string cur = s.GetValue("Debugger") as string;
                            if (block && cur != debugger) { s.SetValue("Debugger", debugger); changed = true; }
                            if (!block && cur != null) { s.DeleteValue("Debugger", false); changed = true; }
                        }
                    }
                }
            }
            if (FileLock.Apply(exes.Where(x => x.Contains("\\")).ToList(), block)) changed = true;
            return changed;
        }

        /// <summary>Удаляет наши записи для exe, которых нет в списке (пустой список = удалить всё).</summary>
        public static void Cleanup(IList<string> keepExes)
        {
            FileLock.Cleanup(keepExes);
            var keep = new HashSet<string>(keepExes.Where(e => e.Contains("\\")).Select(Sub), StringComparer.OrdinalIgnoreCase);
            var keepNames = new HashSet<string>(keepExes.Where(e => !e.Contains("\\")), StringComparer.OrdinalIgnoreCase);
            using (var root = OpenRoot(true))
            {
                foreach (string name in root.GetSubKeyNames())
                {
                    try
                    {
                        string[] ours;
                        bool staleName;
                        using (var r = root.OpenSubKey(name, false))
                        {
                            if (r == null) continue;
                            ours = r.GetSubKeyNames().Where(x => x.StartsWith(Const.FilterPrefix, StringComparison.OrdinalIgnoreCase)).ToArray();
                            staleName = r.GetValue(NameMarker) != null && !keepNames.Contains(name);
                        }
                        if (!staleName && (ours.Length == 0 || ours.All(keep.Contains))) continue;

                        bool deleteKey = false;
                        using (var k = root.OpenSubKey(name, true))
                        {
                            if (staleName) { k.DeleteValue("Debugger", false); k.DeleteValue(NameMarker, false); }
                            foreach (string s in ours) if (!keep.Contains(s)) k.DeleteSubKeyTree(s, false);
                            if (k.GetSubKeyNames().Any(x => x.StartsWith(Const.FilterPrefix, StringComparison.OrdinalIgnoreCase))) continue;
                            if (k.GetValue(NameMarker) != null) continue; // ещё используется как таргет по имени

                            var vals = k.GetValueNames().Where(v => v != "UseFilter" && v != OwnedKey && v != OwnedFilter).ToArray();
                            if (k.GetValue(OwnedKey) != null && vals.Length == 0 && k.SubKeyCount == 0) deleteKey = true;
                            else if (k.GetValue(OwnedFilter) != null)
                            {
                                k.DeleteValue("UseFilter", false);
                                k.DeleteValue(OwnedFilter, false);
                            }
                        }
                        if (deleteKey) root.DeleteSubKeyTree(name, false);
                    }
                    catch (Exception ex) { Log.Write("IFEO cleanup " + name + ": " + ex.Message); }
                }
            }
        }
    }

    // ------------------------------------------------------------------ брандмауэр
    // Блокирующие правила для каждого exe таргета: любой трафик, у которого локальный адрес НЕ равен
    // AllowedIP (и не loopback), отбрасывается. Если VPN упал, трафик не уйдёт мимо него
    // даже в те миллисекунды, пока процесс ещё не убит.
    static class Fw
    {
        public static void Sync(IList<string> exes, IList<IPAddress> allowed, bool enabled)
        {
            if (!enabled || exes.Count == 0)
            {
                if (Exists()) Remove();
                WriteSig("");
                return;
            }

            var ex4 = new List<BigInteger[]> { Range("127.0.0.0", "127.255.255.255") };
            var ex6 = new List<BigInteger[]> { Range("::1", "::1") };
            foreach (var ip in allowed)
            {
                var v = ToBig(ip);
                if (ip.AddressFamily == AddressFamily.InterNetwork) ex4.Add(new[] { v, v }); else ex6.Add(new[] { v, v });
            }
            string v4 = Complement(ex4, 32, 4);
            string v6 = Complement(ex6, 128, 16);

            string sig = Util.Hash(v4 + "|" + v6 + "|" + string.Join(";", exes.OrderBy(x => x, StringComparer.OrdinalIgnoreCase)).ToLowerInvariant());
            if (sig == ReadSig() && Exists()) return;

            Remove();
            Type t = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
            dynamic policy = Activator.CreateInstance(t);
            int n = 0;
            foreach (string exe in exes)
                foreach (int dir in new[] { 1, 2 })          // 1 = входящие, 2 = исходящие
                    foreach (string addrs in new[] { v4, v6 })
                    {
                        dynamic rule = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule"));
                        rule.Name = Const.FwRule;
                        rule.Description = "VPN Kill Switch: трафик разрешён только через VPN";
                        rule.Grouping = Const.FwRule;
                        rule.ApplicationName = exe;
                        rule.Protocol = 256;                  // любой
                        rule.LocalAddresses = addrs;
                        rule.Direction = dir;
                        rule.Action = 0;                      // блокировать
                        rule.Profiles = 0x7FFFFFFF;           // все профили
                        rule.Enabled = true;
                        policy.Rules.Add(rule);
                        n++;
                    }
            WriteSig(sig);
            Log.Write("Брандмауэр: создано правил " + n);
        }

        public static bool Exists()
        {
            string o;
            return Util.Run("netsh", "advfirewall firewall show rule name=\"" + Const.FwRule + "\"", out o) == 0
                   && o.IndexOf(Const.FwRule, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        public static void Remove()
        {
            string o;
            Util.Run("netsh", "advfirewall firewall delete rule name=\"" + Const.FwRule + "\"", out o);
        }

        public static void ResetSigIfMissing() { if (!Exists()) WriteSig(""); }

        static string ReadSig()
        {
            using (var k = Registry.LocalMachine.OpenSubKey(Const.RegRoot))
                return k == null ? "" : (k.GetValue("FwSig") as string ?? "");
        }
        static void WriteSig(string s)
        {
            using (var k = Registry.LocalMachine.CreateSubKey(Const.RegRoot)) k.SetValue("FwSig", s);
        }

        static BigInteger[] Range(string a, string b) { return new[] { ToBig(IPAddress.Parse(a)), ToBig(IPAddress.Parse(b)) }; }

        static BigInteger ToBig(IPAddress a)
        {
            byte[] b = a.GetAddressBytes();
            Array.Reverse(b);
            byte[] b2 = new byte[b.Length + 1];
            Array.Copy(b, b2, b.Length);
            return new BigInteger(b2);
        }

        static string FromBig(BigInteger v, int bytes)
        {
            byte[] raw = v.ToByteArray();
            byte[] b = new byte[bytes];
            for (int i = 0; i < bytes && i < raw.Length; i++) b[i] = raw[i];
            Array.Reverse(b);
            return new IPAddress(b).ToString();
        }

        static string Complement(List<BigInteger[]> excl, int bits, int bytes)
        {
            BigInteger max = BigInteger.Pow(2, bits) - 1;
            BigInteger cur = 0;
            var parts = new List<string>();
            foreach (var r in excl.OrderBy(x => x[0]))
            {
                if (r[0] > cur) parts.Add(Fmt(cur, r[0] - 1, bytes));
                if (r[1] + 1 > cur) cur = r[1] + 1;
            }
            if (cur <= max) parts.Add(Fmt(cur, max, bytes));
            return string.Join(",", parts);
        }

        static string Fmt(BigInteger lo, BigInteger hi, int bytes)
        {
            return lo == hi ? FromBig(lo, bytes) : FromBig(lo, bytes) + "-" + FromBig(hi, bytes);
        }
    }

    // ------------------------------------------------------------------ контроль процессов
    // Второй уровень защиты: WMI-событие о старте любого процесса. Если это таргет (или его потомок)
    // и включена блокировка — процесс немедленно завершается.
    class ProcessGuard
    {
        readonly Func<string, bool> isTarget;
        readonly Func<bool> isLocked;
        readonly Func<bool> killDescendants;
        readonly Action<string> onKilled;
        readonly HashSet<int> tracked = new HashSet<int>();   // PID таргетов и их потомков
        readonly int self = Process.GetCurrentProcess().Id;
        ManagementEventWatcher watcher;
        public volatile bool Alive;

        public ProcessGuard(Func<string, bool> isTarget, Func<bool> isLocked, Func<bool> killDescendants, Action<string> onKilled)
        {
            this.isTarget = isTarget; this.isLocked = isLocked; this.killDescendants = killDescendants; this.onKilled = onKilled;
        }

        string lastError;
        public string Mode = "";

        public void Start()
        {
            try { if (watcher != null) { watcher.Stop(); watcher.Dispose(); } } catch { }
            watcher = null;
            // EventQuery, а не WqlEventQuery: парсер WqlEventQuery ломается на списке полей
            // и на дробном WITHIN в русской локали ("Неправильный параметр").
            string[] queries =
            {
                "SELECT * FROM Win32_ProcessStartTrace",                                                // мгновенно (ядро)
                "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'" // запасной вариант, опрос раз в 1 с
            };
            var errors = new List<string>();
            foreach (string q in queries)
            {
                try
                {
                    var w = new ManagementEventWatcher(new EventQuery(q));
                    w.EventArrived += OnStart;
                    w.Stopped += (s, e) => { Alive = false; };
                    w.Start();
                    watcher = w;
                    Alive = true;
                    string mode = q.Contains("StartTrace") ? "ProcessStartTrace" : "InstanceCreationEvent";
                    if (mode != Mode || lastError != null) Log.Write("Монитор процессов запущен: " + mode);
                    Mode = mode; lastError = null;
                    return;
                }
                catch (Exception ex) { errors.Add(ex.Message.Trim()); }
            }
            Alive = false;
            string err = string.Join(" / ", errors);
            if (err != lastError) Log.Write("WMI монитор не запущен: " + err); // без спама одинаковыми ошибками
            lastError = err;
        }

        void OnStart(object sender, EventArrivedEventArgs e)
        {
            try
            {
                var ev = e.NewEvent;
                var ti = ev.ClassPath.ClassName == "Win32_ProcessStartTrace" ? null : ev["TargetInstance"] as ManagementBaseObject;
                int pid = Convert.ToInt32(ti == null ? ev["ProcessID"] : ti["ProcessId"]);
                int ppid = Convert.ToInt32(ti == null ? ev["ParentProcessID"] : ti["ParentProcessId"]);
                string path = Native.GetPath(pid);
                bool child;
                lock (tracked) child = tracked.Contains(ppid);
                bool target = path != null && isTarget(path);
                if (!target && !(child && killDescendants())) return;

                lock (tracked) tracked.Add(pid);
                if (isLocked() && Native.Kill(pid))
                {
                    Log.Write("Убит при старте: " + (path ?? pid.ToString()));
                    onKilled(path ?? "PID " + pid);
                }
            }
            catch { }
        }

        /// <summary>Завершает все запущенные процессы таргета и (опционально) их потомков.</summary>
        public int Sweep()
        {
            var snap = Native.Snapshot();
            var kill = new HashSet<int>();
            HashSet<int> tr;
            lock (tracked) tr = new HashSet<int>(tracked);

            foreach (var p in snap)
            {
                int pid = p[0];
                if (pid <= 4 || pid == self) continue;
                if (tr.Contains(pid)) { kill.Add(pid); continue; }
                string path = Native.GetPath(pid);
                if (path != null && isTarget(path)) kill.Add(pid);
            }

            if (killDescendants())
            {
                bool changed = true;
                while (changed)
                {
                    changed = false;
                    foreach (var p in snap)
                    {
                        if (p[0] <= 4 || p[0] == self || kill.Contains(p[0]) || !kill.Contains(p[1])) continue;
                        // защита от переиспользования PID: потомок должен быть моложе родителя
                        long ct = Native.StartTime(p[0]), pt = Native.StartTime(p[1]);
                        if (ct != 0 && pt != 0 && ct < pt) continue;
                        kill.Add(p[0]); changed = true;
                    }
                }
            }

            int n = 0;
            foreach (int pid in kill)
            {
                string path = Native.GetPath(pid);
                if (Native.Kill(pid)) { n++; Log.Write("Завершён: " + (path ?? "PID " + pid)); }
            }
            Prune();
            return n;
        }

        public void Prune()
        {
            var alive = new HashSet<int>(Native.Snapshot().Select(p => p[0]));
            lock (tracked) tracked.IntersectWith(alive);
        }
    }

    // ------------------------------------------------------------------ события питания и крышки
    class PowerWindow : NativeWindow
    {
        static readonly Guid LidGuid = new Guid("BA3E0F4D-B817-4094-A2D1-D56379E6A0F3"); // GUID_LIDSWITCH_STATE_CHANGE
        const int WM_POWERBROADCAST = 0x218;
        const int PBT_APMSUSPEND = 0x4, PBT_APMRESUMESUSPEND = 0x7, PBT_APMRESUMEAUTOMATIC = 0x12, PBT_POWERSETTINGCHANGE = 0x8013;

        readonly Action<bool> onLid;
        readonly Action onSuspend, onResume;
        IntPtr reg = IntPtr.Zero;
        bool lidConfirmed;
        DateTime lastResume = DateTime.MinValue;

        public PowerWindow(Action<bool> onLid, Action onSuspend, Action onResume, Action<bool> onSessionLock)
        {
            this.onLid = onLid; this.onSuspend = onSuspend; this.onResume = onResume; this.onSessionLock = onSessionLock;
            CreateHandle(new CreateParams { Caption = "VpnKillSwitchPower" }); // невидимое окно (нет WS_VISIBLE)
            Register();
        }

        readonly Action<bool> onSessionLock;
        bool sessionRegistered;
        const int WM_WTSSESSION_CHANGE = 0x2B1, WTS_SESSION_LOCK = 0x7, WTS_SESSION_UNLOCK = 0x8;

        public void Register()
        {
            if (reg != IntPtr.Zero) Native.UnregisterPowerSettingNotification(reg);
            Guid g = LidGuid;
            reg = Native.RegisterPowerSettingNotification(Handle, ref g, 0);
            if (reg == IntPtr.Zero) Log.Write("Не удалось подписаться на событие крышки: " + Marshal.GetLastWin32Error());

            // блокировка экрана (Win+L) — события сеанса
            if (sessionRegistered) Native.WTSUnRegisterSessionNotification(Handle);
            sessionRegistered = Native.WTSRegisterSessionNotification(Handle, 0 /*NOTIFY_FOR_THIS_SESSION*/);
            if (!sessionRegistered) Log.Write("Не удалось подписаться на блокировку экрана: " + Marshal.GetLastWin32Error());
        }

        protected override void WndProc(ref Message m)
        {
            base.WndProc(ref m);
            if (m.Msg == WM_WTSSESSION_CHANGE)
            {
                int code = m.WParam.ToInt32();
                if (code == WTS_SESSION_LOCK) onSessionLock(true);
                else if (code == WTS_SESSION_UNLOCK) onSessionLock(false);
                return;
            }
            if (m.Msg != WM_POWERBROADCAST) return;
            int ev = m.WParam.ToInt32();
            if (ev == PBT_POWERSETTINGCHANGE)
            {
                var g = (Guid)Marshal.PtrToStructure(m.LParam, typeof(Guid));
                if (g == LidGuid)
                {
                    bool open = Marshal.ReadInt32(m.LParam, 20) != 0; // 0 = закрыта, 1 = открыта
                    // Windows присылает текущее состояние сразу после подписки — это подтверждение, что она работает
                    if (!lidConfirmed) { lidConfirmed = true; Log.Write("Подписка на события крышки активна (сейчас " + (open ? "открыта" : "закрыта") + ")"); }
                    else Log.Write("Крышка " + (open ? "открыта" : "закрыта"));
                    onLid(open);
                }
            }
            else if (ev == PBT_APMSUSPEND) onSuspend();
            else if (ev == PBT_APMRESUMESUSPEND || ev == PBT_APMRESUMEAUTOMATIC)
            {
                if ((DateTime.UtcNow - lastResume).TotalSeconds > 3) { lastResume = DateTime.UtcNow; onResume(); }
            }
            m.Result = (IntPtr)1;
        }
    }

    // ------------------------------------------------------------------ установка / автозапуск
    static class Installer
    {
        public static int Install()
        {
            if (!Util.IsAdmin()) return Util.RelaunchElevated("--install") ? 0 : 1;
            try
            {
                string src = Application.ExecutablePath;

                // Для кого ставим: пользователь, который сейчас сидит за компьютером (а не тот,
                // чей пароль ввели в окне UAC). Программе нужны его права администратора.
                string user; bool userIsAdmin;
                Util.GetInteractiveUser(out user, out userIsAdmin);
                if (!userIsAdmin &&
                    MessageBox.Show("У пользователя «" + user + "» нет прав администратора.\n\n" +
                                    "Kill switch работает только с правами администратора (запрет запуска, брандмауэр, контроль процессов). " +
                                    "Под этим пользователем программа запускаться не будет.\n\nВсё равно продолжить установку?",
                                    "VPN Kill Switch", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                    return 5;

                Directory.CreateDirectory(Const.InstallDir);
                if (!src.Equals(Const.InstalledExe, StringComparison.OrdinalIgnoreCase))
                {
                    string o;
                    Util.Run("schtasks", "/end /tn \"" + Const.TaskName + "\"", out o);
                    Util.KillOtherInstances();
                    for (int i = 0; ; i++)
                    {
                        try { File.Copy(src, Const.InstalledExe, true); break; }
                        catch (IOException) { if (i > 20) throw; Thread.Sleep(250); }
                    }
                }
                // убираем пометку «скачано из интернета», чтобы SmartScreen не мешал автозапуску
                Native.DeleteFile(Const.InstalledExe + ":Zone.Identifier");

                Directory.CreateDirectory(Const.DataDir);

                // Готовые настройки: config.ini рядом с установщиком копируется на этот компьютер
                string bundled = Path.Combine(Path.GetDirectoryName(src), "config.ini");
                bool hasBundled = File.Exists(bundled) && !Path.GetFullPath(bundled).Equals(Const.ConfigPath, StringComparison.OrdinalIgnoreCase);
                if (hasBundled)
                {
                    if (File.Exists(Const.ConfigPath)) File.Copy(Const.ConfigPath, Const.ConfigPath + ".bak", true);
                    File.Copy(bundled, Const.ConfigPath, true);
                    Native.DeleteFile(Const.ConfigPath + ":Zone.Identifier");
                }

                bool firstTime = !File.Exists(Const.ConfigPath);
                if (firstTime) File.WriteAllText(Const.ConfigPath, Config.Template, Encoding.UTF8);
                Config.Load(); // дописать недостающие параметры по шаблону

                if (!CreateTask(Const.InstalledExe, user))
                {
                    MessageBox.Show("Не удалось создать задачу автозапуска в Планировщике.", "VPN Kill Switch", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return 2;
                }

                CreateShortcut(Const.InstalledExe);

                if (firstTime)
                    new SettingsUi(null).ShowModal();   // первоначальная настройка в окне

                string _;
                Util.Run("schtasks", "/run /tn \"" + Const.TaskName + "\"", out _);
                MessageBox.Show("Установлено в " + Const.InstallDir + "\nПользователь: " + user +
                    "\nАвтозапуск: Планировщик заданий (вход в систему, выход из сна, перезапуск каждую минуту)." +
                    "\nЕсли программу закрыть, она сразу запустится снова." +
                    "\nОкно: значок в трее или поиск Windows «VPN Kill Switch»." +
                    "\nНастройки: " + Const.ConfigPath + (hasBundled ? " (скопированы из config.ini рядом с установщиком)" : ""),
                    "VPN Kill Switch", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return 0;
            }
            catch (Exception ex)
            {
                MessageBox.Show("Ошибка установки: " + ex.Message, "VPN Kill Switch", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
        }

        public static int Uninstall()
        {
            if (!Util.IsAdmin()) return Util.RelaunchElevated("--uninstall") ? 0 : 1;
            string o;
            Util.Run("schtasks", "/end /tn \"" + Const.TaskName + "\"", out o);
            Util.Run("schtasks", "/delete /tn \"" + Const.TaskName + "\" /f", out o);
            Util.KillOtherInstances();
            try { Ifeo.Cleanup(new string[0]); } catch (Exception ex) { Log.Write("Uninstall IFEO: " + ex.Message); }
            try { Fw.Remove(); } catch { }
            try { File.Delete(ShortcutPath); } catch { }
            try { Registry.LocalMachine.DeleteSubKeyTree(Const.RegRoot, false); } catch { }
            Log.Write("=== удалено");
            MessageBox.Show("VPN Kill Switch удалён: задача, блокировки запуска и правила брандмауэра сняты.\n\nФайлы можно удалить вручную:\n" +
                            Const.InstallDir + "\n" + Const.DataDir, "VPN Kill Switch", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return 0;
        }

        public static readonly string ShortcutPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "VPN Kill Switch.lnk");

        /// <summary>Ярлык в меню «Пуск» для всех пользователей — по нему программа находится через поиск Windows.</summary>
        public static void CreateShortcut(string exe)
        {
            try
            {
                dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
                dynamic lnk = shell.CreateShortcut(ShortcutPath);
                lnk.TargetPath = exe;
                lnk.Arguments = "--settings";
                lnk.WorkingDirectory = Path.GetDirectoryName(exe);
                lnk.Description = "VPN Kill Switch — состояние и настройки";
                lnk.IconLocation = exe + ",0";
                lnk.Save();
            }
            catch (Exception ex) { Log.Write("Ярлык в меню «Пуск»: " + ex.Message); }
        }

        public static bool TaskExists()
        {
            string o;
            return Util.Run("schtasks", "/query /tn \"" + Const.TaskName + "\"", out o) == 0;
        }

        public static bool CreateTask(string exe, string userName)
        {
            string user = SecurityElement.Escape(userName);
            string cmd = SecurityElement.Escape(exe);
            string xml =
@"<?xml version=""1.0"" encoding=""UTF-16""?>
<Task version=""1.4"" xmlns=""http://schemas.microsoft.com/windows/2004/02/mit/task"">
  <RegistrationInfo><Description>VPN Kill Switch: всегда запущен, перезапуск при падении и после сна</Description></RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled><UserId>" + user + @"</UserId></LogonTrigger>
    <TimeTrigger>
      <Repetition><Interval>PT1M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>
      <StartBoundary>2020-01-01T00:00:00</StartBoundary><Enabled>true</Enabled>
    </TimeTrigger>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription>&lt;QueryList&gt;&lt;Query Id=""0"" Path=""System""&gt;&lt;Select Path=""System""&gt;*[System[Provider[@Name='Microsoft-Windows-Power-Troubleshooter'] and EventID=1]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription>
    </EventTrigger>
  </Triggers>
  <Principals>
    <Principal id=""Author""><UserId>" + user + @"</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>false</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>4</Priority>
    <RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>
  </Settings>
  <Actions Context=""Author"">
    <Exec><Command>" + cmd + @"</Command><Arguments>--run --task</Arguments></Exec>
  </Actions>
</Task>";
            string tmp = Path.Combine(Path.GetTempPath(), "vpnks_task.xml");
            File.WriteAllText(tmp, xml, Encoding.Unicode);
            string o;
            int rc = Util.Run("schtasks", "/create /tn \"" + Const.TaskName + "\" /xml \"" + tmp + "\" /f", out o);
            try { File.Delete(tmp); } catch { }
            if (rc != 0) Log.Write("schtasks /create: " + o);
            return rc == 0;
        }
    }

    // ------------------------------------------------------------------ сторож (мгновенный перезапуск)
    // Основной процесс держит мьютекс Main, сторож — мьютекс Watchdog. Каждый ждёт мьютекс другого:
    // когда процесс умирает (закрыли, убили в Диспетчере задач), ожидание сразу завершается, и второй
    // поднимает его заново. Если убить оба сразу — их поднимет задача Планировщика (раз в минуту).
    static class Watchdog
    {
        public const string MainName = @"Global\VpnKillSwitch_Main";
        public const string WatchdogName = @"Global\VpnKillSwitch_Watchdog";
        public const string StopName = @"Global\VpnKillSwitch_Stop";   // поднимается установщиком на время остановки

        public static bool StopRequested()
        {
            EventWaitHandle e;
            if (!EventWaitHandle.TryOpenExisting(StopName, out e)) return false;
            using (e) return e.WaitOne(0);
        }

        static void Start(string args)
        {
            using (Process.Start(new ProcessStartInfo(Application.ExecutablePath, args) { UseShellExecute = false, CreateNoWindow = true })) { }
        }

        /// <summary>Ждёт, пока владелец мьютекса не завершится. false — мьютекса нет (процесс не запущен).</summary>
        static bool WaitForOwnerExit(string name)
        {
            Mutex m;
            if (!Mutex.TryOpenExisting(name, out m)) return false;
            using (m)
            {
                try { m.WaitOne(); } catch (AbandonedMutexException) { }
                try { m.ReleaseMutex(); } catch { }
            }
            return true;
        }

        /// <summary>В основном процессе: держать сторожа запущенным.</summary>
        public static void Guard()
        {
            var t = new Thread(() =>
            {
                while (true)
                {
                    try
                    {
                        if (StopRequested()) { Thread.Sleep(2000); continue; }
                        if (!WaitForOwnerExit(WatchdogName))
                        {
                            Start("--watchdog");
                            Thread.Sleep(1500);
                            continue;
                        }
                        Thread.Sleep(300);   // сторож завершился — на следующем круге запустим нового
                    }
                    catch (Exception ex) { Log.Write("Сторож (основной): " + ex.Message); Thread.Sleep(3000); }
                }
            }) { IsBackground = true, Name = "watchdog-guard" };
            t.Start();
        }

        /// <summary>Процесс-сторож: ждёт завершения основного процесса и сразу перезапускает его.</summary>
        public static int Run(string[] args)
        {
            bool created;
            var own = new Mutex(true, WatchdogName, out created);
            if (!created) { own.Dispose(); return 0; }   // сторож уже есть
            try
            {
                while (true)
                {
                    if (!WaitForOwnerExit(MainName))
                    {
                        // основного процесса нет вовсе
                        if (StopRequested() || !Installer.TaskExists()) return 0;
                    }
                    if (StopRequested()) return 0;
                    Thread.Sleep(300);
                    Mutex probe;
                    if (Mutex.TryOpenExisting(MainName, out probe)) { probe.Dispose(); continue; } // уже поднят (например, задачей)
                    if (!Installer.TaskExists()) return 0;   // программа удалена

                    Log.Write("Сторож: основной процесс был закрыт — перезапуск");
                    own.ReleaseMutex(); own.Dispose(); own = null;   // новый основной запустит своего сторожа
                    Start("--run --task");
                    return 0;
                }
            }
            finally { if (own != null) { try { own.ReleaseMutex(); } catch { } own.Dispose(); } }
        }
    }

    // ------------------------------------------------------------------ открытие окна из «Пуска»
    static class Ipc
    {
        const string ShowName = @"Local\VpnKillSwitch_ShowSettings";
        static EventWaitHandle showEvent;

        /// <summary>В основном процессе: ждать сигнала «открыть окно» от ярлыка (запускается без прав администратора).</summary>
        public static void Listen(KillSwitch ks)
        {
            var sec = new EventWaitHandleSecurity();
            sec.AddAccessRule(new EventWaitHandleAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                EventWaitHandleRights.Synchronize | EventWaitHandleRights.Modify, AccessControlType.Allow));
            sec.AddAccessRule(new EventWaitHandleAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                EventWaitHandleRights.FullControl, AccessControlType.Allow));
            bool created;
            showEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ShowName, out created, sec);
            var t = new Thread(() => { while (true) { showEvent.WaitOne(); ks.PostShowSettings(); } }) { IsBackground = true, Name = "ipc" };
            t.Start();
        }

        public static bool Signal()
        {
            try
            {
                using (var e = EventWaitHandle.OpenExisting(ShowName, EventWaitHandleRights.Modify | EventWaitHandleRights.Synchronize))
                {
                    Native.AllowSetForegroundWindow(-1); // разрешить окну защиты выйти на передний план
                    e.Set();
                    return true;
                }
            }
            catch { return false; }
        }

        /// <summary>Ярлык «VPN Kill Switch»: открыть окно работающей защиты, а если она не запущена — запустить.</summary>
        public static int OpenSettings()
        {
            if (Signal()) return 0;
            string o;
            if (Util.Run("schtasks", "/run /tn \"" + Const.TaskName + "\"", out o) == 0)
                for (int i = 0; i < 40; i++) { Thread.Sleep(250); if (Signal()) return 0; }
            // задачи нет или она не запускается — запуск с запросом прав
            return Util.RelaunchElevated("--run --show") ? 0 : 1;
        }
    }

    // ------------------------------------------------------------------ окно "запуск заблокирован"
    static class Blocked
    {
        public static void Show(string[] args)
        {
            string target = args.Length > 1 ? args[1].Trim('"') : "приложение";
            bool created;
            using (var m = new Mutex(true, @"Local\VpnKillSwitch_BlockedMsg", out created))
            {
                if (!created) return; // одно сообщение за раз, без спама от подпроцессов
                MessageBox.Show("Запуск «" + Path.GetFileName(target) + "» заблокирован.\n\nVPN не подключён или трафик идёт не через него.",
                    "VPN Kill Switch", MessageBoxButtons.OK, MessageBoxIcon.Warning,
                    MessageBoxDefaultButton.Button1, MessageBoxOptions.DefaultDesktopOnly);
            }
        }
    }

    // ------------------------------------------------------------------ утилиты
    static class Util
    {
        public static bool IsAdmin()
        {
            using (var id = WindowsIdentity.GetCurrent())
                return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }

        /// <summary>Пользователь, вошедший за консоль (владелец explorer.exe активного сеанса), и есть ли у него права администратора.</summary>
        public static void GetInteractiveUser(out string name, out bool isAdmin)
        {
            name = WindowsIdentity.GetCurrent().Name;
            isAdmin = IsAdmin();
            int session = Native.WTSGetActiveConsoleSessionId();
            foreach (var p in Process.GetProcessesByName("explorer"))
            {
                using (p)
                {
                    try
                    {
                        if (p.SessionId != session) continue;
                        IntPtr tok;
                        if (!Native.OpenProcessTokenPublic(p.Handle, 0x8 /*TOKEN_QUERY*/, out tok)) continue;
                        try
                        {
                            using (var id = new WindowsIdentity(tok))
                            {
                                name = id.Name;
                                // TokenElevationTypeLimited (3) = администратор с UAC; иначе смотрим членство напрямую
                                isAdmin = Native.ElevationType(tok) == 3 || new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
                            }
                            return;
                        }
                        finally { Native.CloseHandlePublic(tok); }
                    }
                    catch { }
                }
            }
        }

        public static bool RelaunchElevated(string arg)
        {
            try
            {
                Process.Start(new ProcessStartInfo(Application.ExecutablePath, arg) { Verb = "runas", UseShellExecute = true });
                return true;
            }
            catch (Win32Exception) { return false; } // пользователь отказал в UAC
        }

        /// <summary>Останавливает основной процесс и сторожа. Пока идёт остановка, поднят флаг Stop —
        /// иначе они перезапускали бы друг друга.</summary>
        public static void KillOtherInstances()
        {
            int me = Process.GetCurrentProcess().Id;
            using (new EventWaitHandle(true, EventResetMode.ManualReset, Watchdog.StopName))
            {
                for (int round = 0; round < 20; round++)
                {
                    int left = 0;
                    foreach (var p in Process.GetProcessesByName(Const.AppName))
                    {
                        try { if (p.Id != me && !p.HasExited) { left++; p.Kill(); p.WaitForExit(2000); } } catch { }
                        p.Dispose();
                    }
                    if (left == 0) break;
                    Thread.Sleep(250);
                }
            }
        }

        public static int Run(string file, string args, out string output)
        {
            var psi = new ProcessStartInfo(file, args)
            {
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true
            };
            using (var p = Process.Start(psi))
            {
                output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
                p.WaitForExit(30000);
                return p.HasExited ? p.ExitCode : -1;
            }
        }

        public static void StartNoWait(string file, string args)
        {
            try { using (Process.Start(file, args)) { } } catch (Exception ex) { Log.Write(ex.Message); }
        }

        public static IEnumerable<string> FindExes(string dir)
        {
            var result = new List<string>();
            var stack = new Stack<string>();
            stack.Push(dir);
            while (stack.Count > 0)
            {
                string d = stack.Pop();
                try { result.AddRange(Directory.GetFiles(d, "*.exe")); } catch { }
                try
                {
                    foreach (string sd in Directory.GetDirectories(d))
                        if ((File.GetAttributes(sd) & FileAttributes.ReparsePoint) == 0) stack.Push(sd);
                }
                catch { }
            }
            return result.Select(Path.GetFullPath);
        }

        public static string Hash(string s)
        {
            ulong h = 14695981039346656037UL;
            foreach (char c in s) { h ^= c; h *= 1099511628211UL; }
            return h.ToString("x16");
        }

/// <summary>Значок-щит для трея: цвет состояния, внутри галочка (разрешено) или черта (заблокировано).
        /// Размер берётся из системы, чтобы значок был чётким при любом масштабе экрана.</summary>
        public static Icon MakeIcon(Color color, bool lockedShape)
        {
            int n = Math.Max(16, SystemInformation.SmallIconSize.Width);
            using (var bmp = new Bitmap(n, n))
            {
                using (var g = Graphics.FromImage(bmp))
                using (var b = new SolidBrush(color))
                using (var path = new GraphicsPath())
                {
                    g.SmoothingMode = SmoothingMode.AntiAlias;
                    g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                    // щит в координатах 256×256 (как в app.ico), растянутый на весь значок
                    float k = n / 176f;
                    g.TranslateTransform((n - 136 * k) / 2f - 60 * k, (n - 170 * k) / 2f - 44 * k);
                    g.ScaleTransform(k, k);
                    path.AddLine(128, 44, 196, 70); path.AddLine(196, 70, 196, 126);
                    path.AddBezier(196, 126, 196, 170, 166, 198, 128, 214);
                    path.AddBezier(128, 214, 90, 198, 60, 170, 60, 126);
                    path.AddLine(60, 126, 60, 70); path.CloseFigure();
                    g.FillPath(b, path);
                    using (var w = new Pen(Color.White, 20f) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round })
                    {
                        if (lockedShape) g.DrawLine(w, 98, 128, 158, 128);                                         // черта — запрещено
                        else g.DrawLines(w, new[] { new PointF(98, 128), new PointF(120, 150), new PointF(160, 106) }); // галочка
                    }
                }
                return Icon.FromHandle(bmp.GetHicon());
            }
        }
    }

    static class Log
    {
        static readonly object sync = new object();
        public static void Write(string msg)
        {
            try
            {
                lock (sync)
                {
                    Directory.CreateDirectory(Const.DataDir);
                    var fi = new FileInfo(Const.LogPath);
                    if (fi.Exists && fi.Length > 1024 * 1024)
                    {
                        string old = Const.LogPath + ".old";
                        if (File.Exists(old)) File.Delete(old);
                        File.Move(Const.LogPath, old);
                    }
                    File.AppendAllText(Const.LogPath, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss ") + msg + Environment.NewLine, Encoding.UTF8);
                }
            }
            catch { }
        }
    }

    // ------------------------------------------------------------------ WinAPI
    static class Native
    {
        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder sb, ref int size);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

        // ---- права доступа к файлам
        public const uint READ_CONTROL = 0x00020000, WRITE_DAC = 0x00040000, FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        public const int DACL_SECURITY_INFORMATION = 4;
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
        [DllImport("advapi32.dll", SetLastError = true)]
        static extern bool GetKernelObjectSecurity(Microsoft.Win32.SafeHandles.SafeFileHandle h, int info, byte[] sd, int len, out int needed);
        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool SetKernelObjectSecurity(Microsoft.Win32.SafeHandles.SafeFileHandle h, int info, byte[] sd);

        public static byte[] GetSecurity(Microsoft.Win32.SafeHandles.SafeFileHandle h, int info)
        {
            int need;
            GetKernelObjectSecurity(h, info, null, 0, out need);
            if (need <= 0) throw new Win32Exception();
            var buf = new byte[need];
            if (!GetKernelObjectSecurity(h, info, buf, need, out need)) throw new Win32Exception();
            return buf;
        }

        // ---- привилегии процесса
        [StructLayout(LayoutKind.Sequential)] struct TOKEN_PRIVILEGES { public int Count; public long Luid; public int Attr; }
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr proc, int access, out IntPtr token);
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool LookupPrivilegeValue(string sys, string name, out long luid);
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TOKEN_PRIVILEGES tp, int len, IntPtr prev, IntPtr retLen);
        [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();

        public static bool EnablePrivilege(string name)
        {
            IntPtr tok;
            if (!OpenProcessToken(GetCurrentProcess(), 0x20 | 0x8 /*ADJUST|QUERY*/, out tok)) return false;
            try
            {
                var tp = new TOKEN_PRIVILEGES { Count = 1, Attr = 2 /*SE_PRIVILEGE_ENABLED*/ };
                if (!LookupPrivilegeValue(null, name, out tp.Luid)) return false;
                return AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero) && Marshal.GetLastWin32Error() == 0;
            }
            finally { CloseHandle(tok); }
        }
        [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr h, uint code);
        [DllImport("kernel32.dll")] static extern bool GetProcessTimes(IntPtr h, out long creation, out long exit, out long kernel, out long user);
        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint pid);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "Process32FirstW")] static extern bool Process32First(IntPtr h, ref PROCESSENTRY32 e);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "Process32NextW")] static extern bool Process32Next(IntPtr h, ref PROCESSENTRY32 e);
        [DllImport("shlwapi.dll", CharSet = CharSet.Unicode)] public static extern int SHLoadIndirectString(string source, StringBuilder outBuf, int cchOutBuf, IntPtr reserved);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern bool DeleteFile(string path);
        [DllImport("user32.dll")] public static extern bool AllowSetForegroundWindow(int processId);
        [DllImport("kernel32.dll")] public static extern int WTSGetActiveConsoleSessionId();
        [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr token, int cls, out int info, int len, out int retLen);
        public static bool OpenProcessTokenPublic(IntPtr proc, int access, out IntPtr token) { return OpenProcessToken(proc, access, out token); }
        public static void CloseHandlePublic(IntPtr h) { CloseHandle(h); }
        public static int ElevationType(IntPtr token)
        {
            int v, len;
            return GetTokenInformation(token, 18 /*TokenElevationType*/, out v, 4, out len) ? v : 0;
        }
        [DllImport("wtsapi32.dll", SetLastError = true)] public static extern bool WTSRegisterSessionNotification(IntPtr hWnd, int flags);
        [DllImport("wtsapi32.dll")] public static extern bool WTSUnRegisterSessionNotification(IntPtr hWnd);
        [DllImport("iphlpapi.dll")] public static extern int GetBestInterface(uint destAddr, out uint bestIfIndex);
        [DllImport("user32.dll", SetLastError = true)] public static extern IntPtr RegisterPowerSettingNotification(IntPtr hRecipient, ref Guid powerSettingGuid, int flags);
        [DllImport("user32.dll")] public static extern bool UnregisterPowerSettingNotification(IntPtr handle);

        const uint PROCESS_TERMINATE = 0x0001, PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct PROCESSENTRY32
        {
            public uint dwSize, cntUsage, th32ProcessID;
            public IntPtr th32DefaultHeapID;
            public uint th32ModuleID, cntThreads, th32ParentProcessID;
            public int pcPriClassBase;
            public uint dwFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szExeFile;
        }

        public static string GetPath(int pid)
        {
            IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero) return null;
            try
            {
                var sb = new StringBuilder(1024);
                int size = sb.Capacity;
                return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString() : null;
            }
            finally { CloseHandle(h); }
        }

        public static long StartTime(int pid)
        {
            IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero) return 0;
            try { long c, e, k, u; return GetProcessTimes(h, out c, out e, out k, out u) ? c : 0; }
            finally { CloseHandle(h); }
        }

        public static bool Kill(int pid)
        {
            IntPtr h = OpenProcess(PROCESS_TERMINATE, false, pid);
            if (h == IntPtr.Zero) return false;
            try { return TerminateProcess(h, 1); }
            finally { CloseHandle(h); }
        }

        /// <summary>Список [PID, ParentPID] всех процессов.</summary>
        public static List<int[]> Snapshot()
        {
            var list = new List<int[]>();
            IntPtr h = CreateToolhelp32Snapshot(2 /*TH32CS_SNAPPROCESS*/, 0);
            if (h == new IntPtr(-1)) return list;
            try
            {
                var e = new PROCESSENTRY32 { dwSize = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32)) };
                if (Process32First(h, ref e))
                    do list.Add(new[] { (int)e.th32ProcessID, (int)e.th32ParentProcessID });
                    while (Process32Next(h, ref e));
            }
            finally { CloseHandle(h); }
            return list;
        }
    }
}
