// Окно настроек VPN Kill Switch на WPF (разметка — SettingsWindow.xaml / RunningPicker.xaml, встроены в exe).
// WPF сам масштабируется под любой масштаб экрана (125 %, 150 %, 175 %…).
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Interop;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using WF = System.Windows.Forms;

namespace VpnKillSwitch
{
    class SettingsUi
    {
        readonly KillSwitch ks;          // null — окно открыто из установщика (первоначальная настройка)
        readonly Window w;
        readonly DispatcherTimer timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        readonly Dictionary<RadioButton, FrameworkElement> pages = new Dictionary<RadioButton, FrameworkElement>();
        Config cfg;
        public bool IsOpen;

        T E<T>(string name) where T : class { return (T)w.FindName(name); }

        public static Window LoadXaml(string resource)
        {
            using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("VpnKillSwitch." + resource))
                return (Window)XamlReader.Load(s);
        }

        static SolidColorBrush Brush(string hex)
        {
            var b = (SolidColorBrush)new BrushConverter().ConvertFromString(hex);
            b.Freeze();
            return b;
        }

        public SettingsUi(KillSwitch ks)
        {
            this.ks = ks;
            w = LoadXaml("SettingsWindow.xaml");

            // окно не больше рабочей области экрана (при большом масштабе экран «маленький»)
            var wa = SystemParameters.WorkArea;
            w.Width = Math.Max(w.MinWidth, Math.Min(w.Width, wa.Width - 40));
            w.Height = Math.Max(w.MinHeight, Math.Min(w.Height, wa.Height - 40));
            try
            {
                using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("VpnKillSwitch.app.ico"))
                    w.Icon = BitmapFrame.Create(s, BitmapCreateOptions.None, BitmapCacheOption.OnLoad);
            }
            catch { }

            pages[E<RadioButton>("NavOverview")] = E<FrameworkElement>("PageOverview");
            pages[E<RadioButton>("NavVpn")] = E<FrameworkElement>("PageVpn");
            pages[E<RadioButton>("NavApps")] = E<FrameworkElement>("PageApps");
            pages[E<RadioButton>("NavProtection")] = E<FrameworkElement>("PageProtection");
            pages[E<RadioButton>("NavNotify")] = E<FrameworkElement>("PageNotify");
            foreach (var kv in pages)
            {
                var page = kv.Value;
                kv.Key.Checked += (s, e) =>
                {
                    foreach (var p in pages.Values) p.Visibility = p == page ? Visibility.Visible : Visibility.Collapsed;
                    E<ScrollViewer>("Scroll").ScrollToTop();
                };
            }

            Wire();
            LoadValues();

            if (ks == null)
            {
                w.Title = "VPN Kill Switch — первоначальная настройка";
                E<Button>("BtnSave").Content = "Сохранить";
                E<Button>("BtnCheck").Visibility = Visibility.Collapsed;
                E<RadioButton>("NavVpn").IsChecked = true;
            }
            else E<RadioButton>("NavOverview").IsChecked = true;

            timer.Tick += (s, e) => RefreshStatus();
            timer.Start();
            RefreshStatus();
            w.Closed += (s, e) =>
            {
                IsOpen = false;
                timer.Stop();
                if (ks != null) ks.Notify("Окно закрыто, защита продолжает работать.\nОткрыть снова: значок в трее или поиск «VPN Kill Switch».");
            };
        }

        public void ShowModeless()
        {
            System.Windows.Forms.Integration.ElementHost.EnableModelessKeyboardInterop(w);
            IsOpen = true;
            w.Show();
            Activate();
        }

        public bool ShowModal()
        {
            IsOpen = true;
            return w.ShowDialog() == true;
        }

        public void Activate()
        {
            if (w.WindowState == WindowState.Minimized) w.WindowState = WindowState.Normal;
            w.Activate();
            w.Topmost = true;    // гарантированно поверх остальных окон
            w.Topmost = false;
            w.Focus();
        }

        void Msg(string text, MessageBoxImage icon)
        {
            MessageBox.Show(w, text, "VPN Kill Switch", MessageBoxButton.OK, icon);
        }

        // ================================================================ обработчики
        void Wire()
        {
            E<Hyperlink>("LinkLog").Click += (s, e) => Util.StartNoWait("notepad.exe", "\"" + Const.LogPath + "\"");
            E<Hyperlink>("LinkIni").Click += (s, e) => Util.StartNoWait("notepad.exe", "\"" + Const.ConfigPath + "\"");

            E<Button>("BtnSave").Click += (s, e) => Save();
            E<Button>("BtnCheck").Click += (s, e) =>
            {
                if (ks == null) return;
                string r = ks.CheckNow();
                RefreshStatus();
                Msg(r, MessageBoxImage.Information);
            };

            // VPN
            var cb = E<ComboBox>("CbAdapter");
            E<Button>("BtnRefresh").Click += (s, e) => FillAdapters();
            // подставляем адрес только когда пользователь сам выбрал пункт в раскрытом списке
            cb.SelectionChanged += (s, e) =>
            {
                var a = cb.SelectedItem as AdapterItem;
                if (a == null || !cb.IsDropDownOpen) return;
                E<TextBox>("TbAllowed").Text = a.Ip;
                E<TextBox>("TbAdapter").Text = a.Name;
            };
            E<Button>("BtnDetect").Click += (s, e) => DetectPublic();

            // Приложения
            var lbT = E<ListBox>("LbTargets");
            var lbN = E<ListBox>("LbNames");
            E<Button>("BtnFolder").Click += (s, e) =>
            {
                using (var d = new WF.FolderBrowserDialog { Description = "Папка приложения — будут заблокированы все .exe внутри неё" })
                    if (d.ShowDialog() == WF.DialogResult.OK) AddUnique(lbT, d.SelectedPath);
            };
            E<Button>("BtnExe").Click += (s, e) =>
            {
                var d = new Microsoft.Win32.OpenFileDialog { Filter = "Программы (*.exe)|*.exe", Title = "Выберите exe приложения" };
                if (d.ShowDialog(w) == true) AddUnique(lbT, d.FileName);
            };
            E<Button>("BtnRunning").Click += (s, e) =>
            {
                bool byName;
                string v = RunningPicker.Pick(w, out byName);
                if (v == null) return;
                AddUnique(byName ? lbN : lbT, v);
            };
            E<Button>("BtnDelTarget").Click += (s, e) => { if (lbT.SelectedIndex >= 0) lbT.Items.RemoveAt(lbT.SelectedIndex); };
            E<Button>("BtnDelName").Click += (s, e) => { if (lbN.SelectedIndex >= 0) lbN.Items.RemoveAt(lbN.SelectedIndex); };
            var tbNew = E<TextBox>("TbNewName");
            RoutedEventHandler add = (s, e) =>
            {
                string v = tbNew.Text.Trim();
                if (v.Length == 0) return;
                if (v.Replace("*", "").Replace("?", "").Trim().Length < 3)
                { Msg("Слишком общий шаблон: нужно минимум 3 обычных символа.", MessageBoxImage.Warning); return; }
                AddUnique(lbN, v);
                tbNew.Clear();
            };
            E<Button>("BtnAddName").Click += add;
            tbNew.KeyDown += (s, e) => { if (e.Key == System.Windows.Input.Key.Enter) { add(s, null); e.Handled = true; } };
            foreach (var lb in new[] { lbT, lbN })
            {
                var l = lb;
                l.KeyDown += (s, e) => { if (e.Key == System.Windows.Input.Key.Delete && l.SelectedIndex >= 0) l.Items.RemoveAt(l.SelectedIndex); };
            }
        }

        static void AddUnique(ListBox lb, string v)
        {
            if (string.IsNullOrWhiteSpace(v)) return;
            foreach (var o in lb.Items) if (string.Equals(o as string, v, StringComparison.OrdinalIgnoreCase)) return;
            lb.Items.Add(v);
            lb.SelectedIndex = lb.Items.Count - 1;
            lb.ScrollIntoView(lb.SelectedItem);
        }

        // ================================================================ адаптеры и внешний IP
        class AdapterItem
        {
            public string Name, Ip, Desc; public bool Default;
            public override string ToString() { return (Default ? "★  " : "") + Name + "  —  " + Ip + "   (" + Desc + ")"; }
        }

        void FillAdapters()
        {
            var cb = E<ComboBox>("CbAdapter");
            cb.Items.Clear();
            int best = -1;
            uint b;
            if (Native.GetBestInterface(BitConverter.ToUInt32(IPAddress.Parse("1.1.1.1").GetAddressBytes(), 0), out b) == 0) best = (int)b;
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up || ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                IPInterfaceProperties p;
                try { p = ni.GetIPProperties(); } catch { continue; }
                int idx = -1;
                try { var v4 = p.GetIPv4Properties(); if (v4 != null) idx = v4.Index; } catch { }
                foreach (var ua in p.UnicastAddresses)
                {
                    if (ua.Address.AddressFamily != AddressFamily.InterNetwork || ua.Address.ToString().StartsWith("169.254.")) continue;
                    var it = new AdapterItem { Name = ni.Name, Ip = ua.Address.ToString(), Desc = ni.Description, Default = idx == best };
                    if (it.Default) cb.Items.Insert(0, it); else cb.Items.Add(it);
                }
            }
            string cur = E<TextBox>("TbAllowed").Text.Trim();
            foreach (AdapterItem a in cb.Items) if (cur.Split(',').Select(x => x.Trim()).Contains(a.Ip)) { cb.SelectedItem = a; break; }
        }

        void DetectPublic()
        {
            var btn = E<Button>("BtnDetect");
            var lbl = E<TextBlock>("PublicNow");
            btn.IsEnabled = false;
            lbl.Visibility = Visibility.Visible;
            lbl.Foreground = Brush("#667085");
            lbl.Text = "Проверяю…";
            var urls = (cfg ?? new Config()).PublicIPCheckUrls;
            ThreadPool.QueueUserWorkItem(_ =>
            {
                string err;
                var ip = PublicIpChecker.Fetch(urls, out err);
                w.Dispatcher.BeginInvoke((Action)(() =>
                {
                    btn.IsEnabled = true;
                    if (ip == null) { lbl.Foreground = Brush("#DC2626"); lbl.Text = "Не удалось определить: " + err; return; }
                    lbl.Foreground = Brush("#16A34A");
                    lbl.Text = "Сейчас вы выходите в интернет с адреса " + ip;
                    var tb = E<TextBox>("TbPublic");
                    var list = tb.Text.Split(new[] { ',', ' ', ';' }, StringSplitOptions.RemoveEmptyEntries).ToList();
                    if (list.Count == 0) tb.Text = ip.ToString();
                    else if (!list.Contains(ip.ToString()) &&
                             MessageBox.Show(w, "Текущий внешний IP: " + ip + "\nДобавить его к списку разрешённых?", "VPN Kill Switch",
                                             MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes)
                        tb.Text = string.Join(", ", list) + ", " + ip;
                }));
            });
        }

        // ================================================================ загрузка / сохранение
        void LoadValues()
        {
            cfg = Config.Load();
            E<TextBox>("TbAllowed").Text = string.Join(", ", cfg.AllowedIPs);
            E<TextBox>("TbAdapter").Text = cfg.Adapter;
            E<TextBox>("TbPublic").Text = string.Join(", ", cfg.PublicIPs);
            E<CheckBox>("ChkRoute").IsChecked = cfg.RequireDefaultRoute;
            E<TextBox>("TbRouteHost").Text = cfg.RouteCheckHost.ToString();
            var lbT = E<ListBox>("LbTargets"); lbT.Items.Clear(); foreach (var t in cfg.Targets) AddUnique(lbT, t);
            var lbN = E<ListBox>("LbNames"); lbN.Items.Clear(); foreach (var n in cfg.TargetNames) AddUnique(lbN, n);
            lbT.SelectedIndex = -1; lbN.SelectedIndex = -1;
            E<CheckBox>("ChkFw").IsChecked = cfg.Firewall;
            E<CheckBox>("ChkFileLock").IsChecked = cfg.FileLock;
            E<CheckBox>("ChkKillDesc").IsChecked = cfg.KillDescendants;
            E<CheckBox>("ChkWinL").IsChecked = cfg.LockOnWinL;
            E<TextBox>("TbUnlock").Text = cfg.UnlockDelayMs.ToString();
            E<TextBox>("TbPubInt").Text = cfg.PublicIPIntervalSec.ToString();
            E<TextBox>("TbPoll").Text = cfg.PollMs.ToString();
            E<TextBox>("TbNotify").Text = cfg.NotifySeconds.ToString(System.Globalization.CultureInfo.InvariantCulture);
            FillAdapters();
        }

        bool Fail(string nav, string msg, Control focus)
        {
            E<RadioButton>(nav).IsChecked = true;
            Msg(msg, MessageBoxImage.Warning);
            if (focus != null) focus.Focus();
            return false;
        }

        static bool Ips(string text, out string bad)
        {
            bad = null;
            foreach (string s in text.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
            {
                IPAddress ip;
                if (!IPAddress.TryParse(s, out ip)) { bad = s; return false; }
            }
            return true;
        }

        bool Int(string box, int min, int max, string nav, string what, out int v)
        {
            var tb = E<TextBox>(box);
            if (int.TryParse(tb.Text.Trim(), out v) && v >= min && v <= max) return true;
            Fail(nav, what + ": введите целое число от " + min + " до " + max + ".", tb);
            return false;
        }

        void Save()
        {
            string bad;
            var tbA = E<TextBox>("TbAllowed"); var tbP = E<TextBox>("TbPublic"); var tbR = E<TextBox>("TbRouteHost");
            if (!Ips(tbA.Text, out bad)) { Fail("NavVpn", "Неверный локальный IP: " + bad, tbA); return; }
            if (!Ips(tbP.Text, out bad)) { Fail("NavVpn", "Неверный внешний IP: " + bad, tbP); return; }
            IPAddress rh;
            if (!IPAddress.TryParse(tbR.Text.Trim(), out rh)) { Fail("NavVpn", "Неверный адрес для проверки маршрута.", tbR); return; }
            if (tbA.Text.Trim().Length == 0 && tbP.Text.Trim().Length == 0)
            { Fail("NavVpn", "Укажите локальный IP туннеля или внешний IP — иначе доступ будет закрыт всегда.", tbA); return; }

            int unlock, pubInt, poll;
            if (!Int("TbUnlock", 0, 60000, "NavProtection", "Задержка разблокировки", out unlock)) return;
            if (!Int("TbPubInt", 3, 3600, "NavProtection", "Проверка внешнего IP", out pubInt)) return;
            if (!Int("TbPoll", 250, 60000, "NavProtection", "Опрос сети", out poll)) return;
            double notify;
            if (!double.TryParse(E<TextBox>("TbNotify").Text.Trim().Replace(',', '.'), System.Globalization.NumberStyles.Float,
                                 System.Globalization.CultureInfo.InvariantCulture, out notify) || notify < 0 || notify > 60)
            { Fail("NavNotify", "Время показа уведомлений: число от 0 до 60.", E<TextBox>("TbNotify")); return; }

            var lbT = E<ListBox>("LbTargets"); var lbN = E<ListBox>("LbNames");
            if (lbT.Items.Count == 0 && lbN.Items.Count == 0)
            {
                E<RadioButton>("NavApps").IsChecked = true;
                if (MessageBox.Show(w, "Не выбрано ни одного приложения — блокировать будет нечего. Всё равно сохранить?", "VPN Kill Switch",
                                    MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
            }

            Func<string, string> norm = s => string.Join(",", s.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries));
            Func<bool?, string> b = x => x == true ? "true" : "false";
            var v = new Dictionary<string, string>
            {
                { "AllowedIP", norm(tbA.Text) },
                { "Adapter", E<TextBox>("TbAdapter").Text.Trim() },
                { "PublicIP", norm(tbP.Text) },
                { "RequireDefaultRoute", b(E<CheckBox>("ChkRoute").IsChecked) },
                { "RouteCheckHost", rh.ToString() },
                { "Target", string.Join(";", lbT.Items.Cast<string>()) },
                { "TargetName", string.Join(";", lbN.Items.Cast<string>()) },
                { "Firewall", b(E<CheckBox>("ChkFw").IsChecked) },
                { "FileLock", b(E<CheckBox>("ChkFileLock").IsChecked) },
                { "KillDescendants", b(E<CheckBox>("ChkKillDesc").IsChecked) },
                { "LockOnWinL", b(E<CheckBox>("ChkWinL").IsChecked) },
                { "UnlockDelayMs", unlock.ToString() },
                { "PublicIPIntervalSec", pubInt.ToString() },
                { "PollMs", poll.ToString() },
                { "NotifySeconds", notify.ToString(System.Globalization.CultureInfo.InvariantCulture) },
            };
            try { Config.Save(v); }
            catch (Exception ex) { Msg("Не удалось сохранить настройки: " + ex.Message, MessageBoxImage.Error); return; }

            cfg = Config.Load();
            if (ks == null) { w.DialogResult = true; return; }   // установщик: закрываем окно

            ks.ApplyNow();
            RefreshStatus();
            var icon = E<TextBlock>("SavedIcon"); var txt = E<TextBlock>("SavedText");
            icon.Visibility = Visibility.Visible;
            txt.Text = "Сохранено и применено";
            var t = new DispatcherTimer { Interval = TimeSpan.FromSeconds(3) };
            t.Tick += (s, e) => { icon.Visibility = Visibility.Collapsed; txt.Text = ""; t.Stop(); };
            t.Start();
        }

        // ================================================================ состояние
        void RefreshStatus()
        {
            var card = E<Border>("StatusCard"); var iconBg = E<Border>("StatusIconBg");
            var icon = E<TextBlock>("StatusIcon"); var title = E<TextBlock>("StatusTitle"); var reason = E<TextBlock>("StatusReason");
            var sideDot = E<System.Windows.Shapes.Ellipse>("SideDot"); var side = E<TextBlock>("SideStatus");

            string local = cfg.AllowedIPs.Count > 0 ? string.Join(", ", cfg.AllowedIPs) : "не задан";
            E<TextBlock>("StatLocal").Text = local;
            E<TextBlock>("StatLocalSub").Text = cfg.Adapter.Length > 0 ? cfg.Adapter : "любой адаптер";
            E<TextBlock>("StatPublic").Text = cfg.PublicIPs.Count > 0 ? string.Join(", ", cfg.PublicIPs) : "—";
            E<TextBlock>("StatPublicSub").Text = cfg.PublicIPs.Count > 0 ? "каждые " + cfg.PublicIPIntervalSec + " с" : "не проверяется";
            int apps = cfg.Targets.Count + cfg.TargetNames.Count;
            E<TextBlock>("StatApps").Text = apps + " " + Plural(apps, "правило", "правила", "правил");
            E<TextBlock>("StatAppsSub").Text = ks != null ? ks.ExeCount + " exe под запретом" : "после установки";

            if (ks == null)
            {
                card.Background = Brush("#EEF4FF"); card.BorderBrush = Brush("#C7D7FE"); iconBg.Background = Brush("#2563EB");
                icon.Text = ""; title.Text = "Первоначальная настройка"; title.Foreground = Brush("#1D4ED8");
                reason.Text = "Укажите VPN и приложения, затем нажмите «Сохранить».";
                sideDot.Fill = Brush("#2563EB"); side.Text = "настройка";
                return;
            }
            bool locked = ks.IsLocked;
            if (locked)
            {
                card.Background = Brush("#FEF3F2"); card.BorderBrush = Brush("#FECDCA"); iconBg.Background = Brush("#DC2626");
                icon.Text = ""; title.Text = "Доступ заблокирован"; title.Foreground = Brush("#B42318");
                reason.Text = "Причина: " + ks.Reason;
                sideDot.Fill = Brush("#DC2626"); side.Text = "заблокировано";
            }
            else
            {
                card.Background = Brush("#ECFDF3"); card.BorderBrush = Brush("#ABEFC6"); iconBg.Background = Brush("#16A34A");
                icon.Text = ""; title.Text = "Доступ разрешён"; title.Foreground = Brush("#067647");
                reason.Text = "VPN подтверждён: " + ks.VpnIp;
                sideDot.Fill = Brush("#16A34A"); side.Text = "разрешено";
            }
        }

        static string Plural(int n, string one, string few, string many)
        {
            int m10 = n % 10, m100 = n % 100;
            if (m10 == 1 && m100 != 11) return one;
            if (m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14)) return few;
            return many;
        }
    }

    // ==================================================================== выбор из запущенных
    public class PickItem
    {
        public string Name { get; set; }
        public string Path { get; set; }
        public ImageSource Icon { get; set; }
    }

    static class RunningPicker
    {
        public static string Pick(Window owner, out bool byName)
        {
            byName = false;
            var pw = SettingsUi.LoadXaml("RunningPicker.xaml");
            pw.Owner = owner;
            pw.Resources.MergedDictionaries.Add(owner.Resources);   // общие стили
            pw.Icon = owner.Icon;

            var list = (ListBox)pw.FindName("List");
            var search = (TextBox)pw.FindName("TbSearch");
            var all = Load();
            list.ItemsSource = all;
            search.TextChanged += (s, e) =>
            {
                string f = search.Text.Trim();
                list.ItemsSource = f.Length == 0 ? all : all.Where(i =>
                    i.Name.IndexOf(f, StringComparison.CurrentCultureIgnoreCase) >= 0 ||
                    i.Path.IndexOf(f, StringComparison.CurrentCultureIgnoreCase) >= 0).ToList();
            };

            string result = null;
            bool name = false;
            Action<bool> choose = n =>
            {
                var it = list.SelectedItem as PickItem;
                if (it == null) { MessageBox.Show(pw, "Выберите приложение в списке.", "VPN Kill Switch"); return; }
                result = n ? it.Name : it.Path;
                name = n;
                pw.DialogResult = true;
            };
            ((Button)pw.FindName("BtnByPath")).Click += (s, e) => choose(false);
            ((Button)pw.FindName("BtnByName")).Click += (s, e) => choose(true);
            list.MouseDoubleClick += (s, e) => { if (list.SelectedItem != null) choose(false); };
            pw.Loaded += (s, e) => search.Focus();

            pw.ShowDialog();
            byName = name;
            return result;
        }

        static List<PickItem> Load()
        {
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var items = new List<PickItem>();
            foreach (var p in Native.Snapshot())
            {
                string path = Native.GetPath(p[0]);
                if (path == null || path.StartsWith(win, StringComparison.OrdinalIgnoreCase) ||
                    path.StartsWith(Const.InstallDir, StringComparison.OrdinalIgnoreCase) || !seen.Add(path)) continue;
                string name = null;
                var pk = PackageNames.Get(path);
                if (pk.Count > 0) name = pk[pk.Count - 1];
                if (name == null)
                    try { var vi = FileVersionInfo.GetVersionInfo(path); if (!string.IsNullOrWhiteSpace(vi.FileDescription)) name = vi.FileDescription.Trim(); } catch { }
                if (name == null) name = System.IO.Path.GetFileNameWithoutExtension(path);
                ImageSource img = null;
                try
                {
                    using (var ic = System.Drawing.Icon.ExtractAssociatedIcon(path))
                    {
                        var bs = Imaging.CreateBitmapSourceFromHIcon(ic.Handle, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions());
                        bs.Freeze();
                        img = bs;
                    }
                }
                catch { }
                items.Add(new PickItem { Name = name, Path = path, Icon = img });
            }
            return items.OrderBy(i => i.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
        }
    }
}
