
# Forwarded by the elevation relaunch below, never passed by hand. After
# elevation $env:LOCALAPPDATA and HKCU belong to whichever account approved
# UAC, which under over-the-shoulder UAC is the admin and not the user whose
# Brave profile holds the leaked prefs. These carry the invoking user's path
# and SID across. $OriginalSid is read further down; dropping it from this
# block does not fail loudly, it silently scrubs the wrong hive.
# Must stay the literal first statement of the file.
param (
    [string] $OriginalLocalAppData,
    [string] $OriginalSid
)

# SlimBrave Neo - debloat and harden Brave Browser on Windows.
# https://github.com/ChaoticSi1ence/SlimBrave-Neo
#
# One self-contained script. Writes Chromium enterprise managed policy to
# HKLM\SOFTWARE\Policies\BraveSoftware\Brave; Brave reads it at startup.
#
# Relaunches itself elevated so Apply and
# Reset can write machine policy. Capture the path BEFORE anything else: under
# `iex (irm ...)` or an unsaved buffer $MyInvocation.MyCommand.Path is empty,
# and -File "" dies instantly with no diagnostic.
$script:selfPath = $MyInvocation.MyCommand.Path
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$isAdmin = (New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    # $OriginalSid is set only by the relaunch below. Seeing it here means
    # the relaunched copy is still not elevated (UAC off and a standard
    # account, for one), and relaunching again would loop without end.
    if (-not [string]::IsNullOrWhiteSpace($OriginalSid)) {
        [void][System.Windows.Forms.MessageBox]::Show(
            "程序已尝试请求管理员权限重启，但新窗口仍无管理员权限，已自动停止。请改用管理员账户运行。",
            "需要管理员权限",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error)
        exit 1
    }
    if ([string]::IsNullOrWhiteSpace($script:selfPath)) {
        [void][System.Windows.Forms.MessageBox]::Show(
            "请将本脚本保存为本地 .ps1 文件后再运行，以便自动请求管理员权限。",
            "无法获取脚本路径",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error)
        exit 1
    }
    try {
        # ONE quoted string, not an array: Start-Process joins an array with
        # spaces and quotes nothing, so any path containing a space (OneDrive,
        # "John Smith") silently launches the wrong thing. -NoProfile keeps the
        # elevating admin's PowerShell profile out of this process.
        $currentSid = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
        $relaunchArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$($script:selfPath)`"" +
            " -OriginalLocalAppData `"$env:LOCALAPPDATA`" -OriginalSid `"$currentSid`""
        Start-Process -FilePath "powershell.exe" -Verb RunAs -ErrorAction Stop `
            -ArgumentList $relaunchArgs
    } catch {
        # A declined UAC prompt is non-terminating without -ErrorAction Stop,
        # so without this the original would exit silently and look broken.
        # Report the actual error: a blocked or missing powershell.exe is not
        # the user clicking No, and a wrapper needs a non-zero exit either way.
        [void][System.Windows.Forms.MessageBox]::Show(
            "无法以管理员身份重启：$($_.Exception.Message)`n`n应用和还原策略需要管理员权限才能写入系统注册表。",
            "需要管理员权限",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Warning)
        exit 1
    }
    exit
}
# ---------------------------------------------------------------------------
# High DPI & Visual Styles Support
# Fixes blurry window / text rendering on displays with >100% DPI scaling
# ---------------------------------------------------------------------------

try {
    [System.Windows.Forms.Application]::EnableVisualStyles()
} catch {}

try {
    Add-Type -Namespace SlimBrave -Name DpiHelper -MemberDefinition @'
[DllImport("user32.dll")]
public static extern bool SetProcessDpiAwarenessContext(IntPtr dpiContext);

[DllImport("shcore.dll")]
public static extern int SetProcessDpiAwareness(int awareness);

[DllImport("user32.dll")]
public static extern bool SetProcessDPIAware();

public static void EnableDpiAwareness() {
    try {
        // -4 = DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 (Windows 10 1703+)
        if (!SetProcessDpiAwarenessContext((IntPtr)(-4))) {
            // Fallback: 2 = PROCESS_PER_MONITOR_DPI_AWARE (Windows 8.1 / earlier Win10)
            if (SetProcessDpiAwareness(2) != 0) {
                // Fallback: Windows Vista / 7
                SetProcessDPIAware();
            }
        }
    } catch {
        try { SetProcessDPIAware(); } catch {}
    }
}

[DllImport("dwmapi.dll")]
public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);
'@
    [SlimBrave.DpiHelper]::EnableDpiAwareness()
} catch {}

# Layout scale. The process is per-monitor-DPI-aware (above), so Windows does
# not bitmap-scale the window: every pixel literal in the GUI is laid out as
# written, while the fonts are in points and grow with the display. S() maps
# a 96-DPI design pixel to a device pixel so the grid grows with the glyphs.
# Read once, AFTER the awareness call - before it the screen DC reports a
# virtualised 96 - and kept for the life of the window (see the form below).
# It is the system DPI at startup: nothing here handles WM_DPICHANGED, so a
# scaling change after launch, or a drag to a monitor of a different DPI,
# keeps this factor (relaunch to pick up the new one).
$script:DPI = 1.0
try {
    $g0 = [System.Drawing.Graphics]::FromHwnd([IntPtr]::Zero)
    $script:DPI = [double]$g0.DpiX / 96.0
    $g0.Dispose()
} catch {}
function S([double]$px){
    # AwayFromZero: [math]::Round alone is banker's rounding, 22.5 -> 22.
    return [int][math]::Round($px*$script:DPI,[System.MidpointRounding]::AwayFromZero)
}

$machineRegistryPath = "HKLM:\SOFTWARE\Policies\BraveSoftware\Brave"
# HKCU inside the elevated process is the admin's hive, which is the wrong
# one under over-the-shoulder UAC. The invoking user is interactively logged
# on, so their hive is already mounted under HKEY_USERS - address it by SID
# rather than loading it. Falls back to HKCU when the script was already
# elevated (then we ARE the invoking user).
if ([string]::IsNullOrWhiteSpace($OriginalSid)) {
    $userRegistryPath = "HKCU:\SOFTWARE\Policies\BraveSoftware\Brave"
} else {
    $userRegistryPath = "Registry::HKEY_USERS\$OriginalSid\SOFTWARE\Policies\BraveSoftware\Brave"
}

Clear-Host

# The old three-column engine used to live here. Its functions were defined
# a second time by the interface's engine further down, and PowerShell binds
# the LATER definition - so this block was dead at runtime while still
# matching every grep-based test. Removed; see test_ps1_no_function_is_defined_twice.

function Test-ListPolicyIsExactly {
    param (
        [string]   $RegistryPath,
        [string]   $Name,
        [string[]] $Expected
    )
    # Ownership test: is the list on
    # disk exactly the one SlimBrave writes? An admin's own blocklist is a
    # superset (or a different set entirely) and must not be deleted just
    # because the matching box is unchecked. Absent means nothing to
    # protect, so removal is safe. Chromium reads a list in either form (see
    # List-policy helpers), and every form present must be exactly ours.
    # First the REG_SZ holding a JSON array, the form SlimBrave wrote before
    # 0f14e74; ConvertFrom-Json is assigned, never wrapped in @(), because
    # Windows PowerShell 5.1 emits a JSON array as one object.
    $item = Get-ItemProperty -Path $RegistryPath -Name $Name -ErrorAction SilentlyContinue
    if ($null -ne $item) {
        $raw = $item.$Name
        if (-not ($raw -is [string])) { return $false }
        try { $parsed = ConvertFrom-Json -InputObject $raw -ErrorAction Stop } catch { return $false }
        $vals = @()
        foreach ($x in $parsed) { $vals += [string]$x }
        if (-not (($vals.Count -eq $Expected.Count) -and -not (Compare-Object $vals $Expected))) { return $false }
    }
    # Then the numbered values in the subkey.
    $listKey = Join-Path $RegistryPath $Name
    if (-not (Test-Path $listKey)) { return $true }
    $props = Get-ItemProperty -Path $listKey -ErrorAction SilentlyContinue
    if (-not $props) { return $true }
    $actual = @()
    foreach ($p in $props.PSObject.Properties) {
        if ($p.Name -match '^\d+$') { $actual += [string]$p.Value }
    }
    # An empty subkey holds no third-party list, so let it be cleaned up.
    if ($actual.Count -eq 0) { return $true }
    return (($actual.Count -eq $Expected.Count) -and -not (Compare-Object $actual $Expected))
}

$telemetryFeatures = @(
    @{ Name = "Disable Metrics Reporting"; Key = "MetricsReportingEnabled"; Value = 0; Type = "DWord"
       Tip = "Stops Brave from uploading crash reports: locks 'Automatically send diagnostic reports' off, hides the prompt after a crash and blocks Send now on brave://crashes. Beta and Nightly turn it on by default; on Release the welcome page pre-ticks it. P3A and the usage ping have their own rows." },
    @{ Name = "Disable URL Data Collection"; Key = "UrlKeyedAnonymizedDataCollectionEnabled"; Value = 0; Type = "DWord"
       Tip = "Locks 'Make searches and browsing better' (URL-keyed anonymized data collection) off. Brave already ships it off; its only switch, the hidden Privacy Guide at brave://settings/privacy/guide, goes away once any policy is set. This also overrides an opt-in made there earlier." },
    @{ Name = "Disable Google Image Descriptions"; Key = "AccessibilityImageLabelsEnabled"; Value = 0; Type = "DWord"
       Tip = "Brave already keeps Google's image descriptions off and no longer offers the opt-in. A profile that accepted it in an older version still sends unlabeled images to Google whenever a screen reader runs; this turns that off and locks it." },
    @{ Name = "Disable P3A Analytics"; Key = "BraveP3AEnabled"; Value = 0; Type = "DWord"
       Tip = "Disables P3A (Privacy-Preserving Product Analytics), Brave's anonymized product usage telemetry." },
    @{ Name = "Disable Stats Ping"; Key = "BraveStatsPingEnabled"; Value = 0; Type = "DWord"
       Tip = "Stops the daily usage ping that counts this install in Brave's active-user statistics, plus the search-engine usage counts it carries and the referral-code check. P3A Analytics sends its own copy of the search counts until it is disabled too." },
    @{ Name = "Limit Variations to Critical Fixes"; Key = "ChromeVariations"; Value = 1; Type = "DWord"; Group = "variations"
       Tip = "Restricts Brave's remote seed (Griffin) to critical studies, so what Brave enables only that way stays off: WebGL/WebGPU fingerprint masking, image metadata stripping (brave://flags restores both), a Google sign-in fix. Takes effect after a restart. Mutually exclusive with Disable Variations." },
    @{ Name = "Disable Variations / Griffin Experiments"; Key = "ChromeVariations"; Value = 2; Type = "DWord"; Group = "variations"
       Tip = "Refuses every Griffin study, critical ones too, so what Brave enables only through its remote seed stays off: WebGL/WebGPU fingerprint masking, image metadata stripping, a Google sign-in fix. The seed still downloads. Takes effect after a restart. Mutually exclusive with Limit Variations." },
    @{ Name = "Disable Enhanced Spell Check"; Key = "SpellCheckServiceEnabled"; Value = 0; Type = "DWord"; Group = "spellcheck"
       Tip = "Locks off enhanced spell check, which sends what you type in web forms to Google. Brave already ships it off with no setting to turn it on; offline spell checking keeps working. Mutually exclusive with Disable Spellcheck, which turns spell checking off altogether and makes this row do nothing." }
)

$privacyFeatures = @(
    @{ Name = "Disable Safe Browsing (security downgrade)"; Key = "SafeBrowsingProtectionLevel"; Value = 0; Type = "DWord"; Group = "safebrowsing"
       Tip = "Turns Safe Browsing fully off. Brave routes these lookups through its own servers, so Google never learns who made them; turning it off buys almost no privacy and costs you the phishing and malware warning pages. Excluded from every preset. Mutually exclusive with Lock Safe Browsing On." },
    @{ Name = "Disable Autofill (Addresses)"; Key = "AutofillAddressEnabled"; Value = 0; Type = "DWord"
       Tip = "Stops Brave from saving and auto-filling addresses and other contact details in web forms. Chromium has deprecated this policy, so brave://policy lists it as Deprecated, but Brave still applies it; its replacement (AutofillSettings) does not work in Brave yet." },
    @{ Name = "Disable Autofill (Credit Cards)"; Key = "AutofillCreditCardEnabled"; Value = 0; Type = "DWord"
       Tip = "Stops Brave from saving and auto-filling credit card numbers in web forms. Chromium has deprecated this policy, so brave://policy lists it as Deprecated, but Brave still applies it; its replacement (AutofillSettings) does not work in Brave yet." },
    @{ Name = "Disable Password Manager"; Key = "PasswordManagerEnabled"; Value = 0; Type = "DWord"
       Tip = "Stops the built-in password manager from offering to save or generate passwords. Passwords already saved still autofill. Recommended if you use a dedicated password manager." },
    @{ Name = "Disable Password Leak Detection"; Key = "PasswordLeakDetectionEnabled"; Value = 0; Type = "DWord"
       Tip = "Locks off the online check of your credentials against known breach lists, which runs after you sign in to a site and when you edit a saved login. Brave already ships it off; this keeps it off." },
    @{ Name = "Disable Browser Sign-in"; Key = "BrowserSignin"; Value = 0; Type = "DWord"
       Tip = "Brave has no Google browser sign-in; this locks 'Allow Google login for extensions' (brave://settings/extensions) off, as Brave already ships it. Extensions can still open Google's sign-in popup via chrome.identity. Brave Account is not affected. Takes effect after a restart." },
    @{ Name = "Enable Global Privacy Control"; Key = "BraveGlobalPrivacyControlEnabled"; Value = 1; Type = "DWord"
       Tip = "Brave already sends the Global Privacy Control signal (asking sites not to sell or share your data) on every request and has no setting for it; this keeps it on if Adblock-Only mode (English UI only) is turned on. Works even where Shields are down." },
    @{ Name = "Enable De-AMP"; Key = "BraveDeAmpEnabled"; Value = 1; Type = "DWord"
       Tip = "Keeps De-AMP on: Google AMP pages are skipped for the publisher's original page. Brave already does this by default; this locks the Settings toggle and stops Adblock-Only mode from turning it off." },
    @{ Name = "Enable Debouncing"; Key = "BraveDebouncingEnabled"; Value = 1; Type = "DWord"
       Tip = "Keeps debouncing on: known tracking redirects are skipped and you go straight to the final URL. Brave already does this by default; this locks the Settings toggle and stops Adblock-Only mode from turning it off." },
    @{ Name = "Strip Tracking URL Parameters"; Key = "BraveTrackingQueryParametersFilteringEnabled"; Value = 1; Type = "DWord"
       Tip = "Brave already strips known tracking parameters (fbclid, gclid, mc_eid, ...) from URLs and has no setting for it; this keeps stripping on if Adblock-Only mode (English UI only) is turned on. Needs Shields up." },
    @{ Name = "Reduce Language Fingerprinting"; Key = "BraveReduceLanguageEnabled"; Value = 1; Type = "DWord"
       Tip = "Brave already does this by default; this locks its Settings toggle on. Sites get only your first language in the Accept-Language header and, on Windows, macOS and a few Linux distros, only a standard font list. Needs Shields up and fingerprinting protection on." },
    @{ Name = "Disable WebRTC IP Leak"; Key = "WebRtcIPHandling"; Value = "disable_non_proxied_udp"; Type = "String"
       Tip = "Restricts WebRTC to proxied connections so video/voice calls can't expose your real IP address behind a VPN or proxy." },
    @{ Name = "Disable QUIC Protocol"; Key = "QuicAllowed"; Value = 0; Type = "DWord"
       Tip = "Disables QUIC (HTTP/3) for web requests so they use TCP (HTTP/2 or HTTP/1.1). Useful when a firewall or filter can't inspect QUIC; may slightly slow some Google sites. WebRTC calls and WebTransport still use UDP." },
    @{ Name = "Disable Network Prediction (Prefetch)"; Key = "NetworkPredictionOptions"; Value = 2; Type = "DWord"
       Tip = "Stops Brave from fetching pages ahead of your click when a site's speculation rules or prerender hints ask for it, and from pre-connecting to your search engine. Brave already defaults to this; the policy locks it against Sync and extensions." },
    @{ Name = "Block Third Party Cookies"; Key = "BlockThirdPartyCookies"; Value = 1; Type = "DWord"
       Tip = "Brave already blocks third-party cookies by default; this locks that, so the global 'Allow all cookies' choice in Shields settings, extensions, Sync and Adblock-Only mode can't turn it off. Per-site Shields exceptions still work, e.g. for an embedded login that breaks." },
    @{ Name = "Block Payment Method Probing"; Key = "PaymentMethodQueryEnabled"; Value = 0; Type = "DWord"
       Tip = "Stops sites from learning whether you have payment methods saved: canMakePayment() always answers yes and hasEnrolledInstrument() always answers no, so neither reveals anything." },
    @{ Name = "Block Remote Debugging"; Key = "RemoteDebuggingAllowed"; Value = 0; Type = "DWord"
       Tip = "Blocks the remote debugging port and pipe, the interface automation tools use to drive the browser and read your cookies and logged-in sessions. Disable Developer Tools does not cover this. Breaks Puppeteer, Playwright and the brave://inspect remote-debugging toggle. No restart needed." },
    @{ Name = "Require HTTPS for Basic Auth"; Key = "BasicAuthOverHttpEnabled"; Value = 0; Type = "DWord"
       Tip = "Refuses HTTP Basic authentication over plain HTTP so your username and password are never sent in the clear. Breaks logins on legacy routers, printers and other appliances that only serve HTTP, and plain-HTTP proxies that use Basic authentication." },
    @{ Name = "Block Local Network Access"; Key = "LocalNetworkAccessBlockedForUrls"; Value = @("*"); Type = "List"
       Tip = "Stops public websites from reaching devices on your local network (router, NAS, printers, smart-home hubs) or apps on this computer, with no prompt or per-site exception; Brave otherwise asks. Pages opened from a local address still work. Breaks web apps that pair with local devices or helper apps." },
    @{ Name = "Disable XSLT"; Key = "XSLTEnabled"; Value = 0; Type = "DWord"
       Tip = "Keeps XSLT off: the legacy XML transform engine behind XSLTProcessor and xml-stylesheet pages, an attack surface Chromium is removing. Brave 1.100+ already ships it off, but sites can opt back in through a Chromium trial and emergency-alert pages still use it. Takes full effect after a restart." },
    @{ Name = "Disable JavaScript Optimization (hardening)"; Key = "DefaultJavaScriptOptimizerSetting"; Value = 2; Type = "DWord"
       Tip = "Turns off V8's optimizing compilers (TurboFan, Maglev) on websites; Brave says this makes it more resistant to attacks. Sites keep working, WebAssembly included, but script-heavy pages and web apps run slower, with no per-site exception. Applies to tabs opened after the change." },
    @{ Name = "Remove 'Always Allow' from App-Launch Prompts"; Key = "ExternalProtocolDialogShowAlwaysOpenCheckbox"; Value = 0; Type = "DWord"
       Tip = "Removes the 'Always allow' checkbox from the prompt Brave shows before a site opens an external app, so every launch (mailto:, Zoom, Teams, Steam, ms-* links) needs a click. Apps you already set to always open from a site still open without asking." },
    @{ Name = "Force Site Isolation for Every Site"; Key = "SitePerProcess"; Value = 1; Type = "DWord"
       Tip = "Keeps every site in its own process, as Brave already does on desktop, and stops brave://flags#site-isolation-trial-opt-out or --disable-site-isolation-trials from turning it off. Takes effect after a restart." },
    @{ Name = "Isolate Subdomains in Separate Processes"; Key = "OriginKeyedProcessesEnabled"; Value = 1; Type = "DWord"
       Tip = "Puts each origin (for example mail.example.com and docs.example.com) in its own process rather than one per site, for stronger protection against Spectre-style leaks between subdomains. Uses more processes and memory. Takes effect after a restart. A brave://flags setting overrides it." },
    @{ Name = "Block Dynamic Code in the Browser Process"; Key = "DynamicCodeSettings"; Value = 1; Type = "DWord"
       Tip = "Stops Brave's main process from creating or changing executable memory (Arbitrary Code Guard), which blocks injected shellcode and code-patching hooks there. Some antivirus, printer-driver or input-method software that loads into Brave may fail or crash it; untick this if so." }
)

# Site permissions and access lockdowns: content-setting defaults plus the
# escape hatches (guest, incognito, extensions) that would otherwise bypass
# the rest of the policy set.
#
# The first nine rows are tri-state content settings: a row carrying
# `Choices` is drawn as a dropdown instead of a checkbox, because Chromium
# accepts more than "block or leave alone" for these keys. Choices is an
# ordered list of Label/Value pairs; Value $null means "not managed", i.e.
# write nothing and remove any value we previously wrote. That entry is
# always first and is the default selection, so an untouched row behaves
# exactly like the old unchecked checkbox.
#
# The legal values differ per key and are NOT uniform - Allow (1) is not a
# member of the *GuardSetting / LocalFonts / WindowManagement / Clipboard
# enums, so those rows only offer Ask (3) and Block (2). Do not "tidy" them
# into a shared list. Web Notifications offers no Ask either: a managed Ask
# lets no notification through (AUDIT.md, DefaultNotificationsSetting row).
#
# `Value` stays on a choice row as the value its pre-tri-state checkbox
# wrote (always Block). It is never written directly; it is what a bare key
# in a legacy array-format export means on import.
#
# The last two rows (microphone, camera) carry no Choices and are plain
# checkboxes: AudioCaptureAllowed / VideoCaptureAllowed are booleans whose
# true equals unset, so false is the only managed state.
$sitePermissionFeatures = @(
    @{ Name = "Web Notifications"; Key = "DefaultNotificationsSetting"; Value = 2; Type = "DWord"
       Choices = @(
           @{ Label = "Not managed"; Value = $null },
           @{ Label = "Allow"; Value = 1 },
           @{ Label = "Block"; Value = 2 })
       Tip = "Sets the default for desktop notifications. Block stops every site from asking or showing them; Allow lets every site show them. Either overrides your per-site settings. Not managed keeps Brave's normal prompt (a managed Ask would let no notification through)." },
    @{ Name = "Location Access"; Key = "DefaultGeolocationSetting"; Value = 2; Type = "DWord"
       Choices = @(
           @{ Label = "Not managed"; Value = $null },
           @{ Label = "Allow"; Value = 1 },
           @{ Label = "Ask";   Value = 3 },
           @{ Label = "Block"; Value = 2 })
       Tip = "Sets the default for reading your physical location. Block removes the prompt entirely, so maps and delivery sites will need the location typed manually; Ask prompts every time a site asks and remembers no answer. Any choice overrides your per-site settings." },
    @{ Name = "Motion Sensors"; Key = "DefaultSensorsSetting"; Value = 2; Type = "DWord"
       Choices = @(
           @{ Label = "Not managed"; Value = $null },
           @{ Label = "Allow"; Value = 1 },
           @{ Label = "Ask";   Value = 3 },
           @{ Label = "Block"; Value = 2 })
       Tip = "Motion and orientation sensors are a fingerprinting vector, and Brave already blocks them by default. Block locks that: neither the settings page nor a per-site exception, even one made earlier, can allow them. Ask and Allow loosen Brave's default." },
    @{ Name = "WebUSB Access"; Key = "DefaultWebUsbGuardSetting"; Value = 2; Type = "DWord"
       Choices = @(
           @{ Label = "Not managed"; Value = $null },
           @{ Label = "Ask";   Value = 3 },
           @{ Label = "Block"; Value = 2 })
       Tip = "Sets the default for sites talking to USB devices. Block removes the prompt and breaks web-based hardware wallets (Ledger, Trezor) and in-browser firmware flashers; Ask keeps the prompt. Chromium has no Allow state for this key." },
    @{ Name = "Web Serial Access"; Key = "DefaultSerialGuardSetting"; Value = 2; Type = "DWord"
       Choices = @(
           @{ Label = "Not managed"; Value = $null },
           @{ Label = "Ask";   Value = 3 },
           @{ Label = "Block"; Value = 2 })
       Tip = "Sets the default for sites opening serial ports. Block removes the prompt and breaks in-browser microcontroller and device programming tools; Ask keeps the prompt. Chromium has no Allow state for this key." },
    @{ Name = "WebHID Access"; Key = "DefaultWebHidGuardSetting"; Value = 2; Type = "DWord"
       Choices = @(
           @{ Label = "Not managed"; Value = $null },
           @{ Label = "Ask";   Value = 3 },
           @{ Label = "Block"; Value = 2 })
       Tip = "Sets the default for sites talking to human interface devices. Block removes the prompt, cuts Brave Wallet's own Ledger hardware-wallet connection, and may break security keys and gamepad configurators that use WebHID rather than WebAuthn. Chromium has no Allow state for this key." },
    @{ Name = "Local Font Enumeration"; Key = "DefaultLocalFontsSetting"; Value = 2; Type = "DWord"
       Choices = @(
           @{ Label = "Not managed"; Value = $null },
           @{ Label = "Ask";   Value = 3 },
           @{ Label = "Block"; Value = 2 })
       Tip = "Sets the default for sites asking which fonts are installed on your machine - a strong fingerprinting signal that Shields' font protections don't cover. Blocking rarely breaks anything outside web design tools. Chromium has no Allow state for this key." },
    @{ Name = "Multi-Screen Access"; Key = "DefaultWindowManagementSetting"; Value = 2; Type = "DWord"
       Choices = @(
           @{ Label = "Not managed"; Value = $null },
           @{ Label = "Ask";   Value = 3 },
           @{ Label = "Block"; Value = 2 })
       Tip = "Sets the default for sites reading your monitor layout and placing windows on a chosen screen. Blocking breaks the full-screen presentation mode in some web apps. Chromium has no Allow state for this key." },
    @{ Name = "Clipboard Read Access"; Key = "DefaultClipboardSetting"; Value = 2; Type = "DWord"
       Choices = @(
           @{ Label = "Not managed"; Value = $null },
           @{ Label = "Ask";   Value = 3 },
           @{ Label = "Block"; Value = 2 })
       Tip = "Sets the default for sites reading your clipboard without you pasting. Block removes the prompt and breaks Paste buttons inside web apps; Ask keeps the prompt. Either one overrides sites you allowed before. Ctrl+V and copy buttons still work. Chromium has no Allow state for this key." },
    @{ Name = "Block Microphone Access"; Key = "AudioCaptureAllowed"; Value = 0; Type = "DWord"
       Tip = "Stops every site and extension from using the microphone or any other audio input, with no prompt; per-site Allow exceptions stop working too. Breaks web calls and meetings (Meet, Zoom or Teams on the web, Discord, Brave Talk), voice messages and dictation on websites." },
    @{ Name = "Block Camera Access"; Key = "VideoCaptureAllowed"; Value = 0; Type = "DWord"
       Tip = "Stops every site and extension from using the camera or any other video input, with no prompt; per-site Allow exceptions stop working too. Breaks web video calls (Meet, Zoom or Teams on the web, Discord, Brave Talk), webcam ID checks and in-browser QR scanners." }
)

# Lockdowns and the escape hatches (guest, incognito, extensions) that
# would otherwise bypass the rest of the policy set.
$accessControlFeatures = @(
    @{ Name = "Force Google SafeSearch"; Key = "ForceGoogleSafeSearch"; Value = 1; Type = "DWord"
       Tip = "Forces SafeSearch on for all Google searches. Mainly useful for parental controls." },
    @{ Name = "Force YouTube Restricted Mode (Strict)"; Key = "ForceYouTubeRestrict"; Value = 2; Type = "DWord"
       Tip = "Forces YouTube's Strict Restricted Mode on youtube.com and its country domains, including videos other sites embed from them; the user cannot turn it off. Many videos become unavailable and comments are hidden. Videos embedded from youtube-nocookie.com are not restricted." },
    @{ Name = "Lock Safe Browsing On (Standard)"; Key = "SafeBrowsingProtectionLevel"; Value = 1; Type = "DWord"; Group = "safebrowsing"
       Tip = "Locks Safe Browsing at Standard protection so it cannot be switched to No protection in brave://settings/security. Lookups go through Brave's proxy, as they do by default. Mutually exclusive with Disable Safe Browsing." },
    @{ Name = "Block Bypassing Safe Browsing Warnings"; Key = "DisableSafeBrowsingProceedAnyway"; Value = 1; Type = "DWord"
       Tip = "Removes the option to continue past Safe Browsing's malware and phishing warnings, so a flagged site cannot be opened, even one flagged by mistake. Does not cover certificate or download warnings. Does nothing while Safe Browsing is off; Lock Safe Browsing On keeps it on." },
    @{ Name = "Block Bypassing Certificate Warnings"; Key = "SSLErrorOverrideAllowed"; Value = 0; Type = "DWord"
       Tip = "Removes the Proceed link, and the typed bypass, from certificate-error pages, so a site whose certificate is invalid, expired or self-signed cannot be opened at all. Breaks router, NAS and printer admin pages and local dev servers that use self-signed certificates." },
    @{ Name = "Disable Guest Mode"; Key = "BrowserGuestModeEnabled"; Value = 0; Type = "DWord"
       Tip = "Removes guest browsing sessions: off-the-record windows that keep no history and run without your profile's extensions. Disable Incognito Mode does not remove them. These policies still apply inside guest windows." },
    @{ Name = "Prevent Deleting History"; Key = "AllowDeletingBrowserHistory"; Value = 0; Type = "DWord"
       Tip = "Stops anyone deleting browsing and download history in History, Downloads or Clear browsing data; Brave's clear-on-exit keeps them too. Brave's Local history retention setting (brave://settings/privacy) can still expire history after as little as a day, and SlimBrave cannot lock it." },
    @{ Name = "Block All Extensions"; Key = "ExtensionInstallBlocklist"; Value = @("*"); Type = "List"
       Tip = "Blocks installation of every extension and disables ones already installed. For lockdown/parental setups - a proxy or VPN extension would bypass DNS filtering." },
    @{ Name = "Block Sideloaded (External) Extensions"; Key = "BlockExternalExtensions"; Value = 1; Type = "DWord"
       Tip = "Blocks extensions other programs install through the Windows registry or a drop-in file (how bundleware gets in) and removes any added that way at the next launch, even ones you approved. Extensions you install yourself keep working." },
    @{ Name = "Block Command-Line Extensions (--load-extension)"; Key = "ExtensionInstallTypeBlocklist"; Value = @("command_line"); Type = "List"
       Tip = "Ignores extensions passed with --load-extension, which malware adds to Brave's shortcuts to slip one in. Google Chrome ignores that switch; Brave honours it unless this is set. --disable-extensions-except can still load one. Breaks shortcuts and test tools that use the switch. Restart needed." },
    @{ Name = "Disable Incognito Mode"; Key = "IncognitoModeAvailability"; Value = 1; Type = "DWord"; Group = "incognito"
       Tip = "Removes private browsing entirely - no incognito windows can be opened. Mutually exclusive with Force Incognito Mode." },
    @{ Name = "Force Incognito Mode"; Key = "IncognitoModeAvailability"; Value = 2; Type = "DWord"; Group = "incognito"
       Tip = "Every window opens in incognito: no history, and logins and most extensions stop persisting. Tor windows go too, and so do Leo and Brave Rewards, plus Brave Wallet unless it is allowed in private windows. Mutually exclusive with Disable Incognito Mode." }
)

# Brave 1.86+ content-protection enforcers (fingerprinting protection also
# works on 1.85). These pin Brave's own privacy defaults as managed policy so
# neither the user nor a malicious page/extension can quietly weaken them.
$shieldsContentFeatures = @(
    @{ Name = "Enforce Ad Blocking"; Key = "DefaultBraveAdblockSetting"; Value = 2; Type = "DWord"
       Tip = "Pins Brave's network ad and tracker blocking on as managed policy, so it can't be lowered in settings or per site. Cosmetic filtering (element hiding, scriptlets) is not locked, and sites with Shields off are not covered." },
    @{ Name = "Enforce Fingerprinting Protection"; Key = "DefaultBraveFingerprintingV2Setting"; Value = 3; Type = "DWord"
       Tip = "Pins Shields fingerprinting protection on as managed policy, so it can't be turned off per site. Per-API exceptions (Brave's compatibility list or your own Shields toggles) still apply, and sites with Shields off are not covered." },
    @{ Name = "Force HTTPS Upgrades (Strict; not enforced on Brave's HTTPS-First rollout)"; Key = "DefaultBraveHttpsUpgradeSetting"; Value = 2; Type = "DWord"
       Tip = "Always upgrades connections to HTTPS; sites that can't serve it show a warning instead of falling back to HTTP. Brave has moved all desktop channels to Chromium's HTTPS-First mode, where this only presets that setting once; Enforce HTTPS-First Mode locks it there." },
    @{ Name = "Enforce HTTPS-First Mode (Strict)"; Key = "HttpsOnlyMode"; Value = "force_enabled"; Type = "String"
       Tip = "Locks 'Always use secure connections' on in Strict mode, where Brave now upgrades to HTTPS: sites without HTTPS show a warning before loading over HTTP, local-network ones and sites with Shields down included. The lock Force HTTPS Upgrades no longer gives." },
    @{ Name = "Cap Referrers (Strict Origin)"; Key = "DefaultBraveReferrersSetting"; Value = 2; Type = "DWord"; Group = "referrers"
       Tip = "Caps the Referer header at the origin for cross-origin requests, as Brave already does by default, and locks it: per-site exceptions stop applying, including any Brave's compatibility list adds to fix sites. Mutually exclusive with Allow Permissive Referrers." },
    @{ Name = "Allow Permissive Referrers (unsafe-url)"; Key = "DefaultBraveReferrersSetting"; Value = 1; Type = "DWord"; Group = "referrers"
       Tip = "Sends your full referring URL cross-origin when a site requests it. Compatibility escape hatch only - this weakens privacy and is excluded from every preset. Mutually exclusive with Cap Referrers." },
    @{ Name = "Forget First-Party Storage on Close"; Key = "DefaultBraveRemember1PStorageSetting"; Value = 2; Type = "DWord"
       Tip = "Clears a site's cookies and storage when you close its last tab - sites forget you (and your logins) between visits. From Brave 1.101 their tabs are not reopened at startup (Nightly 1.104 reopens them again)." }
)

$braveFeatures = @(
    @{ Name = "Disable Brave Rewards"; Key = "BraveRewardsDisabled"; Value = 1; Type = "DWord"
       Tip = "Removes Brave Rewards and keeps Brave's ads service off, so no sponsored New Tab Page images or notification ads. Brave Search's own result ads are not affected, and an anonymous background fetch of the ads encryption key still runs." },
    @{ Name = "Disable Brave Wallet"; Key = "BraveWalletDisabled"; Value = 1; Type = "DWord"
       Tip = "Disables the built-in cryptocurrency wallet and hides its UI." },
    @{ Name = "Disable Brave VPN"; Key = "BraveVPNDisabled"; Value = 1; Type = "DWord"
       Tip = "Removes the Brave VPN feature and its upsell prompts." },
    @{ Name = "Disable Brave AI Chat"; Key = "BraveAIChatEnabled"; Value = 0; Type = "DWord"
       Tip = "Disables Leo, Brave's built-in AI assistant, and removes it from the sidebar and address bar. Brave still downloads Leo's WebMCP tool-scripts component, though nothing uses it while Leo is off." },
    @{ Name = "Disable Local AI (On-Device Models, Brave 1.94+)"; Key = "BraveLocalAIEnabled"; Value = 0; Type = "DWord"
       Tip = "Stops Brave from downloading and running on-device AI models: the speech recognition model sites can ask for (offered on Release since 1.100) and the AI index of your browsing history (Nightly and part of Beta). Disabling Leo does not cover this. Takes effect after a restart." },
    @{ Name = "Disable Brave Shields"; Key = "BraveShieldsDisabledForUrls"; Value = @("https://*", "http://*"); Type = "List"; Group = "shields"
       Tip = "Kiosk/testing only. Shields OFF for every site: no ad or tracker blocking; Shields & Content Protection rows, Strip Tracking URL Parameters and Reduce Language Fingerprinting do nothing. De-AMP, Debouncing, GPC and third-party cookie blocking still work. Mutually exclusive with Force Shields On." },
    @{ Name = "Force Shields On (All Sites)"; Key = "BraveShieldsEnabledForUrls"; Value = @("https://*", "http://*"); Type = "List"; Group = "shields"
       Tip = "Locks Shields ON for every site: the per-site toggle can no longer drop ad, tracker or fingerprinting protection, but switching it off still unblocks third-party cookies and storage for that site. Mutually exclusive with Disable Brave Shields." },
    @{ Name = "Disable Brave News"; Key = "BraveNewsDisabled"; Value = 1; Type = "DWord"
       Tip = "Removes the Brave News feed from the new tab page. A profile Brave opted into News on first run can still show a News button in the sidebar, which opens an empty panel." },
    @{ Name = "Disable Brave Talk"; Key = "BraveTalkDisabled"; Value = 1; Type = "DWord"
       Tip = "Hides Brave Talk (private video calls) from the new tab page, sidebar and menus. The talk.brave.com website itself still works." },
    @{ Name = "Disable Brave Playlist (off by default on Release)"; Key = "BravePlaylistEnabled"; Value = 0; Type = "DWord"
       Tip = "Disables the Playlist feature for saving and playing media in the sidebar. Playlist is off by default on Release and Beta (on in Nightly); this keeps it off if Brave or you turn it on." },
    @{ Name = "Disable Web Discovery"; Key = "BraveWebDiscoveryEnabled"; Value = 0; Type = "DWord"
       Tip = "Stops Brave from anonymously contributing pages you visit to the Brave Search index (Web Discovery Project)." },
    @{ Name = "Disable Speedreader"; Key = "BraveSpeedreaderEnabled"; Value = 0; Type = "DWord"
       Tip = "Disables Speedreader, the distraction-free article reading mode." },
    @{ Name = "Disable Tor"; Key = "TorDisabled"; Value = 1; Type = "DWord"
       Tip = "Removes the 'New private window with Tor' option." },
    @{ Name = "Disable Sync"; Key = "SyncDisabled"; Value = 1; Type = "DWord"
       Tip = "Disables Brave Sync, which shares bookmarks, history, and settings across devices via a sync chain. Applying it also removes this device from its chain, so once the policy is lifted it has to rejoin with a sync code from another device." },
    @{ Name = "Disable Email Aliases"; Key = "EmailAliasesEnabled"; Value = 0; Type = "DWord"
       Tip = "Disables the Email Aliases feature for generating throwaway email addresses, which current Brave releases turn on." }
)

$perfFeatures = @(
    @{ Name = "Disable Background Mode"; Key = "BackgroundModeEnabled"; Value = 0; Type = "DWord"
       Tip = "Stops Brave from staying open in the background after its last window closes, which it does only while an installed extension asks to run in the background. Without one, the policy only locks off 'Continue running background apps when Brave is closed' (brave://settings/system)." },
    @{ Name = "Enable Memory Saver"; Key = "HighEfficiencyModeEnabled"; Value = 1; Type = "DWord"
       Tip = "Forces Memory Saver on: inactive tabs are discarded to free RAM and reload when you return to them." },
    @{ Name = "Force Hardware Acceleration"; Key = "HardwareAccelerationModeEnabled"; Value = 1; Type = "DWord"; Group = "hwaccel"
       Tip = "Brave already has 'Use graphics acceleration when available' on; this locks it on, so it can't be turned off in Settings to work around GPU glitches. The GPU blocklist or repeated GPU crashes can still force software rendering. Takes effect after a browser restart." },
    @{ Name = "Disable Hardware Acceleration"; Key = "HardwareAccelerationModeEnabled"; Value = 0; Type = "DWord"; Group = "hwaccel"
       Tip = "Forces GPU acceleration off, unlike Brave's default, costing rendering speed and battery. Use it only when the GPU path is the problem: flicker or artifacts from a faulty driver, a VM or RDP session with no usable GPU, or corruption while screen sharing. Takes effect after a browser restart." },
    @{ Name = "Disable Media Router (Cast)"; Key = "EnableMediaRouter"; Value = 0; Type = "DWord"
       Tip = "Disables Google Cast and its background device discovery on the local network. Takes effect after a browser restart. A profile first opened under this policy keeps Cast off after it is lifted, until the Media Router toggle in brave://settings/extensions is back on and Brave restarted." },
    @{ Name = "Always Open PDF Externally"; Key = "AlwaysOpenPdfExternally"; Value = 1; Type = "DWord"
       Tip = "Downloads PDF files instead of showing them in Brave's built-in viewer; nothing opens them until you do. Sites can tell the viewer is off, and fingerprinting protection does not hide it, which makes you easier to fingerprint." },
    @{ Name = "Disable Translate"; Key = "TranslateEnabled"; Value = 0; Type = "DWord"
       Tip = "Disables the built-in page translation feature and its popup prompts." },
    @{ Name = "Disable Spellcheck"; Key = "SpellcheckEnabled"; Value = 0; Type = "DWord"; Group = "spellcheck"
       Tip = "Turns off spell checking in text fields entirely. Mutually exclusive with Disable Enhanced Spell Check, which keeps offline checking and only removes the Google lookup." },
    @{ Name = "Disable Search Suggestions"; Key = "SearchSuggestEnabled"; Value = 0; Type = "DWord"
       Tip = "Stops sending what you type in the address bar to your search engine for live suggestions." },
    @{ Name = "Disable Printing"; Key = "PrintingEnabled"; Value = 0; Type = "DWord"
       Tip = "Disables printing from the browser entirely (including Ctrl+P and Save as PDF). Brave features built on print preview break too: Leo reading Google Docs and scanned PDFs, and the Screenshot tool's Full page on PDFs and Google Docs." },
    @{ Name = "Disable Default Browser Prompt"; Key = "DefaultBrowserSettingEnabled"; Value = 0; Type = "DWord"
       Tip = "Stops Brave from asking to become your default browser: brave://settings loses its Make default button, and the first-run welcome page no longer offers Set as default." },
    @{ Name = "Disable Developer Tools"; Key = "DeveloperToolsAvailability"; Value = 2; Type = "DWord"
       Tip = "Blocks DevTools (F12), extension debugging and the View page source shortcut and menu, and turns extension Developer mode off (no Load unpacked). Brave's Screenshot Full page then never finishes and greys out Screenshot in that window until it is closed. Not for web developers." },
    @{ Name = "Disable Wayback Machine"; Key = "BraveWaybackMachineEnabled"; Value = 0; Type = "DWord"
       Tip = "Stops Brave from offering an archive.org snapshot when a page is missing or fails (404, 408, 410, 451 and some 5xx errors), including the offer Brave can pop up on its own." }
)

# ---------------------------------------------------------------------------
# Embedded presets
#
# The Windows quick start downloads SlimBrave.ps1 on its own, so there is no
# Presets/ directory on disk for the Quick Presets row to read. The five
# preset files are embedded here verbatim instead, and parsed with the same
# ConvertFrom-Json the Import button uses, so a preset button and an imported
# file reach the controls by exactly the same route.
#
# These blocks are copies of Presets/*.json - regenerate them from those
# files rather than editing them here, because a typo is a silently wrong
# policy. Import still loads a preset (or any other config) from an arbitrary
# path, so this is additive.
#
# A here-string's closing '@ has to sit at column 0, which is why the JSON
# below is flush left.
# ---------------------------------------------------------------------------

$script:embeddedPresets = [ordered]@{
    "Maximum Privacy Preset" = @'
{
    "Features": {
        "MetricsReportingEnabled": false,
        "UrlKeyedAnonymizedDataCollectionEnabled": false,
        "AccessibilityImageLabelsEnabled": false,
        "BraveP3AEnabled": false,
        "BraveStatsPingEnabled": false,
        "AutofillAddressEnabled": false,
        "AutofillCreditCardEnabled": false,
        "PasswordManagerEnabled": false,
        "PasswordLeakDetectionEnabled": false,
        "BrowserSignin": 0,
        "BraveGlobalPrivacyControlEnabled": true,
        "BraveDeAmpEnabled": true,
        "BraveDebouncingEnabled": true,
        "BraveTrackingQueryParametersFilteringEnabled": true,
        "BraveReduceLanguageEnabled": true,
        "WebRtcIPHandling": "disable_non_proxied_udp",
        "QuicAllowed": false,
        "NetworkPredictionOptions": 2,
        "BlockThirdPartyCookies": true,
        "PaymentMethodQueryEnabled": false,
        "DefaultNotificationsSetting": 2,
        "DefaultGeolocationSetting": 2,
        "DefaultSensorsSetting": 2,
        "BraveRewardsDisabled": true,
        "BraveWalletDisabled": true,
        "BraveVPNDisabled": true,
        "BraveAIChatEnabled": false,
        "BraveNewsDisabled": true,
        "BraveTalkDisabled": true,
        "BravePlaylistEnabled": false,
        "BraveWebDiscoveryEnabled": false,
        "BraveSpeedreaderEnabled": false,
        "TorDisabled": true,
        "SyncDisabled": true,
        "EmailAliasesEnabled": false,
        "DefaultBraveAdblockSetting": 2,
        "DefaultBraveFingerprintingV2Setting": 3,
        "DefaultBraveHttpsUpgradeSetting": 2,
        "HttpsOnlyMode": "force_enabled",
        "DefaultBraveReferrersSetting": 2,
        "DefaultBraveRemember1PStorageSetting": 2,
        "BackgroundModeEnabled": false,
        "EnableMediaRouter": false,
        "TranslateEnabled": false,
        "SpellcheckEnabled": false,
        "SearchSuggestEnabled": false,
        "PrintingEnabled": false,
        "DefaultBrowserSettingEnabled": false,
        "DeveloperToolsAvailability": 2,
        "BraveWaybackMachineEnabled": false,
        "BraveLocalAIEnabled": false,
        "RemoteDebuggingAllowed": false,
        "BasicAuthOverHttpEnabled": false,
        "BlockExternalExtensions": true,
        "ExtensionInstallTypeBlocklist": [
            "command_line"
        ],
        "XSLTEnabled": false,
        "DefaultJavaScriptOptimizerSetting": 2,
        "SitePerProcess": true,
        "OriginKeyedProcessesEnabled": true
    }
}
'@
    "Balanced Privacy Preset" = @'
{
    "Features": {
        "MetricsReportingEnabled": false,
        "UrlKeyedAnonymizedDataCollectionEnabled": false,
        "AccessibilityImageLabelsEnabled": false,
        "BraveP3AEnabled": false,
        "BraveStatsPingEnabled": false,
        "AutofillCreditCardEnabled": false,
        "BrowserSignin": 0,
        "BraveGlobalPrivacyControlEnabled": true,
        "BraveDeAmpEnabled": true,
        "BraveDebouncingEnabled": true,
        "BraveTrackingQueryParametersFilteringEnabled": true,
        "BraveReduceLanguageEnabled": true,
        "WebRtcIPHandling": "disable_non_proxied_udp",
        "QuicAllowed": false,
        "NetworkPredictionOptions": 2,
        "BlockThirdPartyCookies": true,
        "PaymentMethodQueryEnabled": false,
        "BraveRewardsDisabled": true,
        "BraveWalletDisabled": true,
        "BraveVPNDisabled": true,
        "BraveAIChatEnabled": false,
        "BraveNewsDisabled": true,
        "BraveTalkDisabled": true,
        "BraveWebDiscoveryEnabled": false,
        "TorDisabled": true,
        "SyncDisabled": true,
        "BackgroundModeEnabled": false,
        "DefaultBrowserSettingEnabled": false,
        "BraveLocalAIEnabled": false,
        "RemoteDebuggingAllowed": false,
        "BasicAuthOverHttpEnabled": false,
        "BlockExternalExtensions": true,
        "ExtensionInstallTypeBlocklist": [
            "command_line"
        ],
        "SpellCheckServiceEnabled": false
    },
    "DnsMode": "automatic"
}
'@
    "Performance Focused Preset" = @'
{
    "Features": {
        "MetricsReportingEnabled": false,
        "BraveP3AEnabled": false,
        "BraveStatsPingEnabled": false,
        "BraveDeAmpEnabled": true,
        "BraveDebouncingEnabled": true,
        "BraveTrackingQueryParametersFilteringEnabled": true,
        "BraveRewardsDisabled": true,
        "BraveWalletDisabled": true,
        "BraveVPNDisabled": true,
        "BraveAIChatEnabled": false,
        "BraveNewsDisabled": true,
        "BraveTalkDisabled": true,
        "BravePlaylistEnabled": false,
        "BraveWebDiscoveryEnabled": false,
        "BraveSpeedreaderEnabled": false,
        "BackgroundModeEnabled": false,
        "HighEfficiencyModeEnabled": true,
        "EnableMediaRouter": false,
        "DefaultBrowserSettingEnabled": false,
        "BraveWaybackMachineEnabled": false,
        "BraveLocalAIEnabled": false
    },
    "DnsMode": "automatic"
}
'@
    "Developer Preset" = @'
{
    "Features": {
        "MetricsReportingEnabled": false,
        "UrlKeyedAnonymizedDataCollectionEnabled": false,
        "AccessibilityImageLabelsEnabled": false,
        "BraveP3AEnabled": false,
        "BraveStatsPingEnabled": false,
        "BraveRewardsDisabled": true,
        "BraveWalletDisabled": true,
        "BraveVPNDisabled": true,
        "BraveAIChatEnabled": false,
        "BraveNewsDisabled": true,
        "BraveTalkDisabled": true,
        "BackgroundModeEnabled": false,
        "DefaultBrowserSettingEnabled": false,
        "BraveLocalAIEnabled": false,
        "SpellCheckServiceEnabled": false
    },
    "DnsMode": "automatic"
}
'@
    "Strict Parental Controls Preset" = @'
{
    "Features": {
        "BraveP3AEnabled": false,
        "BraveStatsPingEnabled": false,
        "IncognitoModeAvailability": 1,
        "BrowserGuestModeEnabled": false,
        "AllowDeletingBrowserHistory": false,
        "ExtensionInstallBlocklist": [
            "*"
        ],
        "ForceGoogleSafeSearch": true,
        "ForceYouTubeRestrict": 2,
        "SafeBrowsingProtectionLevel": 1,
        "DisableSafeBrowsingProceedAnyway": true,
        "SSLErrorOverrideAllowed": false,
        "BrowserSignin": 0,
        "BraveDeAmpEnabled": true,
        "BraveDebouncingEnabled": true,
        "BraveTrackingQueryParametersFilteringEnabled": true,
        "BraveReduceLanguageEnabled": true,
        "SyncDisabled": true,
        "BraveRewardsDisabled": true,
        "BraveWalletDisabled": true,
        "BraveVPNDisabled": true,
        "BraveAIChatEnabled": false,
        "BraveNewsDisabled": true,
        "BraveTalkDisabled": true,
        "BraveWebDiscoveryEnabled": false,
        "TorDisabled": true,
        "DeveloperToolsAvailability": 2,
        "RemoteDebuggingAllowed": false
    },
    "DnsMode": "custom",
    "DnsTemplates": "https://family.cloudflare-dns.com/dns-query"
}
'@
    "Brave Origin Preset" = @'
{
    "Features": {
        "BraveP3AEnabled": false,
        "BraveStatsPingEnabled": false,
        "BraveRewardsDisabled": true,
        "BraveWalletDisabled": true,
        "BraveVPNDisabled": true,
        "BraveAIChatEnabled": false,
        "BraveLocalAIEnabled": false,
        "BraveNewsDisabled": true,
        "BraveTalkDisabled": true,
        "BravePlaylistEnabled": false,
        "BraveWebDiscoveryEnabled": false,
        "BraveSpeedreaderEnabled": false,
        "BraveWaybackMachineEnabled": false,
        "TorDisabled": true,
        "EmailAliasesEnabled": false
    }
}
'@
}

# ---------------------------------------------------------------------------
# Adapter
#
# Reshapes the feature tables above into the rows the interface reads. The
# tables stay verbatim - they are the single source of truth, shared with the
# Python ports and parsed by the test suite - and nothing below is a second
# copy of a policy. Each row's description is its existing Tip.
# ---------------------------------------------------------------------------

$categories = @(
    @{ Name = "Telemetry & Reporting";        Features = $telemetryFeatures },
    @{ Name = "Privacy & Security";           Features = $privacyFeatures },
    @{ Name = "Site Permissions";             Features = $sitePermissionFeatures },
    @{ Name = "Access Controls";              Features = $accessControlFeatures },
    @{ Name = "Shields & Content Protection"; Features = $shieldsContentFeatures },
    @{ Name = "Brave Features";               Features = $braveFeatures },
    @{ Name = "Performance & Bloat";          Features = $perfFeatures }
)
# ---------------------------------------------------------------------------
# ADAPTER - native feature tables to the shape the interface reads
#
# The interface wants a lowercase row shape with a description and an ordered
# choices list. The tables above are the single source of truth and stay in the
# form the test suite parses, so the translation happens here at startup rather
# than by maintaining a second copy of all 90 policies.
#
# Ids are index-based because a few policy keys legitimately appear on two rows
# (incognito, referrers). State is keyed by id, never by key.
# ---------------------------------------------------------------------------
$script:state = @{}
$script:cats = @()
$script:dnsModes = @("unmanaged", "automatic", "off", "secure", "custom")

$ci = 0
foreach ($cat in $categories) {
    $rows = @()
    $ri = 0
    foreach ($f in $cat.Features) {
        $tip = [string]$f.Tip
        $short = $tip
        $dot = $tip.IndexOf(". ")
        if ($dot -gt 0) { $short = $tip.Substring(0, $dot) }
        $choices = $null
        if ($null -ne $f.Choices) {
            $choices = @()
            foreach ($c in $f.Choices) { $choices += ,@($c.Label, $c.Value) }
        }
        $group = ""
        if ($f.ContainsKey("Group")) { $group = [string]$f.Group }
        $row = [pscustomobject]@{
            Id      = "$ci.$ri"
            name    = [string]$f.Name
            key     = [string]$f.Key
            value   = $f.Value
            type    = [string]$f.Type
            full    = $tip
            short   = $short
            group   = $group
            choices = $choices
        }
        if ($null -eq $choices) { $row.PSObject.Properties.Remove('choices') }
        $rows += $row
        $script:state["$ci.$ri"] = @{ On = $false; Sel = 0 }
        $ri++
    }
    $script:cats += [pscustomobject]@{ name = [string]$cat.Name; rows = $rows }
    $ci++
}

# Preset cards read the embedded presets, so there is no second copy of those
# either. Blurbs are presentation, not data.
$script:presetBlurbs = @{
    "Maximum Privacy Preset"          = "Everything privacy-related, at the cost of convenience."
    "Balanced Privacy Preset"         = "Strong privacy that keeps the conveniences most people want."
    "Performance Focused Preset"      = "Speed and clutter, not privacy extremes."
    "Developer Preset"                = "Telemetry off, dev tools and the network stack untouched."
    "Strict Parental Controls Preset" = "Lockdown: filtered, no incognito, no extensions."
    "Brave Origin Preset"             = "Clones Brave Origin's enforced policy set."
}
$script:presets = @()
foreach ($name in $script:embeddedPresets.Keys) {
    $obj = $script:embeddedPresets[$name] | ConvertFrom-Json
    $count = @($obj.Features.PSObject.Properties).Count
    $blurb = ""
    if ($script:presetBlurbs.ContainsKey($name)) { $blurb = $script:presetBlurbs[$name] }
    $script:presets += [pscustomobject]@{
        name     = ($name -replace ' Preset$', '')
        blurb    = $blurb
        count    = $count
        features = $obj.Features
        dns      = [string]$obj.DnsMode
        tmpl     = [string]$obj.DnsTemplates
    }
}
# Policy engine - registry read/write, DNS, leaked-prefs repair. Same
# semantics as v2.0.x main: scoped Reset, and DNS "secure" requiring a template.


# ===========================================================================
# SLIMBRAVE-NEO-ZH LOCALIZATION RUNTIME (Auto-generated by build_zh.py)
# ===========================================================================
$script:zhData = [System.Text.Encoding]::UTF8.GetString(
    [System.Convert]::FromBase64String('eyJjYXRlZ29yaWVzIjp7IlRlbGVtZXRyeSAmIFJlcG9ydGluZyI6IuaVsOaNruaUtumbhuS4jumBpea1iyIsIlByaXZhY3kgJiBTZWN1cml0eSI6IumakOengeS4juWuieWFqOWKoOWbuiIsIlNpdGUgUGVybWlzc2lvbnMiOiLnvZHnq5nmnYPpmZDpu5jorqTnrZbnlaUiLCJBY2Nlc3MgQ29udHJvbHMiOiLorr/pl67pmZDliLbkuI7lrrbplb/mjqfliLYiLCJCcmF2ZSBGZWF0dXJlcyI6IkJyYXZlIOWGhee9ruWKn+iDveeyvueugCIsIlNoaWVsZHMgJiBDb250ZW50IFByb3RlY3Rpb24iOiLnm77niYzkuI7lhoXlrrnmi6bmiKoiLCJQZXJmb3JtYW5jZSAmIEJsb2F0Ijoi5oCn6IO95LyY5YyW5LiO5Y675YaX5L2ZIn0sImNob2ljZXMiOnsiTm90IG1hbmFnZWQiOiLpu5jorqTvvIjkuI3nrqHvvIkiLCJBbGxvdyI6IuS4gOW+i+WFgeiuuCIsIkFzayI6Iuavj+asoeivoumXriIsIkJsb2NrIjoi5LiA5b6L56aB5q2iIn0sImRuc19tb2RlcyI6eyJ1bm1hbmFnZWQiOiLpu5jorqTvvIjkuI3nrqHvvIkiLCJhdXRvbWF0aWMiOiLoh6rliqggKGF1dG8pIiwib2ZmIjoi5YWz6ZetIChvZmYpIiwic2VjdXJlIjoi5a6J5YWo5Yqg5a+GIChzZWN1cmUpIiwiY3VzdG9tIjoi6Ieq5a6a5LmJIChjdXN0b20pIn0sInByZXNldHMiOnsiTWF4aW11bSBQcml2YWN5IFByZXNldCI6eyJuYW1lIjoi5p6B6Ie06ZqQ56eB5pa55qGIIiwiYmx1cmIiOiLmi4nmu6HpmpDnp4HkuI7pmLLov73ouKrnrZbnlaXvvIzpg6jliIbml6XluLjkvr/liKnlip/og73lj6/og73kvJrlj5fpmZDjgIIifSwiQmFsYW5jZWQgUHJpdmFjeSBQcmVzZXQiOnsibmFtZSI6IuWdh+ihoeaOqOiNkOaWueahiCIsImJsdXJiIjoi5YW86aG+5by66ZqQ56eB5LiO6aG65omL5L2T6aqM77yM6YCC5ZCI57ud5aSn5aSa5pWw5pel5bi45Li75Yqb5L2/55So44CCIn0sIlBlcmZvcm1hbmNlIEZvY3VzZWQgUHJlc2V0Ijp7Im5hbWUiOiLovbvph4/mj5DpgJ/mlrnmoYgiLCJibHVyYiI6IumHjeeCuea4heeQhuWGl+S9mee7hOS7tuWSjOWQjuWPsOW8gOmUgO+8jOS4jeWBmuaegeerr+makOengemZkOWItuOAgiJ9LCJEZXZlbG9wZXIgUHJlc2V0Ijp7Im5hbWUiOiLlvIDlj5HogIXkuJPnlKjmlrnmoYgiLCJibHVyYiI6IuWFs+mXremBpea1i+S4juWkmuS9meWKn+iDve+8jOWujOaVtOS/neeVmSBGMTIg6LCD6K+V5LiO572R57uc5byA5Y+R6IO95Yqb44CCIn0sIlN0cmljdCBQYXJlbnRhbCBDb250cm9scyBQcmVzZXQiOnsibmFtZSI6IuS4peagvOWutumVv+aOp+WItuaWueahiCIsImJsdXJiIjoi6auY5bqm6ZSB5a6a77ya5by65Yi25a6J5YWo5pCc57Si44CB56aB5q2i5peg55eV5qih5byP44CB5bGP6JS95omA5pyJ5omp5bGV44CCIn0sIkJyYXZlIE9yaWdpbiBQcmVzZXQiOnsibmFtZSI6IkJyYXZlIE9yaWdpbiDnsr7nroDmlrnmoYgiLCJibHVyYiI6IuWkjeWIu+WumOaWueeyvueugOeJiCBCcmF2ZSBPcmlnaW4g55qE562W55Wl57uE5ZCI77yM5LiT5rOo5Y676IeD6IK/44CCIn19LCJwb2xpY2llcyI6eyJNZXRyaWNzUmVwb3J0aW5nRW5hYmxlZCI6eyJuYW1lIjoi5YWz6Zet5bSp5rqD5LiO6K+K5pat5oql5ZGKIiwiZGVzYyI6IumYu+atoiBCcmF2ZSDoh6rliqjkuIrkvKDltKnmuoPlkozor4rmlq3ml6Xlv5fvvIzlubbpmpDol4/ltKnmuoPlkI7nmoTlj5HpgIHmj5DnpLrjgIJCZXRhL05pZ2h0bHkg6buY6K6k5byA5ZCv77yM5q2j5byP54mI6aaW5qyh5qyi6L+O6aG15Lmf6buY6K6k5Yu+6YCJ77ybUDNBIOS4jua0u+i3g+e7n+iuoeeUseS4i+aWueeLrOeri+adoeebruaOp+WItuOAgiJ9LCJVcmxLZXllZEFub255bWl6ZWREYXRhQ29sbGVjdGlvbkVuYWJsZWQiOnsibmFtZSI6IuemgeatouS4iuS8oOiuv+mXrue9keWdgOaVsOaNriIsImRlc2MiOiLplIHlrprlhbPpl63igJzmlLnov5vmkJzntKLlkozmtY/op4jkvZPpqozigJ3vvIzkuI3lho3lkJHkupHnq6/lm57kvKDljL/lkI3nvZHlnYDmlbDmja7jgIJCcmF2ZSDpu5jorqTlt7LlhbPvvIzmraTpobnlj6/pmLLmraLml6fphY3nva7mrovnlZnmjojmnYPnlJ/mlYjjgIIifSwiQWNjZXNzaWJpbGl0eUltYWdlTGFiZWxzRW5hYmxlZCI6eyJuYW1lIjoi5YWz6ZetIEdvb2dsZSDlm77lg4/or4bliKvmj4/ov7AiLCJkZXNjIjoi56aB5q2i5bGP5bmV6ZiF6K+75Zmo5bCG5peg5qCH562+5Zu+54mH5Y+R57uZIEdvb2dsZSDor4bliKvmloflrZfmj4/ov7DjgIJCcmF2ZSDmlrDniYjpu5jorqTlt7LlhbPvvIzmraTpobnnlKjkuo7lvbvlupXplIHlrprlubbmuIXnkIbml6fphY3nva7nmoTmjojmnYPjgIIifSwiQnJhdmVQM0FFbmFibGVkIjp7Im5hbWUiOiLlhbPpl60gUDNBIOS9v+eUqOe7n+iuoSIsImRlc2MiOiLlhbPpl60gQnJhdmUg55qEIFAzQSDljL/lkI3kuqflk4Hkvb/nlKjmg4XlhrXnu5/orqHvvIzkuI3lho3kuIrmiqXml6XluLjkvb/nlKjkuaDmg6/jgIIifSwiQnJhdmVTdGF0c1BpbmdFbmFibGVkIjp7Im5hbWUiOiLlhbPpl63mr4/ml6XmtLvot4Pnu5/orqEiLCJkZXNjIjoi5YGc5q2i5q+P5aSp5ZCRIEJyYXZlIOacjeWKoeWZqOaKpea0u+OAgeS4iuaKpeaQnOe0ouW8leaTjuS9v+eUqOasoeaVsOWSjOaOqOW5v+eggeajgOafpeOAguW7uuiuruS4juKAnOWFs+mXrSBQM0Eg5L2/55So57uf6K6h4oCd5ZCM5pe25Yu+6YCJ44CCIn0sIkNocm9tZVZhcmlhdGlvbnM6MSI6eyJuYW1lIjoi5LqR56uv5a6e6aqM5LuF6ZmQ5YWz6ZSu5L+u5aSNIiwiZGVzYyI6IuWPquWFgeiuuCBCcmF2ZSDov5znqIvnp43lrZAgKEdyaWZmaW4pIOS4i+WPkeWFs+mUruS/ruWkje+8jOW/veeVpeaZrumAmuWKn+iDveWunumqjOOAguazqOaEj++8muS+nei1lui/nOeoi+W8gOWQr+eahCBXZWJHTCDmjIfnurnkvKroo4XjgIHlm77niYfljrvlhYPmlbDmja7lkowgR29vZ2xlIOeZu+W9leS/ruWkjeS5n+S8muWkseaViO+8iOWJjeS4pOmhueWPr+WcqCBicmF2ZTovL2ZsYWdzIOaJi+WKqOaJk+W8gO+8ieOAgumHjeWQr+eUn+aViO+8jOS4juKAnOW9u+W6leWFs+mXreS6keerr+WunumqjOKAneS6kuaWpeOAgiJ9LCJDaHJvbWVWYXJpYXRpb25zOjIiOnsibmFtZSI6IuW9u+W6leWFs+mXreS6keerr+WunumqjCAoR3JpZmZpbikiLCJkZXNjIjoi5ouS57ud5omA5pyJ6L+c56iL5Yqf6IO95a6e6aqM77yI5ZCr5YWz6ZSu5L+u5aSN77yJ77yM5L2G56eN5a2Q5paH5Lu25LuN5Lya5LiL6L2944CC5rOo5oSP77yaV2ViR0wg5oyH57q55Lyq6KOF44CB5Zu+54mH5Y675YWD5pWw5o2u5ZKMIEdvb2dsZSDnmbvlvZXkv67lpI3kvJrpmo/kuYvlhbPpl63jgILph43lkK/nlJ/mlYjvvIzkuI7igJzkupHnq6/lrp7pqozku4XpmZDlhbPplK7kv67lpI3igJ3kupLmlqXjgIIifSwiU3BlbGxDaGVja1NlcnZpY2VFbmFibGVkIjp7Im5hbWUiOiLlhbPpl63lnKjnur/mi7zlhpnmo4Dmn6UiLCJkZXNjIjoi6ZSB5a6a5YWz6Zet5Lya5oqK6L6T5YWl5qGG5paH5a2X5Y+R5b6AIEdvb2dsZSDnmoTlop7lvLrmi7zlhpnmo4Dmn6XvvIzmnKzlnLDnprvnur/mi7zlhpnmo4Dmn6XkuI3lj5flvbHlk43jgILkuI7igJzlhbPpl63lhajpg6jmi7zlhpnmo4Dmn6XigJ3kupLmlqXjgIIifSwiU2FmZUJyb3dzaW5nUHJvdGVjdGlvbkxldmVsOjAiOnsibmFtZSI6IuWFs+mXreWuieWFqOa1j+iniOmYsuaKpO+8iOS4jeaOqOiNkO+8iSIsImRlc2MiOiLlvbvlupXlhbPpl63pkpPpsbznvZHnq5nlkozmgbbmhI/kuIvovb3mi6bmiKrvvIzkvJrmmI7mmL7pmY3kvY7lronlhajmgKfjgIJCcmF2ZSDmnKzouqvlt7LpgJrov4foh6rmnInmnI3liqHlmajkuK3ovazmn6Xor6LvvIxHb29nbGUg5ou/5LiN5Yiw5L2g55qE55yf5a6e6Lqr5Lu977yM5YWz6Zet5Yeg5LmO5LiN5aKe5Yqg6ZqQ56eB44CC5omA5pyJ6aKE6K6+5Z2H5pyq5Yu+6YCJ77yM5LiO4oCc6ZSB5a6a5byA5ZCv5a6J5YWo5rWP6KeI4oCd5LqS5pal44CCIn0sIkF1dG9maWxsQWRkcmVzc0VuYWJsZWQiOnsibmFtZSI6IuWFs+mXreWcsOWdgOiHquWKqOWhq+WFhSIsImRlc2MiOiLkuI3lho3kv53lrZjmiJboh6rliqjloavlhpnmlLbotKflnLDlnYDjgIHmiYvmnLrlj7fnrYnooajljZXkv6Hmga/jgIJDaHJvbWl1bSDlt7LlsIbor6XnrZbnlaXmoIfkuLrov4fml7bvvIzkvYYgQnJhdmUg55uu5YmN5L6d54S25q2j5bi455Sf5pWI44CCIn0sIkF1dG9maWxsQ3JlZGl0Q2FyZEVuYWJsZWQiOnsibmFtZSI6IuWFs+mXremTtuihjOWNoeiHquWKqOWhq+WFhSIsImRlc2MiOiLkuI3lho3kv53lrZjmiJboh6rliqjloavlhpnpk7booYzljaHkuI7kv6HnlKjljaHkv6Hmga/jgIJDaHJvbWl1bSDlt7LlsIbor6XnrZbnlaXmoIfkuLrov4fml7bvvIzkvYYgQnJhdmUg55uu5YmN5L6d54S25q2j5bi455Sf5pWI44CCIn0sIlBhc3N3b3JkTWFuYWdlckVuYWJsZWQiOnsibmFtZSI6IuWFs+mXreWGhee9ruWvhueggeeuoeeQhuWZqCIsImRlc2MiOiLkuI3lho3mj5DnpLrkv53lrZjmiJboh6rliqjnlJ/miJDlr4bnoIHvvIzmraTliY3lt7Lkv53lrZjnmoTlr4bnoIHku43lj6/oh6rliqjloavlhYXjgILkvb/nlKggQml0d2FyZGVu44CBMVBhc3N3b3Jk44CBS2VlUGFzcyDnrYnnrKzkuInmlrnlr4bnoIHnrqHnkIblmajml7bmjqjojZDlvIDlkK/jgIIifSwiUGFzc3dvcmRMZWFrRGV0ZWN0aW9uRW5hYmxlZCI6eyJuYW1lIjoi5YWz6Zet5a+G56CB5rOE6Zyy5Zyo57q/5qOA5rWLIiwiZGVzYyI6IumUgeWumuWFs+mXreeZu+W9leaIluS/ruaUueW3suS/neWtmOWvhueggeaXtueahOS6keerr+azhOmcsuW6k+avlOWvueOAgkJyYXZlIOm7mOiupOW3suWFs++8jOW8gOWQr+WPr+mYsuatouiiq+ivr+aJk+W8gOOAgiJ9LCJCcm93c2VyU2lnbmluIjp7Im5hbWUiOiLnpoHmraLmianlsZXkvb/nlKggR29vZ2xlIOeZu+W9lSIsImRlc2MiOiLplIHlrprlhbPpl63igJzlhYHorrjmianlsZXkvb/nlKggR29vZ2xlIOeZu+W9leKAne+8jOS4jiBCcmF2ZSDpu5jorqTkuIDoh7TjgILmianlsZXku43lj6/oh6rooYzlvLnnqpfmjojmnYPvvIzkuJTkuI3lvbHlk40gQnJhdmUg6LSm5Y+344CC6YeN5ZCv55Sf5pWI44CCIn0sIkJyYXZlR2xvYmFsUHJpdmFjeUNvbnRyb2xFbmFibGVkIjp7Im5hbWUiOiLlvLrliLblj5HpgIHigJzli7/lh7rllK7mlbDmja7igJ3kv6Hlj7cgKEdQQykiLCJkZXNjIjoi6ZSB5a6a5Zyo5q+P5qyh572R6aG16K+35rGC5Lit5Y+R6YCB5YWo55CD6ZqQ56eB5o6n5Yi25L+h5Y+377yM5ZGK55+l572R56uZ5LiN6KaB5Ye65ZSu5oiW5YWx5Lqr5L2g55qE5pWw5o2u44CCQnJhdmUg6buY6K6k5bey5byA77yM5q2k6aG55Y+v6Ziy5q2i5Zyo54m55q6K5qih5byP5LiL6KKr5YWz6Zet44CCIn0sIkJyYXZlRGVBbXBFbmFibGVkIjp7Im5hbWUiOiLlvLrliLbot7Pov4cgR29vZ2xlIEFNUCDpobXpnaIiLCJkZXNjIjoi6ZSB5a6a5byA5ZCvIERlLUFNUO+8jOiuv+mXruaQnOe0oue7k+aenOaXtuiHquWKqOi3s+i/hyBHb29nbGUgQU1QIOS7o+eQhumhte+8jOebtOi+vuWOn+e9keermeOAgkJyYXZlIOm7mOiupOW3suW8gO+8jOatpOmhuemYsuatouiiq+WFs+mXreOAgiJ9LCJCcmF2ZURlYm91bmNpbmdFbmFibGVkIjp7Im5hbWUiOiLlvLrliLbot7Pov4fov73ouKrkuK3ovazpk77mjqUiLCJkZXNjIjoi6ZSB5a6a5byA5ZCv6Ziy6Lez6ZO+IChEZWJvdW5jaW5nKe+8jOiHquWKqOe7lei/h+W3suefpeeahOi/vei4qui3s+i9rOe9keWdgO+8jOebtOaOpeaJk+W8gOacgOe7iOebruagh+mhteOAgkJyYXZlIOm7mOiupOW3suW8gO+8jOatpOmhuemYsuatouiiq+WFs+mXreOAgiJ9LCJCcmF2ZVRyYWNraW5nUXVlcnlQYXJhbWV0ZXJzRmlsdGVyaW5nRW5hYmxlZCI6eyJuYW1lIjoi6Ieq5Yqo5riF55CG572R5Z2A6L+96Liq5Y+C5pWwIiwiZGVzYyI6IuiHquWKqOWOu+aOiee9keWdgOacq+WwvueahCBmYmNsaWTjgIFnY2xpZOOAgW1jX2VpZCDnrYnov73ouKrlkI7nvIDjgIJCcmF2ZSDpu5jorqTlt7LlvIDvvIzpnIDkv53mjIHnm77niYzlvIDlkK/miY3og73nlJ/mlYjjgIIifSwiQnJhdmVSZWR1Y2VMYW5ndWFnZUVuYWJsZWQiOnsibmFtZSI6IuWHj+WwkeivreiogOS4juWtl+S9k+aMh+e6ueaatOmcsiIsImRlc2MiOiLlj6rlkJHnvZHnq5nmiqXlkYrkvaDnmoTpppbpgInor63oqIDlubbmlLbmlZvns7vnu5/lrZfkvZPliJfooajvvIzpmY3kvY7ooqvov73ouKror4bliKvnmoTmpoLnjofjgIJCcmF2ZSDpu5jorqTlt7LlvIDvvIzpnIDlvIDlkK/nm77niYzlkozmjIfnurnkv53miqTjgIIifSwiV2ViUnRjSVBIYW5kbGluZyI6eyJuYW1lIjoi6Ziy5q2iIFdlYlJUQyDms4TpnLLnnJ/lrp4gSVAiLCJkZXNjIjoi6ZmQ5Yi26Z+z6KeG6aKR6YCa6K+d562JIFdlYlJUQyDov57mjqXku4XotbDku6PnkIbpgJrpgZPvvIzpgb/lhY3lvIDlkK8gVlBOIOaIluS7o+eQhuaXtuaatOmcsuacrOacuuecn+WuniBJUOOAgiJ9LCJRdWljQWxsb3dlZCI6eyJuYW1lIjoi5YWz6ZetIFFVSUMgKEhUVFAvMykg5Y2P6K6uIiwiZGVzYyI6Iue9kemhteivt+axguW8uuWItuaUueeUqOS8oOe7nyBUQ1AgKEhUVFAvMiDmiJYgMS4xKe+8jOmAguWQiOS4jeaUr+aMgSBRVUlDIOeahOmYsueBq+WimeaIlue9kee7nOeOr+Wig+OAguWPr+iDveS8muiuqemDqOWIhiBHb29nbGUg56uZ54K555Wl5oWi77yM5LiN5b2x5ZON6Z+z6KeG6aKR6YCa6K+d44CCIn0sIk5ldHdvcmtQcmVkaWN0aW9uT3B0aW9ucyI6eyJuYW1lIjoi5YWz6Zet572R6aG16aKE5Yqg6L29IiwiZGVzYyI6Iuemgeatoua1j+iniOWZqOaPkOWJjeaLieWPluS9oOi/mOayoeeCueWHu+eahOmTvuaOpemhtemdou+8jOS5n+S4jemihOWFiOi/nuaOpeaQnOe0ouW8leaTju+8jOWHj+WwkeWkmuS9mee9kee7nOivt+axguOAgkJyYXZlIOm7mOiupOW3suWFs++8jOatpOmhueeUqOS6jumUgeWumuOAgiJ9LCJCbG9ja1RoaXJkUGFydHlDb29raWVzIjp7Im5hbWUiOiLplIHlrprpmLvmraLnrKzkuInmlrkgQ29va2llIiwiZGVzYyI6IumUgeWumuWFqOWxgOaLpuaIqui3qOermei/vei4qiBDb29raWXvvIzpmLLmraLooqvmianlsZXjgIHlkIzmraXmiJbor6/mk43kvZzmlLnmiJDigJzlhajpg6jlhYHorrjigJ3jgILpkojlr7nkuKrliKvnvZHnq5nvvIjlpoLltYzlhaXnmbvlvZXvvInnmoTnm77niYzkvovlpJbku43lj6/mraPluLjkvb/nlKjjgIIifSwiUGF5bWVudE1ldGhvZFF1ZXJ5RW5hYmxlZCI6eyJuYW1lIjoi56aB5q2i572R56uZ5o6i5rWL5pSv5LuY5pa55byPIiwiZGVzYyI6IumYu+atoue9kemhtemAmui/h+aOpeWPo+aOouefpeS9oOa1j+iniOWZqOmHjOaYr+WQpue7keWumuS6huaUr+S7mOaWueW8j++8jOmBv+WFjeaatOmcsumineWklumakOengeS/oeaBr+OAgiJ9LCJSZW1vdGVEZWJ1Z2dpbmdBbGxvd2VkIjp7Im5hbWUiOiLnpoHmraLov5znqIvosIPor5XmjqfliLYiLCJkZXNjIjoi5YWz6Zet6L+c56iL6LCD6K+V56uv5Y+j77yM6Ziy5q2i5aSW6YOo6ISa5pys5oiW5oG25oSP56iL5bqP5pqX5Lit5o6l566h5rWP6KeI5Zmo44CB6K+75Y+WIENvb2tpZSDlkoznmbvlvZXmgIHjgILms6jmhI/vvJrkvJrorqkgUHVwcGV0ZWVy44CBUGxheXdyaWdodCDnrYnoh6rliqjljJblt6XlhbflpLHmlYjvvIznq4vljbPnlJ/mlYjjgIIifSwiQmFzaWNBdXRoT3Zlckh0dHBFbmFibGVkIjp7Im5hbWUiOiLnpoHmraLmmI7mlocgSFRUUCDotKblj7forqTor4EiLCJkZXNjIjoi5ouS57ud5Zyo5pyq5Yqg5a+G55qE5pmu6YCaIEhUVFAg572R6aG15LiK5L2/55SoIEJhc2ljIOiupOivge+8jOmYsuatoui0puWPt+WvhueggeijuOWllOOAguazqOaEj++8muS7heaUr+aMgSBIVFRQIOeahOiAgeaXp+i3r+eUseWZqOOAgeaJk+WNsOacuuaIluWGhee9keeuoeeQhuWQjuWPsOWwhuaXoOazleeZu+W9leOAgiJ9LCJMb2NhbE5ldHdvcmtBY2Nlc3NCbG9ja2VkRm9yVXJscyI6eyJuYW1lIjoi56aB5q2i5YWs572R572R6aG16K6/6Zeu5bGA5Z+f572RIiwiZGVzYyI6IuW9u+W6lemYu+atouWklue9kemhtemdouaOoua1i+aIlui/nuaOpeS9oOeahOi3r+eUseWZqOOAgU5BU+OAgeaJk+WNsOacuuWSjOacrOacuuacjeWKoe+8jOS4lOS4jeW8ueeql+OAguebtOaOpeaJk+W8gOWxgOWfn+e9keWcsOWdgOS4jeWPl+W9seWTje+8jOS9huS+nei1luacrOWcsOWKqeaJi+eoi+W6j+eahOe9kemhteW6lOeUqOS8muWkseaViOOAgiJ9LCJYU0xURW5hYmxlZCI6eyJuYW1lIjoi5YWz6Zet6ICB5penIFhTTFQg572R6aG16Kej5p6QIiwiZGVzYyI6IuWBnOeUqOWtmOWcqOWuieWFqOmakOaCo+eahOS8oOe7nyBYTUwg6L2s5o2i5byV5pOO77yM5YeP5bCR5rWP6KeI5Zmo5Y+X5pS75Ye76Z2i44CC5p6B5bCR5pWw5L6d6LWWIFhTTFQg5o6S54mI55qEIFJTUyDmupDmiJbnq5nngrnlnLDlm77kvJrmmL7npLrkuLrnuq/mlofmnKzvvIzph43lkK/lkI7lrozlhajnlJ/mlYjjgIIifSwiRGVmYXVsdEphdmFTY3JpcHRPcHRpbWl6ZXJTZXR0aW5nIjp7Im5hbWUiOiLlhbPpl60gSlMg5oCn6IO95Yqg6YCf77yI6Ziy5pS75Ye75Yqg5Zu677yJIiwiZGVzYyI6IuWFs+mXrSBWOCDlvJXmk47nmoQgSklUIOe8luivkeS8mOWMluS7peaPkOWNh+mYsua8j+a0nuaUu+WHu+iDveWKm++8jOS9huaXoOWNleermeS+i+WkluOAgumHjeiEmuacrOe9kemhte+8iOWcqOe6v+aWh+aho+OAgUFJIOiBiuWkqeOAgeWkjeadguWQjuWPsO+8ieS8muaYjuaYvuWPmOaFou+8jOWvueaWsOW8gOagh+etvumhteeUn+aViOOAgiJ9LCJFeHRlcm5hbFByb3RvY29sRGlhbG9nU2hvd0Fsd2F5c09wZW5DaGVja2JveCI6eyJuYW1lIjoi5ZSk6LW35aSW6YOo6L2v5Lu25pe25q+P5qyh6YO96ZyA56Gu6K6kIiwiZGVzYyI6IumakOiXj+W8ueeql+mHjOeahOKAnOWni+e7iOWFgeiuuOKAneWLvumAiemhue+8jOeCueWHuyBtYWlsdG/jgIFab29t44CBU3RlYW3jgIHnvZHnm5jnrYnpk77mjqXllKTotbflrqLmiLfnq6/liY3pg73lv4XpobvmiYvliqjnoa7orqTjgILmraTliY3lt7LorrDkvY/nmoTova/ku7bkuI3lj5flvbHlk43jgIIifSwiU2l0ZVBlclByb2Nlc3MiOnsibmFtZSI6IuW8uuWItuavj+S4que9keermeeLrOeri+i/m+eoi+malOemuyIsImRlc2MiOiLplIHlrprlvIDlkK/nq5nngrnpmpTnprvvvIzpmLLmraLmgbbmhI/nvZHpobXot6jnq5nnqoPlj5blhbbku5bmoIfnrb7pobXlhoXlrZjmlbDmja7vvIzlubbnpoHmraLlkK/liqjlj4LmlbDlsIblhbblhbPpl63jgIJCcmF2ZSDmoYzpnaLniYjpu5jorqTlt7LlvIDvvIzph43lkK/nlJ/mlYjjgIIifSwiT3JpZ2luS2V5ZWRQcm9jZXNzZXNFbmFibGVkIjp7Im5hbWUiOiLkuI3lkIzlrZDln5/lkI3kuZ/mi4bliIbni6znq4vov5vnqIsiLCJkZXNjIjoi5bCGIG1haWwuZXhhbXBsZS5jb20g5LiOIGRvY3MuZXhhbXBsZS5jb20g562J5a2Q5Z+f5ZCN5Lmf5ZCE6Ieq6ZqU56a75Yiw54us56uL6L+b56iL77yM6Ziy5b6h5pu05by65L2G5Lya5piO5pi+5aKe5Yqg5YaF5a2Y5Y2g55So44CC6YeN5ZCv55Sf5pWI77yM5Y+v6KKrIGJyYXZlOi8vZmxhZ3Mg6KaG55uW44CCIn0sIkR5bmFtaWNDb2RlU2V0dGluZ3MiOnsibmFtZSI6IuW8gOWQr+mYsuS7o+eggeazqOWFpeS/neaKpCAoQUNHKSIsImRlc2MiOiLnpoHmraIgQnJhdmUg5Li76L+b56iL5Yqo5oCB55Sf5oiQ5oiW56+h5pS55Y+v5omn6KGM5YaF5a2Y77yM5Y+v5pyJ5pWI5oum5oiq5oG25oSP5rOo5YWl5ZKM5oyC6ZKp77yI5LuFIFdpbmRvd3Mg5pyJ5pWI77yJ44CC6Iul56ys5LiJ5pa56L6T5YWl5rOV44CB5p2A6L2v5oiW5omT5Y2w6amx5Yqo5a+86Ie06Zeq6YCA77yM6K+35Y+W5raI5Yu+6YCJ44CCIn0sIkRlZmF1bHROb3RpZmljYXRpb25zU2V0dGluZyI6eyJuYW1lIjoi572R6aG15qGM6Z2i6YCa55+lIiwiZGVzYyI6IuaOp+WItue9keermeaOqOmAgeahjOmdouW8ueeql+mAmuefpeeahOm7mOiupOihjOS4uuOAguKAnOS4gOW+i+emgeatouKAneW9u+W6lea4heWHgO+8m+KAnOm7mOiupO+8iOS4jeeuoe+8ieKAneS/neeVmeato+W4uOivoumXruW8ueeql+OAguazqOaEj++8mumdnum7mOiupOmAiemhueS8muimhuebluS9oOS5i+WJjeeahOWNleermeiuvue9ruOAgiJ9LCJEZWZhdWx0R2VvbG9jYXRpb25TZXR0aW5nIjp7Im5hbWUiOiLojrflj5blnLDnkIbkvY3nva7mnYPpmZAiLCJkZXNjIjoi5o6n5Yi2572R56uZ6K+75Y+W5L2g5omA5Zyo5L2N572u55qE6buY6K6k6KGM5Li644CC4oCc5LiA5b6L56aB5q2i4oCd5ZCO5Zyw5Zu+44CB5aSW5Y2W562J572R56uZ6ZyA5omL5Yqo6L6T5YWl5Zyw5Z2A77yb4oCc5q+P5qyh6K+i6Zeu4oCd5YiZ5LiN6K6w5L2P6YCJ5oup44CC6Z2e6buY6K6k6YCJ6aG55Lya6KaG55uW5Y2V56uZ6K6+572u44CCIn0sIkRlZmF1bHRTZW5zb3JzU2V0dGluZyI6eyJuYW1lIjoi6L+Q5Yqo5LiO5pa55ZCR5Lyg5oSf5ZmoIiwiZGVzYyI6IuiuvuWkh+S8oOaEn+WZqOW4uOiiq+eUqOS6juaMh+e6uei/vei4qu+8jEJyYXZlIOm7mOiupOW3suemgeatouOAguKAnOS4gOW+i+emgeatouKAneS8muW9u+W6lemUgeatu+S4lOaXoOazleWNleeLrOaUvuihjO+8m+mAieKAnOavj+asoeivoumXruKAneaIluKAnOS4gOW+i+WFgeiuuOKAneWImeS8muaUvuWuveS/neaKpOOAgiJ9LCJEZWZhdWx0V2ViVXNiR3VhcmRTZXR0aW5nIjp7Im5hbWUiOiJVU0Ig6K6+5aSH55u06L+e5p2D6ZmQIChXZWJVU0IpIiwiZGVzYyI6IuaOp+WItue9kemhteebtOaOpeiuv+mXriBVU0Ig56Gs5Lu255qE6buY6K6k6KGM5Li644CC4oCc5LiA5b6L56aB5q2i4oCd5Lya5b2x5ZON572R6aG154mI56Gs5Lu26ZKx5YyF77yITGVkZ2VyL1RyZXpvcu+8ieWSjOWcqOe6v+WIt+acuuW3peWFt++8m0Nocm9taXVtIOatpOmhueaXoOKAnOS4gOW+i+WFgeiuuOKAneOAgiJ9LCJEZWZhdWx0U2VyaWFsR3VhcmRTZXR0aW5nIjp7Im5hbWUiOiLkuLLlj6Porr7lpIforr/pl67mnYPpmZAgKFdlYiBTZXJpYWwpIiwiZGVzYyI6IuaOp+WItue9kemhteaJk+W8gOiuoeeul+acuuS4suWPo+eahOm7mOiupOihjOS4uuOAguKAnOS4gOW+i+emgeatouKAneS8muW9seWTjee9kemhteerr+WNleeJh+acuueDp+W9leS4juehrOS7tuiwg+ivleW3peWFt++8m0Nocm9taXVtIOatpOmhueaXoOKAnOS4gOW+i+WFgeiuuOKAneOAgiJ9LCJEZWZhdWx0V2ViSGlkR3VhcmRTZXR0aW5nIjp7Im5hbWUiOiLlpJborr7noazku7borr/pl67mnYPpmZAgKFdlYkhJRCkiLCJkZXNjIjoi5o6n5Yi2572R6aG16K6/6Zeu5omL5p+E44CB6ZSu55uY44CB5a6J5YWo5a+G6ZKl562JIEhJRCDlpJborr7nmoTpu5jorqTooYzkuLrjgILigJzkuIDlvovnpoHmraLigJ3kvJrlvbHlk43nvZHpobXniYjlpJborr7pqbHliqjphY3nva7lj4rpg6jliIbnoazku7bpkrHljIXov57mjqXvvJtDaHJvbWl1bSDmraTpobnml6DigJzkuIDlvovlhYHorrjigJ3jgIIifSwiRGVmYXVsdExvY2FsRm9udHNTZXR0aW5nIjp7Im5hbWUiOiLor7vlj5bmnKzmnLrlrZfkvZPliJfooajmnYPpmZAiLCJkZXNjIjoi6Zi75q2i572R56uZ5p6a5Li+5L2g55S16ISR5a6J6KOF55qE5YWo6YOo5a2X5L2T77yM6L+Z5piv55u+54mM5peg5rOV5a6M5YWo6YGu6JS955qE6auY5Y2x5oyH57q554m55b6B44CC6Zmk5LqG5bCR5pWw5Zyo57q/6K6+6K6h5bel5YW35aSW77yM4oCc5LiA5b6L56aB5q2i4oCd5Yeg5LmO5peg5Ymv5L2c55So44CCIn0sIkRlZmF1bHRXaW5kb3dNYW5hZ2VtZW50U2V0dGluZyI6eyJuYW1lIjoi5aSa5pi+56S65Zmo56qX5Y+j566h55CG5p2D6ZmQIiwiZGVzYyI6IuaOp+WItue9kemhteivu+WPluS9oOeahOWkmuWxj+W4g+WxgOW5tuWcqOaMh+WumuWxj+W5leW8ueeql+eahOadg+mZkOOAguKAnOS4gOW+i+emgeatouKAneS7heW9seWTjeaegeWwkeaVsOe9kemhteW6lOeUqOeahOWkmuWxj+a8lOekuuWKn+iDveOAgiJ9LCJEZWZhdWx0Q2xpcGJvYXJkU2V0dGluZyI6eyJuYW1lIjoi572R6aG16K+75Y+W5Ymq6LS05p2/5p2D6ZmQIiwiZGVzYyI6IuaOp+WItue9kemhteWcqOS9oOacquaMieeymOi0tOmUruaXtuS4u+WKqOivu+WPluWJqui0tOadv+eahOihjOS4uuOAguKAnOS4gOW+i+emgeatouKAneS8muiuqemDqOWIhue9kemhteWGhee9rueahOKAnOeymOi0tOKAneaMiemSruWkseaViO+8jOS9humUruebmCBDdHJsK1Yg5ZKM5aSN5Yi25Yqf6IO95a6M5YWo5LiN5Y+X5b2x5ZON44CCIn0sIkF1ZGlvQ2FwdHVyZUFsbG93ZWQiOnsibmFtZSI6IuWFqOWxgOemgeatouS9v+eUqOm6puWFi+mjjiIsImRlc2MiOiLkuIDliIDliIfnpoHmraLmiYDmnInnvZHpobXlkozmianlsZXosIPnlKjpuqblhYvpo47vvIzkuI3lvLnnqpfkuJTml6Dop4bljZXnq5nnmb3lkI3ljZXjgILkvJrlr7zoh7TnvZHpobXkvJrorq7vvIjohb7orq/kvJrorq7jgIFab29t44CBVGVhbXPjgIFEaXNjb3Jk77yJ5ZKM6K+t6Z+z6L6T5YWl5a6M5YWo5LiN5Y+v55So44CCIn0sIlZpZGVvQ2FwdHVyZUFsbG93ZWQiOnsibmFtZSI6IuWFqOWxgOemgeatouS9v+eUqOaRhOWDj+WktCIsImRlc2MiOiLkuIDliIDliIfnpoHmraLmiYDmnInnvZHpobXlkozmianlsZXosIPnlKjmkYTlg4/lpLTvvIzkuI3lvLnnqpfkuJTml6Dop4bljZXnq5nnmb3lkI3ljZXjgILkvJrlr7zoh7TnvZHpobXop4bpopHpgJror53jgIHkurrohLjmoLjpqozlkoznvZHpobXmiavnoIHlrozlhajkuI3lj6/nlKjjgIIifSwiRm9yY2VHb29nbGVTYWZlU2VhcmNoIjp7Im5hbWUiOiLlvLrliLblvIDlkK8gR29vZ2xlIOWuieWFqOaQnOe0oiIsImRlc2MiOiLmiYDmnIkgR29vZ2xlIOaQnOe0ouW8uuWItui/h+a7pOaIkOS6uuWSjOaVj+aEn+WGheWuueS4lOaXoOazleWFs+mXre+8jOmAguWQiOWutumVv+aOp+WItuaIluWFrOWFseeUteiEkeOAgiJ9LCJGb3JjZVlvdVR1YmVSZXN0cmljdCI6eyJuYW1lIjoi5by65Yi25byA5ZCvIFlvdVR1YmUg5Lil5qC85Y+X6ZmQ5qih5byPIiwiZGVzYyI6IuWcqCBZb3VUdWJlIOWPiuW1jOWFpeinhumikeS4reW8uuWItuW8gOWQr+acgOS4peagvOeahOWGheWuuei/h+a7pOW5tumakOiXj+ivhOiuuuWMuu+8jOWkp+mHj+inhumikeWwhuiiq+Wxj+iUveOAgumAguWQiOWutumVv+aOp+WItuWcuuaZr+OAgiJ9LCJTYWZlQnJvd3NpbmdQcm90ZWN0aW9uTGV2ZWw6MSI6eyJuYW1lIjoi6ZSB5a6a5byA5ZCv5a6J5YWo5rWP6KeI77yI5qCH5YeG6Ziy5oqk77yJIiwiZGVzYyI6IuWwhuWuieWFqOa1j+iniOmUgeWumuWcqOagh+WHhumYsuaKpOaho+S9je+8jOmYsuatouS7luS6uuWcqOiuvue9rumHjOWFs+mXremSk+mxvOS4juaBtuaEj+i9r+S7tuitpuWRiuOAguafpeivouS7jee7j+eUsSBCcmF2ZSDku6PnkIbvvIzkuI7igJzlhbPpl63lronlhajmtY/op4jpmLLmiqTigJ3kupLmlqXjgIIifSwiRGlzYWJsZVNhZmVCcm93c2luZ1Byb2NlZWRBbnl3YXkiOnsibmFtZSI6IuemgeatouW8uuihjOiuv+mXruWNsemZqee9keermSIsImRlc2MiOiLnp7vpmaTpkpPpsbzlkozmgbbmhI/nvZHnq5norablkYrpobXkuK3nmoTigJzku43nhLbnu6fnu63igJ3mjInpkq7vvIzooqvmi6bmiKrnmoTnvZHlnYDvvIjlkKvor6/miqXvvInlvbvlupXml6Dms5XmiZPlvIDjgILpnIDphY3lkIjlronlhajmtY/op4jlvIDlkK/kvb/nlKjvvIzpgILlkIjpmLLogIHkurrmiJblhL/nq6Xor6/ngrnjgIIifSwiU1NMRXJyb3JPdmVycmlkZUFsbG93ZWQiOnsibmFtZSI6Iuemgeatoui3s+i/hyBIVFRQUyDor4HkuaborablkYoiLCJkZXNjIjoi56e76Zmk6K+B5Lmm6L+H5pyf44CB5peg5pWI5oiW6Ieq562+5ZCN6aG16Z2i55qE4oCc57un57ut5YmN5b6A4oCd5YWl5Y+j44CC5rOo5oSP77ya5L2/55So6Ieq562+5ZCN6K+B5Lmm55qE6Lev55Sx5Zmo44CBTkFT44CB5omT5Y2w5py65ZKM5pys5Zyw5byA5Y+R5pyN5Yqh5bCG5a6M5YWo5omT5LiN5byA44CCIn0sIkJyb3dzZXJHdWVzdE1vZGVFbmFibGVkIjp7Im5hbWUiOiLlhbPpl63orr/lrqLmqKHlvI8iLCJkZXNjIjoi56e76Zmk5Li05pe26K6/5a6i5rWP6KeI56qX5Y+j77yM6Ziy5q2i6YCa6L+H6K6/5a6i5qih5byP57uV6L+H5Liq5Lq66YWN572u5ZKM5omp5bGV44CC4oCc5YWz6Zet5peg55eV5qih5byP4oCd5LiN5YyF5ZCr6K6/5a6i5qih5byP44CCIn0sIkFsbG93RGVsZXRpbmdCcm93c2VySGlzdG9yeSI6eyJuYW1lIjoi56aB5q2i5riF6Zmk5rWP6KeI5LiO5LiL6L296K6w5b2VIiwiZGVzYyI6IumYu+atouaJi+WKqOWIoOmZpOWOhuWPsuiusOW9leOAgeS4i+i9veiusOW9le+8jOmAgOWHuuaXtuiHquWKqOa4heeQhuS5n+S8muS/neeVmeiusOW9leOAguazqOaEj++8mumakOengeiuvue9rumHjOeahOKAnOacrOWcsOWOhuWPsuS/neeVmeWkqeaVsOKAneS7jeWPr+iDveaMieWkqei/h+acn++8jOaXoOazleiiq+atpOetlueVpemUgeWumuOAgiJ9LCJFeHRlbnNpb25JbnN0YWxsQmxvY2tsaXN0Ijp7Im5hbWUiOiLnpoHmraLlronoo4XlubblgZznlKjmiYDmnInmianlsZUiLCJkZXNjIjoi5b275bqV5bCB56aB5YWo6YOo5omp5bGV5a6J6KOF5bm25YGc55So546w5pyJ5omp5bGV77yM6Ziy5q2i6YCa6L+H5Luj55CGL1ZQTiDmianlsZXnu5Xov4fkuIrnvZHpmZDliLbjgILku4XpgILlkIjlrrbplb/mjqfliLbmiJblhaznlKjplIHlrprnu4jnq6/jgIIifSwiQmxvY2tFeHRlcm5hbEV4dGVuc2lvbnMiOnsibmFtZSI6IuemgeatouWFtuS7lui9r+S7tuWBt+WBt+WhnuWFpeaJqeWxlSIsImRlc2MiOiLpmLvmraLnrKzkuInmlrnlronoo4XlmajpgJrov4fms6jlhozooajmiJblpJbpg6jnm67lvZXpnZnpu5jms6jlhaXmianlsZXvvIzlubblnKjkuIvmrKHlkK/liqjml7bmuIXnkIbmraTnsbvmianlsZXjgILkvaDlnKjllYblupfmiJbmiYvliqjlronoo4XnmoTmianlsZXlrozlhajkuI3lj5flvbHlk43jgIIifSwiRXh0ZW5zaW9uSW5zdGFsbFR5cGVCbG9ja2xpc3QiOnsibmFtZSI6IuemgeatouWQr+WKqOWPguaVsOW8uuihjOWKoOi9veaJqeWxlSIsImRlc2MiOiLlv73nlaXpgJrov4cgLS1sb2FkLWV4dGVuc2lvbiDlj4LmlbDkvKDlhaXnmoTmianlsZXvvIzpmLLmraLmtYHmsJPova/ku7bnr6HmlLnmoYzpnaLlv6vmjbfmlrnlvI/lvLrloZ7mj5Lku7bjgILkvJrlvbHlk43kvp3otZbor6Xlj4LmlbDnmoTmtYvor5XohJrmnKzvvIzph43lkK/nlJ/mlYjjgIIifSwiSW5jb2duaXRvTW9kZUF2YWlsYWJpbGl0eToxIjp7Im5hbWUiOiLlhbPpl63ml6Dnl5XmqKHlvI8iLCJkZXNjIjoi5b275bqV56e76Zmk6ZqQ56eB5peg55eV5rWP6KeI56qX5Y+j77yM6YCC5ZCI5a626ZW/5o6n5Yi25oiW5a6h6K6h546v5aKD44CC5LiO4oCc5by65Yi25YWo56iL5peg55eV5qih5byP4oCd5LqS5pal44CCIn0sIkluY29nbml0b01vZGVBdmFpbGFiaWxpdHk6MiI6eyJuYW1lIjoi5by65Yi25YWo56iL5peg55eV5qih5byPIiwiZGVzYyI6IuaJgOacieeql+WPo+S4gOW+i+S7peaXoOeXleaooeW8j+aJk+W8gO+8muS4jeeVmeWOhuWPsuOAgeS4jeS/neWtmOeZu+W9leaAgeOAgeWkmuaVsOaJqeWxleWBnOeUqO+8jFRvci9MZW8v5aWW5Yqx5Lmf5Lya5raI5aSx44CC5LiO4oCc5YWz6Zet5peg55eV5qih5byP4oCd5LqS5pal44CCIn0sIkJyYXZlUmV3YXJkc0Rpc2FibGVkIjp7Im5hbWUiOiLlhbPpl60gQnJhdmUg5aWW5Yqx5LiO6LWe5Yqp5bm/5ZGKIiwiZGVzYyI6IuW9u+W6lemakOiXjyBCcmF2ZSBSZXdhcmRzIOWbvuagh++8jOWFs+mXreaWsOagh+etvumhtei1nuWKqeWjgee6uOWSjOW8ueeql+W5v+WRiuOAgkJyYXZlIOaQnOe0oue7k+aenOmhteW5v+WRiuS4jeWPl+W9seWTjeOAgiJ9LCJCcmF2ZVdhbGxldERpc2FibGVkIjp7Im5hbWUiOiLlhbPpl63lhoXnva7liqDlr4botKfluIHpkrHljIUiLCJkZXNjIjoi5YWz6ZetIEJyYXZlIFdhbGxldCDpkrHljIXlip/og73vvIzlubbku47lt6XlhbfmoI/lkozorr7nva7ph4zpmpDol4/lhajpg6jlhaXlj6PjgIIifSwiQnJhdmVWUE5EaXNhYmxlZCI6eyJuYW1lIjoi5YWz6ZetIEJyYXZlIFZQTu+8iOS7hSBXaW4vTWFj77yJIiwiZGVzYyI6Iuenu+mZpOS7mOi0uSBCcmF2ZSBWUE4g5YWl5Y+j5Y+K5YW25o6o5bm/5o+Q56S644CCTGludXgg54mI5pys6Lqr5rKh5pyJIFZQTu+8jOWLvumAieaXoOaViOaenOOAgiJ9LCJCcmF2ZUFJQ2hhdEVuYWJsZWQiOnsibmFtZSI6IuWFs+mXrSBMZW8gQUkg5Yqp5omLIiwiZGVzYyI6IuWFs+mXreWGhee9riBBSSDogYrlpKnliqnmiYsgTGVv77yM5bm25bCG5YW25LuO5L6n6L655qCP5ZKM5Zyw5Z2A5qCP5Lit5b275bqV6ZqQ6JeP44CCIn0sIkJyYXZlTG9jYWxBSUVuYWJsZWQiOnsibmFtZSI6IuWFs+mXreacrOWcsCBBSSDmqKHlnovvvIjmraPlvI/niYjpu5jorqTlt7LlhbPvvIkiLCJkZXNjIjoi6Zi75q2iIEJyYXZlIOS4i+i9vei/kOihjOerr+S+pyBBSSDmqKHlnovmiJblr7nmtY/op4jljoblj7Llu7rnq4sgQUkg57Si5byV77yIQnJhdmUgMS45NCvvvInjgILku4XlhbMgTGVvIOS4jeWMheWQq+atpOmhue+8jOmHjeWQr+eUn+aViOOAgiJ9LCJCcmF2ZVNoaWVsZHNEaXNhYmxlZEZvclVybHMiOnsibmFtZSI6IuWFqOWxgOWFs+mXrSBCcmF2ZSDnm77niYzvvIjku4XmtYvor5XnlKjvvIkiLCJkZXNjIjoi5a+55omA5pyJ572R56uZ5b275bqV5YWz6Zet5bm/5ZGK5LiO6L+96Liq5oum5oiq77yM5ZCM5pe25Lya6K6p4oCc55u+54mM5LiO5YaF5a655oum5oiq4oCd5LiL55qE5omA5pyJ6KeE5YiZ5aSx5pWI44CC5pel5bi45L2/55So5YiH5Yu/5Yu+6YCJ77yM5LiO4oCc5by65Yi25omA5pyJ572R56uZ5byA5ZCv55u+54mM4oCd5LqS5pal44CCIn0sIkJyYXZlU2hpZWxkc0VuYWJsZWRGb3JVcmxzIjp7Im5hbWUiOiLlvLrliLbmiYDmnInnvZHnq5nlvIDlkK8gQnJhdmUg55u+54mMIiwiZGVzYyI6IumUgeWumuW8gOWQr+aJgOaciee9keermeeahOW5v+WRiuOAgei/vei4quWSjOaMh+e6ueaLpuaIqu+8jOmYsuatouivr+WFs+WNleermeebvueJjO+8iOS9huaJi+WKqOWFs+WNleermeebvueJjOS7jeS8muaUvuihjOesrOS4ieaWuSBDb29raWXvvInjgILkuI7igJzlhajlsYDlhbPpl60gQnJhdmUg55u+54mM4oCd5LqS5pal44CCIn0sIkJyYXZlTmV3c0Rpc2FibGVkIjp7Im5hbWUiOiLlhbPpl60gQnJhdmUg5paw6Ze76LWE6K6vIiwiZGVzYyI6IuS7juaWsOagh+etvumhteenu+mZpCBCcmF2ZSBOZXdzIOi1hOiur+a1geOAguiLpeaXp+mFjee9ruabvuW8gOWQr+i/h+aWsOmXu++8jOS+p+i+ueagj+WPr+iDveaui+eVmeepuueZveWFpeWPo+Wbvuagh+OAgiJ9LCJCcmF2ZVRhbGtEaXNhYmxlZCI6eyJuYW1lIjoi5YWz6ZetIEJyYXZlIFRhbGsg6KeG6aKR5Lya6K6uIiwiZGVzYyI6IuS7juaWsOagh+etvumhteOAgeS+p+i+ueagj+WSjOiPnOWNleS4remakOiXjyBCcmF2ZSBUYWxrIOWFpeWPo++8jOebtOaOpeiuv+mXriB0YWxrLmJyYXZlLmNvbSDlrpjnvZHku43lj6/mraPluLjkvb/nlKjjgIIifSwiQnJhdmVQbGF5bGlzdEVuYWJsZWQiOnsibmFtZSI6IuWFs+mXreS+p+i+ueagj+aSreaUvuWIl+ihqO+8iOm7mOiupOW3suWFs++8iSIsImRlc2MiOiLlhbPpl63nlKjkuo7nprvnur/kv53lrZjlkozmkq3mlL7pn7Pop4bpopHnmoQgUGxheWxpc3Qg5Yqf6IO944CC5q2j5byP54mI5ZKMIEJldGEg6buY6K6k5bey5YWz77yM5Yu+6YCJ5Y+v6Ziy5q2i5ZCO57ut54mI5pys6Ieq5Yqo5omT5byA44CCIn0sIkJyYXZlV2ViRGlzY292ZXJ5RW5hYmxlZCI6eyJuYW1lIjoi5YWz6Zet572R6aG16K6/6Zeu5Yy/5ZCN5YWx5LqrIiwiZGVzYyI6IuWBnOatouWwhuS9oOiuv+mXrui/h+eahOe9kemhteWMv+WQjeaPkOS6pOe7mSBCcmF2ZSDmkJzntKLlvJXmk47nlKjkuo7lrozlloTmkJzntKLntKLlvJXvvIhXZWIgRGlzY292ZXJ5IOmhueebru+8ieOAgiJ9LCJCcmF2ZVNwZWVkcmVhZGVyRW5hYmxlZCI6eyJuYW1lIjoi5YWz6Zet57K+566A6ZiF6K+75qih5byPIiwiZGVzYyI6IuWFs+mXreWcsOWdgOagj+mHjOeahOaXoOW5suaJsOaWh+eroOaOkueJiOmYheivu+aooeW8jyAoU3BlZWRyZWFkZXIp44CCIn0sIlRvckRpc2FibGVkIjp7Im5hbWUiOiLlhbPpl60gVG9yIOmakOengeeql+WPoyIsImRlc2MiOiLnp7vpmaToj5zljZXkuK3nmoTigJzmlrDlu7rkvb/nlKggVG9yIOeahOmakOengeeql+WPo+KAnemAiemhueOAgiJ9LCJTeW5jRGlzYWJsZWQiOnsibmFtZSI6IuWFs+mXrSBCcmF2ZSDkupHlkIzmraUiLCJkZXNjIjoi56aB55So6Leo6K6+5aSH5ZCM5q2l5Lmm562+44CB5Y6G5Y+y5ZKM6K6+572u55qEIEJyYXZlIFN5bmPjgILms6jmhI/vvJrlkK/nlKjlkI7kvJrmiormnKzmnLrouKLlh7rlkIzmraXpk77vvIzml6XlkI7op6PpmaTpnIDnlKjlkIzmraXnoIHph43mlrDliqDlhaXjgIIifSwiRW1haWxBbGlhc2VzRW5hYmxlZCI6eyJuYW1lIjoi5YWz6Zet5LiA5qyh5oCn6YKu566x5Yir5ZCNIiwiZGVzYyI6IuWFs+mXrSBCcmF2ZSDlhoXnva7nmoTkuLTml7bljL/lkI3pgq7nrrHliKvlkI3nlJ/miJDlip/og73jgIIifSwiRGVmYXVsdEJyYXZlQWRibG9ja1NldHRpbmciOnsibmFtZSI6IumUgeWumuW8gOWQr+W5v+WRiuS4jui/vei4quaLpuaIqiIsImRlc2MiOiLlsIbnvZHnu5zlsYLlub/lkYrlkozov73ouKrlmajmi6bmiKrplIHlrprkuLrkuI3lj6/pmY3kvY7vvIzml6Dms5XlnKjorr7nva7miJbljZXnq5nlhbPpl63jgILpobXpnaLlhYPntKDpmpDol4/op4TliJnkuI3lj5fplIHlrprvvIznm77niYzlt7LlhbPpl63nmoTnvZHnq5nkuI3nlJ/mlYjjgIIifSwiRGVmYXVsdEJyYXZlRmluZ2VycHJpbnRpbmdWMlNldHRpbmciOnsibmFtZSI6IumUgeWumuW8gOWQr+mYsuaMh+e6uei/vei4qiIsImRlc2MiOiLlsIbnm77niYzpmLLmjIfnurnkv53miqTplIHlrprkuLrkuI3lj6/pkojlr7nljZXnq5nlhbPpl63vvIzkvYYgQnJhdmUg5YaF572u56uZ54K55YW85a655L6L5aSW5L6d54S255Sf5pWI44CC55u+54mM5bey5YWz6Zet55qE572R56uZ5LiN55Sf5pWI44CCIn0sIkRlZmF1bHRCcmF2ZUh0dHBzVXBncmFkZVNldHRpbmciOnsibmFtZSI6IuW8uuWItuS4peagvCBIVFRQUyDljYfnuqciLCJkZXNjIjoi5omA5pyJ6L+e5o6l5LyY5YWI5Y2H57qn5Li6IEhUVFBT77yM5LiN5pSv5oyB5Yqg5a+G55qE572R56uZ55u05o6l5by55Ye66K2m5ZGK6ICM5LiN5Zue6YCA5piO5paHIEhUVFDjgILlnKjlt7LliIfmjaLoh7MgSFRUUFMtRmlyc3Qg5qih5byP55qE5rig6YGT5Lit5LuF55Sf5pWI5LiA5qyh6aKE6K6+44CCIn0sIkRlZmF1bHRCcmF2ZVJlZmVycmVyc1NldHRpbmc6MiI6eyJuYW1lIjoi6ZqQ6JeP6Leo56uZ5p2l5rqQ6aG16Z2i6Lev5b6EIiwiZGVzYyI6Iui3qOe9keermei3s+i9rOaXtuWPquWQkeWvueaWueWPkemAgeS4u+Wfn+WQjeiAjOS4jeaatOmcsuWFt+S9k+mhtemdouWcsOWdgO+8jOW5tumUgeWumuW/veeVpeWFvOWuueeZveWQjeWNleOAguaegeWwkeaVsOmYsuebl+mTvuWbvuW6iuaIluiAgeermeeCueWPr+iDveWPl+W9seWTje+8jOS4juKAnOi3qOermeWPkemAgeWujOaVtOadpea6kOe9keWdgOKAneS6kuaWpeOAgiJ9LCJEZWZhdWx0QnJhdmVSZWZlcnJlcnNTZXR0aW5nOjEiOnsibmFtZSI6Iui3qOermeWPkemAgeWujOaVtOadpea6kOe9keWdgO+8iOS4jeaOqOiNkO+8iSIsImRlc2MiOiLlhYHorrjot6jnvZHnq5nlj5HpgIHlrozmlbTnmoTmnaXmupDpobXpnaIgVVJM77yM5Lya5piO5pi+5YmK5byx6ZqQ56eB44CC5LuF55So5LqO5o6S5p+l6ICB5pen572R56uZ5YW85a656Zeu6aKY77yM5omA5pyJ6aKE6K6+5Z2H5pyq5Yu+6YCJ77yM5LiO4oCc6ZqQ6JeP6Leo56uZ5p2l5rqQ6aG16Z2i6Lev5b6E4oCd5LqS5pal44CCIn0sIkRlZmF1bHRCcmF2ZVJlbWVtYmVyMVBTdG9yYWdlU2V0dGluZyI6eyJuYW1lIjoi5YWz5qCH562+6aG16Ieq5Yqo5riF56m655m75b2V5oCBIiwiZGVzYyI6IuWFs+mXreafkOS4que9keermeeahOacgOWQjuS4gOS4quagh+etvumhteWQju+8jOiHquWKqOa4hemZpOivpee9keermeeahCBDb29raWUg5ZKM5pys5Zyw5pWw5o2u44CC5LiL5qyh5omT5byA6ZyA6YeN5paw55m75b2V44CCIn0sIkJhY2tncm91bmRNb2RlRW5hYmxlZCI6eyJuYW1lIjoi5YWz6Zet56qX5Y+j5ZCO5b275bqV6YCA5Ye65ZCO5Y+wIiwiZGVzYyI6IumYu+atoiBCcmF2ZSDlnKjlhbPpl63miYDmnInnqpflj6PlkI7nu6fnu63pqbvnlZnns7vnu5/lkI7lj7Dov5DooYzvvIjpgJrluLjnlLHpnIDopoHlkI7lj7DpqbvnlZnnmoTmianlsZXop6blj5HvvInjgIIifSwiSGlnaEVmZmljaWVuY3lNb2RlRW5hYmxlZCI6eyJuYW1lIjoi5by65Yi25byA5ZCv5YaF5a2Y6IqC55yB5qih5byPIiwiZGVzYyI6IuiHquWKqOS8keecoOmVv+aXtumXtOacquafpeeci+eahOWQjuWPsOagh+etvumhteS7pemHiuaUvuWGheWtmO+8jOWIh+WbnuaXtuiHquWKqOmHjeaWsOWKoOi9veOAgiJ9LCJIYXJkd2FyZUFjY2VsZXJhdGlvbk1vZGVFbmFibGVkOjEiOnsibmFtZSI6IumUgeWumuW8gOWQr+aYvuWNoeehrOS7tuWKoOmAnyIsImRlc2MiOiLplIHlrprkv53mjIHlvIDlkK8gR1BVIOehrOS7tuWKoOmAn++8jOmYsuatouWcqOiuvue9ruS4reiiq+WFs+mXreOAguiLpempseWKqOW8guW4uOaIluWPjeWkjeW0qea6g++8jOa1j+iniOWZqOS7jeWPr+iDveiHquWKqOWbnumAgOi9r+S7tua4suafk++8jOmHjeWQr+eUn+aViOOAgiJ9LCJIYXJkd2FyZUFjY2VsZXJhdGlvbk1vZGVFbmFibGVkOjAiOnsibmFtZSI6IuWFs+mXreaYvuWNoeehrOS7tuWKoOmAnyIsImRlc2MiOiLlvLrliLbmlLnnlKggQ1BVIOi9r+S7tua4suafk++8jOe9kemhteS8muWPmOaFouS4lOabtOiAl+eUteOAguS7heW7uuiuruWcqOaYvuWNoempseWKqOiKseWxj+mXqueDgeOAgeiZmuaLn+acuuaIlui/nOeoi+ahjOmdoueUu+mdouW8guW4uOaXtuW8gOWQr++8jOmHjeWQr+eUn+aViOOAgiJ9LCJFbmFibGVNZWRpYVJvdXRlciI6eyJuYW1lIjoi5YWz6Zet5bGA5Z+f572R5oqV5bGPIChDYXN0KSIsImRlc2MiOiLlhbPpl60gR29vZ2xlIENhc3Qg5oqV5bGP5bm25YGc5q2i5Zyo5bGA5Z+f572R5ZCO5Y+w5pCc57Si55S16KeGL+mfs+WTjeiuvuWkh++8jOmHjeWQr+eUn+aViOOAgummluasoeWcqOatpOetlueVpeS4i+WIm+W7uueahOmFjee9ruaXpeWQjumcgOWcqOaJqeWxleiuvue9ruS4reaJi+WKqOmHjeaWsOW8gOWQr+OAgiJ9LCJBbHdheXNPcGVuUGRmRXh0ZXJuYWxseSI6eyJuYW1lIjoiUERGIOS4gOW+i+S4i+i9veeUqOWklumDqOi9r+S7tuaJk+W8gCIsImRlc2MiOiLngrnlh7sgUERGIOmTvuaOpeaXtuebtOaOpeS4i+i9veiAjOS4jeS9v+eUqOa1j+iniOWZqOWGhee9rumihOiniOOAguazqOaEj++8mue9keermeWPr+ajgOa1i+WIsOWGhee9riBQREYg6ZiF6K+75Zmo6KKr5YWz6Zet77yM5Lya55Wl5b6u5aKe5Yqg5oyH57q554m55b6B44CCIn0sIlRyYW5zbGF0ZUVuYWJsZWQiOnsibmFtZSI6IuWFs+mXreWGhee9rue9kemhtee/u+ivkSIsImRlc2MiOiLlhbPpl63mtY/op4jlmajoh6rluKbnmoTnvZHpobXnv7vor5Hlip/og73lj4rlnLDlnYDmoI/nv7vor5HlvLnnqpfvvIjkuI3lvbHlk43nrKzkuInmlrnnv7vor5HmianlsZXvvInjgIIifSwiU3BlbGxjaGVja0VuYWJsZWQiOnsibmFtZSI6IuWFs+mXreWFqOmDqOaLvOWGmeajgOafpSIsImRlc2MiOiLlvbvlupXlhbPpl63nvZHpobXovpPlhaXmoYbkuK3nmoTnuqLnur/mi7zlhpnmo4Dmn6XjgILkuI7igJzlhbPpl63lnKjnur/mi7zlhpnmo4Dmn6XigJ3kupLmlqXjgIIifSwiU2VhcmNoU3VnZ2VzdEVuYWJsZWQiOnsibmFtZSI6IuWFs+mXreWcsOWdgOagj+aQnOe0ouiBlOaDsyIsImRlc2MiOiLkuI3lho3miorlnLDlnYDmoI/ph4zliJrmiZPlh7rnmoTlrZflrp7ml7blj5Hnu5nmkJzntKLlvJXmk47vvIzpgb/lhY3ovpPlhaXlhoXlrrnmnKrlm57ovablsLHms4TpnLLjgIIifSwiUHJpbnRpbmdFbmFibGVkIjp7Im5hbWUiOiLlhbPpl63mtY/op4jlmajmiZPljbDlip/og70iLCJkZXNjIjoi5b275bqV56aB55So572R6aG15omT5Y2w77yI5ZCrIEN0cmwrUCDlkozlj6blrZjkuLogUERG77yJ44CC5L6d6LWW5omT5Y2w6aKE6KeI55qE5Yqf6IO977yI5aaC6ZW/5oiq5Zu+5oiqIFBERi9Hb29nbGUg5paH5qGj77yJ5Lmf5Lya5ZCM5q2l5aSx5pWI44CCIn0sIkRlZmF1bHRCcm93c2VyU2V0dGluZ0VuYWJsZWQiOnsibmFtZSI6IuWFs+mXreKAnOiuvuS4uum7mOiupOa1j+iniOWZqOKAneaPkOekuiIsImRlc2MiOiLkuI3lho3lvLnlh7rorr7kuLrpu5jorqTmtY/op4jlmajnmoTmj5DnpLrvvIzlubbpmpDol4/orr7nva7kuK3nmoTlr7nlupTmjInpkq7jgILms6jmhI/vvJrpppbmrKHmrKLov47pobXoi6Xlh7rnjrDor6XmjInpkq7or7fngrnigJzot7Pov4figJ3vvIzlvIDlkK/mnKzpobnml7bnm7TmjqXngrnlh7vkvJrop6blj5HltKnmuoPjgIIifSwiRGV2ZWxvcGVyVG9vbHNBdmFpbGFiaWxpdHkiOnsibmFtZSI6IuWFs+mXreW8gOWPkeiAheW3peWFtyAoRjEyKSIsImRlc2MiOiLlsY/olL0gRjEyIOiwg+ivlemdouadv+OAgeafpeeci+a6kOS7o+eggeWSjOaJqeWxleW8gOWPkeiAheaooeW8j++8iOemgeatouWKoOi9veino+WOi+aJqeWxle+8ie+8jOS4lOS8muWvvOiHtOmVv+aIquWbvuW8guW4uOOAgue9kemhteW8gOWPkeiAheWIh+WLv+WLvumAieOAgiJ9LCJCcmF2ZVdheWJhY2tNYWNoaW5lRW5hYmxlZCI6eyJuYW1lIjoi5YWz6Zet572R6aG15aSx5pWI5b+r54Wn5o+Q56S6IiwiZGVzYyI6Iuiuv+mXriA0MDQg5oiW5oql6ZSZ5aSx5pWI6aG16Z2i5pe277yM5LiN5YaN5by556qX5o+Q56S65Y67IGFyY2hpdmUub3JnIOafpeeci+WOhuWPsue9kemhteWtmOaho+OAgiJ9fSwidWkiOnsid2luZG93X3RpdGxlIjoiU2xpbUJyYXZlIE5lbyDkuK3mlofniYgiLCJyYWlsX3N1YnRpdGxlIjoiQnJhdmUg562W55Wl57K+566A5bel5YW3IiwibmF2X3ByZXNldHMiOiLkuIDplK7pooTorr4iLCJuYXZfYWxsIjoi5YWo6YOo562W55WlIiwibmF2X2RucyI6IuWKoOWvhiBETlMgKERvSCkiLCJzZWFyY2hfcGxhY2Vob2xkZXIiOiLmkJzntKLkuK3mloflkI3jgIHoi7HmloflkI3miJbnrZbnlaUgS2V5Li4uIiwic2VhcmNoX3RpdGxlIjoi5pCc57Si57uT5p6cIiwic2VhcmNoX2VtcHR5Ijoi5rKh5pyJ5om+5Yiw5LiO4oCcezB94oCd55u45YWz55qE562W55Wl44CCIiwic2VhcmNoX2NydW1iIjoiU2xpbUJyYXZlIE5lbyAgPiAg5pCc57SiICAtICDmib7liLAgezB9IOadoeS4juKAnHsxfeKAneebuOWFs+eahOetlueVpSIsImFsbF9jcnVtYiI6IlNsaW1CcmF2ZSBOZW8gID4gIOWFqOmDqOetlueVpSAgLSAg5YWxIHswfSDpobkiLCJzdGF0dXNfcmVhZHkiOiLlsLHnu6oiLCJzdGF0dXNfbm9fcG9saWN5Ijoi5b2T5YmN55S16ISR5bCa5pyq6YWN572u5Lu75L2VIEJyYXZlIOetlueVpSIsInRvZ2dsZV9vbiI6IuW3suW8gCIsInRvZ2dsZV9vZmYiOiLlhbPpl60iLCJwcmVzZXRfcG9saWNpZXNfc3VmZml4Ijoi6aG5562W55WlIiwicHJlc2V0X2xvYWRfYnRuIjoi6L295YWlIiwicHJlc2V0X2xvYWRlZF9zdGF0dXMiOiLlt7Lovb3lhaXjgIx7MH3jgI3vvIjmmoLlrZggezF9IOmhueetlueVpe+8ieOAgueCueWHu+WPs+S4i+inkuKAnOW6lOeUqOiuvue9ruKAneWQjuaJjeS8muato+W8j+eUn+aViOOAgiIsImJ1dHRvbnMiOnsiRXhwb3J0Ijoi5a+85Ye66YWN572uIiwiSW1wb3J0Ijoi5a+85YWl6YWN572uIiwiUmUtc3luYyI6IuWIt+aWsOivu+WPliIsIlJlc2V0Ijoi5LiA6ZSu6L+Y5Y6fIiwiQXBwbHkgU2V0dGluZ3MiOiLlupTnlKjorr7nva4ifSwiZG5zIjp7Im1vZGVfdGl0bGUiOiLliqDlr4YgRE5TIChEb0gpIOaooeW8jyIsIm1vZGVfZGVzYyI6IumAieKAnOm7mOiupO+8iOS4jeeuoe+8ieKAneWImeS4jeW5sumihO+8jOWujOWFqOayv+eUqCBCcmF2ZSDmtY/op4jlmajoh6rlt7HnmoQgRE5TIOiuvue9riIsInRtcGxfdGl0bGUiOiLoh6rlrprkuYkgRG9IIOino+aekOWcsOWdgCIsInRtcGxfbm90ZV9vcHRpb25hbCI6IuS7heWcqOKAnOWuieWFqOWKoOWvhuKAneWSjOKAnOiHquWumuS5ieKAneaooeW8j+S4i+mcgOimgeWhq+WGmSIsInRtcGxfbm90ZV9yZXF1aXJlZCI6IuW/heWhq++8muS4jeWhq+acieaViOWcsOWdgOaXtu+8jOWuieWFqOWKoOWvhuaooeW8j+S8muWvvOiHtOaJgOaciee9kemhtemDveaXoOazleino+aekCIsInN0YXR1c19tb2RlIjoi5Yqg5a+GIEROUyDmqKHlvI/lt7LliIfmjaLkuLrvvJp7MH0iLCJzdGF0dXNfdG1wbF9lcnIiOiJEb0gg5Zyw5Z2A5peg5pWI77yaezB9In0sImRvaF9lcnJvcnMiOnsiZW1wdHkiOiLop6PmnpDlnLDlnYDkuI3og73kuLrnqbrjgIIiLCJ0b29fbG9uZyI6Iuino+aekOWcsOWdgOi/h+mVv++8iOS4jeiDvei2hei/hyAyMDQ4IOS4quWtl+espu+8ieOAgiIsImJhZF91cmwiOiLkuI3mmK/lrozmlbTnmoTnvZHlnYDvvIzmraPnoa7moLzlvI/kvovlpoIgaHR0cHM6Ly9jbG91ZGZsYXJlLWRucy5jb20vZG5zLXF1ZXJ544CCIiwibXVzdF9odHRwcyI6IkRvSCDop6PmnpDlnLDlnYDlv4Xpobvku6UgaHR0cHM6Ly8g5byA5aS077yM5ZCm5YiZ5Yqg5a+GIEROUyDlsIbml6Dms5Xop6PmnpDku7vkvZXln5/lkI3jgIIiLCJub19ob3N0Ijoi572R5Z2A5Lit57y65bCR5pyJ5pWI55qE5pyN5Yqh5Zmo5Z+f5ZCN44CCIn0sImRpYWxvZ3MiOnsiY29uZmlybV9yZXNldF90aXRsZSI6IuehruiupOi/mOWOn+m7mOiupCIsImNvbmZpcm1fcmVzZXRfYm9keSI6IuehruWumua4hemZpCBTbGltQnJhdmUgTmVvIOWGmeWFpeeahOaJgOacieetlueVpeWQl++8n1xuXG7nlLHns7vnu5/nu4TnrZbnlaXmiJblhbbku5blt6XlhbfphY3nva7nmoTnrZbnlaXkuI3kvJrooqvor6/liKDjgIIiLCJ1bnNhdmVkX3RpdGxlIjoiU2xpbUJyYXZlIE5lbyIsInVuc2F2ZWRfYm9keSI6IuS9oOWImuWImuS/ruaUueS6humAiemhueS9hui/mOayoeeCueWHu+KAnOW6lOeUqOiuvue9ruKAneOAguehruWumuebtOaOpeWFs+mXreW5tuaUvuW8g+acrOasoeabtOaUueWQl++8nyIsIm5vdF9lbGV2YXRlZF90aXRsZSI6IumcgOimgeeuoeeQhuWRmOadg+mZkCIsIm5vdF9lbGV2YXRlZF9hcHBseSI6IuWGmeWFpeezu+e7n+e6p+etlueVpemcgOimgeeuoeeQhuWRmOadg+mZkO+8jOivt+S7peeuoeeQhuWRmOi6q+S7vemHjeaWsOi/kOihjOWQjuWGjeW6lOeUqOOAgiIsIm5vdF9lbGV2YXRlZF9yZXNldCI6Iua4hemZpOezu+e7n+e6p+etlueVpemcgOimgeeuoeeQhuWRmOadg+mZkO+8jOivt+S7peeuoeeQhuWRmOi6q+S7vemHjeaWsOi/kOihjOWQjuWGjei/mOWOn+OAgiIsInJlbGF1bmNoX2xvb3BfYm9keSI6Iueoi+W6j+W3suWwneivleivt+axgueuoeeQhuWRmOadg+mZkOmHjeWQr++8jOS9huaWsOeql+WPo+S7jeaXoOeuoeeQhuWRmOadg+mZkO+8jOW3suiHquWKqOWBnOatouOAguivt+aUueeUqOeuoeeQhuWRmOi0puaIt+i/kOihjOOAgiIsIm5vX3BhdGhfdGl0bGUiOiLml6Dms5Xojrflj5bohJrmnKzot6/lvoQiLCJub19wYXRoX2JvZHkiOiLor7flsIbmnKzohJrmnKzkv53lrZjkuLrmnKzlnLAgLnBzMSDmlofku7blkI7lho3ov5DooYzvvIzku6Xkvr/oh6rliqjor7fmsYLnrqHnkIblkZjmnYPpmZDjgIIiLCJyZWxhdW5jaF9mYWlsZWQiOiLml6Dms5Xku6XnrqHnkIblkZjouqvku73ph43lkK/vvJp7MH1cblxu5bqU55So5ZKM6L+Y5Y6f562W55Wl6ZyA6KaB566h55CG5ZGY5p2D6ZmQ5omN6IO95YaZ5YWl57O757uf5rOo5YaM6KGo44CCIiwiZG9oX2NoZWNrX3RpdGxlIjoi6K+35qOA5p+lIERvSCDop6PmnpDlnLDlnYAiLCJkb2hfY2hlY2tfYm9keSI6InswfVxuXG7lvZPliY3miYDpgInigJx7MX3igJ3mqKHlvI/ku4XlhYHorrjotbDliqDlr4YgRE5T4oCU4oCU6Iul6Kej5p6Q5Zyw5Z2A5LiN5Y+v55So77yM5pW05Liq5rWP6KeI5Zmo6YO95bCG5pat572R77yM5LiU5Zug5Y+X57O757uf562W55Wl6ZSB5a6a6ICM5peg5rOV5Zyo5rWP6KeI5Zmo6K6+572u6YeM5pS55Zue44CCIiwianNvbl9maWx0ZXIiOiJKU09OIOmFjee9ruaWh+S7tiAoKi5qc29uKXwqLmpzb24ifSwic3RhdHVzIjp7InN5bmNlZF9mbXQiOiLlt7Lku47ms6jlhozooajlkIzmraXlvZPliY3phY3nva7vvIzlhbHor7vlj5bliLAgezB9IOmhueetlueVpSIsImV4cG9ydGVkX2ZtdCI6IuW3suaIkOWKn+WvvOWHuiB7MH0g6aG5562W55Wl6YWN572uIiwiZXhwb3J0X2ZhaWxlZF9mbXQiOiLlr7zlh7rlpLHotKXvvJp7MH0iLCJpbXBvcnRfZmFpbGVkX2ZtdCI6IuWvvOWFpeWksei0pe+8mnswfSIsImltcG9ydGVkX2Zyb21fZm10Ijoi5bey5LuOIHswfSDovb3lhaXphY3nva7vvIjngrnlh7vigJzlupTnlKjorr7nva7igJ3lkI7nlJ/mlYjvvIkiLCJhcHBsaWVkX2ZtdCI6IuW3suaIkOWKn+WGmeWFpSB7MH0g6aG5562W55Wl77yB6K+35a6M5YWo5YWz6Zet5bm26YeN5ZCvIEJyYXZl77yM5ZyoIGJyYXZlOi8vcG9saWN5IOS4reaguOmqjOOAgiIsImFwcGx5X2ZhaWxlZF9mbXQiOiLpg6jliIbnrZbnlaXlhpnlhaXlpLHotKXvvIh7MH3vvInvvIzlhbbkvZkgezF9IOmhueW3suWGmeWFpeOAgiIsInNraXBwZWRfbGlzdHNfZm10IjoiIOS7peS4i+WIl+ihqOetlueVpeS4uuWklumDqOiHquWumuS5ie+8jOW3suS/neeVmeacquimhueblu+8mnswfeOAgiIsInJlc2V0X2RvbmUiOiLlt7Lov5jljp/vvJrku4XmuIXpmaTkuoYgU2xpbUJyYXZlIE5lbyDnrqHnkIbnmoTnrZbnlaXjgIIiLCJyZXNldF9za2lwcGVkX2ZtdCI6IiDlt7Lot7Pov4cgezB9IOmhueWklumDqOW3peWFt+euoeeQhueahOWIl+ihqOetlueVpeOAgiIsInJlcGFpcl9za2lwcGVkIjoiQnJhdmUg5b2T5YmN5q2j5Zyo6L+Q6KGM77yM6K+35YWI5b275bqV5YWz6ZetIEJyYXZlIOWQjuWGjeeCueS4gOasoeKAnOW6lOeUqOiuvue9ruKAneS7pea4heeQhuaXp+eJiOaui+eVmemFjee9ruOAgiIsInJlcGFpcl9jbGVhbmVkX2ZtdCI6IuWQjOaXtua4heeQhuS6hiB7MH0g6aG55pen54mI6YWN572u5q6L55WZ44CCIiwicmVwYWlyX2ZhaWxlZF9mbXQiOiLmnIkgezB9IOS4qumFjee9ruebruW9lea4heeQhuWksei0pe+8jOivt+ajgOafpeaWh+S7tuadg+mZkO+8mnsxfeOAgiJ9LCJpbXBvcnRfbm90ZXMiOnsibGVmdF91bm1hbmFnZWQiOiLlt7Lot7Pov4ciLCJpZ25vcmVkIjoi5bey5b+955WlIiwicmVhc29uX2Nhc2UiOiLplK7lkI3lpKflsI/lhpnkuI3ljLnphY0iLCJyZWFzb25faW52YWxpZF92YWwiOiLlgLzkuI3ooqvor6XnrZbnlaXmlK/mjIEiLCJyZWFzb25fdW53cml0dGVuIjoi5peg5a+55bqU6YCJ6aG55Yy56YWN6K+l5YC8IiwicmVhc29uX3JldGlyZWQiOiLmlrDniYjlt7Lnp7vpmaTor6XnrZbnlaUiLCJyZWFzb25fdW5rbm93biI6IuacrOW3peWFt+aaguacquaUtuW9leivpeetlueVpSIsInJlYXNvbl9ub3Rfc2V0dGluZyI6IuS4jeaYr+acrOW3peWFt+eahOmFjee9ruWtl+autSIsInJlYXNvbl9jb25mbGljdCI6IuWboOS4juWFtuS7luWvvOWFpemhueS6kuaWpeW3sui3s+i/h++8mnswfeOAgiIsImVycl9ub3RfY29uZmlnIjoi5LiN5piv5pyJ5pWI55qEIFNsaW1CcmF2ZSDphY3nva7mlofku7YiLCJlcnJfZHVwX2Nhc2UiOiLmlofku7bkuK3lrZjlnKjku4XlpKflsI/lhpnkuI3lkIznmoTph43lpI3plK7lkI0iLCJlcnJfZW1wdHlfa2V5Ijoi5paH5Lu25Lit5YyF5ZCr56m66ZSu5ZCNIn19fQ==')
) | ConvertFrom-Json

function Get-ZhProp($obj, [string]$key) {
    if ($null -eq $obj -or [string]::IsNullOrEmpty($key)) { return $null }
    $p = $obj.PSObject.Properties[$key]
    if ($null -ne $p) { return $p.Value }
    return $null
}
function Get-ZhNormVal($v) {
    if ($v -is [bool]) { if ($v) { return "1" } else { return "0" } }
    if ($v -is [array]) { return (ConvertTo-Json -InputObject @($v | ForEach-Object { [string]$_ }) -Compress) }
    return [string]$v
}
function Get-ZhButton([string]$id) {
    $v = Get-ZhProp $script:zhData.ui.buttons $id
    if ($null -ne $v) { return [string]$v }
    return $id
}
function Get-ZhDnsMode([string]$mode) {
    $v = Get-ZhProp $script:zhData.dns_modes $mode
    if ($null -ne $v) { return [string]$v }
    return $mode
}
function Split-ZhShort([string]$tip) {
    if ([string]::IsNullOrEmpty($tip)) { return "" }
    $iZh = $tip.IndexOf([char]0x3002); $iEn = $tip.IndexOf(". ")
    $cut = -1
    if ($iZh -gt 0 -and $iEn -gt 0) { $cut = [Math]::Min($iZh, $iEn) }
    elseif ($iZh -gt 0) { $cut = $iZh }
    elseif ($iEn -gt 0) { $cut = $iEn }
    if ($cut -gt 0) { return $tip.Substring(0, $cut) }
    return $tip
}

foreach ($cat in $script:cats) {
    $cat | Add-Member -NotePropertyName 'enName' -NotePropertyValue $cat.name -Force
    $zhCat = Get-ZhProp $script:zhData.categories $cat.name
    if ($zhCat) { $cat.name = [string]$zhCat }
    foreach ($row in $cat.rows) {
        $row | Add-Member -NotePropertyName 'enName' -NotePropertyValue $row.name -Force
        $row | Add-Member -NotePropertyName 'enFull' -NotePropertyValue $row.full -Force
        $tr = Get-ZhProp $script:zhData.policies "$($row.key):$(Get-ZhNormVal $row.value)"
        if ($null -eq $tr) { $tr = Get-ZhProp $script:zhData.policies $row.key }
        if ($null -ne $tr) {
            if ($tr.name) { $row.name = [string]$tr.name }
            if ($tr.desc) { $row.full = [string]$tr.desc; $row.short = Split-ZhShort $row.full }
        }
        if ($null -ne $row.PSObject.Properties['choices'] -and $null -ne $row.choices) {
            for ($ci2 = 0; $ci2 -lt $row.choices.Count; $ci2++) {
                $zhCh = Get-ZhProp $script:zhData.choices ([string]$row.choices[$ci2][0])
                if ($zhCh) { $row.choices[$ci2][0] = [string]$zhCh }
            }
        }
    }
}
foreach ($pr in $script:presets) {
    $trPr = Get-ZhProp $script:zhData.presets "$($pr.name) Preset"
    if ($null -eq $trPr) { $trPr = Get-ZhProp $script:zhData.presets $pr.name }
    if ($null -ne $trPr) {
        if ($trPr.name)  { $pr.name  = [string]$trPr.name }
        if ($trPr.blurb) { $pr.blurb = [string]$trPr.blurb }
    }
}
# ===========================================================================

$script:dnsState = @{ Mode = 0; Tmpl = "" }
# Keys of the rows Enforce-ExclusionGroups unticked, for the Import status.
# An array from the start: += onto $null concatenates strings instead.
$script:importConflicts = @()

# ---------------------------------------------------------------------------
# REGISTRY
# ---------------------------------------------------------------------------
# The user-scope path is the SID-aware one computed at the top of the file.
# A literal HKCU here is the elevated process's OWN hive, which under
# over-the-shoulder UAC belongs to the approving admin, not the user whose
# policy is being scrubbed. This assignment was the missing half of the
# $OriginalSid restoration in 94a736a.
$script:machineReg = $machineRegistryPath
$script:userReg    = $userRegistryPath

function Test-Elevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-AllRows {
    $out = @()
    foreach ($cat in $script:cats) { foreach ($row in $cat.rows) { $out += $row } }
    return $out
}

function Test-IsChoiceRow($row) {
    return ($null -ne $row.PSObject.Properties['choices'])
}

function Get-RowPolicyValue($row) {
    # $null means "this row manages nothing" - unticked, or a choice row left
    # on "Not managed". Those fall into Apply's removal branch.
    $st = $script:state[$row.Id]
    if (Test-IsChoiceRow $row) {
        if ($st.Sel -le 0) { return $null }
        return $row.choices[$st.Sel][1]
    }
    if (-not $st.On) { return $null }
    # Unary comma: PowerShell unrolls a one-element array on return, which turns
    # ExtensionInstallBlocklist = @("*") into a bare string, so Get-RowRegType
    # calls it String and it is written as REG_SZ instead of a policy list.
    # Chromium then ignores it while the UI reports success.
    if ($row.value -is [array]) { return ,$row.value }
    return $row.value
}

function Get-DeclaredListValues {
    # Every List row's declared value, keyed by policy key. Used as the
    # ownership baseline when deciding whether a list on disk is ours.
    $map = @{}
    foreach ($row in Get-AllRows) {
        if ($row.value -is [array]) { $map[$row.key] = [string[]]$row.value }
    }
    return $map
}

function Remove-OwnedListPolicy([string]$Scope, [string]$Key, $DeclaredLists) {
    # An unticked List row does NOT mean "no list is set". Re-sync only ticks
    # the box on a match, so an admin's own - or a GPO's, or Intune's -
    # ExtensionInstallBlocklist leaves it unticked, and removing the subkey
    # would destroy a policy SlimBrave never wrote. Only remove a list that is
    # exactly ours. Non-list keys are unaffected.
    if (-not (Test-Path $Scope)) { return $false }
    if ($DeclaredLists.ContainsKey($Key) -and
        -not (Test-ListPolicyIsExactly -RegistryPath $Scope -Name $Key `
                                       -Expected $DeclaredLists[$Key])) {
        return $false
    }
    Remove-ListPolicy $Scope $Key
    return $true
}

function Get-RowRegType($value) {
    if ($value -is [array])  { return "List" }
    if ($value -is [string]) { return "String" }
    return "DWord"
}

function ConvertTo-RegValue($value) {
    if ($value -is [bool]) { if ($value) { return 1 } else { return 0 } }
    return $value
}

# ---------------------------------------------------------------------------
# List-policy helpers
#
# Chromium takes a list policy on Windows in either of two forms: numbered
# REG_SZ values in a subkey (e.g. ...\BraveShieldsDisabledForUrls\1 =
# "https://*"), the ADMX form, which Set-ListPolicy writes; or one REG_SZ
# value holding a JSON array (registry_dict.cc:128), the form SlimBrave
# wrote before 0f14e74. When both exist it reads the subkey.
# Each write here stops on failure (-ErrorAction Stop), so Apply's catch
# names the key instead of counting it as written.
# ---------------------------------------------------------------------------
function Set-ListPolicy([string]$RegistryPath, [string]$Name, [string[]]$Values) {
    $listKey = Join-Path $RegistryPath $Name
    if (Test-Path $listKey) { Remove-Item -Path $listKey -Recurse -Force -ErrorAction Stop }
    if (Get-ItemProperty -Path $RegistryPath -Name $Name -ErrorAction SilentlyContinue) {
        Remove-ItemProperty -Path $RegistryPath -Name $Name -ErrorAction SilentlyContinue
    }
    New-Item -Path $listKey -Force -ErrorAction Stop | Out-Null
    for ($i = 0; $i -lt $Values.Count; $i++) {
        Set-ItemProperty -Path $listKey -Name ($i + 1) -Value $Values[$i] -Type String -Force -ErrorAction Stop
    }
}

function Remove-ListPolicy([string]$RegistryPath, [string]$Name) {
    $listKey = Join-Path $RegistryPath $Name
    if (Test-Path $listKey) { Remove-Item -Path $listKey -Recurse -Force }
    if (Get-ItemProperty -Path $RegistryPath -Name $Name -ErrorAction SilentlyContinue) {
        Remove-ItemProperty -Path $RegistryPath -Name $Name -ErrorAction SilentlyContinue
    }
}

# Keys earlier versions wrote and this one no longer offers (AUDIT.md,
# Considered and rejected). Get-AllRows no longer names them, so Apply and
# Reset would leave an upgraded machine's value in force. Each is removed
# from both scopes only while it still holds the DWORD SlimBrave wrote, so a
# value an admin set for their own reasons is left alone. slimbrave-mac.py
# keeps the same names and values (RETIRED_POLICIES); a test holds the two
# equal.
$script:retiredPolicies = [ordered]@{
    "AlternateErrorPagesEnabled"           = 0
    "DNSInterceptionChecksEnabled"         = 0
    "EnableDoNotTrack"                     = 1
    "FeedbackSurveysEnabled"               = 0
    "IPFSEnabled"                          = 0
    "MediaRecommendationsEnabled"          = 0
    "PromotionsEnabled"                    = 0
    "SafeBrowsingExtendedReportingEnabled" = 0
    "SafeSitesFilterBehavior"              = 1
    "ShoppingListEnabled"                  = 0
}

function Remove-RetiredPolicy {
    foreach ($scope in @($script:machineReg, $script:userReg)) {
        if (-not (Test-Path $scope)) { continue }
        foreach ($name in $script:retiredPolicies.Keys) {
            $item = Get-ItemProperty -Path $scope -Name $name -ErrorAction SilentlyContinue
            if ($null -eq $item) { continue }
            $v = $item.$name
            if (($v -is [int]) -and ($v -eq $script:retiredPolicies[$name])) {
                Remove-ItemProperty -Path $scope -Name $name -ErrorAction SilentlyContinue
            }
        }
    }
}

# ---------------------------------------------------------------------------
# DoH TEMPLATE VALIDATION
# The only free-text input in the tool, and the only place a keystroke reaches
# a policy value. A malformed template with mode "secure" leaves Brave unable
# to resolve any hostname, and the user cannot undo it from brave://settings
# because the policy is machine-managed. Validate before writing, never after.
# ---------------------------------------------------------------------------
function Test-DohTemplate([string]$Raw) {
    $v = [string]$Raw
    # Control characters in a registry string are a corrupted policy, not a
    # validation error, so strip rather than reject.
    $v = ($v -replace '[\x00-\x1F\x7F]', '').Trim()
    if ([string]::IsNullOrWhiteSpace($v)) {
        return @{ Ok = $false; Value = ""; Reason = "解析地址不能为空。" }
    }
    if ($v.Length -gt 2048) {
        return @{ Ok = $false; Value = $v; Reason = "解析地址过长（不能超过 2048 个字符）。" }
    }
    # Chromium's own rule, per whitespace-separated template (IsValidDohTemplate,
    # net/dns/public/dns_over_https_server_config.cc): balanced, non-nested
    # {...} sections; once they are expanded, an https URL with a host; and
    # the dns variable outside the host. A template it rejects still reaches
    # the pref, so secure mode would be left with no resolver at all. Each
    # {...} section is swapped for a probe word before the URL checks.
    foreach ($piece in @($v -split '\s+' | Where-Object { $_ })) {
        if ($piece -notmatch '^[^{}]*(\{[^{}]*\}[^{}]*)*$') {
            return @{ Ok = $false; Value = $v; Reason = 'A { or } in the template is unmatched or nested. Chromium would reject it and leave secure DNS with no working resolver.' }
        }
        $probe = $piece -replace '\{[^{}]*\}', 'slimbraveprobe'
        $uri = $null
        if (-not [System.Uri]::TryCreate($probe, [System.UriKind]::Absolute, [ref]$uri)) {
            return @{ Ok = $false; Value = $v; Reason = "不是完整的网址，正确格式例如 https://cloudflare-dns.com/dns-query。" }
        }
        if ($uri.Scheme -ne "https") {
            return @{ Ok = $false; Value = $v; Reason = "DoH 解析地址必须以 https:// 开头，否则加密 DNS 将无法解析任何域名。" }
        }
        if ([string]::IsNullOrWhiteSpace($uri.Host)) {
            return @{ Ok = $false; Value = $v; Reason = "网址中缺少有效的服务器域名。" }
        }
        if ($uri.Host -like '*slimbraveprobe*') {
            return @{ Ok = $false; Value = $v; Reason = 'The {dns} variable cannot be part of the hostname.' }
        }
    }
    return @{ Ok = $true; Value = $v; Reason = "" }
}

# ---------------------------------------------------------------------------
# LEAKED SHIELDS EXCEPTIONS
# Some profiles carry braveShields exceptions for exactly the patterns the
# "Disable Brave Shields" row writes (http://*,* and https://*,*), left behind
# after that policy was applied and removed; while there they keep Shields off
# after the row is unticked. Brave does not write the managed policy into
# Preferences (policy content settings stay in memory), and no writer of these
# entries has been identified, so this is a guard for profiles that carry
# them, not a fix for a known cause. Every profile of every installed channel
# is checked, in the invoking account only.
# ---------------------------------------------------------------------------
function Test-NoReparsePoint([string]$root, [string]$path) {
    # True when nothing from $path up to and including $root is a junction,
    # symbolic link or other reparse point. Everything below the root is the
    # user's to replace, and this runs elevated, so a link there could aim the
    # rewrite at a file the user cannot touch. A component whose attributes
    # cannot be read counts as a link.
    $p = $path
    while (-not [string]::IsNullOrEmpty($p)) {
        if (Test-Path -LiteralPath $p) {
            try {
                if ([System.IO.File]::GetAttributes($p) -band [System.IO.FileAttributes]::ReparsePoint) { return $false }
            } catch {
                return $false
            }
        }
        if ($p.TrimEnd('\') -ieq $root.TrimEnd('\')) { return $true }
        $p = [System.IO.Path]::GetDirectoryName($p)
    }
    return $true
}

function Repair-OneBravePrefs([string]$pref, [string]$root) {
    # Returns the number of entries removed, or -1 when an existing file
    # cannot be read, or holds the entries and cannot be rewritten: the
    # contract of _scrub_one_prefs in the Python scripts, so all three report
    # a failed scrub the same way (Get-RepairNote). A missing file, one that
    # is not JSON and a profile reached through a link are nothing to do.
    if (-not (Test-NoReparsePoint $root $pref)) { return 0 }
    if (-not (Test-Path -LiteralPath $pref -PathType Leaf)) { return 0 }
    try { $text = Get-Content -LiteralPath $pref -Raw -Encoding UTF8 -ErrorAction Stop } catch { return -1 }
    if ([string]::IsNullOrWhiteSpace($text)) { return 0 }
    try { $j = $text | ConvertFrom-Json -ErrorAction Stop } catch { return 0 }
    $bs = $null
    if ($j.profile -and $j.profile.content_settings -and $j.profile.content_settings.exceptions) {
        $bs = $j.profile.content_settings.exceptions.braveShields
    }
    if (-not $bs) { return 0 }
    $removed = 0
    foreach ($pattern in @('http://*,*', 'https://*,*')) {
        if ($bs.PSObject.Properties.Name -contains $pattern) {
            $bs.PSObject.Properties.Remove($pattern)
            $removed++
        }
    }
    if ($removed -eq 0) { return 0 }
    # Brave reads Preferences as compact UTF-8 without BOM. Out-File would
    # write UTF-16 with a BOM and break Brave on next launch.
    $json = $j | ConvertTo-Json -Depth 100 -Compress
    # A random name opened with CreateNew, never a fixed one: CreateNew fails
    # rather than reuse a file or link someone left at the path.
    $tmp = $pref + '.slimbrave-' + [guid]::NewGuid().ToString('N')
    $stream = $null
    try {
        $bytes = (New-Object System.Text.UTF8Encoding $false).GetBytes($json)
        $stream = New-Object System.IO.FileStream($tmp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Close()
        $stream = $null
        # Checked again just before the rename, for a link swapped in since.
        # The entries are still there, so this profile counts as not cleaned.
        if (-not (Test-NoReparsePoint $root $pref)) {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
            return -1
        }
        Move-Item -LiteralPath $tmp -Destination $pref -Force -ErrorAction Stop
    } catch {
        if ($null -ne $stream) { $stream.Close() }
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
        return -1
    }
    return $removed
}

function Get-UserAppDataRoots {
    <#
      The LOCALAPPDATA root whose Brave profiles get scrubbed: the invoking
      account's own, which the elevated relaunch forwards, just as the Linux
      and macOS scripts scrub only the invoking user's home. Other accounts
      are never touched: any of them could plant a junction in its own
      profile tree and aim this elevated rewrite at a file it cannot reach.
    #>
    $roots = New-Object System.Collections.ArrayList
    $primary = $env:LOCALAPPDATA
    if (-not [string]::IsNullOrWhiteSpace($script:OriginalLocalAppData)) {
        $primary = $script:OriginalLocalAppData
    }
    if (-not [string]::IsNullOrWhiteSpace($primary)) {
        [void]$roots.Add(@{ Path = $primary; Label = "this user" })
    }
    return $roots
}

function Repair-OneUserRoot([string]$localAppData) {
    # One unreadable or locked profile must not abort the sweep; the other
    # profiles still get their repair. A profile that could not be cleaned
    # is counted under its User Data folder, which the status names. Brave
    # Origin keeps its profiles beside Brave's (Brave-Origin*).
    $removed = 0
    $failed = [ordered]@{}
    foreach ($channelDir in @('Brave-Browser', 'Brave-Browser-Beta', 'Brave-Browser-Nightly', 'Brave-Browser-Dev', 'Brave-Origin', 'Brave-Origin-Beta', 'Brave-Origin-Nightly', 'Brave-Origin-Dev')) {
        $userData = Join-Path $localAppData "BraveSoftware\$channelDir\User Data"
        if (-not (Test-Path $userData)) { continue }
        $profileDirs = Get-ChildItem -Path $userData -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' }
        foreach ($dir in $profileDirs) {
            try { $n = Repair-OneBravePrefs (Join-Path $dir.FullName 'Preferences') $localAppData } catch { $n = -1 }
            if ($n -ge 0) {
                $removed += $n
            } elseif ($failed.Contains($userData)) {
                $failed[$userData] = $failed[$userData] + 1
            } else {
                $failed[$userData] = 1
            }
        }
    }
    return @{ Removed = $removed; Failed = $failed }
}

function Repair-BravePrefs {
    # Every Brave channel, Origin's included, runs as brave.exe on Windows.
    $running = ($null -ne (Get-Process brave -ErrorAction SilentlyContinue))
    # Chromium serves prefs from an in-memory PrefService and rewrites the file
    # on shutdown, so a scrub done now is discarded the moment the user closes
    # Brave - which is exactly what we tell them to do next. Report it instead
    # of claiming a clean that will not survive.
    if ($running) { return @{ Removed = 0; Failed = @{}; Running = $true; Skipped = $true } }

    $removed = 0
    $failed = [ordered]@{}
    foreach ($root in Get-UserAppDataRoots) {
        $r = Repair-OneUserRoot $root.Path
        $removed += $r.Removed
        foreach ($dir in @($r.Failed.Keys)) { $failed[$dir] = $r.Failed[$dir] }
    }
    return @{ Removed = $removed; Failed = $failed; Running = $false; Skipped = $false }
}

function Join-Status([string]$lead, $repair) {
    # The repair note follows the routine result - unless it needs the user
    # to act (Brave was running, nothing was cleared), in which case it leads.
    $n = (Get-RepairNote $repair).Trim()
    if (-not $n) { return $lead }
    if ($repair.Skipped) { return "$n $lead" }
    return "$lead $n"
}

function Get-InvokerDocs {
    # Under over-the-shoulder UAC the elevated process is the ADMIN, so the
    # dialogs' default folder was the admin's Documents. The invoking user's
    # profile is already forwarded through the relaunch; derive theirs from it.
    if([string]::IsNullOrWhiteSpace($script:OriginalLocalAppData)){
        return [Environment]::GetFolderPath('MyDocuments')
    }
    $prof = Split-Path (Split-Path $script:OriginalLocalAppData -Parent) -Parent
    $docs = Join-Path $prof 'Documents'
    if(Test-Path $docs){ return $docs }
    if(Test-Path $prof){ return $prof }
    return [Environment]::GetFolderPath('MyDocuments')
}

function Get-RepairNote($repair) {
    if ($repair.Skipped) {
        # Leads with the action: this is the one line the user has to do
        # something about, so it goes first (see Join-Status) and says so.
        return " Brave 当前正在运行，请先彻底关闭 Brave 后再点一次`“应用设置`”以清理旧版残留配置。"
    }
    $note = ""
    if ($repair.Removed -gt 0) {
        $plural = ""
        if ($repair.Removed -ne 1) { $plural = "s" }
        $note = " " + ([string]::Format($script:zhData.ui.status.repair_cleaned_fmt, $repair.Removed))
    }
    # The same words as the Python scripts' _scrub_failure_note.
    if (($null -ne $repair.Failed) -and ($repair.Failed.Count -gt 0)) {
        $n = 0
        foreach ($c in $repair.Failed.Values) { $n += $c }
        $plural = ""
        if ($n -ne 1) { $plural = "s" }
        $note += " " + ([string]::Format($script:zhData.ui.status.repair_failed_fmt, $n, (@($repair.Failed.Keys) -join ", ")))
    }
    return $note
}

function Invoke-ApplyPolicy {
    # DNS is validated first. Writing features and then bailing out would
    # leave the store half-applied, which is what the v1.9.5 critical bug
    # looked like in practice - "secure" with no template is as fatal as
    # "custom" with none.
    $mode = $script:dnsModes[$script:dnsState.Mode]
    $needsTemplate = ($mode -eq "custom" -or $mode -eq "secure")
    if ($needsTemplate) {
        $check = Test-DohTemplate $script:dnsState.Tmpl
        if (-not $check.Ok) {
            [void][System.Windows.Forms.MessageBox]::Show(
                ([string]::Format($script:zhData.ui.dialogs.doh_check_body, $check.Reason, (Get-ZhDnsMode $mode))),
                "请检查 DoH 解析地址",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Warning)
            return $false
        }
        # write the sanitised value, not the raw keystrokes
        $script:dnsState.Tmpl = $check.Value
    }
    # No check in the other modes: the template is not written there, and the
    # box is disabled, so refusing over a held value was an unrecoverable
    # block - pick custom, mistype, switch to off, and Apply died with the
    # only remedy behind a greyed-out control.
    if (-not (Test-Elevated)) {
        [void][System.Windows.Forms.MessageBox]::Show(
            "写入系统级策略需要管理员权限，请以管理员身份重新运行后再应用。",
            "需要管理员权限",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Warning)
        return $false
    }
    if (-not (Test-Path $script:machineReg)) {
        New-Item -Path $script:machineReg -Force | Out-Null
    }

    $selected = @{}
    foreach ($row in Get-AllRows) {
        $v = Get-RowPolicyValue $row
        if ($null -eq $v) { continue }
        $selected[$row.key] = @{ Key = $row.key; Value = $v; Type = (Get-RowRegType $v) }
    }
    $declaredLists = Get-DeclaredListValues
    $skippedLists = @{}
    $uniqueKeys = (Get-AllRows | ForEach-Object { $_.key } | Select-Object -Unique)
    $written = 0
    # Registry provider errors do not stop a script on their own, so every
    # write below carries -ErrorAction Stop (never $ErrorActionPreference,
    # which Repair-BravePrefs would inherit); a key whose write fails is
    # named here instead of being counted as written.
    $failed = @()
    foreach ($key in $uniqueKeys) {
        if ($selected.ContainsKey($key)) {
            $f = $selected[$key]
            try {
                if ($f.Type -eq "List") {
                    Set-ListPolicy $script:machineReg $f.Key ([string[]]$f.Value)
                    # The user-scope copy goes under the same ownership test
                    # as every other list removal: one that is not exactly
                    # SlimBrave's stays (the machine value outranks it).
                    [void](Remove-OwnedListPolicy $script:userReg $f.Key $declaredLists)
                } else {
                    Set-ItemProperty -Path $script:machineReg -Name $f.Key `
                        -Value (ConvertTo-RegValue $f.Value) -Type $f.Type -Force -ErrorAction Stop
                    if ((Test-Path $script:userReg) -and
                        (Get-ItemProperty -Path $script:userReg -Name $key -ErrorAction SilentlyContinue)) {
                        Remove-ItemProperty -Path $script:userReg -Name $key -ErrorAction SilentlyContinue
                    }
                }
                $written++
            } catch { $failed += $key }
        } else {
            # A scope that does not exist holds nothing to remove. Nothing
            # creates the user-scope key, so without this skip a Shields row
            # reported 'Left alone' on nearly every Apply; Reset skips it too.
            foreach ($scope in @($script:machineReg, $script:userReg)) {
                if (-not (Test-Path $scope)) { continue }
                if (-not (Remove-OwnedListPolicy $scope $key $declaredLists)) {
                    if ($declaredLists.ContainsKey($key)) { $skippedLists[$key] = $true }
                }
            }
        }
    }

    Remove-RetiredPolicy

    # Clear BOTH scopes first, unconditionally. The managed branch below used
    # to write HKLM only and never touch the user-scope twin, unlike every other
    # key here - so a leftover HKCU DnsOverHttpsTemplates from an older tool
    # survived, stayed invisible to Read-LivePolicy (machine scope only), and
    # could still be the template Chromium honoured.
    foreach ($scope in @($script:machineReg, $script:userReg)) {
        if (Test-Path $scope) {
            Remove-ItemProperty -Path $scope -Name "DnsOverHttpsMode" -ErrorAction SilentlyContinue
            Remove-ItemProperty -Path $scope -Name "DnsOverHttpsTemplates" -ErrorAction SilentlyContinue
        }
    }
    if ($mode -eq "unmanaged") {
        # nothing further: the scrub above is the whole action
    } else {
        # "custom" is Chromium's "secure" plus a template; the UI keeps them
        # apart so the template field can be required for one and not the other.
        $writeMode = $mode
        if ($mode -eq "custom") { $writeMode = "secure" }
        try {
            Set-ItemProperty -Path $script:machineReg -Name "DnsOverHttpsMode" -Value $writeMode -Type String -Force -ErrorAction Stop
            # Chromium does honour a template in "automatic" mode, but this UI
            # greys the template box out there and captions it "Only used by the
            # custom and secure modes". Writing it anyway pinned a resolver the
            # interface said was inactive, with the box disabled so it could not be
            # cleared. Match what the user is shown; "custom" is the way to pair a
            # template with a mode here.
            $wantsTemplate = ($mode -eq "custom" -or $mode -eq "secure")
            if ($wantsTemplate -and -not [string]::IsNullOrWhiteSpace($script:dnsState.Tmpl)) {
                Set-ItemProperty -Path $script:machineReg -Name "DnsOverHttpsTemplates" `
                    -Value $script:dnsState.Tmpl -Type String -Force -ErrorAction Stop
            } else {
                Remove-ItemProperty -Path $script:machineReg -Name "DnsOverHttpsTemplates" -ErrorAction SilentlyContinue
            }
            $written++
        } catch { $failed += 'DnsOverHttpsMode' }
    }
    $repair = Repair-BravePrefs
    # A failed write leaves the staged state unapplied (Apply returns false,
    # so the Apply handler does not take a new snapshot) and says which keys.
    if ($failed.Count -gt 0) {
        Set-Status (Join-Status ([string]::Format($script:zhData.ui.status.apply_failed_fmt, (($failed | Sort-Object) -join ", "), $written)) $repair)
        return $false
    }
    $lead = [string]::Format($script:zhData.ui.status.applied_fmt, $written)
    if ($skippedLists.Count -gt 0) {
        $lead += [string]::Format($script:zhData.ui.status.skipped_lists_fmt, (($skippedLists.Keys | Sort-Object) -join ", "))
    }
    Set-Status (Join-Status $lead $repair)
    return $true
}

function Invoke-ResetPolicy {
    # Scoped to keys this tool manages. A recursive delete of the hive would
    # take out GPO-set policies SlimBrave never wrote - the v2.0.0 bug.
    if (-not (Test-Elevated)) {
        [void][System.Windows.Forms.MessageBox]::Show(
            "清除系统级策略需要管理员权限，请以管理员身份重新运行后再还原。",
            "需要管理员权限",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Warning)
        return $false
    }
    $uniqueKeys = (Get-AllRows | ForEach-Object { $_.key } | Select-Object -Unique)
    $declaredLists = Get-DeclaredListValues
    $skippedLists = @{}
    foreach ($scope in @($script:machineReg, $script:userReg)) {
        if (-not (Test-Path $scope)) { continue }
        foreach ($key in $uniqueKeys) {
            if (-not (Remove-OwnedListPolicy $scope $key $declaredLists)) {
                if ($declaredLists.ContainsKey($key)) { $skippedLists[$key] = $true }
            }
        }
        Remove-ItemProperty -Path $scope -Name "DnsOverHttpsMode" -ErrorAction SilentlyContinue
        Remove-ItemProperty -Path $scope -Name "DnsOverHttpsTemplates" -ErrorAction SilentlyContinue
    }
    Remove-RetiredPolicy
    foreach ($id in @($script:state.Keys)) { $script:state[$id].On = $false; $script:state[$id].Sel = 0 }
    $script:dnsState.Mode = 0
    $script:dnsState.Tmpl = ""
    $repair = Repair-BravePrefs
    $note = "已还原：仅清除了 SlimBrave Neo 管理的策略。"
    if ($skippedLists.Count -gt 0) {
        $note += [string]::Format($script:zhData.ui.status.reset_skipped_fmt, $skippedLists.Count)
    }
    Set-Status (Join-Status $note $repair)
    return $true
}

function Read-LivePolicy {
    $live = @{}
    if (Test-Path $script:machineReg) {
        foreach ($pr in (Get-ItemProperty $script:machineReg).PSObject.Properties) {
            # Only the provider's own note properties are skipped, by exact
            # name: a policy whose name starts with 'Ps' is still a policy.
            if (@('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider') -cnotcontains $pr.Name) { $live[$pr.Name] = $pr.Value }
        }
        foreach ($sk in (Get-ChildItem $script:machineReg -ErrorAction SilentlyContinue)) {
            $vals = @()
            foreach ($pr in (Get-ItemProperty $sk.PSPath).PSObject.Properties) {
                if ($pr.Name -match '^[0-9]+$') { $vals += [string]$pr.Value }
            }
            if ($vals.Count -gt 0) { $live[$sk.PSChildName] = $vals }
        }
    }
    return $live
}

function Sync-FromRegistry {
    $live = Read-LivePolicy
    foreach ($id in @($script:state.Keys)) { $script:state[$id].On = $false; $script:state[$id].Sel = 0 }
    foreach ($row in Get-AllRows) {
        if (-not $live.ContainsKey($row.key)) { continue }
        $lv = $live[$row.key]
        if (Test-IsChoiceRow $row) {
            for ($i = 1; $i -lt $row.choices.Count; $i++) {
                if ([string]$row.choices[$i][1] -eq [string]$lv) { $script:state[$row.Id].Sel = $i; break }
            }
        } elseif ($row.value -is [array]) {
            # Order means nothing to Chromium, so a reordered copy of
            # SlimBrave's list shows ticked instead of being removed by the
            # next Apply. Compared as the ownership test compares
            # (Compare-Object, case-blind); Import compares exactly
            # (Test-ImportSameList), and making Re-sync exact too is open
            # (AUDIT.md What's next, Tool fixes (4)).
            $mine = @(); foreach ($x in $row.value) { $mine += [string]$x }
            if (($lv -is [array]) -and ($lv.Count -eq $mine.Count) -and -not (Compare-Object $lv $mine)) {
                $script:state[$row.Id].On = $true
            }
        } else {
            if ([string]$lv -eq [string](ConvertTo-RegValue $row.value)) { $script:state[$row.Id].On = $true }
        }
    }
    $script:dnsState.Mode = 0
    $script:dnsState.Tmpl = ""
    if ($live.ContainsKey("DnsOverHttpsMode")) {
        $m = [string]$live["DnsOverHttpsMode"]
        $tm = ""
        if ($live.ContainsKey("DnsOverHttpsTemplates")) { $tm = [string]$live["DnsOverHttpsTemplates"] }
        # A stored "secure" with a template is what this UI calls "custom".
        if ($m -eq "secure" -and $tm) { $m = "custom" }
        $idx = [Array]::IndexOf($script:dnsModes, $m)
        if ($idx -ge 0) { $script:dnsState.Mode = $idx }
        $script:dnsState.Tmpl = $tm
    }
    Enforce-ExclusionGroups
    Set-Status ([string]::Format($script:zhData.ui.status.synced_fmt, $live.Count))
}

function Enforce-ExclusionGroups {
    # The toggle handler collapses a group as you click, but Import and
    # Re-sync write $script:state directly and never ran that rule - so two
    # members of one group could be staged together and Apply wrote both.
    # The later row in table order wins, as Brave does when both keys are
    # set (BraveShieldsEnabledForUrls is applied after the Disabled list;
    # SpellCheckServiceEnabled does nothing once SpellcheckEnabled is false);
    # same rule as _enforce_groups in the Python scripts. The rows are walked
    # in reverse, so the first ticked member met is the one kept. Each row
    # unticked here is recorded for the Import status; Re-sync ignores it.
    $rows = @(Get-AllRows)
    [array]::Reverse($rows)
    $seen = @{}
    foreach ($row in $rows) {
        if (-not $row.group) { continue }
        if (-not $script:state[$row.Id].On) { continue }
        if ($seen.ContainsKey($row.group)) {
            $script:state[$row.Id].On = $false
            $script:importConflicts += $row.key
            continue
        }
        $seen[$row.group] = $true
    }
}

# Checkbox rows whose policy is an integer enum. The tables above hold
# booleans and enums alike as DWord, so import needs this list to take only a
# JSON integer for these keys, as the Python scripts' _value_fits_row does. A
# test holds it equal to the Python rows whose value is an int (not a bool),
# plus DynamicCodeSettings, which only this script offers.
$script:intEnumKeys = @(
    'BrowserSignin',
    'ChromeVariations',
    'DefaultBraveAdblockSetting',
    'DefaultBraveFingerprintingV2Setting',
    'DefaultBraveHttpsUpgradeSetting',
    'DefaultBraveReferrersSetting',
    'DefaultBraveRemember1PStorageSetting',
    'DefaultJavaScriptOptimizerSetting',
    'DeveloperToolsAvailability',
    'DynamicCodeSettings',
    'ForceYouTubeRestrict',
    'IncognitoModeAvailability',
    'NetworkPredictionOptions',
    'SafeBrowsingProtectionLevel'
)

function Import-PresetIntoState($preset) {
    # What the Import status names besides the exclusion groups, one list per
    # clause, each in the file's order: names in the wrong letter case (each
    # a pair of the name and the spelling it needs, so a List[object]),
    # values outside their policy's JSON type (importNotes, the clause that
    # came first), values of the right type that no row sets, keys an
    # earlier version offered, and keys SlimBrave Neo does not offer. A name
    # is kept as the file wrote it: only the few a clause shows are made safe
    # to show, when the status is built (Get-ImportClause), as the Python
    # scripts do, since a file can name a hundred thousand keys. A value
    # item is made safe here (Format-ImportItem); there is at most one per
    # row key. Lists, not arrays: += copies the whole array. Nothing named
    # in any of them is staged.
    $script:importMiscased = [System.Collections.Generic.List[object]]::new()
    $script:importNotes = [System.Collections.Generic.List[string]]::new()
    $script:importUnwritten = [System.Collections.Generic.List[string]]::new()
    $script:importRetired = [System.Collections.Generic.List[string]]::new()
    $script:importUnknown = [System.Collections.Generic.List[string]]::new()
    $script:importConflicts = @()
    foreach ($id in @($script:state.Keys)) { $script:state[$id].On = $false; $script:state[$id].Sel = 0 }
    # A name matches in its exact letter case, as in the Python scripts, and
    # ordinally: -ceq and -ccontains compare in the invariant culture, which
    # takes some different strings for equal. $rowFold gives the spelling a
    # name in the wrong case needs (Get-ImportCanonical).
    $rowKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $rowFold = [System.Collections.Generic.Dictionary[string,string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($row in Get-AllRows) {
        [void]$rowKeys.Add($row.key)
        if (-not $rowFold.ContainsKey($row.key)) { $rowFold.Add($row.key, $row.key) }
    }
    $retired = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($k in $script:retiredPolicies.Keys) { [void]$retired.Add([string]$k) }
    $feat = $preset.features
    if ($feat -is [array]) {
        # Legacy pre-2026 export: Features was a bare ARRAY of policy key names,
        # not an object of key/value pairs. main carried an explicit branch for
        # this; without one, PSObject.Properties[$key] is $null for every row,
        # so the import staged nothing and still reported success - after having
        # already cleared the user's selections above.
        # Only a JSON string names a key. A [string] cast made one out of
        # anything: a nested ["BraveRewardsDisabled"] ticked its row, and a
        # number or null matched nothing and went unmentioned. An entry that
        # is not a row's key is named once, in file order: a name by its
        # class (Add-ImportNameNote), anything else by its value (5, null,
        # true), as the Python scripts name it, once per text. That text is
        # Format-ImportValue's, which Format-ImportName shows as it is, so
        # it waits in importUnknown beside the names. A list, an object or a
        # fraction has no text that both languages print alike, so it is
        # left out. A string "5" and a number 5 are two entries, as there.
        $names = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        $shownValues = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($n in $feat) {
            if ($n -is [string]) {
                if (-not $names.Add($n)) { continue }
                if (-not $rowKeys.Contains($n)) { Add-ImportNameNote $n $rowFold $retired }
            } else {
                $shown = Format-ImportValue $n
                if (($null -ne $shown) -and $shownValues.Add($shown)) { $script:importUnknown.Add($shown) }
            }
        }
        # First row per KEY wins. Several keys carry two rows with opposite
        # values (Force Incognito vs Disable Incognito, the two Variations
        # rows, the two Referrers rows), and the guard here used to test the
        # row's own state - which this function had just cleared, so it never
        # fired and BOTH rows of every pair were staged. Apply then wrote the
        # second one's value.
        $handled = @{}
        foreach ($row in Get-AllRows) {
            if (-not $names.Contains($row.key)) { continue }
            if ($handled.ContainsKey($row.key)) { continue }
            $handled[$row.key] = $true
            if (Test-IsChoiceRow $row) {
                for ($i = 1; $i -lt $row.choices.Count; $i++) {
                    if ([string]$row.choices[$i][1] -eq [string]$row.value) {
                        $script:state[$row.Id].Sel = $i; break
                    }
                }
            } else {
                # A bare key in the legacy format means "apply this row's own
                # declared value", which is what the row is ticked to write.
                $script:state[$row.Id].On = $true
            }
        }
        $feat = $null
    }
    # The object format. Each row's outcome is kept per KEY, not per row: two
    # rows can share a key, and a value the other row takes is not a drop.
    # $taken holds the keys a row staged; $missed and $wrong the item to name
    # for a key no row took, by whether its value had the policy's JSON type.
    $used = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $taken = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $missed = [System.Collections.Generic.Dictionary[string,string]]::new([System.StringComparer]::Ordinal)
    $wrong = [System.Collections.Generic.Dictionary[string,string]]::new([System.StringComparer]::Ordinal)
    foreach ($row in Get-AllRows) {
        if ($null -eq $feat) { continue }
        # PSObject.Properties[...] ignores letter case. ConvertFrom-Json
        # refuses two keys that differ only in case, so this finds at most
        # one property, and its name has to be the row's key exactly.
        $prop = $feat.PSObject.Properties[$row.key]
        if ($null -eq $prop) { continue }
        if (-not [string]::Equals($prop.Name, $row.key, [System.StringComparison]::Ordinal)) { continue }
        [void]$used.Add($prop.Name)
        $want = $prop.Value
        if (Test-IsChoiceRow $row) {
            # Type-strict, as both Python ports are: only a JSON integer is a
            # member of the enum, and nothing is cast, so nothing can throw. A
            # quoted "1", a $true, a [long] past Int32 or a fraction or
            # exponent (2.0, 2e0) matches no choice and is named.
            $ok = ($want -is [int] -or $want -is [long])
            $matched = $false
            if ($ok) {
                for ($i = 1; $i -lt $row.choices.Count; $i++) {
                    if ([string]$row.choices[$i][1] -eq [string]$want) {
                        $script:state[$row.Id].Sel = $i; $matched = $true; break
                    }
                }
            }
            # An integer no choice offers (one off the enum, or Notifications'
            # 3, which Brave takes as Ask) is a value no row sets; anything
            # else is not one this policy accepts.
            if ($matched) {
                [void]$taken.Add($row.key)
            } elseif ($ok) {
                $missed[$row.key] = Format-ImportItem $row.key $want
            } else { $wrong[$row.key] = Format-ImportItem $row.key $want }
        } elseif ($row.value -is [array]) {
            # Match the VALUE, not merely the key. Ticking on key presence alone
            # means an imported single-site exception such as
            # BraveShieldsDisabledForUrls = ["https://intranet.example"] stages
            # this row, and Apply then writes SlimBrave's own wildcard - turning
            # one site into the whole web. Only a JSON array is a list: a bare
            # "*" is named, not taken for ["*"]. Its entries match only as
            # JSON strings, ordinally, as the Python scripts' sorted() and ==
            # compare them (Test-ImportSameList); a list that is not
            # SlimBrave's is a value no row sets, since the policy itself
            # would take it.
            $fits = ($want -is [array])
            $strings = $true
            $wantList = @(); foreach ($x in @($want)) { if (-not ($x -is [string])) { $strings = $false }; $wantList += [string]$x }
            $mine = @();     foreach ($x in $row.value) { $mine += [string]$x }
            if ($fits -and $wantList.Count -eq $mine.Count -and
                $strings -and (Test-ImportSameList $wantList $mine)) {
                $script:state[$row.Id].On = $true
                [void]$taken.Add($row.key)
            } elseif ($fits) {
                $missed[$row.key] = Format-ImportItem $row.key $want
            } else { $wrong[$row.key] = Format-ImportItem $row.key $want }
        } else {
            # A value only in its policy's JSON type, as the Python scripts'
            # _value_fits_row takes it: the string row a string; an integer
            # enum a JSON integer, so a $true cannot pick value 1; a boolean
            # $true / $false or an integer (Windows exports write 0/1). The
            # string row's value matches in its exact letter case, ordinally,
            # as the Python scripts' == compares it: Chromium checks a string
            # enum with strcmp, so "DISABLE_NON_PROXIED_UDP" is not that value.
            if ($row.value -is [string]) {
                $fits = ($want -is [string])
            } elseif ($script:intEnumKeys -contains $row.key) {
                $fits = (($want -is [int]) -or ($want -is [long]))
            } else {
                $fits = (($want -is [bool]) -or ($want -is [int]) -or ($want -is [long]))
            }
            if (-not $fits) {
                $wrong[$row.key] = Format-ImportItem $row.key $want
            } elseif ([string]::Equals([string](ConvertTo-RegValue $want), [string](ConvertTo-RegValue $row.value), [System.StringComparison]::Ordinal)) {
                $script:state[$row.Id].On = $true
                [void]$taken.Add($row.key)
            } else { $missed[$row.key] = Format-ImportItem $row.key $want }
        }
    }
    # The file's keys, in its order. One no row read is named by its class
    # (Add-ImportNameNote). A value no row of its key took is named once,
    # by whether it had the policy's JSON type: ChromeVariations 0 or a
    # true where the row writes false as a value no row sets, a "1" for a
    # number as one the policy does not accept.
    if ($null -ne $feat) {
        foreach ($p in $feat.PSObject.Properties) {
            $n = $p.Name
            if (-not $used.Contains($n)) { Add-ImportNameNote $n $rowFold $retired; continue }
            if ($taken.Contains($n)) { continue }
            if ($missed.ContainsKey($n)) {
                $script:importUnwritten.Add($missed[$n])
            } elseif ($wrong.ContainsKey($n)) { $script:importNotes.Add($wrong[$n]) }
        }
    }
    $script:dnsState.Mode = 0
    $script:dnsState.Tmpl = ""
    if ($preset.tmpl) { $script:dnsState.Tmpl = [string]$preset.tmpl }
    # A DnsMode is there unless the file leaves it out or gives null or "",
    # as in the Python scripts. PowerShell's own truth test took [0] for no
    # mode and {} for one; now false, 0, a list or an object is a value that
    # names no mode, and is named.
    if (($null -ne $preset.dns) -and -not (($preset.dns -is [string]) -and ($preset.dns.Length -eq 0))) {
        # Case-insensitive, as main was: a hand-edited "Automatic" must not
        # silently land on unmanaged and drop the resolver the file asked for.
        # Only a string names a mode, as in the Python scripts: a list such
        # as ["off"] is named, not taken. OrdinalIgnoreCase, and only on
        # printable ASCII, as Python's .lower() matches the mode words: -eq
        # compares linguistically, so "se" + U+00AD + "cure" was secure. An
        # unknown one is named after the Features values, through
        # Format-ImportItem like every value from the file: its text could be
        # anything.
        $want = [string]$preset.dns
        $canon = @()
        if (($preset.dns -is [string]) -and ($want -cmatch '^[\x20-\x7E]*\z')) {
            $canon = @($script:dnsModes | Where-Object { [string]::Equals($_, $want, [System.StringComparison]::OrdinalIgnoreCase) })
        }
        if ($canon.Count -gt 0) {
            $script:dnsState.Mode = [Array]::IndexOf($script:dnsModes, $canon[0])
        } else { $script:importNotes.Add((Format-ImportItem 'DnsMode' $preset.dns)) }
    } elseif ($script:dnsState.Tmpl) {
        # A template with no mode means custom - main and the Python ports
        # both take it that way; leaving it unmanaged deletes the resolver.
        $script:dnsState.Mode = [Array]::IndexOf($script:dnsModes, "custom")
    }
    Enforce-ExclusionGroups
}

# Whether a list from the file holds the same strings as a row's list, in
# any order, compared ordinally as Python's sorted() and == compare them.
# Compare-Object went by the current culture, which skips ignorable
# characters: "https://*" with a soft hyphen (U+00AD) in it matched
# SlimBrave's own wildcard. Sorts copies; the callers' lists stay as they
# were.
function Test-ImportSameList([string[]]$Want, [string[]]$Mine) {
    if ($Want.Length -ne $Mine.Length) { return $false }
    $a = [string[]]$Want.Clone()
    $b = [string[]]$Mine.Clone()
    [Array]::Sort($a, [System.StringComparer]::Ordinal)
    [Array]::Sort($b, [System.StringComparer]::Ordinal)
    for ($i = 0; $i -lt $a.Length; $i++) {
        if (-not [string]::Equals($a[$i], $b[$i], [System.StringComparison]::Ordinal)) { return $false }
    }
    return $true
}

# A Features key or legacy entry no row has, named in the Import status:
# one that differs from a row's key only in letter case, with the spelling
# it needs; one an earlier version offered; and any other as a policy
# SlimBrave Neo does not offer (Format-ImportEntry adds where a DNS name
# belongs). Kept as the file wrote it; only the names a clause shows are
# made safe to show. None is ever written: issue #33 asked for such keys to
# pass through as custom policy, and an elevated tool writing whatever
# machine policy a shared file names is the risk that was declined.
function Add-ImportNameNote([string]$Name, $RowFold, $Retired) {
    $canon = Get-ImportCanonical $Name $RowFold
    if ($null -ne $canon) {
        $script:importMiscased.Add(@($Name, $canon))
    } elseif ($Retired.Contains($Name)) {
        $script:importRetired.Add($Name)
    } else { $script:importUnknown.Add($Name) }
}

# Where a DNS name inside Features belongs: the two policies are set by the
# top-level DnsMode and DnsTemplates, and those two belong at the top level.
function Get-ImportDnsHint([string]$Name) {
    if ([string]::Equals($Name, 'DnsOverHttpsMode', [System.StringComparison]::Ordinal)) { return 'use DnsMode' }
    if ([string]::Equals($Name, 'DnsOverHttpsTemplates', [System.StringComparison]::Ordinal)) { return 'use DnsTemplates' }
    if ([string]::Equals($Name, 'DnsMode', [System.StringComparison]::Ordinal)) { return 'a top-level field' }
    if ([string]::Equals($Name, 'DnsTemplates', [System.StringComparison]::Ordinal)) { return 'a top-level field' }
    return $null
}

# The known name $Name differs from only in letter case, from $Fold (an
# OrdinalIgnoreCase dictionary of each name to itself), or $null. Only a
# printable ASCII name is compared, as the Python scripts compare only an
# ASCII one: OrdinalIgnoreCase alone would take a dotless i for I and a long
# s for S. \z rather than $, which in .NET also matches before a final
# newline.
function Get-ImportCanonical([string]$Name, $Fold) {
    if (-not ($Name -cmatch '^[\x20-\x7E]*\z')) { return $null }
    if ($Fold.ContainsKey($Name)) { return $Fold[$Name] }
    return $null
}

# The three fields of a config, read by their exact names, as the Python
# scripts read them: PSObject.Properties[...] and $cfg.Name ignore letter
# case, so a "features" or a "dnsmode" used to be taken as if spelled right.
# Every other top-level name goes into $Top for the status, as the file
# wrote it: one that differs from a field only in letter case paired with
# the spelling it needs (Found keeps a mis-cased Features for the refusal),
# anything else as not a SlimBrave Neo setting. ConvertFrom-Json refuses two
# names that differ only in case, so a field cannot also be there under
# another spelling. Returns the fields found, by name.
function Read-ImportFields($Cfg, $Top) {
    $fields = @{}
    if (-not ($Cfg -is [System.Management.Automation.PSCustomObject])) { return $fields }
    $fold = [System.Collections.Generic.Dictionary[string,string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($f in @('Features', 'DnsMode', 'DnsTemplates')) { $fold.Add($f, $f) }
    foreach ($p in $Cfg.PSObject.Properties) {
        $n = $p.Name
        if ($fold.ContainsKey($n) -and [string]::Equals($fold[$n], $n, [System.StringComparison]::Ordinal)) {
            $fields[$n] = $p.Value
            continue
        }
        $canon = Get-ImportCanonical $n $fold
        if ($null -ne $canon) {
            $Top.Case.Add(@($n, $canon))
            if ([string]::Equals($canon, 'Features', [System.StringComparison]::Ordinal)) { $Top.Found = $n }
        } else { $Top.Other.Add($n) }
    }
    return $fields
}

# DnsTemplates as the Python scripts read it: missing, null or "" is no
# template, a string is the template, and an array of strings is joined
# with spaces. Anything else is refused - a 5 used to become the template
# "5" - and so is a template with a control character (C0, DEL, C1, a
# line or paragraph separator, or a bidi control, which the template box
# would draw reordered), as there: no DoH template holds one, and
# Test-DohTemplate would strip the C0 ones and DEL unseen at Apply.
# Returns the template as Text, and as Why the refusal for the Import
# status ($null when there is none).
function Read-ImportTemplate($Value) {
    $text = $Value
    if ($Value -is [array]) {
        $parts = [System.Collections.Generic.List[string]]::new()
        foreach ($x in $Value) {
            if (-not ($x -is [string])) { return @{ Text = ''; Why = 'DnsTemplates must be a string' } }
            $parts.Add($x)
        }
        $text = $parts -join ' '
    }
    if ($null -eq $text) { return @{ Text = ''; Why = $null } }
    if (-not ($text -is [string])) { return @{ Text = ''; Why = 'DnsTemplates must be a string' } }
    if ($text -cmatch '[\x00-\x1F\x7F-\x9F\u2028\u2029\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]') {
        return @{ Text = ''; Why = 'DnsTemplates contains a control character' }
    }
    return @{ Text = $text; Why = $null }
}

# Text from an imported file as the status shows it, by the one rule the
# Python scripts apply too. Hand-written: ConvertTo-Json in Windows
# PowerShell 5.1 escapes <, >, & and ' its own way. Each UTF-16 code unit
# outside 0x20-0x7E becomes \uXXXX in uppercase hex, a quote \" and a
# backslash \\, so no control, format or line-separator character reaches
# the bar: a newline breaks its line count, a bidi override reorders it. A
# body longer than $Max is cut to $Max - 3 and ends in '...'. Escaping stops
# once the body is past $Max, since a key can be half a megabyte.
function Format-ImportText([string]$Text, [int]$Max) {
    $sb = [System.Text.StringBuilder]::new()
    for ($i = 0; ($i -lt $Text.Length) -and ($sb.Length -le $Max); $i++) {
        $ch = $Text[$i]
        $code = [int]$ch
        if ($code -eq 0x22) {
            [void]$sb.Append('\"')
        } elseif ($code -eq 0x5C) {
            [void]$sb.Append('\\')
        } elseif (($code -lt 0x20) -or ($code -gt 0x7E)) {
            [void]$sb.Append('\u' + $code.ToString('X4'))
        } else { [void]$sb.Append([string]$ch) }
    }
    $body = $sb.ToString()
    if ($body.Length -gt $Max) { $body = $body.Substring(0, $Max - 3) + '...' }
    return $body
}

# A string from the file: always quoted, its escaped body cut at 64.
function Format-ImportString([string]$Text) {
    return '"' + (Format-ImportText $Text 64) + '"'
}

# A name from the file: as it is when it looks like a policy name, quoted
# and escaped otherwise, so that no name can pose as two items, as the
# ' and N more' tail or as another clause.
function Format-ImportName([string]$Name) {
    if ($Name -cmatch '^[A-Za-z0-9_.-]{1,64}\z') { return $Name }
    return Format-ImportString $Name
}

# A value from the file as an item shows it after Key=, or $null where the
# item is the key alone: true and false, null, an integer in decimal (cut at
# 64 like the rest), a string quoted. A fraction, a list or an object is not
# shown, since no two languages print one alike. An integer is an [int] or
# a [long], as Windows PowerShell 5.1 reads JSON: past Int64 its reader
# gives a [decimal] or a [double], which is not shown, and which every
# row's type check refuses as it refuses a fraction - so such a number is
# named by its key alone, under 'the value is not one this policy accepts',
# and a legacy entry of one is left out, as the Python scripts treat an
# integer outside 64 bits. The cut is the shared rule; an Int64's 20
# characters never reach it.
function Format-ImportValue($Value) {
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [bool]) {
        if ($Value) { return 'true' }
        return 'false'
    }
    if (($Value -is [int]) -or ($Value -is [long])) {
        $digits = $Value.ToString([System.Globalization.CultureInfo]::InvariantCulture)
        if ($digits.Length -gt 64) { $digits = $digits.Substring(0, 61) + '...' }
        return $digits
    }
    if ($Value -is [string]) { return Format-ImportString $Value }
    return $null
}

# One item of a value clause: Key=<value>, or the key alone where the value
# is not shown.
function Format-ImportItem([string]$Key, $Value) {
    $shown = Format-ImportValue $Value
    if ($null -eq $shown) { return (Format-ImportName $Key) }
    return (Format-ImportName $Key) + '=' + $shown
}

# The imported file's own name, for the 'Imported from' lead, by the rule
# the Python scripts apply to it: each UTF-16 code unit outside printable
# ASCII as \uXXXX in uppercase hex, unquoted and uncut. A Windows file name
# can hold a bidi override (U+202E), which would reorder the whole status
# bar; it cannot hold a quote or a backslash.
function Format-ImportFileName([string]$Name) {
    # Only what could move, reorder or hide text is escaped, as \uXXXX: the
    # control and bidi characters a template may not hold, the zero-width
    # format characters and a lone surrogate. Any other character, a
    # Cyrillic, CJK or emoji name's included, shows as it is - the Python
    # scripts' _shown_path rule.
    $sb = [System.Text.StringBuilder]::new()
    for ($i = 0; $i -lt $Name.Length; $i++) {
        $ch = $Name[$i]
        $code = [int]$ch
        $unsafe = (($code -lt 0x20) -or (($code -ge 0x7F) -and ($code -le 0x9F)) -or
                   ($code -eq 0x2028) -or ($code -eq 0x2029) -or
                   ($code -eq 0x061C) -or ($code -eq 0x200E) -or ($code -eq 0x200F) -or
                   (($code -ge 0x202A) -and ($code -le 0x202E)) -or
                   (($code -ge 0x2066) -and ($code -le 0x2069)) -or
                   (($code -ge 0x200B) -and ($code -le 0x200D)) -or
                   ($code -eq 0x2060) -or ($code -eq 0xFEFF))
        if ((-not $unsafe) -and [char]::IsSurrogate($ch)) {
            $paired = (([char]::IsHighSurrogate($ch) -and (($i + 1) -lt $Name.Length) -and
                        [char]::IsLowSurrogate($Name[$i + 1])) -or
                       ([char]::IsLowSurrogate($ch) -and ($i -gt 0) -and
                        [char]::IsHighSurrogate($Name[$i - 1])))
            $unsafe = -not $paired
        }
        if ($unsafe) {
            [void]$sb.Append('\u' + $code.ToString('X4'))
        } else { [void]$sb.Append([string]$ch) }
    }
    return $sb.ToString()
}

# One item of a clause, made only when the status is built: $Kind says what
# its list holds. Case: a name and the spelling it needs. Unknown: a name,
# with where a DNS name belongs (or a legacy value's text, which comes out
# as it went in). Name: a name. Item: an item Format-ImportItem made.
function Format-ImportEntry([string]$Kind, $Entry) {
    if ([string]::Equals($Kind, 'Item', [System.StringComparison]::Ordinal)) { return [string]$Entry }
    if ([string]::Equals($Kind, 'Case', [System.StringComparison]::Ordinal)) {
        return (Format-ImportName $Entry[0]) + ' (use ' + $Entry[1] + ')'
    }
    $item = Format-ImportName $Entry
    if ([string]::Equals($Kind, 'Unknown', [System.StringComparison]::Ordinal)) {
        $hint = Get-ImportDnsHint $Entry
        if ($null -ne $hint) { $item = $item + ' (' + $hint + ')' }
    }
    return $item
}

# One clause of the Import status, in the words and order the Python scripts
# use (see the Import handler): ' <Lead>, because <Reason>: <items>.' with at
# most $script:IMPORT_MAX_ITEMS items, in file order, then ' and N more'; ''
# when there is nothing to name. The cap keeps a file naming a thousand keys
# from burying every other clause, and only the items shown are formatted
# (Format-ImportEntry): the rest are only counted.
$script:IMPORT_MAX_ITEMS = 5
function Get-ImportClause([string]$Lead, [string]$Reason, $Items, [string]$Kind) {
    if ($null -eq $Items) { return '' }
    $all = @($Items)
    if ($all.Count -eq 0) { return '' }
    $shown = [math]::Min($all.Count, $script:IMPORT_MAX_ITEMS)
    $parts = [System.Collections.Generic.List[string]]::new()
    for ($i = 0; $i -lt $shown; $i++) { $parts.Add((Format-ImportEntry $Kind $all[$i])) }
    $text = ' ' + $Lead + ', because ' + $Reason + ': ' + ($parts -join ', ')
    if ($all.Count -gt $shown) { $text += ' and ' + ($all.Count - $shown) + ' more' }
    return $text + '.'
}

$F = @{
    Bg=[System.Drawing.Color]::FromArgb(32,32,32);      Rail=[System.Drawing.Color]::FromArgb(27,27,27)
    Row=[System.Drawing.Color]::FromArgb(45,45,45);     RowHot=[System.Drawing.Color]::FromArgb(51,51,51)
    RowEdge=[System.Drawing.Color]::FromArgb(56,56,56); RowTopHi=[System.Drawing.Color]::FromArgb(64,64,64)
    Text=[System.Drawing.Color]::FromArgb(255,255,255); TextSub=[System.Drawing.Color]::FromArgb(160,160,160)
    Accent=[System.Drawing.Color]::FromArgb(76,194,255);AccentDim=[System.Drawing.Color]::FromArgb(40,76,194,255)
    ThumbOn=[System.Drawing.Color]::FromArgb(27,27,27); ThumbOff=[System.Drawing.Color]::FromArgb(206,206,206)
    OutlineOff=[System.Drawing.Color]::FromArgb(154,154,154)
    NavHot=[System.Drawing.Color]::FromArgb(41,41,41);  NavSel=[System.Drawing.Color]::FromArgb(48,48,48)
    Bar=[System.Drawing.Color]::FromArgb(39,39,39)
}


# Segoe MDL2 Assets glyphs, one per nav page
$script:navGlyphs = @([char]0xE9D9, [char]0xE72E, [char]0xE71D, [char]0xE8D7,
                      [char]0xE734, [char]0xE83D, [char]0xE9D2)

# StringFormat that renders "&" literally instead of eating it as a mnemonic
$script:SF = New-Object System.Drawing.StringFormat
$script:SF.HotkeyPrefix = [System.Drawing.Text.HotkeyPrefix]::None
$script:SFw = New-Object System.Drawing.StringFormat
$script:SFw.HotkeyPrefix = [System.Drawing.Text.HotkeyPrefix]::None
$script:SFw.Trimming = [System.Drawing.StringTrimming]::Word

function Add-RoundedPath([System.Drawing.Drawing2D.GraphicsPath]$path,[System.Drawing.RectangleF]$r,[float]$rad){
    $d=$rad*2
    $path.AddArc($r.X,$r.Y,$d,$d,180,90); $path.AddArc($r.Right-$d,$r.Y,$d,$d,270,90)
    $path.AddArc($r.Right-$d,$r.Bottom-$d,$d,$d,0,90); $path.AddArc($r.X,$r.Bottom-$d,$d,$d,90,90)
    $path.CloseFigure()
}
function Enable-DoubleBuffer($c){
    $c.GetType().GetProperty("DoubleBuffered",[System.Reflection.BindingFlags]"Instance,NonPublic").SetValue($c,$true)
}
function Fill-Round([System.Drawing.Graphics]$g,[System.Drawing.RectangleF]$r,[float]$rad,[System.Drawing.Color]$c){
    $p=New-Object System.Drawing.Drawing2D.GraphicsPath; Add-RoundedPath $p $r $rad
    $b=New-Object System.Drawing.SolidBrush $c; $g.FillPath($b,$p); $b.Dispose(); $p.Dispose()
}
function Stroke-Round([System.Drawing.Graphics]$g,[System.Drawing.RectangleF]$r,[float]$rad,[System.Drawing.Color]$c){
    $p=New-Object System.Drawing.Drawing2D.GraphicsPath; Add-RoundedPath $p $r $rad
    $pen=New-Object System.Drawing.Pen $c; $g.DrawPath($pen,$p); $pen.Dispose(); $p.Dispose()
}

Add-Type -TypeDefinition @"
using System.Drawing;
using System.Windows.Forms;
public class DarkMenuColors : ProfessionalColorTable {
    public override Color ToolStripDropDownBackground { get { return Color.FromArgb(51,51,51); } }
    public override Color MenuBorder { get { return Color.FromArgb(70,70,70); } }
    public override Color MenuItemBorder { get { return Color.FromArgb(76,194,255); } }
    public override Color MenuItemSelected { get { return Color.FromArgb(62,62,62); } }
    public override Color MenuItemSelectedGradientBegin { get { return Color.FromArgb(62,62,62); } }
    public override Color MenuItemSelectedGradientEnd { get { return Color.FromArgb(62,62,62); } }
    public override Color ImageMarginGradientBegin { get { return Color.FromArgb(51,51,51); } }
    public override Color ImageMarginGradientMiddle { get { return Color.FromArgb(51,51,51); } }
    public override Color ImageMarginGradientEnd { get { return Color.FromArgb(51,51,51); } }
}
"@ -ReferencedAssemblies System.Drawing, System.Windows.Forms

# An exception that escapes a window handler would otherwise raise .NET's
# "Unhandled exception" dialog, whose Quit button ends the process with every
# staged change in it. Seen once, in a real elevated session, from the DoH
# template box's Leave handler ("Test-DohTemplate is not recognized") - not
# reproduced since, in the harness or in the real dialog loop. Handler errors
# normally print to the console and the window carries on; this makes the
# escaped kind do the same. Pure .NET on purpose: it has to work even when the
# script's own functions are out of reach, which is what that error said.
[System.Windows.Forms.Application]::add_ThreadException([System.Threading.ThreadExceptionEventHandler]{
    param($sender,$e)
    [Console]::Error.WriteLine("SlimBrave Neo: error in a window handler, ignored - " + $e.Exception.Message)
})

$form = New-Object System.Windows.Forms.Form
$form.Text = "SlimBrave Neo 中文版"
# Design size is 1180x760 at 96 DPI; scaled it is 1770x1140 at 150%, taller
# than a 1080p work area, so the HEIGHT yields to the screen (the page is
# AutoScroll and absorbs it; the bar keeps the bottom edge). Width cannot
# yield - the columns do not reflow - so it is S'd and may overhang.
$form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedSingle
$form.MaximizeBox = $false
# The palette is dark but .NET Framework never asks DWM for a dark title bar,
# so the window opened under Windows' light frame - the P/Invoke for this has
# been declared since the DPI block and never called. Attribute 20 is
# DWMWA_USE_IMMERSIVE_DARK_MODE on Windows 10 20H1+ and 11; builds 1809-1903
# used 19. Best effort: any failure just leaves the light frame.
$form.Add_HandleCreated({
    try {
        $on=1
        if([SlimBrave.DpiHelper]::DwmSetWindowAttribute($this.Handle,20,[ref]$on,4) -ne 0){
            [void][SlimBrave.DpiHelper]::DwmSetWindowAttribute($this.Handle,19,[ref]$on,4)
        }
    } catch {}
})
# Non-client height of THIS window style, from the same AdjustWindowRectEx
# WinForms sizes the window with. SystemInformation.CaptionHeight +
# 2*FixedFrameBorderSize.Height says 29 on Windows 11 where the frame is 39.
$chromeH=$form.Height-$form.ClientSize.Height
# Primary screen on purpose: $script:DPI is the system DPI, i.e. the primary
# monitor's, and the window is placed there below, so size, factor and
# position come from one monitor. Never grows past the design; never
# shrinks below ~4 rows (then it overhangs rather than the page vanishing).
$wa=[System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
# Width has no fallback - the columns do not reflow - so on a screen too
# narrow for S(1180) the FACTOR yields instead: it is clamped to what fits,
# and the fonts, built from the same factor below, shrink with the grid.
# 1920-wide at 175%+ and 1366-wide at 125% are the real cases. Floor 0.75:
# below that the text is unreadable and overhanging is the lesser evil.
# This must run before the first S() call, which is the line after it.
$chromeW=$form.Width-$form.ClientSize.Width
$fitDpi=[double]($wa.Width-$chromeW)/1180.0
if($fitDpi -lt $script:DPI){ $script:DPI=[math]::Max(0.75,$fitDpi) }
$clientH=[math]::Max((S 300),[math]::Min((S 760),($wa.Height-$chromeH)))
$form.ClientSize = New-Object System.Drawing.Size (S 1180), $clientH
# Windows' default placement keeps a window inside the MONITOR, not the work
# area: a work-area-tall window lands with its bottom on the screen edge and
# the action bar under the taskbar (measured: y=48 on 1080p / Windows 11).
# Place it ourselves, centred in the work area the height was clamped to;
# a clamped window gets y = $wa.Y, a shorter one is centred.
$form.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual
$form.Location = New-Object System.Drawing.Point ($wa.X+[math]::Max(0,[int](($wa.Width-$form.Width)/2))),($wa.Y+[math]::Max(0,[int](($wa.Height-$form.Height)/2)))
$form.BackColor = $F.Bg
Enable-DoubleBuffer $form

# Fonts are authored in points but built in PIXELS at pt*96/72*$script:DPI -
# exactly what a point font renders as at the system DPI, so at any normal
# scale nothing changes - except that the size follows $script:DPI. That only
# matters when the factor was clamped below the display's own DPI to keep the
# window inside the screen width (form block above): grid and glyphs then
# shrink together instead of the text outgrowing its rows.
$script:zhUiFontFamily = $null
try {
    $fams = (New-Object System.Drawing.Text.InstalledFontCollection).Families | ForEach-Object { $_.Name }
    if ($fams -contains "Microsoft YaHei UI") { $script:zhUiFontFamily = "Microsoft YaHei UI" }
    elseif ($fams -contains "Microsoft YaHei") { $script:zhUiFontFamily = "Microsoft YaHei" }
} catch {}
function New-UiFont($family,[double]$pt){
    $fam = $family; $style = [System.Drawing.FontStyle]::Regular
    if ($script:zhUiFontFamily -and ($family -eq "Segoe UI" -or $family -eq "Segoe UI Semibold")) {
        $fam = $script:zhUiFontFamily
        if ($family -eq "Segoe UI Semibold") { $style = [System.Drawing.FontStyle]::Bold }
    }
    return New-Object System.Drawing.Font($fam,[float]($pt*96.0/72.0*$script:DPI),
        $style,[System.Drawing.GraphicsUnit]::Pixel)
}
$script:titleFont=New-UiFont "Segoe UI Semibold" 16
$script:crumbFont=New-UiFont "Segoe UI" 9
$script:navFont  =New-UiFont "Segoe UI" 10
$script:rowFont  =New-UiFont "Segoe UI" 10
$script:capFont  =New-UiFont "Segoe UI" 8.5
$script:btnFont  =New-UiFont "Segoe UI" 9.5
$script:pTitle   =New-UiFont "Segoe UI Semibold" 11
try { $script:iconFont = New-UiFont "Segoe MDL2 Assets" 11 }
catch { $script:iconFont = New-UiFont "Segoe UI" 10 }

# --------------------------------------------------------------- nav rail
$rail=New-Object System.Windows.Forms.Panel
$rail.Location=New-Object System.Drawing.Point 0,0
$rail.Size=New-Object System.Drawing.Size (S 250),$form.ClientSize.Height
# Anchored: WinForms caps Form.Height at MaxWindowTrackSize in the setter while
# ClientSize still reports the request, so the derived sizes must follow the
# client the OS actually grants, not the one asked for.
$rail.Anchor=[System.Windows.Forms.AnchorStyles]"Top,Bottom,Left"
$rail.BackColor=$F.Rail; Enable-DoubleBuffer $rail; $form.Controls.Add($rail); $rail.TabIndex=0

$script:railTitleFont=New-UiFont "Segoe UI Semibold" 15
$script:railSubFont=New-UiFont "Segoe UI" 9

$railHead=New-Object System.Windows.Forms.Panel
$railHead.Location=New-Object System.Drawing.Point 0,(S 14)
$railHead.Size=New-Object System.Drawing.Size (S 250),(S 60)
$railHead.BackColor=$F.Rail
Enable-DoubleBuffer $railHead
$railHead.Add_Paint({
    param($s,$e); $g=$e.Graphics
    $g.SmoothingMode=[System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.TextRenderingHint=[System.Drawing.Text.TextRenderingHint]::ClearTypeGridFit
    $g.Clear($script:F.Rail)
    # accent-tinted app tile with the shield glyph, the same language the nav
    # items use, so the header reads as part of the list rather than a banner
    $tile=New-Object System.Drawing.RectangleF (S 16),(S 8),(S 32),(S 32)
    Fill-Round $g $tile (S 8) $script:F.AccentDim
    $ib=New-Object System.Drawing.SolidBrush $script:F.Accent
    $glyphFont=New-UiFont $script:iconFont.FontFamily 14
    $gl=[char]0xE72E
    $sz=$g.MeasureString($gl,$glyphFont,1000,$script:SF)
    $g.DrawString($gl,$glyphFont,$ib,($tile.X+($tile.Width-$sz.Width)/2),($tile.Y+($tile.Height-$sz.Height)/2),$script:SF)
    $glyphFont.Dispose(); $ib.Dispose()
    $tb=New-Object System.Drawing.SolidBrush $script:F.Text
    $g.DrawString("SlimBrave Neo",$script:railTitleFont,$tb,(S 58),(S 6),$script:SF); $tb.Dispose()
    $sb=New-Object System.Drawing.SolidBrush $script:F.TextSub
    $g.DrawString("Brave 策略精简工具",$script:railSubFont,$sb,(S 60),(S 31),$script:SF); $sb.Dispose()
})
$rail.Controls.Add($railHead)

# page 0 = Presets, 1..7 = categories, 8 = DNS
$script:pages=@("一键预设","全部策略")
foreach($c in $script:cats){ $script:pages+=$c.name }
$script:pages+="加密 DNS (DoH)"
$script:navItems=@(); $script:sel=0

# ---------------------------------------------------------------------------
# Keyboard access
#
# Every interactive control here is an owner-drawn Panel, and a Panel is not
# selectable by default - so nothing but the two TextBoxes could take focus and
# the window was unusable without a mouse. The previous GUI, built from real
# CheckBoxes and Buttons, never had this problem. ControlStyles.Selectable is
# set through the protected SetStyle by reflection; a probe confirmed Paint and
# MouseDown are unaffected by it, so no compiled Panel subclass is needed.
#
# Activation goes through the SAME handler the mouse uses, raised at the centre
# of the control's own hit zone. Click, hover and keyboard then share one code
# path - the way Zone-Of already unified the first two. A separate keyboard
# branch is how the two drift apart.
# ---------------------------------------------------------------------------
$script:miSetStyle    = [System.Windows.Forms.Control].GetMethod('SetStyle',    [Reflection.BindingFlags]'Instance,NonPublic')
$script:miOnMouseDown = [System.Windows.Forms.Control].GetMethod('OnMouseDown', [Reflection.BindingFlags]'Instance,NonPublic')
$script:miOnClick     = [System.Windows.Forms.Control].GetMethod('OnClick',     [Reflection.BindingFlags]'Instance,NonPublic')

function Enable-Focusable($c,[switch]$Arrows){
    # [void]: Invoke on a void method returns $null, and PowerShell EMITS that -
    # without the cast every factory returned @($null, $panel) and the bar's
    # packing loop died setting .Left on an array. Text-level tests cannot see
    # this class of bug; the render harness can.
    [void]$script:miSetStyle.Invoke($c, @([System.Windows.Forms.ControlStyles]::Selectable, $true))
    $c.TabStop = $true
    $c.Add_GotFocus({ $this.Invalidate() })
    # Armed is the activation latch (Add-KeyActivation). A KeyUp swallowed by
    # a dialog must not leave it set for the next press.
    $c.Add_LostFocus({ $this.Tag.Armed=$false; $this.Invalidate() })
    # Return is a dialog key - the form would eat it as navigation before
    # KeyDown ever saw it. Left and Right are too, but only rows use them; on
    # the rail and the bar they fall through to WinForms' own arrow movement.
    $c.Add_PreviewKeyDown({
        param($s,$e)
        if($e.KeyCode -eq [System.Windows.Forms.Keys]::Return){ $e.IsInputKey = $true }
    })
    if($Arrows){
        $c.Add_PreviewKeyDown({
            param($s,$e)
            if($e.KeyCode -eq [System.Windows.Forms.Keys]::Left -or
               $e.KeyCode -eq [System.Windows.Forms.Keys]::Right){ $e.IsInputKey = $true }
        })
    }
}

function Invoke-MouseAt($c, [int]$x, [int]$y){
    # ::new(), not New-Object: New-Object hands back a PSObject wrapper, and
    # reflection's Invoke will not convert that to MouseEventArgs.
    $mea = [System.Windows.Forms.MouseEventArgs]::new([System.Windows.Forms.MouseButtons]::Left, 1, $x, $y, 0)
    [void]$script:miOnMouseDown.Invoke($c, [object[]]@($mea))
}

function Invoke-ClickOn($c){
    [void]$script:miOnClick.Invoke($c, @([System.EventArgs]::Empty))
}

function Test-ActivateKey($ev){
    return ($ev.KeyCode -eq [System.Windows.Forms.Keys]::Space -or
            $ev.KeyCode -eq [System.Windows.Forms.Keys]::Return)
}

function Add-KeyActivation($c,[scriptblock]$fire){
    # Arm on KeyDown, fire on KeyUp - a real Win32 button's own pattern.
    # KeyDown auto-repeats while a key is held and KeyUp never does, so a held
    # Space flips a toggle once instead of every repeat tick, and a held Enter
    # on Reset cannot answer its own confirm box: the Enter that dismisses a
    # dialog delivers its KeyUp to the button underneath, and the latch,
    # cleared before firing, ignores it.
    $c.Tag.Fire=$fire
    $c.Add_KeyDown({
        param($s,$ev)
        if(Test-ActivateKey $ev){ $s.Tag.Armed=$true; $ev.Handled=$true; $ev.SuppressKeyPress=$true }
    })
    $c.Add_KeyUp({
        param($s,$ev)
        if((Test-ActivateKey $ev) -and $s.Tag.Armed){
            $s.Tag.Armed=$false
            & $s.Tag.Fire $s
            $ev.Handled=$true
        }
    })
}

function Draw-FocusRing($g, $w, $h, $col=$null){
    # Distinct from hover: hover fills, focus outlines. A keyboard user must be
    # able to tell where they are on a row the mouse is also sitting on.
    # Anti-aliasing turns a 1px dotted line on integer coordinates into a solid
    # half-strength one, so it is off for the ring alone.
    if($null -eq $col){ $col=$script:F.Accent }
    $sm=$g.SmoothingMode
    $g.SmoothingMode=[System.Drawing.Drawing2D.SmoothingMode]::None
    $p = New-Object System.Drawing.Pen $col, 1
    $p.DashStyle = [System.Drawing.Drawing2D.DashStyle]::Dot
    $g.DrawRectangle($p, 1, 1, ($w - 3), ($h - 3))
    $p.Dispose()
    $g.SmoothingMode=$sm
}

function New-NavItem([int]$idx,[string]$name,[int]$y){
    $it=New-Object System.Windows.Forms.Panel
    $it.Location=New-Object System.Drawing.Point (S 8),$y
    $it.Size=New-Object System.Drawing.Size (S 234),(S 36)
    $it.BackColor=$F.Rail; $it.Tag=@{Idx=$idx;Name=$name;Hot=$false}
    Enable-DoubleBuffer $it
    $it.Add_Paint({
        param($s,$e); $g=$e.Graphics
    $g.TextRenderingHint=[System.Drawing.Text.TextRenderingHint]::ClearTypeGridFit
        $g.SmoothingMode=[System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $st=$s.Tag; $g.Clear($script:F.Rail)
        $isSel=($st.Idx -eq $script:sel)
        if($isSel -or $st.Hot){
            $c=$script:F.NavHot; if($isSel){$c=$script:F.NavSel}
            Fill-Round $g (New-Object System.Drawing.RectangleF 0,0,($s.Width-1),($s.Height-1)) (S 5) $c
        }
        if($isSel){ $b=New-Object System.Drawing.SolidBrush $script:F.Accent
                    $g.FillRectangle($b,0,(S 10),(S 3),(S 16)); $b.Dispose() }
        $glyph=[char]0xE713
        if($st.Idx -eq 0){ $glyph=[char]0xE7BE }
        elseif($st.Idx -eq 1){ $glyph=[char]0xE8FD }
        elseif(($st.Idx-2) -lt $script:navGlyphs.Count){ $glyph=$script:navGlyphs[$st.Idx-2] }
        else { $glyph=[char]0xE968 }
        $ib=New-Object System.Drawing.SolidBrush $script:F.Accent
        $g.DrawString($glyph,$script:iconFont,$ib,(S 14),(S 8),$script:SF); $ib.Dispose()
        $ink=$script:F.TextSub; if($isSel){$ink=$script:F.Text}
        $nb=New-Object System.Drawing.SolidBrush $ink
        $g.DrawString($st.Name,$script:navFont,$nb,(S 44),(S 9),$script:SF); $nb.Dispose()
        if($s.Focused){ Draw-FocusRing $g $s.Width $s.Height }
    })
    $it.Add_MouseEnter({$this.Tag.Hot=$true;$this.Invalidate()})
    $it.Add_MouseLeave({$this.Tag.Hot=$false;$this.Invalidate()})
    $it.Add_Click({
        if($script:searchBox -and $script:searchBox.Text){ $script:searchBox.Text="" }
        Select-Page $this.Tag.Idx
    })
    Add-KeyActivation $it { param($s) Invoke-ClickOn $s }
    Enable-Focusable $it
    $it.AccessibleName=$name; $it.AccessibleRole=[System.Windows.Forms.AccessibleRole]::ListItem
    $it.Cursor=[System.Windows.Forms.Cursors]::Hand
    $rail.Controls.Add($it); return $it
}
$yy=S 88
for($i=0;$i -lt $script:pages.Count;$i++){
    $script:navItems+=(New-NavItem $i $script:pages[$i] $yy); $yy+=S 40
}

# --------------------------------------------------------------- header
$crumb=New-Object System.Windows.Forms.Label
$crumb.Font=$script:crumbFont; $crumb.ForeColor=$F.TextSub; $crumb.BackColor=$F.Bg
$crumb.Location=New-Object System.Drawing.Point (S 282),(S 18); $crumb.AutoSize=$true
$crumb.UseMnemonic=$false; $form.Controls.Add($crumb)

$pageTitle=New-Object System.Windows.Forms.Label
$pageTitle.Font=$script:titleFont; $pageTitle.ForeColor=$F.Text; $pageTitle.BackColor=$F.Bg
$pageTitle.Location=New-Object System.Drawing.Point (S 280),(S 38); $pageTitle.AutoSize=$true
$pageTitle.UseMnemonic=$false; $form.Controls.Add($pageTitle)

# Search box. Sits in the header so it is reachable from any page, not just
# All Options - a policy you cannot name is exactly the one you need to find.
$searchHost=New-Object System.Windows.Forms.Panel
$searchHost.Location=New-Object System.Drawing.Point (S 880),(S 34)
$searchHost.Size=New-Object System.Drawing.Size (S 272),(S 32)
$searchHost.BackColor=$F.Bg
Enable-DoubleBuffer $searchHost
$searchHost.Add_Paint({
    param($s,$e); $g=$e.Graphics
    $g.TextRenderingHint=[System.Drawing.Text.TextRenderingHint]::ClearTypeGridFit
    $g.SmoothingMode=[System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear($script:F.Bg)
    $r=New-Object System.Drawing.RectangleF 0,0,($s.Width-1),($s.Height-1)
    Fill-Round $g $r (S 4) $script:F.Row
    $edge=$script:F.RowEdge
    if($script:searchBox -and $script:searchBox.Focused){ $edge=$script:F.Accent }
    Stroke-Round $g $r (S 4) $edge
    $ib=New-Object System.Drawing.SolidBrush $script:F.TextSub
    $gl=[char]0xE721
    $g.DrawString($gl,$script:iconFont,$ib,(S 9),(S 7),$script:SF); $ib.Dispose()
    if(-not $script:searchBox -or [string]::IsNullOrEmpty($script:searchBox.Text)){
        $pb=New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(110,110,110))
        $g.DrawString("搜索中文名、英文名或策略 Key...",$script:capFont,$pb,(S 34),(S 9),$script:SF)
        $pb.Dispose()
    }
})
$form.Controls.Add($searchHost); $searchHost.TabIndex=1

$script:searchBox=New-Object System.Windows.Forms.TextBox
$script:searchBox.BorderStyle=[System.Windows.Forms.BorderStyle]::None
$script:searchBox.Font=$script:rowFont
$script:searchBox.BackColor=$F.Row
$script:searchBox.ForeColor=$F.Text
$script:searchBox.Location=New-Object System.Drawing.Point (S 34),(S 8)
$script:searchBox.Size=New-Object System.Drawing.Size (S 228),(S 20)
$searchHost.Controls.Add($script:searchBox)
$script:searchBox.Add_GotFocus({ $searchHost.Invalidate() })
$script:searchBox.Add_LostFocus({ $searchHost.Invalidate() })
$script:searchBox.AccessibleName="搜索中文名、英文名或策略 Key..."

$page=New-Object System.Windows.Forms.Panel
$page.Location=New-Object System.Drawing.Point (S 270),(S 80)
$page.Size=New-Object System.Drawing.Size (S 900),($form.ClientSize.Height-(S 152))   # 80 above, 68 bar, 4 gap
$page.Anchor=[System.Windows.Forms.AnchorStyles]"Top,Bottom,Left"
$page.BackColor=$F.Bg; $page.AutoScroll=$true
Enable-DoubleBuffer $page; $form.Controls.Add($page); $page.TabIndex=2

# --------------------------------------------------------------- action bar
$bar=New-Object System.Windows.Forms.Panel
$bar.Location=New-Object System.Drawing.Point (S 250),($form.ClientSize.Height-(S 68))
$bar.Size=New-Object System.Drawing.Size (S 930),(S 68)
$bar.Anchor=[System.Windows.Forms.AnchorStyles]"Bottom,Left"
$bar.BackColor=$F.Bar; Enable-DoubleBuffer $bar; $form.Controls.Add($bar); $bar.TabIndex=3
$script:statusText="就绪"
$script:BAR_PAD=S 20   # status text left margin, button row right margin
$script:BAR_GAP=S 8    # between buttons
$script:barButtonsLeft=$bar.Width   # x of the leftmost button, set once the row is built
$script:barTip=New-Object System.Windows.Forms.ToolTip
# The tooltip carries the full status when the bar had to cut it. The 5 s
# default hid a 161-character repair note before it could be read; 30 s is
# just under the control's cap.
$script:barTip.AutoPopDelay=30000; $script:barTip.InitialDelay=300; $script:barTip.ReshowDelay=100
$bar.Add_Paint({
    param($s,$e); $g=$e.Graphics
    $g.TextRenderingHint=[System.Drawing.Text.TextRenderingHint]::ClearTypeGridFit
    $p=New-Object System.Drawing.Pen $script:F.RowEdge
    $g.DrawLine($p,0,0,$s.Width,0); $p.Dispose()
    # The buttons are child panels, so status text drawn past the leftmost
    # one lands on the bar behind them and shows through the gaps between
    # them (issue #20). Draw it into the room before that button instead.
    # Set-Status has already grown the bar to fit the message, so this draws
    # into whatever height that produced and only ellipsises past the cap.
    $room=$script:barButtonsLeft-(2*$script:BAR_PAD)
    $lineH=$g.MeasureString("Ag",$script:capFont,10000,$script:SF).Height
    # As many lines as the bar's CURRENT height holds - Set-Status has already
    # grown the bar to fit the message, so this is normally all of it. The
    # ellipsis and tooltip below are a last resort past the four-line cap,
    # not the channel for anything a user has to act on.
    $lines=[math]::Max(1,[math]::Min($script:BAR_MAX_LINES,[math]::Floor(($s.Height-(S 12))/$lineH)))
    $boxH=[int][math]::Ceiling($lineH*$lines)
    $rect=New-Object System.Drawing.RectangleF $script:BAR_PAD,(($s.Height/2)-($boxH/2)),([math]::Max($room,0)),$boxH
    $fmt=New-Object System.Drawing.StringFormat $script:SF
    $fmt.Trimming=[System.Drawing.StringTrimming]::EllipsisWord
    $fmt.FormatFlags=[System.Drawing.StringFormatFlags]::LineLimit
    $fmt.LineAlignment=[System.Drawing.StringAlignment]::Center
    # A zero-width rect makes MeasureString report everything as fitted,
    # hence the explicit $room guard.
    $fit=0; $nl=0
    [void]$g.MeasureString($script:statusText,$script:capFont,$rect.Size,$fmt,[ref]$fit,[ref]$nl)
    $tip=""
    if($room -le 0 -or $fit -lt $script:statusText.Length){
        # A WinForms ToolTip never wraps on its own - it sends no
        # TTM_SETMAXTIPWIDTH and exposes no max width - so a 350-character
        # Apply status rendered as one ~1800 px line. Break it on words; the
        # control does honour embedded newlines.
        $ln=@(); $cur=""; $curW=0
        foreach($ch in $script:statusText.ToCharArray()){
            $cw=$(if([int]$ch -ge 0x2E80){2}else{1})
            if($curW + $cw -gt 84 -and $cur.Length -gt 0){ $ln+=$cur; $cur=""; $curW=0 }
            $cur+=$ch; $curW+=$cw
        }
        if($cur){ $ln+=$cur }
        $tip=($ln -join "`r`n")
    }
    if($script:barTip.GetToolTip($s) -ne $tip){ $script:barTip.SetToolTip($s,$tip) }
    $b=New-Object System.Drawing.SolidBrush $script:F.TextSub
    if($room -gt 0){ $g.DrawString($script:statusText,$script:capFont,$b,$rect,$fmt) }
    $b.Dispose(); $fmt.Dispose()
})
$script:BAR_MAX_LINES=4
function Set-Status([string]$t){
    # The bar grows to fit its message rather than hiding the tail behind a
    # hover: after Apply, the part that says "close Brave and run this again"
    # is exactly the part that used to end up as "...". Up to four lines; the
    # page above gives up the room (it is AutoScroll, nothing is lost) and the
    # buttons stay centred. At two lines or fewer the bar is its usual S 68,
    # so ordinary messages change nothing.
    $script:statusText=$t
    $room=$script:barButtonsLeft-(2*$script:BAR_PAD)
    $need=S 68
    if($room -gt 0){
        $g=$bar.CreateGraphics()
        $fmt=New-Object System.Drawing.StringFormat $script:SF
        $lineH=$g.MeasureString("Ag",$script:capFont,10000,$script:SF).Height
        $fit=0; $nl=0
        [void]$g.MeasureString($t,$script:capFont,(New-Object System.Drawing.SizeF $room,10000),$fmt,[ref]$fit,[ref]$nl)
        $fmt.Dispose(); $g.Dispose()
        $nl=[math]::Max(1,[math]::Min($script:BAR_MAX_LINES,$nl))
        $need=[math]::Max((S 68),([int][math]::Ceiling($nl*$lineH)+(S 24)))
    }
    if($bar.Height -ne $need){
        $bar.Top=$form.ClientSize.Height-$need
        $bar.Height=$need
        foreach($c in $bar.Controls){ $c.Top=[int](($need-$c.Height)/2) }
        if($null -ne $page){ $page.Height=$bar.Top-$page.Top-(S 4) }
    }
    $bar.Invalidate()
}

function New-BarButton([string]$label,[bool]$accent){
    $disp = Get-ZhButton $label
    $b=New-Object System.Windows.Forms.Panel
    $w=[int]([System.Windows.Forms.TextRenderer]::MeasureText($disp,$script:btnFont).Width+(S 34))
    $b.Location=New-Object System.Drawing.Point 0,(S 18)   # x is placed by the caller once the width is known
    $b.Size=New-Object System.Drawing.Size $w,(S 32)
    $b.BackColor=$F.Bar; $b.Tag=@{Id=$label;L=$disp;A=$accent;Hot=$false}
    Enable-DoubleBuffer $b
    $b.Add_Paint({
        param($s,$e); $g=$e.Graphics
    $g.TextRenderingHint=[System.Drawing.Text.TextRenderingHint]::ClearTypeGridFit
        $g.SmoothingMode=[System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.Clear($script:F.Bar)
        $r=New-Object System.Drawing.RectangleF 0,0,($s.Width-1),($s.Height-1)
        if($s.Tag.A){
            $c=$script:F.Accent; if($s.Tag.Hot){$c=[System.Drawing.Color]::FromArgb(96,205,255)}
            Fill-Round $g $r (S 4) $c; $ink=[System.Drawing.Color]::FromArgb(27,27,27)
        } else {
            $c=$script:F.Row; if($s.Tag.Hot){$c=$script:F.RowHot}
            Fill-Round $g $r (S 4) $c; Stroke-Round $g $r (S 4) $script:F.RowEdge; $ink=$script:F.Text
        }
        $tb=New-Object System.Drawing.SolidBrush $ink
        $sz=$g.MeasureString($s.Tag.L,$script:btnFont,1000,$script:SF)
        $g.DrawString($s.Tag.L,$script:btnFont,$tb,(($s.Width-$sz.Width)/2),(($s.Height-$sz.Height)/2),$script:SF)
        $tb.Dispose()
        # accent pen on the accent fill is invisible: the ring takes the ink
        if($s.Focused){ Draw-FocusRing $g $s.Width $s.Height $(if($s.Tag.A){$ink}else{$script:F.Accent}) }
    })
    $b.Add_MouseEnter({$this.Tag.Hot=$true;$this.Invalidate()})
    $b.Add_MouseLeave({$this.Tag.Hot=$false;$this.Invalidate()})
    $b.Add_Click({
        switch($this.Tag.Id){
            "Apply Settings" { if(Invoke-ApplyPolicy){ $script:applied=Get-StateSnapshot; Refresh-View } }
            "Reset" {
                $ans=[System.Windows.Forms.MessageBox]::Show(
                    "确定清除 SlimBrave Neo 写入的所有策略吗？`n`n由系统组策略或其他工具配置的策略不会被误删。",
                    "确认还原默认",[System.Windows.Forms.MessageBoxButtons]::YesNo,
                    [System.Windows.Forms.MessageBoxIcon]::Warning)
                if($ans -eq "Yes"){ if(Invoke-ResetPolicy){ $script:applied=Get-StateSnapshot; Refresh-View } }
            }
            "Re-sync" { Sync-FromRegistry; $script:applied=Get-StateSnapshot; Refresh-View }
            "Export" {
                $dlg=New-Object System.Windows.Forms.SaveFileDialog
                $dlg.Filter="JSON 配置文件 (*.json)|*.json"
                $dlg.InitialDirectory=Get-InvokerDocs
                $dlg.FileName="SlimBraveNeoSettings.json"
                if($dlg.ShowDialog() -eq "OK"){
                    $feat=@{}
                    foreach($row in Get-AllRows){
                        $v=Get-RowPolicyValue $row
                        if($null -ne $v){ $feat[$row.key]=$v }
                    }
                    $out=@{Features=$feat}
                    $m=$script:dnsModes[$script:dnsState.Mode]
                    if($m -ne "unmanaged"){
                        $out.DnsMode=$m
                        # Only the modes that actually write it. off/automatic
                        # with a template is a combination Apply drops; the
                        # Linux CLI rejects only off with --doh-templates.
                        if($script:dnsState.Tmpl -and ($m -eq "custom" -or $m -eq "secure")){ $out.DnsTemplates=$script:dnsState.Tmpl }
                    }
                    # Set-Content failure is NON-terminating, so without this
                    # the success status ran even when nothing was written -
                    # a locked, read-only or full target reported "Exported".
                    # Only the write sits inside the try. A handler that runs
                    # while a try block is active anywhere up the chain turns
                    # its own errors into the .NET crash dialog instead of
                    # console text, and Set-Status repaints the bar.
                    $err=$null
                    try{
                        [System.IO.File]::WriteAllText($dlg.FileName,
                            ($out | ConvertTo-Json -Depth 5),
                            (New-Object System.Text.UTF8Encoding $false))
                    } catch { $err=$_.Exception.Message }
                    if($null -eq $err){ Set-Status ([string]::Format($script:zhData.ui.status.exported_fmt, $feat.Count)) }
                    else { Set-Status ([string]::Format($script:zhData.ui.status.export_failed_fmt, $err)) }
                }
            }
            "Import" {
                $dlg=New-Object System.Windows.Forms.OpenFileDialog
                $dlg.Filter="JSON 配置文件 (*.json)|*.json"
                $dlg.InitialDirectory=Get-InvokerDocs
                if($dlg.ShowDialog() -eq "OK"){
                    $ok=$false
                    # Import-PresetIntoState clears every row before it reads the
                    # file, so anything that throws part-way would leave the
                    # selections wiped behind 'Import failed'. The catch puts this
                    # copy back: 'Import failed' always means nothing changed.
                    $snap=@{}
                    foreach($id in @($script:state.Keys)){ $snap[$id]=@{On=$script:state[$id].On; Sel=$script:state[$id].Sel} }
                    $dnsSnap=@{Mode=$script:dnsState.Mode; Tmpl=$script:dnsState.Tmpl}
                    # What the top level carries besides the three fields, for the
                    # status (Read-ImportFields fills it; Case holds pairs), and
                    # why an import failed when that is more than 'not a SlimBrave
                    # config': a case-only duplicate ($dupWhy) or another reason
                    # the file is refused ($failWhy).
                    $top=@{Case=[System.Collections.Generic.List[object]]::new(); Other=[System.Collections.Generic.List[string]]::new(); Found=""}
                    $dupWhy=$null
                    $failWhy=$null
                    try{
                        # ReadAllText reads UTF-8 by default and honours a UTF-8,
                        # UTF-16 or UTF-32 BOM, so the BOM-less UTF-8 Export writes
                        # and older UTF-16 exports both read back unchanged.
                        $cfg=[System.IO.File]::ReadAllText($dlg.FileName) | ConvertFrom-Json
                        # Features, DnsMode and DnsTemplates count only in their
                        # exact letter case, as in the Python scripts.
                        $field=Read-ImportFields $cfg $top
                        # ConvertFrom-Json only throws on malformed JSON. Any other
                        # .json - a bookmarks dump, "[]", a bare string - parses fine,
                        # and Import-PresetIntoState clears every staged row BEFORE it
                        # looks for Features, so without this guard a wrong file wiped
                        # the selections and still reported "Imported". Features must
                        # be an object or a legacy array; a scalar is refused too. The
                        # full type name, never [pscustomobject], which matches almost
                        # anything. The throw lands in the catch below, which is the
                        # honest message.
                        if(-not ($cfg -is [System.Management.Automation.PSCustomObject]) -or
                           -not $field.ContainsKey('Features') -or
                           $null -eq $cfg.Features -or
                           -not (($cfg.Features -is [System.Management.Automation.PSCustomObject]) -or ($cfg.Features -is [array]))){ throw "no Features block" }
                        # A DnsTemplates the Python scripts refuse is refused here
                        # too, with their reason, before any row is touched
                        # (Read-ImportTemplate).
                        $template=Read-ImportTemplate $field['DnsTemplates']
                        if($null -ne $template.Why){ $failWhy=$template.Why; throw $failWhy }
                        Import-PresetIntoState @{features=$cfg.Features;dns=$field['DnsMode'];tmpl=$template.Text}
                        $ok=$true
                    } catch {
                        # Windows PowerShell keeps a JSON object as a PSObject, whose
                        # property names ignore letter case, so ConvertFrom-Json
                        # refuses a file naming "a" and "A" in one object, at any
                        # depth. The error id is the same in every language; the
                        # message, which names both keys, is in the user's.
                        if([string]$_.FullyQualifiedErrorId -like 'DuplicateKeysInJsonString,*'){ $dupWhy=[string]$_.Exception.Message }
                        # Nor can a PSObject have a property named "", at any depth:
                        # 5.1's ConvertFrom-Json looks each key up in Properties[...]
                        # (PopulateFromDictionary in the non-CoreCLR JsonObject.cs),
                        # whose indexer throws PSArgumentException for its parameter
                        # 'name', error id Argument. On that path only an empty name
                        # throws it (the reserved names fail as ReservedMemberName or
                        # as a duplicate); PowerShell 7 says EmptyKeyInJsonString.
                        if(([string]$_.FullyQualifiedErrorId -like 'Argument,*.ConvertFromJsonCommand') -and
                           ($_.Exception -is [System.Management.Automation.PSArgumentException]) -and
                           [string]::Equals([string]$_.Exception.ParamName, 'name', [System.StringComparison]::Ordinal)){ $failWhy="文件中包含空键名" }
                        foreach($id in @($snap.Keys)){ $script:state[$id].On=$snap[$id].On; $script:state[$id].Sel=$snap[$id].Sel }
                        $script:dnsState.Mode=$dnsSnap.Mode; $script:dnsState.Tmpl=$dnsSnap.Tmpl
                        $ok=$false
                    }
                    # The rebuild and the status run OUTSIDE the try: a handler
                    # that fires while a try block is active anywhere up the
                    # chain turns its own errors into the .NET crash dialog.
                    if($ok){
                        Refresh-View
                        # The file's name is escaped as the Python scripts escape it.
                        $lead=[string]::Format($script:zhData.ui.status.imported_from_fmt, (Format-ImportFileName ([System.IO.Path]::GetFileName($dlg.FileName))))
                        $tail=''
                        # Everything the file carries that nothing took, in the
                        # Python scripts' reasons and fixed order, each clause in
                        # file order (Get-ImportClause), its kind saying how its
                        # list is shown (Format-ImportEntry). Features items come
                        # first, then the DnsMode note, then the other top-level
                        # fields: a name in the wrong case inside Features comes
                        # before one at the top level, and an unknown DnsMode
                        # after the Features values.
                        $tail+=Get-ImportClause '已跳过' '键名大小写不匹配' (@($script:importMiscased)+@($top.Case)) 'Case'
                        $tail+=Get-ImportClause '已跳过' '值不被该策略支持' $script:importNotes 'Item'
                        $tail+=Get-ImportClause '已跳过' '无对应选项匹配该值' $script:importUnwritten 'Item'
                        $tail+=Get-ImportClause '已跳过' '新版已移除该策略' $script:importRetired 'Name'
                        $tail+=Get-ImportClause '已跳过' '本工具暂未收录该策略' $script:importUnknown 'Unknown'
                        $tail+=Get-ImportClause '已忽略' '不是本工具的配置字段' $top.Other 'Name'
                        # Unique: two rows can share a key and name it twice.
                        # Sorted and not capped, as before: a group drops a key
                        # only where its rows carry two keys (spellcheck and
                        # shields today).
                        if($script:importConflicts.Count -gt 0){
                            $tail+=" "+([string]::Format($script:zhData.ui.import_notes.reason_conflict, (($script:importConflicts | Sort-Object -Unique) -join ", ")))
                        }
                        # A full stop ends the lead when a clause follows, so the bar reads as
                        # sentences; the Python scripts join their clauses with '; ' instead.
                        if($tail){ $msg=$lead+'.'+$tail } else { $msg=$lead }
                        Set-Status $msg
                    } else {
                        # A case-only duplicate is said as such, with the error's
                        # own text made safe; so is an empty key and a DnsTemplates
                        # refused; a Features in the wrong case is named.
                        $why="不是有效的 SlimBrave 配置文件"
                        if($null -ne $dupWhy){
                            $why="文件中存在仅大小写不同的重复键名"
                            if($dupWhy){ $why+=": "+(Format-ImportText $dupWhy 300) }
                        } elseif($failWhy){
                            $why=$failWhy
                        } elseif($top.Found){ $why+=" (found "+(Format-ImportName $top.Found)+"; names are case-sensitive)" }
                        Set-Status ([string]::Format($script:zhData.ui.status.import_failed_fmt, $why))
                    }
                }
            }
        }
    })
    Add-KeyActivation $b { param($s) Invoke-ClickOn $s }
    Enable-Focusable $b
    $b.AccessibleName=$disp; $b.AccessibleRole=[System.Windows.Forms.AccessibleRole]::PushButton
    $b.Cursor=[System.Windows.Forms.Cursors]::Hand
    $bar.Controls.Add($b); return $b
}
# Packed from the bar's right edge leftward. Button widths come from the
# rendered label, so the row's width follows the text - laid out left-to-right
# from a fixed x it ran off the form above 100% (issue #20). Anchored right it
# grows into the free middle instead, and the status text takes what is left.
$specs=@(@("Export",$false),@("Import",$false),@("Re-sync",$false),@("Reset",$false),@("Apply Settings",$true))
$bx=$bar.Width-$script:BAR_PAD
for($i=$specs.Count-1;$i -ge 0;$i--){
    $btn=New-BarButton $specs[$i][0] $specs[$i][1]
    $btn.TabIndex=$i   # Tab walks the bar in visual order, Export first
    $bx-=$btn.Width; $btn.Left=$bx; $bx-=$script:BAR_GAP
}
$script:barButtonsLeft=$bx+$script:BAR_GAP

# --------------------------------------------------------------- rows
$script:rowPanels=@()
$script:COLLAPSED=S 64
$script:EXP_X=S 690        # chevron column on toggle rows
$script:EXP_X_CHOICE=S 596 # chevron column on dropdown rows
$script:DD_X=S 640         # dropdown control left edge
$script:DD_W=S 180         # dropdown control width
$script:TG_X=S 768         # toggle pill left edge
$script:TG_Y=S 22          # toggle pill top
$script:TG_W=S 44
$script:TG_H=S 20
$script:TG_PAD=S 10        # generous hit padding around the pill

function Get-CapWidth($isChoice){
    # room a caption has before it reaches that row type's chevron column.
    # Choice rows lose ~100px to the dropdown, so a fixed character count
    # cannot serve both - it either wastes space on toggles or overruns
    # into the dropdown on permissions rows.
    if($isChoice){ return ($script:EXP_X_CHOICE-(S 34)) }
    return ($script:EXP_X-(S 34))
}

function Fit-Text([System.Drawing.Graphics]$g,[string]$text,[System.Drawing.Font]$font,[int]$w){
    if($g.MeasureString($text,$font,10000,$script:SF).Width -le $w){ return $text }
    $lo=0; $hi=$text.Length
    while($lo -lt $hi){
        $mid=[int](($lo+$hi+1)/2)
        $try=$text.Substring(0,$mid)+"..."
        if($g.MeasureString($try,$font,10000,$script:SF).Width -le $w){ $lo=$mid } else { $hi=$mid-1 }
    }
    return $text.Substring(0,$lo)+"..."
}

function Zone-Of($panel,[int]$x,[int]$y){
    $st=$panel.Tag
    $ecol=$script:EXP_X; if($st.IsChoice){ $ecol=$script:EXP_X_CHOICE }
    # Whether a row has a chevron is fixed once the GUI is built - the text,
    # the font and the cap width never change - but this measured it on every
    # MouseMove, taking an HDC each time. Cache it on the panel's own Tag.
    if($null -eq $st.HasExp){
        $g2=$panel.CreateGraphics()
        $st.HasExp = [bool]($st.Row.full -and ($st.Row.full -ne $st.Row.short -or
            $g2.MeasureString($st.Row.short,$script:capFont,10000,$script:SF).Width -gt (Get-CapWidth $st.IsChoice)))
        $g2.Dispose()
    }
    $hasExp = $st.HasExp
    if($hasExp -and $x -ge $ecol -and $x -le ($ecol+(S 26)) -and $y -ge (S 14) -and $y -le (S 50)){ return "exp" }
    if($st.IsChoice){
        # bounded exactly like the toggle: clicking a label or empty space
        # must do nothing on BOTH row types. Only the control is live.
        $dl=$script:DD_X-$script:TG_PAD; $dr2=$script:DD_X+$script:DD_W+$script:TG_PAD
        if($x -ge $dl -and $x -le $dr2 -and $y -ge ((S 17)-$script:TG_PAD) -and $y -le ((S 47)+$script:TG_PAD)){ return "ctl" }
        return ""
    }
    $l=$script:TG_X-$script:TG_PAD; $r=$script:TG_X+$script:TG_W+$script:TG_PAD
    $tp=$script:TG_Y-$script:TG_PAD;  $b=$script:TG_Y+$script:TG_H+$script:TG_PAD
    if($x -ge $l -and $x -le $r -and $y -ge $tp -and $y -le $b){ return "ctl" }
    return ""
}

function New-FluentRow($row,[int]$y){
    $p=New-Object System.Windows.Forms.Panel
    $p.Location=New-Object System.Drawing.Point (S 2),$y
    $p.Size=New-Object System.Drawing.Size (S 840),$script:COLLAPSED
    $p.BackColor=$F.Bg
    $isChoice=($null -ne $row.PSObject.Properties['choices'])
    $p.Tag=@{Row=$row;Hot=$false;IsChoice=$isChoice;Open=$false;Zone=''}
    $p.AccessibleName=$row.name; $p.AccessibleDescription=$row.full
    $p.AccessibleRole=$(if($isChoice){[System.Windows.Forms.AccessibleRole]::ComboBox}else{[System.Windows.Forms.AccessibleRole]::CheckButton})
    Enable-DoubleBuffer $p
    $p.Add_Paint({
        param($s,$e); $g=$e.Graphics
        $g.SmoothingMode=[System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.TextRenderingHint=[System.Drawing.Text.TextRenderingHint]::ClearTypeGridFit
        $st=$s.Tag; $g.Clear($script:F.Bg)
        $r=New-Object System.Drawing.RectangleF 0,0,($s.Width-1),($s.Height-2)
        $c=$script:F.Row; if($st.Hot){$c=$script:F.RowHot}
        Fill-Round $g $r (S 6) $c; Stroke-Round $g $r (S 6) $script:F.RowEdge
        $hi=New-Object System.Drawing.Pen $script:F.RowTopHi
        $g.DrawLine($hi,(S 7),1,($s.Width-(S 8)),1); $hi.Dispose()
        $tb=New-Object System.Drawing.SolidBrush $script:F.Text
        $g.DrawString($st.Row.name,$script:rowFont,$tb,(S 18),(S 11),$script:SF); $tb.Dispose()
        $cb=New-Object System.Drawing.SolidBrush $script:F.TextSub
        if($st.Open){
            $wcol=$script:EXP_X; if($st.IsChoice){ $wcol=$script:EXP_X_CHOICE }
            $rect=New-Object System.Drawing.RectangleF (S 18),(S 33),($wcol-(S 30)),($s.Height-(S 42))
            $g.DrawString($st.Row.full,$script:capFont,$cb,$rect,$script:SFw)
        } else {
            $avail=Get-CapWidth $st.IsChoice
            $short=Fit-Text $g $st.Row.short $script:capFont $avail
            $g.DrawString($short,$script:capFont,$cb,(S 18),(S 34),$script:SF)
        }
        $cb.Dispose()
        # expander chevron, only when there is more to show
        $avail2=Get-CapWidth $st.IsChoice
        $truncated=($g.MeasureString($st.Row.short,$script:capFont,10000,$script:SF).Width -gt $avail2)
        if($st.Row.full -and ($st.Row.full -ne $st.Row.short -or $truncated)){
            $ecol=$script:EXP_X; if($st.IsChoice){ $ecol=$script:EXP_X_CHOICE }
            $ex=New-Object System.Drawing.RectangleF $ecol,(S 18),(S 26),(S 26)
            if($st.Zone -eq "exp"){ Fill-Round $g $ex (S 4) $script:F.RowTopHi }
            $cp=New-Object System.Drawing.Pen $script:F.TextSub,([float](1.7*$script:DPI))
            $cx=($ecol+(S 6)); $cy=S 29; $d2=S 2; $d4=S 4; $d7=S 7; $d14=S 14
            if($st.Open){
                $g.DrawLines($cp,[System.Drawing.PointF[]]@(
                    [System.Drawing.PointF]::new($cx,($cy+$d4)),
                    [System.Drawing.PointF]::new(($cx+$d7),($cy-$d2)),
                    [System.Drawing.PointF]::new(($cx+$d14),($cy+$d4))))
            } else {
                $g.DrawLines($cp,[System.Drawing.PointF[]]@(
                    [System.Drawing.PointF]::new($cx,($cy-$d2)),
                    [System.Drawing.PointF]::new(($cx+$d7),($cy+$d4)),
                    [System.Drawing.PointF]::new(($cx+$d14),($cy-$d2))))
            }
            $cp.Dispose()
        }
        if($st.IsChoice){
            # owner-drawn dropdown: a stock ComboBox paints a light arrow
            # button that no dark theme can reach, so draw the whole control
            # and open a themed menu on click.
            $dr=New-Object System.Drawing.RectangleF $script:DD_X,(S 17),$script:DD_W,(S 30)
            $managed=($script:state[$st.Row.Id].Sel -gt 0)
            $bg=$script:F.RowHot; if($managed){ $bg=$script:F.AccentDim }
            if($st.Zone -eq "ctl"){ $bg=$script:F.RowTopHi; if($managed){ $bg=[System.Drawing.Color]::FromArgb(70,76,194,255) } }
            Fill-Round $g $dr (S 4) $bg
            $edge=$script:F.RowEdge; if($managed){ $edge=$script:F.Accent }
            Stroke-Round $g $dr (S 4) $edge
            $ink=$script:F.Text; if($managed){ $ink=$script:F.Accent }
            $vb=New-Object System.Drawing.SolidBrush $ink
            $g.DrawString($st.Row.choices[$script:state[$st.Row.Id].Sel][0],$script:rowFont,$vb,($dr.X+(S 12)),($dr.Y+(S 6)),$script:SF)
            $vb.Dispose()
            $ch=New-Object System.Drawing.Pen $ink,([float](1.6*$script:DPI))
            $cx2=$dr.Right-(S 24); $cy2=$dr.Y+(S 13)
            $g.DrawLines($ch,[System.Drawing.PointF[]]@(
                [System.Drawing.PointF]::new($cx2,$cy2),
                [System.Drawing.PointF]::new(($cx2+(S 5)),($cy2+(S 5))),
                [System.Drawing.PointF]::new(($cx2+(S 10)),$cy2)))
            $ch.Dispose()
        } else {
            $word="关闭"; if($script:state[$st.Row.Id].On){$word="已开"}
            $wb=New-Object System.Drawing.SolidBrush $script:F.TextSub
            $g.DrawString($word,$script:rowFont,$wb,(S 726),(S 21),$script:SF); $wb.Dispose()
            $tx=$script:TG_X;$ty=$script:TG_Y
            if($st.Zone -eq "ctl"){
                $halo=New-Object System.Drawing.RectangleF ($tx-(S 6)),($ty-(S 6)),($script:TG_W+(S 12)),($script:TG_H+(S 12))
                Fill-Round $g $halo (S 15) $script:F.RowTopHi
            }
            $track=New-Object System.Drawing.RectangleF $tx,$ty,$script:TG_W,$script:TG_H
            if($script:state[$st.Row.Id].On){
                Fill-Round $g $track (S 10) $script:F.Accent
                $th=New-Object System.Drawing.SolidBrush $script:F.ThumbOn
                $g.FillEllipse($th,($tx+(S 26)),($ty+(S 3)),(S 14),(S 14)); $th.Dispose()
            } else {
                Stroke-Round $g $track (S 10) $script:F.OutlineOff
                $th=New-Object System.Drawing.SolidBrush $script:F.ThumbOff
                $g.FillEllipse($th,($tx+(S 4)),($ty+(S 3)),(S 14),(S 14)); $th.Dispose()
            }
        }
        if($s.Focused){ Draw-FocusRing $g $s.Width $s.Height }
    })
    $p.Add_MouseDown({
        param($s,$ev)
        $st=$s.Tag
        $ecol=$script:EXP_X; if($st.IsChoice){ $ecol=$script:EXP_X_CHOICE }
        # One hit-test for click, hover and highlight. The bare rectangle that
        # used to sit here ignored whether the row HAS a chevron, so a click in
        # empty row space flipped the expander on rows with no expander - and
        # from 125% scaling visibly grew them. Zone-Of is what MouseMove uses.
        $zone=Zone-Of $s $ev.X $ev.Y
        if($zone -eq "exp"){
            $st.Open=-not $st.Open
            if($st.Open){
                $g=$s.CreateGraphics()
                $wc=$script:EXP_X; if($st.IsChoice){ $wc=$script:EXP_X_CHOICE }
                $sz=$g.MeasureString($st.Row.full,$script:capFont,($wc-(S 30)),$script:SFw)
                $g.Dispose()
                $s.Height=[Math]::Max($script:COLLAPSED,[int]($sz.Height+(S 46)))
            } else { $s.Height=$script:COLLAPSED }
            Reflow-Page
            $s.Invalidate(); return
        }
        if($st.IsChoice){
            if($zone -eq "ctl"){
                # Only one dropdown can be open at a time, so one slot covers
                # both call sites. NOT Add_Closed: the strip closes BEFORE the
                # item's Click handler runs, so disposing there tears it down
                # under the handler that is still reading $this.Tag.
                if($script:ddMenu -and -not $script:ddMenu.IsDisposed){ $script:ddMenu.Dispose() }
                $menu=New-Object System.Windows.Forms.ContextMenuStrip
                $menu.BackColor=$script:F.RowHot
                $menu.ForeColor=$script:F.Text
                $menu.Font=$script:rowFont
                $menu.ShowImageMargin=$false
                $menu.Renderer=New-Object System.Windows.Forms.ToolStripProfessionalRenderer(
                    (New-Object DarkMenuColors))
                $i=0
                foreach($c in $st.Row.choices){
                    $mi=$menu.Items.Add($c[0])
                    $mi.Tag=@{Row=$s;Idx=$i}
                    if($i -eq $script:state[$st.Row.Id].Sel){ $mi.ForeColor=$script:F.Accent }
                    $mi.Add_Click({
                        $d=$this.Tag
                        $script:state[$d.Row.Tag.Row.Id].Sel=$d.Idx
                        $d.Row.Invalidate()
                    })
                    $i++
                }
                $menu.Show($s,(New-Object System.Drawing.Point $script:DD_X,(S 47)))
                # a keyboard user lands on the current value; hover moves it as before
                $menu.Items[$script:state[$st.Row.Id].Sel].Select()
                $script:ddMenu=$menu
            }
            return
        }
        else {
            # toggles fire ONLY inside the pill (plus padding). Clicking a
            # label should never silently flip a machine-wide policy.
            if($zone -ne "ctl"){ return }
            $script:state[$st.Row.Id].On = -not $script:state[$st.Row.Id].On
            if($script:state[$st.Row.Id].On -and $st.Row.group){
                # exclusivity applies to the MODEL, so it holds for group
                # members that are not currently rendered on this page
                foreach($other in Get-AllRows){
                    if($other.Id -ne $st.Row.Id -and $other.group -eq $st.Row.group){
                        $script:state[$other.Id].On=$false
                    }
                }
                foreach($o in $script:rowPanels){ $o.Invalidate() }
            }
        }
        $s.Invalidate()
    })
    $p.Add_MouseEnter({$this.Tag.Hot=$true;$this.Invalidate()})
    $p.Add_MouseLeave({
        $this.Tag.Hot=$false; $this.Tag.Zone=""
        $this.Cursor=[System.Windows.Forms.Cursors]::Default
        $this.Invalidate()
    })
    Add-KeyActivation $p { param($s)
        $st=$s.Tag
        # the centre of the live control, so this is the mouse's own path
        if($st.IsChoice){ Invoke-MouseAt $s ($script:DD_X+[int]($script:DD_W/2)) (S 32) }
        else            { Invoke-MouseAt $s ($script:TG_X+[int]($script:TG_W/2)) ($script:TG_Y+[int]($script:TG_H/2)) }
    }
    $p.Add_KeyDown({
        param($s,$ev)
        $st=$s.Tag
        # Right opens the description, Left closes it - the tree-view idiom.
        # Zone-Of says "" for a row with no chevron, so those ignore both.
        if($ev.KeyCode -eq [System.Windows.Forms.Keys]::Right -or
           $ev.KeyCode -eq [System.Windows.Forms.Keys]::Left){
            $want=($ev.KeyCode -eq [System.Windows.Forms.Keys]::Right)
            $ecol=$script:EXP_X; if($st.IsChoice){ $ecol=$script:EXP_X_CHOICE }
            $cx=$ecol+(S 13); $cy=S 32
            if(($st.Open -ne $want) -and ((Zone-Of $s $cx $cy) -eq "exp")){
                Invoke-MouseAt $s $cx $cy
                # keyboard only: a description opened below the fold is
                # otherwise unreachable, the mouse is already where it clicked
                if($st.Open){ $page.ScrollControlIntoView($s) }
            }
            $ev.Handled=$true; $ev.SuppressKeyPress=$true; return
        }
        # Home, End, PageUp and PageDown walk the list the way a ListView does.
        $k=$ev.KeyCode
        if($k -eq [System.Windows.Forms.Keys]::Home){ [void]$form.SelectNextControl($page,$true,$true,$true,$false); $ev.Handled=$true }
        elseif($k -eq [System.Windows.Forms.Keys]::End){ [void]$form.SelectNextControl($bar,$false,$true,$true,$true); $ev.Handled=$true }
        elseif($k -eq [System.Windows.Forms.Keys]::PageDown -or $k -eq [System.Windows.Forms.Keys]::PageUp){
            $fwd=($k -eq [System.Windows.Forms.Keys]::PageDown)
            $n=[math]::Max(1,[int]($page.ClientSize.Height/($script:COLLAPSED+(S 4))))
            for($i=0;$i -lt $n;$i++){ if(-not $page.SelectNextControl($form.ActiveControl,$fwd,$true,$false,$false)){ break } }
            $ev.Handled=$true
        }
    })
    Enable-Focusable $p -Arrows
    $p.Add_MouseMove({
        param($s,$ev)
        $z=Zone-Of $s $ev.X $ev.Y
        if($z -ne $s.Tag.Zone){
            $s.Tag.Zone=$z
            if($z -eq ""){ $s.Cursor=[System.Windows.Forms.Cursors]::Default }
            else { $s.Cursor=[System.Windows.Forms.Cursors]::Hand }
            $s.Invalidate()
        }
    })

    return $p
}

function Reflow-Page {
    # AutoScroll makes child Location live in SCROLLED coordinates: a child at
    # absolute y sits at y + AutoScrollPosition.Y, and that offset is negative
    # when scrolled down. Lay every row out at its absolute y PLUS the current
    # offset and leave the scroll alone. This used to park the scroll at zero
    # and restore it afterwards - correct in the end, but each
    # AutoScrollPosition write scrolls synchronously by blitting the old
    # pixels, so the user saw the page jump and an after-image of the rows
    # until the repaint caught up.
    $off=$page.AutoScrollPosition.Y
    $page.SuspendLayout()
    # Same strides as Select-Page and Show-SearchResults lay the page out
    # with: header S 38 + S 4, row S 64 + S 4, and on All Options an S 10 gap
    # before each category after the first. This used to add S 6 under every
    # header instead, so the first expand or collapse shifted every row on a
    # page with section headers.
    $inSearch=($script:searchBox -and -not [string]::IsNullOrWhiteSpace($script:searchBox.Text))
    $y=S 4; $first=$true
    foreach($p in $script:rowPanels){
        if(($null -ne $p.Tag.T) -and -not $first -and -not $inSearch){ $y+=S 10 }
        $p.Location=New-Object System.Drawing.Point (S 2),($y+$off)
        $y+=$p.Height+(S 4)
        $first=$false
    }
    $page.ResumeLayout()
    # Moving children invalidates only their new bounds; the region they
    # vacated keeps its old pixels. One repaint of the whole page, children
    # included, and Update() so it happens now rather than after the click.
    $page.Invalidate($true)
    $page.Update()
}

function New-SectionHeader([string]$text,[int]$y,[int]$count){
    $h=New-Object System.Windows.Forms.Panel
    $h.Location=New-Object System.Drawing.Point (S 2),$y
    $h.Size=New-Object System.Drawing.Size (S 840),(S 38)
    $h.BackColor=$F.Bg; $h.Tag=@{T=$text;N=$count}
    Enable-DoubleBuffer $h
    $h.Add_Paint({
        param($s,$e); $g=$e.Graphics
    $g.TextRenderingHint=[System.Drawing.Text.TextRenderingHint]::ClearTypeGridFit
        $g.SmoothingMode=[System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.Clear($script:F.Bg)
        $tb=New-Object System.Drawing.SolidBrush $script:F.Text
        $g.DrawString($s.Tag.T,$script:pTitle,$tb,(S 4),(S 12),$script:SF); $tb.Dispose()
        $w=[int]($g.MeasureString($s.Tag.T,$script:pTitle,1000,$script:SF).Width)
        $cb=New-Object System.Drawing.SolidBrush $script:F.TextSub
        if($s.Tag.N -gt 0){ $g.DrawString("$($s.Tag.N)",$script:capFont,$cb,($w+(S 12)),(S 16),$script:SF) }
        $cb.Dispose()
        $p=New-Object System.Drawing.Pen $script:F.RowEdge
        $g.DrawLine($p,($w+(S 34)),(S 24),(S 835),(S 24)); $p.Dispose()
    })
    return $h
}

# --------------------------------------------------------------- preset cards
function New-PresetCard($preset,[int]$y){
    $p=New-Object System.Windows.Forms.Panel
    $p.Location=New-Object System.Drawing.Point (S 2),$y
    $p.Size=New-Object System.Drawing.Size (S 840),(S 78)
    $p.BackColor=$F.Bg; $p.Tag=@{P=$preset;Hot=$false}
    Enable-DoubleBuffer $p
    $p.Add_Paint({
        param($s,$e); $g=$e.Graphics
    $g.TextRenderingHint=[System.Drawing.Text.TextRenderingHint]::ClearTypeGridFit
        $g.SmoothingMode=[System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $st=$s.Tag; $g.Clear($script:F.Bg)
        $r=New-Object System.Drawing.RectangleF 0,0,($s.Width-1),($s.Height-2)
        $c=$script:F.Row; if($st.Hot){$c=$script:F.RowHot}
        Fill-Round $g $r (S 6) $c; Stroke-Round $g $r (S 6) $script:F.RowEdge
        $hi=New-Object System.Drawing.Pen $script:F.RowTopHi
        $g.DrawLine($hi,(S 7),1,($s.Width-(S 8)),1); $hi.Dispose()
        $tb=New-Object System.Drawing.SolidBrush $script:F.Text
        $g.DrawString($st.P.name,$script:pTitle,$tb,(S 18),(S 14),$script:SF); $tb.Dispose()
        $cb=New-Object System.Drawing.SolidBrush $script:F.TextSub
        $g.DrawString($st.P.blurb,$script:capFont,$cb,(S 18),(S 40),$script:SF)
        $g.DrawString("$($st.P.count) 项策略",$script:capFont,$cb,(S 18),(S 56),$script:SF); $cb.Dispose()
        $bw=$script:PC_BW
        $br=New-Object System.Drawing.RectangleF $script:PC_BX,$script:PC_BY,$bw,$script:PC_BH
        $bg=$script:F.RowHot; if($st.Hot){$bg=$script:F.Accent}
        Fill-Round $g $br (S 4) $bg
        if(-not $st.Hot){ Stroke-Round $g $br (S 4) $script:F.RowEdge }
        $ink=$script:F.Text; if($st.Hot){$ink=[System.Drawing.Color]::FromArgb(27,27,27)}
        $lb=New-Object System.Drawing.SolidBrush $ink
        $sz=$g.MeasureString("载入",$script:btnFont,1000,$script:SF)
        $g.DrawString("载入",$script:btnFont,$lb,($br.X+($bw-$sz.Width)/2),($br.Y+(S 7)),$script:SF); $lb.Dispose()
        if($s.Focused){ Draw-FocusRing $g $s.Width $s.Height }
    })
    # Same zone discipline as the setting rows: loading a preset DISCARDS every
    # staged selection, so a stray click on the blurb the user is reading must
    # not do it. Only the drawn Load button responds, and only it lights up.
    $p.Add_MouseMove({
        param($s,$ev)
        $over=(Test-InPresetButton $ev.X $ev.Y)
        if($s.Tag.Hot -ne $over){ $s.Tag.Hot=$over; $s.Invalidate() }
        if($over){ $s.Cursor=[System.Windows.Forms.Cursors]::Hand }
        else     { $s.Cursor=[System.Windows.Forms.Cursors]::Default }
    })
    $p.Add_MouseLeave({$this.Tag.Hot=$false;$this.Invalidate()})
    Add-KeyActivation $p { param($s)
        Invoke-MouseAt $s ($script:PC_BX+[int]($script:PC_BW/2)) ($script:PC_BY+[int]($script:PC_BH/2))
    }
    Enable-Focusable $p
    $p.AccessibleName="Load $($preset.name) preset"; $p.AccessibleDescription=$preset.blurb
    $p.AccessibleRole=[System.Windows.Forms.AccessibleRole]::PushButton
    $p.Add_MouseDown({
        param($s,$ev)
        if(-not (Test-InPresetButton $ev.X $ev.Y)){ return }
        Import-PresetIntoState $s.Tag.P
        Refresh-View
        Set-Status ([string]::Format($script:zhData.ui.preset_loaded_status, $s.Tag.P.name, $s.Tag.P.count))
    })
    return $p
}

# Shared by New-PresetCard's Paint and its hit-testing. Kept as constants for
# the same reason the row control columns are: when the drawn rect and the
# clickable rect were computed separately, they drifted apart.
$script:PC_BX = S 705
$script:PC_BY = S 24
$script:PC_BW = S 110
$script:PC_BH = S 32
function Test-InPresetButton($x, $y) {
    return ($x -ge $script:PC_BX -and $x -le ($script:PC_BX + $script:PC_BW) -and
            $y -ge $script:PC_BY -and $y -le ($script:PC_BY + $script:PC_BH))
}

# --------------------------------------------------------------- DNS page
# Script scope on purpose: the Leave handler fires long after Build-DnsPage
# has returned, and a nested function is out of scope by then - every blur of
# the template box threw CommandNotFoundException.
$script:tmplHint = "https://dns.example/dns-query"
function Sync-TmplHint($box){
    if($box.Focused){ return }
    if([string]::IsNullOrEmpty($box.Tag)){
        $box.ForeColor=[System.Drawing.Color]::FromArgb(96,96,96)
        $box.Text=$script:tmplHint
    }
}

function Test-DnsControlHit([int]$x,[int]$y){
    # the DNS card's one live zone, the mode dropdown, with the toggle padding
    $dl=$script:DD_X-$script:TG_PAD; $dr2=$script:DD_X+$script:DD_W+$script:TG_PAD
    return ($x -ge $dl -and $x -le $dr2 -and $y -ge (S 6) -and $y -le (S 56))
}

function Build-DnsPage {
    $card=New-Object System.Windows.Forms.Panel
    $card.Location=New-Object System.Drawing.Point (S 2),(S 4)
    $card.Size=New-Object System.Drawing.Size (S 840),(S 150)
    $card.BackColor=$F.Bg
    $card.Tag=@{Zone=""}
    Enable-DoubleBuffer $card
    $card.Add_Paint({
        param($s,$e); $g=$e.Graphics
        $g.SmoothingMode=[System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.TextRenderingHint=[System.Drawing.Text.TextRenderingHint]::ClearTypeGridFit
        $st=$s.Tag
        $g.Clear($script:F.Bg)
        $r=New-Object System.Drawing.RectangleF 0,0,($s.Width-1),($s.Height-2)
        Fill-Round $g $r (S 6) $script:F.Row; Stroke-Round $g $r (S 6) $script:F.RowEdge
        $hi=New-Object System.Drawing.Pen $script:F.RowTopHi
        $g.DrawLine($hi,(S 7),1,($s.Width-(S 8)),1); $hi.Dispose()
        $tb=New-Object System.Drawing.SolidBrush $script:F.Text
        $g.DrawString("加密 DNS (DoH) 模式",$script:rowFont,$tb,(S 18),(S 18),$script:SF)
        $g.DrawString("自定义 DoH 解析地址",$script:rowFont,$tb,(S 18),(S 92),$script:SF); $tb.Dispose()
        $cb=New-Object System.Drawing.SolidBrush $script:F.TextSub
        $g.DrawString("选`“默认（不管）`”则不干预，完全沿用 Brave 浏览器自己的 DNS 设置",$script:capFont,$cb,(S 18),(S 40),$script:SF)
        $needs=($script:dnsModes[$script:dnsState.Mode] -eq "custom" -or $script:dnsModes[$script:dnsState.Mode] -eq "secure")
        $note="仅在`“安全加密`”和`“自定义`”模式下需要填写"
        if($needs){ $note="必填：不填有效地址时，安全加密模式会导致所有网页都无法解析" }
        $g.DrawString($note,$script:capFont,$cb,(S 18),(S 114),$script:SF); $cb.Dispose()

        # mode dropdown, same column and bounds rule as every other row
        $dr=New-Object System.Drawing.RectangleF $script:DD_X,(S 16),$script:DD_W,(S 30)
        $managed=($script:dnsState.Mode -gt 0)
        $bg=$script:F.RowHot; if($managed){ $bg=$script:F.AccentDim }
        if($st.Zone -eq "ctl"){ $bg=$script:F.RowTopHi; if($managed){ $bg=[System.Drawing.Color]::FromArgb(70,76,194,255) } }
        Fill-Round $g $dr (S 4) $bg
        $edge=$script:F.RowEdge; if($managed){ $edge=$script:F.Accent }
        Stroke-Round $g $dr (S 4) $edge
        $ink=$script:F.Text; if($managed){ $ink=$script:F.Accent }
        $vb=New-Object System.Drawing.SolidBrush $ink
        $g.DrawString((Get-ZhDnsMode $script:dnsModes[$script:dnsState.Mode]),$script:rowFont,$vb,($dr.X+(S 12)),($dr.Y+(S 6)),$script:SF); $vb.Dispose()
        $ch=New-Object System.Drawing.Pen $ink,([float](1.6*$script:DPI))
        $cx=$dr.Right-(S 24); $cy=$dr.Y+(S 13)
        $g.DrawLines($ch,[System.Drawing.PointF[]]@(
            [System.Drawing.PointF]::new($cx,$cy),
            [System.Drawing.PointF]::new(($cx+(S 5)),($cy+(S 5))),
            [System.Drawing.PointF]::new(($cx+(S 10)),$cy)))
        $ch.Dispose()

        # the template field is a real TextBox child; just draw its frame
        $well=New-Object System.Drawing.RectangleF ($script:DD_X-1),(S 89),($script:DD_W+2),(S 28)
        $wedge=$script:F.RowEdge; if($needs){ $wedge=$script:F.Accent }
        Stroke-Round $g $well (S 4) $wedge
        if($s.Focused){ Draw-FocusRing $g $s.Width $s.Height }
    })
    $tmpl=New-Object System.Windows.Forms.TextBox
    $tmpl.BorderStyle=[System.Windows.Forms.BorderStyle]::None
    $tmpl.Font=$script:rowFont
    $tmpl.BackColor=[System.Drawing.Color]::FromArgb(38,38,38)
    $tmpl.ForeColor=$F.Text
    $tmpl.Location=New-Object System.Drawing.Point ($script:DD_X+(S 8)),(S 96)
    $tmpl.Size=New-Object System.Drawing.Size ($script:DD_W-(S 16)),(S 20)
    $tmpl.Text=""
    $card.Controls.Add($tmpl)
    $card.Tag.Tmpl=$tmpl
    $tmpl.AccessibleName="Custom template URL"

    # .NET Framework has no PlaceholderText, so fake one: grey hint while the
    # box is empty and unfocused, cleared the moment the user types.
    $tmpl.Tag=""
    $tmpl.Add_Enter({
        if([string]::IsNullOrEmpty($this.Tag)){ $this.Text="" }
        $this.ForeColor=$script:F.Text
    })
    Sync-TmplHint $tmpl

    $card.Add_MouseMove({
        param($s,$ev)
        $z=""
        if(Test-DnsControlHit $ev.X $ev.Y){ $z="ctl" }
        if($z -ne $s.Tag.Zone){
            $s.Tag.Zone=$z
            if($z -eq ""){ $s.Cursor=[System.Windows.Forms.Cursors]::Default }
            else { $s.Cursor=[System.Windows.Forms.Cursors]::Hand }
            $s.Invalidate()
        }
    })
    $card.Add_MouseLeave({
        $this.Tag.Zone=""; $this.Cursor=[System.Windows.Forms.Cursors]::Default; $this.Invalidate()
    })
    $card.Add_MouseDown({
        param($s,$ev)
        # bounded exactly like every other control: label clicks do nothing.
        # Hit-tested from the coordinates, not the hover zone, so the keyboard
        # path (Invoke-MouseAt at the control's centre) takes the same door.
        if(-not (Test-DnsControlHit $ev.X $ev.Y)){ return }
        if($script:ddMenu -and -not $script:ddMenu.IsDisposed){ $script:ddMenu.Dispose() }
        $menu=New-Object System.Windows.Forms.ContextMenuStrip
        $menu.BackColor=$script:F.RowHot
        $menu.ForeColor=$script:F.Text
        $menu.Font=$script:rowFont
        $menu.ShowImageMargin=$false
        $menu.Renderer=New-Object System.Windows.Forms.ToolStripProfessionalRenderer((New-Object DarkMenuColors))
        $i=0
        foreach($m in $script:dnsModes){
            $mi=$menu.Items.Add((Get-ZhDnsMode $m))
            $mi.Tag=@{Card=$s;Idx=$i}
            if($i -eq $script:dnsState.Mode){ $mi.ForeColor=$script:F.Accent }
            $mi.Add_Click({
                $d=$this.Tag
                $script:dnsState.Mode=$d.Idx
                $m=$script:dnsModes[$d.Idx]
                $box=$d.Card.Tag.Tmpl
                $box.Enabled=($m -eq "custom" -or $m -eq "secure")
                if(-not $box.Enabled){ $box.ForeColor=[System.Drawing.Color]::FromArgb(96,96,96) }
                elseif(-not [string]::IsNullOrEmpty($box.Tag)){ $box.ForeColor=$script:F.Text }
                Set-Status ([string]::Format($script:zhData.ui.dns.status_mode, (Get-ZhDnsMode $m)))
                $d.Card.Invalidate()
            })
            $i++
        }
        $menu.Show($s,(New-Object System.Drawing.Point $script:DD_X,(S 46)))
        $menu.Items[$script:dnsState.Mode].Select()
        $script:ddMenu=$menu
    })
    # The dropdown is the card itself: focusable, Space/Enter opens the menu
    # through the mouse's own MouseDown, and the template box, being its
    # child, follows it in Tab order.
    Add-KeyActivation $card { param($s) Invoke-MouseAt $s ($script:DD_X+[int]($script:DD_W/2)) (S 31) }
    Enable-Focusable $card
    $card.AccessibleName="DNS over HTTPS mode"; $card.AccessibleRole=[System.Windows.Forms.AccessibleRole]::ComboBox
    $m0=$script:dnsModes[$script:dnsState.Mode]
    $tmpl.Enabled=($m0 -eq "custom" -or $m0 -eq "secure")
    if($script:dnsState.Tmpl){ $tmpl.Tag=$script:dnsState.Tmpl; $tmpl.Text=$script:dnsState.Tmpl; $tmpl.ForeColor=$F.Text }
    # One TextChanged and one Leave. The prototype's hint-mirroring pair and
    # the engine's validating pair were both registered, so each event ran
    # twice in registration order - benign, but order-dependent.
    $tmpl.Add_TextChanged({ if($this.Focused){ $this.Tag=$this.Text; $script:dnsState.Tmpl=$this.Text } })
    $tmpl.Add_Leave({
        $this.Tag=$this.Text
        # normalise on the way out so the stored value is what Apply writes.
        # Guarded: this handler once raised "Test-DohTemplate is not recognized"
        # in a real session, and an exception out of Leave is the .NET crash
        # dialog. Apply validates the template again before writing anything,
        # so a failure here may cost the hint, never the window.
        try {
            if(-not [string]::IsNullOrWhiteSpace($this.Tag)){
                $chk=Test-DohTemplate $this.Tag
                if($chk.Ok){ $this.Tag=$chk.Value; $this.Text=$chk.Value; $script:dnsState.Tmpl=$chk.Value }
                else { Set-Status ([string]::Format($script:zhData.ui.dns.status_tmpl_err, $chk.Reason)) }
            }
            Sync-TmplHint $this
        } catch { [Console]::Error.WriteLine("SlimBrave Neo: DoH template check skipped - " + $_.Exception.Message) }
    })
    $page.Controls.Add($card)
}

# --------------------------------------------------------------- page switch
function Get-SearchStem([string]$w){
    # "passwords" -> "password", but "dns", "https" and "class" keep their s:
    # only a trailing s after at least three other letters, not doubled, is
    # treated as a plural.
    if($w.Length -ge 4 -and $w.EndsWith("s") -and -not $w.EndsWith("ss")){ return $w.Substring(0,$w.Length-1) }
    return $w
}
function Get-SearchWords([string]$text){
    # The words of a haystack, each present as itself and as its stem. Policy
    # keys are CamelCase, so they are split at case changes too - a user who
    # types "blocklist" should find ExtensionInstallBlocklist - and kept whole
    # as well, so a pasted key still matches by prefix.
    # A HashSet, not a hashtable. PowerShell resolves $table.Keys to the ENTRY
    # named "keys" when one exists - and "registry keys" appears in several
    # descriptions - so the key collection came back as $true and every prefix
    # test on those rows threw into the console. The unary comma keeps the set
    # from being unrolled into strings on return.
    $out=New-Object System.Collections.Generic.HashSet[string]
    $spaced=$text -creplace '([a-z0-9])([A-Z])','$1 $2'
    foreach($w in (("$text $spaced").ToLower() -split '[^a-z0-9]+')){
        if($w){ [void]$out.Add($w); [void]$out.Add((Get-SearchStem $w)) }
    }
    return ,$out
}
function Test-SearchHit($words,[string]$tok,[string]$stem){
    # A token hits when it IS a word (or a word's stem), or when it is the
    # start of one and long enough to mean something - three characters, so
    # "tel" finds telemetry but "is" cannot match every row that has an "i".
    if($words.Contains($tok) -or $words.Contains($stem)){ return $true }
    if($stem.Length -ge 3){
        foreach($w in $words){ if($w.StartsWith($stem)){ return $true } }
    }
    return $false
}
$script:zhSearchIndex = $null
function Ensure-ZhSearchIndex {
    if ($null -ne $script:zhSearchIndex) { return }
    $idx = New-Object System.Collections.Generic.List[object]
    foreach ($cat in $script:cats) {
        $catEn = $(if ($null -ne $cat.PSObject.Properties['enName']) { [string]$cat.enName } else { "" })
        foreach ($row in $cat.rows) {
            $name = [string]$row.name; $desc = [string]$row.full; $key = [string]$row.key
            $enName = $(if ($null -ne $row.PSObject.Properties['enName']) { [string]$row.enName } else { "" })
            $enFull = $(if ($null -ne $row.PSObject.Properties['enFull']) { [string]$row.enFull } else { "" })
            $idx.Add(@{
                Row        = $row
                Cat        = $cat.name
                TitleHay   = ("$name $enName $key").ToLower()
                FullHay    = ("$name $enName $key $desc $enFull $($cat.name) $catEn").ToLower()
                HayWords   = (Get-SearchWords "$enName $key $enFull $catEn")
                TitleWords = (Get-SearchWords "$enName $key")
            })
        }
    }
    $script:zhSearchIndex = $idx
}
function Split-ZhQueryTokens([string]$query){
    $eff = @()
    # 自动在中英文/数字交界处断开，如 "brave钱包" -> "brave" + "钱包"
    $norm = $query.Trim().ToLower()
    $norm = [regex]::Replace($norm, '([\u3400-\u9FFF\uF900-\uFAFF])([a-z0-9])', '$1 $2')
    $norm = [regex]::Replace($norm, '([a-z0-9])([\u3400-\u9FFF\uF900-\uFAFF])', '$1 $2')
    foreach($t in ($norm -split '[\s,;:，；：、/\\|]+')){
        if(-not $t){ continue }
        if($t -match '[\u3400-\u9FFF\uF900-\uFAFF]'){
            $cjk = ($t -replace '[^\u3400-\u9FFF\uF900-\uFAFF]+', '')
            if($cjk){ $eff += @{ IsCjk=$true; Val=$cjk } }
        } else {
            $asc = ($t -replace '[^a-z0-9]+', '')
            if($asc){ $eff += @{ IsCjk=$false; Val=$asc; Stem=(Get-SearchStem $asc) } }
        }
    }
    return ,$eff
}
function Get-SearchMatches([string]$query){
    $effTokens = Split-ZhQueryTokens $query
    if($effTokens.Count -eq 0){ return @() }
    Ensure-ZhSearchIndex
    $hits=@()
    foreach($item in $script:zhSearchIndex){
        $all=$true; $score=0
        foreach($tk in $effTokens){
            $v=$tk.Val
            if($tk.IsCjk){
                if($item.TitleHay.Contains($v)){ $score+=10 }
                elseif($item.FullHay.Contains($v)){ $score+=3 }
                else { $all=$false; break }
            } else {
                if((Test-SearchHit $item.HayWords $v $tk.Stem) -or $item.FullHay.Contains($v)){
                    if((Test-SearchHit $item.TitleWords $v $tk.Stem) -or $item.TitleHay.Contains($v)){ $score+=10 }
                    else { $score+=3 }
                } else { $all=$false; break }
            }
        }
        if($all){ $hits+=@{Row=$item.Row;Cat=$item.Cat;Score=$score} }
    }
    return ($hits | Sort-Object -Property @{Expression={$_.Score};Descending=$true},@{Expression={$_.Row.name}})
}

function Show-SearchResults([string]$query){
    $hits=Get-SearchMatches $query
    $pageTitle.Text="搜索结果"
    $n=@($hits).Count
    $word="matches"; if($n -eq 1){ $word="match" }
    $crumb.Text=[string]::Format($script:zhData.ui.search_crumb, $n, $query)
    foreach($n2 in $script:navItems){ $n2.Invalidate() }
    $page.SuspendLayout()
    $page.AutoScrollPosition=New-Object System.Drawing.Point 0,0
    $page.AutoScrollMinSize=New-Object System.Drawing.Size 0,0
    # Dispose, don't just detach: Controls.Clear() drops the reference but
    # leaves every child's window handle alive until a GC runs, and All Options
    # builds ~85 of them per visit. Dispose() removes itself from the parent
    # collection, so this terminates.
    # A rebuild disposes the focused control, and Win32 then hands focus to
    # the page itself, which nothing paints and no key reaches. Remember the
    # position and put focus back on whatever is built there.
    $keepIdx=-1
    if($page.ContainsFocus){ for($i=0;$i -lt $page.Controls.Count;$i++){ if($page.Controls[$i].ContainsFocus){ $keepIdx=$i; break } } }
    while($page.Controls.Count -gt 0){ $page.Controls[0].Dispose() }
    $script:rowPanels=@()
    $y=S 4
    if($n -eq 0){
        $empty=New-Object System.Windows.Forms.Label
        $empty.Text=[string]::Format($script:zhData.ui.search_empty, $query)
        $empty.Font=$script:rowFont; $empty.ForeColor=$F.TextSub
        $empty.BackColor=$F.Bg; $empty.AutoSize=$true
        $empty.Location=New-Object System.Drawing.Point (S 6),(S 12)
        $page.Controls.Add($empty)
    } else {
        $lastCat=""
        foreach($h in $hits){
            if($h.Cat -ne $lastCat){
                $hd=New-SectionHeader $h.Cat $y 0
                $page.Controls.Add($hd); $script:rowPanels+=$hd; $y+=$hd.Height+(S 4)
                $lastCat=$h.Cat
            }
            $rp=New-FluentRow $h.Row $y
            $page.Controls.Add($rp); $script:rowPanels+=$rp; $y+=$rp.Height+(S 4)
        }
    }
    $page.ResumeLayout()
    $page.AutoScrollPosition=New-Object System.Drawing.Point 0,0
    $page.Invalidate($true); $page.Update()
    if($keepIdx -ge 0){
        $back=$null
        if($keepIdx -lt $page.Controls.Count -and $page.Controls[$keepIdx].CanSelect){ $back=$page.Controls[$keepIdx] }
        if($back){ [void]$back.Focus() } else { [void]$page.SelectNextControl($null,$true,$true,$true,$false) }
    }
}

function Refresh-View {
    # Rebuild whatever the user is looking at. Apply, Reset, Re-sync, Import
    # and a preset Load used to call Select-Page directly, which replaced an
    # open search-results view with the page behind it while the box kept
    # its query.
    $q=""; if($script:searchBox){ $q=$script:searchBox.Text.Trim() }
    if([string]::IsNullOrWhiteSpace($q)){ Select-Page $script:sel } else { Show-SearchResults $q }
}

function Select-Page([int]$idx){
    $script:sel=$idx
    foreach($n in $script:navItems){$n.Invalidate()}
    $name=$script:pages[$idx]
    $crumb.Text="SlimBrave Neo  >  $name"
    $pageTitle.Text=$name
    $page.SuspendLayout()
    # Zero the scroll BEFORE clearing and refilling. Child Location is in
    # scrolled coordinates, so rows added while the previous page's offset is
    # still applied land that far down, and AutoScrollMinSize grows to cover
    # the emptiness above them - the "ghost scroll" you have to travel through
    # before reaching the content.
    $page.AutoScrollPosition=New-Object System.Drawing.Point 0,0
    $page.AutoScrollMinSize=New-Object System.Drawing.Size 0,0
    # Dispose, don't just detach: Controls.Clear() drops the reference but
    # leaves every child's window handle alive until a GC runs, and All Options
    # builds ~85 of them per visit. Dispose() removes itself from the parent
    # collection, so this terminates.
    # A rebuild disposes the focused control, and Win32 then hands focus to
    # the page itself, which nothing paints and no key reaches. Remember the
    # position and put focus back on whatever is built there.
    $keepIdx=-1
    if($page.ContainsFocus){ for($i=0;$i -lt $page.Controls.Count;$i++){ if($page.Controls[$i].ContainsFocus){ $keepIdx=$i; break } } }
    while($page.Controls.Count -gt 0){ $page.Controls[0].Dispose() }
    $script:rowPanels=@()
    if($idx -eq 0){
        $y=S 4
        foreach($pr in $script:presets){
            $c=New-PresetCard $pr $y; $page.Controls.Add($c); $y+=S 82
        }
    } elseif($idx -eq 1){
        # every row, every category, one scroll - no menuing
        $y=S 4; $total=0
        foreach($cat in $script:cats){
            $hd=New-SectionHeader $cat.name $y $cat.rows.Count
            $page.Controls.Add($hd); $script:rowPanels+=$hd; $y+=$hd.Height+(S 4)
            foreach($row in $cat.rows){
                $rp=New-FluentRow $row $y; $page.Controls.Add($rp)
                $script:rowPanels+=$rp; $y+=$rp.Height+(S 4); $total++
            }
            $y+=S 10
        }
        $pageTitle.Text="全部策略"
        $crumb.Text=[string]::Format($script:zhData.ui.all_crumb, $total)
    } elseif($idx -eq ($script:pages.Count-1)){
        Build-DnsPage
    } else {
        $cat=$script:cats[$idx-2]; $y=S 4
        foreach($row in $cat.rows){
            $rp=New-FluentRow $row $y; $page.Controls.Add($rp)
            $script:rowPanels+=$rp; $y+=$rp.Height+(S 4)
        }
    }
    $page.ResumeLayout()
    $page.AutoScrollPosition=New-Object System.Drawing.Point 0,0
    $page.Invalidate($true); $page.Update()
    if($keepIdx -ge 0){
        $back=$null
        if($keepIdx -lt $page.Controls.Count -and $page.Controls[$keepIdx].CanSelect){ $back=$page.Controls[$keepIdx] }
        if($back){ [void]$back.Focus() } else { [void]$page.SelectNextControl($null,$true,$true,$true,$false) }
    }
}

$script:searchBox.Add_TextChanged({
    $q=$this.Text.Trim()
    $searchHost.Invalidate()
    if([string]::IsNullOrWhiteSpace($q)){ Select-Page $script:sel } else { Show-SearchResults $q }
})
$script:searchBox.Add_KeyDown({
    param($s,$ev)
    if($ev.KeyCode -eq [System.Windows.Forms.Keys]::Escape){ $s.Text="" }
    # Search is live through TextChanged, so Return has nothing left to do.
    # Without suppressing both, the edit control beeps on every press.
    if($ev.KeyCode -eq [System.Windows.Forms.Keys]::Escape -or
       $ev.KeyCode -eq [System.Windows.Forms.Keys]::Return){ $ev.SuppressKeyPress=$true }
})

# Escape follows the TUI: clears an active search (the box handles that
# itself), otherwise closes the window. Wired here, with the rest of the GUI,
# rather than beside ShowDialog - the render harness slices the GUI off just
# below this point, and a handler past the cut is one it can never exercise.
$form.KeyPreview=$true
$form.Add_KeyDown({
    param($s,$ev)
    if($ev.KeyCode -ne [System.Windows.Forms.Keys]::Escape){ return }
    # A text box owns its Escape: the search box clears itself on the first
    # press and closes on the second, as the TUI does; the DoH template box
    # never closes the window.
    $ac=$s.ActiveControl
    if($ac -is [System.Windows.Forms.TextBox] -and ($ac -ne $script:searchBox -or $ac.Text)){ return }
    $ev.Handled=$true; $ev.SuppressKeyPress=$true
    $s.Close()
})
# Focus starts in the search box, as it did before the panels were focusable:
# typing at launch searches, and no focus ring shows until the keyboard moves
# it. Shown, not ActiveControl: under ShowDialog the latter is bookkeeping that
# Win32 focus catches up with late.
$form.Add_Shown({ [void]$script:searchBox.Focus() })
# Closing with staged changes - Escape, Alt+F4 or the X - asks first. The
# baseline is taken whenever the model is known to match the registry.
$script:applied=$null
function Get-StateSnapshot {
    $rows=foreach($kv in ($script:state.GetEnumerator() | Sort-Object Name)){ "$($kv.Name)=$($kv.Value.On)|$($kv.Value.Sel)" }
    return (($rows -join ";")+"#$($script:dnsState.Mode)|$($script:dnsState.Tmpl)")
}
$form.Add_FormClosing({
    param($s,$e)
    if($null -eq $script:applied -or (Get-StateSnapshot) -eq $script:applied){ return }
    $ans=[System.Windows.Forms.MessageBox]::Show(
        "你刚刚修改了选项但还没点击`“应用设置`”。确定直接关闭并放弃本次更改吗？",
        "SlimBrave Neo",[System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Question)
    if($ans -ne "Yes"){ $e.Cancel=$true }
})

if(Test-Path $script:machineReg){ Sync-FromRegistry } else { Set-Status "当前电脑尚未配置任何 Brave 策略" }
$script:applied=Get-StateSnapshot
Select-Page 0
[void] $form.ShowDialog()
# ShowDialog does not dispose. Do it here, while the script's own functions
# still exist for any handler the teardown fires.
$form.Dispose()
