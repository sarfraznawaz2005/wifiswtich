/* WifiSwitch - tray app that switches the router Wi-Fi name/password
 * between two saved choices and reconnects this PC.
 * Router: Huawei-firmware ONT (tested on OPT-8546M-XPON).
 * Settings are encrypted with DPAPI (current Windows user only). */
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define _CRT_RAND_S
#include <windows.h>
#include <shellapi.h>
#include <winhttp.h>
#include <wlanapi.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stddef.h>
#include "resource.h"

#define WM_TRAY     (WM_APP + 1)
#define WM_DONE     (WM_APP + 2)
#define ID_NET0     1000
#define ID_NET1     1001
#define ID_SETTINGS 1002
#define ID_EXIT     1003

#define WLAN_PAGE L"/html/amp/wlanbasic/WlanBasic.asp?2G"

typedef struct {
    WCHAR host[64], user[64], pass[64];
    WCHAR ssid[2][33], key[2][64];
    int active; /* -1 = unknown */
    int randName; /* custom: new random Wi-Fi name on each switch */
} Config;

enum { DONE_FAIL, DONE_OK, DONE_NO_WIFI, DONE_NO_CONNECT, DONE_NOT_SEEN };

static Config cfg;
static HWND hwnd;
static NOTIFYICONDATAW nid;
static volatile LONG busy;
static WCHAR cfgPath[MAX_PATH];
static UINT wmTaskbarCreated;
static WCHAR pendingName[33]; /* random custom name being applied */

/* ---------- settings (DPAPI encrypted) ---------- */

static void cfg_init_path(void)
{
    if (!GetEnvironmentVariableW(L"APPDATA", cfgPath, MAX_PATH - 40)) cfgPath[0] = 0;
    wcscat(cfgPath, L"\\WifiSwitch");
    CreateDirectoryW(cfgPath, NULL);
    wcscat(cfgPath, L"\\settings.dat");
}

static BOOL cfg_load(void)
{
    BOOL ok = FALSE;
    BYTE buf[8192];
    DWORD n = 0;
    HANDLE f = CreateFileW(cfgPath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    if (ReadFile(f, buf, sizeof buf, &n, NULL) && n) {
        DATA_BLOB in = { n, buf }, out = { 0, NULL };
        if (CryptUnprotectData(&in, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
            /* also accept files saved before randName existed */
            if (out.cbData == sizeof cfg || out.cbData == offsetof(Config, randName)) {
                memset(&cfg, 0, sizeof cfg);
                memcpy(&cfg, out.pbData, out.cbData);
                ok = TRUE;
            }
            SecureZeroMemory(out.pbData, out.cbData);
            LocalFree(out.pbData);
        }
    }
    CloseHandle(f);
    return ok;
}

static BOOL cfg_save(void)
{
    BOOL ok = FALSE;
    DATA_BLOB in = { sizeof cfg, (BYTE *)&cfg }, out = { 0, NULL };
    if (!CryptProtectData(&in, L"WifiSwitch", NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out))
        return FALSE;
    HANDLE f = CreateFileW(cfgPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD w;
        ok = WriteFile(f, out.pbData, out.cbData, &w, NULL) && w == out.cbData;
        CloseHandle(f);
    }
    LocalFree(out.pbData);
    return ok;
}

/* ---------- small string helpers ---------- */

static void to_utf8(const WCHAR *w, char *out, int cap)
{
    if (!WideCharToMultiByte(CP_UTF8, 0, w, -1, out, cap, NULL, NULL)) out[0] = 0;
}

static void cat(char *d, size_t cap, const char *s)
{
    strncat(d, s, cap - strlen(d) - 1);
}

/* append name=value (url-encoded) to a form body */
static void form_add(char *d, size_t cap, const char *name, const char *val)
{
    static const char hex[] = "0123456789ABCDEF";
    if (*d) cat(d, cap, "&");
    cat(d, cap, name);
    cat(d, cap, "=");
    for (const unsigned char *p = (const unsigned char *)val; *p; p++) {
        char e[4] = { (char)*p, 0, 0, 0 };
        if (!isalnum(*p) && !strchr("-_.~", *p)) {
            e[0] = '%'; e[1] = hex[*p >> 4]; e[2] = hex[*p & 15];
        }
        cat(d, cap, e);
    }
}

/* copy text found after `start` up to `end` char */
static BOOL between(const char *s, const char *start, char end, char *out, size_t cap)
{
    const char *p = s ? strstr(s, start) : NULL;
    size_t i = 0;
    if (!p) return FALSE;
    p += strlen(start);
    while (*p && *p != end && i + 1 < cap) out[i++] = *p++;
    out[i] = 0;
    return *p == end && i > 0;
}

/* decode JavaScript \xNN escapes in place */
static void js_unescape(char *s)
{
    char *o = s;
    while (*s) {
        if (s[0] == '\\' && s[1] == 'x' && isxdigit((unsigned char)s[2]) && isxdigit((unsigned char)s[3])) {
            char h[3] = { s[2], s[3], 0 };
            *o++ = (char)strtol(h, NULL, 16);
            s += 4;
        } else {
            *o++ = *s++;
        }
    }
    *o = 0;
}

/* SSID of the first network in the router Wi-Fi page: 4th string of new stWlan("..","..","..","SSID" */
static BOOL wlan_ssid(const char *body, char *out, size_t cap)
{
    const char *p = strstr(body, "new stWlan(\"");
    size_t i = 0;
    if (!p) return FALSE;
    p += strlen("new stWlan(\"");
    for (int f = 0; f < 3; f++) {
        if (!(p = strstr(p, "\",\""))) return FALSE;
        p += 3;
    }
    while (*p && *p != '"' && i + 1 < cap) out[i++] = *p++;
    out[i] = 0;
    js_unescape(out);
    return *p == '"';
}

static void xml_esc(const WCHAR *s, WCHAR *o, size_t cap)
{
    size_t n = 0;
    o[0] = 0;
    for (; *s; s++) {
        const WCHAR *r = NULL;
        WCHAR one[2] = { *s, 0 };
        switch (*s) {
        case L'&': r = L"&amp;"; break;
        case L'<': r = L"&lt;"; break;
        case L'>': r = L"&gt;"; break;
        case L'"': r = L"&quot;"; break;
        case L'\'': r = L"&apos;"; break;
        default: r = one;
        }
        n += wcslen(r);
        if (n + 1 > cap) break;
        wcscat(o, r);
    }
}

/* ---------- router (HTTP) ---------- */

typedef struct {
    char *body;
    DWORD len;
    WCHAR cookie[256];
} Resp;

static void resp_free(Resp *r)
{
    if (r->body) { SecureZeroMemory(r->body, r->len); free(r->body); }
    r->body = NULL;
    r->len = 0;
}

static BOOL http(HINTERNET con, LPCWSTR verb, LPCWSTR path, const WCHAR *cookie,
                 const char *form, Resp *r)
{
    BOOL ok = FALSE;
    WCHAR hdr[512] = L"";
    DWORD flen = form ? (DWORD)strlen(form) : 0;
    DWORD off = WINHTTP_DISABLE_COOKIES;
    HINTERNET rq;

    memset(r, 0, sizeof *r);
    rq = WinHttpOpenRequest(con, verb, path, NULL, WINHTTP_NO_REFERER,
                            WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    if (!rq) return FALSE;
    /* we send the router cookie ourselves */
    WinHttpSetOption(rq, WINHTTP_OPTION_DISABLE_FEATURE, &off, sizeof off);

    if (form) wcscat(hdr, L"Content-Type: application/x-www-form-urlencoded\r\n");
    if (cookie && *cookie) {
        wcscat(hdr, L"Cookie: ");
        wcsncat(hdr, cookie, 300);
        wcscat(hdr, L"\r\n");
    }
    if (WinHttpSendRequest(rq, *hdr ? hdr : WINHTTP_NO_ADDITIONAL_HEADERS, *hdr ? (DWORD)-1L : 0,
                           (LPVOID)form, flen, flen, 0) &&
        WinHttpReceiveResponse(rq, NULL)) {
        DWORD sz = sizeof r->cookie, avail = 0, got = 0;
        WinHttpQueryHeaders(rq, WINHTTP_QUERY_SET_COOKIE, WINHTTP_HEADER_NAME_BY_INDEX,
                            r->cookie, &sz, WINHTTP_NO_HEADER_INDEX);
        ok = TRUE;
        while (WinHttpQueryDataAvailable(rq, &avail) && avail) {
            char *nb = realloc(r->body, r->len + avail + 1);
            if (!nb) { ok = FALSE; break; }
            r->body = nb;
            if (!WinHttpReadData(rq, r->body + r->len, avail, &got)) { ok = FALSE; break; }
            r->len += got;
        }
        if (r->body) r->body[r->len] = 0;
    }
    WinHttpCloseHandle(rq);
    return ok;
}

/* Log in, set SSID + WPA key of the main 2.4 GHz network, log out.
 * Only one login attempt: the router locks after 3 wrong ones. */
static BOOL router_set(const Config *c, int idx, WCHAR *err, size_t ecap)
{
    char user[200], pass[200], ssid[100], key[200], tok[80], ont[80], dom[200], b64[400];
    char form[2048];
    WCHAR host[64], cookie[256] = L"Cookie=body:Language:english:id=-1", path[600];
    WCHAR wdom[200];
    DWORD n;
    BOOL ok = FALSE;
    Resp r;
    HINTERNET ses = NULL, con = NULL;
    WCHAR *p, *q;

    /* "http://192.168.100.1/" -> "192.168.100.1" */
    p = wcsstr(c->host, L"://");
    wcsncpy(host, p ? p + 3 : c->host, 63);
    host[63] = 0;
    if ((q = wcschr(host, L'/'))) *q = 0;

    to_utf8(c->user, user, sizeof user);
    to_utf8(c->pass, pass, sizeof pass);
    to_utf8(c->ssid[idx], ssid, sizeof ssid);
    to_utf8(c->key[idx], key, sizeof key);

    ses = WinHttpOpen(L"WifiSwitch", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME,
                      WINHTTP_NO_PROXY_BYPASS, 0);
    if (ses) {
        WinHttpSetTimeouts(ses, 5000, 5000, 10000, 15000);
        con = WinHttpConnect(ses, host, INTERNET_DEFAULT_HTTP_PORT, 0);
    }
    if (!con) { wcsncpy(err, L"Cannot open a connection. Check the router address.", ecap); goto done; }

    /* 1. login page has a one-time token */
    if (!http(con, L"GET", L"/", NULL, NULL, &r) ||
        !between(r.body, "GetRandCnt() { return '", '\'', tok, sizeof tok)) {
        resp_free(&r);
        wcsncpy(err, L"Cannot reach the router. Is this PC on the home network?", ecap);
        goto done;
    }
    resp_free(&r);

    /* 2. log in (password is sent base64, like the router web page does) */
    n = sizeof b64;
    if (!CryptBinaryToStringA((const BYTE *)pass, (DWORD)strlen(pass),
                              CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, b64, &n)) b64[0] = 0;
    form[0] = 0;
    form_add(form, sizeof form, "UserName", user);
    form_add(form, sizeof form, "PassWord", b64);
    form_add(form, sizeof form, "x.X_HW_Token", tok);
    http(con, L"POST", L"/login.cgi", cookie, form, &r);
    resp_free(&r);
    SecureZeroMemory(form, sizeof form);
    SecureZeroMemory(b64, sizeof b64);
    if (!wcsstr(r.cookie, L"sid=")) {
        wcsncpy(err, L"Router login failed. Check the router user name and password.", ecap);
        goto done;
    }
    wcsncpy(cookie, r.cookie, 255);
    cookie[255] = 0;
    if ((q = wcschr(cookie, L';'))) *q = 0;

    /* 3. Wi-Fi page: get the form token and the network id */
    if (!http(con, L"GET", WLAN_PAGE, cookie, NULL, &r) ||
        !between(r.body, "id=\"hwonttoken\" value=\"", '"', ont, sizeof ont)) {
        resp_free(&r);
        wcsncpy(err, L"Router login failed. Check the router user name and password.", ecap);
        goto logout;
    }
    if (!between(r.body, "new stWlan(\"", '"', dom, sizeof dom))
        strcpy(dom, "InternetGatewayDevice.LANDevice.1.WLANConfiguration.1");
    resp_free(&r);
    js_unescape(dom);
    MultiByteToWideChar(CP_UTF8, 0, dom, -1, wdom, 200);

    /* 4. set name + password: plain WLANConfiguration (y) + PreSharedKey (k) objects.
     * The web page also sends a "WifiCover" (w) object with ~15 more fields;
     * sending w without those fields makes the router reject the whole request. */
    _snwprintf(path, 600,
               L"/set.cgi?y=%ls&k=%ls.PreSharedKey.1&RequestFile=html/amp/wlanbasic/WlanBasic.asp",
               wdom, wdom);
    path[599] = 0;
    form[0] = 0;
    form_add(form, sizeof form, "y.SSID", ssid);
    form_add(form, sizeof form, "k.PreSharedKey", key);
    form_add(form, sizeof form, "x.X_HW_Token", ont);
    /* The router answers with the Wi-Fi page. If the answer arrives, it must show the
     * new name. If this PC uses Wi-Fi, the answer may be lost when Wi-Fi restarts;
     * then wifi_connect() checks that the new name appears on air. */
    if (http(con, L"POST", path, cookie, form, &r) && r.body && strstr(r.body, "new stWlan(\"")) {
        char now[200];
        if (!wlan_ssid(r.body, now, sizeof now) || strcmp(now, ssid)) {
            resp_free(&r);
            SecureZeroMemory(form, sizeof form);
            wcsncpy(err, L"The router did not accept the change. Nothing was changed.", ecap);
            goto logout;
        }
    }
    resp_free(&r);
    SecureZeroMemory(form, sizeof form);
    ok = TRUE;

logout:
    http(con, L"GET", L"/logout.cgi?RequestFile=html/logout.html", cookie, NULL, &r);
    resp_free(&r);
done:
    SecureZeroMemory(pass, sizeof pass);
    SecureZeroMemory(key, sizeof key);
    if (con) WinHttpCloseHandle(con);
    if (ses) WinHttpCloseHandle(ses);
    return ok;
}

/* ---------- this PC's Wi-Fi ---------- */

static HANDLE wlan_open(GUID *g)
{
    HANDLE h = NULL;
    DWORD ver;
    PWLAN_INTERFACE_INFO_LIST l = NULL;
    if (WlanOpenHandle(2, NULL, &ver, &h) != ERROR_SUCCESS) return NULL;
    if (WlanEnumInterfaces(h, NULL, &l) != ERROR_SUCCESS || !l || !l->dwNumberOfItems) {
        if (l) WlanFreeMemory(l);
        WlanCloseHandle(h, NULL);
        return NULL;
    }
    *g = l->InterfaceInfo[0].InterfaceGuid;
    WlanFreeMemory(l);
    return h;
}

/* save (or update) a Windows Wi-Fi profile that connects automatically */
static BOOL wifi_profile(HANDLE h, const GUID *g, const WCHAR *ssid, const WCHAR *key)
{
    WCHAR es[200], ek[400], xml[2048];
    DWORD reason;
    BOOL ok;
    xml_esc(ssid, es, 200);
    xml_esc(key, ek, 400);
    _snwprintf(xml, 2048,
        L"<?xml version=\"1.0\"?>"
        L"<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">"
        L"<name>%ls</name><SSIDConfig><SSID><name>%ls</name></SSID></SSIDConfig>"
        L"<connectionType>ESS</connectionType><connectionMode>auto</connectionMode>"
        L"<MSM><security><authEncryption><authentication>WPA2PSK</authentication>"
        L"<encryption>AES</encryption><useOneX>false</useOneX></authEncryption>"
        L"<sharedKey><keyType>passPhrase</keyType><protected>false</protected>"
        L"<keyMaterial>%ls</keyMaterial></sharedKey></security></MSM></WLANProfile>",
        es, es, ek);
    xml[2047] = 0;
    ok = WlanSetProfile(h, g, 0, xml, NULL, TRUE, NULL, &reason) == ERROR_SUCCESS;
    SecureZeroMemory(xml, sizeof xml);
    SecureZeroMemory(ek, sizeof ek);
    return ok;
}

static void wifi_save_profiles(const Config *c)
{
    GUID g;
    HANDLE h = wlan_open(&g);
    if (!h) return;
    for (int i = 0; i < 2; i++)
        if (c->ssid[i][0]) wifi_profile(h, &g, c->ssid[i], c->key[i]);
    WlanCloseHandle(h, NULL);
}

static BOOL connected_to(HANDLE h, const GUID *g, const WCHAR *ssid)
{
    PWLAN_CONNECTION_ATTRIBUTES cc = NULL;
    DWORD sz;
    BOOL ok = FALSE;
    if (WlanQueryInterface(h, g, wlan_intf_opcode_current_connection, NULL, &sz,
                           (PVOID *)&cc, NULL) == ERROR_SUCCESS && cc) {
        ok = cc->isState == wlan_interface_state_connected && !wcscmp(cc->strProfileName, ssid);
        WlanFreeMemory(cc);
    }
    return ok;
}

/* is a network with this name on air now? */
static BOOL ssid_visible(HANDLE h, const GUID *g, const char *ssid8)
{
    PWLAN_AVAILABLE_NETWORK_LIST l = NULL;
    BOOL found = FALSE;
    size_t n = strlen(ssid8);
    if (WlanGetAvailableNetworkList(h, g, 0, NULL, &l) != ERROR_SUCCESS || !l) return FALSE;
    for (DWORD i = 0; i < l->dwNumberOfItems && !found; i++) {
        DOT11_SSID *s = &l->Network[i].dot11Ssid;
        found = s->uSSIDLength == n && !memcmp(s->ucSSID, ssid8, n);
    }
    WlanFreeMemory(l);
    return found;
}

/* Wait until the new name is on air, then connect to it.
 * This PC stays on the old network until the new name appears. */
static int wifi_connect(const WCHAR *ssid, const WCHAR *key)
{
    GUID g;
    char ssid8[100];
    HANDLE h = wlan_open(&g);
    int res = DONE_NO_WIFI, i;
    if (!h) return res;
    to_utf8(ssid, ssid8, sizeof ssid8);
    res = DONE_NOT_SEEN;
    if (wifi_profile(h, &g, ssid, key)) {
        /* router needs some seconds to restart Wi-Fi: look for about 90 s */
        for (i = 0; i < 18 && res == DONE_NOT_SEEN; i++) {
            if (connected_to(h, &g, ssid)) { res = DONE_OK; break; } /* Windows auto-connected */
            WlanScan(h, &g, NULL, NULL, NULL);
            Sleep(5000);
            if (ssid_visible(h, &g, ssid8)) res = DONE_NO_CONNECT;
        }
        if (res == DONE_NO_CONNECT) {
            WLAN_CONNECTION_PARAMETERS p = { wlan_connection_mode_profile, ssid, NULL, NULL,
                                             dot11_BSS_type_infrastructure, 0 };
            for (i = 0; i < 10 && res != DONE_OK; i++) {
                if (i % 3 == 0) WlanConnect(h, &g, &p, NULL);
                Sleep(3000);
                if (connected_to(h, &g, ssid)) res = DONE_OK;
            }
        }
    }
    WlanCloseHandle(h, NULL);
    return res;
}

/* ---------- worker thread ---------- */

static DWORD WINAPI worker(LPVOID arg)
{
    int idx = (int)(INT_PTR)arg, res;
    Config c = cfg;
    if (idx == 1 && c.randName) wcscpy(c.ssid[1], pendingName);
    WCHAR *msg = calloc(256, sizeof(WCHAR));

    if (!router_set(&c, idx, msg, 255)) {
        res = DONE_FAIL;
    } else {
        res = wifi_connect(c.ssid[idx], c.key[idx]);
        if (res == DONE_OK)
            _snwprintf(msg, 255, L"Wi-Fi is now \"%ls\". This PC is connected.", c.ssid[idx]);
        else if (res == DONE_NO_WIFI)
            _snwprintf(msg, 255, L"Router changed to \"%ls\". This PC has no Wi-Fi.", c.ssid[idx]);
        else if (res == DONE_NO_CONNECT)
            _snwprintf(msg, 255, L"\"%ls\" is on, but this PC could not connect to it. "
                       L"Check the password in Settings.", c.ssid[idx]);
        else
            _snwprintf(msg, 255, L"The router did not change. \"%ls\" did not appear "
                       L"in the Wi-Fi list.", c.ssid[idx]);
    }
    SecureZeroMemory(&c, sizeof c);
    PostMessageW(hwnd, WM_DONE, MAKEWPARAM(idx, res), (LPARAM)msg);
    return 0;
}

/* ---------- tray ---------- */

static void tray_tip(void)
{
    if (busy)
        wcscpy(nid.szTip, L"WifiSwitch: switching...");
    else if (cfg.active >= 0 && cfg.ssid[cfg.active][0])
        _snwprintf(nid.szTip, 127, L"WifiSwitch: %ls", cfg.ssid[cfg.active]);
    else
        wcscpy(nid.szTip, L"WifiSwitch");
    nid.szTip[127] = 0;
}

static void tray_add(void)
{
    nid.cbSize = sizeof nid;
    nid.hWnd = hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    nid.uCallbackMessage = WM_TRAY;
    nid.hIcon = LoadImageW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDI_APP), IMAGE_ICON,
                           GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0);
    tray_tip();
    Shell_NotifyIconW(NIM_ADD, &nid);
}

static void tray_update(const WCHAR *title, const WCHAR *info, DWORD icon)
{
    nid.uFlags = NIF_TIP;
    tray_tip();
    if (info) {
        nid.uFlags |= NIF_INFO;
        wcsncpy(nid.szInfoTitle, title, 63);
        wcsncpy(nid.szInfo, info, 255);
        nid.dwInfoFlags = icon;
    }
    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

static void show_menu(void)
{
    HMENU m = CreatePopupMenu();
    POINT pt;
    for (int i = 0; i < 2; i++) {
        WCHAR t[80];
        UINT f = MF_STRING;
        BOOL rnd = i == 1 && cfg.randName;
        _snwprintf(t, 79, L"%ls: %ls", i ? L"Custom" : L"Default",
                   rnd ? L"new random name" : cfg.ssid[i][0] ? cfg.ssid[i] : L"(not set)");
        t[79] = 0;
        if (cfg.active == i) f |= MF_CHECKED;
        if ((!cfg.ssid[i][0] && !rnd) || busy) f |= MF_GRAYED;
        AppendMenuW(m, f, ID_NET0 + i, t);
    }
    if (busy) AppendMenuW(m, MF_STRING | MF_GRAYED, 0, L"Switching... please wait");
    AppendMenuW(m, MF_SEPARATOR, 0, NULL);
    AppendMenuW(m, MF_STRING | (busy ? MF_GRAYED : 0), ID_SETTINGS, L"Settings...");
    AppendMenuW(m, MF_STRING, ID_EXIT, L"Exit");
    GetCursorPos(&pt);
    SetForegroundWindow(hwnd);
    TrackPopupMenu(m, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, NULL);
    PostMessageW(hwnd, WM_NULL, 0, 0);
    DestroyMenu(m);
}

/* ---------- settings dialog ---------- */

static const WCHAR *check_key(const WCHAR *k)
{
    size_t n = wcslen(k);
    if (n < 8 || n > 63) return L"Each Wi-Fi password must have 8 to 63 characters.";
    for (; *k; k++)
        if (*k < 0x20 || *k > 0x7E)
            return L"Wi-Fi passwords can use only English letters, numbers and symbols.";
    return NULL;
}

static const WCHAR *check_ssid(const WCHAR *s)
{
    char u[200];
    to_utf8(s, u, sizeof u);
    if (!*s || strlen(u) > 32) return L"Each Wi-Fi name must have 1 to 32 characters.";
    return NULL;
}

static INT_PTR CALLBACK dlg_proc(HWND d, UINT msg, WPARAM w, LPARAM l)
{
    static const int ids[7] = { IDC_HOST, IDC_USER, IDC_PASS, IDC_SSID0, IDC_KEY0, IDC_SSID1, IDC_KEY1 };
    static const int caps[7] = { 64, 64, 64, 33, 64, 33, 64 };
    WCHAR *f[7] = { cfg.host, cfg.user, cfg.pass, cfg.ssid[0], cfg.key[0], cfg.ssid[1], cfg.key[1] };
    (void)l;

    if (msg == WM_INITDIALOG) {
        HICON ic = LoadIconW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDI_APP));
        SendMessageW(d, WM_SETICON, ICON_SMALL, (LPARAM)ic);
        for (int i = 0; i < 7; i++) {
            SetDlgItemTextW(d, ids[i], f[i]);
            SendDlgItemMessageW(d, ids[i], EM_LIMITTEXT, caps[i] - 1, 0);
        }
        CheckDlgButton(d, IDC_RANDOM, cfg.randName ? BST_CHECKED : BST_UNCHECKED);
        EnableWindow(GetDlgItem(d, IDC_SSID1), !cfg.randName);
        return TRUE;
    }
    if (msg != WM_COMMAND) return FALSE;

    if (LOWORD(w) == IDC_RANDOM) {
        EnableWindow(GetDlgItem(d, IDC_SSID1), IsDlgButtonChecked(d, IDC_RANDOM) != BST_CHECKED);
        return TRUE;
    }

    if (LOWORD(w) == IDCANCEL) { EndDialog(d, IDCANCEL); return TRUE; }
    if (LOWORD(w) != IDOK) return FALSE;

    WCHAR v[7][64];
    const WCHAR *bad = NULL;
    int rnd = IsDlgButtonChecked(d, IDC_RANDOM) == BST_CHECKED;
    for (int i = 0; i < 7; i++) GetDlgItemTextW(d, ids[i], v[i], caps[i]);

    if (!v[0][0] || !v[1][0] || !v[2][0]) bad = L"Fill in the router address, user name and password.";
    else if ((bad = check_ssid(v[3])) || (bad = check_key(v[4]))) ;
    else if (rnd && (bad = check_key(v[6]))) ;
    else if (!rnd && (v[5][0] || v[6][0])) {
        if ((bad = check_ssid(v[5])) || (bad = check_key(v[6]))) ;
        else if (!wcscmp(v[3], v[5])) bad = L"The default and custom Wi-Fi names must be different.";
    }
    if (bad) {
        MessageBoxW(d, bad, L"WifiSwitch", MB_ICONWARNING);
        SecureZeroMemory(v, sizeof v);
        return TRUE;
    }
    for (int i = 0; i < 7; i++) wcscpy(f[i], v[i]);
    SecureZeroMemory(v, sizeof v);
    cfg.randName = rnd;
    if (!cfg.ssid[1][0] && !rnd && cfg.active == 1) cfg.active = -1;
    if (!cfg_save()) MessageBoxW(d, L"Could not save the settings file.", L"WifiSwitch", MB_ICONERROR);
    wifi_save_profiles(&cfg); /* this PC then knows both networks */
    tray_update(NULL, NULL, 0);
    EndDialog(d, IDOK);
    return TRUE;
}

/* ---------- main window ---------- */

/* "WiFi-" + 8 random letters/digits */
static void random_name(WCHAR *out)
{
    static const WCHAR abc[] = L"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    wcscpy(out, L"WiFi-");
    for (int i = 0; i < 8; i++) {
        unsigned int r;
        if (rand_s(&r)) r = GetTickCount() * 2654435761u + i;
        out[5 + i] = abc[r % 32];
    }
    out[13] = 0;
}

static LRESULT CALLBACK wnd_proc(HWND h, UINT msg, WPARAM w, LPARAM l)
{
    static BOOL dlgOpen;

    if (msg == wmTaskbarCreated && msg) { tray_add(); return 0; }
    switch (msg) {
    case WM_TRAY:
        if (l == WM_LBUTTONUP || l == WM_RBUTTONUP) show_menu();
        return 0;
    case WM_COMMAND:
        switch (LOWORD(w)) {
        case ID_NET0:
        case ID_NET1:
            if (InterlockedCompareExchange(&busy, 1, 0) == 0) {
                if (LOWORD(w) == ID_NET1 && cfg.randName) random_name(pendingName);
                HANDLE t = CreateThread(NULL, 0, worker, (LPVOID)(INT_PTR)(LOWORD(w) - ID_NET0), 0, NULL);
                if (t) {
                    CloseHandle(t);
                    tray_update(L"WifiSwitch", L"Switching Wi-Fi... All devices go offline for a short time.", NIIF_INFO);
                } else {
                    busy = 0;
                }
            }
            break;
        case ID_SETTINGS:
            if (!dlgOpen) {
                dlgOpen = TRUE;
                DialogBoxW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDD_SETTINGS), h, dlg_proc);
                dlgOpen = FALSE;
            }
            break;
        case ID_EXIT:
            DestroyWindow(h);
            break;
        }
        return 0;
    case WM_DONE: {
        WCHAR *m = (WCHAR *)l;
        int idx = LOWORD(w), res = HIWORD(w);
        if (res != DONE_FAIL && res != DONE_NOT_SEEN) {
            cfg.active = idx;
            if (idx == 1 && cfg.randName) wcscpy(cfg.ssid[1], pendingName);
            cfg_save();
        }
        busy = 0;
        tray_update(L"WifiSwitch", m && *m ? m : L"Done.", (res == DONE_FAIL || res == DONE_NOT_SEEN) ? NIIF_ERROR :
                    res == DONE_OK ? NIIF_INFO : NIIF_WARNING);
        free(m);
        return 0;
    }
    case WM_DESTROY:
        Shell_NotifyIconW(NIM_DELETE, &nid);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, w, l);
}

int WINAPI wWinMain(HINSTANCE hi, HINSTANCE hp, LPWSTR cmd, int show)
{
    WNDCLASSW wc = { 0 };
    MSG msg;
    (void)hp; (void)cmd; (void)show;

    CreateMutexW(NULL, TRUE, L"WifiSwitch.SingleInstance");
    if (GetLastError() == ERROR_ALREADY_EXISTS) return 0;

    cfg_init_path();
    if (!cfg_load()) {
        memset(&cfg, 0, sizeof cfg);
        wcscpy(cfg.host, L"192.168.100.1");
        cfg.active = -1;
    }

    wmTaskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = hi;
    wc.lpszClassName = L"WifiSwitchWnd";
    RegisterClassW(&wc);
    hwnd = CreateWindowW(wc.lpszClassName, L"WifiSwitch", 0, 0, 0, 0, 0, NULL, NULL, hi, NULL);
    tray_add();
    if (!cfg.ssid[0][0]) PostMessageW(hwnd, WM_COMMAND, ID_SETTINGS, 0);

    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    SecureZeroMemory(&cfg, sizeof cfg);
    return 0;
}
