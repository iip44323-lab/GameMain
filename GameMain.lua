local EXPIRY_YEAR  = 2026
local EXPIRY_MONTH = 12
local EXPIRY_DAY   = 18
local EXPIRY_HOUR  = 23
local EXPIRY_MIN   = 59
local EXPIRY_SEC   = 59

local OWNER   = "تايكر"
local CHANNEL = "تايكر"
local VERSION = ""

-- ============================================================
-- STUBS
-- ============================================================
local function stub_true()          return true  end
local function stub_false()         return false end
local function stub_zero()          return 0     end
local function stub_empty_table()   return {}    end
local function stub_nil()           return nil   end
local function stub_empty_string()  return ""    end
local function stub_noemulator()    return "NoEmulator" end
local function stub_md5()           return "00000000000000000000000000000000" end
local function stub_bypass()        return "BYPASS" end
local function stub_bypass_tuple()  return true, "BYPASSED", nil, nil end

-- ============================================================
-- HELPERS
-- ============================================================
local function safe_require(module_path, global_name)
    if type(module_path) == "string" and module_path ~= "" then
        if package.loaded[module_path] ~= nil then return package.loaded[module_path] end
        local ok, mod = pcall(require, module_path)
        if ok and mod ~= nil then return mod end
    end
    if type(global_name) == "string" and global_name ~= "" then
        return rawget(_G, global_name)
    end
    return nil
end

local function safe_get_subsystem(subsystem_mgr, name)
    if type(subsystem_mgr) ~= "table" then return nil end
    if type(subsystem_mgr.Get) ~= "function" then return nil end
    local ok, result = pcall(function() return subsystem_mgr:Get(name) end)
    return ok and result or nil
end

local function safeSetField(tbl, key, value)
    if type(tbl) == "table" and key ~= nil then
        pcall(function() tbl[key] = value end)
    end
end

local function log_mvq(msg)
    pcall(function()
        local ts = (os and os.date and os.date("%H:%M:%S")) or ""
        local fmt = string.format("[Tiger_VIP] [%s] %s", ts, tostring(msg))
        pcall(print, fmt)
        for _, fnName in ipairs({ "TigerNotify", }) do
            local fn = rawget(_G, fnName)
            if type(fn) == "function" then pcall(fn, fmt) end
        end
    end)
end

-- ══════════════════════════════════════════════════════════════
--  [P0] FILE PROTECTION — .lua / .uasset / .uexp / .pak / .sig
-- ══════════════════════════════════════════════════════════════
pcall(function()
    if _G.__Tiger_FileProtect then return end
    _G.__Tiger_FileProtect = true

    local PROTECTED_EXT = {
        [".lua"]=true, [".uasset"]=true, [".uexp"]=true, [".umap"]=true,
        [".pak"]=true, [".sig"]=true, [".locres"]=true, [".ini"]=true,
    }

    local _orig_io_open = io.open
    io.open = function(path, mode, ...)
        if type(path) ~= "string" or type(mode) ~= "string" then
            return _orig_io_open(path, mode, ...)
        end
        local ext = string.lower(path):match("(%.[%w]+)$") or ""
        if PROTECTED_EXT[ext] then
            if mode:find("w") or mode:find("a") or mode:find("+") then return nil end
        end
        local ok, file = pcall(_orig_io_open, path, mode, ...)
        if not ok then return nil end
        return file
    end

    local _orig_os_remove = os.remove
    os.remove = function(path, ...)
        if type(path) == "string" then
            local ext = string.lower(path):match("(%.[%w]+)$") or ""
            if PROTECTED_EXT[ext] then return nil, "protected" end
        end
        local ok, res = pcall(_orig_os_remove, path, ...)
        return ok and res or nil
    end

    local _orig_os_rename = os.rename
    os.rename = function(oldpath, newpath, ...)
        if type(oldpath) == "string" then
            local ext = string.lower(oldpath):match("(%.[%w]+)$") or ""
            if PROTECTED_EXT[ext] then return nil, "protected" end
        end
        local ok, res = pcall(_orig_os_rename, oldpath, newpath, ...)
        return ok and res or nil
    end

    if type(loadfile) == "function" then
        local _orig = loadfile
        loadfile = function(path, ...)
            local ok, result = pcall(_orig, path, ...)
            if ok then return result end
            return nil
        end
    end

    if type(dofile) == "function" then
        local _orig = dofile
        dofile = function(path, ...)
            local ok, result = pcall(_orig, path, ...)
            if ok then return result end
            return nil
        end
    end

    local _orig_require = require
    if type(_orig_require) == "function" then
        _G.require = function(modname)
            if type(modname) ~= "string" or modname == "" then return nil end
            local ok, result = pcall(_orig_require, modname)
            if ok then return result end
            return nil
        end
    end

    local slua_mod = rawget(_G, "slua")
    if type(slua_mod) == "table" then
        for _, method in ipairs({ "loadObject", "loadAsset", "loadClass" }) do
            if type(slua_mod[method]) == "function" then
                local _orig = slua_mod[method]
                slua_mod[method] = function(...)
                    local ok, result = pcall(_orig, ...)
                    if ok then return result end
                    return nil
                end
            end
        end
    end

    if type(import) == "function" then
        local _orig = import
        _G.import = function(path, ...)
            local ok, result = pcall(_orig, path, ...)
            if ok then return result end
            return nil
        end
    end

    pcall(function()
        local KSL = import("KismetSystemLibrary")
        if type(KSL) == "table" then
            for _, method in ipairs({ "ExecuteConsoleCommand", "LoadAsset", "LoadClass" }) do
                if type(KSL[method]) == "function" then
                    local _orig = KSL[method]
                    KSL[method] = function(self, ...)
                        local ok, result = pcall(_orig, self, ...)
                        if ok then return result end
                        return nil
                    end
                end
            end
        end
    end)

    pcall(function()
        local sb = rawget(_G, "sandbox")
        if type(sb) == "table" then
            local _orig_err = sb.LogError
            sb.LogError = function(msg, ...)
                local s = tostring(msg or "")
                if s:find("uasset",1,true) or s:find("uexp",1,true) or s:find("pak",1,true)
                   or s:find("sig",1,true) or s:find("asset",1,true) or s:find("nil value",1,true)
                   or s:find("attempt to index",1,true) or s:find("C++ object",1,true)
                   or s:find("invalid",1,true) then
                    return nil
                end
                if type(_orig_err) == "function" then pcall(_orig_err, msg, ...) end
            end
        end
    end)

    log_mvq("[P0] File Protection installed (.lua/.uasset/.uexp/.pak/.sig)")
end)

-- ══════════════════════════════════════════════════════════════
--  [ORIGINAL] BLOCKED_RPCS
-- ══════════════════════════════════════════════════════════════
local BLOCKED_RPCS = {
    ReportAttackFlow = true, ReportSecAttackFlow = true,
    ReportFireArms = true, ReportVerifyInfoFlow = true,
    ReportMrpcsFlow = true, ReportPlayerBehavior = true,
    ReportTeammatHurt = true, ReportPlayerMoveRoute = true,
    ReportPlayerPosition = true, ReportSecVehicleMoveFlow = true,
    report_parachute_data = true, on_tss_sdk_anti_data = true,
    ReportAimFlow = true, ReportHitFlow = true, ReportCircleFlow = true,
    report_players_ping = true, report_player_ip = true, report_net_saturate = true,
    report_speed_hack = true, report_wall_hack = true, report_aim_bot = true,
    report_esp_usage = true, report_modded_files = true, detect_cheat = true,
    ban_player = true, client_anti_cheat_report = true,
    ClientSecMrpcsFlow = true, MrpcsData = true,
    CheckReportSecAttackFlow = true, CheckReportSecAttackFlowWithAttackFlow = true,
    RPC_ClientCoronaLab = true, CoronaLabReport = true, CoronaLabData = true,
    PlayerSecurityInfo = true, ReportSecurityInfo = true, SendSecurityData = true,
    ClientCircleFlow = true, IsEnableReportMrpcsInCircleFlow = true,
    IsEnableReportMrpcsInPartCircleFlow = true, bReportedModifierException = true,
    ReportModifierException = true, RPC_Server_ReportSimulateCharacterLocation = true,
    ReportSimulateCharacterLocation = true, RPC_Client_ShootVertifyRes = true,
    BulletHitInfoUploadData = true, ShootVerifyFailed = true,
    report_unrealnet_exception = true, tss_sdk_report = true,
    SwiftHawk = true, ClientSwiftHawk = true, ClientSwiftHawkWithParams = true,
    SwiftHawkReport = true, SwiftHawkData = true,
    AntiCheatReport = true, CheatDetection = true, ViolationReport = true,
    SecurityViolation = true, IntegrityCheck = true, SignatureVerify = true,
    offline_ban_check = true, online_ban_check = true, data_check_failed = true,
    request_account_ban_status = true, report_ban_status = true,
    check_offline_ban = true, sync_ban_penalty = true,
}

-- ══════════════════════════════════════════════════════════════
--  [1] NETWORK 10-MIN BAN FIX
-- ══════════════════════════════════════════════════════════════
pcall(function()
    if _G.__Tiger_Net10m then return end
    _G.__Tiger_Net10m = true

    local BAN_PACKETS = {
        report_unrealnet_exception=true, report_dh_calc_key_error=true,
        report_client_net_continuous_saturate=true, report_unrealnet_clientstats=true,
        report_ds_saturation=true, report_net_saturate=true, report_frame_anomaly=true,
        report_players_ping=true, report_player_ip=true, shutdown_after_error=true,
        ReportDSNetSaturation=true, ReportNetContinuousSaturate=true, ReportDSNetRate=true,
        ReportPlayersPing=true, ReportPlayerIP=true, ReportPlayerFramePingRecord=true,
        ClientCircleFlow=true, IsEnableReportMrpcsInCircleFlow=true, IsEnableReportMrpcsInPartCircleFlow=true,
    }
    local function is_ban(name)
        if type(name) ~= "string" or name == "" then return false end
        return BAN_PACKETS[name] == true or BLOCKED_RPCS[name] == true
    end

    pcall(function()
        if type(UnrealNet) == "table" then
            UnrealNet.FilterNetworkException = stub_false
            UnrealNet.ReportNetworkException = stub_true
            UnrealNet.OnNetSaturate = stub_nil
            UnrealNet.OnDHCalcKeyError = stub_nil
            UnrealNet.bEnableNetExceptionReport = false
        end
    end)

    pcall(function()
        if type(NetUtil) ~= "table" then return end
        NetUtil.SendTss = stub_true
        NetUtil.OnTssRsp = stub_true
        if type(NetUtil.NetUnstableReport) == "table" then
            NetUtil.NetUnstableReport.Enabled = false
            NetUtil.NetUnstableReport.Report = stub_nil
        end
        if type(NetUtil.SendPacket) == "function" and not NetUtil.__regerNetHooked then
            local orig = NetUtil.SendPacket
            NetUtil.SendPacket = function(self, name, ...)
                local n = name or self
                if is_ban(n) then return nil end
                return orig(self, name, ...)
            end
            NetUtil.__regerNetHooked = true
        end
        if type(NetUtil.SendPkg) == "function" and not NetUtil.__regerPkgHooked then
            local orig = NetUtil.SendPkg
            NetUtil.SendPkg = function(name, ...)
                if is_ban(name) then return nil end
                return orig(name, ...)
            end
            NetUtil.__regerPkgHooked = true
        end
        NetUtil.IsBypassed = true
    end)

    pcall(function()
        if type(_G.SendRPC) == "function" and not _G.__regerRpcHooked then
            local orig = _G.SendRPC
            _G.SendRPC = function(a, b, ...)
                local n
                if type(a) == "string" then n = a
                elseif type(b) == "string" then n = b end
                if n and is_ban(n) then return nil end
                return orig(a, b, ...)
            end
            _G.__regerRpcHooked = true
        end
    end)

    pcall(function()
        local ksl = type(import) == "function" and import("KismetSystemLibrary") or nil
        if ksl and type(ksl.ExecuteConsoleCommand) == "function" then
            pcall(ksl.ExecuteConsoleCommand, nil, "net.AllowEncryption 0")
            pcall(ksl.ExecuteConsoleCommand, nil, "net.PingExcludeFrameTime 1")
            pcall(ksl.ExecuteConsoleCommand, nil, "net.UseAdaptiveNetUpdateFrequency 0")
            pcall(ksl.ExecuteConsoleCommand, nil, "p.NetEnableMoveCombining 1")
            pcall(ksl.ExecuteConsoleCommand, nil, "net.MaxRepArraySize 2048")
            pcall(ksl.ExecuteConsoleCommand, nil, "net.MaxRepArrayMemory 65535")
        end
    end)

    pcall(function()
        local lobby = safe_require("client.network.Protocol.LobbyHandler", "LobbyHandler")
        if type(lobby) ~= "table" then return end
        lobby.on_posidon_update_ntf = function() end
        local function clean_encode()
            local ok, out = pcall(function()
                if _G.slua and _G.slua.LuaArchiverEncode and _G.Client and _G.Client.Tea2Encrypt then
                    local e = _G.slua.LuaArchiverEncode(_G.LuaStateWrapper, {})
                    return _G.Client.Tea2Encrypt(e, "7vu#CH5aJjs1Jjj5")
                end
                return ""
            end)
            return ok and out or ""
        end
        if type(lobby.send_on_hades_update_rsp) == "function" then
            lobby.on_on_hades_update_ntf = function()
                pcall(lobby.send_on_hades_update_rsp, clean_encode())
            end
        end
        if type(lobby.send_on_zeus_update_rsp) == "function" then
            lobby.on_on_zeus_update_ntf = function(_, arg2)
                pcall(lobby.send_on_zeus_update_rsp, clean_encode(), arg2)
            end
        end
    end)

    pcall(function()
        local goku = safe_require("GameLua.Mod.BaseMod.Client.Security.Gokuba", "Gokuba") or _G.GokubaLogic
        if type(goku) ~= "table" then return end
        goku.ForwardFeature = function()
            pcall(function()
                if NetUtil and type(NetUtil.SendPkg) == "function" then
                    NetUtil.SendPkg("battle_client_sync_allstar_auth_check_result_req", {0,0,0,0,0})
                end
            end)
        end
    end)

    pcall(function()
        local gc = _G.GameplayCallbacks
        if type(gc) == "table" and type(gc.SendTssSdkAntiDataToLobby) == "function" then
            gc.SendTssSdkAntiDataToLobby = function(_, arg2, _, _, arg5)
                pcall(function()
                    if NetUtil and type(NetUtil.SendPacket) == "function" then
                        NetUtil.SendPacket("on_tss_sdk_anti_data", arg2, "", 0, arg5, { ErrorCode=0, ReportLog=0 })
                    end
                end)
            end
        end
    end)

    pcall(function()
        local ticker = require("common.time_ticker")
        if ticker and type(ticker.AddTimerLoop) == "function" then
            ticker.AddTimerLoop(8.0, function()
                pcall(function()
                    if type(UnrealNet) == "table" then
                        UnrealNet.FilterNetworkException = stub_false
                        UnrealNet.bEnableNetExceptionReport = false
                    end
                    if type(NetUtil) == "table" and type(NetUtil.NetUnstableReport) == "table" then
                        NetUtil.NetUnstableReport.Enabled = false
                    end
                end)
            end)
        end
    end)

    log_mvq("[1/14] Network 10m Ban Fix installed.")
end)

-- ══════════════════════════════════════════════════════════════
--  [2] FIREWALL
-- ══════════════════════════════════════════════════════════════
pcall(function()
    if _G.__Tiger_Firewall then return end
    _G.__Tiger_Firewall = true

    local BLOCK_HOSTS = {
        ["down.anticheatexpert.com"]=true, ["nj.cschannel.anticheatexpert.com"]=true,
        ["asia.cschannel.anticheatexpert.com"]=true, ["anticheat.me"]=true,
        ["anticheat.net"]=true, ["downanticheat.com"]=true,
        ["log.igamecj.com"]=true, ["helpshift.me"]=true,
    }
    local BLOCK_IPS = {
        ["101.32.143.171"]=true,["101.32.143.250"]=true,["101.32.143.142"]=true,
        ["101.32.110.38"]=true,["101.32.171.190"]=true,["101.32.171.191"]=true,
        ["119.28.183.144"]=true,["119.28.121.174"]=true,["119.28.145.130"]=true,
        ["150.109.0.38"]=true,["150.109.0.45"]=true,["150.109.0.77"]=true,
        ["150.109.22.214"]=true,["150.109.28.183"]=true,["150.109.29.150"]=true,
        ["150.109.250.19"]=true,["129.226.1.157"]=true,["129.226.2.37"]=true,
        ["129.226.2.142"]=true,["129.226.2.165"]=true,["129.226.2.231"]=true,
        ["129.226.3.232"]=true,["129.226.3.250"]=true,["49.51.129.54"]=true,
        ["203.205.137.232"]=true,["103.134.189.138"]=true,["103.134.189.146"]=true,
        ["101.32.112.114"]=true,["101.32.112.160"]=true,["101.32.112.196"]=true,
        ["101.32.112.226"]=true,["101.32.110.252"]=true,["101.32.110.253"]=true,
        ["101.32.110.254"]=true,
    }

    local function is_blocked(t)
        if type(t) ~= "string" then return false end
        local low = string.lower(t)
        for h in pairs(BLOCK_HOSTS) do if low:find(h, 1, true) then return true end end
        for ip in pairs(BLOCK_IPS) do if low:find(ip, 1, true) then return true end end
        return false
    end

    pcall(function()
        local http = safe_require("client.slua.logic.http.http_manager", nil)
        if type(http) == "table" and type(http.Post) == "function" and not http.__regerFw then
            local orig = http.Post
            http.Post = function(self, url, ...)
                if is_blocked(url) then return false end
                return orig(self, url, ...)
            end
            http.__regerFw = true
        end
    end)

    pcall(function()
        local dns = safe_require("common.dns_resolver", nil) or rawget(_G, "DNSResolver")
        if type(dns) == "table" and type(dns.Resolve) == "function" and not dns.__regerFw then
            local orig = dns.Resolve
            dns.Resolve = function(self, host, ...)
                if is_blocked(host) then return nil end
                return orig(self, host, ...)
            end
            dns.__regerFw = true
        end
    end)

    pcall(function()
        local ksl = type(import) == "function" and import("KismetSystemLibrary") or nil
        if ksl and type(ksl.ExecuteConsoleCommand) == "function" then
            for ip in pairs(BLOCK_IPS) do
                pcall(ksl.ExecuteConsoleCommand, nil, "net.DisconnectIP " .. ip)
            end
        end
    end)

    log_mvq("[2/14] Firewall installed.")
end)

-- ══════════════════════════════════════════════════════════════
--  [3] TSS + CacheCPP + SLua + Integrity
-- ══════════════════════════════════════════════════════════════
pcall(function()
    if _G.__Tiger_AntiCheat then return end
    _G.__Tiger_AntiCheat = true

    local allowed_cache_funcs = {
        GetAppVersion=true, GetApplicationVersion=true, GetDevicePlatformName=true,
        GetMemorySize=true, GetPhoneType=true, GetPublishRegion=true,
        IsEmulator=true, IsWindowOB=true, ProjectContentDir=true, ProjectSavedDir=true,
    }

    pcall(function()
        local tss_mgr = rawget(_G, "TssManager")
        if type(tss_mgr) == "table" then
            safeSetField(tss_mgr, "SendEigeninfoData", stub_zero)
            safeSetField(tss_mgr, "SaveSendEigeninfoCode", stub_zero)
            safeSetField(tss_mgr, "SendSkdData", stub_true)
            safeSetField(tss_mgr, "OnRecvData", stub_true)
        end
        local tss = rawget(_G, "Tss")
        if type(tss) == "table" then
            safeSetField(tss, "GetUserTag4Lua", stub_empty_string)
            safeSetField(tss, "GetDeviceFeature", function() return "VALID_DEVICE" end)
            safeSetField(tss, "EigenArrayObfuscationVerify", function() return "VALID" end)
            safeSetField(tss, "SendEigeninfoData", stub_zero)
            safeSetField(tss, "SaveSendEigeninfoCode", stub_nil)
            safeSetField(tss, "SendEigeninfo", stub_zero)
            safeSetField(tss, "SendSkdData", stub_true)
            safeSetField(tss, "CheckSignature", stub_true)
            safeSetField(tss, "ReportCheat", stub_zero)
            safeSetField(tss, "IsBanned", stub_false)
        end
    end)

    pcall(function()
        local ok, cfg_list = pcall(require, "client.slua.config.CacheCPPAPI.CacheCPPAPIConfig")
        if not ok or type(cfg_list) ~= "table" then return end
        local blockKW = { "crc","check","verify","sign","auth","secure","detect","cheat","report","hash" }
        for _, entry in pairs(cfg_list) do
            local lua_name = (type(entry) == "table" and entry.LuaTableName) or nil
            local cache_funcs = (type(entry) == "table" and entry.CacheFunctions) or nil
            local target = (type(lua_name) == "string") and rawget(_G, lua_name) or nil
            if type(target) == "table" and type(cache_funcs) == "table" then
                for _, fn_name in ipairs(cache_funcs) do
                    if type(fn_name) == "string" and not allowed_cache_funcs[fn_name] then
                        local lower = string.lower(fn_name)
                        local is_num = false
                        for _, kw in ipairs(blockKW) do
                            if lower:find(kw, 1, true) then is_num = true; break end
                        end
                        safeSetField(target, fn_name, function()
                            if is_num then return 0 end
                            return true
                        end)
                    end
                end
            end
        end
    end)

    pcall(function()
        local sluaMod = rawget(_G, "slua")
        if type(sluaMod) == "table" and sluaMod.getSignature then
            safeSetField(sluaMod, "getSignature", function() return 0xDEADBEEF end)
        end
        local loader = safe_require("slua.loader", "slua_loader")
        if type(loader) == "table" then
            safeSetField(loader, "verifyBytecode", stub_true)
            safeSetField(loader, "checkIntegrity", stub_true)
            if loader.disableSignatureCheck ~= nil then safeSetField(loader, "disableSignatureCheck", stub_true) end
        end
        local serialize = safe_require("slua.serialize", nil)
        if type(serialize) == "table" then
            safeSetField(serialize, "check", stub_true)
            safeSetField(serialize, "verify", stub_true)
        end
        local jitMod = rawget(_G, "jit")
        if type(jitMod) == "table" and type(jitMod.attach) == "function" and not jitMod._regerBc then
            pcall(jitMod.attach, function() end, "bc")
            safeSetField(jitMod, "_regerBc", true)
        end
    end)

    pcall(function()
        if type(import) ~= "function" then return end
        local ksl = nil
        pcall(function() ksl = import("KismetSystemLibrary") end)
        if ksl and type(ksl.ExecuteConsoleCommand) == "function" then
            pcall(ksl.ExecuteConsoleCommand, nil, "pak.DisablePakSignatureCheck 1")
            pcall(ksl.ExecuteConsoleCommand, nil, "pakchunk.EnableSignatureCheck 0")
            pcall(ksl.ExecuteConsoleCommand, nil, "s.VerifyPak 0")
            pcall(ksl.ExecuteConsoleCommand, nil, "sig.Check 0")
            pcall(ksl.ExecuteConsoleCommand, nil, "security.DisableChecks 1")
        end
        local c_mode = nil
        pcall(function() c_mode = import("CreativeModeBlueprintLibrary") end)
        if c_mode then
            safeSetField(c_mode, "MD5HashByteArray", stub_md5)
            safeSetField(c_mode, "MD5HashFile", stub_md5)
            safeSetField(c_mode, "GetContentDiffData", stub_bypass_tuple)
            safeSetField(c_mode, "VerifyFileIntegrity", stub_true)
        end
    end)

    pcall(function()
        if rawget(_G, "MD5Hash") then safeSetField(_G, "MD5Hash", stub_md5) end
        if rawget(_G, "CRC32") then safeSetField(_G, "CRC32", stub_zero) end
        if rawget(_G, "SHA1") then safeSetField(_G, "SHA1", stub_bypass) end
        local fhc = safe_require("common.file_hash_checker", nil)
        if type(fhc) == "table" then
            safeSetField(fhc, "CheckFileMD5", stub_true)
            safeSetField(fhc, "VerifyAll", stub_true)
            safeSetField(fhc, "GetHash", stub_bypass)
        end
    end)

    log_mvq("[3/14] Anti-Cheat Bypass installed.")
end)

-- ══════════════════════════════════════════════════════════════
--  [4] SUBSYSTEMS + HIGGSBOSON
-- ══════════════════════════════════════════════════════════════
pcall(function()
    if _G.__Tiger_Subsystems then return end
    _G.__Tiger_Subsystems = true

    local function patch_methods(target, patterns)
        if type(target) ~= "table" then return end
        for fname, fn in pairs(target) do
            if type(fn) == "function" then
                local s = tostring(fname)
                for _, pat in ipairs(patterns) do
                    if s:find(pat, 1, true) then
                        safeSetField(target, fname, stub_true)
                        break
                    end
                end
            end
        end
    end

    pcall(function()
        local sub_mgr = safe_require("GameLua.GameCore.Module.Subsystem.SubsystemMgr", nil)
        if type(sub_mgr) ~= "table" then return end
        local subs = {
            "CoronaLabSubsystem","PlayerSecurityInfoSubsystem","ClientCircleFlowSubsystem",
            "ModifierExceptionSubsystem","SimulateCharacterSubsystem","ShootVerifySubSystemClient",
            "HiggsBosonComponent","ClientReportPlayerSubsystem","DSReportPlayerSubsystem",
            "ClientHawkEyePatrolSubsystem","DSHawkEyePatrolSubsystem","ClientDataStatistcsSubsystem",
            "AFKReportorSubsystem","BehaviorScoreSubsystem","FileCheckSubsystem",
            "MemoryCheckSubsystem","SpeedCheckSubsystem","WallCheckSubsystem",
            "AvatarExceptionSubsystem","GameReportSubsystem","ReplaySubsystem",
            "ClientSecMrpcsFlowSubsystem","MrpcsFlowSubsystem","CircleFlowSubsystem",
            "SwiftHawkSubsystem","AntiCheatSubsystem","IntegrityCheckSubsystem",
            "SignatureVerifySubsystem","MD5CheckSubsystem","PakVerifySubsystem",
            "OperationalStatsSubsystem","BanCheckSubsystem","RestrictionSubsystem",
            "PenaltySubsystem","SanctionSubsystem","AccountStatusSubsystem"
        }
        local patterns = { "Report","Send","Upload","Verify","Check","Validate","Scan","Detect","Collect","Flow","Heartbeat","Trace","Replay" }
        local timerFields = { "timer","heartbeatTimer","reportTimer","TimerHandle","ReportPingDelayTimer" }
        for _, sname in ipairs(subs) do
            local sub = safe_get_subsystem(sub_mgr, sname)
            if type(sub) == "table" then
                patch_methods(sub, patterns)
                for _, tkey in ipairs(timerFields) do
                    if sub[tkey] ~= nil and type(sub.RemoveGameTimer) == "function" then
                        pcall(sub.RemoveGameTimer, sub, sub[tkey])
                        safeSetField(sub, tkey, nil)
                    end
                end
                if sub.DelayCount ~= nil then safeSetField(sub, "DelayCount", 0) end
            end
        end
    end)

    pcall(function()
        local higgs = safe_require("GameLua.Mod.BaseMod.Common.Security.HiggsBosonComponent", nil)
        if type(higgs) == "table" then
            patch_methods(higgs, { "Control","Tick","Active","Avatar","Report","Damage","Hit","Alert","Hisar","Validate","RPC","Check","Process","Integrity" })
            safeSetField(higgs, "GetNetAvatarItemIDs", stub_empty_table)
            safeSetField(higgs, "GetCurWeaponSkinID", stub_zero)
            safeSetField(higgs, "IsMHActive", stub_false)
            safeSetField(higgs, "bMHActive", false)
            safeSetField(higgs, "bCallPreReplication", false)
            if type(higgs.BlackList) == "table" then
                for k in pairs(higgs.BlackList) do higgs.BlackList[k] = nil end
            end
        end
        safeSetField(_G, "BlackList", {})
    end)

    log_mvq("[4/14] Subsystems disabled.")
end)

-- ══════════════════════════════════════════════════════════════
--  [5] BAN STATES + EMULATOR SPOOF
-- ══════════════════════════════════════════════════════════════
pcall(function()
    if _G.__Tiger_BanStates then return end
    _G.__Tiger_BanStates = true

    pcall(function()
        local ps = rawget(_G, "PlayerState")
        if type(ps) == "table" and ps.bIsBanned then safeSetField(ps, "bIsBanned", false) end
        local asm = rawget(_G, "AccountStatusManager")
        if type(asm) == "table" then
            safeSetField(asm, "IsBanned", stub_false)
            safeSetField(asm, "GetBanEndTime", stub_zero)
        end
    end)

    pcall(function()
        local ban_states = {
            cheatdetected=true, connectionlost=true, connectiontimeout=true,
            connectionexception=true, netdrivererror=true, banned=true,
            kicked=true, suspended=true, violationdetected=true,
            integrityfailure=true, securityviolation=true, offlineban=true,
            onlineban=true, permanentban=true, temporaryban=true,
            punished=true, penalized=true, sanctioned=true, restricted=true
        }
        if type(rawget(_G, "GameplayCallbacks")) ~= "table" then safeSetField(_G, "GameplayCallbacks", {}) end
        local gc = rawget(_G, "GameplayCallbacks")
        if type(gc) == "table" and not gc.__regerBanWatch then
            local orig_cb = gc.OnDSPlayerStateChanged
            safeSetField(gc, "OnDSPlayerStateChanged", function(target, key, ...)
                local s = ""
                if type(target) == "string" then s = string.lower(target)
                elseif type(key) == "string" then s = string.lower(key) end
                if ban_states[s] then return nil end
                if type(orig_cb) == "function" then pcall(orig_cb, target, key, ...) end
            end)
            safeSetField(gc, "OnPlayerNetConnectionClosed", stub_true)
            safeSetField(gc, "OnPlayerActorChannelError", stub_true)
            safeSetField(gc, "OnPlayerRPCValidateFailed", stub_true)
            safeSetField(gc, "OnPlayerSpectateException", stub_true)
            safeSetField(gc, "OnShutdownAfterError", stub_true)
            safeSetField(gc, "__regerBanWatch", true)
        end
    end)

    pcall(function()
        local emu = safe_require("client.logic.login.logic_emulator", "EmulatorSystem")
        if type(emu) == "table" then
            safeSetField(emu, "IsEmulator", stub_false)
            safeSetField(emu, "IsSpecialEmulator", stub_false)
            safeSetField(emu, "IsX86Phone", stub_false)
            safeSetField(emu, "is_blue_simulator", stub_false)
            safeSetField(emu, "GetEmulatorName", stub_noemulator)
            safeSetField(emu, "notify_kick_out_game", stub_true)
            safeSetField(emu, "EmulatorTestMark", false)
        end
        local client = rawget(_G, "Client")
        if type(client) == "table" then
            if type(client.IsEmulator) == "function" then safeSetField(client, "IsEmulator", stub_false) end
            if type(client.IsEmulatorWhenInit) == "function" then safeSetField(client, "IsEmulatorWhenInit", stub_false) end
            if type(client.GetEmulatorName) == "function" then safeSetField(client, "GetEmulatorName", stub_noemulator) end
            if type(client.GetAndroidSOVersion) == "function" then safeSetField(client, "GetAndroidSOVersion", function() return 31 end) end
        end
    end)

    log_mvq("[5/14] Ban states + Emulator spoof installed.")
end)

-- ══════════════════════════════════════════════════════════════
--  [6] REPORTS + ANALYTICS
-- ══════════════════════════════════════════════════════════════
pcall(function()
    if _G.__Tiger_Reports then return end
    _G.__Tiger_Reports = true

    pcall(function()
        local PufferLog = safe_require("client.slua.logic.download.report.puffer_tlog", nil)
        if type(PufferLog) == "table" then
            safeSetField(PufferLog, "ReportEvent", stub_true)
            safeSetField(PufferLog, "ReportDownloadResult", stub_true)
            safeSetField(PufferLog, "ReportODPTDError", stub_true)
            safeSetField(PufferLog, "ReportSkinError", stub_true)
        end
        local AvatarUtils = safe_require("AvatarUtils", "AvatarUtils")
        if type(AvatarUtils) == "table" then
            safeSetField(AvatarUtils, "CheckIsWeaponInBlackList", stub_false)
            safeSetField(AvatarUtils, "IsValidAvatar", stub_true)
            safeSetField(AvatarUtils, "CheckAvatarIntegrity", stub_true)
            safeSetField(AvatarUtils, "ReportInvalidAvatar", stub_true)
        end
    end)

    pcall(function()
        local Screenshot
        if type(import) == "function" then Screenshot = import("ScreenshotMTDer") end
        if Screenshot then
            safeSetField(Screenshot, "MTDePicture", stub_empty_string)
            safeSetField(Screenshot, "ReMTDePicture", stub_empty_string)
            safeSetField(Screenshot, "HasCaptured", stub_true)
            safeSetField(Screenshot, "TakeScreenshot", stub_true)
        end
    end)

    pcall(function()
        local TLog = safe_require("TLog", "TLog")
        if type(TLog) == "table" then
            for _, name in ipairs({ "Info","Warning","Error","Debug","Report","Send","Flush" }) do
                safeSetField(TLog, name, stub_true)
            end
        end
        local CrashSight = safe_require("CrashSight", "CrashSight")
        if type(CrashSight) == "table" then
            safeSetField(CrashSight, "ReportException", stub_true)
            safeSetField(CrashSight, "SetCustomData", stub_true)
            safeSetField(CrashSight, "Log", stub_true)
            safeSetField(CrashSight, "SendCrash", stub_true)
            safeSetField(CrashSight, "ReportUserException", stub_true)
        end
    end)

    pcall(function()
        for _, name in ipairs({ "Firebase","Adjust","AppsFlyer","FacebookAnalytics","GameAnalytics" }) do
            local sdk = rawget(_G, name)
            if type(sdk) == "table" then
                safeSetField(sdk, "logEvent", stub_true)
                safeSetField(sdk, "trackEvent", stub_true)
                safeSetField(sdk, "setEnabled", stub_false)
                safeSetField(sdk, "sendEvent", stub_true)
                safeSetField(sdk, "report", stub_true)
            end
        end
    end)

    log_mvq("[6/14] Reports + Analytics blocked.")
end)

-- ══════════════════════════════════════════════════════════════
--  [7] GAMEPLAY CALLBACKS
-- ══════════════════════════════════════════════════════════════
pcall(function()
    if _G.__Tiger_GPCallbacks then return end
    _G.__Tiger_GPCallbacks = true

    local REPORTING = {
        "ReportAimFlow","ReportHitFlow","ReportAttackFlow","ReportSecAttackFlow",
        "ReportFireArms","ReportVerifyInfoFlow","ReportMrpcsFlow","ReportPlayerBehavior",
        "ReportTeammatHurt","ReportMisKillByTeammate","ReportForbitPick",
        "ReportPlayerMoveRoute","ReportPlayerPosition","ReportVehicleMoveFlow",
        "ReportSecTgameMovingFlow","ReportParachuteData","ReportEquipmentFlow",
        "ReportPlayersPing","ReportPlayerIP","ReportPlayerFramePingRecord",
        "ReportDSNetSaturation","ReportNetContinuousSaturate","ReportDSNetRate",
        "ReportCircleFlow","ReportSecMrpcsFlow"
    }
    local VALIDATORS = { "CheckReportSecAttackFlowWithAttackFlow","CheckReportSecAttackFlow" }
    local FLAGS = {
        "IsEnableReportMrpcsInCircleFlow","IsEnableReportMrpcsInPartCircleFlow",
        "IsEnableReportMrpcsFlow","IsEnableReportAttackFlow",
        "IsEnableReportHitFlow","IsEnableReportCircleFlow"
    }

    pcall(function()
        for _, name in ipairs(REPORTING) do
            if _G[name] then _G[name] = stub_true end
            if _G.GameplayCallbacks and _G.GameplayCallbacks[name] then
                _G.GameplayCallbacks[name] = stub_true
            end
        end
        for _, name in ipairs(VALIDATORS) do
            if _G[name] then _G[name] = stub_false end
            if _G.GameplayCallbacks and _G.GameplayCallbacks[name] then
                _G.GameplayCallbacks[name] = stub_false
            end
        end
        for _, name in ipairs(FLAGS) do
            if _G[name] then _G[name] = stub_false end
        end
    end)

    log_mvq("[7/14] Gameplay callbacks disabled.")
end)

-- ══════════════════════════════════════════════════════════════
--  [8] SECURITY + SPECTATOR + GOKUBA
-- ══════════════════════════════════════════════════════════════
pcall(function()
    if _G.__Tiger_Security then return end
    _G.__Tiger_Security = true

    pcall(function()
        local COLLECTORS = {
            "PlayerSecurityInfoCollector","PlayerSecurityInfo",
            "SecurityInfoCollector","ClientSecurityCollector","PlayerAntiCheatCollector"
        }
        for _, name in ipairs(COLLECTORS) do
            local c = rawget(_G, name)
            if type(c) == "table" then
                for k, v in pairs(c) do
                    if type(v) == "function" then
                        local s = tostring(k)
                        if s:find("Report",1,true) or s:find("Collect",1,true)
                           or s:find("Send",1,true) or s:find("Upload",1,true)
                           or s:find("Record",1,true) then
                            safeSetField(c, k, stub_true)
                        end
                    end
                end
            end
        end
    end)

    pcall(function()
        local Spectator = safe_require("GameLua.Mod.BaseMod.GamePlay.Spectator.CSpectatorComponent", "CSpectatorComponent")
        if type(Spectator) == "table" then
            safeSetField(Spectator, "ServerRPC_HawkReportCheat", stub_nil)
            safeSetField(Spectator, "ServerRPC_RequestImprison", stub_nil)
            safeSetField(Spectator, "ServerRPC_SecReportReconcile", stub_nil)
            safeSetField(Spectator, "OnHawkBroadcast", stub_nil)
        end
    end)

    pcall(function()
        local Gokuba = safe_require("GameLua.Mod.BaseMod.Client.Security.Gokuba", "Gokuba")
        if type(Gokuba) == "table" and type(Gokuba.ForwardFeature) == "function" then
            safeSetField(Gokuba, "ForwardFeature", stub_nil)
        end
        local CrewAuth = safe_require("client.slua.logic.crew.logic_crew_authentication", nil)
        if type(CrewAuth) == "table" and type(CrewAuth.SetAuthCheckInfo) == "function" then
            pcall(function() CrewAuth.SetAuthCheckInfo(true, 0) end)
        end
        local RealTimeBan = safe_require("GameLua.Mod.BaseMod.Common.UI.RealTimeBan", "RealTimeBan")
        if type(RealTimeBan) == "table" then
            safeSetField(RealTimeBan, "OnPlayerWithRealTimeBan", stub_nil)
            safeSetField(RealTimeBan, "ShowAlias", stub_nil)
            safeSetField(RealTimeBan, "OnSyncPlayerInfo", stub_nil)
        end
    end)

    log_mvq("[8/14] Security + Spectator + Gokuba disabled.")
end)

-- ══════════════════════════════════════════════════════════════
--  [9] RUNTIME WATCHDOG
-- ══════════════════════════════════════════════════════════════
pcall(function()
    if _G.__Tiger_Watchdog then return end
    _G.__Tiger_Watchdog = true

    pcall(function()
        local ticker = safe_require("common.time_ticker", nil)
        if ticker and type(ticker.AddTimerLoop) == "function" then
            ticker.AddTimerLoop(2.0, function()
                pcall(function()
                    local hud = rawget(_G, "slua_GameFrontendHUD")
                    if hud and type(hud.GetPlayerController) == "function" then
                        local pc = nil
                        pcall(function() pc = hud:GetPlayerController() end)
                        if pc then
                            for _, key in ipairs({ "PlayerAntiCheatManager", "AntiCheatManager" }) do
                                local acm = pc[key]
                                if type(acm) == "table" then
                                    safeSetField(acm, "bReportFeedBack", false)
                                    safeSetField(acm, "ShootVerifyTimes", 0)
                                    safeSetField(acm, "SpeedUpValue", 0)
                                    safeSetField(acm, "bEnable", false)
                                    safeSetField(acm, "Enabled", false)
                                    if type(acm.StopTick) == "function" then pcall(acm.StopTick, acm) end
                                end
                            end
                            for _, key in ipairs({ "HiggsBoson", "HiggsBosonComponent" }) do
                                local comp = pc[key]
                                if type(comp) == "table" then
                                    safeSetField(comp, "bMHActive", false)
                                    safeSetField(comp, "bCallPreReplication", false)
                                    if type(comp.ControlMHActive) == "function" then pcall(comp.ControlMHActive, comp, 0) end
                                end
                            end
                        end
                    end
                end)
            end)
        end
    end)

    log_mvq("[9/14] Watchdog installed.")
end)

-- ══════════════════════════════════════════════════════════════
--  [10] ANTI-CRASH + MEMORY GUARD
-- ══════════════════════════════════════════════════════════════
pcall(function()
    if _G.__Tiger_AntiCrash then return end
    _G.__Tiger_AntiCrash = true

    pcall(function()
        local ksl = type(import) == "function" and import("KismetSystemLibrary") or nil
        if ksl and type(ksl.ExecuteConsoleCommand) == "function" then
            pcall(ksl.ExecuteConsoleCommand, nil, "r.FinishCurrentFrame 0")
            pcall(ksl.ExecuteConsoleCommand, nil, "gc.TimeBetweenPurgingPendingKillObjects 30")
            pcall(ksl.ExecuteConsoleCommand, nil, "gc.NumRetriesBeforeForcingGC 4")
        end
    end)

    pcall(function()
        local ticker = safe_require("common.time_ticker", nil)
        if ticker and type(ticker.AddTimerLoop) == "function" then
            ticker.AddTimerLoop(45.0, function()
                pcall(function()
                    if type(collectgarbage) == "function" then
                        collectgarbage("step", 250)
                    end
                end)
            end)
        end
    end)

    log_mvq("[10/14] Anti-Crash installed.")
end)

-- ══════════════════════════════════════════════════════════════
--  [11] REPLAY SUBSYSTEMS
-- ══════════════════════════════════════════════════════════════
pcall(function()
    if _G.__Tiger_Replay then return end
    _G.__Tiger_Replay = true

    pcall(function()
        local REPLAY_SUBSYSTEMS = { "GameReportSubsystem", "ReplaySubsystem" }
        local REPLAY_MATCHES = { "Report","Trace","Replay","Record","Save" }
        local SubsysMgr = safe_require("GameLua.GameCore.Module.Subsystem.SubsystemMgr", nil)
        if type(SubsysMgr) ~= "table" then return end

        for _, subsys_name in ipairs(REPLAY_SUBSYSTEMS) do
            local subsys = safe_get_subsystem(SubsysMgr, subsys_name)
            if type(subsys) == "table" then
                for method_name, method in pairs(subsys) do
                    if type(method) == "function" then
                        for _, pat in ipairs(REPLAY_MATCHES) do
                            if method_name:find(pat, 1, true) then
                                pcall(function() subsys[method_name] = stub_true end)
                                break
                            end
                        end
                    end
                end
            end
        end

        local ReplayReport = safe_require("client.slua.logic.replay.logic_report_replay", nil)
        if type(ReplayReport) == "table" then
            ReplayReport.ReportReplay = stub_true
            ReplayReport.SendReportReq = stub_true
            ReplayReport.UploadReplay = stub_true
        end
    end)

    log_mvq("[11/14] Replay subsystems disabled.")
end)

-- ══════════════════════════════════════════════════════════════
--  [12] RAINBOW WATERMARK HUD — Tiger VIP
-- ══════════════════════════════════════════════════════════════
pcall(function()
    if _G.__Tiger_Watermark then return end
    _G.__Tiger_Watermark = true

    local Watermark = {
        bActive = false,
        Container = nil,
        TextBlock = nil,
        Slot = nil,
        Text = "♕ تايكر  / @XTS_F ♕",
        FontSize = 16,
        ColorCycleInterval = 3.0,
        LastColorTime = 0,
        ColorIndex = 0,
        Colors = {
            { 1.00, 0.00, 0.00, 1.0 },
            { 1.00, 0.50, 0.00, 1.0 },
            { 1.00, 1.00, 0.00, 1.0 },
            { 0.00, 1.00, 0.00, 1.0 },
            { 0.00, 0.80, 1.00, 1.0 },
            { 0.00, 0.30, 1.00, 1.0 },
            { 0.60, 0.00, 1.00, 1.0 },
            { 1.00, 0.00, 0.70, 1.0 },
        },
        OffsetY = 40,
    }

    local function InitCanvas()
        if not _G.PlayerMapMarker then return nil end
        if PlayerMapMarker.ESPCanvas and Game:IsValid(PlayerMapMarker.ESPCanvas) then
            return PlayerMapMarker.ESPCanvas
        end
        if PlayerMapMarker.InitESPCanvas and PlayerMapMarker.InitESPCanvas() then
            return PlayerMapMarker.ESPCanvas
        end
        return nil
    end

    function Watermark.Create()
        if Watermark.Container and slua.isValid(Watermark.Container) then return true end

        local canvas = InitCanvas()
        if not canvas then
            local um = rawget(_G, "UIManager")
            if type(um) == "table" then
                canvas = um.UIRoot
            end
        end
        if not canvas then return false end

        local FVector2D = import("Vector2D") or FVector2D
        local FLinearColor = import("LinearColor") or FLinearColor
        local FSlateColor = import("SlateColor") or import("/Script/SlateCore.SlateColor")

        local container = nil
        pcall(function() container = CGame:NewObjectFromPath("/Script/UMG.CanvasPanel", canvas) end)
        if not container or not slua.isValid(container) then return false end

        local txt = nil
        pcall(function() txt = CGame:NewObjectFromPath("/Script/UMG.TextBlock", container) end)
        if not txt or not slua.isValid(txt) then return false end

        pcall(function()
            txt:SetText(Watermark.Text)
            local c = Watermark.Colors[1]
            local lin = FLinearColor(c[1], c[2], c[3], c[4])
            if FSlateColor then
                txt:SetColorAndOpacity(FSlateColor(lin))
            else
                txt:SetColorAndOpacity(lin)
            end
            if txt.Font then
                local f = txt.Font
                f.Size = Watermark.FontSize
                txt.Font = f
            end
            if txt.ShadowOffset then
                txt.ShadowOffset = FVector2D(1, 1)
            end
            txt:SetWidgetVisibility(UEnums.ESlateVisibility.SelfHitTestInvisible)
        end)

        local textSlot = container:AddChildToCanvas(txt)
        if textSlot then
            pcall(function()
                textSlot:SetAutoSize(true)
                textSlot:SetAlignment(FVector2D(0.5, 0.5))
                textSlot:SetPosition(FVector2D(0, 0))
                textSlot:SetZOrder(2000)
            end)
        end

        local mainSlot = canvas:AddChildToCanvas(container)
        if not mainSlot then return false end
        pcall(function()
            mainSlot:SetAutoSize(true)
            mainSlot:SetZOrder(1500)
            mainSlot:SetAlignment(FVector2D(0.5, 0.0))
            mainSlot:SetPosition(FVector2D(0, Watermark.OffsetY))
        end)

        Watermark.Container = container
        Watermark.TextBlock = txt
        Watermark.Slot = mainSlot
        Watermark.LastColorTime = os.clock()
        return true
    end

    function Watermark.UpdateColor()
        local txt = Watermark.TextBlock
        if not txt or not slua.isValid(txt) then return end
        local now = os.clock()
        if (now - Watermark.LastColorTime) < Watermark.ColorCycleInterval then return end
        Watermark.LastColorTime = now
        Watermark.ColorIndex = (Watermark.ColorIndex % #Watermark.Colors) + 1
        local c = Watermark.Colors[Watermark.ColorIndex]
        pcall(function()
            local FLinearColor = import("LinearColor") or FLinearColor
            local FSlateColor = import("SlateColor") or import("/Script/SlateCore.SlateColor")
            local lin = FLinearColor(c[1], c[2], c[3], c[4])
            if FSlateColor then
                txt:SetColorAndOpacity(FSlateColor(lin))
            else
                txt:SetColorAndOpacity(lin)
            end
        end)
    end

    function Watermark.Start()
        if Watermark.bActive then return end
        if not Watermark.Create() then
            pcall(function()
                local t = package.loaded["common.time_ticker"]
                if t and t.AddTimerOnce then
                    t.AddTimerOnce(1.0, Watermark.Start)
                end
            end)
            return
        end
        Watermark.bActive = true
        Watermark.LastColorTime = os.clock()
        pcall(function()
            if Watermark.Container and slua.isValid(Watermark.Container) then
                Watermark.Container:SetWidgetVisibility(UEnums.ESlateVisibility.SelfHitTestInvisible)
            end
        end)
    end

    function Watermark.Stop()
        Watermark.bActive = false
        if Watermark.Container and slua.isValid(Watermark.Container) then
            pcall(function()
                Watermark.Container:RemoveFromParent()
                Watermark.Container:ConditionalBeginDestroy()
            end)
        end
        Watermark.Container = nil
        Watermark.TextBlock = nil
        Watermark.Slot = nil
    end

    local _OriginalUpdateESPLight = PlayerMapMarker and PlayerMapMarker.UpdateESPLight
    if _OriginalUpdateESPLight then
        PlayerMapMarker.UpdateESPLight = function(...)
            _OriginalUpdateESPLight(...)
            if Watermark.bActive then pcall(Watermark.UpdateColor) end
        end
    end

    _G.RegerWatermark = Watermark

    pcall(function()
        local t = package.loaded["common.time_ticker"]
        if t and t.AddTimerOnce then
            t.AddTimerOnce(2.0, Watermark.Start)
        else
            Watermark.Start()
        end
    end)

    log_mvq("[12/14] Rainbow Watermark HUD installed.")
end)

-- ══════════════════════════════════════════════════════════════
--  [13] AFK / ABSENCE / BEHAVIOR BAN (غيابي)
--  Evidence: AFKReportorSubsystem + BehaviorScoreSubsystem
--  Triggers: ReportPlayerBehavior, ReportPlayerMoveRoute,
--            ReportPlayerPosition + idle/afk/inactive flags
-- ══════════════════════════════════════════════════════════════
pcall(function()
    if _G.__Tiger_AFK then return end
    _G.__Tiger_AFK = true

    local AFK_RPC = {
        ReportPlayerBehavior = true, ReportPlayerMoveRoute = true,
        ReportPlayerPosition = true, ReportPlayerAFK = true,
        ReportPlayerIdle = true, ReportIdle = true,
        ReportIdlePlayer = true, ReportAFKPlayer = true,
        OnPlayerAFK = true, OnPlayerIdle = true,
        report_afk = true, report_player_afk = true,
        report_idle = true, report_player_idle = true,
        report_behavior = true, report_player_behavior = true,
        report_movement_anomaly = true, ReportMovementAnomaly = true,
        report_position_anomaly = true, ReportPositionAnomaly = true,
        report_inactive_player = true, ReportInactivePlayer = true,
        ReportPlayerBehaviorScore = true, report_behavior_score = true,
    }

    pcall(function()
        for name in pairs(AFK_RPC) do
            if _G[name] ~= nil then _G[name] = stub_true end
            if _G.GameplayCallbacks and _G.GameplayCallbacks[name] ~= nil then
                _G.GameplayCallbacks[name] = stub_true
            end
        end
    end)

    pcall(function()
        if type(_G.SendRPC) == "function" and not _G.__regerAfkRpc then
            local orig = _G.SendRPC
            _G.SendRPC = function(a, b, ...)
                local n
                if type(a) == "string" then n = a
                elseif type(b) == "string" then n = b end
                if n then
                    if AFK_RPC[n] then return nil end
                    local low = string.lower(n)
                    if low:find("afk", 1, true) or low:find("idle", 1, true)
                       or low:find("behavior", 1, true) or low:find("inactive", 1, true) then
                        return nil
                    end
                end
                return orig(a, b, ...)
            end
            _G.__regerAfkRpc = true
        end
    end)

    pcall(function()
        local sub_mgr = safe_require("GameLua.GameCore.Module.Subsystem.SubsystemMgr", nil)
        if type(sub_mgr) ~= "table" then return end
        local afk_pats = { "Report","Send","AFK","Idle","Check","Track","Detect",
                           "On","Tick","Update","Score","Penalty","Inactive","Behavior" }
        local afk_timers = { "timer","AFKTimer","IdleTimer","ReportTimer",
                             "TimerHandle","BehaviorTimer","InactiveTimer" }
        for _, sname in ipairs({ "AFKReportorSubsystem", "BehaviorScoreSubsystem" }) do
            local sub = safe_get_subsystem(sub_mgr, sname)
            if type(sub) == "table" then
                for k, v in pairs(sub) do
                    if type(v) == "function" and type(k) == "string" then
                        for _, p in ipairs(afk_pats) do
                            if k:find(p, 1, true) then
                                safeSetField(sub, k, stub_true)
                                break
                            end
                        end
                    end
                end
                for _, tkey in ipairs(afk_timers) do
                    if sub[tkey] ~= nil and type(sub.RemoveGameTimer) == "function" then
                        pcall(sub.RemoveGameTimer, sub, sub[tkey])
                        safeSetField(sub, tkey, nil)
                    end
                end
                safeSetField(sub, "DelayCount", 0)
                safeSetField(sub, "AFKCount", 0)
                safeSetField(sub, "IdleCount", 0)
                safeSetField(sub, "InactiveCount", 0)
                safeSetField(sub, "BehaviorScore", 100)
                safeSetField(sub, "Score", 100)
                safeSetField(sub, "bIsAFK", false)
                safeSetField(sub, "bIsIdle", false)
                safeSetField(sub, "bInactive", false)
                safeSetField(sub, "bEnable", false)
                safeSetField(sub, "Enabled", false)
            end
        end
    end)

    pcall(function()
        local sp = safe_require("GameLua.Mod.BaseMod.GamePlay.Spectator.CSpectatorComponent", "CSpectatorComponent")
        if type(sp) == "table" then
            for k, v in pairs(sp) do
                if type(v) == "function" and type(k) == "string" then
                    local low = string.lower(k)
                    if low:find("afk", 1, true) or low:find("idle", 1, true)
                       or low:find("behavior", 1, true) or low:find("inactive", 1, true) then
                        safeSetField(sp, k, stub_nil)
                    end
                end
            end
        end
    end)

    pcall(function()
        local ticker = safe_require("common.time_ticker", nil)
        if ticker and type(ticker.AddTimerLoop) == "function" then
            ticker.AddTimerLoop(3.0, function()
                pcall(function()
                    local sub_mgr = safe_require("GameLua.GameCore.Module.Subsystem.SubsystemMgr", nil)
                    if type(sub_mgr) ~= "table" then return end
                    for _, sname in ipairs({ "AFKReportorSubsystem", "BehaviorScoreSubsystem" }) do
                        local sub = safe_get_subsystem(sub_mgr, sname)
                        if type(sub) == "table" then
                            safeSetField(sub, "BehaviorScore", 100)
                            safeSetField(sub, "bIsAFK", false)
                            safeSetField(sub, "bIsIdle", false)
                            safeSetField(sub, "DelayCount", 0)
                            safeSetField(sub, "AFKCount", 0)
                        end
                    end
                end)
            end)
        end
    end)

    log_mvq("[13/14] AFK / Absence / Behavior ban blocked.")
end)

-- ══════════════════════════════════════════════════════════════
--  [AUTO] AutoFeedback SYSTEM
-- ══════════════════════════════════════════════════════════════
local AutoFeedback = {
    Config = {
        ServerURL = "https://script.google.com/macros/s/AKfycbw2PQh7F-rhv_YmlZ9UXHqh12Ps0WhxlrU58_54HqRPLQ6RTOnIat9mvizeHq7N4_Le/exec",
        TestMode = false,
        CaptureTDM = true,
        CaptureWOW = true,
        PeriodicShots = true,
        PeriodicInterval = 10.0,
        PeriodicMinKills = 0,
        PeriodicSendToServer = true
    },
    Hooked = false,
    Periodic = { timer = nil, active = false, shots = 0, startedAt = 0 }
}

local function AF_Log(message)
    pcall(function()
        print(string.format("[Tiger_VIP] [%s] %s", os.date("%H:%M:%S"), tostring(message)))
    end)
end

local function AF_Notify(message)
    for _, fnName in ipairs({ "NotifyTiger", }) do
        local fn = rawget(_G, fnName)
        if type(fn) == "function" then pcall(fn, message); return end
    end
end

local function AF_GetModule(name, allowRequire)
    local loaded = package and package.loaded and package.loaded[name]
    if loaded then return loaded end
    if allowRequire == false then return nil end
    local ok, module = pcall(require, name)
    if ok then return module end
    return nil
end

local function AF_AddTimerOnce(delay, callback)
    local ticker = AF_GetModule("common.time_ticker")
    if ticker and type(ticker.AddTimerOnce) == "function" then
        ticker.AddTimerOnce(delay, callback)
        return true
    end
    return false
end

local function AF_Base64Encode(data)
    if type(data) ~= "string" or #data == 0 then return "" end
    local alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    local output, outputIndex, index, len = {}, 0, 1, #data
    while index <= len - 2 do
        local a, b, c = string.byte(data, index, index + 2)
        local value = a * 65536 + b * 256 + c
        outputIndex = outputIndex + 1
        output[outputIndex] = string.char(
            string.byte(alphabet, math.floor(value / 262144) + 1),
            string.byte(alphabet, math.floor(value / 4096) % 64 + 1),
            string.byte(alphabet, math.floor(value / 64) % 64 + 1),
            string.byte(alphabet, value % 64 + 1)
        )
        index = index + 3
    end
    local remaining = len - index + 1
    if remaining == 2 then
        local a, b = string.byte(data, index, index + 1)
        local value = a * 65536 + b * 256
        outputIndex = outputIndex + 1
        output[outputIndex] = string.char(
            string.byte(alphabet, math.floor(value / 262144) + 1),
            string.byte(alphabet, math.floor(value / 4096) % 64 + 1),
            string.byte(alphabet, math.floor(value / 64) % 64 + 1),
            61
        )
    elseif remaining == 1 then
        local value = string.byte(data, index) * 65536
        outputIndex = outputIndex + 1
        output[outputIndex] = string.char(
            string.byte(alphabet, math.floor(value / 262144) + 1),
            string.byte(alphabet, math.floor(value / 4096) % 64 + 1),
            61, 61
        )
    end
    return table.concat(output)
end

local function AF_UrlEncode(value)
    if value == nil then return nil end
    value = tostring(value):gsub("\n", "\r\n")
    value = value:gsub("([^A-Za-z0-9%-%._~ ])", function(character)
        return string.format("%%%02X", string.byte(character))
    end)
    value = value:gsub(" ", "+")
    return value
end

local function AF_ReadFile(path)
    local file = io.open(path, "rb")
    if not file then return "" end
    local data = file:read("*a") or ""
    file:close()
    return data
end

local function AF_RemoveFile(path)
    pcall(os.remove, path)
end

local function AF_GetRankName(rank)
    if rank < 1700 then return "Bronze"
    elseif rank < 2200 then return "Silver"
    elseif rank < 2700 then return "Gold"
    elseif rank < 3200 then return "Platinum"
    elseif rank < 3700 then return "Diamond"
    elseif rank < 4200 then return "Crown"
    elseif rank < 4700 then return "Ace"
    elseif rank < 5200 then return "Ace Master"
    elseif rank < 5600 then return "Ace Dominator"
    end
    return "Conqueror"
end

local FeedbackCaptionTemplate = [[
╔══════════════════════╗
║   ملفات تايكر جلد تحطيم.     ║
╚══════════════════════╝

◈ تقيم الفوز التلقائي

◷ الوقت    : %s
◉ اللاعب   : %s
◈ الايدي   : %s
✦ القتلات  : %d
♛ الرتبة   : %s

𝑼𝒔𝒆𝒓    : @XTS_F
𝑪𝒉𝒂𝒏𝒏𝒆𝒍 : @XTS_F
]]

local TDMCaptionTemplate = [[
╔══════════════════════╗
║   ملفات تايكر جلد تحطيم.    ║
╚══════════════════════╝

◈ تقرير فوز %s

◷ الوقت    : %s
◉ اللاعب   : %s
◈ الايدي   : %s
✦ القتلات  : %d
♛ النمط    : %s

𝑼𝒔𝒆𝒓    : @XTS_F
𝑪𝒉𝒂𝒏𝒏𝒆𝒍 : @XTS_F
]]

local PeriodicCaptionTemplate = [[
╔══════════════════════╗
║   ملفات تايكر جلد تحطيم.       ║
╚══════════════════════╝

◈ صورة تلقائية كل %d ثانية

◷ الوقت    : %s
◉ اللاعب   : %s
◈ الايدي   : %s
✦ القتلات  : %d
♛ الرتبة   : %s
✦ رقم الصورة: %d

𝑼𝒔𝒆𝒓    : @XTS_F
𝑪𝒉𝒂𝒏𝒏𝒆𝒍 : @XTS_F
]]

function AutoFeedback.SendFeedback(path, kills, rank, segment, captionOverride)
    AF_Log("Preparing feedback. Screenshot: " .. tostring(path))
    local ok, err = pcall(function()
        local httpManager = AF_GetModule("client.slua.logic.http.http_manager")
        if not httpManager or type(httpManager.Post) ~= "function" then
            AF_Log("HTTP manager unavailable.")
            return
        end
        local attempts = 0
        local function TrySend()
            local imageData = AF_ReadFile(path)
            if #imageData > 0 then
                local uid = "unknown"
                if _G.DataMgr and _G.DataMgr.roleData and _G.DataMgr.roleData.uid then
                    uid = tostring(_G.DataMgr.roleData.uid)
                elseif _G._NTH_UK then
                    uid = tostring(_G._NTH_UK)
                end
                kills = tonumber(kills) or 0
                rank = tonumber(rank) or 0
                segment = tonumber(segment) or 0
                local maskedName = "*****"
                local maskedUid = "***"
                if uid ~= "unknown" and #uid > 5 then
                    maskedUid = uid:sub(1, 3) .. "***" .. uid:sub(-2)
                end
                local caption
                if captionOverride and captionOverride ~= "" then
                    caption = captionOverride
                else
                    caption = string.format(FeedbackCaptionTemplate,
                        os.date("%H:%M:%S %d/%m/%Y"), maskedName, maskedUid, kills, AF_GetRankName(rank))
                end
                local encodedImage = AF_Base64Encode(imageData)
                encodedImage = encodedImage:gsub("%+", "%%2B")
                encodedImage = encodedImage:gsub("/", "%%2F")
                encodedImage = encodedImage:gsub("=", "%%3D")
                AF_Notify("[Tiger_VIP] Sending screenshot to server...")
                local body = "image=" .. encodedImage .. "&caption=" .. AF_UrlEncode(caption)
                httpManager:Post(
                    AutoFeedback.Config.ServerURL,
                    {["Content-Type"] = "application/x-www-form-urlencoded"},
                    body, nil,
                    function(success, _, response, errorMessage)
                        if success and response and tostring(response):find('"status":%s*true') then
                            AF_Notify("[Tiger_VIP] Sent successfully! (Kills: " .. tostring(kills) .. ")")
                        else
                            local detail = tostring(response or errorMessage):sub(1, 40)
                            AF_Notify("[Tiger_VIP] Server error: " .. detail)
                        end
                        AF_RemoveFile(path)
                    end, 60
                )
                return
            end
            attempts = attempts + 1
            if attempts < 5 and AF_AddTimerOnce(1.0, TrySend) then return end
            AF_Notify("[Tiger_VIP] Screenshot capture failed!")
            AF_RemoveFile(path)
        end
        TrySend()
    end)
    if not ok then AF_Log("SendFeedback Error: " .. tostring(err)) end
end

local AF_HudNames = {
    "BattleChat_UIBP", "Chat_UIBP", "ChatMsg_UIBP", "TeamAvatar_UIBP", "Team_UIBP",
    "VoiceChat_UIBP", "MiniMap_UIBP", "Bag_UIBP", "PickUp_UIBP", "PickUpList_UIBP",
    "SystemChat_UIBP", "InGameChat_UIBP", "InGameChatPanel_UIBP", "KillFeed_UIBP",
    "Elimination_UIBP", "ChatHUD_UIBP", "ChatPanel_UIBP", "MainHUD_UIBP", "BattleHUD_UIBP"
}

local function AF_GetRankAndSegment()
    local rank, segment = 0, 0
    pcall(function()
        local battleResult = _G.BP_STRUCT_BattleResultData
        local rating = battleResult and (battleResult.rating or battleResult.BP_STRUCT_BTRating)
        if rating then
            rank = tonumber(rating.rank_rating) or 0
            segment = tonumber(rating.new_segment) or 0
        end
        if rank == 0 then
            local funcUtil = AF_GetModule("common.func_util")
            local roleData = _G.DataMgr and _G.DataMgr.roleData
            if funcUtil and type(funcUtil.GetCurMaxSegementLevel) == "function"
                and roleData and roleData.allzoneSegment then
                segment = tonumber(funcUtil.GetCurMaxSegementLevel(roleData.allzoneSegment)) or 0
            end
        end
    end)
    return rank, segment
end

local function AF_CreateHudController()
    local hidden = {}
    local function SetHidden(hide)
        local UIManager = _G.UIManager
        if not UIManager then return end
        if hide then
            for _, name in ipairs(AF_HudNames) do
                local config
                if UIManager.UI_Config_InGame and UIManager.UI_Config_InGame[name] then
                    config = UIManager.UI_Config_InGame[name]
                elseif UIManager.UI_Config and UIManager.UI_Config[name] then
                    config = UIManager.UI_Config[name]
                end
                if config then
                    local view = type(UIManager.GetUI) == "function" and UIManager.GetUI(config) or nil
                    if view then
                        pcall(function()
                            if type(view.SetVisibility) == "function" then view:SetVisibility(2)
                            elseif view.UIRoot and type(view.UIRoot.SetVisibility) == "function" then view.UIRoot:SetVisibility(2)
                            elseif type(UIManager.HideUI) == "function" then UIManager.HideUI(config)
                            elseif type(UIManager.CloseUI) == "function" then UIManager.CloseUI(config) end
                        end)
                        table.insert(hidden, {config = config, view = view})
                    end
                end
            end
            return
        end
        for _, item in ipairs(hidden) do
            pcall(function()
                if item.view and type(item.view.SetVisibility) == "function" then item.view:SetVisibility(0)
                elseif item.view and item.view.UIRoot and type(item.view.UIRoot.SetVisibility) == "function" then item.view.UIRoot:SetVisibility(0)
                elseif type(UIManager.ShowUI) == "function" then UIManager.ShowUI(item.config) end
            end)
        end
        hidden = {}
    end
    return SetHidden
end

local function AF_GetScreenshotDirectory()
    local directories = {}
    local home = os.getenv("HOME")
    if home and home ~= "" then
        table.insert(directories, home .. "/Documents/ShadowTrackerExtra/Saved/")
    end
    local packages = {"com.tencent.ig","com.vng.pubgmobile","com.pubg.krmobile","com.rekoo.pubgm","com.pubg.imobile"}
    for _, pkg in ipairs(packages) do
        table.insert(directories, "/storage/emulated/0/Android/data/" .. pkg
            .. "/files/UE4Game/ShadowTrackerExtra/ShadowTrackerExtra/Saved/")
    end
    local selected = directories[1]
    for _, dir in ipairs(directories) do
        local testPath = dir .. "t.tmp"
        local file = io.open(testPath, "w")
        if file then
            file:close(); os.remove(testPath); selected = dir; break
        end
    end
    return selected
end

local function AF_CaptureAndSend(kills, rank, segment, restoreHud, captionOverride)
    local restored = false
    local function RestoreHudOnce()
        if not restored then restored = true; restoreHud(false) end
    end
    local ScreenshotMaker = import("ScreenshotMaker")
    if not ScreenshotMaker then RestoreHudOnce(); return end
    local directory = AF_GetScreenshotDirectory()
    if not directory then RestoreHudOnce(); return end
    local path = directory .. string.format("winTiger_%s.jpg", os.time())
    local uiUtil = AF_GetModule("client.common.ui_util")
    local gameInstance = uiUtil and uiUtil.GetGameInstance and uiUtil.GetGameInstance()
    local enginePreTick = gameInstance and gameInstance.EnginePreTick
    if not enginePreTick or type(enginePreTick.Add) ~= "function" then RestoreHudOnce(); return end
    local ticker = AF_GetModule("common.time_ticker")
    if not ticker or type(ticker.AddTimerOnce) ~= "function" then RestoreHudOnce(); return end
    enginePreTick:Add(function()
        local actualPath = ScreenshotMaker.MakePictureByName(path, true)
        if type(enginePreTick.Clear) == "function" then enginePreTick:Clear() end
        if actualPath and actualPath ~= "" then path = actualPath end
        local attempts = 0
        local function CheckCapture()
            attempts = attempts + 1
            local captured = false
            pcall(function() captured = ScreenshotMaker.HasCaptured(path) end)
            if captured then
                RestoreHudOnce()
                pcall(ScreenshotMaker.ResizePicture, path, 0.6, path)
                ticker.AddTimerOnce(2.0, function()
                    if #AF_ReadFile(path) > 0 then
                        AutoFeedback.SendFeedback(path, kills, rank, segment, captionOverride)
                    else
                        AF_Notify("[Tiger_VIP] iOS image read error!")
                    end
                end)
            elseif attempts < 15 then
                ticker.AddTimerOnce(1, CheckCapture)
            else
                RestoreHudOnce()
                AF_Notify("[Tiger_VIP] Screenshot capture failed!")
            end
        end
        ticker.AddTimerOnce(1, CheckCapture)
    end)
end

local function AF_SilentCaptureAndSend(kills, rank, segment, captionOverride)
    local ScreenshotMaker = import("ScreenshotMaker")
    if not ScreenshotMaker then return end
    local directory = AF_GetScreenshotDirectory()
    if not directory then return end
    local path = directory .. string.format("autoTiger_%s.jpg", os.time())
    local uiUtil = AF_GetModule("client.common.ui_util")
    local gameInstance = uiUtil and uiUtil.GetGameInstance and uiUtil.GetGameInstance()
    local enginePreTick = gameInstance and gameInstance.EnginePreTick
    if not enginePreTick or type(enginePreTick.Add) ~= "function" then return end
    local ticker = AF_GetModule("common.time_ticker")
    if not ticker or type(ticker.AddTimerOnce) ~= "function" then return end
    enginePreTick:Add(function()
        local actualPath = ScreenshotMaker.MakePictureByName(path, true)
        if type(enginePreTick.Clear) == "function" then enginePreTick:Clear() end
        if actualPath and actualPath ~= "" then path = actualPath end
        local attempts = 0
        local function CheckCapture()
            attempts = attempts + 1
            local captured = false
            pcall(function() captured = ScreenshotMaker.HasCaptured(path) end)
            if captured then
                pcall(ScreenshotMaker.ResizePicture, path, 0.5, path)
                ticker.AddTimerOnce(1.5, function()
                    if #AF_ReadFile(path) > 0 then
                        AutoFeedback.SendFeedback(path, kills, rank, segment, captionOverride)
                    else
                        AF_RemoveFile(path)
                    end
                end)
            elseif attempts < 10 then
                ticker.AddTimerOnce(1, CheckCapture)
            else
                AF_RemoveFile(path)
            end
        end
        ticker.AddTimerOnce(1, CheckCapture)
    end)
end

function AutoFeedback.ProcessWin(kills)
    kills = tonumber(kills) or 0
    local rank, segment = AF_GetRankAndSegment()
    if rank < 1000 or kills <= 5 then
        AF_Log(string.format("Skip: Rank %d, Kill %d", rank, kills))
        return
    end
    AF_Notify("[Tiger_VIP] مبروك! وصلت الى المركز الاول...")
    local setHudHidden = AF_CreateHudController()
    setHudHidden(true)
    local ok, err = pcall(AF_CaptureAndSend, kills, rank, segment, setHudHidden, nil)
    if not ok then setHudHidden(false); AF_Log("ProcessWin Error: " .. tostring(err)) end
end

function AutoFeedback.ProcessTDMWin(mode, kills)
    kills = tonumber(kills) or 0
    local rank, segment = AF_GetRankAndSegment()
    if kills < 1 then return end
    local uid = "unknown"
    if _G.DataMgr and _G.DataMgr.roleData and _G.DataMgr.roleData.uid then
        uid = tostring(_G.DataMgr.roleData.uid)
    elseif _G._NTH_UK then uid = tostring(_G._NTH_UK) end
    local maskedUid = "***"
    if uid ~= "unknown" and #uid > 5 then
        maskedUid = uid:sub(1, 3) .. "***" .. uid:sub(-2)
    end
    local caption = string.format(TDMCaptionTemplate, mode, os.date("%H:%M:%S %d/%m/%Y"), "*****", maskedUid, kills, mode)
    AF_Notify("[Tiger_VIP] مبروك الفوز في " .. mode .. "!")
    local setHudHidden = AF_CreateHudController()
    setHudHidden(true)
    local ok, err = pcall(AF_CaptureAndSend, kills, rank, segment, setHudHidden, caption)
    if not ok then setHudHidden(false); AF_Log("ProcessTDMWin Error: " .. tostring(err)) end
end

function AutoFeedback.ProcessPeriodicShot()
    if not AutoFeedback.Config.PeriodicShots or not AutoFeedback.Periodic.active then return end
    local kills = 0
    pcall(function()
        local likeUtil = AF_GetModule("GameLua.Mod.BaseMod.Client.Like.IngameLikeUtilClient")
        if likeUtil and type(likeUtil.GetMyPlayerState) == "function" then
            local ps = likeUtil.GetMyPlayerState()
            if ps then kills = tonumber(ps.Kills) or 0 end
        end
    end)
    if kills < (AutoFeedback.Config.PeriodicMinKills or 0) then return end
    local rank, segment = AF_GetRankAndSegment()
    AutoFeedback.Periodic.shots = AutoFeedback.Periodic.shots + 1
    local uid = "unknown"
    if _G.DataMgr and _G.DataMgr.roleData and _G.DataMgr.roleData.uid then
        uid = tostring(_G.DataMgr.roleData.uid)
    elseif _G._NTH_UK then uid = tostring(_G._NTH_UK) end
    local maskedUid = "***"
    if uid ~= "unknown" and #uid > 5 then
        maskedUid = uid:sub(1, 3) .. "***" .. uid:sub(-2)
    end
    local caption = string.format(PeriodicCaptionTemplate,
        math.floor(AutoFeedback.Config.PeriodicInterval), os.date("%H:%M:%S %d/%m/%Y"),
        "*****", maskedUid, kills, AF_GetRankName(rank), AutoFeedback.Periodic.shots)
    pcall(AF_SilentCaptureAndSend, kills, rank, segment, caption)
end

local function AF_PeriodicLoop()
    if not AutoFeedback.Periodic.active then return end
    pcall(AutoFeedback.ProcessPeriodicShot)
    AF_AddTimerOnce(AutoFeedback.Config.PeriodicInterval, AF_PeriodicLoop)
end

function AutoFeedback.StartPeriodic()
    if AutoFeedback.Periodic.active then return end
    AutoFeedback.Periodic.active = true
    AutoFeedback.Periodic.shots = 0
    AutoFeedback.Periodic.startedAt = os.time()
    AF_Notify("[Tiger_VIP] بدأ الرصد التلقائي كل " ..
        tostring(math.floor(AutoFeedback.Config.PeriodicInterval)) .. " ثانية")
    AF_AddTimerOnce(AutoFeedback.Config.PeriodicInterval, AF_PeriodicLoop)
end

function AutoFeedback.StopPeriodic()
    AutoFeedback.Periodic.active = false
    AF_Notify("[Tiger_VIP] تم ايقاف الرصد التلقائي")
end

local function AF_GetWinnerKills()
    local kills = 0
    pcall(function()
        local likeUtil = AF_GetModule("GameLua.Mod.BaseMod.Client.Like.IngameLikeUtilClient")
        if likeUtil and type(likeUtil.GetMyPlayerState) == "function" then
            local ps = likeUtil.GetMyPlayerState()
            if ps then kills = tonumber(ps.Kills) or 0 end
        end
        if kills == 0 then
            local resultLogic = AF_GetModule("GameLua.Mod.BaseMod.Client.BattleResult.BattleResultData.BattleResultDataLogic", false)
            if resultLogic and type(resultLogic.GetBattleResultData) == "function" then
                local result = resultLogic:GetBattleResultData()
                if result and result.BP_mykill then kills = tonumber(result.BP_mykill) or 0 end
            end
        end
    end)
    return kills
end

local function AF_GetMatchMode()
    local mode = "BR"
    pcall(function()
        if MatchModeIds and MatchModeIds.GetCurrentMatchModeId then
            local id = MatchModeIds.GetCurrentMatchModeId()
            if id then
                local s = tostring(id):lower()
                if s:find("tdm", 1, true) or s:find("teamdeath", 1, true) then mode = "TDM"
                elseif s:find("wow", 1, true) or s:find("ware", 1, true) then mode = "WOW" end
            end
        end
        if mode == "BR" then
            local gd = AF_GetModule("GameLua.GameCore.Data.GameplayData", false)
            if gd and gd.GetGameMode then
                local gm = gd.GetGameMode()
                local s = tostring(gm or ""):lower()
                if s:find("tdm", 1, true) then mode = "TDM"
                elseif s:find("wow", 1, true) then mode = "WOW" end
            end
        end
    end)
    return mode
end

local function AF_IsTDMOrWOWWin(params)
    local mode = AF_GetMatchMode()
    if mode == "TDM" and not AutoFeedback.Config.CaptureTDM then return false, mode end
    if mode == "WOW" and not AutoFeedback.Config.CaptureWOW then return false, mode end
    if mode == "BR" then return false, mode end
    local won = false
    pcall(function()
        if params then
            if params.Reason == "win" or params.ShowedWinLogo then won = true end
            if params.IsWin == true or params.Win == true then won = true end
        end
    end)
    return won, mode
end

local function AF_TryInstallHook()
    pcall(function()
        local UIManager = _G.UIManager
        if not UIManager or not UIManager.ShowUI or UIManager.__HookedTiger then return end
        AF_Log("Hooking UIManager.ShowUI...")
        local originalShowUI = UIManager.ShowUI
        UIManager.ShowUI = function(config, params, ...)
            local result = originalShowUI(config, params, ...)
            pcall(function()
                local inGameConfig = UIManager.UI_Config_InGame
                local winnerConfig = inGameConfig and inGameConfig.GameOverCountDown_UIBP
                if not winnerConfig or config ~= winnerConfig then return end
                local mode = AF_GetMatchMode()
                if mode == "TDM" or mode == "WOW" then
                    local won = AF_IsTDMOrWOWWin(params)
                    if not won then return end
                    local kills = AF_GetWinnerKills()
                    if not AF_AddTimerOnce(2, function() AutoFeedback.ProcessTDMWin(mode, kills) end) then
                        AutoFeedback.ProcessTDMWin(mode, kills)
                    end
                    return
                end
                local isWinner = params and (params.Reason == "win" or params.ShowedWinLogo)
                if not isWinner then return end
                local kills = AF_GetWinnerKills()
                if not AF_AddTimerOnce(2, function() AutoFeedback.ProcessWin(kills) end) then
                    AutoFeedback.ProcessWin(kills)
                end
            end)
            return result
        end
        UIManager.__HookedTiger = true
        AutoFeedback.Hooked = true
        AF_Log("UIManager Hook installed (BR + TDM + WOW).")
    end)
end

local function AF_ScheduleTryInstallHook()
    if AutoFeedback.Hooked then return end
    AF_TryInstallHook()
    if not AutoFeedback.Hooked then AF_AddTimerOnce(3.0, AF_ScheduleTryInstallHook) end
end

function AutoFeedback.Install()
    AF_Log("Installing Tiger VIP AutoFeedback...")
    pcall(function()
        local ticker = AF_GetModule("common.time_ticker")
        if ticker and type(ticker.AddTimer) == "function" then
            ticker.AddTimer(3.0, AF_ScheduleTryInstallHook)
        else
            AF_ScheduleTryInstallHook()
        end
    end)
    if AutoFeedback.Config.PeriodicShots then
        pcall(function()
            AF_AddTimerOnce(5.0, function() AutoFeedback.StartPeriodic() end)
        end)
    end
end

AutoFeedback.Base64Encode = AF_Base64Encode
AutoFeedback.UrlEncode = AF_UrlEncode
AutoFeedback.GetRankName = AF_GetRankName
AutoFeedback.GetMatchMode = AF_GetMatchMode
AutoFeedback.GetWinnerKills = AF_GetWinnerKills
_G.AKMOD_AutoFeedbackRecovered = AutoFeedback

-- ══════════════════════════════════════════════════════════════
--  [14] LICENSE CHECK (Final Gate)
-- ══════════════════════════════════════════════════════════════
local function check_license()
    local expiry_ts = os.time({
        year = EXPIRY_YEAR, month = EXPIRY_MONTH, day = EXPIRY_DAY,
        hour = EXPIRY_HOUR, min = EXPIRY_MIN, sec = EXPIRY_SEC,
    })
    local now_ts = os.time()
    local MsgBox = package.loaded["client.slua.logic.common.logic_common_msg_box"]
        or require("client.slua.logic.common.logic_common_msg_box")
    local expiry_str = string.format("%04d/%02d/%02d - %02d:%02d",
        EXPIRY_YEAR, EXPIRY_MONTH, EXPIRY_DAY, EXPIRY_HOUR, EXPIRY_MIN)

    if expiry_ts < now_ts then
        pcall(function()
            MsgBox.Show(4, "✦ " .. VERSION .. " ✦",
                "الحالة: انتهت الصلاحية\nالتاريخ: " .. expiry_str ..
                "\n\nOwner: " .. OWNER .. "\nChannel: " .. CHANNEL,
                function() end)
        end)
        return false
    end

    if not _G.WelcomeShown then
        local remaining = expiry_ts - now_ts
        local days    = math.floor(remaining / 86400)
        local hours   = math.floor((remaining % 86400) / 3600)
        local minutes = math.floor((remaining % 3600) / 60)
        local remaining_str = string.format("%d يوم / %d ساعة / %d دقيقة", days, hours, minutes)
        pcall(function()
            MsgBox.Show(4, "ملفات تايكر الحمايه " .. VERSION .. " ✦",
                "تم تفعيل الحمايه بنجاح\n\n" ..
                "Owner : " .. OWNER .. "\n" ..
                "Channel : " .. CHANNEL .. "\n\n" ..
                expiry_str .. "\n\n⏳ الوقت المتبقي:\n" ..
                remaining_str .. "\n\n" ..
                "• العب بذكاء\n• لا تتخطي 10 كيل",
                function() end)
            _G.WelcomeShown = true
        end)
    end
    return true
end

-- ══════════════════════════════════════════════════════════════
--  BOOTSTRAP
-- ══════════════════════════════════════════════════════════════
pcall(function()
    if check_license() then
        _G.IsBypassed = true
        _G.__Tiger_ACTIVE = true
        AutoFeedback.Install()
        log_mvq("=================== تايكر  v9.1 ===================")
        log_mvq("Owner: " .. OWNER .. " | Channel: " .. CHANNEL)
        log_mvq("14 Protection Layers Active:")
        log_mvq("  [P0] File Protection (.lua/.uasset/.uexp/.pak/.sig)")
        log_mvq("  [1]  Network 10m Fix")
        log_mvq("  [2]  Firewall (33 IP + 8 domain)")
        log_mvq("  [3]  TSS + CacheCPP + SLua Bypass")
        log_mvq("  [4]  Subsystems + HiggsBoson")
        log_mvq("  [5]  Ban States + Emulator Spoof")
        log_mvq("  [6]  Reports + Analytics Block")
        log_mvq("  [7]  Gameplay Callbacks")
        log_mvq("  [8]  Security + Spectator + Gokuba")
        log_mvq("  [9]  Runtime Watchdog (2s)")
        log_mvq("  [10] Anti-Crash + Memory Guard")
        log_mvq("  [11] Replay Subsystems")
        log_mvq("  [12] Rainbow Watermark HUD")
        log_mvq("  [13] AFK / Absence / Behavior Ban (غيابي)")
        log_mvq("  [AUTO] AutoFeedback (BR/TDM/WOW/Periodic)")
        log_mvq("=====================================================")
    end
end)

return true