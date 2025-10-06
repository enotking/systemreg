-- account_system.lua
--  * extensible "CheckMeta" function placeholder for server-specific checks
--  * uses util.SHA256 if available, falls back to util.CRC for password hashing

if SERVER == false then return end

-- CONFIG
local DB_TABLE = "accounts"
local AUTOSAVE_ON_DISCONNECT = true
local SAVE_KEYS = { -- keys to save in account data (extend as needed)
    "pos",       -- position vector (handled below)
    "health",    -- health
    "armor",     -- armor
    "money",     -- DarkRP money if available
    "team",      -- job (team) index
    -- any custom keys can be added
}

-- Utilities: safe hash
local function HashPassword(pass)
    if util.SHA256 then
        return util.SHA256(pass)
    else
        -- fallback (not cryptographically strong)
        return tostring(util.CRC(pass))
    end
end

-- Initialize DB
if sql then
    sql.Query("CREATE TABLE IF NOT EXISTS " .. DB_TABLE .. " (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, passhash TEXT, steamid TEXT, data TEXT, created_at TEXT, last_seen TEXT)")
else
    print("[AccountSystem] ERROR: sql library not available on server!")
end

-- JSON helpers
local function tblToJson(t) return util.TableToJSON(t or {}, true) end
local function jsonToTbl(s)
    if not s or s == "" then return {} end
    local ok, res = pcall(util.JSONToTable, s)
    if ok and res then return res end
    return {}
end

-- Meta check: placeholder, return true if player passes checks
-- Edit this function to implement server-specific anti-cheat/integrity checks.
local function CheckMeta(ply)
    -- EXAMPLES (customize):
    -- 1) deny players who have suspicious NWBool set by some cheat: ply:GetNWBool("meta_flag")
    if ply.GetNWBool and ply:GetNWBool("meta_detected") then
        return false, "meta_detected"
    end

    -- 2) deny obvious bots
    if ply:IsBot and ply:IsBot() then
        return false, "bot"
    end

    -- 3) (admin example) disallow if player has superadmin flag combined with suspicious state
    -- if ply:IsSuperAdmin and ply:IsSuperAdmin() and ply:GetMoveType() == MOVETYPE_NOCLIP then return false, "suspicious_admin" end

    -- default: pass
    return true, ""
end

-- Save player's runtime state to a table
local function CapturePlayerState(ply)
    local data = {}
    -- position
    if ply.GetPos then
        local pos = ply:GetPos()
        if pos then data.pos = {x = pos.x, y = pos.y, z = pos.z} end
    end
    -- health/armor
    if ply.Health then data.health = ply:Health() end
    if ply.Armor then data.armor = ply:Armor() end

    -- Team (job)
    if ply.Team then data.team = ply:Team() end

    -- DarkRP money (if function exists)
    if ply.getDarkRPVar and ply:getDarkRPVar then
        local ok, money = pcall(function() return ply:getDarkRPVar("money") end)
        if ok and money then data.money = money end
    else
        -- try common fallback: ply.getDarkRPVar might not exist but DarkRP exposes getDarkRPVar
        if DarkRP and DarkRP.retrieveMoney then
            -- nothing here by default; left as example
        end
    end

    -- custom hook so other scripts can add their own fields
    hook.Run("AccountSystem_CaptureExtra", ply, data)

    return data
end

-- Apply a saved state to a player (when they log in)
local function ApplyPlayerState(ply, data)
    if not data or type(data) ~= "table" then return end

    -- position
    if data.pos and ply.SetPos then
        ply:SetPos(Vector(data.pos.x or 0, data.pos.y or 0, data.pos.z or 0))
    end

    -- health/armor
    if data.health and ply.SetHealth then
        ply:SetHealth(tonumber(data.health) or 100)
    end
    if data.armor and ply.SetArmor then
        ply:SetArmor(tonumber(data.armor) or 0)
    end

    -- team/job
    if data.team and ply.ChangeTeam then
        pcall(function() ply:ChangeTeam(tonumber(data.team)) end)
    elseif data.team and team.SetUp then
        -- fallback: try set team directly
        pcall(function() ply:SetTeam(tonumber(data.team)) end)
    end

    -- DarkRP money
    if data.money then
        -- try to set money in multiple safe ways
        if ply.setDarkRPVar then
            pcall(function() ply:setDarkRPVar("money", tonumber(data.money) or 0) end)
        else
            -- compute delta and give/take
            if ply.getDarkRPVar and ply:getDarkRPVar then
                local cur = tonumber(pcall(function() return ply:getDarkRPVar("money") end) and ply:getDarkRPVar("money") or 0) or 0
                local target = tonumber(data.money) or 0
                local diff = target - cur
                if diff > 0 and ply.addMoney then
                    pcall(function() ply:addMoney(diff) end)
                elseif diff < 0 and ply.pay then
                    pcall(function() ply:pay(-diff) end)
                end
            end
        end
    end

    hook.Run("AccountSystem_ApplyExtra", ply, data)
end

-- DB helpers
local function SaveAccountToDB(username, passhash, steamid, data)
    local now = os.date("%Y-%m-%d %H:%M:%S")
    local js = tblToJson(data)
    -- try insert or replace (if username exists we update)
    local safeUser = sql.SQLStr(username)
    local safeHash = sql.SQLStr(passhash)
    local safeSteam = sql.SQLStr(steamid)
    local safeData = sql.SQLStr(js)
    local q = string.format("SELECT id FROM %s WHERE username = %s", DB_TABLE, safeUser)
    local res = sql.Query(q)
    if res then
        local up = string.format("UPDATE %s SET passhash = %s, steamid = %s, data = %s, last_seen = %s WHERE username = %s", DB_TABLE, safeHash, safeSteam, safeData, sql.SQLStr(now), safeUser)
        sql.Query(up)
    else
        local ins = string.format("INSERT INTO %s (username, passhash, steamid, data, created_at, last_seen) VALUES (%s, %s, %s, %s, %s, %s)", DB_TABLE, safeUser, safeHash, safeSteam, safeData, sql.SQLStr(now), sql.SQLStr(now))
        sql.Query(ins)
    end
end

local function LoadAccountFromDBByUsername(username)
    local safeUser = sql.SQLStr(username)
    local q = string.format("SELECT * FROM %s WHERE username = %s", DB_TABLE, safeUser)
    local res = sql.Query(q)
    if not res then return nil end
    -- sql.Query returns a table of rows; we want first
    local row = res[1]
    if not row then return nil end
    return {
        id = tonumber(row.id),
        username = row.username,
        passhash = row.passhash,
        steamid = row.steamid,
        data = jsonToTbl(row.data),
        created_at = row.created_at,
        last_seen = row.last_seen
    }
end

local function UpdateLastSeen(username)
    local now = os.date("%Y-%m-%d %H:%M:%S")
    sql.Query(string.format("UPDATE %s SET last_seen = %s WHERE username = %s", DB_TABLE, sql.SQLStr(now), sql.SQLStr(username)))
end

-- In-memory session association: ply -> account
local PlayerAccount = {} -- PlayerAccount[ply:SteamID()] = {username=..., id=..., data=...}

local function IsLoggedIn(ply)
    return PlayerAccount[ply:SteamID()] ~= nil
end

local function GetLoggedAccount(ply)
    return PlayerAccount[ply:SteamID()]
end

-- Chat commands: !register <username> <password>, !login <username> <password>, !logout
local function SendMsg(ply, msg)
    if not IsValid(ply) then return end
    ply:ChatPrint("[Account] " .. msg)
end

local function HandleRegister(ply, username, password)
    if not username or not password then
        SendMsg(ply, "Использование: !register <username> <password>")
        return
    end
    if string.len(username) < 3 or string.len(password) < 4 then
        SendMsg(ply, "Имя должно быть >=3 символов, пароль >=4 символов.")
        return
    end

    -- meta check
    local ok, reason = CheckMeta(ply)
    if not ok then
        SendMsg(ply, "Регистрация запрещена сервером (meta check): " .. tostring(reason))
        return
    end

    -- check if username exists
    if LoadAccountFromDBByUsername(username) then
        SendMsg(ply, "Имя уже занято.")
        return
    end

    local passhash = HashPassword(password)
    local initialData = CapturePlayerState(ply)
    SaveAccountToDB(username, passhash, ply:SteamID(), initialData)
    SendMsg(ply, "Аккаунт создан: " .. username .. ". Войдите: !login " .. username .. " <password>")
end

local function HandleLogin(ply, username, password)
    if not username or not password then
        SendMsg(ply, "Использование: !login <username> <password>")
        return
    end

    if IsLoggedIn(ply) then
        SendMsg(ply, "Вы уже авторизованы как " .. GetLoggedAccount(ply).username .. ". Сначала !logout.")
        return
    end

    local row = LoadAccountFromDBByUsername(username)
    if not row then
        SendMsg(ply, "Аккаунт не найден.")
        return
    end

    local passhash = HashPassword(password)
    if passhash ~= row.passhash then
        SendMsg(ply, "Неверный пароль.")
        return
    end

    -- meta check on login as well
    local ok, reason = CheckMeta(ply)
    if not ok then
        SendMsg(ply, "Вход запрещен сервером (meta check): " .. tostring(reason))
        return
    end

    -- Associate session
    PlayerAccount[ply:SteamID()] = {
        id = row.id,
        username = row.username,
        data = row.data
    }

    -- Apply saved state
    ApplyPlayerState(ply, row.data)
    UpdateLastSeen(username)

    SendMsg(ply, "Успешный вход как " .. username .. ". Прогресс загружен.")
end

local function HandleLogout(ply)
    if not IsLoggedIn(ply) then
        SendMsg(ply, "Вы не авторизованы.")
        return
    end
    local acc = GetLoggedAccount(ply)
    -- save before logging out
    local data = CapturePlayerState(ply)
    SaveAccountToDB(acc.username, sql.SQLStr(acc.passhash) or acc.passhash, ply:SteamID(), data) -- passhash preserved in DB by SaveAccountToDB logic
    PlayerAccount[ply:SteamID()] = nil
    SendMsg(ply, "Вы вышли из аккаунта.")
end

-- Save account function for manual use
local function SavePlayerAccount(ply)
    if not IsLoggedIn(ply) then return end
    local acc = GetLoggedAccount(ply)
    local data = CapturePlayerState(ply)
    -- get current hash to avoid overwrite (load from DB to retrieve hash)
    local dbrow = LoadAccountFromDBByUsername(acc.username)
    local passhash = dbrow and dbrow.passhash or (acc.passhash or "")
    SaveAccountToDB(acc.username, passhash, ply:SteamID(), data)
    SendMsg(ply, "Прогресс аккаунта сохранён (" .. acc.username .. ").")
end

-- Hook chat
hook.Add("PlayerSay", "AccountSystem_ChatCommands", function(ply, text)
    if not text then return end
    local lower = string.Trim(text)
    local args = string.Split(lower, " ")
    local cmd = args[1]

    if cmd == "!register" then
        local username = args[2]
        local password = args[3]
        HandleRegister(ply, username, password)
        return ""
    elseif cmd == "!login" then
        local username = args[2]
        local password = args[3]
        HandleLogin(ply, username, password)
        return ""
    elseif cmd == "!logout" then
        HandleLogout(ply)
        return ""
    elseif cmd == "!saveacc" then
        SavePlayerAccount(ply)
        return ""
    end
end)

-- Autosave on disconnect
hook.Add("PlayerDisconnected", "AccountSystem_AutoSave", function(ply)
    if not AUTOSAVE_ON_DISCONNECT then return end
    if not IsValid(ply) then return end
    if IsLoggedIn(ply) then
        local acc = GetLoggedAccount(ply)
        local data = CapturePlayerState(ply)
        local dbrow = LoadAccountFromDBByUsername(acc.username)
        local passhash = dbrow and dbrow.passhash or (acc.passhash or "")
        SaveAccountToDB(acc.username, passhash, ply:SteamID(), data)
        PlayerAccount[ply:SteamID()] = nil
        print("[AccountSystem] Autosaved account for " .. acc.username)
    end
end)

-- Optional: auto-save periodically for logged-in players
timer.Create("AccountSystem_AutoSaveTimer", 300, 0, function()
    for steam, acc in pairs(PlayerAccount) do
        -- find player
        for _, ply in ipairs(player.GetAll()) do
            if ply:SteamID() == steam then
                local data = CapturePlayerState(ply)
                local dbrow = LoadAccountFromDBByUsername(acc.username)
                local passhash = dbrow and dbrow.passhash or (acc.passhash or "")
                SaveAccountToDB(acc.username, passhash, ply:SteamID(), data)
                ply:ChatPrint("[Account] Автосохранение аккаунта: " .. acc.username)
            end
        end
    end
end)

-- Console commands for admins
concommand.Add("acc_list", function(ply, cmd, args)
    if IsValid(ply) and not ply:IsAdmin() then
        SendMsg(ply, "Только админы.")
        return
    end
    local rows = sql.Query("SELECT id, username, steamid, created_at, last_seen FROM " .. DB_TABLE .. " ORDER BY id DESC LIMIT 100")
    if not rows then
        if IsValid(ply) then SendMsg(ply, "Нет аккаунтов.") else print("No accounts.") end
        return
    end
    for _, r in ipairs(rows) do
        local line = string.format("id=%s username=%s steamid=%s created=%s last_seen=%s", r.id, r.username, r.steamid, r.created_at, r.last_seen)
        if IsValid(ply) then ply:ChatPrint(line) else print(line) end
    end
end)

-- Safety note: don't print passwords anywhere. We store only hashes.

print("[AccountSystem] Loaded. Chat commands: !register, !login, !logout, !saveacc")
