// Immediate, execute sequence only. Never put the SCM Environment block in
// an MSI property: it can contain a registration code or other credentials.
var shell = new ActiveXObject("WScript.Shell");
var service = "HKLM\\SYSTEM\\CurrentControlSet\\Services\\PalisadeAgent\\Environment";
var saved = "HKLM\\SOFTWARE\\Palisade\\Agent\\";
var validators = {
    PALISADE_PROXY: /^http:\/\/(?:[A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\]):([0-9]+)\/?$/,
    NO_PROXY: /^[a-z0-9.*_:,\[\] \t-]*$/i,
    PALISADE_CRYPTO_PROFILE: /^\s*(default|asd-strict)\s*$/,
    PALISADE_TRANSPORT_TRUST: /^\s*(pinned|pinned\+os)\s*$/,
    PALISADE_REQUIRE_HARDWARE_KEY: /^(0|1|true|false)$/,
    PALISADE_DATA_DIR: /^(?:[a-z]:[\\/]|\\\\[^\\/]+[\\/][^\\/]+)/i
};

function readValue(path) {
    try {
        return shell.RegRead(path);
    } catch (error) {
        // HRESULT_FROM_WIN32(FILE_NOT_FOUND / PATH_NOT_FOUND)
        if (error.number === -2147024894 || error.number === -2147024893) return null;
        throw new Error("Cannot read installed service settings");
    }
}

function keepServiceTransport() {
    var block = readValue(service);
    var entries = block === null ? [] : new VBArray(block).toArray();
    var overrides = {};
    for (var i = 0; i < entries.length; ++i) {
        var split = entries[i].indexOf("=");
        if (split < 0) continue;
        var name = entries[i].substring(0, split).toUpperCase();
        if (!validators.hasOwnProperty(name)) continue;
        if (overrides.hasOwnProperty(name)) throw new Error("Duplicate service setting " + name);
        overrides[name] = entries[i].substring(split + 1);
    }

    for (var key in validators) {
        if (!validators.hasOwnProperty(key)) continue;
        var live = overrides.hasOwnProperty(key);
        var value = live ? overrides[key] : readValue(saved + key);
        if (value === null || (!live && value === "")) continue;
        var match = typeof value === "string" && validators[key].exec(value);
        if (!match || /[\x00-\x08\x0a-\x1f]/.test(value) ||
            (key === "PALISADE_PROXY" && (+match[1] < 1 || +match[1] > 65535))) {
            throw new Error("Invalid service setting " + key);
        }
        Session.Property("Keep_" + key) = value;
    }
    return 1; // msiDoActionStatusSuccess
}

// A legacy installed agent reads its store path only from its process
// environment. Redeem the same signed grant with that agent before removal.
function unlockCustomStore() {
    var token = Session.Property("UNLOCK_TOKEN");
    if (!token || /[^a-zA-Z0-9 -]/.test(token)) return 3;
    var oldDir = readValue(saved + "InstallDir") ||
        Session.Property("ProgramFiles64Folder") + "Palisade";
    if (typeof oldDir !== "string" || !validators.PALISADE_DATA_DIR.test(oldDir) ||
        /["\x00-\x1f]/.test(oldDir)) return 3;
    var env = shell.Environment("PROCESS");
    var previousDir = env("PALISADE_DATA_DIR");
    var previousExe = env("PalisadeUpgradeAgent");
    try {
        env("PALISADE_DATA_DIR") = Session.Property("Keep_PALISADE_DATA_DIR");
        env("PalisadeUpgradeAgent") = oldDir.replace(/[\\\/]$/, "") + "\\palisade-agent.exe";
        var op = Session.Property("PALISADE_DOWNGRADE_DETECTED") ? "downgrade" : "stop";
        var status = shell.Run('"%PalisadeUpgradeAgent%" "--unlock-' + op + '=' + token + '"', 0, true);
        return status === 0 ? 1 : 3;
    } catch (error) {
        // A launch error can contain the command line with the signed token.
        return 3;
    } finally {
        env("PALISADE_DATA_DIR") = previousDir;
        env("PalisadeUpgradeAgent") = previousExe;
    }
}

function refuseRecovery(stage) {
    // Only fixed stage names enter the log. Never record arguments or exceptions.
    Session.Property("PalisadeRecoveryRefusal") = stage;
    return 3;
}

// The signed prior MSI invokes the verifier installed by the candidate. The
// transaction is public. The approval stays in the protected device store.
function authorizeRecoveryV2() {
    var tx = Session.Property("PALISADE_RECOVERY");
    var database = Session.Property("OriginalDatabase");
    var product = readValue(saved + "ProductCode");
    if (!product || Session.Property("PALISADE_DOWNGRADE_DETECTED").toUpperCase() !== product.toUpperCase() ||
        Session.Property("WIX_UPGRADE_DETECTED").toUpperCase() !== product.toUpperCase())
        return refuseRecovery("related-products");
    if (Session.Property("ALLOWDOWNGRADE") !== "1" ||
        Session.Property("Installed") || Session.Property("REMOVE") || Session.Property("TRANSFORMS") ||
        Session.Property("PATCH") || Session.Property("UNLOCK_TOKEN") ||
        !/^[a-f0-9]{8}-[a-f0-9]{4}-7[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(tx))
        return refuseRecovery("entry-properties");
    var oldDir = readValue(saved + "InstallDir") || Session.Property("ProgramFiles64Folder") + "Palisade";
    if (!validators.PALISADE_DATA_DIR.test(oldDir) || !validators.PALISADE_DATA_DIR.test(database) ||
        /["%\x00-\x1f]/.test(oldDir + database)) return refuseRecovery("verifier-path");
    try {
        var exe = oldDir.replace(/[\\\/]$/, "") + "\\palisade-updater.exe";
        if (shell.Run('"' + exe + '" --authorize-recovery ' + tx + ' "' + database + '"', 0, true) !== 0)
            return refuseRecovery("installed-verifier");
        return 1;
    } catch (error) {
        return refuseRecovery("verifier-launch");
    }
}
