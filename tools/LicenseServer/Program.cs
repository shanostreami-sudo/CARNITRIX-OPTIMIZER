using Microsoft.Data.Sqlite;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

var builder = WebApplication.CreateBuilder(args);
var config = builder.Configuration;

// Railway / Linux container compatibility: bind to 0.0.0.0 on the PORT provided by the host.
var port = Environment.GetEnvironmentVariable("PORT") ?? "8080";
builder.WebHost.UseUrls($"http://0.0.0.0:{port}");

string dbPath = config["LicenseDb:Path"] ?? Path.Combine(AppContext.BaseDirectory, "data", "license-server.db");
string adminToken = config["Admin:Token"] ?? Environment.GetEnvironmentVariable("SHANO_LICENSE_ADMIN_TOKEN") ?? "";
string privateKeyPath = config["Signing:PrivateKeyPath"] ?? Environment.GetEnvironmentVariable("SHANO_LICENSE_PRIVATE_KEY_PATH") ?? "";
int defaultOfflineDays = int.TryParse(config["License:OfflineGraceDays"], out var d) ? Math.Clamp(d, 1, 30) : 7;
string? configuredSalt = config["License:KeyHashSalt"] ?? Environment.GetEnvironmentVariable("SHANO_LICENSE_KEY_SALT");

Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(dbPath))!);
string salt = LoadOrCreateSalt(configuredSalt, Path.Combine(Path.GetDirectoryName(Path.GetFullPath(dbPath))!, "license-salt.txt"));

// CLI import mode (admin/server-side only): dotnet run -- import --file keys.json
if (args.Length > 0 && string.Equals(args[0], "import", StringComparison.OrdinalIgnoreCase))
{
    string file = GetArg(args, "--file") ?? throw new InvalidOperationException("Missing --file <path>.");
    var result = ImportKeysFromFile(dbPath, salt, file);
    Console.WriteLine(JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true }));
    return;
}

var app = builder.Build();
EnsureDb(dbPath);

// Secure one-time Railway RSA private-key bootstrap.
static string ResolveSigningPublicKeyPath()
{
    var candidates = new[]
    {
        Path.Combine(AppContext.BaseDirectory, "license-public.pem"),
        Path.Combine(AppContext.BaseDirectory, "..", "..", "tools", "license-public.pem"),
        Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "tools", "license-public.pem"),
        Path.Combine(Environment.CurrentDirectory, "tools", "license-public.pem"),
        Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "tools", "license-public.pem")
    };
    foreach (var candidate in candidates)
    {
        if (!string.IsNullOrWhiteSpace(candidate) && File.Exists(candidate)) return candidate;
    }
    return string.Empty;
}

var signingPublicKeyPath = ResolveSigningPublicKeyPath();
var bootstrapPrivateKeyPath = "/data/license-private.pem";
if (!File.Exists(bootstrapPrivateKeyPath))
{
    string? pemFromSecret = Environment.GetEnvironmentVariable("LICENSE_PRIVATE_KEY_PEM");
    if (string.IsNullOrWhiteSpace(pemFromSecret))
    {
        throw new InvalidOperationException("Signing key bootstrap skipped: LICENSE_PRIVATE_KEY_PEM is not set and /data/license-private.pem does not exist.");
    }
    var bootstrapDir = Path.GetDirectoryName(Path.GetFullPath(bootstrapPrivateKeyPath))!;
    Directory.CreateDirectory(bootstrapDir);
    var bootstrapTmp = Path.Combine(bootstrapDir, "license-private.pem.tmp");
    File.WriteAllText(bootstrapTmp, pemFromSecret);
    File.Move(bootstrapTmp, bootstrapPrivateKeyPath, overwrite: false);
    // Restrict permissions on Linux: owner read/write only (0600).
    if (!OperatingSystem.IsWindows())
    {
        File.SetUnixFileMode(bootstrapPrivateKeyPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }
}
if (!File.Exists(bootstrapPrivateKeyPath))
{
    throw new InvalidOperationException("Signing key missing after bootstrap: " + bootstrapPrivateKeyPath);
}
using (var rsaCheck = RSA.Create())
{
    rsaCheck.ImportFromPem(File.ReadAllText(bootstrapPrivateKeyPath));
    using (var rsaPubCheck = RSA.Create())
    {
        if (string.IsNullOrWhiteSpace(signingPublicKeyPath) || !File.Exists(signingPublicKeyPath))
        {
            throw new InvalidOperationException("Signing public key not found: " + signingPublicKeyPath);
        }
        rsaPubCheck.ImportFromPem(File.ReadAllText(signingPublicKeyPath));
        var privParams = rsaCheck.ExportParameters(false);
        var pubParams = rsaPubCheck.ExportParameters(false);
        bool modulusMatch = privParams.Modulus.AsSpan().SequenceEqual(pubParams.Modulus);
        bool exponentMatch = privParams.Exponent.AsSpan().SequenceEqual(pubParams.Exponent);
        if (!modulusMatch || !exponentMatch)
        {
            throw new InvalidOperationException("Signing key mismatch: RSA private key does not match the desktop public key.");
        }
    }
}

bool IsAdmin(HttpRequest req)
{
    if (string.IsNullOrWhiteSpace(adminToken)) return false;
    if (!req.Headers.TryGetValue("X-Admin-Token", out var v)) return false;
    var a = Encoding.UTF8.GetBytes(v.ToString());
    var b = Encoding.UTF8.GetBytes(adminToken);
    return a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b);
}
static IResult UnauthorizedAdmin() => Results.Json(new { ok = false, message = "Unauthorized admin request." }, statusCode: 401);
static IResult Bad(string message, int code = 400) => Results.Json(new { ok = false, message }, statusCode: code);

app.MapGet("/health", () => Results.Ok(new { ok = true, service = "CARNITRIX License Server" }));

app.MapPost("/admin/licenses", (HttpRequest req, JsonElement body) =>
{
    if (!IsAdmin(req)) return UnauthorizedAdmin();
    var plan = NormalizePlan(body.TryGetProperty("plan", out var p) ? p.GetString() : null);
    if (plan == "") return Bad("Plan must be PRO or VIP.");
    int maxActivations = body.TryGetProperty("maxActivations", out var m) && m.TryGetInt32(out var mv) ? Math.Clamp(mv, 1, 20) : 1;
    string? expiresUtc = ParseExpires(body);
    if (expiresUtc == "INVALID") return Bad("expiresUtc is invalid.");
    string? note = body.TryGetProperty("note", out var n) && n.ValueKind == JsonValueKind.String ? n.GetString() : null;
    var key = NewKey(plan);
    using var db = OpenDb(dbPath);
    var ins = InsertKey(db, salt, key, plan, maxActivations, expiresUtc, note, allowExisting: false);
    if (!ins.inserted) return Bad(ins.message, 409);
    return Results.Ok(new { ok = true, key, plan, status = "active", maxActivations, expiresUtc, note, keyHashStored = true });
});

app.MapPost("/admin/licenses/import", (HttpRequest req, JsonElement body) =>
{
    if (!IsAdmin(req)) return UnauthorizedAdmin();
    if (!body.TryGetProperty("keys", out var keysEl) || keysEl.ValueKind != JsonValueKind.Array) return Bad("Body must contain keys array.");
    using var db = OpenDb(dbPath);
    var result = ImportKeys(db, salt, keysEl);
    return Results.Ok(result);
});

app.MapGet("/admin/licenses", (HttpRequest req) =>
{
    if (!IsAdmin(req)) return UnauthorizedAdmin();
    string q = (req.Query["query"].ToString() ?? "").Trim();
    using var db = OpenDb(dbPath);
    using var cmd = db.CreateCommand();
    if (string.IsNullOrWhiteSpace(q))
        cmd.CommandText = "SELECT id,key_prefix,key_last4,plan,status,max_activations,expires_utc,note,created_utc,revoked_utc FROM licenses ORDER BY id DESC LIMIT 500";
    else
    {
        cmd.CommandText = "SELECT id,key_prefix,key_last4,plan,status,max_activations,expires_utc,note,created_utc,revoked_utc FROM licenses WHERE key_prefix LIKE $q OR key_last4 LIKE $q OR note LIKE $q OR plan LIKE $q ORDER BY id DESC LIMIT 500";
        cmd.Parameters.AddWithValue("$q", "%" + q + "%");
    }
    var list = new List<object>();
    using var r = cmd.ExecuteReader();
    while (r.Read())
    {
        long id = r.GetInt64(0);
        string? expiresUtc = r.IsDBNull(6) ? null : r.GetString(6);
        list.Add(new {
            id,
            keyDisplay = MaskDisplay(r.GetString(1), r.GetString(2)),
            plan = r.GetString(3),
            status = r.GetString(4),
            lifetime = string.IsNullOrWhiteSpace(expiresUtc),
            maxActivations = r.GetInt32(5),
            expiresUtc,
            note = r.IsDBNull(7) ? null : r.GetString(7),
            createdUtc = r.GetString(8),
            revokedUtc = r.IsDBNull(9) ? null : r.GetString(9),
            activeActivations = ActiveActivationCount(db, id)
        });
    }
    return Results.Ok(new { ok = true, licenses = list });
});

app.MapPost("/admin/licenses/{id:long}/revoke", (HttpRequest req, long id) =>
{
    if (!IsAdmin(req)) return UnauthorizedAdmin();
    using var db = OpenDb(dbPath);
    using var cmd = db.CreateCommand();
    cmd.CommandText = "UPDATE licenses SET status='revoked', revoked_utc=$r WHERE id=$id";
    cmd.Parameters.AddWithValue("$r", DateTime.UtcNow.ToString("o"));
    cmd.Parameters.AddWithValue("$id", id);
    int n = cmd.ExecuteNonQuery();
    if (n == 0) return Bad("License not found.", 404);
    return Results.Ok(new { ok = true, message = "License revoked." });
});

app.MapGet("/admin/licenses/{id:long}/activations", (HttpRequest req, long id) =>
{
    if (!IsAdmin(req)) return UnauthorizedAdmin();
    using var db = OpenDb(dbPath);
    using var cmd = db.CreateCommand();
    cmd.CommandText = "SELECT id,device_id,app_version,activated_utc,last_seen_utc,deactivated_utc FROM activations WHERE license_id=$id ORDER BY id DESC";
    cmd.Parameters.AddWithValue("$id", id);
    var list = new List<object>();
    using var r = cmd.ExecuteReader();
    while (r.Read())
    {
        list.Add(new { id = r.GetInt64(0), deviceId = r.GetString(1), appVersion = r.IsDBNull(2) ? null : r.GetString(2), activatedUtc = r.GetString(3), lastSeenUtc = r.GetString(4), deactivatedUtc = r.IsDBNull(5) ? null : r.GetString(5) });
    }
    return Results.Ok(new { ok = true, activations = list });
});

app.MapPost("/api/license/activate", (JsonElement body) =>
{
    string key = body.TryGetProperty("key", out var k) ? (k.GetString() ?? "").Trim() : "";
    string deviceId = body.TryGetProperty("deviceId", out var d) ? (d.GetString() ?? "").Trim() : "";
    string appVersion = body.TryGetProperty("appVersion", out var v) && v.ValueKind == JsonValueKind.String ? (v.GetString() ?? "") : "";
    if (string.IsNullOrWhiteSpace(key) || string.IsNullOrWhiteSpace(deviceId)) return Bad("License key and device ID are required.");
    using var db = OpenDb(dbPath);
    LicenseRow? lic = GetLicenseByKey(db, salt, key);
    if (lic == null) return Results.Json(new { ok = false, status = "invalid", message = "License key was not found." }, statusCode: 404);
    var eval = EvaluateLicense(lic);
    if (!eval.ok) return Results.Json(new { ok = false, plan = eval.plan, status = eval.status, expiresUtc = eval.expiresUtc, message = eval.message });

    using (var find = db.CreateCommand())
    {
        find.CommandText = "SELECT id, deactivated_utc FROM activations WHERE license_id=$lid AND device_id=$did LIMIT 1";
        find.Parameters.AddWithValue("$lid", lic.Id);
        find.Parameters.AddWithValue("$did", deviceId);
        using var rr = find.ExecuteReader();
        if (rr.Read())
        {
            long activationId = rr.GetInt64(0);
            using var upd = db.CreateCommand();
            upd.CommandText = "UPDATE activations SET deactivated_utc=NULL, last_seen_utc=$now, app_version=$ver WHERE id=$id";
            upd.Parameters.AddWithValue("$now", DateTime.UtcNow.ToString("o"));
            upd.Parameters.AddWithValue("$ver", appVersion);
            upd.Parameters.AddWithValue("$id", activationId);
            upd.ExecuteNonQuery();
            return OkActivation(key, eval.plan, eval.expiresUtc, activationId.ToString(), deviceId, privateKeyPath, defaultOfflineDays);
        }
    }

    int active = ActiveActivationCount(db, lic.Id);
    if (active >= lic.MaxActivations)
        return Results.Json(new { ok = false, plan = eval.plan, status = "activation_limit", message = "Activation limit reached for this license." }, statusCode: 403);

    long newId;
    using (var ins = db.CreateCommand())
    {
        ins.CommandText = "INSERT INTO activations(license_id,device_id,app_version,activated_utc,last_seen_utc) VALUES($lid,$did,$ver,$now,$now); SELECT last_insert_rowid();";
        ins.Parameters.AddWithValue("$lid", lic.Id);
        ins.Parameters.AddWithValue("$did", deviceId);
        ins.Parameters.AddWithValue("$ver", appVersion);
        ins.Parameters.AddWithValue("$now", DateTime.UtcNow.ToString("o"));
        newId = (long)(ins.ExecuteScalar()!);
    }
    return OkActivation(key, eval.plan, eval.expiresUtc, newId.ToString(), deviceId, privateKeyPath, defaultOfflineDays);
});

app.MapPost("/api/license/validate", (JsonElement body) =>
{
    string key = body.TryGetProperty("key", out var k) ? (k.GetString() ?? "").Trim() : "";
    string deviceId = body.TryGetProperty("deviceId", out var d) ? (d.GetString() ?? "").Trim() : "";
    string activationId = body.TryGetProperty("activationId", out var a) ? (a.GetString() ?? "").Trim() : "";
    if (string.IsNullOrWhiteSpace(key) || string.IsNullOrWhiteSpace(deviceId)) return Bad("Missing key or device ID.");
    using var db = OpenDb(dbPath);
    LicenseRow? lic = GetLicenseByKey(db, salt, key);
    if (lic == null) return Results.Json(new { ok = false, status = "invalid", message = "License key was not found." }, statusCode: 404);
    var eval = EvaluateLicense(lic);
    if (!eval.ok) return Results.Json(new { ok = false, plan = eval.plan, status = eval.status, expiresUtc = eval.expiresUtc, message = eval.message });

    using var find = db.CreateCommand();
    find.CommandText = "SELECT id,deactivated_utc FROM activations WHERE license_id=$lid AND device_id=$did LIMIT 1";
    find.Parameters.AddWithValue("$lid", lic.Id);
    find.Parameters.AddWithValue("$did", deviceId);
    using var rr = find.ExecuteReader();
    if (!rr.Read() || !rr.IsDBNull(1)) return Results.Json(new { ok = false, plan = eval.plan, status = "not_activated", message = "This device is not activated for this license." }, statusCode: 403);
    long actId = rr.GetInt64(0);
    if (!string.IsNullOrWhiteSpace(activationId) && activationId != actId.ToString()) return Bad("Activation ID mismatch.", 403);
    using var upd = db.CreateCommand();
    upd.CommandText = "UPDATE activations SET last_seen_utc=$now WHERE id=$id";
    upd.Parameters.AddWithValue("$now", DateTime.UtcNow.ToString("o"));
    upd.Parameters.AddWithValue("$id", actId);
    upd.ExecuteNonQuery();
    return OkActivation(key, eval.plan, eval.expiresUtc, actId.ToString(), deviceId, privateKeyPath, defaultOfflineDays, "License validated.");
});

app.MapPost("/api/license/deactivate", (JsonElement body) =>
{
    string key = body.TryGetProperty("key", out var k) ? (k.GetString() ?? "").Trim() : "";
    string deviceId = body.TryGetProperty("deviceId", out var d) ? (d.GetString() ?? "").Trim() : "";
    if (string.IsNullOrWhiteSpace(key) || string.IsNullOrWhiteSpace(deviceId)) return Bad("Missing key or device ID.");
    using var db = OpenDb(dbPath);
    LicenseRow? lic = GetLicenseByKey(db, salt, key);
    if (lic == null) return Results.Json(new { ok = false, message = "License key was not found." }, statusCode: 404);
    using var cmd = db.CreateCommand();
    cmd.CommandText = "UPDATE activations SET deactivated_utc=$now WHERE license_id=$lid AND device_id=$did AND deactivated_utc IS NULL";
    cmd.Parameters.AddWithValue("$now", DateTime.UtcNow.ToString("o"));
    cmd.Parameters.AddWithValue("$lid", lic.Id);
    cmd.Parameters.AddWithValue("$did", deviceId);
    int n = cmd.ExecuteNonQuery();
    return Results.Ok(new { ok = n > 0, message = n > 0 ? "Device deactivated." : "Activation not found." });
});

app.Run();

static IResult OkActivation(string licKey, string plan, string? expiresUtc, string activationId, string devId, string privateKeyPath, int defaultOfflineDays, string? msg = null)
{
    string issuedUtc = DateTime.UtcNow.ToString("o");
    string offlineExpiresUtc = DateTime.UtcNow.AddDays(defaultOfflineDays).ToString("o");
    string serverExpires = expiresUtc ?? "";
    string canonical = CanonicalToken(licKey, plan, devId, activationId, serverExpires, issuedUtc);
    string signature;
    try { signature = SignToken(privateKeyPath, canonical); }
    catch (Exception ex) { return Results.Json(new { ok = false, message = "Server signing is not configured: " + ex.Message }, statusCode: 500); }
    return Results.Ok(new {
        ok = true,
        plan,
        status = "active",
        expiresUtc = serverExpires,
        offlineExpiresUtc,
        activationId,
        deviceId = devId,
        issuedUtc,
        signedToken = new { product = "CARNITRIX OPTIMIZER", key = licKey, plan, deviceId = devId, activationId, expiresUtc = serverExpires, issuedUtc, offlineExpiresUtc, signature },
        message = msg ?? $"License activated ({plan})."
    });
}

static string CanonicalToken(string key, string plan, string deviceId, string activationId, string expiresUtc, string issuedUtc)
    => string.Join('\n', key, plan, deviceId, activationId, expiresUtc, issuedUtc, "CARNITRIX OPTIMIZER");

static string SignToken(string privateKeyPath, string canonical)
{
    if (string.IsNullOrWhiteSpace(privateKeyPath) || !File.Exists(privateKeyPath))
        throw new InvalidOperationException("Private key file not found.");
    using RSA rsa = RSA.Create();
    rsa.ImportFromPem(File.ReadAllText(privateKeyPath));
    var sig = rsa.SignData(Encoding.UTF8.GetBytes(canonical), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    return Convert.ToBase64String(sig);
}

static void EnsureDb(string dbPath)
{
    using var db = OpenDb(dbPath);
    db.Exec(@"
CREATE TABLE IF NOT EXISTS licenses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  key_hash TEXT NOT NULL UNIQUE,
  key_prefix TEXT NOT NULL,
  key_last4 TEXT NOT NULL,
  plan TEXT NOT NULL,
  status TEXT NOT NULL,
  max_activations INTEGER NOT NULL,
  expires_utc TEXT NULL,
  note TEXT NULL,
  created_utc TEXT NOT NULL,
  revoked_utc TEXT NULL
);
CREATE TABLE IF NOT EXISTS activations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  license_id INTEGER NOT NULL,
  device_id TEXT NOT NULL,
  app_version TEXT NULL,
  activated_utc TEXT NOT NULL,
  last_seen_utc TEXT NOT NULL,
  deactivated_utc TEXT NULL,
  UNIQUE(license_id, device_id),
  FOREIGN KEY(license_id) REFERENCES licenses(id)
);");
}

static SqliteConnection OpenDb(string path)
{
    Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
    var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path }.ToString());
    c.Open();
    return c;
}

static string NormalizePlan(string? plan)
{
    plan = (plan ?? "").Trim().ToUpperInvariant();
    return plan is "PRO" or "VIP" ? plan : "";
}

static string NewKey(string plan)
{
    Span<byte> bytes = stackalloc byte[15];
    RandomNumberGenerator.Fill(bytes);
    var raw = Convert.ToHexString(bytes);
    return $"SHANO-{plan}-{raw[..5]}-{raw[5..10]}-{raw[10..15]}-{raw[15..20]}-{raw[20..25]}-{raw[25..30]}";
}

static string HashKey(string salt, string key) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(salt + ":" + key.Trim().ToUpperInvariant())));
static string KeyPrefix(string key) { key = key.Trim(); return key.Length <= 9 ? key : key[..9]; }
static string KeyLast4(string key) { key = key.Trim(); return key.Length <= 4 ? key : key[^4..]; }
static string MaskDisplay(string prefix, string last4) => prefix + "-****-****-" + last4;

static string LoadOrCreateSalt(string? configured, string saltFile)
{
    if (!string.IsNullOrWhiteSpace(configured)) return configured.Trim();
    if (File.Exists(saltFile)) return File.ReadAllText(saltFile).Trim();
    Span<byte> bytes = stackalloc byte[32];
    RandomNumberGenerator.Fill(bytes);
    var salt = Convert.ToHexString(bytes);
    Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(saltFile))!);
    File.WriteAllText(saltFile, salt);
    return salt;
}

static LicenseRow? GetLicenseByKey(SqliteConnection db, string salt, string key)
{
    string hash = HashKey(salt, key);
    using var cmd = db.CreateCommand();
    cmd.CommandText = "SELECT id,key_hash,key_prefix,key_last4,plan,status,max_activations,expires_utc,note,created_utc,revoked_utc FROM licenses WHERE key_hash=$h LIMIT 1";
    cmd.Parameters.AddWithValue("$h", hash);
    using var r = cmd.ExecuteReader();
    if (!r.Read()) return null;
    return new LicenseRow(r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5), r.GetInt32(6), r.IsDBNull(7) ? null : r.GetString(7), r.IsDBNull(8) ? null : r.GetString(8), r.GetString(9), r.IsDBNull(10) ? null : r.GetString(10));
}

static int ActiveActivationCount(SqliteConnection db, long licenseId)
{
    using var cmd = db.CreateCommand();
    cmd.CommandText = "SELECT COUNT(*) FROM activations WHERE license_id=$id AND deactivated_utc IS NULL";
    cmd.Parameters.AddWithValue("$id", licenseId);
    return Convert.ToInt32(cmd.ExecuteScalar());
}

static (bool ok, string message, string plan, string status, string? expiresUtc) EvaluateLicense(LicenseRow lic)
{
    if (lic.Status == "revoked") return (false, "This license has been revoked.", lic.Plan, "revoked", lic.ExpiresUtc);
    if (!string.Equals(lic.Status, "active", StringComparison.OrdinalIgnoreCase)) return (false, "This license is not active.", lic.Plan, lic.Status, lic.ExpiresUtc);
    if (!string.IsNullOrWhiteSpace(lic.ExpiresUtc) && DateTime.TryParse(lic.ExpiresUtc, out var exp) && exp.ToUniversalTime() < DateTime.UtcNow)
        return (false, "This license has expired.", lic.Plan, "expired", lic.ExpiresUtc);
    if (lic.Plan != "PRO" && lic.Plan != "VIP") return (false, "License plan is invalid.", lic.Plan, "invalid", lic.ExpiresUtc);
    return (true, "License is valid.", lic.Plan, "active", lic.ExpiresUtc);
}

static (bool inserted, bool duplicate, string message) InsertKey(SqliteConnection db, string salt, string key, string plan, int maxActivations, string? expiresUtc, string? note, bool allowExisting)
{
    plan = NormalizePlan(plan);
    if (plan == "") return (false, false, "Invalid plan.");
    key = (key ?? "").Trim();
    if (string.IsNullOrWhiteSpace(key)) return (false, false, "Empty key.");
    string hash = HashKey(salt, key);
    using (var find = db.CreateCommand())
    {
        find.CommandText = "SELECT id, plan, max_activations, expires_utc FROM licenses WHERE key_hash=$h LIMIT 1";
        find.Parameters.AddWithValue("$h", hash);
        using var r = find.ExecuteReader();
        if (r.Read())
        {
            // Existing key: do not silently replace or overwrite activation records.
            string existingPlan = r.GetString(1);
            int existingMax = r.GetInt32(2);
            string? existingExp = r.IsDBNull(3) ? null : r.GetString(3);
            bool same = existingPlan == plan && existingMax == maxActivations && (existingExp ?? "") == (expiresUtc ?? "");
            return (false, true, same ? "Duplicate (already registered with same settings)." : "Duplicate (already registered; existing record kept, not overwritten).");
        }
    }
    using var cmd = db.CreateCommand();
    cmd.CommandText = "INSERT INTO licenses(key_hash,key_prefix,key_last4,plan,status,max_activations,expires_utc,note,created_utc) VALUES($h,$p,$l,$plan,'active',$max,$exp,$note,$c)";
    cmd.Parameters.AddWithValue("$h", hash);
    cmd.Parameters.AddWithValue("$p", KeyPrefix(key));
    cmd.Parameters.AddWithValue("$l", KeyLast4(key));
    cmd.Parameters.AddWithValue("$plan", plan);
    cmd.Parameters.AddWithValue("$max", maxActivations);
    cmd.Parameters.AddWithValue("$exp", (object?)expiresUtc ?? DBNull.Value);
    cmd.Parameters.AddWithValue("$note", (object?)note ?? DBNull.Value);
    cmd.Parameters.AddWithValue("$c", DateTime.UtcNow.ToString("o"));
    cmd.ExecuteNonQuery();
    return (true, false, "Registered.");
}

static object ImportKeys(SqliteConnection db, string salt, JsonElement keysEl)
{
    int insertedPro = 0, insertedVip = 0, duplicates = 0, rejected = 0;
    var details = new List<object>();
    foreach (var item in keysEl.EnumerateArray())
    {
        string key = item.TryGetProperty("key", out var k) ? (k.GetString() ?? "").Trim() : "";
        string plan = NormalizePlan(item.TryGetProperty("plan", out var p) ? p.GetString() : null);
        int maxActivations = item.TryGetProperty("maxActivations", out var m) && m.TryGetInt32(out var mv) ? Math.Clamp(mv, 1, 20) : 1;
        string? expiresUtc = null;
        if (item.TryGetProperty("expiresUtc", out var e) && e.ValueKind == JsonValueKind.String)
        {
            var raw = e.GetString();
            if (!string.IsNullOrWhiteSpace(raw) && DateTime.TryParse(raw, out var dt)) expiresUtc = dt.ToUniversalTime().ToString("o");
            else if (!string.IsNullOrWhiteSpace(raw)) { rejected++; details.Add(new { key = MaskForReport(key), plan, result = "rejected", reason = "invalid expiresUtc" }); continue; }
        }
        string? note = item.TryGetProperty("note", out var n) && n.ValueKind == JsonValueKind.String ? n.GetString() : null;
        if (plan == "") { rejected++; details.Add(new { key = MaskForReport(key), plan, result = "rejected", reason = "invalid plan" }); continue; }
        if (string.IsNullOrWhiteSpace(key)) { rejected++; details.Add(new { key = "(empty)", plan, result = "rejected", reason = "empty key" }); continue; }
        var r = InsertKey(db, salt, key, plan, maxActivations, expiresUtc, note, allowExisting: false);
        if (r.inserted)
        {
            if (plan == "PRO") insertedPro++; else if (plan == "VIP") insertedVip++;
            details.Add(new { key = MaskForReport(key), plan, result = "registered" });
        }
        else if (r.duplicate) { duplicates++; details.Add(new { key = MaskForReport(key), plan, result = "duplicate", reason = r.message }); }
        else { rejected++; details.Add(new { key = MaskForReport(key), plan, result = "rejected", reason = r.message }); }
    }
    return new { ok = true, insertedPro, insertedVip, duplicates, rejected, details };
}

static object ImportKeysFromFile(string dbPath, string salt, string file)
{
    if (!File.Exists(file)) throw new FileNotFoundException("Import file not found.", file);
    using var doc = JsonDocument.Parse(File.ReadAllText(file));
    var root = doc.RootElement;
    JsonElement keysEl = root.ValueKind == JsonValueKind.Array ? root : root.GetProperty("keys");
    EnsureDb(dbPath);
    using var db = OpenDb(dbPath);
    return ImportKeys(db, salt, keysEl);
}

static string MaskForReport(string key)
{
    if (string.IsNullOrWhiteSpace(key)) return "(empty)";
    key = key.Trim();
    if (key.Length <= 8) return "****";
    return key[..9] + "-****-" + key[^4..];
}

static string? ParseExpires(JsonElement body)
{
    if (!body.TryGetProperty("expiresUtc", out var e) || e.ValueKind != JsonValueKind.String) return null;
    var raw = e.GetString();
    if (string.IsNullOrWhiteSpace(raw)) return null;
    if (!DateTime.TryParse(raw, out var dt)) return "INVALID";
    return dt.ToUniversalTime().ToString("o");
}

static string? GetArg(string[] args, string name)
{
    for (int i = 0; i < args.Length - 1; i++) if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase)) return args[i + 1];
    return null;
}

static class DbExt2
{
    public static void Exec(this SqliteConnection db, string sql)
    {
        using var cmd = db.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }
}

record LicenseRow(long Id, string KeyHash, string KeyPrefix, string KeyLast4, string Plan, string Status, int MaxActivations, string? ExpiresUtc, string? Note, string CreatedUtc, string? RevokedUtc);
